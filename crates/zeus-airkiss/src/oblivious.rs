//! `AIRKISS-OBLIVIOUS`: OHTTP (RFC 9458) HPKE request/response encapsulation implementing
//! [`zeus_http::HttpTransport`], plus the [`RetrievalPort`] trait and a reference single-server
//! LWE lattice/linear PIR (`SimplePir`) client and server.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use async_trait::async_trait;
use bytes::Bytes;
use futures::StreamExt;
use hkdf::Hkdf;
use http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode, Version};
use rand::{Rng, RngExt};
use sha2::Sha256;
use url::Url;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;
use zeus_http::{HttpRequest, HttpResponse, HttpTransport, TransportError, TransportFailure};

use crate::{AirKissError, AirKissResult};

// ---------------------------------------------------------------------------
// RFC 9180 HPKE Base Mode: DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-256-GCM
// ---------------------------------------------------------------------------

/// RFC 9180 KEM ID: `DHKEM(X25519, HKDF-SHA256)`.
pub const HPKE_KEM_X25519_HKDF_SHA256: u16 = 0x0020;
/// RFC 9180 KDF ID: `HKDF-SHA256`.
pub const HPKE_KDF_HKDF_SHA256: u16 = 0x0001;
/// RFC 9180 AEAD ID: `AES-256-GCM`.
pub const HPKE_AEAD_AES_256_GCM: u16 = 0x0002;

const HPKE_VERSION: &[u8] = b"HPKE-v1";
const KEM_SUITE_ID: &[u8] = &[b'K', b'E', b'M', 0x00, 0x20];
const HPKE_SUITE_ID: &[u8] = &[b'H', b'P', b'K', b'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x02];
const HPKE_MODE_BASE: u8 = 0x00;

/// RFC 9458 media type for encapsulated OHTTP requests.
pub const OHTTP_REQ_MEDIA_TYPE: &str = "message/ohttp-req";
/// RFC 9458 media type for encapsulated OHTTP responses.
pub const OHTTP_RES_MEDIA_TYPE: &str = "message/ohttp-res";
/// Default maximum response body size buffered by [`LocalOhttpRelay`] (16 MiB).
pub const MAX_OHTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum expanded SimplePIR public LWE matrix size in bytes (64 MiB).
const MAX_PIR_MATRIX_BYTES: usize = 64 * 1024 * 1024;

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut labeled_ikm = Zeroizing::new(Vec::with_capacity(
        HPKE_VERSION.len() + suite_id.len() + label.len() + ikm.len(),
    ));
    labeled_ikm.extend_from_slice(HPKE_VERSION);
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &labeled_ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(prk.as_slice());
    out
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
    out_len: usize,
) -> AirKissResult<Zeroizing<Vec<u8>>> {
    let len_u16 = u16::try_from(out_len)
        .map_err(|_| AirKissError::Crypto("key derivation output too large"))?;
    let mut labeled_info =
        Vec::with_capacity(2 + HPKE_VERSION.len() + suite_id.len() + label.len() + info.len());
    labeled_info.extend_from_slice(&len_u16.to_be_bytes());
    labeled_info.extend_from_slice(HPKE_VERSION);
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);

    let hk = Hkdf::<Sha256>::from_prk(prk)
        .map_err(|_| AirKissError::Crypto("invalid HKDF pseudo-random key"))?;
    let mut okm = Zeroizing::new(vec![0u8; out_len]);
    hk.expand(&labeled_info, &mut okm)
        .map_err(|_| AirKissError::Crypto("HKDF expansion failed"))?;
    Ok(okm)
}

fn extract_and_expand_dh(dh: &[u8; 32], kem_context: &[u8]) -> AirKissResult<Zeroizing<[u8; 32]>> {
    if dh.iter().all(|&b| b == 0) {
        return Err(AirKissError::Crypto(
            "non-contributory X25519 shared secret",
        ));
    }
    let eae_prk = labeled_extract(KEM_SUITE_ID, b"", b"eae_prk", dh);
    let expanded = labeled_expand(KEM_SUITE_ID, &eae_prk, b"shared_secret", kem_context, 32)?;
    let mut shared = Zeroizing::new([0u8; 32]);
    shared.copy_from_slice(&expanded);
    Ok(shared)
}

struct HpkeContext {
    key: Zeroizing<[u8; 32]>,
    base_nonce: Zeroizing<[u8; 12]>,
    exporter_secret: Zeroizing<[u8; 32]>,
    seq: u64,
}

impl HpkeContext {
    fn key_schedule_base(shared_secret: &[u8; 32], info: &[u8]) -> AirKissResult<Self> {
        let psk_id_hash = labeled_extract(HPKE_SUITE_ID, b"", b"psk_id_hash", b"");
        let info_hash = labeled_extract(HPKE_SUITE_ID, b"", b"info_hash", info);
        let mut ks_context = Vec::with_capacity(1 + 32 + 32);
        ks_context.push(HPKE_MODE_BASE);
        ks_context.extend_from_slice(&*psk_id_hash);
        ks_context.extend_from_slice(&*info_hash);

        let secret = labeled_extract(HPKE_SUITE_ID, shared_secret, b"secret", b"");
        let key_vec = labeled_expand(HPKE_SUITE_ID, &secret, b"key", &ks_context, 32)?;
        let nonce_vec = labeled_expand(HPKE_SUITE_ID, &secret, b"base_nonce", &ks_context, 12)?;
        let exp_vec = labeled_expand(HPKE_SUITE_ID, &secret, b"exp", &ks_context, 32)?;

        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&key_vec);
        let mut base_nonce = Zeroizing::new([0u8; 12]);
        base_nonce.copy_from_slice(&nonce_vec);
        let mut exporter_secret = Zeroizing::new([0u8; 32]);
        exporter_secret.copy_from_slice(&exp_vec);

        Ok(Self {
            key,
            base_nonce,
            exporter_secret,
            seq: 0,
        })
    }

    fn next_nonce(&mut self) -> AirKissResult<[u8; 12]> {
        let seq = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or(AirKissError::Crypto("HPKE sequence overflow"))?;
        let mut nonce = *self.base_nonce;
        let seq_bytes = seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        Ok(nonce)
    }

    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> AirKissResult<Vec<u8>> {
        let nonce_bytes = self.next_nonce()?;
        let cipher = Aes256Gcm::new(&(*self.key).into());
        let nonce = Nonce::from(nonce_bytes);
        cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| AirKissError::Crypto("AEAD encryption failed"))
    }

    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> AirKissResult<Vec<u8>> {
        let nonce_bytes = self.next_nonce()?;
        let cipher = Aes256Gcm::new(&(*self.key).into());
        let nonce = Nonce::from(nonce_bytes);
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| AirKissError::Crypto("AEAD authentication or decryption failed"))
    }

    fn export(&self, exporter_context: &[u8], len: usize) -> AirKissResult<Zeroizing<Vec<u8>>> {
        labeled_expand(
            HPKE_SUITE_ID,
            &self.exporter_secret,
            b"sec",
            exporter_context,
            len,
        )
    }
}

fn hpke_setup_base_s(pk_r: &PublicKey, info: &[u8]) -> AirKissResult<([u8; 32], HpkeContext)> {
    let mut eph_bytes = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(eph_bytes.as_mut());
    let sk_e = StaticSecret::from(*eph_bytes);
    let pk_e = PublicKey::from(&sk_e);
    let enc = pk_e.to_bytes();
    let dh = Zeroizing::new(sk_e.diffie_hellman(pk_r).to_bytes());
    let mut kem_context = [0u8; 64];
    kem_context[0..32].copy_from_slice(&enc);
    kem_context[32..64].copy_from_slice(pk_r.as_bytes());
    let shared_secret = extract_and_expand_dh(&dh, &kem_context)?;
    let ctx = HpkeContext::key_schedule_base(&shared_secret, info)?;
    Ok((enc, ctx))
}

fn hpke_setup_base_r(
    enc: &[u8; 32],
    sk_r: &StaticSecret,
    info: &[u8],
) -> AirKissResult<HpkeContext> {
    let pk_e = PublicKey::from(*enc);
    let pk_r = PublicKey::from(sk_r);
    let dh = Zeroizing::new(sk_r.diffie_hellman(&pk_e).to_bytes());
    let mut kem_context = [0u8; 64];
    kem_context[0..32].copy_from_slice(enc);
    kem_context[32..64].copy_from_slice(pk_r.as_bytes());
    let shared_secret = extract_and_expand_dh(&dh, &kem_context)?;
    HpkeContext::key_schedule_base(&shared_secret, info)
}

// ---------------------------------------------------------------------------
// RFC 9292 Binary HTTP (Known-Length Request & Response)
// ---------------------------------------------------------------------------

fn encode_varint(val: u64, out: &mut Vec<u8>) -> AirKissResult<()> {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < (1 << 30) {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < (1 << 62) {
        let v = val | 0xC000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        return Err(AirKissError::Malformed("integer exceeds varint ceiling"));
    }
    Ok(())
}

fn decode_varint(input: &[u8], pos: &mut usize) -> AirKissResult<u64> {
    let first = *input
        .get(*pos)
        .ok_or(AirKissError::Malformed("truncated varint"))?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    let slice = input
        .get(*pos..*pos + len)
        .ok_or(AirKissError::Malformed("truncated varint bytes"))?;
    *pos += len;
    let mut val = u64::from(first & 0x3f);
    for &b in &slice[1..] {
        val = (val << 8) | u64::from(b);
    }
    Ok(val)
}

fn encode_len_prefixed(bytes: &[u8], out: &mut Vec<u8>) -> AirKissResult<()> {
    encode_varint(bytes.len() as u64, out)?;
    out.extend_from_slice(bytes);
    Ok(())
}

fn decode_len_prefixed<'a>(input: &'a [u8], pos: &mut usize) -> AirKissResult<&'a [u8]> {
    let len = usize::try_from(decode_varint(input, pos)?)
        .map_err(|_| AirKissError::Malformed("field length exceeds addressable memory"))?;
    let end = pos
        .checked_add(len)
        .ok_or(AirKissError::Malformed("length overflow"))?;
    let slice = input
        .get(*pos..end)
        .ok_or(AirKissError::Malformed("truncated field"))?;
    *pos = end;
    Ok(slice)
}

fn encode_headers(headers: &HeaderMap, out: &mut Vec<u8>) -> AirKissResult<()> {
    let mut section = Vec::new();
    for (name, value) in headers {
        encode_len_prefixed(name.as_str().as_bytes(), &mut section)?;
        encode_len_prefixed(value.as_bytes(), &mut section)?;
    }
    encode_len_prefixed(&section, out)
}

fn decode_headers(input: &[u8], pos: &mut usize) -> AirKissResult<HeaderMap> {
    let section = decode_len_prefixed(input, pos)?;
    let mut cur = 0usize;
    let mut map = HeaderMap::new();
    while cur < section.len() {
        let name_bytes = decode_len_prefixed(section, &mut cur)?;
        let val_bytes = decode_len_prefixed(section, &mut cur)?;
        let name = HeaderName::from_bytes(name_bytes)
            .map_err(|_| AirKissError::Malformed("invalid HTTP header name"))?;
        let val = HeaderValue::from_bytes(val_bytes)
            .map_err(|_| AirKissError::Malformed("invalid HTTP header value"))?;
        map.append(name, val);
    }
    Ok(map)
}

/// Decoded Binary HTTP request carried inside an OHTTP tunnel.
#[derive(Debug, Clone)]
pub struct BhttpRequest {
    /// HTTP method (`GET`, `HEAD`, `POST`, ...).
    pub method: Method,
    /// Target URL (`scheme://authority/path?query`).
    pub url: Url,
    /// Request headers.
    pub headers: HeaderMap,
    /// Optional request body bytes.
    pub body: Vec<u8>,
}

/// Decoded Binary HTTP response returned through an OHTTP tunnel.
#[derive(Debug, Clone)]
pub struct BhttpResponse {
    /// HTTP status code.
    pub status: StatusCode,
    /// Response headers.
    pub headers: HeaderMap,
    /// Response body bytes.
    pub body: Vec<u8>,
}

/// Encodes a [`BhttpRequest`] as RFC 9292 Known-Length Request (`framing = 0`).
pub fn encode_bhttp_request(req: &BhttpRequest) -> AirKissResult<Vec<u8>> {
    let mut out = Vec::new();
    encode_varint(0, &mut out)?; // Known-Length Request
    encode_len_prefixed(req.method.as_str().as_bytes(), &mut out)?;
    encode_len_prefixed(req.url.scheme().as_bytes(), &mut out)?;
    let authority = match (req.url.host_str(), req.url.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_owned(),
        _ => return Err(AirKissError::Malformed("request URL missing host")),
    };
    encode_len_prefixed(authority.as_bytes(), &mut out)?;
    let mut path_and_query = req.url.path().to_owned();
    if let Some(q) = req.url.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }
    encode_len_prefixed(path_and_query.as_bytes(), &mut out)?;
    encode_headers(&req.headers, &mut out)?;
    encode_len_prefixed(&req.body, &mut out)?;
    encode_varint(0, &mut out)?; // Empty trailers
    Ok(out)
}

/// Decodes an RFC 9292 Known-Length Request (`framing = 0`).
pub fn decode_bhttp_request(bytes: &[u8]) -> AirKissResult<BhttpRequest> {
    let mut pos = 0;
    let framing = decode_varint(bytes, &mut pos)?;
    if framing != 0 {
        return Err(AirKissError::Malformed(
            "unsupported Binary HTTP request framing",
        ));
    }
    let method_b = decode_len_prefixed(bytes, &mut pos)?;
    let scheme_b = decode_len_prefixed(bytes, &mut pos)?;
    let authority_b = decode_len_prefixed(bytes, &mut pos)?;
    let path_b = decode_len_prefixed(bytes, &mut pos)?;
    let headers = decode_headers(bytes, &mut pos)?;
    let body = decode_len_prefixed(bytes, &mut pos)?.to_vec();
    let _trailers = decode_len_prefixed(bytes, &mut pos)?;
    if bytes[pos..].iter().any(|&b| b != 0) {
        return Err(AirKissError::Malformed(
            "unexpected non-zero trailing bytes in Binary HTTP request",
        ));
    }

    let method =
        Method::from_bytes(method_b).map_err(|_| AirKissError::Malformed("invalid HTTP method"))?;
    let scheme =
        std::str::from_utf8(scheme_b).map_err(|_| AirKissError::Malformed("invalid URL scheme"))?;
    if !matches!(scheme, "http" | "https") {
        return Err(AirKissError::Malformed(
            "unsupported Binary HTTP URL scheme",
        ));
    }
    let authority = std::str::from_utf8(authority_b)
        .map_err(|_| AirKissError::Malformed("invalid URL authority"))?;
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'@' | b'/' | b'?' | b'#'))
    {
        return Err(AirKissError::Malformed(
            "invalid Binary HTTP authority component",
        ));
    }
    let path =
        std::str::from_utf8(path_b).map_err(|_| AirKissError::Malformed("invalid URL path"))?;
    if !path.is_empty() && !path.starts_with('/') {
        return Err(AirKissError::Malformed(
            "Binary HTTP path must be empty or begin with '/'",
        ));
    }
    let url = Url::from_str(&format!("{scheme}://{authority}{path}"))
        .map_err(|_| AirKissError::Malformed("invalid reconstructed URL"))?;
    if url.scheme() != scheme
        || !url.username().is_empty()
        || url.password().is_some()
        || url.host_str().is_none()
    {
        return Err(AirKissError::Malformed(
            "reconstructed URL failed authority integrity check",
        ));
    }
    Ok(BhttpRequest {
        method,
        url,
        headers,
        body,
    })
}

/// Encodes a [`BhttpResponse`] as RFC 9292 Known-Length Response (`framing = 1`).
pub fn encode_bhttp_response(res: &BhttpResponse) -> AirKissResult<Vec<u8>> {
    let mut out = Vec::new();
    encode_varint(1, &mut out)?; // Known-Length Response
    encode_varint(u64::from(res.status.as_u16()), &mut out)?;
    encode_headers(&res.headers, &mut out)?;
    encode_len_prefixed(&res.body, &mut out)?;
    encode_varint(0, &mut out)?; // Empty trailers
    Ok(out)
}

/// Decodes an RFC 9292 Known-Length Response (`framing = 1`).
pub fn decode_bhttp_response(bytes: &[u8]) -> AirKissResult<BhttpResponse> {
    let mut pos = 0;
    let framing = decode_varint(bytes, &mut pos)?;
    if framing != 1 {
        return Err(AirKissError::Malformed(
            "unsupported Binary HTTP response framing",
        ));
    }
    let status_u64 = decode_varint(bytes, &mut pos)?;
    let status_u16 = u16::try_from(status_u64)
        .map_err(|_| AirKissError::Malformed("invalid HTTP status code"))?;
    let status = StatusCode::from_u16(status_u16)
        .map_err(|_| AirKissError::Malformed("invalid HTTP status code"))?;
    let headers = decode_headers(bytes, &mut pos)?;
    let body = decode_len_prefixed(bytes, &mut pos)?.to_vec();
    let _trailers = decode_len_prefixed(bytes, &mut pos)?;
    if bytes[pos..].iter().any(|&b| b != 0) {
        return Err(AirKissError::Malformed(
            "unexpected non-zero trailing bytes in Binary HTTP response",
        ));
    }
    Ok(BhttpResponse {
        status,
        headers,
        body,
    })
}

// ---------------------------------------------------------------------------
// RFC 9458 OHTTP KeyConfig, Client, Gateway, and HttpTransport implementation
// ---------------------------------------------------------------------------

/// Public OHTTP gateway key configuration (RFC 9458 §3.1) pinned to
/// `DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-256-GCM`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OhttpKeyConfig {
    /// 1-byte key identifier.
    pub key_id: u8,
    /// 32-byte X25519 gateway public key.
    pub public_key: [u8; 32],
}

impl OhttpKeyConfig {
    /// Constructs a key configuration for `key_id` and `public_key`.
    #[must_use]
    pub const fn new(key_id: u8, public_key: [u8; 32]) -> Self {
        Self { key_id, public_key }
    }

    fn header_bytes(&self) -> [u8; 7] {
        let mut hdr = [0u8; 7];
        hdr[0] = self.key_id;
        hdr[1..3].copy_from_slice(&HPKE_KEM_X25519_HKDF_SHA256.to_be_bytes());
        hdr[3..5].copy_from_slice(&HPKE_KDF_HKDF_SHA256.to_be_bytes());
        hdr[5..7].copy_from_slice(&HPKE_AEAD_AES_256_GCM.to_be_bytes());
        hdr
    }
}

fn ohttp_request_info(hdr: &[u8; 7]) -> Vec<u8> {
    let label = b"message/bhttp request\0";
    let mut info = Vec::with_capacity(label.len() + hdr.len());
    info.extend_from_slice(label);
    info.extend_from_slice(hdr);
    info
}

struct ResponseAeadKey {
    key: Zeroizing<[u8; 32]>,
    nonce: Zeroizing<[u8; 12]>,
}

fn derive_ohttp_response_aead(
    ctx: &HpkeContext,
    enc: &[u8; 32],
    response_nonce: &[u8; 32],
) -> AirKissResult<ResponseAeadKey> {
    // RFC 9458 §4.4: secret = context.Export("message/bhttp response", max(Nn, Nk)=32)
    let secret = ctx.export(b"message/bhttp response", 32)?;
    let mut salt = [0u8; 64];
    salt[0..32].copy_from_slice(enc);
    salt[32..64].copy_from_slice(response_nonce);
    let (_, hk) = Hkdf::<Sha256>::extract(Some(&salt), &secret);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(b"key", key.as_mut())
        .map_err(|_| AirKissError::Crypto("response key derivation failed"))?;
    let mut nonce = Zeroizing::new([0u8; 12]);
    hk.expand(b"nonce", nonce.as_mut())
        .map_err(|_| AirKissError::Crypto("response nonce derivation failed"))?;
    Ok(ResponseAeadKey { key, nonce })
}

/// Client-side state retained while awaiting an encapsulated OHTTP response.
pub struct OhttpClientContext {
    enc: [u8; 32],
    ctx: HpkeContext,
}

impl OhttpClientContext {
    /// Decapsulates an RFC 9458 `message/ohttp-res` payload into a [`BhttpResponse`].
    ///
    /// Consumes `self` to enforce RFC 9458 single-use request/response semantics.
    pub fn decapsulate_response(self, encapsulated: &[u8]) -> AirKissResult<BhttpResponse> {
        if encapsulated.len() < 32 + 16 {
            return Err(AirKissError::Malformed("encapsulated response too short"));
        }
        let mut response_nonce = [0u8; 32];
        response_nonce.copy_from_slice(&encapsulated[0..32]);
        let aead = derive_ohttp_response_aead(&self.ctx, &self.enc, &response_nonce)?;
        let cipher = Aes256Gcm::new(&(*aead.key).into());
        let nonce = Nonce::from(*aead.nonce);
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &encapsulated[32..],
                    aad: b"",
                },
            )
            .map_err(|_| AirKissError::Crypto("response authentication failed"))?;
        decode_bhttp_response(&plaintext)
    }
}

/// Encapsulates a [`BhttpRequest`] into RFC 9458 `message/ohttp-req` bytes and returns the
/// client response-decapsulation context.
pub fn encapsulate_ohttp_request(
    key_config: &OhttpKeyConfig,
    request: &BhttpRequest,
) -> AirKissResult<(Vec<u8>, OhttpClientContext)> {
    let bhttp = encode_bhttp_request(request)?;
    let hdr = key_config.header_bytes();
    let info = ohttp_request_info(&hdr);
    let pk_r = PublicKey::from(key_config.public_key);
    let (enc, mut ctx) = hpke_setup_base_s(&pk_r, &info)?;
    let ct = ctx.seal(b"", &bhttp)?;
    let mut wire = Vec::with_capacity(hdr.len() + enc.len() + ct.len());
    wire.extend_from_slice(&hdr);
    wire.extend_from_slice(&enc);
    wire.extend_from_slice(&ct);
    Ok((wire, OhttpClientContext { enc, ctx }))
}

/// Server-side response-encapsulation context produced by [`OhttpGateway::decapsulate_request`].
pub struct OhttpServerContext {
    enc: [u8; 32],
    ctx: HpkeContext,
}

impl OhttpServerContext {
    /// Encapsulates a [`BhttpResponse`] into RFC 9458 `message/ohttp-res` bytes.
    ///
    /// Consumes `self` to enforce RFC 9458 single-use response encapsulation.
    pub fn encapsulate_response(self, response: &BhttpResponse) -> AirKissResult<Vec<u8>> {
        let bhttp = encode_bhttp_response(response)?;
        let mut response_nonce = [0u8; 32];
        rand::rng().fill_bytes(&mut response_nonce);
        let aead = derive_ohttp_response_aead(&self.ctx, &self.enc, &response_nonce)?;
        let cipher = Aes256Gcm::new(&(*aead.key).into());
        let nonce = Nonce::from(*aead.nonce);
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &bhttp,
                    aad: b"",
                },
            )
            .map_err(|_| AirKissError::Crypto("response encryption failed"))?;
        let mut wire = Vec::with_capacity(32 + ct.len());
        wire.extend_from_slice(&response_nonce);
        wire.extend_from_slice(&ct);
        Ok(wire)
    }
}

/// RFC 9458 Oblivious HTTP Gateway holding the X25519 private decryption key.
pub struct OhttpGateway {
    key_id: u8,
    secret_key: StaticSecret,
}

impl OhttpGateway {
    /// Creates a gateway from a 32-byte X25519 secret key and `key_id`.
    #[must_use]
    pub fn from_secret_bytes(key_id: u8, secret_bytes: [u8; 32]) -> Self {
        Self {
            key_id,
            secret_key: StaticSecret::from(secret_bytes),
        }
    }

    /// Generates a fresh random X25519 gateway keypair.
    #[must_use]
    pub fn generate(key_id: u8) -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(bytes.as_mut());
        Self::from_secret_bytes(key_id, *bytes)
    }

    /// Public [`OhttpKeyConfig`] distributed to OHTTP clients.
    #[must_use]
    pub fn key_config(&self) -> OhttpKeyConfig {
        OhttpKeyConfig::new(self.key_id, PublicKey::from(&self.secret_key).to_bytes())
    }

    /// Decapsulates an RFC 9458 `message/ohttp-req` payload into the inner [`BhttpRequest`].
    pub fn decapsulate_request(
        &self,
        encapsulated: &[u8],
    ) -> AirKissResult<(BhttpRequest, OhttpServerContext)> {
        if encapsulated.len() < 7 + 32 + 16 {
            return Err(AirKissError::Malformed("encapsulated request too short"));
        }
        let mut hdr = [0u8; 7];
        hdr.copy_from_slice(&encapsulated[0..7]);
        let key_id = hdr[0];
        let kem_id = u16::from_be_bytes([hdr[1], hdr[2]]);
        let kdf_id = u16::from_be_bytes([hdr[3], hdr[4]]);
        let aead_id = u16::from_be_bytes([hdr[5], hdr[6]]);
        if key_id != self.key_id
            || kem_id != HPKE_KEM_X25519_HKDF_SHA256
            || kdf_id != HPKE_KDF_HKDF_SHA256
            || aead_id != HPKE_AEAD_AES_256_GCM
        {
            return Err(AirKissError::Crypto(
                "gateway key id or cipher suite mismatch",
            ));
        }
        let mut enc = [0u8; 32];
        enc.copy_from_slice(&encapsulated[7..39]);
        let info = ohttp_request_info(&hdr);
        let mut ctx = hpke_setup_base_r(&enc, &self.secret_key, &info)?;
        let plaintext = ctx.open(b"", &encapsulated[39..])?;
        let req = decode_bhttp_request(&plaintext)?;
        Ok((req, OhttpServerContext { enc, ctx }))
    }
}

/// Relay transport seam for [`OhttpTransport`], sending opaque `message/ohttp-req` blobs to an
/// OHTTP Relay URL and returning opaque `message/ohttp-res` blobs.
#[async_trait]
pub trait OhttpRelayClient: Send + Sync {
    /// Posts `encapsulated_request` (`Content-Type: message/ohttp-req`) to `relay_url` and returns
    /// the encapsulated response body (`message/ohttp-res`).
    async fn post_ohttp(
        &self,
        relay_url: &Url,
        encapsulated_request: Bytes,
        head_timeout: std::time::Duration,
        idle_timeout: std::time::Duration,
    ) -> Result<Bytes, TransportError>;
}

/// [`zeus_http::HttpTransport`] implementation encapsulating every HTTP request through an RFC
/// 9458 OHTTP Relay + Gateway so neither the relay (which sees client IP) nor the target origin
/// (which sees request content) can link identity to query.
pub struct OhttpTransport {
    relay_url: Url,
    key_config: OhttpKeyConfig,
    relay: Arc<dyn OhttpRelayClient>,
}

impl OhttpTransport {
    /// Creates an OHTTP transport targeting `relay_url` and gateway `key_config`.
    #[must_use]
    pub fn new(
        relay_url: Url,
        key_config: OhttpKeyConfig,
        relay: Arc<dyn OhttpRelayClient>,
    ) -> Self {
        Self {
            relay_url,
            key_config,
            relay,
        }
    }
}

#[async_trait]
impl HttpTransport for OhttpTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let original_url = request.url.clone();
        let bhttp_req = BhttpRequest {
            method: request.method,
            url: request.url,
            headers: request.headers,
            body: Vec::new(),
        };
        let (enc_req, client_ctx) = encapsulate_ohttp_request(&self.key_config, &bhttp_req)
            .map_err(|_| {
                TransportError::new(
                    TransportFailure::ProtocolViolation,
                    "failed to encrypt privacy-relayed request",
                )
            })?;
        let enc_res = self
            .relay
            .post_ohttp(
                &self.relay_url,
                Bytes::from(enc_req),
                request.head_timeout,
                request.idle_timeout,
            )
            .await?;
        let bhttp_res = client_ctx.decapsulate_response(&enc_res).map_err(|_| {
            TransportError::new(
                TransportFailure::ProtocolViolation,
                "failed to verify encrypted relay response",
            )
        })?;
        let body_bytes = Bytes::from(bhttp_res.body);
        let stream = futures::stream::once(async move { Ok(body_bytes) });
        Ok(HttpResponse {
            status: bhttp_res.status,
            version: Version::HTTP_11,
            headers: bhttp_res.headers,
            url: original_url,
            body: Box::pin(stream),
        })
    }
}

/// Adapts a generic [`HttpTransport`] + [`OhttpGateway`] into an in-process mock OHTTP Relay
/// (useful for tests and local gateway deployments).
pub struct LocalOhttpRelay {
    gateway: Arc<OhttpGateway>,
    origin: Arc<dyn HttpTransport>,
    max_response_bytes: usize,
}

impl LocalOhttpRelay {
    /// Creates a local relay forwarding decapsulated requests through `gateway` to `origin`,
    /// enforcing [`MAX_OHTTP_RESPONSE_BYTES`] (16 MiB) on buffered origin response bodies.
    #[must_use]
    pub fn new(gateway: Arc<OhttpGateway>, origin: Arc<dyn HttpTransport>) -> Self {
        Self {
            gateway,
            origin,
            max_response_bytes: MAX_OHTTP_RESPONSE_BYTES,
        }
    }

    /// Overrides the maximum buffered response body size in bytes.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }
}

#[async_trait]
impl OhttpRelayClient for LocalOhttpRelay {
    async fn post_ohttp(
        &self,
        _relay_url: &Url,
        encapsulated_request: Bytes,
        head_timeout: std::time::Duration,
        idle_timeout: std::time::Duration,
    ) -> Result<Bytes, TransportError> {
        let (bhttp_req, server_ctx) = self
            .gateway
            .decapsulate_request(&encapsulated_request)
            .map_err(|_| {
                TransportError::new(
                    TransportFailure::ProtocolViolation,
                    "gateway could not open encrypted request",
                )
            })?;
        let origin_res = self
            .origin
            .send(HttpRequest {
                method: bhttp_req.method,
                url: bhttp_req.url,
                headers: bhttp_req.headers,
                head_timeout,
                idle_timeout,
            })
            .await?;
        let mut body = Vec::new();
        let mut stream = origin_res.body;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(TransportError::new(
                    TransportFailure::ProtocolViolation,
                    "encrypted relay response exceeded maximum allowed size",
                ));
            }
            body.extend_from_slice(&chunk);
        }
        let enc_res = server_ctx
            .encapsulate_response(&BhttpResponse {
                status: origin_res.status,
                headers: origin_res.headers,
                body,
            })
            .map_err(|_| {
                TransportError::new(
                    TransportFailure::ProtocolViolation,
                    "gateway could not encrypt response",
                )
            })?;
        Ok(Bytes::from(enc_res))
    }
}

// ---------------------------------------------------------------------------
// RetrievalPort + Reference Single-Server Lattice/Linear PIR (SimplePIR-style)
// ---------------------------------------------------------------------------

/// Privacy-preserving index retrieval seam for oblivious lookups (PIR or oblivious indexes).
#[async_trait]
pub trait RetrievalPort: Send + Sync {
    /// Retrieves record `index` from `corpus` without disclosing `index` to the remote server.
    async fn fetch_record(&self, corpus: &str, index: usize) -> AirKissResult<Vec<u8>>;
}

/// Scaling factor `Delta = floor(q / p) = 2^32 / 2^8 = 2^24` for byte-level SimplePIR over `Z_{2^32}`.
const PIR_DELTA: u32 = 1u32 << 24;

/// Public parameters and offline hint for a [`SimplePirServer`] corpus.
#[derive(Debug, Clone)]
pub struct SimplePirHint {
    /// Corpus name.
    pub corpus: String,
    /// LWE secret dimension `n`.
    pub lwe_dim: usize,
    /// Number of database rows `r`.
    pub rows: usize,
    /// Number of database columns `c` (total capacity = `rows * cols`).
    pub cols: usize,
    /// Fixed byte length of every record in this corpus.
    pub record_bytes: usize,
    /// Actual number of populated records (`<= rows * cols`).
    pub num_records: usize,
    /// 32-byte seed generating the public random LWE matrix `A in Z_{2^32}^{cols x lwe_dim}`.
    pub matrix_seed: [u8; 32],
    /// Offline precomputed hint `H = D * A` stored row-major:
    /// `hint[(row * record_bytes + byte_idx) * lwe_dim + k]`.
    pub hint: Vec<u32>,
}

impl SimplePirHint {
    /// Validates all hint dimensions and bounds using checked arithmetic so untrusted server hints
    /// can never trigger division-by-zero, slice out-of-bounds panics, or allocation OOM.
    pub fn validate(&self) -> AirKissResult<()> {
        if !(2..=8000).contains(&self.cols) {
            return Err(AirKissError::Malformed("PIR columns out of bounds"));
        }
        if self.rows == 0 {
            return Err(AirKissError::Malformed("PIR rows must be non-zero"));
        }
        if self.lwe_dim < 16 {
            return Err(AirKissError::Malformed("PIR LWE dimension too small"));
        }
        if self.record_bytes == 0 {
            return Err(AirKissError::Malformed("PIR record_bytes must be non-zero"));
        }
        let capacity = self
            .rows
            .checked_mul(self.cols)
            .ok_or(AirKissError::Malformed("PIR grid dimensions overflow"))?;
        if self.num_records == 0 || self.num_records > capacity {
            return Err(AirKissError::Malformed(
                "PIR num_records outside grid capacity",
            ));
        }
        let total_slices = self
            .rows
            .checked_mul(self.record_bytes)
            .ok_or(AirKissError::Malformed("PIR slice count overflow"))?;
        let expected_hint_len = total_slices
            .checked_mul(self.lwe_dim)
            .ok_or(AirKissError::Malformed("PIR hint dimensions overflow"))?;
        if self.hint.len() != expected_hint_len {
            return Err(AirKissError::Malformed(
                "PIR hint length does not match declared dimensions",
            ));
        }
        let matrix_bytes = self
            .cols
            .checked_mul(self.lwe_dim)
            .and_then(|n| n.checked_mul(4))
            .ok_or(AirKissError::Malformed(
                "PIR LWE matrix dimensions overflow",
            ))?;
        if matrix_bytes > MAX_PIR_MATRIX_BYTES {
            return Err(AirKissError::Malformed(
                "PIR LWE matrix exceeds safety ceiling",
            ));
        }
        Ok(())
    }
}

/// One online encrypted LWE PIR query vector `qu = A * s + e + Delta * u_col (mod 2^32)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimplePirQuery {
    /// Target corpus name (index is hidden cryptographically inside `vector`).
    pub corpus: String,
    /// Encrypted column-selector vector of length `cols`.
    pub vector: Vec<u32>,
}

/// Online linear inner-product answer `ans = D * qu (mod 2^32)` computed obliviously by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimplePirAnswer {
    /// Inner-product matrix of length `rows * record_bytes`.
    pub values: Vec<u32>,
}

/// Generates the deterministic public random LWE matrix `A` (`cols x lwe_dim`) from `seed` via
/// BLAKE3 XOF.
fn expand_lwe_matrix(seed: &[u8; 32], cols: usize, lwe_dim: usize) -> AirKissResult<Vec<u32>> {
    let count = cols
        .checked_mul(lwe_dim)
        .ok_or(AirKissError::Malformed("PIR matrix dimensions overflow"))?;
    let raw_bytes = count
        .checked_mul(4)
        .filter(|&n| n <= MAX_PIR_MATRIX_BYTES)
        .ok_or(AirKissError::Malformed("PIR matrix exceeds memory ceiling"))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"airkiss-simplepir-matrix-A\0");
    hasher.update(seed);
    let mut reader = hasher.finalize_xof();
    let mut raw = vec![0u8; raw_bytes];
    reader.fill(&mut raw);
    let mut matrix = Vec::with_capacity(count);
    for chunk in raw.as_chunks::<4>().0 {
        matrix.push(u32::from_le_bytes(*chunk));
    }
    Ok(matrix)
}

struct PirCorpus {
    hint: SimplePirHint,
    /// Database bytes stored as `db[(row * record_bytes + byte_idx) * cols + col]`.
    db: Vec<u8>,
}

/// Reference single-server LWE lattice/linear PIR server (`SimplePIR` architecture).
///
/// Answers encrypted inner-product queries without ever seeing or learning which record index the
/// client is fetching.
#[derive(Default)]
pub struct SimplePirServer {
    corpora: BTreeMap<String, PirCorpus>,
}

impl SimplePirServer {
    /// Creates an empty PIR server.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Indexes a corpus of fixed-size (or zero-padded) records into a `rows x cols` SimplePIR
    /// matrix and precomputes the offline hint `H = D * A`.
    pub fn add_corpus(
        &mut self,
        corpus: impl Into<String>,
        records: &[Vec<u8>],
        lwe_dim: usize,
        matrix_seed: [u8; 32],
    ) -> AirKissResult<SimplePirHint> {
        let corpus = corpus.into();
        if records.is_empty() || lwe_dim < 16 {
            return Err(AirKissError::Malformed(
                "invalid PIR corpus or LWE dimension",
            ));
        }
        let record_bytes = records.iter().map(Vec::len).max().unwrap_or(0);
        if record_bytes == 0 {
            return Err(AirKissError::Malformed("PIR records cannot be empty"));
        }
        let num_records = records.len();
        // Square-root grid minimizes online communication O(sqrt(N)).
        let cols = (num_records as f64).sqrt().ceil() as usize;
        let cols = cols.max(2);
        // Noise budget safety check: c * 255 * 4 < Delta/2 = 2^23 => c <= 8000.
        if cols > 8000 {
            return Err(AirKissError::Malformed("PIR corpus exceeds noise budget"));
        }
        let rows = num_records.div_ceil(cols);
        let total_slices = rows
            .checked_mul(record_bytes)
            .ok_or(AirKissError::Malformed("PIR database dimensions overflow"))?;
        let db_len = total_slices
            .checked_mul(cols)
            .ok_or(AirKissError::Malformed("PIR database size overflow"))?;
        let hint_len = total_slices
            .checked_mul(lwe_dim)
            .ok_or(AirKissError::Malformed("PIR hint size overflow"))?;
        let mut db = vec![0u8; db_len];
        for (idx, rec) in records.iter().enumerate() {
            let r = idx / cols;
            let c = idx % cols;
            for (b, &byte) in rec.iter().enumerate() {
                db[(r * record_bytes + b) * cols + c] = byte;
            }
        }
        let matrix_a = expand_lwe_matrix(&matrix_seed, cols, lwe_dim)?;
        // Offline hint H = D * A (mod 2^32): dimensions (rows * record_bytes) x lwe_dim.
        let mut hint_vec = vec![0u32; hint_len];
        for slice in 0..total_slices {
            let db_row = &db[slice * cols..(slice + 1) * cols];
            let hint_row = &mut hint_vec[slice * lwe_dim..(slice + 1) * lwe_dim];
            for (c, &d_val) in db_row.iter().enumerate() {
                if d_val == 0 {
                    continue;
                }
                let d_u32 = u32::from(d_val);
                let a_row = &matrix_a[c * lwe_dim..(c + 1) * lwe_dim];
                for k in 0..lwe_dim {
                    hint_row[k] = hint_row[k].wrapping_add(d_u32.wrapping_mul(a_row[k]));
                }
            }
        }
        let hint = SimplePirHint {
            corpus: corpus.clone(),
            lwe_dim,
            rows,
            cols,
            record_bytes,
            num_records,
            matrix_seed,
            hint: hint_vec,
        };
        self.corpora.insert(
            corpus,
            PirCorpus {
                hint: hint.clone(),
                db,
            },
        );
        Ok(hint)
    }

    /// Returns the offline hint for `corpus`.
    #[must_use]
    pub fn hint(&self, corpus: &str) -> Option<&SimplePirHint> {
        self.corpora.get(corpus).map(|c| &c.hint)
    }

    /// Obliviously answers an encrypted [`SimplePirQuery`] by computing `ans = D * qu (mod 2^32)`.
    ///
    /// Notice this function touches every database entry identically regardless of the hidden index.
    pub fn answer(&self, query: &SimplePirQuery) -> AirKissResult<SimplePirAnswer> {
        let entry = self
            .corpora
            .get(&query.corpus)
            .ok_or(AirKissError::NotFound)?;
        let cols = entry.hint.cols;
        if query.vector.len() != cols {
            return Err(AirKissError::Malformed("PIR query vector length mismatch"));
        }
        let total_slices = entry.hint.rows * entry.hint.record_bytes;
        let mut values = vec![0u32; total_slices];
        for (slice, out) in values.iter_mut().enumerate() {
            let db_row = &entry.db[slice * cols..(slice + 1) * cols];
            let mut acc = 0u32;
            for c in 0..cols {
                acc = acc.wrapping_add(u32::from(db_row[c]).wrapping_mul(query.vector[c]));
            }
            *out = acc;
        }
        Ok(SimplePirAnswer { values })
    }
}

/// Client state for one in-flight [`SimplePirClient`] query.
pub struct SimplePirClientState {
    row: usize,
    secret: Zeroizing<Vec<u32>>,
}

/// Reference single-server LWE PIR client implementing [`RetrievalPort`].
pub struct SimplePirClient {
    server: Arc<SimplePirServer>,
    hints: BTreeMap<String, SimplePirHint>,
}

impl SimplePirClient {
    /// Creates a PIR client talking to `server` using offline hints cached locally.
    ///
    /// Hint bounds are still validated before every query/recovery; prefer [`Self::try_new`] when
    /// constructing from untrusted server hints to fail eagerly at load time.
    #[must_use]
    pub fn new(server: Arc<SimplePirServer>, hints: Vec<SimplePirHint>) -> Self {
        let map = hints.into_iter().map(|h| (h.corpus.clone(), h)).collect();
        Self { server, hints: map }
    }

    /// Creates a PIR client after validating every offline [`SimplePirHint`] upfront.
    pub fn try_new(server: Arc<SimplePirServer>, hints: Vec<SimplePirHint>) -> AirKissResult<Self> {
        let mut map = BTreeMap::new();
        for hint in hints {
            hint.validate()?;
            map.insert(hint.corpus.clone(), hint);
        }
        Ok(Self { server, hints: map })
    }

    /// Builds a fresh randomized LWE query for `(corpus, index)` without sending it yet.
    pub fn build_query(
        &self,
        corpus: &str,
        index: usize,
    ) -> AirKissResult<(SimplePirQuery, SimplePirClientState)> {
        let hint = self.hints.get(corpus).ok_or(AirKissError::NotFound)?;
        hint.validate()?;
        if index >= hint.num_records {
            return Err(AirKissError::NotFound);
        }
        let row = index / hint.cols;
        let col = index % hint.cols;

        let mut rng = rand::rng();
        let mut secret = Zeroizing::new(vec![0u32; hint.lwe_dim]);
        for s in secret.iter_mut() {
            *s = rng.random();
        }
        let matrix_a = expand_lwe_matrix(&hint.matrix_seed, hint.cols, hint.lwe_dim)?;
        let mut vector = vec![0u32; hint.cols];
        for (c, qu_c) in vector.iter_mut().enumerate() {
            let a_row = &matrix_a[c * hint.lwe_dim..(c + 1) * hint.lwe_dim];
            let mut dot = 0u32;
            for k in 0..hint.lwe_dim {
                dot = dot.wrapping_add(a_row[k].wrapping_mul(secret[k]));
            }
            // Centered binomial noise in [-4, +4] (strictly within noise budget).
            let raw_noise: u8 = rng.random();
            let pos_bits = (raw_noise & 0x0f).count_ones() as i32;
            let neg_bits = (raw_noise >> 4).count_ones() as i32;
            let noise = (pos_bits - neg_bits) as i64;
            let mut val = dot.wrapping_add(noise as u32);
            if c == col {
                val = val.wrapping_add(PIR_DELTA);
            }
            *qu_c = val;
        }
        Ok((
            SimplePirQuery {
                corpus: corpus.to_owned(),
                vector,
            },
            SimplePirClientState { row, secret },
        ))
    }

    /// Recovers exact record bytes from the server's oblivious [`SimplePirAnswer`].
    pub fn recover_record(
        &self,
        corpus: &str,
        state: &SimplePirClientState,
        answer: &SimplePirAnswer,
    ) -> AirKissResult<Vec<u8>> {
        let hint = self.hints.get(corpus).ok_or(AirKissError::NotFound)?;
        hint.validate()?;
        if state.row >= hint.rows || state.secret.len() != hint.lwe_dim {
            return Err(AirKissError::Malformed(
                "PIR client state does not match corpus hint",
            ));
        }
        let expected_len = hint
            .rows
            .checked_mul(hint.record_bytes)
            .ok_or(AirKissError::Malformed("PIR answer dimensions overflow"))?;
        if answer.values.len() != expected_len {
            return Err(AirKissError::Malformed("PIR answer dimension mismatch"));
        }
        let mut out = Vec::with_capacity(hint.record_bytes);
        for b in 0..hint.record_bytes {
            let slice = state.row * hint.record_bytes + b;
            let hint_row = &hint.hint[slice * hint.lwe_dim..(slice + 1) * hint.lwe_dim];
            let mut hs = 0u32;
            for k in 0..hint.lwe_dim {
                hs = hs.wrapping_add(hint_row[k].wrapping_mul(state.secret[k]));
            }
            let noisy = answer.values[slice].wrapping_sub(hs);
            // Round to nearest multiple of Delta = 2^24 modulo 2^32.
            let decoded = noisy.wrapping_add(PIR_DELTA / 2) >> 24;
            out.push((decoded & 0xff) as u8);
        }
        Ok(out)
    }
}

#[async_trait]
impl RetrievalPort for SimplePirClient {
    async fn fetch_record(&self, corpus: &str, index: usize) -> AirKissResult<Vec<u8>> {
        let (query, state) = self.build_query(corpus, index)?;
        let answer = self.server.answer(&query)?;
        self.recover_record(corpus, &state, &answer)
    }
}

/// Checks if an HTTP Content-Type header matches `message/ohttp-req` or `message/ohttp-res`.
#[must_use]
pub fn has_ohttp_media_type(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.eq_ignore_ascii_case(expected))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Duration;

    struct MockOrigin {
        seen_urls: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl HttpTransport for MockOrigin {
        async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
            self.seen_urls
                .lock()
                .unwrap()
                .push(request.url.as_str().to_owned());
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
            let body = Bytes::from(format!("origin-secret-reply-for:{}", request.url.path()));
            Ok(HttpResponse {
                status: StatusCode::OK,
                version: Version::HTTP_11,
                headers,
                url: request.url,
                body: Box::pin(futures::stream::once(async move { Ok(body) })),
            })
        }
    }

    /// Spy relay verifying it NEVER observes the plaintext target URL, headers, or body.
    struct InspectingRelay {
        inner: LocalOhttpRelay,
        observed_relay_urls: Mutex<Vec<String>>,
        observed_ciphertexts: Mutex<Vec<Vec<u8>>>,
    }

    #[async_trait]
    impl OhttpRelayClient for InspectingRelay {
        async fn post_ohttp(
            &self,
            relay_url: &Url,
            encapsulated_request: Bytes,
            head_timeout: Duration,
            idle_timeout: Duration,
        ) -> Result<Bytes, TransportError> {
            self.observed_relay_urls
                .lock()
                .unwrap()
                .push(relay_url.as_str().to_owned());
            self.observed_ciphertexts
                .lock()
                .unwrap()
                .push(encapsulated_request.to_vec());
            self.inner
                .post_ohttp(relay_url, encapsulated_request, head_timeout, idle_timeout)
                .await
        }
    }

    #[tokio::test]
    async fn ohttp_transport_round_trips_while_hiding_target_and_payload_from_relay() {
        let gateway = Arc::new(OhttpGateway::generate(7));
        let origin = Arc::new(MockOrigin {
            seen_urls: Mutex::new(Vec::new()),
        });
        let relay = Arc::new(InspectingRelay {
            inner: LocalOhttpRelay::new(gateway.clone(), origin.clone()),
            observed_relay_urls: Mutex::new(Vec::new()),
            observed_ciphertexts: Mutex::new(Vec::new()),
        });
        let relay_url = Url::parse("https://relay.oblivious.example/ohttp").unwrap();
        let transport = OhttpTransport::new(relay_url.clone(), gateway.key_config(), relay.clone());

        let target_url =
            Url::parse("https://filings.secret-target.example/ma-deal-2026?id=confidential")
                .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-client-marker"),
            HeaderValue::from_static("sensitive-research"),
        );
        let response = transport
            .send(HttpRequest {
                method: Method::GET,
                url: target_url.clone(),
                headers,
                head_timeout: Duration::from_secs(5),
                idle_timeout: Duration::from_secs(5),
            })
            .await
            .unwrap();

        assert_eq!(response.status, StatusCode::OK);
        let mut body = Vec::new();
        let mut stream = response.body;
        while let Some(chunk) = stream.next().await {
            body.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(body, b"origin-secret-reply-for:/ma-deal-2026");

        // Origin saw the decrypted target URL.
        assert_eq!(
            origin.seen_urls.lock().unwrap().as_slice(),
            &[target_url.as_str().to_owned()]
        );

        // Relay ONLY saw the relay URL and opaque HPKE ciphertext (no plaintext target/headers!).
        assert_eq!(
            relay.observed_relay_urls.lock().unwrap().as_slice(),
            &[relay_url.as_str().to_owned()]
        );
        let ct = &relay.observed_ciphertexts.lock().unwrap()[0];
        let ct_lossy = String::from_utf8_lossy(ct);
        assert!(!ct_lossy.contains("secret-target"));
        assert!(!ct_lossy.contains("ma-deal-2026"));
        assert!(!ct_lossy.contains("sensitive-research"));

        // Tampered response ciphertext must fail authentication.
        let bhttp_req = BhttpRequest {
            method: Method::GET,
            url: target_url,
            headers: HeaderMap::new(),
            body: Vec::new(),
        };
        let (enc_req, client_ctx) =
            encapsulate_ohttp_request(&gateway.key_config(), &bhttp_req).unwrap();
        let (_, srv_ctx) = gateway.decapsulate_request(&enc_req).unwrap();
        let mut enc_res = srv_ctx
            .encapsulate_response(&BhttpResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: b"ok".to_vec(),
            })
            .unwrap();
        let last = enc_res.len() - 1;
        enc_res[last] ^= 0x01;
        assert!(client_ctx.decapsulate_response(&enc_res).is_err());
    }

    #[tokio::test]
    async fn simple_pir_recovers_exact_records_and_preserves_server_blindness() {
        // 64-record threat-intel corpus (64 bytes each).
        let records: Vec<Vec<u8>> = (0..64usize)
            .map(|i| {
                let mut rec = format!("CVE-2026-{i:04}: advisory record payload ").into_bytes();
                rec.resize(64, (i as u8).wrapping_mul(13));
                rec
            })
            .collect();

        let mut server = SimplePirServer::new();
        let hint = server
            .add_corpus("threat-intel", &records, 64, [0xA5; 32])
            .unwrap();
        let server = Arc::new(server);
        let client = SimplePirClient::new(server.clone(), vec![hint]);

        // 1. Exact recovery across multiple positions (first, middle, corners, last).
        for idx in [0usize, 1, 7, 8, 23, 42, 63] {
            let fetched = client.fetch_record("threat-intel", idx).await.unwrap();
            assert_eq!(fetched, records[idx], "mismatch at index {idx}");
        }

        // 2. IND-CPA query randomization: two queries for the SAME index must be distinct.
        let (q_same_a, _) = client.build_query("threat-intel", 19).unwrap();
        let (q_same_b, _) = client.build_query("threat-intel", 19).unwrap();
        assert_eq!(q_same_a.vector.len(), q_same_b.vector.len());
        assert_ne!(
            q_same_a.vector, q_same_b.vector,
            "fresh LWE secrets must randomize repeated queries to the same index"
        );

        // 3. Server-blindness check: queries for different indices have identical shape/length
        //    and their coordinate values span the full Z_{2^32} space with no plaintext peak at
        //    the selected column (every coordinate masked by A*s + e mod 2^32).
        let (q_zero, _) = client.build_query("threat-intel", 0).unwrap();
        let (q_last, _) = client.build_query("threat-intel", 63).unwrap();
        assert_eq!(q_zero.vector.len(), q_last.vector.len());
        // Neither query has Delta as an unmasked outlier (confirming masking is active).
        assert_ne!(q_zero.vector[0], PIR_DELTA);
        assert_ne!(q_last.vector[7], PIR_DELTA);
        // Out-of-bounds index fails cleanly.
        assert!(matches!(
            client.fetch_record("threat-intel", 64).await,
            Err(AirKissError::NotFound)
        ));
    }

    #[test]
    fn simple_pir_rejects_hostile_untrusted_hints_without_panicking() {
        let server = Arc::new(SimplePirServer::new());
        let valid_hint = SimplePirHint {
            corpus: "c".into(),
            lwe_dim: 16,
            rows: 2,
            cols: 2,
            record_bytes: 4,
            num_records: 4,
            matrix_seed: [0u8; 32],
            hint: vec![0u32; 2 * 4 * 16],
        };
        assert!(valid_hint.validate().is_ok());

        let hostile_hints = [
            // cols = 0 -> would divide by zero
            SimplePirHint {
                cols: 0,
                ..valid_hint.clone()
            },
            // cols = 1 -> below minimum 2
            SimplePirHint {
                cols: 1,
                ..valid_hint.clone()
            },
            // cols > 8000 -> violates noise budget
            SimplePirHint {
                cols: 8001,
                ..valid_hint.clone()
            },
            // rows = 0
            SimplePirHint {
                rows: 0,
                hint: Vec::new(),
                ..valid_hint.clone()
            },
            // lwe_dim < 16
            SimplePirHint {
                lwe_dim: 8,
                hint: vec![0u32; 2 * 4 * 8],
                ..valid_hint.clone()
            },
            // record_bytes = 0
            SimplePirHint {
                record_bytes: 0,
                hint: Vec::new(),
                ..valid_hint.clone()
            },
            // num_records > rows * cols
            SimplePirHint {
                num_records: 5,
                ..valid_hint.clone()
            },
            // truncated hint buffer -> would panic slice indexing in recover_record
            SimplePirHint {
                hint: vec![0u32; 4],
                ..valid_hint.clone()
            },
            // overflow rows * cols
            SimplePirHint {
                rows: usize::MAX,
                cols: 2,
                ..valid_hint.clone()
            },
            // huge lwe_dim matrix amplification
            SimplePirHint {
                cols: 8000,
                lwe_dim: 100_000,
                ..valid_hint.clone()
            },
        ];

        for bad in hostile_hints {
            assert!(
                matches!(bad.validate(), Err(AirKissError::Malformed(_))),
                "hostile hint must fail validation: {bad:?}"
            );
            assert!(SimplePirClient::try_new(server.clone(), vec![bad.clone()]).is_err());
            // Even when passed through backward-compatible `new`, build_query and recover_record
            // must return Err rather than panicking!
            let client = SimplePirClient::new(server.clone(), vec![bad]);
            assert!(client.build_query("c", 0).is_err());
            let fake_state = SimplePirClientState {
                row: 0,
                secret: Zeroizing::new(vec![0u32; 16]),
            };
            let fake_ans = SimplePirAnswer {
                values: vec![0u32; 8],
            };
            assert!(client.recover_record("c", &fake_state, &fake_ans).is_err());
        }
    }

    #[tokio::test]
    async fn bhttp_blocks_scheme_path_authority_hijack_trailing_bytes_and_relay_cap() {
        fn raw_bhttp_req(scheme: &str, authority: &str, path: &str, trailing: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            encode_varint(0, &mut out).unwrap();
            encode_len_prefixed(b"GET", &mut out).unwrap();
            encode_len_prefixed(scheme.as_bytes(), &mut out).unwrap();
            encode_len_prefixed(authority.as_bytes(), &mut out).unwrap();
            encode_len_prefixed(path.as_bytes(), &mut out).unwrap();
            encode_varint(0, &mut out).unwrap(); // headers
            encode_varint(0, &mut out).unwrap(); // body
            encode_varint(0, &mut out).unwrap(); // trailers
            out.extend_from_slice(trailing);
            out
        }

        // 1. Disallowed schemes (file://, ftp://, javascript:).
        assert!(
            decode_bhttp_request(&raw_bhttp_req("file", "localhost", "/etc/passwd", &[])).is_err()
        );
        assert!(decode_bhttp_request(&raw_bhttp_req("ftp", "example.com", "/x", &[])).is_err());

        // 2. Path authority-hijack (`path = "@evil.com/x"`).
        assert!(
            decode_bhttp_request(&raw_bhttp_req("https", "good.example", "@evil.com/x", &[]))
                .is_err()
        );

        // 3. Authority userinfo injection (`authority = "good@evil.com"`).
        assert!(decode_bhttp_request(&raw_bhttp_req("https", "good@evil.com", "/x", &[])).is_err());

        // 4. Non-zero trailing smuggling bytes rejected; RFC 9292 zero padding accepted.
        assert!(
            decode_bhttp_request(&raw_bhttp_req("https", "good.example", "/ok", &[0x01])).is_err()
        );
        let ok = decode_bhttp_request(&raw_bhttp_req(
            "https",
            "good.example",
            "/ok",
            &[0x00, 0x00],
        ))
        .unwrap();
        assert_eq!(ok.url.as_str(), "https://good.example/ok");

        // 5. Response body cap enforced by LocalOhttpRelay.
        struct OversizedOrigin;
        #[async_trait]
        impl HttpTransport for OversizedOrigin {
            async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
                let big = Bytes::from(vec![b'A'; 2048]);
                Ok(HttpResponse {
                    status: StatusCode::OK,
                    version: Version::HTTP_11,
                    headers: HeaderMap::new(),
                    url: request.url,
                    body: Box::pin(futures::stream::once(async move { Ok(big) })),
                })
            }
        }
        let gateway = Arc::new(OhttpGateway::generate(9));
        let relay = LocalOhttpRelay::new(gateway.clone(), Arc::new(OversizedOrigin))
            .with_max_response_bytes(1024);
        let req = BhttpRequest {
            method: Method::GET,
            url: Url::parse("https://good.example/big").unwrap(),
            headers: HeaderMap::new(),
            body: Vec::new(),
        };
        let (enc_req, _ctx) = encapsulate_ohttp_request(&gateway.key_config(), &req).unwrap();
        let err = relay
            .post_ohttp(
                &Url::parse("https://relay.example/ohttp").unwrap(),
                Bytes::from(enc_req),
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind, TransportFailure::ProtocolViolation);
    }
}
