//! DSSE (Dead Simple Signing Envelope) v1 with Ed25519 and Sigstore-style attestation verification.
//!
//! Implements standard DSSE Pre-Authentication Encoding (PAE) over Ed25519 (`verify_strict`),
//! shared by `ZEUSAB2` streaming bundles (`zeus-artifact`) and Sigstore / in-toto model weight
//! attestation verification producing [`zeus_types::VerificationBasis::SigstoreAttested`].

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use zeus_types::{Hex256, VerificationBasis};

use crate::error::{VerifyError, VerifyResult};

/// A single signature entry inside a [`DsseEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
    /// Key identifier (lowercase hex BLAKE3 of the 32-byte Ed25519 public key by default).
    pub keyid: String,
    /// Standard base64-encoded 64-byte Ed25519 signature over the DSSE PAE bytes.
    pub sig: String,
}

/// A DSSE v1 envelope (<https://github.com/secure-systems-lab/dsse>).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseEnvelope {
    /// MIME-style media type of the decoded payload.
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    /// Standard base64-encoded payload bytes.
    pub payload: String,
    /// One or more detached signatures over [`pae`].
    pub signatures: Vec<DsseSignature>,
}

/// A pinned trusted Ed25519 public key for DSSE / Sigstore verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedEd25519Key {
    /// Logical key id (matching `DsseSignature::keyid`, or empty to match any keyid).
    pub key_id: String,
    /// Ed25519 public key bytes.
    pub verifying_key: VerifyingKey,
}

impl TrustedEd25519Key {
    /// Constructs a trusted key whose `key_id` is the lowercase BLAKE3 hex digest of the public key.
    #[must_use]
    pub fn from_verifying_key(verifying_key: VerifyingKey) -> Self {
        let key_id =
            Hex256::from_bytes(*blake3::hash(verifying_key.as_bytes()).as_bytes()).to_string();
        Self {
            key_id,
            verifying_key,
        }
    }

    /// Constructs a trusted key with an explicit `key_id`.
    #[must_use]
    pub fn with_id(key_id: impl Into<String>, verifying_key: VerifyingKey) -> Self {
        Self {
            key_id: key_id.into(),
            verifying_key,
        }
    }

    /// Parses a 32-byte Ed25519 public key into a trusted key.
    pub fn from_bytes(bytes: &[u8; 32]) -> VerifyResult<Self> {
        let vk = VerifyingKey::from_bytes(bytes)
            .map_err(|_| VerifyError::Invalid("invalid Ed25519 public key"))?;
        Ok(Self::from_verifying_key(vk))
    }
}

/// Decoded, cryptographically verified DSSE payload and signer identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDsse {
    /// Verified payload media type.
    pub payload_type: String,
    /// Decoded payload bytes.
    pub payload: Vec<u8>,
    /// Key id of the pinned key that verified the envelope.
    pub matched_key_id: String,
}

/// Computes the DSSE v1 Pre-Authentication Encoding (PAE):
/// `DSSEv1 <len(payloadType)> <payloadType> <len(payload)> <payload>`.
#[must_use]
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let prefix = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(prefix.len() + payload.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Computes the default deterministic key id (lowercase BLAKE3 hex of the 32-byte public key).
#[must_use]
pub fn key_id_for(verifying_key: &VerifyingKey) -> String {
    Hex256::from_bytes(*blake3::hash(verifying_key.as_bytes()).as_bytes()).to_string()
}

/// Signs `payload` under `payload_type` into a [`DsseEnvelope`] with an Ed25519 [`SigningKey`].
#[must_use]
pub fn sign_ed25519(
    payload_type: impl Into<String>,
    payload: &[u8],
    signing_key: &SigningKey,
) -> DsseEnvelope {
    let payload_type = payload_type.into();
    let msg = pae(&payload_type, payload);
    let sig = signing_key.sign(&msg);
    DsseEnvelope {
        payload_type,
        payload: BASE64_STANDARD.encode(payload),
        signatures: vec![DsseSignature {
            keyid: key_id_for(&signing_key.verifying_key()),
            sig: BASE64_STANDARD.encode(sig.to_bytes()),
        }],
    }
}

/// Verifies a [`DsseEnvelope`] fail-closed against `trusted_keys`.
///
/// Rejects empty key sets, missing signatures, mismatched `expected_payload_type`, malformed
/// base64, and non-strict / invalid Ed25519 signatures.
pub fn verify_ed25519(
    envelope: &DsseEnvelope,
    expected_payload_type: Option<&str>,
    trusted_keys: &[TrustedEd25519Key],
) -> VerifyResult<VerifiedDsse> {
    if trusted_keys.is_empty() {
        return Err(VerifyError::Invalid(
            "no trusted Ed25519 keys configured for DSSE verification",
        ));
    }
    if envelope.signatures.is_empty() {
        return Err(VerifyError::Invalid("DSSE envelope has no signatures"));
    }
    if let Some(expected) = expected_payload_type
        && envelope.payload_type != expected
    {
        return Err(VerifyError::Invalid("DSSE payloadType mismatch"));
    }
    let payload = BASE64_STANDARD
        .decode(&envelope.payload)
        .map_err(|_| VerifyError::Invalid("DSSE payload is not valid base64"))?;
    let msg = pae(&envelope.payload_type, &payload);
    for entry in &envelope.signatures {
        let Ok(sig_bytes) = BASE64_STANDARD.decode(&entry.sig) else {
            continue;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
            continue;
        };
        let sig = Signature::from_bytes(&sig_arr);
        for trusted in trusted_keys {
            if !entry.keyid.is_empty()
                && !trusted.key_id.is_empty()
                && entry.keyid != trusted.key_id
            {
                continue;
            }
            if trusted.verifying_key.verify_strict(&msg, &sig).is_ok() {
                return Ok(VerifiedDsse {
                    payload_type: envelope.payload_type.clone(),
                    payload,
                    matched_key_id: trusted.key_id.clone(),
                });
            }
        }
    }
    Err(VerifyError::Invalid(
        "DSSE signature did not verify against any pinned trusted key",
    ))
}

/// In-toto v1 statement payload type used by Sigstore / Model Transparency attestations.
pub const IN_TOTO_STATEMENT_MEDIA_TYPE: &str = "application/vnd.in-toto+json";
/// In-toto Statement v1 `_type` URI.
pub const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";

/// One subject entry in an in-toto attestation statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InTotoSubject {
    /// Logical artifact or weight shard name.
    pub name: String,
    /// Map of hash algorithm (`sha256`, `blake3`, ...) to lowercase hex digest.
    pub digest: BTreeMap<String, String>,
}

/// Minimal in-toto v1 statement verified inside a Sigstore-style DSSE bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InTotoStatement {
    /// Statement schema URI (`https://in-toto.io/Statement/v1`).
    #[serde(rename = "_type")]
    pub statement_type: String,
    /// Subjects covered by this attestation.
    pub subject: Vec<InTotoSubject>,
    /// Predicate type URI (for example SLSA provenance or model transparency).
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    /// Structured predicate metadata.
    #[serde(default)]
    pub predicate: Value,
}

/// A Sigstore-style attestation bundle wrapping a DSSE envelope and optional offline verification
/// metadata (for example air-gapped Rekor mirror log index).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigstoreBundle {
    /// Bundle media type (for example `application/vnd.dev.sigstore.bundle+json;version=0.3`).
    #[serde(rename = "mediaType")]
    pub media_type: String,
    /// Signed DSSE envelope carrying an [`InTotoStatement`].
    #[serde(rename = "dsseEnvelope")]
    pub dsse_envelope: DsseEnvelope,
    /// Optional offline transparency-log entry id or checkpoint reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tlog_entry_id: Option<String>,
}

/// Outcome of verifying a [`SigstoreBundle`] against an artifact's computed digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationResult {
    /// Always [`VerificationBasis::SigstoreAttested`] on verified bundles.
    pub basis: VerificationBasis,
    /// Trusted key id that signed the DSSE envelope.
    pub key_id: String,
    /// Matched subject name inside the in-toto statement.
    pub subject_name: String,
    /// In-toto predicate type URI.
    pub predicate_type: String,
}

/// Verifies a [`SigstoreBundle`] against pinned Ed25519 keys and the artifact's computed digests.
///
/// Requires:
/// 1. Valid DSSE PAE Ed25519 signature by one of `trusted_keys`.
/// 2. Valid in-toto v1 statement (`_type == https://in-toto.io/Statement/v1`).
/// 3. At least one subject matching `expected_sha256` (and matching `expected_blake3` whenever the
///    subject declares a `blake3` digest).
pub fn verify_sigstore_bundle(
    bundle: &SigstoreBundle,
    expected_sha256: Hex256,
    expected_blake3: Option<Hex256>,
    trusted_keys: &[TrustedEd25519Key],
) -> VerifyResult<AttestationResult> {
    if !bundle
        .media_type
        .starts_with("application/vnd.dev.sigstore.bundle")
    {
        return Err(VerifyError::Invalid(
            "unsupported Sigstore bundle mediaType",
        ));
    }
    let verified = verify_ed25519(
        &bundle.dsse_envelope,
        Some(IN_TOTO_STATEMENT_MEDIA_TYPE),
        trusted_keys,
    )?;
    let statement: InTotoStatement = serde_json::from_slice(&verified.payload)?;
    if statement.statement_type != IN_TOTO_STATEMENT_TYPE {
        return Err(VerifyError::Invalid("unsupported in-toto statement _type"));
    }
    if statement.subject.is_empty() {
        return Err(VerifyError::Invalid("in-toto statement has no subjects"));
    }
    let sha256_hex = expected_sha256.to_string();
    let blake3_hex = expected_blake3.map(|h| h.to_string());
    for subject in &statement.subject {
        let sha_matches = subject
            .digest
            .get("sha256")
            .is_some_and(|d| d.eq_ignore_ascii_case(&sha256_hex));
        if !sha_matches {
            continue;
        }
        if let (Some(declared_b3), Some(expected_b3)) =
            (subject.digest.get("blake3"), blake3_hex.as_deref())
            && !declared_b3.eq_ignore_ascii_case(expected_b3)
        {
            return Err(VerifyError::Invalid(
                "Sigstore attestation BLAKE3 digest mismatch",
            ));
        }
        return Ok(AttestationResult {
            basis: VerificationBasis::SigstoreAttested,
            key_id: verified.matched_key_id,
            subject_name: subject.name.clone(),
            predicate_type: statement.predicate_type,
        });
    }
    Err(VerifyError::Invalid(
        "Sigstore attestation subject digests do not match artifact",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hash_bytes;

    fn test_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn pae_matches_dsse_v1_specification() {
        assert_eq!(
            pae("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
        );
    }

    #[test]
    fn dsse_round_trip_and_tamper_rejection() {
        let sk = test_key(7);
        let other = test_key(9);
        let trusted = [TrustedEd25519Key::from_verifying_key(sk.verifying_key())];
        let env = sign_ed25519("application/vnd.zeus.test+json", br#"{"ok":true}"#, &sk);

        let verified =
            verify_ed25519(&env, Some("application/vnd.zeus.test+json"), &trusted).unwrap();
        assert_eq!(verified.payload, br#"{"ok":true}"#);

        // Wrong payloadType fails.
        assert!(verify_ed25519(&env, Some("application/other"), &trusted).is_err());

        // Untrusted key fails.
        let wrong_trusted = [TrustedEd25519Key::from_verifying_key(other.verifying_key())];
        assert!(verify_ed25519(&env, None, &wrong_trusted).is_err());

        // Empty trusted key list fails closed.
        assert!(verify_ed25519(&env, None, &[]).is_err());

        // Tampered payload fails.
        let mut tampered = env;
        tampered.payload = BASE64_STANDARD.encode(br#"{"ok":false}"#);
        assert!(verify_ed25519(&tampered, None, &trusted).is_err());
    }

    #[test]
    fn sigstore_bundle_verifies_and_yields_sigstore_attested_basis() {
        let sk = test_key(42);
        let trusted = [TrustedEd25519Key::from_verifying_key(sk.verifying_key())];
        let digests = hash_bytes(b"verified model shard weights");

        let mut digest_map = BTreeMap::new();
        digest_map.insert("sha256".into(), digests.sha256.to_string());
        digest_map.insert("blake3".into(), digests.blake3.to_string());
        let statement = InTotoStatement {
            statement_type: IN_TOTO_STATEMENT_TYPE.into(),
            subject: vec![InTotoSubject {
                name: "model-00001-of-00004.safetensors".into(),
                digest: digest_map,
            }],
            predicate_type: "https://slsa.dev/provenance/v1".into(),
            predicate: serde_json::json!({"buildType": "https://zeus.invalid/model-build/v1"}),
        };
        let payload = serde_json::to_vec(&statement).unwrap();
        let bundle = SigstoreBundle {
            media_type: "application/vnd.dev.sigstore.bundle+json;version=0.3".into(),
            dsse_envelope: sign_ed25519(IN_TOTO_STATEMENT_MEDIA_TYPE, &payload, &sk),
            tlog_entry_id: Some("rekor-offline:1042".into()),
        };

        let res = verify_sigstore_bundle(&bundle, digests.sha256, Some(digests.blake3), &trusted)
            .unwrap();
        assert_eq!(res.basis, VerificationBasis::SigstoreAttested);
        assert_eq!(res.subject_name, "model-00001-of-00004.safetensors");

        // Digest mismatch must fail.
        let other = hash_bytes(b"tampered weights");
        assert!(
            verify_sigstore_bundle(&bundle, other.sha256, Some(other.blake3), &trusted).is_err()
        );
    }
}
