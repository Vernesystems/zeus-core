//! Generalized resource addressing across HTTP, OCI, `AIRKISS/1`, and PIR transports.
//!
//! [`HttpUrl`] remains strict (`http` / `https` only) for web jobs and normative wire schemas.
//! [`ResourceUri`] extends addressing cleanly to non-HTTP enterprise transports without synthetic
//! `sources.zeus.invalid` placeholders.
//!
//! Like [`HttpUrl`], every variant prints a redacted form in `Display` and `Debug`; raw text
//! requires an explicit `expose()` call.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};
use url::Url;

use crate::error::TypesError;
use crate::limits::MAX_URL_BYTES;
use crate::origin::HttpUrl;
use crate::redact::{RedactMode, redact_url};
use crate::units::Hex256;

fn check_uri_chars(text: &str) -> Result<(), TypesError> {
    if text.len() > MAX_URL_BYTES {
        return Err(TypesError::InvalidUrl {
            reason: "longer than 8192 bytes",
        });
    }
    if text.is_empty() || text.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(TypesError::InvalidUrl {
            reason: "contains control characters or spaces",
        });
    }
    Ok(())
}

fn redact_non_http(raw: &str, mode: RedactMode) -> String {
    if let Ok(parsed) = Url::parse(raw) {
        let mut out = format!("{}://", parsed.scheme());
        if let Some(host) = parsed.host_str() {
            out.push_str(host);
            if let Some(port) = parsed.port() {
                out.push(':');
                out.push_str(&port.to_string());
            }
        }
        out.push_str(parsed.path());
        if parsed.query().is_some() && mode == RedactMode::Log {
            out.push_str("?\u{2026}");
        }
        return out;
    }
    redact_url(raw, mode).url
}

/// An OCI / ORAS artifact reference: `oci://<registry[:port]>/<repository>[:<tag>|@sha256:<hex>]`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct OciRef {
    raw: String,
    host: String,
    registry: String,
    repository: String,
    tag: Option<String>,
    digest: Option<Hex256>,
}

impl OciRef {
    /// Parses and validates an `oci://` reference.
    pub fn parse(text: &str) -> Result<Self, TypesError> {
        check_uri_chars(text)?;
        if let Some((_, after_scheme)) = text.split_once("://")
            && let Some((_, raw_path)) = after_scheme.split_once('/')
            && raw_path
                .split(['?', '#'])
                .next()
                .unwrap_or("")
                .split(['/', '\\'])
                .any(|seg| seg == "." || seg == "..")
        {
            return Err(TypesError::InvalidUrl {
                reason: "OCI reference contains dot-segment path traversal",
            });
        }
        let parsed = Url::parse(text).map_err(|_| TypesError::InvalidUrl {
            reason: "not a valid OCI URI",
        })?;
        if parsed.scheme() != "oci" {
            return Err(TypesError::SchemeNotAllowed);
        }
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(TypesError::InvalidUrl {
                reason: "OCI reference must not contain userinfo, query, or fragment",
            });
        }
        let host = parsed
            .host_str()
            .ok_or(TypesError::InvalidUrl { reason: "no host" })?;
        let registry = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        let path = parsed.path().trim_start_matches('/');
        if path.is_empty() {
            return Err(TypesError::InvalidUrl {
                reason: "OCI reference missing repository",
            });
        }
        let (repo, tag, digest) = if let Some((repo, rest)) = path.split_once('@') {
            let hex = rest.strip_prefix("sha256:").ok_or(TypesError::InvalidUrl {
                reason: "OCI digest must use sha256",
            })?;
            let digest: Hex256 = hex.parse().map_err(|_| TypesError::InvalidUrl {
                reason: "OCI sha256 digest is malformed",
            })?;
            (repo, None, Some(digest))
        } else if let Some((repo, tag)) = path.rsplit_once(':') {
            if tag.is_empty()
                || tag.len() > 128
                || !tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(TypesError::InvalidUrl {
                    reason: "invalid OCI tag",
                });
            }
            (repo, Some(tag.to_owned()), None)
        } else {
            (path, None, None)
        };
        if repo.is_empty()
            || repo.split('/').any(|seg| {
                seg.is_empty()
                    || seg == "."
                    || seg == ".."
                    || !seg.bytes().all(|b| {
                        b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || matches!(b, b'.' | b'_' | b'-')
                    })
            })
        {
            return Err(TypesError::InvalidUrl {
                reason: "invalid OCI repository path",
            });
        }
        let normalized = match (&tag, &digest) {
            (_, Some(d)) => format!("oci://{registry}/{repo}@sha256:{d}"),
            (Some(t), None) => format!("oci://{registry}/{repo}:{t}"),
            (None, None) => format!("oci://{registry}/{repo}"),
        };
        Ok(Self {
            raw: normalized,
            host: host.to_owned(),
            registry,
            repository: repo.to_owned(),
            tag,
            digest,
        })
    }

    /// Registry host component without port (IPv6 literals retain brackets, e.g. `[::1]`).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Registry authority (`host` or `host:port`).
    #[must_use]
    pub fn registry(&self) -> &str {
        &self.registry
    }

    /// Repository path without leading slash, tag, or digest.
    #[must_use]
    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// Optional tag (for example `fp8`).
    #[must_use]
    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    /// Optional pinned SHA-256 manifest digest.
    #[must_use]
    pub const fn digest(&self) -> Option<Hex256> {
        self.digest
    }

    /// Canonical `oci://` URI text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl fmt::Display for OciRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl fmt::Debug for OciRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OciRef({})", self.raw)
    }
}

impl FromStr for OciRef {
    type Err = TypesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for OciRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for OciRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::parse(&s).map_err(|e| de::Error::custom(e.to_string()))
    }
}

impl JsonSchema for OciRef {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        "OciRef".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "minLength": 8,
            "maxLength": 8192,
            "pattern": "^oci://",
            "description": "OCI/ORAS artifact reference (oci://<registry>/<repo>[:tag|@sha256:hex])."
        })
    }
}

/// Security profile selector carried in an `AIRKISS/1` URI scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AirKissProfile {
    /// Generic `airkiss://` URI (profile resolved by channel configuration).
    Generic,
    /// Profile 0: `airkiss+rx://` unidirectional receive-only optical diode.
    Rx,
    /// Profile 1: `airkiss+lock://` dual-diode schema-locked airlock.
    Lock,
    /// Profile 2a: `airkiss+ohttp://` oblivious HTTP relay/gateway.
    Ohttp,
    /// Profile 2b: `airkiss+pir://` oblivious private information retrieval.
    Pir,
    /// Profile 3: `airkiss+fabric://` closed-intranet cluster distribution fabric.
    Fabric,
}

impl AirKissProfile {
    /// Wire scheme prefix without `://`.
    #[must_use]
    pub const fn scheme(self) -> &'static str {
        match self {
            Self::Generic => "airkiss",
            Self::Rx => "airkiss+rx",
            Self::Lock => "airkiss+lock",
            Self::Ohttp => "airkiss+ohttp",
            Self::Pir => "airkiss+pir",
            Self::Fabric => "airkiss+fabric",
        }
    }
}

/// An `AIRKISS/1` endpoint or channel URI (`airkiss[+rx|+lock|+ohttp|+pir|+fabric]://...`).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AirKissUri {
    raw: String,
    profile: AirKissProfile,
    host: String,
    authority: String,
    path: String,
}

impl AirKissUri {
    /// Parses and validates an `AIRKISS/1` URI.
    pub fn parse(text: &str) -> Result<Self, TypesError> {
        check_uri_chars(text)?;
        let parsed = Url::parse(text).map_err(|_| TypesError::InvalidUrl {
            reason: "not a valid AIRKISS URI",
        })?;
        let profile = match parsed.scheme() {
            "airkiss" => AirKissProfile::Generic,
            "airkiss+rx" => AirKissProfile::Rx,
            "airkiss+lock" => AirKissProfile::Lock,
            "airkiss+ohttp" => AirKissProfile::Ohttp,
            "airkiss+pir" => AirKissProfile::Pir,
            "airkiss+fabric" => AirKissProfile::Fabric,
            _ => return Err(TypesError::SchemeNotAllowed),
        };
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(TypesError::InvalidUrl {
                reason: "AIRKISS URI must not contain userinfo",
            });
        }
        let host = parsed
            .host_str()
            .ok_or(TypesError::InvalidUrl { reason: "no host" })?;
        let authority = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        let path = parsed.path().to_owned();
        let raw = parsed.as_str().to_owned();
        Ok(Self {
            raw,
            profile,
            host: host.to_owned(),
            authority,
            path,
        })
    }

    /// The `AIRKISS/1` profile implied by the scheme.
    #[must_use]
    pub const fn profile(&self) -> AirKissProfile {
        self.profile
    }

    /// Host component without port (IPv6 literals retain brackets, e.g. `[::1]`).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Host (and optional `:port`) authority component.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// Channel or topic path component.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Raw URI text. Call sites are an audit point because queries may contain parameters.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.raw
    }

    /// Redacted form safe for logs and events.
    #[must_use]
    pub fn redact(&self, mode: RedactMode) -> String {
        redact_non_http(&self.raw, mode)
    }
}

impl fmt::Display for AirKissUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redact(RedactMode::Log))
    }
}

impl fmt::Debug for AirKissUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AirKissUri({})", self.redact(RedactMode::Log))
    }
}

impl FromStr for AirKissUri {
    type Err = TypesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for AirKissUri {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for AirKissUri {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::parse(&s).map_err(|e| de::Error::custom(e.to_string()))
    }
}

impl JsonSchema for AirKissUri {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        "AirKissUri".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "minLength": 11,
            "maxLength": 8192,
            "pattern": "^airkiss(\\+(rx|lock|ohttp|pir|fabric))?://",
            "description": "AIRKISS/1 protocol URI."
        })
    }
}

/// A Private Information Retrieval target reference: `pir://<server[:port]>/<corpus>[/<record_index>]`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PirQueryRef {
    raw: String,
    host: String,
    authority: String,
    corpus: String,
    record_index: Option<u64>,
}

impl PirQueryRef {
    /// Parses and validates a `pir://` query reference.
    pub fn parse(text: &str) -> Result<Self, TypesError> {
        check_uri_chars(text)?;
        if let Some((_, after_scheme)) = text.split_once("://")
            && let Some((_, raw_path)) = after_scheme.split_once('/')
            && raw_path
                .split(['?', '#'])
                .next()
                .unwrap_or("")
                .split(['/', '\\'])
                .any(|seg| seg == "." || seg == "..")
        {
            return Err(TypesError::InvalidUrl {
                reason: "PIR URI contains dot-segment path traversal",
            });
        }
        let parsed = Url::parse(text).map_err(|_| TypesError::InvalidUrl {
            reason: "not a valid PIR URI",
        })?;
        if parsed.scheme() != "pir" {
            return Err(TypesError::SchemeNotAllowed);
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(TypesError::InvalidUrl {
                reason: "PIR URI must not contain userinfo",
            });
        }
        let host = parsed
            .host_str()
            .ok_or(TypesError::InvalidUrl { reason: "no host" })?;
        let authority = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        let path = parsed.path().trim_start_matches('/');
        if path.is_empty() {
            return Err(TypesError::InvalidUrl {
                reason: "PIR URI missing corpus path",
            });
        }
        let segments: Vec<&str> = path.split('/').collect();
        if segments
            .iter()
            .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
        {
            return Err(TypesError::InvalidUrl {
                reason: "PIR URI contains invalid path segment",
            });
        }
        let (corpus, record_index) = if segments.len() >= 2
            && let Ok(idx) = segments[segments.len() - 1].parse::<u64>()
        {
            (segments[..segments.len() - 1].join("/"), Some(idx))
        } else {
            (segments.join("/"), None)
        };
        Ok(Self {
            raw: parsed.as_str().to_owned(),
            host: host.to_owned(),
            authority,
            corpus,
            record_index,
        })
    }

    /// PIR server host component without port (IPv6 literals retain brackets, e.g. `[::1]`).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// PIR server authority (`host` or `host:port`).
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// Corpus identifier within the PIR server.
    #[must_use]
    pub fn corpus(&self) -> &str {
        &self.corpus
    }

    /// Optional numeric index into the PIR corpus.
    #[must_use]
    pub const fn record_index(&self) -> Option<u64> {
        self.record_index
    }

    /// Raw URI text.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.raw
    }

    /// Redacted form safe for logs and events.
    #[must_use]
    pub fn redact(&self, mode: RedactMode) -> String {
        redact_non_http(&self.raw, mode)
    }
}

impl fmt::Display for PirQueryRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redact(RedactMode::Log))
    }
}

impl fmt::Debug for PirQueryRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PirQueryRef({})", self.redact(RedactMode::Log))
    }
}

impl FromStr for PirQueryRef {
    type Err = TypesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for PirQueryRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for PirQueryRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::parse(&s).map_err(|e| de::Error::custom(e.to_string()))
    }
}

impl JsonSchema for PirQueryRef {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        "PirQueryRef".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "minLength": 8,
            "maxLength": 8192,
            "pattern": "^pir://",
            "description": "Private Information Retrieval corpus/index reference (pir://<host>/<corpus>[/<index>])."
        })
    }
}

/// Generalized target resource URI supporting HTTP(S), OCI/ORAS, `AIRKISS/1`, and PIR endpoints.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum ResourceUri {
    /// Standard web HTTP/HTTPS URL.
    Http(HttpUrl),
    /// OCI / ORAS artifact reference (`oci://`).
    Oci(OciRef),
    /// `AIRKISS/1` protocol endpoint (`airkiss[+rx|+lock|+ohttp|+pir|+fabric]://`).
    AirKiss(AirKissUri),
    /// Private Information Retrieval query reference (`pir://`).
    Pir(PirQueryRef),
}

impl ResourceUri {
    /// Parses any supported URI scheme into its typed variant.
    pub fn parse(text: &str) -> Result<Self, TypesError> {
        check_uri_chars(text)?;
        let scheme = text
            .split_once("://")
            .map(|(s, _)| s.to_ascii_lowercase())
            .ok_or(TypesError::InvalidUrl {
                reason: "missing URI scheme",
            })?;
        match scheme.as_str() {
            "http" | "https" => Ok(Self::Http(HttpUrl::parse(text)?)),
            "oci" => Ok(Self::Oci(OciRef::parse(text)?)),
            "airkiss" | "airkiss+rx" | "airkiss+lock" | "airkiss+ohttp" | "airkiss+pir"
            | "airkiss+fabric" => Ok(Self::AirKiss(AirKissUri::parse(text)?)),
            "pir" => Ok(Self::Pir(PirQueryRef::parse(text)?)),
            _ => Err(TypesError::SchemeNotAllowed),
        }
    }

    /// Lowercase scheme string (without `://`).
    #[must_use]
    pub fn scheme(&self) -> &str {
        match self {
            Self::Http(u) => u.url().scheme(),
            Self::Oci(_) => "oci",
            Self::AirKiss(u) => u.profile().scheme(),
            Self::Pir(_) => "pir",
        }
    }

    /// Raw URI text. Every call site is an audit point.
    #[must_use]
    pub fn expose(&self) -> &str {
        match self {
            Self::Http(u) => u.expose(),
            Self::Oci(u) => u.as_str(),
            Self::AirKiss(u) => u.expose(),
            Self::Pir(u) => u.expose(),
        }
    }

    /// Redacted string safe for logs and events.
    #[must_use]
    pub fn redact(&self, mode: RedactMode) -> String {
        match self {
            Self::Http(u) => u.redact(mode).as_str().to_owned(),
            Self::Oci(u) => u.as_str().to_owned(),
            Self::AirKiss(u) => u.redact(mode),
            Self::Pir(u) => u.redact(mode),
        }
    }

    /// Host component (without port) if present.
    ///
    /// Matches [`url::Url::host_str`] across all schemes (IPv6 literals retain brackets, e.g.
    /// `"[::1]"`).
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        match self {
            Self::Http(u) => u.url().host_str(),
            Self::Oci(u) => Some(u.host()),
            Self::AirKiss(u) => Some(u.host()),
            Self::Pir(u) => Some(u.host()),
        }
    }
}

impl From<HttpUrl> for ResourceUri {
    fn from(value: HttpUrl) -> Self {
        Self::Http(value)
    }
}

impl From<OciRef> for ResourceUri {
    fn from(value: OciRef) -> Self {
        Self::Oci(value)
    }
}

impl From<AirKissUri> for ResourceUri {
    fn from(value: AirKissUri) -> Self {
        Self::AirKiss(value)
    }
}

impl From<PirQueryRef> for ResourceUri {
    fn from(value: PirQueryRef) -> Self {
        Self::Pir(value)
    }
}

impl fmt::Display for ResourceUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redact(RedactMode::Log))
    }
}

impl fmt::Debug for ResourceUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(u) => write!(f, "ResourceUri::Http({u})"),
            Self::Oci(u) => write!(f, "ResourceUri::Oci({u})"),
            Self::AirKiss(u) => write!(f, "ResourceUri::AirKiss({u})"),
            Self::Pir(u) => write!(f, "ResourceUri::Pir({u})"),
        }
    }
}

impl FromStr for ResourceUri {
    type Err = TypesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for ResourceUri {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.expose())
    }
}

impl<'de> Deserialize<'de> for ResourceUri {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::parse(&s).map_err(|e| de::Error::custom(e.to_string()))
    }
}

impl JsonSchema for ResourceUri {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        "ResourceUri".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "minLength": 8,
            "maxLength": 8192,
            "pattern": "^(https?|oci|pir|airkiss(\\+(rx|lock|ohttp|pir|fabric))?)://",
            "description": "Generalized resource URI supporting HTTP(S), OCI/ORAS, AIRKISS/1, and PIR schemes."
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_uri_parses_all_schemes_and_redacts_secrets() {
        let http =
            ResourceUri::parse("https://files.example.org/a.bin?token=ZEUS-CANARY-1").unwrap();
        assert!(matches!(http, ResourceUri::Http(_)));
        assert_eq!(http.scheme(), "https");
        assert!(!format!("{http}").contains("ZEUS-CANARY"));
        assert!(!format!("{http:?}").contains("ZEUS-CANARY"));

        let oci = ResourceUri::parse(
            "oci://registry.internal:5000/models/deepseek-v3@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        let ResourceUri::Oci(oci_ref) = &oci else {
            panic!("expected oci");
        };
        assert_eq!(oci_ref.registry(), "registry.internal:5000");
        assert_eq!(oci_ref.repository(), "models/deepseek-v3");
        assert!(oci_ref.digest().is_some());

        let tagged = OciRef::parse("oci://harbor.corp/llm/qwen:fp8").unwrap();
        assert_eq!(tagged.tag(), Some("fp8"));
        assert!(tagged.digest().is_none());

        let rx =
            ResourceUri::parse("airkiss+rx://239.10.0.1:4900/feeds/nvd?key=ZEUS-CANARY-2").unwrap();
        let ResourceUri::AirKiss(ak) = &rx else {
            panic!("expected airkiss");
        };
        assert_eq!(ak.profile(), AirKissProfile::Rx);
        assert_eq!(ak.authority(), "239.10.0.1:4900");
        assert_eq!(ak.path(), "/feeds/nvd");
        assert!(!format!("{rx}").contains("ZEUS-CANARY"));

        let pir = ResourceUri::parse("pir://pir.internal:8443/threat-intel/42?auth=ZEUS-CANARY-3")
            .unwrap();
        let ResourceUri::Pir(p) = &pir else {
            panic!("expected pir");
        };
        assert_eq!(p.corpus(), "threat-intel");
        assert_eq!(p.record_index(), Some(42));
        assert!(!format!("{pir}").contains("ZEUS-CANARY"));

        // Serde round-trip as URI string.
        for uri in [&http, &oci, &rx, &pir] {
            let json = serde_json::to_string(uri).unwrap();
            let back: ResourceUri = serde_json::from_str(&json).unwrap();
            assert_eq!(&back, uri);
        }
    }

    #[test]
    fn rejects_invalid_or_disallowed_schemes() {
        for bad in [
            "file:///etc/passwd",
            "ftp://example.org/a",
            "javascript:alert(1)",
            "oci://registry.internal/BadUpper/repo:tag",
            "oci://registry.internal/../escape:tag",
            "oci://user:pass@registry.internal/models/a:v1",
            "oci://registry.internal/models/a@md5:deadbeef",
            "airkiss+unknown://diode.local/a",
            "airkiss+lock://user:pass@diode.local/a",
            "pir://index.local/",
            "pir://index.local/../secret",
        ] {
            assert!(ResourceUri::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ipv6_hosts_are_preserved_without_truncation() {
        let http = ResourceUri::parse("https://[::1]:5000/org/model").unwrap();
        assert_eq!(http.host(), Some("[::1]"));

        let oci = ResourceUri::parse("oci://[::1]:5000/org/model:latest").unwrap();
        assert_eq!(oci.host(), Some("[::1]"));
        let ResourceUri::Oci(oci_ref) = &oci else {
            panic!("expected oci");
        };
        assert_eq!(oci_ref.host(), "[::1]");
        assert_eq!(oci_ref.registry(), "[::1]:5000");

        let ak = ResourceUri::parse("airkiss://[::1]:49000/x").unwrap();
        assert_eq!(ak.host(), Some("[::1]"));
        let ResourceUri::AirKiss(ak_uri) = &ak else {
            panic!("expected airkiss");
        };
        assert_eq!(ak_uri.host(), "[::1]");
        assert_eq!(ak_uri.authority(), "[::1]:49000");

        let ak_mapped =
            ResourceUri::parse("airkiss+lock://[::ffff:127.0.0.1]:49000/feeds/nvd").unwrap();
        assert_eq!(ak_mapped.host(), Some("[::ffff:7f00:1]"));

        let pir = ResourceUri::parse("pir://[::1]:8443/corpus/0").unwrap();
        assert_eq!(pir.host(), Some("[::1]"));
        let ResourceUri::Pir(pir_ref) = &pir else {
            panic!("expected pir");
        };
        assert_eq!(pir_ref.host(), "[::1]");
        assert_eq!(pir_ref.authority(), "[::1]:8443");
    }
}
