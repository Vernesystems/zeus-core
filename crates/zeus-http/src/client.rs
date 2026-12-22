//! Configuration of the production transport and the user-agent policy.

use std::time::Duration;

use zeus_types::SecretString;
use zeus_types::policy::scheduling::{CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS};

/// How Zeus identifies itself when no session user agent is in use.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum UserAgentPolicy {
    /// `Zeus/<version> (+https://github.com/ArefinAlter/zeus)`. The default for direct requests without
    /// a session: honest about being an automated client.
    #[default]
    Zeus,
    /// A fixed string supplied by configuration.
    Custom(String),
}

impl UserAgentPolicy {
    /// The header value. With session material the browser's own user agent is used instead
    /// (02 section 8.1): session cookies are bound to the browser that created them.
    #[must_use]
    pub fn value(&self) -> String {
        match self {
            Self::Zeus => format!(
                "Zeus/{} (+https://github.com/ArefinAlter/zeus)",
                env!("CARGO_PKG_VERSION")
            ),
            Self::Custom(s) => s.clone(),
        }
    }
}

/// Proxy selection.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ProxyConfig {
    /// Use the environment and system settings (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, the Windows
    /// and macOS system proxy).
    #[default]
    System,
    /// Never use a proxy.
    None,
    /// A fixed proxy URL.
    Url(String),
}

/// Client mTLS identity (PEM certificate chain and PEM private key).
///
/// The private key is held in [`SecretString`] so `Debug` prints `[REDACTED]` and memory is
/// zeroized on drop.
#[derive(Debug, Clone)]
pub struct ClientIdentity {
    /// PEM-encoded X.509 certificate chain (leaf certificate first).
    pub cert_pem: String,
    /// PEM-encoded private key (PKCS#8, SEC1 EC, or PKCS#1 RSA).
    pub key_pem: SecretString,
}

impl ClientIdentity {
    /// Constructs a client mTLS identity from PEM certificate chain and PEM private key.
    #[must_use]
    pub fn from_pem(cert_pem: impl Into<String>, key_pem: impl Into<SecretString>) -> Self {
        Self {
            cert_pem: cert_pem.into(),
            key_pem: key_pem.into(),
        }
    }
}

impl PartialEq for ClientIdentity {
    fn eq(&self, other: &Self) -> bool {
        if self.cert_pem != other.cert_pem {
            return false;
        }
        let a = self.key_pem.expose().as_bytes();
        let b = other.key_pem.expose().as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }
}

impl Eq for ClientIdentity {}

/// Enterprise TLS configuration for the rustls-backed HTTP transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConfig {
    /// Optional PEM bundle containing one or more custom root CA certificates.
    pub custom_ca_bundle_pem: Option<String>,
    /// Trust platform/system root certificates in addition to `custom_ca_bundle_pem` (default true).
    /// Set to `false` with a custom CA bundle to trust *only* the enterprise PKI roots.
    pub use_system_roots: bool,
    /// Optional client certificate and private key for mutual TLS (mTLS).
    pub client_identity: Option<ClientIdentity>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            custom_ca_bundle_pem: None,
            use_system_roots: true,
            client_identity: None,
        }
    }
}

/// Settings of the production transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    /// Connect timeout (default 15 s).
    pub connect_timeout: Duration,
    /// Idle read timeout (default 30 s), enforced between body chunks.
    pub read_timeout: Duration,
    /// Idle connections kept per host.
    pub pool_max_idle_per_host: usize,
    /// How long an idle connection is kept.
    pub pool_idle_timeout: Duration,
    /// Offer HTTP/2 (HTTP/1.1 is always available).
    pub http2: bool,
    /// Proxy selection.
    pub proxy: ProxyConfig,
    /// User-agent policy.
    pub user_agent: UserAgentPolicy,
    /// Enterprise TLS configuration (custom root CA bundle and optional mTLS client identity).
    pub tls: TlsConfig,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_millis(CONNECT_TIMEOUT_MS),
            read_timeout: Duration::from_millis(READ_TIMEOUT_MS),
            pool_max_idle_per_host: 8,
            pool_idle_timeout: Duration::from_secs(90),
            http2: true,
            proxy: ProxyConfig::System,
            user_agent: UserAgentPolicy::Zeus,
            tls: TlsConfig::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_specification() {
        let c = ClientConfig::default();
        assert_eq!(
            (c.connect_timeout, c.read_timeout),
            (Duration::from_secs(15), Duration::from_secs(30))
        );
        assert!(c.user_agent.value().starts_with("Zeus/"));
    }
}
