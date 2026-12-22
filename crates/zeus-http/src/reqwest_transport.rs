//! The production transport: reqwest 0.13 with rustls (platform certificate verifier), HTTP/1.1 and h2.
//!
//! The client is built so that it honours the contract of [`crate::transport`]: no automatic
//! redirects, no automatic decompression (the `gzip`, `brotli`, `deflate` and `zstd` features are off,
//! so `Accept-Encoding` is never added), no cookie store, no referer, and no retry of its own.
use crate::transport::TransportFailure;
use async_trait::async_trait;
use futures::StreamExt;

use crate::client::{ClientConfig, ProxyConfig};
use crate::error::{HttpError, HttpResult};
use crate::transport::{HttpRequest, HttpResponse, HttpTransport, TransportError};

/// An [`HttpTransport`] over `reqwest::Client`.
#[derive(Debug, Clone)]
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
    /// Builds the client from `config`.
    pub fn new(config: &ClientConfig) -> HttpResult<Self> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .connect_timeout(config.connect_timeout)
            .read_timeout(config.read_timeout)
            .pool_max_idle_per_host(config.pool_max_idle_per_host)
            .pool_idle_timeout(config.pool_idle_timeout)
            .user_agent(config.user_agent.value());
        builder = match &config.proxy {
            ProxyConfig::System => builder,
            ProxyConfig::None => builder.no_proxy(),
            ProxyConfig::Url(url) => builder.proxy(
                reqwest::Proxy::all(url).map_err(|_| HttpError::Invalid("invalid proxy URL"))?,
            ),
        };
        if !config.http2 {
            builder = builder.http1_only();
        }
        if let Some(ca_pem) = &config.tls.custom_ca_bundle_pem {
            let certs = reqwest::Certificate::from_pem_bundle(ca_pem.as_bytes())
                .map_err(|_| HttpError::Invalid("invalid custom root CA PEM bundle"))?;
            if certs.is_empty() {
                return Err(HttpError::Invalid(
                    "custom root CA PEM bundle contains no certificates",
                ));
            }
            builder = if config.tls.use_system_roots {
                builder.tls_certs_merge(certs)
            } else {
                builder.tls_certs_only(certs)
            };
        } else if !config.tls.use_system_roots {
            return Err(HttpError::Invalid(
                "use_system_roots=false requires custom_ca_bundle_pem",
            ));
        }
        if let Some(identity) = &config.tls.client_identity {
            let mut combined = zeroize::Zeroizing::new(Vec::with_capacity(
                identity.cert_pem.len() + identity.key_pem.len() + 2,
            ));
            combined.extend_from_slice(identity.cert_pem.as_bytes());
            if !combined.ends_with(b"\n") {
                combined.push(b'\n');
            }
            combined.extend_from_slice(identity.key_pem.expose().as_bytes());
            let reqwest_id = reqwest::Identity::from_pem(&combined)
                .map_err(|_| HttpError::Invalid("invalid client mTLS PEM identity"))?;
            builder = builder.identity(reqwest_id);
        }
        let client = builder
            .build()
            .map_err(|_| HttpError::Invalid("the HTTP client could not be built"))?;
        Ok(Self { client })
    }
}

#[async_trait]
impl HttpTransport for ReqwestTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let idle = request.idle_timeout;
        let response = tokio::time::timeout(
            request.head_timeout,
            self.client
                .request(request.method, request.url.clone())
                .headers(request.headers)
                .send(),
        )
        .await
        .map_err(|_| {
            TransportError::new(
                TransportFailure::ConnectTimeout,
                "response deadline elapsed",
            )
        })?
        .map_err(map_error)?;
        let status = response.status();
        let version = response.version();
        let headers = response.headers().clone();
        let stream = response.bytes_stream();
        let body = futures::stream::unfold(
            (Box::pin(stream), false),
            move |(mut stream, ended)| async move {
                if ended {
                    return None;
                }
                match tokio::time::timeout(idle, stream.next()).await {
                    Ok(Some(Ok(bytes))) => Some((Ok(bytes), (stream, false))),
                    Ok(Some(Err(error))) => Some((Err(map_error(error)), (stream, true))),
                    Ok(None) => None,
                    Err(_) => Some((
                        Err(TransportError::new(
                            TransportFailure::ReadTimeout,
                            "body idle deadline elapsed",
                        )),
                        (stream, true),
                    )),
                }
            },
        );
        Ok(HttpResponse {
            status,
            version,
            headers,
            url: request.url,
            body: Box::pin(body),
        })
    }
}

fn map_error(error: reqwest::Error) -> TransportError {
    // Error text from reqwest may include the complete URL. Never forward it.
    let kind = if let Some(failure) = tls_failure(&error) {
        failure
    } else if error.is_timeout() {
        TransportFailure::ReadTimeout
    } else if error.is_connect() {
        TransportFailure::ConnectionRefused
    } else if error.is_body() {
        TransportFailure::PrematureEof
    } else {
        TransportFailure::Other
    };
    TransportError::new(kind, "HTTP transport failed")
}

// Inspect typed causes, never Display text (which may contain a signed URL). io::Error's
// source can skip its wrapped error, so inspect its payload before following source().
fn tls_failure(mut error: &(dyn std::error::Error + 'static)) -> Option<TransportFailure> {
    for _ in 0..64 {
        if let Some(tls) = error.downcast_ref::<rustls::Error>() {
            return Some(match tls {
                rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented => {
                    TransportFailure::TlsCertificate
                }
                _ => TransportFailure::TlsHandshake,
            });
        }
        if let Some(inner) = error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            error = inner;
        } else if let Some(inner) = error.source() {
            error = inner;
        } else {
            break;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("connection wrapper")]
    struct Wrapped(#[source] std::io::Error);

    #[test]
    fn certificate_causes_survive_connection_and_io_wrappers() {
        for certificate in [
            rustls::CertificateError::Expired,
            rustls::CertificateError::NotValidYet,
            rustls::CertificateError::UnknownIssuer,
        ] {
            let error = Wrapped(std::io::Error::other(rustls::Error::InvalidCertificate(
                certificate,
            )));
            assert_eq!(tls_failure(&error), Some(TransportFailure::TlsCertificate));
        }
        assert_eq!(
            tls_failure(&rustls::Error::NoCertificatesPresented),
            Some(TransportFailure::TlsCertificate)
        );
    }

    #[test]
    fn handshake_errors_are_distinct_and_message_text_cannot_spoof_a_certificate_error() {
        let handshake = Wrapped(std::io::Error::other(rustls::Error::General(
            "handshake failed".into(),
        )));
        assert_eq!(
            tls_failure(&handshake),
            Some(TransportFailure::TlsHandshake)
        );
        let message = std::io::Error::other(
            "invalid certificate at https://fixture.invalid/?key=not-a-credential",
        );
        assert_eq!(tls_failure(&message), None);
    }

    #[test]
    fn the_client_builds_with_the_default_configuration() {
        ReqwestTransport::new(&ClientConfig::default())
            .expect("rustls platform verifier initialises");
        ReqwestTransport::new(&ClientConfig {
            proxy: ProxyConfig::None,
            ..ClientConfig::default()
        })
        .unwrap();
        assert!(
            ReqwestTransport::new(&ClientConfig {
                proxy: ProxyConfig::Url("not a url".into()),
                ..ClientConfig::default()
            })
            .is_err()
        );
    }

    const TEST_CA_AND_CLIENT_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIBhTCCASugAwIBAgIUHentgZkh4U1WAFtkRJ4aC8s/roAwCgYIKoZIzj0EAwIw\n\
FzEVMBMGA1UEAwwMemV1cy10ZXN0LWNhMCAXDTI2MTIyMjA2MDQwM1oYDzIwOTUw\n\
NjAzMDYwNDAzWjAXMRUwEwYDVQQDDAx6ZXVzLXRlc3QtY2EwWTATBgcqhkjOPQIB\n\
BggqhkjOPQMBBwNCAAQe2oa+OCu1nccHjAcPb4sBkBy98bSZur3bHt725PvuPs8P\n\
TzZw4VYG3ZCYxuC/7MkLqxEdqPoqayBHNCgXX/mto1MwUTAdBgNVHQ4EFgQUCV9r\n\
neR253GhnTUitoS5Bnkw4vIwHwYDVR0jBBgwFoAUCV9rneR253GhnTUitoS5Bnkw\n\
4vIwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEAt9IxWtanlHt7\n\
rXzoEHm6pMAdrWbMPmqQXdn4F60gU7ACICkILRCNklA5cf0WiNiiMfEZAt3H5pFd\n\
76G1D/gZiD6C\n\
-----END CERTIFICATE-----\n";

    const TEST_CLIENT_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgwAHN48EfmKoDsfOt\n\
Y5CFRHKU0L+XPyPR9+LzksoXvLmhRANCAAQe2oa+OCu1nccHjAcPb4sBkBy98bSZ\n\
ur3bHt725PvuPs8PTzZw4VYG3ZCYxuC/7MkLqxEdqPoqayBHNCgXX/mt\n\
-----END PRIVATE KEY-----\n";

    #[test]
    fn custom_ca_bundle_and_client_mtls_identity_configure_rustls() {
        use crate::client::{ClientIdentity, TlsConfig};

        // Merged custom CA + system roots.
        ReqwestTransport::new(&ClientConfig {
            tls: TlsConfig {
                custom_ca_bundle_pem: Some(TEST_CA_AND_CLIENT_CERT_PEM.into()),
                use_system_roots: true,
                client_identity: None,
            },
            ..ClientConfig::default()
        })
        .expect("custom CA merged with system roots builds");

        // Exclusive enterprise CA + client mTLS identity.
        let id = ClientIdentity::from_pem(TEST_CA_AND_CLIENT_CERT_PEM, TEST_CLIENT_KEY_PEM);
        assert!(
            !format!("{id:?}").contains("MIGHAgEAMBMG"),
            "Debug must never expose private key material"
        );
        ReqwestTransport::new(&ClientConfig {
            tls: TlsConfig {
                custom_ca_bundle_pem: Some(TEST_CA_AND_CLIENT_CERT_PEM.into()),
                use_system_roots: false,
                client_identity: Some(id),
            },
            ..ClientConfig::default()
        })
        .expect("exclusive custom CA with mTLS client identity builds");

        // Empty or malformed CA PEM fails closed.
        assert!(
            ReqwestTransport::new(&ClientConfig {
                tls: TlsConfig {
                    custom_ca_bundle_pem: Some("not a pem".into()),
                    use_system_roots: true,
                    client_identity: None,
                },
                ..ClientConfig::default()
            })
            .is_err()
        );

        // Disabling system roots without a custom CA fails closed.
        assert!(
            ReqwestTransport::new(&ClientConfig {
                tls: TlsConfig {
                    custom_ca_bundle_pem: None,
                    use_system_roots: false,
                    client_identity: None,
                },
                ..ClientConfig::default()
            })
            .is_err()
        );

        // Malformed client mTLS identity fails closed.
        assert!(
            ReqwestTransport::new(&ClientConfig {
                tls: TlsConfig {
                    custom_ca_bundle_pem: None,
                    use_system_roots: true,
                    client_identity: Some(ClientIdentity::from_pem("bad cert", "bad key")),
                },
                ..ClientConfig::default()
            })
            .is_err()
        );
    }
}
