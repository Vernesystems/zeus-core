//! Real prober/HTTP policy against scripted transport responses, without public-site dependence.
use async_trait::async_trait;
use bytes::Bytes;
use futures::{StreamExt, stream};
use http::{HeaderMap, StatusCode, Version};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use zeus_http::{
    HttpProber, HttpRequest, HttpResponse, HttpTransport, ProbeRequest, Prober, ResumeProbe,
    TransportError,
};
use zeus_types::{HttpUrl, ProbeMethod, RangeSupport, Validators};

struct Gateway {
    status: u16,
    empty: bool,
    ranges: Mutex<Vec<bool>>,
}
#[async_trait]
impl HttpTransport for Gateway {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let ranged = request.headers.contains_key("range");
        self.ranges.lock().unwrap().push(ranged);
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/pdf".parse().unwrap());
        if ranged && self.empty {
            headers.insert("content-range", "bytes */0".parse().unwrap());
        }
        let data: &'static [u8] = if ranged { b"" } else { b"%PDF-1.7\nfixture" };
        headers.insert("content-length", data.len().to_string().parse().unwrap());
        Ok(HttpResponse {
            status: StatusCode::from_u16(if ranged { self.status } else { 200 }).unwrap(),
            version: Version::HTTP_11,
            headers,
            url: request.url,
            body: Box::pin(stream::iter([Ok(Bytes::from_static(data))])),
        })
    }
}
fn request() -> ProbeRequest {
    ProbeRequest {
        url: HttpUrl::parse("https://files.example/download?id=42").unwrap(),
        hint_url: None,
        referrer: None,
        extra_headers: BTreeMap::new(),
        session: None,
        resume: None,
        head_timeout: Duration::from_secs(1),
        idle_timeout: Duration::from_secs(1),
    }
}
#[tokio::test]
async fn rejecting_ranges_falls_back_once_and_keeps_the_complete_pdf_body() {
    for status in [400, 416] {
        let transport = Arc::new(Gateway {
            status,
            empty: false,
            ranges: Mutex::new(vec![]),
        });
        let mut outcome = HttpProber::new(transport.clone())
            .probe(request(), &CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(*transport.ranges.lock().unwrap(), vec![true, false]);
        assert_eq!(outcome.result.method, ProbeMethod::GetStream);
        assert_eq!(outcome.result.range_support, RangeSupport::Unsupported);
        assert_eq!(outcome.result.filename.value, "download.pdf");
        assert_eq!(
            outcome.body.take().unwrap().next().await.unwrap().unwrap(),
            Bytes::from_static(b"%PDF-1.7\nfixture")
        );
    }
}
#[tokio::test]
async fn forbidden_and_resume_responses_never_silently_downgrade() {
    for (status, resume) in [(403, false), (416, true)] {
        let transport = Arc::new(Gateway {
            status,
            empty: false,
            ranges: Mutex::new(vec![]),
        });
        let mut req = request();
        if resume {
            req.resume = Some(ResumeProbe {
                start: 10,
                bound_validators: Validators::default(),
                total_bytes: Some(20),
                overlap: None,
            });
        }
        assert!(
            HttpProber::new(transport.clone())
                .probe(req, &CancellationToken::new())
                .await
                .is_err()
        );
        assert_eq!(*transport.ranges.lock().unwrap(), vec![true]);
    }
}
#[tokio::test]
async fn empty_resource_does_not_issue_a_second_request() {
    let transport = Arc::new(Gateway {
        status: 416,
        empty: true,
        ranges: Mutex::new(vec![]),
    });
    let result = HttpProber::new(transport.clone())
        .probe(request(), &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(result.result.total_bytes, Some(0));
    assert_eq!(*transport.ranges.lock().unwrap(), vec![true]);
}

/// Answers every request with a bare `403`, recording whether a `Cookie` header was sent.
struct Forbidden {
    cookie_sent: Mutex<Vec<bool>>,
}
#[async_trait]
impl HttpTransport for Forbidden {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.cookie_sent
            .lock()
            .unwrap()
            .push(request.headers.contains_key("cookie"));
        let mut headers = HeaderMap::new();
        headers.insert("content-length", "0".parse().unwrap());
        Ok(HttpResponse {
            status: StatusCode::FORBIDDEN,
            version: Version::HTTP_11,
            headers,
            url: request.url,
            body: Box::pin(stream::iter([Ok(Bytes::new())])),
        })
    }
}
fn portal_session() -> zeus_http::SessionBinding {
    use zeus_session::material::{Cookie, SameSite, SessionMaterial};
    let origin = zeus_types::Origin::parse("https://portal.example").unwrap();
    zeus_http::SessionBinding {
        origin: origin.clone(),
        material: Arc::new(SessionMaterial {
            session_id: zeus_types::IdGenerator::new().session_lease_id(),
            origin,
            issued_at: zeus_types::Timestamp::now(),
            ttl_ms: 600_000,
            cookies: vec![Cookie {
                name: "sid".into(),
                value: zeus_types::SecretString::from("portal-cookie"),
                domain: "portal.example".into(),
                path: "/".into(),
                secure: true,
                http_only: true,
                same_site: SameSite::Lax,
                host_only: true,
                expires_at: None,
                partition_key: None,
            }],
            user_agent: "Zeus test".into(),
            headers: BTreeMap::new(),
            cookie_store_id: None,
        }),
    }
}
async fn forbidden_code(url: &str) -> (String, Vec<bool>) {
    let transport = Arc::new(Forbidden {
        cookie_sent: Mutex::new(vec![]),
    });
    let mut req = request();
    req.url = HttpUrl::parse(url).unwrap();
    req.session = Some(portal_session());
    let result = HttpProber::new(transport.clone())
        .probe(req, &CancellationToken::new())
        .await;
    let code = match result {
        Err(zeus_http::HttpError::Classified(e)) => e.code.as_str().to_owned(),
        other => panic!(
            "expected a classified error, got {:?}",
            other.map(|o| o.result)
        ),
    };
    (code, transport.cookie_sent.lock().unwrap().clone())
}

#[tokio::test]
async fn a_403_counts_against_the_session_only_when_its_cookies_were_sent() {
    // Another origin: the session is not attached, so the 403 is the server's, not the session's.
    let (code, cookies) = forbidden_code("https://cdn.example/file?sig=abc").await;
    assert_eq!(cookies, vec![false]);
    assert_eq!(code, "http.status_403");
    // The session's own origin: its cookies went out, so the 403 points at the session.
    let (code, cookies) = forbidden_code("https://portal.example/file").await;
    assert_eq!(cookies, vec![true]);
    assert_eq!(code, "http.forbidden_session");
}

/// Answers every request with `416` and the given `Content-Range` and optional `ETag`.
struct Unsatisfiable {
    content_range: &'static str,
    etag: Option<&'static str>,
}
#[async_trait]
impl HttpTransport for Unsatisfiable {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let mut headers = HeaderMap::new();
        headers.insert("content-range", self.content_range.parse().unwrap());
        headers.insert("content-length", "0".parse().unwrap());
        if let Some(etag) = self.etag {
            headers.insert("etag", etag.parse().unwrap());
        }
        Ok(HttpResponse {
            status: StatusCode::RANGE_NOT_SATISFIABLE,
            version: Version::HTTP_11,
            headers,
            url: request.url,
            body: Box::pin(stream::iter([Ok(Bytes::new())])),
        })
    }
}
async fn resume_against(
    server: Unsatisfiable,
    start: u64,
    total: u64,
    bound_etag: Option<&str>,
) -> Result<zeus_http::ProbeOutcome, zeus_http::HttpError> {
    let mut req = request();
    let bound = Validators {
        etag: bound_etag.map(str::to_owned),
        ..Validators::default()
    };
    req.resume = Some(ResumeProbe {
        start,
        bound_validators: bound,
        total_bytes: Some(total),
        overlap: None,
    });
    HttpProber::new(Arc::new(server))
        .probe(req, &CancellationToken::new())
        .await
}
fn code(result: Result<zeus_http::ProbeOutcome, zeus_http::HttpError>) -> String {
    match result {
        Err(zeus_http::HttpError::Classified(e)) => e.code.as_str().to_owned(),
        other => panic!(
            "expected a classified error, got {:?}",
            other.map(|o| o.result)
        ),
    }
}

#[tokio::test]
async fn resume_416_at_the_matching_total_reports_the_resource_complete() {
    let server = Unsatisfiable {
        content_range: "bytes */20",
        etag: Some("\"v1\""),
    };
    let outcome = resume_against(server, 20, 20, Some("\"v1\""))
        .await
        .expect("a fully downloaded resource is not a protocol error");
    assert_eq!(outcome.result.total_bytes, Some(20));
    assert_eq!(outcome.result.range_support, RangeSupport::Verified);
    assert_eq!(outcome.body_offset, 20);
    assert!(outcome.body.is_none());
}

#[tokio::test]
async fn resume_416_that_cannot_prove_the_same_resource_is_a_changed_resource() {
    // The resource shrank below the resume point.
    let shrank = Unsatisfiable {
        content_range: "bytes */12",
        etag: Some("\"v1\""),
    };
    assert_eq!(
        code(resume_against(shrank, 20, 20, Some("\"v1\"")).await),
        "integrity.resource_changed"
    );
    // Same length, different representation.
    let replaced = Unsatisfiable {
        content_range: "bytes */20",
        etag: Some("\"v2\""),
    };
    assert_eq!(
        code(resume_against(replaced, 20, 20, Some("\"v1\"")).await),
        "integrity.resource_changed"
    );
    // No strong validator to vouch for the committed bytes.
    let unbound = Unsatisfiable {
        content_range: "bytes */20",
        etag: None,
    };
    assert_eq!(
        code(resume_against(unbound, 20, 20, None).await),
        "integrity.resource_changed"
    );
}
