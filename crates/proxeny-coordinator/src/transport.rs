use std::{error::Error as _, io::Write, sync::Arc, time::Duration};

use anyhow::Result;
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{MatchedPath, Request},
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::Response,
};
use http_body_util::LengthLimitError;
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use proxeny_core::{
    Rejection,
    crypto::{canonical_decimal, digest, is_hex},
    protocol::{AdminRequest, EpochNumber, ReadTokenHeader, community::TAG_BYTES},
};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::Semaphore, task, time};

const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);
pub const BODY_LIMIT: usize = 24 * 1024;
pub const ALLOWED_PUBLIC_READ_HEADERS: &str = "Content-Type, If-None-Match";
pub const ALLOWED_READ_HEADERS: &str = "Content-Type, X-Proxeny-Read-Token, If-None-Match";
pub const ALLOWED_ADMIN_HEADERS: &str =
    "Content-Type, X-Admin-Sig, X-Admin-Timestamp, X-Admin-Nonce";

pub async fn serve(listener: TcpListener, router: Router) -> Result<()> {
    println!("Coordinator ready at http://{}", listener.local_addr()?);
    std::io::stdout().flush()?;
    let connections = Arc::new(Semaphore::new(128));
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            continue;
        };
        let service = TowerToHyperService::new(router.clone());
        tokio::spawn(async move {
            // Hold the permit across keep-alive requests to bound open connections.
            let _permit = permit;
            let mut builder = http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT);
            let connection = builder.serve_connection(TokioIo::new(stream), service);
            let _ = time::timeout(CONNECTION_TIMEOUT, connection).await;
        });
    }
}

#[derive(Clone, Copy)]
pub enum Access {
    PublicRead(CorsOriginPolicy),
    CommunityRead,
    ClientWrite,
    StewardWrite,
}

impl Access {
    pub const fn method(self) -> Method {
        match self {
            Self::PublicRead(_) | Self::CommunityRead => Method::GET,
            Self::ClientWrite | Self::StewardWrite => Method::POST,
        }
    }

    pub const fn origin_policy(self) -> CorsOriginPolicy {
        match self {
            Self::PublicRead(policy) => policy,
            Self::CommunityRead | Self::ClientWrite => CorsOriginPolicy::Client,
            Self::StewardWrite => CorsOriginPolicy::Steward,
        }
    }

    const fn preflight_headers(self) -> &'static str {
        match self {
            Self::PublicRead(_) => ALLOWED_PUBLIC_READ_HEADERS,
            Self::ClientWrite => "Content-Type",
            Self::CommunityRead => ALLOWED_READ_HEADERS,
            Self::StewardWrite => ALLOWED_ADMIN_HEADERS,
        }
    }
}

#[derive(Clone, Copy)]
pub enum CorsOriginPolicy {
    Client,
    Steward,
    ClientOrSteward,
}

impl CorsOriginPolicy {
    fn allows(self, origin: &str, client: &str, steward: &str) -> bool {
        match self {
            Self::Client => origin == client,
            Self::Steward => origin == steward,
            Self::ClientOrSteward => origin == client || origin == steward,
        }
    }
}

#[derive(Clone, Copy)]
pub struct RoutePath<'a> {
    pattern: &'a str,
    raw: &'a str,
}

impl<'a> RoutePath<'a> {
    pub fn new(pattern: &'a MatchedPath, uri: &'a Uri) -> Self {
        Self {
            pattern: pattern.as_str(),
            raw: uri.path(),
        }
    }

    pub fn parameter(&self, name: &str) -> &'a str {
        // Axum's RawPathParams percent-decodes captures. Use the matched pattern
        // to locate the original bytes for canonical checks.
        self.pattern
            .split('/')
            .zip(self.raw.split('/'))
            .find_map(|(segment, raw)| {
                let parameter = segment.strip_prefix('{')?.strip_suffix('}')?;
                (parameter == name).then_some(raw)
            })
            .expect("parameter in matched route")
    }
}

pub const fn route_not_found() -> Rejection {
    Rejection::new(404, "Route not found")
}

pub fn path_epoch(raw: &str) -> Result<i64, Rejection> {
    if !canonical_decimal(raw) || raw == "0" {
        return Err(route_not_found());
    }
    let epoch = raw.parse().map_err(|_| Rejection::bad("Invalid epoch"))?;
    Ok(EpochNumber::new(epoch)?.get())
}

pub async fn blocking_response(work: impl FnOnce() -> Response + Send + 'static) -> Response {
    // Store locks, SQLite and proof verification must stay off the async workers.
    match task::spawn_blocking(work).await {
        Ok(response) => response,
        Err(error) => error_response(&error.into()),
    }
}

async fn read_body(body: Body) -> Result<Bytes, Rejection> {
    // The deadline covers the entire body, including pauses between chunks.
    match time::timeout(BODY_TIMEOUT, to_bytes(body, BODY_LIMIT)).await {
        Ok(Ok(body)) => Ok(body),
        Ok(Err(error))
            if error
                .source()
                .is_some_and(<dyn std::error::Error>::is::<LengthLimitError>) =>
        {
            Err(Rejection::new(413, "Request is too large"))
        }
        Ok(Err(_)) => Err(Rejection::bad("Invalid request body")),
        Err(_) => Err(Rejection::new(408, "Request body timed out")),
    }
}

pub struct RequestData {
    pub method: Method,
    pub uri: Uri,
    pub headers: HeaderMap,
    body: Result<Bytes, Rejection>,
}

impl RequestData {
    pub async fn read(request: Request, expected: &Method) -> Self {
        let (parts, body) = request.into_parts();
        let body = if parts.method == *expected {
            read_body(body).await
        } else {
            Ok(Bytes::new())
        };
        Self {
            method: parts.method,
            uri: parts.uri,
            headers: parts.headers,
            body,
        }
    }

    pub fn body(&self) -> Result<&[u8]> {
        self.body
            .as_deref()
            .map_err(|e| Rejection::new(e.status, e.message).into())
    }

    pub fn json(&self) -> Result<Value> {
        let content_type = self
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        let media_type = content_type
            .split_once(';')
            .map_or(content_type, |(media, _)| media.trim_end());
        if !media_type.eq_ignore_ascii_case("application/json") {
            return Err(Rejection::new(415, "Expected application/json").into());
        }
        Ok(serde_json::from_slice(self.body()?).map_err(|_| Rejection::bad("Invalid JSON"))?)
    }

    pub fn read_token(&self) -> ReadTokenHeader<'_> {
        let mut values = self.headers.get_all("x-proxeny-read-token").iter();
        let Some(value) = values.next() else {
            return ReadTokenHeader::Missing;
        };
        if values.next().is_some() {
            return ReadTokenHeader::Duplicate;
        }
        // Non-ASCII header values must fail syntax parsing, not look absent.
        ReadTokenHeader::Present(value.to_str().unwrap_or_default())
    }

    pub fn signed<'a>(&'a self, scope: &'a str) -> Result<AdminRequest<'a>> {
        if self.uri.query().is_some() {
            return Err(Rejection::bad("Unexpected administrator query string").into());
        }
        let required = |name| {
            let values = self.headers.get_all(name);
            let mut values = values.iter();
            let value = values.next().and_then(|value| value.to_str().ok());
            if values.next().is_some() {
                return Err(Rejection::new(403, "Duplicate administrator header"));
            }
            value.ok_or(Rejection::new(403, "Administrator signature required"))
        };
        Ok(AdminRequest {
            scope,
            method: self.method.as_str(),
            path: self.uri.path(),
            timestamp: required("x-admin-timestamp")?,
            nonce: required("x-admin-nonce")?,
            signature: required("x-admin-sig")?,
            body: self.body()?,
        })
    }
}

pub async fn health(request: Request) -> Response {
    let request = RequestData::read(request, &Method::GET).await;
    value_response((|| {
        check_method(&request, &Method::GET)?;
        request.body()?;
        Ok(json!({"service": "coordinator", "ok": true}))
    })())
}

pub fn mailbox_tag(uri: &Uri) -> Result<Option<&str>> {
    let Some(query) = uri.query() else {
        return Ok(None);
    };
    let tag = query
        .strip_prefix("tag=")
        .filter(|tag| is_hex(tag, TAG_BYTES))
        .ok_or(Rejection::bad("Invalid mailbox tag"))?;
    Ok(Some(tag))
}

pub fn check_method(request: &RequestData, expected: &Method) -> Result<()> {
    if request.method != *expected {
        return Err(Rejection::new(405, "Method is not allowed").into());
    }
    Ok(())
}

pub enum OriginCheck {
    Absent,
    Allowed(header::HeaderValue),
}

pub fn allowed_origin(
    headers: &HeaderMap,
    policy: CorsOriginPolicy,
    client: &str,
    steward: &str,
) -> Result<OriginCheck, Rejection> {
    let origins = headers.get_all(header::ORIGIN);
    let mut entries = origins.iter();
    let Some(origin) = entries.next() else {
        return Ok(OriginCheck::Absent);
    };
    let rejected = || Rejection::new(403, "Origin is not allowed");
    if entries.next().is_some() {
        return Err(rejected());
    }
    let value = origin.to_str().map_err(|_| rejected())?;
    if !policy.allows(value, client, steward) {
        return Err(rejected());
    }
    Ok(OriginCheck::Allowed(origin.clone()))
}

pub fn preflight(headers: &HeaderMap, access: Access, origin: &OriginCheck) -> Result<Response> {
    let invalid = || Rejection::new(403, "Invalid CORS preflight");
    let OriginCheck::Allowed(_) = origin else {
        return Err(invalid().into());
    };
    let method = access.method();
    let requested = headers
        .get(header::ACCESS_CONTROL_REQUEST_METHOD)
        .ok_or_else(invalid)?;
    if requested.as_bytes() != method.as_str().as_bytes() {
        return Err(invalid().into());
    }
    let response = Response::builder()
        .status(204)
        .header(header::ACCESS_CONTROL_ALLOW_METHODS, method.as_str())
        .header(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            access.preflight_headers(),
        )
        .header(header::ACCESS_CONTROL_MAX_AGE, "600")
        .body(Body::empty())?;
    Ok(with_security_headers(response))
}

pub fn with_cors(mut response: Response, origin: OriginCheck) -> Response {
    let headers = response.headers_mut();
    // Caches must distinguish both accepted and rejected origins.
    headers.insert(header::VARY, header::HeaderValue::from_static("Origin"));
    if let OriginCheck::Allowed(origin) = origin {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            header::HeaderValue::from_static("ETag"),
        );
    }
    response
}

pub fn etag_for_bytes(body: &[u8]) -> String {
    let hash = digest(body);
    format!("\"{}\"", &hash[..32])
}

pub fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .any(|candidate| {
            candidate == "*" || candidate.strip_prefix("W/").unwrap_or(candidate) == etag
        })
}

pub fn conditional_value_response(headers: &HeaderMap, value: Result<Value>) -> Response {
    match value {
        Err(error) => error_response(&error),
        Ok(value) => {
            let body = value.to_string();
            let etag = etag_for_bytes(body.as_bytes());
            if if_none_match_matches(headers, &etag) {
                let response = Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header(header::ETAG, etag)
                    .body(Body::empty())
                    .expect("static 304 headers");
                return with_security_headers(response);
            }
            let response = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
                .header(header::ETAG, etag)
                .body(Body::from(body))
                .expect("static JSON response headers");
            with_security_headers(response)
        }
    }
}

pub fn value_response(value: Result<Value>) -> Response {
    value.map_or_else(
        |error| error_response(&error),
        |value| json_response(200, &value),
    )
}

pub fn json_response(status: u16, value: &Value) -> Response {
    let response = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(value.to_string()))
        .expect("static JSON response headers");
    with_security_headers(response)
}

fn with_security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        "x-content-type-options",
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "referrer-policy",
        header::HeaderValue::from_static("no-referrer"),
    );
    response
}

pub fn error_response(error: &anyhow::Error) -> Response {
    // A rejection with additional context is a failed server invariant.
    if let Some(error) = error
        .chain()
        .next()
        .and_then(|e| e.downcast_ref::<Rejection>())
    {
        return json_response(error.status, &json!({"error": error.message}));
    }
    eprintln!("Coordinator request failed: {error:#}");
    json_response(
        StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
        &json!({"error": "Internal service error"}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conditional_etag_matches_exact_weak_list_and_wildcard() {
        let etag = etag_for_bytes(br#"{"ok":true}"#);
        assert!(etag.starts_with('"') && etag.ends_with('"'));
        assert_eq!(etag.len(), 34);

        let mut headers = HeaderMap::new();
        assert!(!if_none_match_matches(&headers, &etag));

        headers.insert(header::IF_NONE_MATCH, "\"other\"".parse().unwrap());
        assert!(!if_none_match_matches(&headers, &etag));

        headers.insert(header::IF_NONE_MATCH, etag.parse().unwrap());
        assert!(if_none_match_matches(&headers, &etag));

        headers.insert(
            header::IF_NONE_MATCH,
            format!("\"other\", W/{etag}").parse().unwrap(),
        );
        assert!(if_none_match_matches(&headers, &etag));

        headers.insert(header::IF_NONE_MATCH, "*".parse().unwrap());
        assert!(if_none_match_matches(&headers, &etag));

        let not_modified = conditional_value_response(&headers, Ok(json!({"ok": true})));
        assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(not_modified.headers()[header::ETAG], etag);
        assert_eq!(not_modified.headers()[header::CACHE_CONTROL], "no-store");
    }
}
