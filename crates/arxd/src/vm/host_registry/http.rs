//! The read-only OCI distribution endpoint (ADR 0087 PR 4a).
//!
//! It serves exactly what Docker needs for a pull by digest: `GET /v2/`,
//! and `HEAD`/`GET` of `/v2/<name>/manifests/sha256:<hex>` and
//! `/v2/<name>/blobs/sha256:<hex>`, from the held store only. Tags, the
//! catalog, uploads and every other path are not found. Every method other
//! than `GET` and `HEAD` is refused with 405 before any body is read, and a
//! request that carries a body or a query is refused with 400. Both close
//! the connection. Nothing the endpoint does writes anywhere.
//!
//! The endpoint answers only to its own literal authorities, so DNS
//! rebinding cannot turn a browser on this PC into a reader: the request
//! must be origin-form with exactly one `Host` header equal to
//! `10.0.2.2:<port>`, which a guest's Docker sends for the enrolled
//! `10.0.2.2:<port>/<name>@sha256:…` reference through slirp, or
//! `127.0.0.1:<port>` for a local client. Anything else, including a
//! missing, duplicate, name-based, port-less or absolute-form authority, is
//! refused with 421 and the connection closes.

use super::store::{Digest, HeldBlob, HeldImages, MANIFEST_MEDIA, repository_name};
use axum::body::{Body, Bytes};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    header::{self, HeaderValue},
};
use std::{convert::Infallible, io, sync::Arc, time::Duration};

/// Concurrent connections; further connections are closed on accept.
pub(super) const CONNECTIONS: usize = 16;
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// hyper's smallest read buffer, which also bounds the request head.
pub(super) const MAX_HEAD: usize = 8 * 1024;
const MAX_HEADERS: usize = 32;
const MAX_PATH: usize = 512;
const CHUNK: usize = 64 * 1024;
const API_VERSION: &str = "registry/2.0";

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Route<'a> {
    Base,
    Manifest(&'a str, Digest),
    Blob(&'a str, Digest),
    NotFound,
}

/// Exactly the pull-by-digest paths. A tag reference, a multi-component or
/// non-canonical name, a percent-encoded byte and any other endpoint, such
/// as `_catalog`, `tags/list` or `blobs/uploads/`, are not found.
pub(super) fn route(path: &str) -> Route<'_> {
    if path == "/v2/" {
        return Route::Base;
    }
    digest_route(path).unwrap_or(Route::NotFound)
}

fn digest_route(path: &str) -> Option<Route<'_>> {
    let rest = path
        .strip_prefix("/v2/")
        .filter(|_| path.len() <= MAX_PATH)?;
    let (name, rest) = rest.split_once('/')?;
    let (kind, reference) = rest.split_once('/')?;
    let digest = Digest::parse(reference)?;
    if !repository_name(name) {
        return None;
    }
    match kind {
        "manifests" => Some(Route::Manifest(name, digest)),
        "blobs" => Some(Route::Blob(name, digest)),
        _ => None,
    }
}

fn has_body(headers: &HeaderMap) -> bool {
    headers.contains_key(header::TRANSFER_ENCODING)
        || headers
            .get_all(header::CONTENT_LENGTH)
            .iter()
            .any(|value| value.as_bytes() != b"0")
}

fn error(status: StatusCode, code: &'static str, close: bool) -> Response<Body> {
    let body = format!(r#"{{"errors":[{{"code":"{code}","message":"{code}"}}]}}"#);
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
    }
    if close {
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

fn found(media: &'static str, length: u64, digest: Option<Digest>, body: Body) -> Response<Body> {
    let mut response = Response::new(body);
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(media));
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    if let Some(digest) = digest
        && let Ok(value) = HeaderValue::from_str(&digest.to_string())
    {
        headers.insert("docker-content-digest", value);
    }
    response
}

/// Streams one held blob in bounded chunks through positional reads.
fn blob_body(blob: Arc<HeldBlob>) -> Body {
    let chunks = futures_util::stream::try_unfold(0_u64, move |offset| {
        let blob = blob.clone();
        async move {
            let remaining = blob.size().saturating_sub(offset);
            if remaining == 0 {
                return Ok::<_, io::Error>(None);
            }
            let len = usize::try_from(remaining.min(CHUNK as u64)).map_err(io::Error::other)?;
            let chunk = tokio::task::spawn_blocking(move || blob.read_at(offset, len))
                .await
                .map_err(io::Error::other)??;
            Ok(Some((Bytes::from(chunk), offset + len as u64)))
        }
    });
    Body::from_stream(chunks)
}

/// The literal authorities of the endpoint bound to `port`.
pub(super) struct Authorities([String; 2]);

impl Authorities {
    pub(super) fn new(port: u16) -> Self {
        Self([format!("10.0.2.2:{port}"), format!("127.0.0.1:{port}")])
    }

    /// Origin-form, and exactly one `Host` equal to one literal, byte for
    /// byte.
    fn admit<B>(&self, request: &Request<B>) -> bool {
        let uri = request.uri();
        let mut hosts = request.headers().get_all(header::HOST).iter();
        let host = hosts.next();
        uri.scheme().is_none()
            && uri.authority().is_none()
            && uri.path().starts_with('/')
            && hosts.next().is_none()
            && host.is_some_and(|host| {
                self.0
                    .iter()
                    .any(|literal| host.as_bytes() == literal.as_bytes())
            })
    }
}

/// The one response of the read-only endpoint to `request`.
pub(super) fn respond<B>(
    images: &HeldImages,
    authorities: &Authorities,
    request: &Request<B>,
) -> Response<Body> {
    let mut response = if authorities.admit(request) {
        respond_inner(images, request)
    } else {
        error(StatusCode::MISDIRECTED_REQUEST, "DENIED", true)
    };
    response.headers_mut().insert(
        "docker-distribution-api-version",
        HeaderValue::from_static(API_VERSION),
    );
    response
}

fn respond_inner<B>(images: &HeldImages, request: &Request<B>) -> Response<Body> {
    let head = match *request.method() {
        Method::GET => false,
        Method::HEAD => true,
        _ => return error(StatusCode::METHOD_NOT_ALLOWED, "UNSUPPORTED", true),
    };
    if has_body(request.headers()) || request.uri().query().is_some() {
        return error(StatusCode::BAD_REQUEST, "UNSUPPORTED", true);
    }
    let body = |full: Body| if head { Body::empty() } else { full };
    match route(request.uri().path()) {
        Route::Base => found("application/json", 2, None, body(Body::from("{}"))),
        Route::Manifest(name, digest) => match images.manifest(name, digest) {
            Some(bytes) => found(
                MANIFEST_MEDIA,
                bytes.len() as u64,
                Some(digest),
                body(Body::from(Bytes::copy_from_slice(&bytes))),
            ),
            None => error(StatusCode::NOT_FOUND, "MANIFEST_UNKNOWN", false),
        },
        Route::Blob(name, digest) => match images.blob_for(name, digest) {
            Some(blob) => {
                let length = blob.size();
                let full = if head { Body::empty() } else { blob_body(blob) };
                found("application/octet-stream", length, Some(digest), full)
            }
            None => error(StatusCode::NOT_FOUND, "BLOB_UNKNOWN", false),
        },
        Route::NotFound => error(StatusCode::NOT_FOUND, "NAME_UNKNOWN", false),
    }
}

/// Serves one accepted connection with bounded heads and lifetime.
pub(super) async fn connection(
    stream: tokio::net::TcpStream,
    images: Arc<HeldImages>,
    authorities: Arc<Authorities>,
) {
    use hyper_util::rt::{TokioIo, TokioTimer};
    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_HEAD);
    let service = hyper::service::service_fn(move |request: Request<hyper::body::Incoming>| {
        let response = respond(&images, &authorities, &request);
        async move { Ok::<_, Infallible>(response) }
    });
    let _ = tokio::time::timeout(
        CONNECTION_TIMEOUT,
        http.serve_connection(TokioIo::new(stream), service),
    )
    .await;
}
