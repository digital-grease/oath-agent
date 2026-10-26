//! The HTTP the host's remote extensions speak over: an MCP server's
//! streamable HTTP, a remote agent's A2A, and a telemetry exporter's
//! destination.
//!
//! [`HttpClient`] is a seam, so each protocol can be tested without a
//! server; [`HyperClient`] is the real one: hyper and rustls over `ring`,
//! with the operating system's certificate store, as the provider adapters'.
//! Its own here, not shared with them, because `oath-extensions` may not depend
//! on `oath-inference`.
//!
//! HTTPS always, except to a loopback address. A failure says whether the
//! request could have reached the server: [`HttpError::sent_maybe`] is what
//! tells a lost answer to an effect apart from an effect never asked for.

use std::collections::VecDeque;
use std::time::Duration;

use async_trait::async_trait;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};

/// Why a request got no answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HttpError {
    /// The URL is not one the host sends to; nothing was sent.
    #[error("{0}")]
    Url(String),
    /// A header's name is not one HTTP allows; nothing was sent.
    #[error("a header name that is not valid")]
    HeaderName,
    /// A header's value is not one HTTP allows, a credential's perhaps;
    /// nothing was sent.
    #[error("a header value that is not valid")]
    HeaderValue,
    /// No connection was made; nothing was sent.
    #[error("no connection was made: {0}")]
    Connect(String),
    /// The exchange failed after a connection was made: the request may
    /// have reached the server.
    #[error("the exchange failed: {0}")]
    Transport(String),
    /// No answer in time: the request may have reached the server.
    #[error("no answer in time")]
    Timeout,
    /// More than a bound allows.
    #[error("more than the bound on {0}")]
    TooLarge(&'static str),
}

impl HttpError {
    /// Whether the request may have reached the server: anything after a
    /// connection was made.
    #[must_use]
    pub const fn sent_maybe(&self) -> bool {
        matches!(self, Self::Transport(_) | Self::Timeout | Self::TooLarge(_))
    }
}

/// A response, its body read a chunk at a time.
pub struct HttpReply {
    /// The status code.
    pub status: u16,
    /// Headers, by lowercase name.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Box<dyn Chunks>,
}

impl std::fmt::Debug for HttpReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpReply")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl HttpReply {
    /// The header `name`'s value, if it was sent.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Its media type, lowercased, without parameters; empty when none was
    /// sent.
    #[must_use]
    pub fn media_type(&self) -> String {
        self.header("content-type")
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    }
}

/// A body, a chunk at a time.
#[async_trait]
pub trait Chunks: Send {
    /// The next chunk, or `None` at the end.
    async fn next(&mut self) -> Option<Result<Vec<u8>, HttpError>>;
}

/// HTTP requests. A seam, so a protocol can be tested without a server.
#[async_trait]
pub trait HttpClient: Send + Sync + std::fmt::Debug {
    /// POST `body` to `url` with `headers`.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError`] when no response arrives.
    async fn post(
        &self,
        url: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<HttpReply, HttpError>;

    /// GET `url` with `headers`.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError`] when no response arrives.
    async fn get(&self, url: &str, headers: Vec<(String, String)>) -> Result<HttpReply, HttpError>;
}

/// Read a whole body, refusing one longer than `limit` bytes.
///
/// # Errors
///
/// Returns the body's error, or [`HttpError::TooLarge`].
pub async fn read_all(body: &mut dyn Chunks, limit: usize) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    while let Some(chunk) = body.next().await {
        out.extend_from_slice(&chunk?);
        if out.len() > limit {
            return Err(HttpError::TooLarge("a response body"));
        }
    }
    Ok(out)
}

/// Server-sent events, parsed as they arrive: each event's `data` lines,
/// joined. A comment, an `event:` or an `id:` line is read past; nothing
/// here resumes a stream.
#[derive(Debug)]
pub struct EventStream {
    buffer: Vec<u8>,
    ready: VecDeque<String>,
    limit: usize,
}

impl EventStream {
    /// A parser refusing an event longer than `limit` bytes.
    #[must_use]
    pub const fn new(limit: usize) -> Self {
        Self {
            buffer: Vec::new(),
            ready: VecDeque::new(),
            limit,
        }
    }

    /// Take `chunk` in, making ready every event it completes.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::Transport`] for an event that is not UTF-8, and
    /// [`HttpError::TooLarge`] for one longer than the limit.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), HttpError> {
        self.buffer.extend_from_slice(chunk);
        while let Some((end, skip)) = self.find_boundary() {
            let event: Vec<u8> = self.buffer.drain(..end + skip).take(end).collect();
            let text = String::from_utf8(event)
                .map_err(|_| HttpError::Transport("an event that is not UTF-8".into()))?;
            let data: Vec<&str> = text
                .lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .map(|d| d.strip_prefix(' ').unwrap_or(d))
                .collect();
            if !data.is_empty() {
                self.ready.push_back(data.join("\n"));
            }
        }
        if self.buffer.len() > self.limit {
            return Err(HttpError::TooLarge("an event"));
        }
        Ok(())
    }

    /// Where the first event ends, and how long its blank-line boundary is.
    fn find_boundary(&self) -> Option<(usize, usize)> {
        let b = &self.buffer;
        (0..b.len()).find_map(|i| {
            if b[i..].starts_with(b"\r\n\r\n") {
                Some((i, 4))
            } else if b[i..].starts_with(b"\n\n") {
                Some((i, 2))
            } else {
                None
            }
        })
    }

    /// The next event's data, once one is complete.
    pub fn next_data(&mut self) -> Option<String> {
        self.ready.pop_front()
    }
}

type Connector = hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>;

/// How long a connection may take to answer with its headers.
/// **Provisional**: a request's own timeout bounds the whole exchange; this
/// bounds a server that accepts and never answers.
pub const HEADERS_TIMEOUT: Duration = Duration::from_secs(60);

/// Headers that are each protocol's own and never carry a credential; every
/// other is kept out of any debug rendering and out of HPACK's table.
const PLAIN_HEADERS: &[&str] = &[
    "content-type",
    "accept",
    "mcp-protocol-version",
    "mcp-session-id",
    "a2a-version",
];

/// The real client.
#[derive(Debug, Clone)]
pub struct HyperClient {
    client: hyper_util::client::legacy::Client<Connector, Full<Bytes>>,
}

impl HyperClient {
    /// A client trusting the operating system's certificate store.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::Connect`] if the certificate store cannot be
    /// read.
    pub fn new() -> Result<Self, HttpError> {
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_native_roots(rustls::crypto::ring::default_provider())
            .map_err(|e| HttpError::Connect(format!("no certificate store: {e}")))?
            // Plain HTTP for a loopback server only; `check_url` refuses it
            // anywhere else.
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build();
        Ok(Self {
            client: hyper_util::client::legacy::Client::builder(
                hyper_util::rt::TokioExecutor::new(),
            )
            .build(connector),
        })
    }

    async fn send(
        &self,
        method: hyper::Method,
        url: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<HttpReply, HttpError> {
        let uri = check_url(url)?;
        let mut request = hyper::Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            let name = http::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| HttpError::HeaderName)?;
            let mut value =
                http::header::HeaderValue::from_str(&value).map_err(|_| HttpError::HeaderValue)?;
            if !PLAIN_HEADERS.contains(&name.as_str()) {
                value.set_sensitive(true);
            }
            request = request.header(name, value);
        }
        let request = request
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| HttpError::Url(e.to_string()))?;
        let response = tokio::time::timeout(HEADERS_TIMEOUT, self.client.request(request))
            .await
            .map_err(|_| HttpError::Timeout)?
            .map_err(|e| {
                if e.is_connect() {
                    HttpError::Connect(e.to_string())
                } else {
                    HttpError::Transport(e.to_string())
                }
            })?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter_map(|(n, v)| {
                v.to_str()
                    .ok()
                    .map(|v| (n.as_str().to_owned(), v.to_owned()))
            })
            .collect();
        Ok(HttpReply {
            status,
            headers,
            body: Box::new(Body(response.into_body())),
        })
    }
}

fn loopback(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// The URL, if it is HTTPS, or HTTP to a loopback address.
///
/// # Errors
///
/// Returns [`HttpError::Url`] for any other URL.
pub fn check_url(url: &str) -> Result<hyper::Uri, HttpError> {
    let uri: hyper::Uri = url
        .parse()
        .map_err(|_| HttpError::Url("not a URL".into()))?;
    match uri.scheme_str() {
        Some("https") => Ok(uri),
        Some("http") if uri.host().is_some_and(loopback) => Ok(uri),
        _ => Err(HttpError::Url(
            "a remote server is reached over HTTPS, except on this machine".into(),
        )),
    }
}

struct Body(Incoming);

#[async_trait]
impl Chunks for Body {
    async fn next(&mut self) -> Option<Result<Vec<u8>, HttpError>> {
        loop {
            match self.0.frame().await? {
                Ok(frame) => {
                    if let Ok(data) = frame.into_data() {
                        return Some(Ok(data.to_vec()));
                    }
                }
                Err(e) => return Some(Err(HttpError::Transport(e.to_string()))),
            }
        }
    }
}

#[async_trait]
impl HttpClient for HyperClient {
    async fn post(
        &self,
        url: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<HttpReply, HttpError> {
        self.send(hyper::Method::POST, url, headers, body).await
    }

    async fn get(&self, url: &str, headers: Vec<(String, String)>) -> Result<HttpReply, HttpError> {
        self.send(hyper::Method::GET, url, headers, Vec::new())
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_parsed_as_they_arrive() {
        let mut events = EventStream::new(1024);
        events.push(b"event: message\ndata: {\"a\":").unwrap();
        assert_eq!(events.next_data(), None);
        events
            .push(b"1}\n\n: comment\n\ndata: x\r\ndata: y\r\n\r\n")
            .unwrap();
        assert_eq!(events.next_data().as_deref(), Some("{\"a\":1}"));
        assert_eq!(events.next_data().as_deref(), Some("x\ny"));
        assert_eq!(events.next_data(), None);
    }

    #[test]
    fn an_event_longer_than_its_bound_is_refused() {
        let mut events = EventStream::new(8);
        assert_eq!(
            events.push(b"data: 0123456789"),
            Err(HttpError::TooLarge("an event"))
        );
    }

    // Only a failure after a connection was made may have reached the server.
    #[test]
    fn only_a_failure_after_connecting_may_have_reached_the_server() {
        assert!(!HttpError::Url(String::new()).sent_maybe());
        assert!(!HttpError::HeaderValue.sent_maybe());
        assert!(!HttpError::Connect(String::new()).sent_maybe());
        assert!(HttpError::Transport(String::new()).sent_maybe());
        assert!(HttpError::Timeout.sent_maybe());
    }

    #[test]
    fn only_https_or_loopback_http_is_sent_to() {
        assert!(check_url("http://mcp.example.com/mcp").is_err());
        assert!(check_url("https://mcp.example.com/mcp").is_ok());
        assert!(check_url("http://127.0.0.1:1/mcp").is_ok());
        assert!(check_url("http://[::1]:1/mcp").is_ok());
        assert!(check_url("ftp://x/").is_err());
    }
}
