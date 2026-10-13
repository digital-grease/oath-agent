//! The real HTTP client: hyper and rustls over `ring`, with the operating
//! system's certificate store, as the provider adapters'. Its own here, not
//! shared, because `oath-extensions` may not depend on `oath-inference`.

use std::time::Duration;

use async_trait::async_trait;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};

use super::http::{Chunks, HttpClient, HttpReply};
use super::jsonrpc::McpError;

type Connector = hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>;

/// How long a connection may take to answer with its headers.
/// **Provisional**: a request's own timeout bounds the whole exchange; this
/// bounds a server that accepts and never answers.
pub const HEADERS_TIMEOUT: Duration = Duration::from_secs(60);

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
    /// Returns [`McpError::Transport`] if the certificate store cannot be
    /// read.
    pub fn new() -> Result<Self, McpError> {
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_native_roots(rustls::crypto::ring::default_provider())
            .map_err(|e| McpError::Transport(format!("no certificate store: {e}")))?
            // Plain HTTP for a loopback server only; `post` refuses it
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
/// Returns [`McpError::Transport`] for any other URL.
pub fn check_url(url: &str) -> Result<hyper::Uri, McpError> {
    let uri: hyper::Uri = url
        .parse()
        .map_err(|_| McpError::Transport("not a URL".into()))?;
    match uri.scheme_str() {
        Some("https") => Ok(uri),
        Some("http") if uri.host().is_some_and(loopback) => Ok(uri),
        _ => Err(McpError::Transport(
            "a remote server is reached over HTTPS, except on this machine".into(),
        )),
    }
}

struct Body(Incoming);

#[async_trait]
impl Chunks for Body {
    async fn next(&mut self) -> Option<Result<Vec<u8>, McpError>> {
        loop {
            match self.0.frame().await? {
                Ok(frame) => {
                    if let Ok(data) = frame.into_data() {
                        return Some(Ok(data.to_vec()));
                    }
                }
                Err(e) => return Some(Err(McpError::Transport(e.to_string()))),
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
    ) -> Result<HttpReply, McpError> {
        let uri = check_url(url)?;
        let mut request = hyper::Request::post(uri);
        for (name, value) in headers {
            let name = http::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| McpError::Transport("a header name that is not valid".into()))?;
            let mut value = http::header::HeaderValue::from_str(&value)
                .map_err(|_| McpError::Credential("a header value that is not valid".into()))?;
            // Every header but the protocol's own may carry the credential:
            // kept out of any debug rendering and out of HPACK's table.
            if !matches!(
                name.as_str(),
                "content-type" | "accept" | "mcp-protocol-version" | "mcp-session-id"
            ) {
                value.set_sensitive(true);
            }
            request = request.header(name, value);
        }
        let request = request
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| McpError::Transport(e.to_string()))?;
        let response = tokio::time::timeout(HEADERS_TIMEOUT, self.client.request(request))
            .await
            .map_err(|_| McpError::Timeout)?
            .map_err(|e| McpError::Transport(e.to_string()))?;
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
