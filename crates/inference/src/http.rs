//! The HTTPS transport live provider adapters send requests through.
//!
//! hyper and rustls over `ring`, with the operating system's certificate store
//! (why not `reqwest`). One operation, a JSON POST, because that is all the
//! first adapter needs.
//!
//! # HTTPS, except to this machine
//!
//! A provider request carries a credential and workspace content, so it goes
//! over TLS. The one exception is a loopback address, which never leaves the
//! host: the adapter's tests run against a local server there. Any other
//! plain-HTTP URL is refused before a connection is attempted.
//!
//! # Or to this host's network, by a deployment's flag
//!
//! A request may instead be confined to this host's network
//! ([`Reach::ThisNetwork`]): a loopback, private or link-local address, and
//! nothing else, whatever its host's name resolves to, since the transport
//! resolves it through a resolver that keeps only such addresses and connects
//! to nothing it did not keep. Only so confined may plain HTTP go beyond
//! loopback, and only where the deployment's operator set `local_network`. A
//! host named by its address is checked before connecting, since no resolver is
//! asked.
//!
//! # Where it went
//!
//! A response carries the address its connection reached, which
//! [`place_of`] reads as `LOCAL`, `LAN` or `CLOUD`: where a deployment is
//! reached is what its connections reach, not what its endpoint's name
//! suggests.
//!
//! # Bounded
//!
//! The response body is read up to [`MAX_RESPONSE_BYTES`], and the whole
//! exchange is bounded by the caller's timeout, so a misbehaving endpoint can
//! neither exhaust memory nor hold an invocation open forever.

use std::time::Duration;

use async_trait::async_trait;
use http::header::{HeaderName, HeaderValue};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Bytes;

/// The largest response body accepted.
///
/// **Provisional.** A Messages API response is bounded by the requested output
/// tokens, and even a very long answer is a few hundred kilobytes; 16 MiB is
/// far beyond that and still small enough that a hostile endpoint cannot use
/// the body to exhaust the host.
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Where a request may connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Anywhere over HTTPS, and plain HTTP only to a loopback address.
    Anywhere,
    /// Only to an address on this host's network: loopback, private or
    /// link-local.
    ThisNetwork {
        /// Whether plain HTTP is permitted to such an address, beyond
        /// loopback: the deployment's `local_network` flag.
        plain_http: bool,
    },
}

/// What came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// The status code.
    pub status: u16,
    /// Response headers the adapter reads, by lowercase name.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
    /// The address the connection reached, where the transport knows it.
    pub peer: Option<std::net::SocketAddr>,
}

impl HttpResponse {
    /// The first value of header `name`, if present.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A response whose body is read as it arrives: an answer streamed as a
/// provider sends it.
pub struct StreamingResponse {
    /// The status code.
    pub status: u16,
    /// Response headers, by lowercase name.
    pub headers: Vec<(String, String)>,
    /// The address the connection reached, where the transport knows it.
    pub peer: Option<std::net::SocketAddr>,
    /// The body, a chunk at a time. Dropping it abandons the response.
    pub body: BodyChunks,
}

/// A response body's chunks.
pub type BodyChunks =
    std::pin::Pin<Box<dyn futures_core::Stream<Item = Result<Vec<u8>, TransportError>> + Send>>;

impl std::fmt::Debug for StreamingResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamingResponse")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl StreamingResponse {
    /// The first value of header `name`, if present.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The whole body, read up to [`MAX_RESPONSE_BYTES`], as a response
    /// read at once: for an error, which is read whole and normalized as
    /// any other is.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Read`] when the body cannot be read or is
    /// too large.
    pub async fn collect(self) -> Result<HttpResponse, TransportError> {
        use futures_util::StreamExt as _;
        let Self {
            status,
            headers,
            peer,
            mut body,
        } = self;
        let mut bytes = Vec::new();
        while let Some(chunk) = body.next().await {
            bytes.extend_from_slice(&chunk?);
            if bytes.len() > MAX_RESPONSE_BYTES {
                return Err(TransportError::Read("the response is too large".into()));
            }
        }
        Ok(HttpResponse {
            status,
            headers,
            body: bytes,
            peer,
        })
    }
}

/// Why no response arrived.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// The request was refused before it was sent.
    #[error("refused before sending: {0}")]
    Refused(String),
    /// The connection could not be made, or failed.
    #[error("connection failed: {0}")]
    Connect(String),
    /// The exchange did not finish in time.
    #[error("timed out after {0:?}")]
    Timeout(Duration),
    /// A request confined to this host's network named a host that
    /// resolves to no address there: refused before connecting, and where
    /// the host is, as far as the request could tell.
    #[error("refused before connecting: {0}")]
    OutsideThisNetwork(String),
    /// The response could not be read.
    #[error("the response could not be read: {0}")]
    Read(String),
}

/// A JSON-over-HTTPS POST. A seam, so an adapter can be tested against a
/// local server without a certificate.
#[async_trait]
pub trait HttpTransport: Send + Sync + std::fmt::Debug {
    /// POST `body` to `url` with `headers`, within `timeout`, connecting
    /// only where `reach` permits.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] when no complete response arrived, and
    /// [`TransportError::Refused`] when `reach` does not permit `url`.
    async fn post(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        body: Vec<u8>,
        timeout: Duration,
        reach: Reach,
    ) -> Result<HttpResponse, TransportError>;

    /// GET `url` with `headers`, within `timeout`, connecting only where
    /// `reach` permits: an issuer's published keys, or a list of models. The
    /// default refuses, for a transport that only posts, as a test's may.
    ///
    /// # Errors
    ///
    /// As [`Self::post`].
    async fn get(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        timeout: Duration,
        reach: Reach,
    ) -> Result<HttpResponse, TransportError> {
        let _ = (url, headers, timeout, reach);
        Err(TransportError::Refused(
            "this transport does not fetch".to_owned(),
        ))
    }

    /// POST as [`Self::post`] does, and return as soon as the response's
    /// head arrives, its body read as it comes. `timeout` bounds the head;
    /// the caller bounds the body.
    ///
    /// The default reads the whole response and hands it over as one chunk,
    /// for a transport that cannot stream, such as a test's.
    ///
    /// # Errors
    ///
    /// As [`Self::post`], for the head.
    async fn post_streaming(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        body: Vec<u8>,
        timeout: Duration,
        reach: Reach,
    ) -> Result<StreamingResponse, TransportError> {
        let response = self.post(url, headers, body, timeout, reach).await?;
        Ok(StreamingResponse {
            status: response.status,
            headers: response.headers,
            peer: response.peer,
            body: Box::pin(futures_util::stream::iter([Ok(response.body)])),
        })
    }
}

type Connector<R> =
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector<R>>;

type Client<R> = hyper_util::client::legacy::Client<Connector<R>, Full<Bytes>>;

/// The real transport.
#[derive(Debug, Clone)]
pub struct HyperTransport {
    client: Client<GaiResolver>,
    /// The same, its every name resolved only to addresses on this host's
    /// network ([`Reach::ThisNetwork`]).
    this_network: Client<ThisNetworkResolver>,
}

use hyper_util::client::legacy::connect::dns::{GaiResolver, Name};

/// Why a name was not resolved for a request confined to this host's
/// network: it has no address there.
#[derive(Debug, thiserror::Error)]
#[error("{0} resolves to no address on this host's network")]
struct OutsideThisNetwork(String);

/// A resolver that keeps, of what the system resolver answers, only the
/// addresses on this host's network, and refuses a name with none.
#[derive(Debug, Clone)]
struct ThisNetworkResolver(GaiResolver);

impl tower_service::Service<Name> for ThisNetworkResolver {
    type Response = std::vec::IntoIter<std::net::SocketAddr>;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let resolving = self.0.call(name.clone());
        Box::pin(async move {
            keep_this_network(name.as_str(), resolving.await?)
                .map(Vec::into_iter)
                .map_err(|outside| Box::new(outside) as Self::Error)
        })
    }
}

/// Of `addrs`, what `name` resolved to, those on this host's network; none
/// is a refusal.
fn keep_this_network(
    name: &str,
    addrs: impl Iterator<Item = std::net::SocketAddr>,
) -> Result<Vec<std::net::SocketAddr>, OutsideThisNetwork> {
    let kept: Vec<_> = addrs.filter(|addr| on_this_network(addr.ip())).collect();
    if kept.is_empty() {
        return Err(OutsideThisNetwork(name.to_owned()));
    }
    Ok(kept)
}

/// Whether `ip` is on this host's network: loopback, private or link-local
/// (`LOCAL` and `LAN`).
#[must_use]
pub fn on_this_network(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| on_this_network(std::net::IpAddr::V4(v4)))
        }
    }
}

/// Where an address is: `LOCAL` for loopback, `LAN` for the rest of this host's
/// network, and `CLOUD` for anything else. An IPv4 address mapped into IPv6 is
/// where the IPv4 address is.
#[must_use]
pub fn place_of(ip: std::net::IpAddr) -> oath_core::inference::PolicyTag {
    use oath_core::inference::PolicyTag;
    let ip = match ip {
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, std::net::IpAddr::V4),
        v4 @ std::net::IpAddr::V4(_) => v4,
    };
    if ip.is_loopback() {
        PolicyTag::Local
    } else if on_this_network(ip) {
        PolicyTag::Lan
    } else {
        PolicyTag::Cloud
    }
}

/// A client over `resolver`, trusting the operating system's certificate
/// store.
fn client<R>(resolver: R) -> Result<Client<R>, TransportError>
where
    Connector<R>: hyper_util::client::legacy::connect::Connect + Clone + Send + Sync + 'static,
{
    let mut http = hyper_util::client::legacy::connect::HttpConnector::new_with_resolver(resolver);
    // The TLS layer above decides the scheme; this one only connects.
    http.enforce_http(false);
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_native_roots(rustls::crypto::ring::default_provider())
        .map_err(|e| TransportError::Refused(format!("no certificate store: {e}")))?
        // Plain HTTP is admitted by the connector so that a loopback test
        // server, or a flagged deployment on this host's network, works;
        // `post` refuses it everywhere else.
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(http);
    Ok(
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build(connector),
    )
}

impl HyperTransport {
    /// A transport trusting the operating system's certificate store.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Refused`] if the certificate store cannot be
    /// read, because a TLS client with no roots would trust nothing, or the
    /// wrong thing.
    pub fn new() -> Result<Self, TransportError> {
        Ok(Self {
            client: client(GaiResolver::new())?,
            this_network: client(ThisNetworkResolver(GaiResolver::new()))?,
        })
    }
}

/// Refuse a URL that would send a request in the clear off this machine.
///
/// # Errors
///
/// Returns [`TransportError::Refused`] for a malformed URL, a scheme other
/// than HTTPS, or plain HTTP to anything but a loopback address.
pub fn check_url(url: &str) -> Result<hyper::Uri, TransportError> {
    let uri: hyper::Uri = url
        .parse()
        .map_err(|e| TransportError::Refused(format!("not a URL: {e}")))?;
    match uri.scheme_str() {
        Some("https") => Ok(uri),
        Some("http") if uri.host().is_some_and(is_loopback) => Ok(uri),
        Some("http") => Err(TransportError::Refused(
            "plain HTTP is allowed only to a loopback address".to_owned(),
        )),
        _ => Err(TransportError::Refused(
            "only HTTPS is supported".to_owned(),
        )),
    }
}

/// Refuse a URL that `reach` does not permit: as [`check_url`] for
/// [`Reach::Anywhere`]; for [`Reach::ThisNetwork`], HTTPS or, where the
/// flag permits it, plain HTTP, to a host whose address, where the URL names
/// one, is on this host's network. A name is resolved at connection, to such
/// addresses only.
///
/// # Errors
///
/// Returns [`TransportError::Refused`] for what `reach` does not permit.
pub fn check_reach(url: &str, reach: Reach) -> Result<hyper::Uri, TransportError> {
    let Reach::ThisNetwork { plain_http } = reach else {
        return check_url(url);
    };
    let uri: hyper::Uri = url
        .parse()
        .map_err(|e| TransportError::Refused(format!("not a URL: {e}")))?;
    let host = uri
        .host()
        .ok_or_else(|| TransportError::Refused("the URL names no host".to_owned()))?;
    match uri.scheme_str() {
        Some("https") => {}
        Some("http") if plain_http || is_loopback(host) => {}
        Some("http") => {
            return Err(TransportError::Refused(
                "plain HTTP is allowed only to a loopback address, or to this host's network \
                 where the deployment's local_network flag permits it"
                    .to_owned(),
            ));
        }
        _ => {
            return Err(TransportError::Refused(
                "only HTTPS is supported".to_owned(),
            ));
        }
    }
    let literal = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = literal.parse::<std::net::IpAddr>()
        && !on_this_network(ip)
    {
        return Err(TransportError::Refused(format!(
            "{ip} is not on this host's network"
        )));
    }
    Ok(uri)
}

fn is_loopback(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[async_trait]
impl HttpTransport for HyperTransport {
    async fn post(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        body: Vec<u8>,
        timeout: Duration,
        reach: Reach,
    ) -> Result<HttpResponse, TransportError> {
        self.whole(hyper::Method::POST, url, headers, body, timeout, reach)
            .await
    }

    async fn get(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        timeout: Duration,
        reach: Reach,
    ) -> Result<HttpResponse, TransportError> {
        self.whole(hyper::Method::GET, url, headers, Vec::new(), timeout, reach)
            .await
    }

    async fn post_streaming(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        body: Vec<u8>,
        timeout: Duration,
        reach: Reach,
    ) -> Result<StreamingResponse, TransportError> {
        let response = tokio::time::timeout(timeout, self.head(url, headers, body, reach))
            .await
            .map_err(|_| TransportError::Timeout(timeout))??;
        Ok(streamed(response))
    }
}

impl HyperTransport {
    /// One request and its whole response, read within `timeout` and at
    /// most [`MAX_RESPONSE_BYTES`].
    async fn whole(
        &self,
        method: hyper::Method,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        body: Vec<u8>,
        timeout: Duration,
        reach: Reach,
    ) -> Result<HttpResponse, TransportError> {
        let uri = check_reach(url, reach)?;
        let mut request = hyper::Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let request = request
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| TransportError::Refused(e.to_string()))?;

        let exchange = async {
            let sent = match reach {
                Reach::Anywhere => self.client.request(request).await,
                Reach::ThisNetwork { .. } => self.this_network.request(request).await,
            };
            let response = sent.map_err(|e| connect_error(&e))?;
            let peer = response
                .extensions()
                .get::<hyper_util::client::legacy::connect::HttpInfo>()
                .map(hyper_util::client::legacy::connect::HttpInfo::remote_addr);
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
            let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
                .collect()
                .await
                .map_err(|e| TransportError::Read(e.to_string()))?
                .to_bytes()
                .to_vec();
            Ok(HttpResponse {
                status,
                headers,
                body,
                peer,
            })
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| TransportError::Timeout(timeout))?
    }

    async fn head(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        body: Vec<u8>,
        reach: Reach,
    ) -> Result<hyper::Response<hyper::body::Incoming>, TransportError> {
        let uri = check_reach(url, reach)?;
        let mut request = hyper::Request::post(uri);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let request = request
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| TransportError::Refused(e.to_string()))?;
        let sent = match reach {
            Reach::Anywhere => self.client.request(request).await,
            Reach::ThisNetwork { .. } => self.this_network.request(request).await,
        };
        sent.map_err(|e| connect_error(&e))
    }
}

/// A streamed response's head, and its body as chunks.
fn streamed(response: hyper::Response<hyper::body::Incoming>) -> StreamingResponse {
    let peer = response
        .extensions()
        .get::<hyper_util::client::legacy::connect::HttpInfo>()
        .map(hyper_util::client::legacy::connect::HttpInfo::remote_addr);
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
    let body = futures_util::stream::unfold(response.into_body(), |mut body| async move {
        loop {
            match body.frame().await? {
                Ok(frame) => {
                    if let Ok(data) = frame.into_data() {
                        return Some((Ok(data.to_vec()), body));
                    }
                }
                Err(e) => return Some((Err(TransportError::Read(e.to_string())), body)),
            }
        }
    });
    StreamingResponse {
        status,
        headers,
        peer,
        body: Box::pin(body),
    }
}

/// A connection's failure, refused where the resolver found the name had no
/// address on this host's network: a configuration that cannot be met, not
/// an outage to retry.
fn connect_error(error: &(dyn std::error::Error + 'static)) -> TransportError {
    let mut source = Some(error);
    while let Some(current) = source {
        if let Some(outside) = current.downcast_ref::<OutsideThisNetwork>() {
            return TransportError::OutsideThisNetwork(outside.to_string());
        }
        source = current.source();
    }
    TransportError::Connect(error.to_string())
}

/// The most redirects a download follows. **Provisional:** a model host
/// redirects once, to its content network; five is generous.
pub const MAX_REDIRECTS: usize = 5;

impl HyperTransport {
    /// Download `url` into `dest`, keeping it only if its SHA-256 is
    /// `expected_sha256` and it is at most `max_bytes`. Redirects are followed
    /// to HTTPS only; the file is written beside `dest` and renamed into
    /// place, so a failed download leaves nothing that looks complete.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] when the file could not be fetched, was too
    /// large, or did not match its digest.
    pub async fn download_verified(
        &self,
        url: &str,
        dest: &std::path::Path,
        expected_sha256: &str,
        max_bytes: u64,
        timeout: Duration,
    ) -> Result<(), TransportError> {
        use sha2::Digest as _;
        use std::io::Write as _;
        let exchange = async {
            // Over HTTPS, every hop; plain HTTP only for a download that
            // began on this machine, as a test's does.
            let local = check_url(url)?.scheme_str() == Some("http");
            let mut url = url.to_owned();
            let mut response = None;
            for _ in 0..=MAX_REDIRECTS {
                let uri = check_url(&url)?;
                if !download_hop_permitted(local, &uri) {
                    return Err(TransportError::Refused(
                        "a download is fetched over HTTPS".to_owned(),
                    ));
                }
                let request = hyper::Request::get(uri.clone())
                    .body(Full::new(Bytes::new()))
                    .map_err(|e| TransportError::Refused(e.to_string()))?;
                let answered = self
                    .client
                    .request(request)
                    .await
                    .map_err(|e| TransportError::Connect(e.to_string()))?;
                if answered.status().is_redirection() {
                    let location = answered
                        .headers()
                        .get(http::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| {
                            TransportError::Read("a redirect without a location".to_owned())
                        })?;
                    url = if location.starts_with('/') {
                        format!(
                            "{}://{}{location}",
                            uri.scheme_str().unwrap_or("https"),
                            uri.authority().map(|a| a.as_str()).unwrap_or_default()
                        )
                    } else {
                        location.to_owned()
                    };
                    continue;
                }
                response = Some(answered);
                break;
            }
            let response =
                response.ok_or_else(|| TransportError::Read("too many redirects".to_owned()))?;
            if !response.status().is_success() {
                return Err(TransportError::Read(format!(
                    "status {}",
                    response.status().as_u16()
                )));
            }
            let partial = dest.with_extension("partial");
            let mut file =
                std::fs::File::create(&partial).map_err(|e| TransportError::Read(e.to_string()))?;
            let mut hasher = sha2::Sha256::new();
            let mut written = 0_u64;
            let mut body = response.into_body();
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(|e| TransportError::Read(e.to_string()))?;
                if let Some(data) = frame.data_ref() {
                    written += data.len() as u64;
                    if written > max_bytes {
                        let _ = std::fs::remove_file(&partial);
                        return Err(TransportError::Read(format!(
                            "larger than {max_bytes} bytes"
                        )));
                    }
                    hasher.update(data);
                    file.write_all(data)
                        .map_err(|e| TransportError::Read(e.to_string()))?;
                }
            }
            file.sync_all()
                .map_err(|e| TransportError::Read(e.to_string()))?;
            let digest: String = hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if digest != expected_sha256 {
                let _ = std::fs::remove_file(&partial);
                return Err(TransportError::Read(format!(
                    "its digest is {digest}, not the {expected_sha256} pinned"
                )));
            }
            std::fs::rename(&partial, dest).map_err(|e| TransportError::Read(e.to_string()))
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| TransportError::Timeout(timeout))?
    }
}

/// Whether a download may fetch `uri`, one hop of it: over HTTPS always, and
/// over plain HTTP only when the download began over plain HTTP, which
/// [`check_url`] allows only to this machine. A redirect never lowers a
/// download begun over HTTPS to plain HTTP.
fn download_hop_permitted(began_plain: bool, uri: &hyper::Uri) -> bool {
    uri.scheme_str() == Some("https") || began_plain
}

#[cfg(test)]
mod tests {
    use super::*;

    // "redirects followed to HTTPS only". A download begun over HTTPS is
    // refused a plain-HTTP hop, even to this machine; one begun over plain HTTP
    // to this machine, a test's, is not.
    #[test]
    fn a_download_begun_over_https_is_never_redirected_to_plain_http() {
        let local = "http://127.0.0.1:8080/model.safetensors".parse().unwrap();
        let secure = "https://huggingface.co/model.safetensors".parse().unwrap();
        assert!(!download_hop_permitted(false, &local));
        assert!(download_hop_permitted(false, &secure));
        assert!(download_hop_permitted(true, &local));
        assert!(download_hop_permitted(true, &secure));
    }

    #[test]
    fn https_is_accepted_anywhere() {
        assert!(check_url("https://api.anthropic.com/v1/messages").is_ok());
    }

    #[test]
    fn plain_http_is_accepted_only_to_this_machine() {
        // A credential and workspace content in the clear must not leave the
        // host.
        for local in [
            "http://127.0.0.1:8080/v1/messages",
            "http://localhost:1/v1/messages",
            "http://[::1]:9/v1/messages",
        ] {
            assert!(check_url(local).is_ok(), "{local}");
        }
        for remote in [
            "http://api.anthropic.com/v1/messages",
            "http://10.0.0.1/v1/messages",
            "http://127.0.0.1.example.com/v1/messages",
            "ftp://api.anthropic.com/",
        ] {
            assert!(
                matches!(check_url(remote), Err(TransportError::Refused(_))),
                "{remote}"
            );
        }
    }

    // Confined to this host's network, plain HTTP goes beyond loopback only by
    // the deployment's flag, and an address off the network is refused before
    // connecting.
    #[test]
    fn this_network_admits_its_own_addresses_and_plain_http_only_by_the_flag() {
        let flagged = Reach::ThisNetwork { plain_http: true };
        let unflagged = Reach::ThisNetwork { plain_http: false };
        for url in [
            "http://192.168.1.20:8000/v1/chat/completions",
            "http://10.0.0.5/v1",
            "http://[fd00::5]:8000/v1",
            "http://gpu-box.lan:8000/v1",
            "https://192.168.1.20/v1",
            "http://127.0.0.1:8080/v1",
        ] {
            assert!(check_reach(url, flagged).is_ok(), "{url}");
        }
        assert!(check_reach("http://192.168.1.20:8000/v1", unflagged).is_err());
        assert!(check_reach("https://192.168.1.20:8000/v1", unflagged).is_ok());
        assert!(check_reach("http://127.0.0.1:8000/v1", unflagged).is_ok());
        for off in [
            "http://8.8.8.8/v1",
            "https://8.8.8.8/v1",
            "https://[2001:db8::1]/v1",
        ] {
            assert!(
                matches!(check_reach(off, flagged), Err(TransportError::Refused(_))),
                "{off}"
            );
        }
        assert!(check_reach("http://10.0.0.5/v1", Reach::Anywhere).is_err());
    }

    #[test]
    fn this_hosts_network_is_loopback_private_and_link_local() {
        for on in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.0.9",
            "169.254.1.1",
            "::1",
            "fd12::1",
            "fe80::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(on_this_network(on.parse().unwrap()), "{on}");
        }
        for off in ["8.8.8.8", "100.64.0.1", "2001:db8::1", "::ffff:8.8.8.8"] {
            assert!(!on_this_network(off.parse().unwrap()), "{off}");
        }
    }

    // A name is confined at connection, by the resolver: of what it resolves
    // to, only addresses on this host's network are kept, and a name with none
    // is refused, a configuration to fix rather than an outage to retry.
    #[test]
    fn a_name_resolved_off_this_network_is_refused_not_connected_to() {
        let addr = |text: &str| -> std::net::SocketAddr { text.parse().unwrap() };
        assert_eq!(
            keep_this_network(
                "mixed.example",
                [addr("8.8.8.8:80"), addr("192.168.1.5:80")].into_iter()
            )
            .unwrap(),
            [addr("192.168.1.5:80")],
            "only the address on this network is connected to"
        );
        let outside =
            keep_this_network("public.example", [addr("8.8.8.8:80")].into_iter()).unwrap_err();
        #[derive(Debug, thiserror::Error)]
        #[error("connecting failed")]
        struct Wrapping(#[source] OutsideThisNetwork);
        assert!(matches!(
            connect_error(&Wrapping(outside)),
            TransportError::OutsideThisNetwork(message) if message.contains("public.example")
        ));
    }

    #[tokio::test]
    async fn the_network_resolver_keeps_localhosts_loopback_addresses() {
        use tower_service::Service as _;
        let local = ThisNetworkResolver(GaiResolver::new())
            .call("localhost".parse::<Name>().unwrap())
            .await
            .expect("localhost resolves to loopback")
            .collect::<Vec<_>>();
        assert!(
            !local.is_empty() && local.iter().all(|a| a.ip().is_loopback()),
            "{local:?}"
        );
    }

    // Where a connection went is read from its address.
    #[test]
    fn an_address_is_local_on_the_network_or_in_the_cloud() {
        use oath_core::inference::PolicyTag;
        for (ip, place) in [
            ("127.0.0.1", PolicyTag::Local),
            ("::1", PolicyTag::Local),
            ("::ffff:127.0.0.1", PolicyTag::Local),
            ("192.168.1.20", PolicyTag::Lan),
            ("10.0.0.5", PolicyTag::Lan),
            ("169.254.0.7", PolicyTag::Lan),
            ("fd00::5", PolicyTag::Lan),
            ("fe80::1", PolicyTag::Lan),
            ("::ffff:192.168.1.1", PolicyTag::Lan),
            ("8.8.8.8", PolicyTag::Cloud),
            ("100.64.0.1", PolicyTag::Cloud),
            ("2001:db8::1", PolicyTag::Cloud),
            ("::ffff:8.8.8.8", PolicyTag::Cloud),
        ] {
            assert_eq!(place_of(ip.parse().unwrap()), place, "{ip}");
        }
    }

    #[test]
    fn the_transport_can_be_built_from_the_system_store() {
        HyperTransport::new().expect("the operating system's certificate store is readable");
    }
}
