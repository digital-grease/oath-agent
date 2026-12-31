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
//! # Or only to public addresses, for a URL a remote server chose
//!
//! A request may instead be held to public addresses ([`Reach::Public`]):
//! every address its host's name resolves to is judged by the domain's
//! address classes (`oath_core::address`), the name refused when any is
//! refused, and the connection made only to an address judged. A fetch the
//! host makes of a URL a remote MCP server named, its protected resource or
//! authorization server metadata, is so held, beside only the local classes
//! the integration's own URL is. Plain HTTP is then allowed only to a loopback
//! address, and only where loopback is among those classes.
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
    /// Only to a public address, or one of the local classes `also` names:
    /// those the integration a person configured is itself. HTTPS, and plain
    /// HTTP only to loopback where `also` names it.
    Public {
        /// The refused classes this request may still reach.
        also: oath_core::address::ClassSet,
    },
    /// Only to this one address, which the URL names itself: where a cloud's machine answers
    /// who it is. Plain HTTP, as each serves it there.
    Only(std::net::IpAddr),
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

impl From<HttpResponse> for StreamingResponse {
    fn from(whole: HttpResponse) -> Self {
        Self {
            status: whole.status,
            headers: whole.headers,
            peer: whole.peer,
            body: Box::pin(futures_util::stream::once(async move { Ok(whole.body) })),
        }
    }
}

/// Why no response arrived.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// The request was refused before it was sent.
    #[error("refused before sending: {0}")]
    Refused(String),
    /// The connection could not be made: nothing was sent.
    #[error("connection failed: {0}")]
    Connect(String),
    /// The connection was made and then failed before a response arrived:
    /// the request may have been sent, and billed.
    #[error("connection failed once made: {0}")]
    Interrupted(String),
    /// The exchange did not finish in time.
    #[error("timed out after {0:?}")]
    Timeout(Duration),
    /// The request was taken, and nothing of its answer came for as long as the
    /// first of it may take.
    #[error("nothing of the answer came for {0:?}, the bound on its first event")]
    Silent(Duration),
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

    /// GET as [`Self::get`] does, reading at most `limit` bytes of the
    /// body: a document the host bounds below [`MAX_RESPONSE_BYTES`], such
    /// as a server's metadata. The default reads it whole and refuses it after,
    /// for a transport that cannot stop early, as a test's.
    ///
    /// # Errors
    ///
    /// As [`Self::get`], and [`TransportError::Read`] for a body past
    /// `limit`.
    async fn get_limited(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        timeout: Duration,
        reach: Reach,
        limit: usize,
    ) -> Result<HttpResponse, TransportError> {
        let response = self.get(url, headers, timeout, reach).await?;
        if response.body.len() > limit {
            return Err(too_large(limit));
        }
        Ok(response)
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

    /// Open a connection at `url`, `https` or `http` as a request's, over which both sides
    /// speak ([`crate::socket`]), within `timeout`, connecting only where `reach` permits. The
    /// default refuses, for a transport that makes none.
    ///
    /// # Errors
    ///
    /// As [`Self::post`].
    async fn connect(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        timeout: Duration,
        reach: Reach,
    ) -> Result<crate::socket::Answered, TransportError> {
        let _ = (url, headers, timeout, reach);
        Err(TransportError::Refused(
            "this transport keeps no connection".to_owned(),
        ))
    }
}

/// What a body past a caller's bound is.
fn too_large(limit: usize) -> TransportError {
    TransportError::Read(format!("the response is larger than {limit} bytes"))
}

type Connector<R> =
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector<R>>;

type Client<R> = hyper_util::client::legacy::Client<Connector<R>, Full<Bytes>>;

/// The real transport.
#[derive(Debug, Clone)]
pub struct HyperTransport {
    client: Client<GaiResolver>,
    /// The same, speaking HTTP/1.1 alone, by which a connection becomes one over which both
    /// sides speak: made when first needed.
    upgrading: std::sync::Arc<std::sync::OnceLock<Client<GaiResolver>>>,
    upgrading_here: std::sync::Arc<std::sync::OnceLock<Client<ThisNetworkResolver>>>,
    /// The same, its every name resolved only to addresses on this host's
    /// network ([`Reach::ThisNetwork`]).
    this_network: Client<ThisNetworkResolver>,
    /// The same, its every name resolved only to public addresses and those
    /// of the classes a [`Reach::Public`] names: one client for each set,
    /// made when first needed.
    public: std::sync::Arc<
        std::sync::Mutex<
            std::collections::HashMap<oath_core::address::ClassSet, Client<PublicResolver>>,
        >,
    >,
}

use hyper_util::client::legacy::connect::CaptureConnection;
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

/// Why a name was not resolved for a request held to public addresses: it
/// resolves to an address of a class the request may not reach.
#[derive(Debug, thiserror::Error)]
#[error("{0} resolves to {1}, an address this request may not reach")]
struct AddressRefused(String, std::net::IpAddr);

/// A resolver that refuses a name when any address it resolves to is of a
/// refused class its set does not allow, and otherwise answers them all
/// (judges a name).
#[derive(Debug, Clone)]
struct PublicResolver {
    inner: GaiResolver,
    also: oath_core::address::ClassSet,
}

impl tower_service::Service<Name> for PublicResolver {
    type Response = std::vec::IntoIter<std::net::SocketAddr>;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let resolving = self.inner.call(name.clone());
        let also = self.also;
        Box::pin(async move {
            keep_allowed(name.as_str(), resolving.await?, also)
                .map(Vec::into_iter)
                .map_err(|refused| Box::new(refused) as Self::Error)
        })
    }
}

/// Of `addrs`, what `name` resolved to: all of them, canonical, when `also`
/// allows every one; a refusal naming the first it does not. A name that
/// resolves to nothing is refused too, as nothing judged can be connected
/// to.
fn keep_allowed(
    name: &str,
    addrs: impl Iterator<Item = std::net::SocketAddr>,
    also: oath_core::address::ClassSet,
) -> Result<Vec<std::net::SocketAddr>, AddressRefused> {
    let mut kept = Vec::new();
    for addr in addrs {
        let ip = oath_core::address::canonical(addr.ip());
        if !also.allows(ip) {
            return Err(AddressRefused(name.to_owned(), ip));
        }
        kept.push(std::net::SocketAddr::new(ip, addr.port()));
    }
    if kept.is_empty() {
        return Err(AddressRefused(
            name.to_owned(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        ));
    }
    Ok(kept)
}

/// The classes the host of `url` is in, of those a [`Reach::Public`] may
/// lend: its literal address's, or every address its name resolves to. For
/// an integration a person configured, whose metadata may then be fetched
/// there too.
///
/// # Errors
///
/// Returns [`TransportError::Refused`] for a URL with no host, and
/// [`TransportError::Connect`] when its name cannot be resolved.
pub async fn classes_of(url: &str) -> Result<oath_core::address::ClassSet, TransportError> {
    let uri: hyper::Uri = url
        .parse()
        .map_err(|e| TransportError::Refused(format!("not a URL: {e}")))?;
    let host = uri
        .host()
        .ok_or_else(|| TransportError::Refused("the URL names no host".to_owned()))?;
    let literal = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = literal.parse::<std::net::IpAddr>() {
        return Ok(oath_core::address::ClassSet::of([ip]));
    }
    let port = uri.port_u16().unwrap_or(443);
    let addrs = tokio::net::lookup_host((literal, port))
        .await
        .map_err(|e| TransportError::Connect(format!("{literal} could not be resolved: {e}")))?;
    Ok(oath_core::address::ClassSet::of(addrs.map(|a| a.ip())))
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

/// How long a connection says nothing before its other end is asked whether it
/// is still there. **Provisional**: well inside the time a middlebox forgets an
/// idle connection in.
const ASK_AFTER: Duration = Duration::from_secs(30);

/// How long between asking again, where nothing answered. **Provisional**.
const ASK_EVERY: Duration = Duration::from_secs(10);

/// How many times it is asked before the connection is given up.
/// **Provisional**.
const ASK_TIMES: u32 = 3;

/// A client over `resolver`, trusting the operating system's certificate
/// store.
fn client<R>(resolver: R) -> Result<Client<R>, TransportError>
where
    Connector<R>: hyper_util::client::legacy::connect::Connect + Clone + Send + Sync + 'static,
{
    client_of(resolver, true)
}

/// As [`client`], speaking HTTP/2 too only where `both`.
fn client_of<R>(resolver: R, both: bool) -> Result<Client<R>, TransportError>
where
    Connector<R>: hyper_util::client::legacy::connect::Connect + Clone + Send + Sync + 'static,
{
    let mut http = hyper_util::client::legacy::connect::HttpConnector::new_with_resolver(resolver);
    // The TLS layer above decides the scheme; this one only connects.
    http.enforce_http(false);
    // A connection whose other end is gone is found out while nothing is said
    // on it, so an answer long in coming can be waited for without a dead one
    // being waited for too.
    http.set_keepalive(Some(ASK_AFTER));
    http.set_keepalive_interval(Some(ASK_EVERY));
    http.set_keepalive_retries(Some(ASK_TIMES));
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_native_roots(rustls::crypto::ring::default_provider())
        .map_err(|e| TransportError::Refused(format!("no certificate store: {e}")))?
        // Plain HTTP is admitted by the connector so that a loopback test
        // server, or a flagged deployment on this host's network, works;
        // `post` refuses it everywhere else.
        .https_or_http()
        .enable_http1();
    let connector = if both {
        connector.enable_http2().wrap_connector(http)
    } else {
        connector.wrap_connector(http)
    };
    Ok(
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .timer(hyper_util::rt::TokioTimer::new())
            .http2_keep_alive_interval(Some(ASK_AFTER))
            .http2_keep_alive_timeout(ASK_EVERY * ASK_TIMES)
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
            upgrading: std::sync::Arc::default(),
            upgrading_here: std::sync::Arc::default(),
            public: std::sync::Arc::default(),
        })
    }

    /// The client held to public addresses and those of `also`.
    fn public_client(
        &self,
        also: oath_core::address::ClassSet,
    ) -> Result<Client<PublicResolver>, TransportError> {
        let mut clients = self
            .public
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(found) = clients.get(&also) {
            return Ok(found.clone());
        }
        let made = client(PublicResolver {
            inner: GaiResolver::new(),
            also,
        })?;
        clients.insert(also, made.clone());
        Ok(made)
    }

    /// Send `request` through the client `reach` names, `captured` saying
    /// whether a connection took it.
    async fn send(
        &self,
        request: hyper::Request<Full<Bytes>>,
        reach: Reach,
        captured: &CaptureConnection,
    ) -> Result<hyper::Response<hyper::body::Incoming>, TransportError> {
        let sent = match reach {
            Reach::Anywhere => self.client.request(request).await,
            // One that names its address resolves nothing.
            Reach::ThisNetwork { .. } | Reach::Only(_) => self.this_network.request(request).await,
            Reach::Public { also } => self.public_client(also)?.request(request).await,
        };
        // A request no connection took was never sent: the connector failed,
        // or the connection failed its handshake. Once one took it, it may
        // have been written before the failure.
        sent.map_err(|e| {
            if e.is_connect() || captured.connection_metadata().is_none() {
                connect_error(&e)
            } else {
                TransportError::Interrupted(said_of(&e))
            }
        })
    }
}

/// A POST of `body` to `url` with `headers`, refused where `reach` does not
/// permit `url`.
fn post_request(
    url: &str,
    headers: Vec<(HeaderName, HeaderValue)>,
    body: Vec<u8>,
    reach: Reach,
) -> Result<hyper::Request<Full<Bytes>>, TransportError> {
    let uri = check_reach(url, reach)?;
    let mut request = hyper::Request::post(uri);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    request
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| TransportError::Refused(e.to_string()))
}

/// `request`, watched for the connection that takes it: one connected and
/// ready, about to write it. Nothing is captured for a request no connection
/// took, which was never sent.
fn watched(request: &mut hyper::Request<Full<Bytes>>) -> CaptureConnection {
    hyper_util::client::legacy::connect::capture_connection(request)
}

/// An exchange that ran out of `timeout`: a connection never made, so a
/// request never sent, where no connection took it, and a timeout otherwise.
fn timed_out(captured: &CaptureConnection, timeout: Duration) -> TransportError {
    if captured.connection_metadata().is_none() {
        TransportError::Connect(format!("no connection was made within {timeout:?}"))
    } else {
        TransportError::Timeout(timeout)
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
    let plain_http = match reach {
        Reach::Anywhere => return check_url(url),
        Reach::Public { also } => return check_public(url, also),
        Reach::Only(only) => return check_only(url, only),
        Reach::ThisNetwork { plain_http } => plain_http,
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

/// Refuse a URL that names anything but `only`, on HTTP's own port.
fn check_only(url: &str, only: std::net::IpAddr) -> Result<hyper::Uri, TransportError> {
    let uri: hyper::Uri = url
        .parse()
        .map_err(|e| TransportError::Refused(format!("not a URL: {e}")))?;
    let named = match only {
        std::net::IpAddr::V4(ip) => ip.to_string(),
        std::net::IpAddr::V6(ip) => format!("[{ip}]"),
    };
    if uri.scheme_str() != Some("http") || uri.authority().map(|a| a.as_str()) != Some(&named) {
        return Err(TransportError::Refused(format!(
            "this request goes to {only} alone"
        )));
    }
    Ok(uri)
}

/// Refuse a URL a [`Reach::Public`] does not permit: anything but HTTPS,
/// or plain HTTP to a loopback host where `also` names loopback; and a host
/// named by an address `also` does not allow. A name is judged as it is
/// resolved.
///
/// # Errors
///
/// Returns [`TransportError::Refused`] for what it does not permit.
pub fn check_public(
    url: &str,
    also: oath_core::address::ClassSet,
) -> Result<hyper::Uri, TransportError> {
    use oath_core::address::RefusedClass;
    let uri: hyper::Uri = url
        .parse()
        .map_err(|e| TransportError::Refused(format!("not a URL: {e}")))?;
    let host = uri
        .host()
        .ok_or_else(|| TransportError::Refused("the URL names no host".to_owned()))?;
    match uri.scheme_str() {
        Some("https") => {}
        Some("http") if is_loopback(host) && also.contains(RefusedClass::Loopback) => {}
        Some("http") => {
            return Err(TransportError::Refused(
                "plain HTTP is allowed only to a loopback address, for an integration on this \
                 machine"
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
        && !also.allows(ip)
    {
        return Err(TransportError::Refused(format!(
            "{ip} is an address this request may not reach"
        )));
    }
    Ok(uri)
}

/// Whether `url` is of this machine itself, whose requests cross no network.
#[must_use]
pub fn is_this_machine(url: &str) -> bool {
    url.parse::<http::Uri>()
        .is_ok_and(|uri| uri.host().is_some_and(is_loopback))
}

fn is_loopback(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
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
        self.whole(
            hyper::Method::POST,
            url,
            headers,
            body,
            timeout,
            reach,
            MAX_RESPONSE_BYTES,
        )
        .await
    }

    async fn get(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        timeout: Duration,
        reach: Reach,
    ) -> Result<HttpResponse, TransportError> {
        self.whole(
            hyper::Method::GET,
            url,
            headers,
            Vec::new(),
            timeout,
            reach,
            MAX_RESPONSE_BYTES,
        )
        .await
    }

    async fn get_limited(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        timeout: Duration,
        reach: Reach,
        limit: usize,
    ) -> Result<HttpResponse, TransportError> {
        self.whole(
            hyper::Method::GET,
            url,
            headers,
            Vec::new(),
            timeout,
            reach,
            limit.min(MAX_RESPONSE_BYTES),
        )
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
        let mut request = post_request(url, headers, body, reach)?;
        let captured = watched(&mut request);
        let response = tokio::time::timeout(timeout, self.send(request, reach, &captured))
            .await
            .map_err(|_| timed_out(&captured, timeout))??;
        Ok(streamed(response))
    }

    async fn connect(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        timeout: Duration,
        reach: Reach,
    ) -> Result<crate::socket::Answered, TransportError> {
        let uri = check_reach(url, reach)?;
        let key = crate::socket::Key::new();
        let mut request = hyper::Request::get(uri);
        for (name, value) in headers.into_iter().chain(key.asks()) {
            request = request.header(name, value);
        }
        let mut request = request
            .body(Full::new(Bytes::new()))
            .map_err(|e| TransportError::Refused(e.to_string()))?;
        let captured = watched(&mut request);
        let exchange = async {
            let sent = match reach {
                Reach::Anywhere => {
                    let client = made(&self.upgrading, GaiResolver::new)?;
                    client.request(request).await
                }
                Reach::ThisNetwork { .. } | Reach::Only(_) => {
                    let client = made(&self.upgrading_here, || {
                        ThisNetworkResolver(GaiResolver::new())
                    })?;
                    client.request(request).await
                }
                Reach::Public { .. } => {
                    return Err(TransportError::Refused(
                        "no integration is spoken to so".to_owned(),
                    ));
                }
            };
            let response = sent.map_err(|e| {
                if e.is_connect() || captured.connection_metadata().is_none() {
                    connect_error(&e)
                } else {
                    TransportError::Interrupted(said_of(&e))
                }
            })?;
            if response.status() != hyper::StatusCode::SWITCHING_PROTOCOLS {
                let streamed = streamed(response);
                let mut body = streamed.body;
                let mut read = Vec::new();
                while let Some(chunk) = futures_util::StreamExt::next(&mut body).await {
                    read.extend(chunk?);
                    if read.len() > MAX_REFUSAL_BYTES {
                        read.truncate(MAX_REFUSAL_BYTES);
                        break;
                    }
                }
                return Ok(crate::socket::Answered::Refused(HttpResponse {
                    status: streamed.status,
                    headers: streamed.headers,
                    body: read,
                    peer: streamed.peer,
                }));
            }
            crate::socket::opened(response, &key).await
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| timed_out(&captured, timeout))?
    }
}

/// The most read of the answer that refuses a connection.
///
/// **Provisional**: a provider's error is a few hundred bytes.
const MAX_REFUSAL_BYTES: usize = 64 * 1024;

/// The client `held` keeps, made over `resolver` when first needed.
fn made<R>(
    held: &std::sync::OnceLock<Client<R>>,
    resolver: impl FnOnce() -> R,
) -> Result<Client<R>, TransportError>
where
    Connector<R>: hyper_util::client::legacy::connect::Connect + Clone + Send + Sync + 'static,
    R: Clone,
{
    if let Some(client) = held.get() {
        return Ok(client.clone());
    }
    let client = client_of(resolver(), false)?;
    Ok(held.get_or_init(|| client).clone())
}

impl HyperTransport {
    /// One request and its whole response, read within `timeout` and at
    /// most `limit` bytes.
    #[allow(clippy::too_many_arguments)]
    async fn whole(
        &self,
        method: hyper::Method,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        body: Vec<u8>,
        timeout: Duration,
        reach: Reach,
        limit: usize,
    ) -> Result<HttpResponse, TransportError> {
        let uri = check_reach(url, reach)?;
        let mut request = hyper::Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let mut request = request
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| TransportError::Refused(e.to_string()))?;
        let captured = watched(&mut request);

        let exchange = async {
            let response = self.send(request, reach, &captured).await?;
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
            let body = Limited::new(response.into_body(), limit)
                .collect()
                .await
                .map_err(|e| {
                    if e.is::<http_body_util::LengthLimitError>() {
                        too_large(limit)
                    } else {
                        TransportError::Read(e.to_string())
                    }
                })?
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
            .map_err(|_| timed_out(&captured, timeout))?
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
        if let Some(refused) = current.downcast_ref::<AddressRefused>() {
            return TransportError::Refused(refused.to_string());
        }
        source = current.source();
    }
    TransportError::Connect(said_of(error))
}

/// A connection's failure in a person's words, its cause first as the HTTP
/// client reports it, then the client's own account of it: still `NETWORK`, the
/// cause in the message and no class added.
fn said_of(error: &(dyn std::error::Error + 'static)) -> String {
    let mut chain = Vec::new();
    let mut source = Some(error);
    while let Some(current) = source {
        let text = current.to_string();
        // hyper's outermost words name only that it was the connection.
        if !text.starts_with("client error (") && !chain.contains(&text) {
            chain.push(text);
        }
        source = current.source();
    }
    let detail = if chain.is_empty() {
        error.to_string()
    } else {
        chain.join(": ")
    };
    match cause_of(error) {
        Some(cause) => format!("{cause} ({detail})"),
        None => detail,
    }
}

/// Why a connection failed, as the HTTP client reports it, in a person's
/// words: the name did not resolve, the connection was refused, the
/// certificate was not accepted, the connection was reset or timed out.
/// Nothing for a cause none of these is.
fn cause_of(error: &(dyn std::error::Error + 'static)) -> Option<&'static str> {
    let mut source = Some(error);
    while let Some(current) = source {
        if let Some(tls) = current.downcast_ref::<rustls::Error>() {
            return Some(tls_cause(tls));
        }
        if let Some(io) = current.downcast_ref::<std::io::Error>() {
            // A TLS failure is carried inside an I/O error, and that one
            // inside another, whose inner errors the chain does not reach.
            let mut inner = io.get_ref();
            while let Some(wrapped) = inner {
                if let Some(tls) = wrapped.downcast_ref::<rustls::Error>() {
                    return Some(tls_cause(tls));
                }
                inner = wrapped
                    .downcast_ref::<std::io::Error>()
                    .and_then(std::io::Error::get_ref);
            }
            match io.kind() {
                std::io::ErrorKind::ConnectionRefused => return Some("the connection was refused"),
                std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe => return Some("the connection was reset"),
                std::io::ErrorKind::TimedOut => return Some("the connection timed out"),
                _ => {}
            }
        }
        // hyper-util's words for a name its resolver did not resolve.
        if current.to_string() == "dns error" {
            return Some("the name did not resolve");
        }
        source = current.source();
    }
    None
}

/// A TLS failure's cause: a certificate the host did not accept, or the
/// handshake otherwise.
const fn tls_cause(error: &rustls::Error) -> &'static str {
    match error {
        rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented => {
            "the certificate was not accepted"
        }
        _ => "the TLS handshake failed",
    }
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

    // A URL a remote server chose reaches public addresses over HTTPS, and
    // loopback over plain HTTP, private or link-local addresses only where the
    // integration's own URL is there.
    #[test]
    fn a_public_reach_refuses_what_the_integration_is_not() {
        use oath_core::address::ClassSet;
        let none = ClassSet::NONE;
        let loopback = ClassSet::of(["127.0.0.1".parse().unwrap()]);
        assert!(check_public("https://auth.example.com/x", none).is_ok());
        assert!(check_public("https://93.184.215.14/x", none).is_ok());
        for refused in [
            "http://auth.example.com/x",
            "https://10.0.0.7/token",
            "https://169.254.169.254/latest",
            "https://[fd00:ec2::254]/",
            "https://127.0.0.1/x",
            "http://127.0.0.1:8080/x",
            "ftp://auth.example.com",
        ] {
            assert!(check_public(refused, none).is_err(), "{refused}");
        }
        assert!(check_public("http://127.0.0.1:8080/x", loopback).is_ok());
        assert!(check_public("http://localhost:8080/x", loopback).is_ok());
        assert!(check_public("https://10.0.0.7/token", loopback).is_err());
        assert!(check_public("http://10.0.0.7/token", loopback).is_err());
    }

    // Judges a name: refused when any address it resolves to is of a class the
    // request may not reach, and otherwise connected only to the addresses
    // judged.
    #[test]
    fn a_name_resolving_to_any_refused_address_is_refused() {
        use oath_core::address::ClassSet;
        let addr = |text: &str| -> std::net::SocketAddr { text.parse().unwrap() };
        let kept = keep_allowed(
            "auth.example.com",
            [addr("93.184.215.14:443"), addr("[::ffff:8.8.8.8]:443")].into_iter(),
            ClassSet::NONE,
        )
        .unwrap();
        assert_eq!(
            kept[1],
            addr("8.8.8.8:443"),
            "judged and connected canonical"
        );
        assert!(
            keep_allowed(
                "rebind.example.com",
                [addr("93.184.215.14:443"), addr("10.0.0.1:443")].into_iter(),
                ClassSet::NONE
            )
            .is_err()
        );
        assert!(keep_allowed("none.example.com", std::iter::empty(), ClassSet::NONE).is_err());
        assert!(
            keep_allowed(
                "localhost",
                [addr("127.0.0.1:80"), addr("[::1]:80")].into_iter(),
                ClassSet::of(["127.0.0.1".parse().unwrap()])
            )
            .is_ok()
        );
    }

    /// An error as hyper-util's connector reports a cause: its own words,
    /// the cause its source.
    #[derive(Debug)]
    struct Wrapped(&'static str, Box<dyn std::error::Error + Send + Sync>);

    impl std::fmt::Display for Wrapped {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::error::Error for Wrapped {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&*self.1)
        }
    }

    // A connection's cause is read through every wrapper the client puts around
    // it, a TLS failure inside I/O errors inside one another among them, and
    // said first; a cause none of them is leaves the client's words alone.
    #[test]
    fn a_connections_cause_is_read_through_its_wrappers() {
        let io = |kind| -> Box<dyn std::error::Error + Send + Sync> {
            Box::new(std::io::Error::new(kind, "os said so"))
        };
        for (error, cause) in [
            (
                Wrapped(
                    "tcp connect error",
                    io(std::io::ErrorKind::ConnectionRefused),
                ),
                "the connection was refused",
            ),
            (
                Wrapped("tcp connect error", io(std::io::ErrorKind::ConnectionReset)),
                "the connection was reset",
            ),
            (
                Wrapped("tcp connect error", io(std::io::ErrorKind::TimedOut)),
                "the connection timed out",
            ),
            (
                Wrapped("dns error", io(std::io::ErrorKind::Other)),
                "the name did not resolve",
            ),
            (
                Wrapped(
                    "client error (Connect)",
                    Box::new(std::io::Error::other(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
                    ))),
                ),
                "the certificate was not accepted",
            ),
            (
                Wrapped(
                    "client error (Connect)",
                    Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        rustls::Error::HandshakeNotComplete,
                    )),
                ),
                "the TLS handshake failed",
            ),
        ] {
            assert_eq!(cause_of(&error), Some(cause), "{error:?}");
            let said = said_of(&error);
            assert!(said.starts_with(&format!("{cause} (")), "{said}");
            assert!(!said.contains("client error ("), "{said}");
        }
        let plain = Wrapped("tcp connect error", io(std::io::ErrorKind::Other));
        assert_eq!(cause_of(&plain), None);
        assert_eq!(said_of(&plain), "tcp connect error: os said so");
    }

    #[test]
    fn the_transport_can_be_built_from_the_system_store() {
        HyperTransport::new().expect("the operating system's certificate store is readable");
    }
}
