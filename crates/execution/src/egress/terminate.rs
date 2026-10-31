//! TLS terminated for a stand-in's destinations, and the swap
//! (B, "Termination").
//!
//! A `CONNECT` to a destination one of the process's stand-ins is bound to
//! is not tunnelled. The gateway first reaches the server over TLS,
//! verifying its certificate against the system's roots for the name the
//! `CONNECT` asked, and refuses the connection, `SERVER_NOT_VERIFIED`, when
//! it cannot; only then answers `200` and completes TLS with the process
//! itself, presenting a leaf the host's authority signed for that name a
//! moment before, offering HTTP/1.1 alone. Between the two it serves
//! HTTP/1.1 requests one after another on the connection, for as long as
//! both ends keep it open, each read and written by hyper:
//!
//! - a request for another host than the `CONNECT` named, one with two
//!   `Host` headers, or one to upgrade or tunnel, is refused,
//!   `PROTOCOL_REFUSED`, or `STAND_IN_ELSEWHERE` when it carries a stand-in;
//! - a stand-in in the request's target, in a header other than the one its
//!   binding's form names, beside another stand-in in one header, or of a
//!   binding that does not cover this destination is refused,
//!   `STAND_IN_ELSEWHERE`; one whose binding was revoked, no longer covers
//!   the destination or writes its credential in another form than at the
//!   launch, or whose process no longer holds `secrets.use` for it, that
//!   grant's whole authority chain live, is refused, `STAND_IN_REVOKED`, at
//!   the first request after, since each request asks;
//! - otherwise the value of each header holding a stand-in is replaced by
//!   the credential written in its binding's form, and `Accept-Encoding` is
//!   set to `identity`, the one other change, so the response's body is one
//!   the gateway can read to scrub;
//! - the request's body is searched as it is sent, its chunks decoded, and
//!   a stand-in found in it ends the request before the bytes holding it
//!   reach the server, `STAND_IN_ELSEWHERE`; a body in a content coding is
//!   sent unsearched;
//! - the response's headers and body have every form of each credential
//!   replaced, byte for byte, so its length and its chunks still hold, and
//!   its status line carries the canonical reason, never the server's own;
//!   a response whose body is in a content coding, which the gateway asked
//!   not to be sent, or with a header named by a credential, is refused,
//!   `PROTOCOL_REFUSED`.
//!
//! Bytes are counted, and the process's budget spent, as the gateway writes
//! them to the server and reads them from it, as for a tunnel; the
//! connection ends after the idle bound with nothing moving.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use http::header::{ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING, HOST, HeaderValue, UPGRADE};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use http_body_util::combinators::BoxBody;
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper_util::rt::{TokioIo, TokioTimer};
use oath_core::egress::NetworkDestination;
use oath_core::ids::{CredentialBindingId, ProcessId};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::{TcpStream, UnixStream};

use super::authority::{Authority, LeafName};
use super::relay::{Direction, Ended};
use super::request::Target;
use super::stand_in::StandIns;
use super::{Reason, Shared};
use crate::scrub::Scrubber;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// What a terminated request's body, or a response's, is passed on as.
type OutBody = BoxBody<Bytes, BoxError>;

/// The most bytes a terminated request's or response's head may hold.
/// **Provisional**: room for large cookies and long tokens, and a bound on
/// what a process can make the gateway hold.
pub const MAX_TERMINATED_HEAD_BYTES: usize = 64 * 1024;

/// The most header lines a terminated request or response may hold.
/// **Provisional.**
pub const MAX_TERMINATED_HEADERS: usize = 100;

/// What a process's gateway needs to terminate TLS for its stand-ins.
pub(crate) struct Termination {
    /// The process, whose `secrets.use` is asked at each request.
    pub(crate) process: ProcessId,
    /// Its stand-ins.
    pub(crate) stand_ins: StandIns,
    /// The host's authority, which signs each connection's leaf.
    pub(crate) authority: Arc<Authority>,
    /// The roots a server's certificate is verified against.
    pub(crate) roots: Arc<rustls::RootCertStore>,
}

impl std::fmt::Debug for Termination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Termination")
            .field("process", &self.process)
            .field("stand_ins", &self.stand_ins)
            .finish_non_exhaustive()
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Why a terminated connection was not served.
pub(super) enum Refused {
    /// The server's certificate failed verification.
    NotVerified,
    /// The server could not be spoken to over TLS for another reason.
    Unreachable,
}

/// Serve `client`'s `CONNECT` to `target:port`, already granted, checked and
/// connected to `server`, terminating TLS on both sides. The client is
/// handed back, unanswered, when the server cannot be reached over TLS.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    shared: Arc<Shared>,
    mut client: UnixStream,
    server: TcpStream,
    target: &Target,
    destination: NetworkDestination,
    host: &str,
    port: u16,
) -> Result<Ended, (Refused, UnixStream)> {
    let Some(termination) = shared.termination.as_ref() else {
        return Err((Refused::Unreachable, client));
    };
    let activity = Arc::new(AtomicU64::new(0));
    let exhausted = Arc::new(AtomicBool::new(false));
    let started = tokio::time::Instant::now();
    let metered = Metered {
        inner: server,
        shared: Arc::clone(&shared),
        host: host.to_owned(),
        port,
        activity: Arc::clone(&activity),
        started,
        exhausted: Arc::clone(&exhausted),
    };
    // The server first, verified as the name asked, before the process is
    // told anything.
    let Ok(builder) = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
    else {
        return Err((Refused::Unreachable, client));
    };
    let mut config = builder
        .with_root_certificates(Arc::clone(&termination.roots))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = match target {
        Target::Name(name) => match ServerName::try_from(name.clone()) {
            Ok(name) => name,
            Err(_) => return Err((Refused::Unreachable, client)),
        },
        Target::Address(address) => ServerName::IpAddress((*address).into()),
    };
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let upstream = match tokio::time::timeout(
        shared.limits.connect_timeout,
        connector.connect(name, metered),
    )
    .await
    {
        Ok(Ok(upstream)) => upstream,
        Ok(Err(error)) => {
            let not_verified = error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>())
                .is_some_and(|e| matches!(e, rustls::Error::InvalidCertificate(_)));
            tracing::debug!(%host, port, %error, "the gateway could not reach a server over TLS");
            let why = if not_verified {
                Refused::NotVerified
            } else {
                Refused::Unreachable
            };
            return Err((why, client));
        }
        Err(_) => return Err((Refused::Unreachable, client)),
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .is_err()
    {
        return Ok(Ended::Closed);
    }
    let leaf_name = match target {
        Target::Name(name) => LeafName::Host(name.clone()),
        Target::Address(address) => LeafName::Address(*address),
    };
    let Some(acceptor) = acceptor(termination, &leaf_name) else {
        return Ok(Ended::Closed);
    };
    let Ok(Ok(process)) =
        tokio::time::timeout(shared.limits.head_deadline, acceptor.accept(client)).await
    else {
        tracing::debug!(%host, port, "the process did not complete TLS with the gateway");
        return Ok(Ended::Closed);
    };
    let Ok((sender, connection)) = hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .max_buf_size(MAX_TERMINATED_HEAD_BYTES)
        .max_headers(MAX_TERMINATED_HEADERS)
        .handshake::<_, OutBody>(TokioIo::new(upstream))
        .await
    else {
        return Ok(Ended::Closed);
    };
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let session = Arc::new(Session {
        shared: Arc::clone(&shared),
        destination,
        target: target.clone(),
        host: host.to_owned(),
        port,
        upstream: tokio::sync::Mutex::new(sender),
    });
    let service = hyper::service::service_fn(move |request| {
        let session = Arc::clone(&session);
        async move { Ok::<_, Infallible>(session.handle(request).await) }
    });
    let served = hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .auto_date_header(false)
        .keep_alive(true)
        .max_buf_size(MAX_TERMINATED_HEAD_BYTES)
        .max_headers(MAX_TERMINATED_HEADERS)
        .timer(TokioTimer::new())
        .header_read_timeout(shared.limits.head_deadline)
        .serve_connection(TokioIo::new(process), service);
    let idle = shared.limits.idle;
    let watchdog = async {
        loop {
            let last = Duration::from_millis(activity.load(Ordering::SeqCst));
            tokio::time::sleep_until(started + last + idle).await;
            if Duration::from_millis(activity.load(Ordering::SeqCst)) == last {
                return;
            }
        }
    };
    let ended = tokio::select! {
        _ = served => Ended::Closed,
        () = watchdog => Ended::Idle,
    };
    driver.abort();
    if exhausted.load(Ordering::SeqCst) {
        return Ok(Ended::Exhausted(Direction::Sent));
    }
    Ok(ended)
}

/// The TLS the process completes with the gateway: a leaf for `name`, made
/// now, and HTTP/1.1 alone.
fn acceptor(termination: &Termination, name: &LeafName) -> Option<tokio_rustls::TlsAcceptor> {
    let leaf = match termination.authority.leaf(name) {
        Ok(leaf) => leaf,
        Err(error) => {
            tracing::warn!(%error, "the gateway could not make a leaf");
            return None;
        }
    };
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .ok()?
        .with_no_client_auth()
        .with_single_cert(leaf.chain, leaf.key)
        .ok()?;
    // HTTP/1.1 alone (provisional): a client offering only h2 is refused at the
    // handshake.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Some(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// One terminated connection's state, shared by its requests.
struct Session {
    shared: Arc<Shared>,
    destination: NetworkDestination,
    target: Target,
    host: String,
    port: u16,
    upstream: tokio::sync::Mutex<hyper::client::conn::http1::SendRequest<OutBody>>,
}

/// What one request's headers hold of the process's stand-ins.
enum Swap {
    /// Nothing: sent as it is.
    None,
    /// Each header, by its place among the headers, to be written as this
    /// value, and the bindings so swapped.
    Headers(
        Vec<(usize, zeroize::Zeroizing<String>)>,
        Vec<CredentialBindingId>,
    ),
    /// Refused, for this reason.
    Refused(Reason),
}

impl Session {
    fn termination(&self) -> &Termination {
        self.shared
            .termination
            .as_ref()
            .expect("a terminated connection's gateway holds its termination")
    }

    /// A refusal the process is told, its connection closed after it, and
    /// recorded as any refusal is.
    fn refuse(&self, reason: Reason) -> Response<OutBody> {
        self.shared.refuse(&self.host, self.port, reason, None);
        let (status, _, text) = reason.status();
        let body = format!("oath egress gateway: {text} {}:{}\n", self.host, self.port);
        let mut response = Response::new(full(body));
        *response.status_mut() =
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let headers = response.headers_mut();
        headers.insert(CONNECTION, HeaderValue::from_static("close"));
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        response
    }

    /// A `502` for a server that could not answer, its connection closed
    /// after; not a refusal of the process's.
    fn unanswered(&self) -> Response<OutBody> {
        let mut response = Response::new(full(format!(
            "oath egress gateway: the server did not answer, for {}:{}\n",
            self.host, self.port
        )));
        *response.status_mut() = StatusCode::BAD_GATEWAY;
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
        response
    }

    async fn handle(&self, mut request: Request<Incoming>) -> Response<OutBody> {
        let termination = self.termination();
        let stand_ins = &termination.stand_ins;
        let carries = || {
            let target = request.uri().to_string();
            !stand_ins.found_in(target.as_bytes()).is_empty()
                || request
                    .headers()
                    .iter()
                    .any(|(_, value)| !stand_ins.found_in(value.as_bytes()).is_empty())
        };
        // Only what HTTP/1.1 carries over this connection, to the host its
        // `CONNECT` named, and named once: a second `Host`, which a front
        // might route by, is refused whatever it names, as RFC 9112 and the
        // plain HTTP parser refuse it.
        if request.method() == Method::CONNECT
            || request.headers().contains_key(UPGRADE)
            || request.headers().get_all(HOST).iter().nth(1).is_some()
            || !self.names_this_host(request.uri().authority(), request.headers().get(HOST))
        {
            let reason = if carries() {
                Reason::StandInElsewhere
            } else {
                Reason::ProtocolRefused
            };
            return self.refuse(reason);
        }
        if !stand_ins
            .found_in(request.uri().to_string().as_bytes())
            .is_empty()
        {
            return self.refuse(Reason::StandInElsewhere);
        }
        let (positions, bindings) = match self.swap(request.headers()) {
            Swap::Refused(reason) => return self.refuse(reason),
            Swap::None => (Vec::new(), Vec::new()),
            Swap::Headers(positions, bindings) => (positions, bindings),
        };
        for (place, (_, value)) in request.headers_mut().iter_mut().enumerate() {
            if let Some((_, written)) = positions.iter().find(|(p, _)| *p == place) {
                match HeaderValue::from_bytes(written.as_bytes()) {
                    Ok(mut written) => {
                        written.set_sensitive(true);
                        *value = written;
                    }
                    Err(_) => return self.refuse(Reason::StandInRevoked),
                }
            }
        }
        // The one other change: a body the gateway can read to scrub.
        request
            .headers_mut()
            .insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        let tripped = Arc::new(AtomicBool::new(false));
        let searched = !request
            .headers()
            .get(CONTENT_ENCODING)
            .is_some_and(|coding| !coding.as_bytes().eq_ignore_ascii_case(b"identity"));
        let is_head = request.method() == Method::HEAD;
        let request = request.map(|body| {
            if searched {
                Scanned {
                    inner: body,
                    scrubber: stand_ins.detector(),
                    tripped: Some(Arc::clone(&tripped)),
                    trailers: None,
                    done: false,
                }
                .boxed()
            } else {
                body.map_err(BoxError::from).boxed()
            }
        });
        let answered = {
            let mut upstream = self.upstream.lock().await;
            if upstream.ready().await.is_err() {
                return self.unanswered();
            }
            upstream.send_request(request).await
        };
        if tripped.load(Ordering::SeqCst) {
            return self.refuse(Reason::StandInElsewhere);
        }
        let Ok(response) = answered else {
            return self.unanswered();
        };
        for binding in bindings {
            self.shared.swapped(&self.host, self.port, binding);
        }
        self.respond(response, is_head)
    }

    /// Whether a request's target, when it names an authority, and its
    /// `Host` name the host and port its `CONNECT` named.
    fn names_this_host(
        &self,
        authority: Option<&http::uri::Authority>,
        host: Option<&HeaderValue>,
    ) -> bool {
        let names = |name: &str, port: Option<u16>| {
            let name = name.trim_start_matches('[').trim_end_matches(']');
            let same = match &self.target {
                Target::Name(target) => name.eq_ignore_ascii_case(target),
                Target::Address(address) => name.parse::<std::net::IpAddr>().ok() == Some(*address),
            };
            same && port.is_none_or(|p| p == self.port)
        };
        if let Some(authority) = authority
            && !names(authority.host(), authority.port_u16())
        {
            return false;
        }
        match host.map(HeaderValue::to_str) {
            None => true,
            Some(Ok(value)) => {
                !value.contains('@')
                    && value
                        .parse::<http::uri::Authority>()
                        .is_ok_and(|a| a.as_str() == value && names(a.host(), a.port_u16()))
            }
            Some(Err(_)) => false,
        }
    }

    /// What `headers` hold of the process's stand-ins, and what each header
    /// holding one becomes.
    fn swap(&self, headers: &HeaderMap) -> Swap {
        let termination = self.termination();
        let stand_ins = &termination.stand_ins;
        let mut positions = Vec::new();
        let mut bindings = Vec::new();
        for (place, (name, value)) in headers.iter().enumerate() {
            if !stand_ins.found_in(name.as_str().as_bytes()).is_empty() {
                return Swap::Refused(Reason::StandInElsewhere);
            }
            let found = stand_ins.found_in(value.as_bytes());
            let [index] = found[..] else {
                if found.is_empty() {
                    continue;
                }
                // Two stand-ins in one header: neither is where its form
                // puts it.
                return Swap::Refused(Reason::StandInElsewhere);
            };
            let Some(stand_in) = stand_ins.get(index) else {
                return Swap::Refused(Reason::StandInElsewhere);
            };
            // Its binding, as launched, does not cover this destination.
            if !stand_in.covers(&self.destination) {
                return Swap::Refused(Reason::StandInElsewhere);
            }
            let Some(in_force) = stand_ins.in_force(termination.process, index) else {
                return Swap::Refused(Reason::StandInRevoked);
            };
            // Its binding's form changed since the launch: the launched
            // stand-in is ended as a revocation ends it, since the response's
            // scrub knows the forms written as launched.
            if in_force.injection != *stand_in.injection() {
                return Swap::Refused(Reason::StandInRevoked);
            }
            if !in_force
                .destinations
                .iter()
                .any(|d| d.covers(&self.destination))
            {
                return Swap::Refused(Reason::StandInRevoked);
            }
            if name.as_str() != in_force.injection.header() {
                return Swap::Refused(Reason::StandInElsewhere);
            }
            if !super::stand_in::writable(stand_in.credential(), &in_force.injection) {
                return Swap::Refused(Reason::StandInRevoked);
            }
            positions.push((place, stand_in.rendered(&in_force.injection)));
            if !bindings.contains(&stand_in.binding_id()) {
                bindings.push(stand_in.binding_id());
            }
        }
        if positions.is_empty() {
            Swap::None
        } else {
            Swap::Headers(positions, bindings)
        }
    }

    /// The server's response, every form of each credential replaced in its
    /// headers and its body, byte for byte.
    fn respond(&self, response: Response<Incoming>, is_head: bool) -> Response<OutBody> {
        let scrubber = self.termination().stand_ins.response_scrubber();
        let status = response.status();
        let bodiless = is_head
            || status.is_informational()
            || status == StatusCode::NO_CONTENT
            || status == StatusCode::NOT_MODIFIED;
        if status == StatusCode::SWITCHING_PROTOCOLS {
            return self.unanswered();
        }
        let coded = response
            .headers()
            .get(CONTENT_ENCODING)
            .is_some_and(|coding| !coding.as_bytes().eq_ignore_ascii_case(b"identity"));
        let framed_otherwise = response
            .headers()
            .get_all(http::header::TRANSFER_ENCODING)
            .iter()
            .any(|coding| {
                coding
                    .as_bytes()
                    .split(|b| *b == b',')
                    .any(|c| !c.trim_ascii().eq_ignore_ascii_case(b"chunked"))
            });
        if !bodiless && (coded || framed_otherwise) {
            // A body the gateway cannot read cannot be scrubbed: refused,
            // the server's answer never passed unread.
            self.shared
                .refuse(&self.host, self.port, Reason::ProtocolRefused, None);
            let mut refused = self.unanswered();
            *refused.body_mut() = full(format!(
                "oath egress gateway: the server answered in a coding the gateway cannot \
                 scrub, for {}:{}\n",
                self.host, self.port
            ));
            return refused;
        }
        let (mut parts, body) = response.into_parts();
        // The server's own reason phrase, which hyper keeps beside the
        // headers and would write back as it came: dropped, so the status
        // line carries the status's canonical reason and no byte the scrub
        // has not seen. Its headers' names, kept in the case they were sent,
        // are checked below.
        parts.extensions.remove::<hyper::ext::ReasonPhrase>();
        if parts.headers.keys().any(|name| {
            self.termination()
                .stand_ins
                .names_a_credential(name.as_str().as_bytes())
        }) {
            // A header named by the credential: no scrub can keep the name
            // and lose the credential.
            self.shared
                .refuse(&self.host, self.port, Reason::ProtocolRefused, None);
            return self.unanswered();
        }
        scrub_headers(&mut parts.headers, &scrubber);
        Response::from_parts(
            parts,
            Scanned {
                inner: body,
                scrubber,
                tripped: None,
                trailers: None,
                done: false,
            }
            .boxed(),
        )
    }
}

/// `headers` with every form `scrubber` replaces replaced.
fn scrub_headers(headers: &mut HeaderMap, scrubber: &Scrubber) {
    for value in headers.values_mut() {
        let scrubbed = Scrubber::whole(scrubber, value.as_bytes());
        if scrubbed != value.as_bytes() {
            if let Ok(replaced) = HeaderValue::from_bytes(&scrubbed) {
                *value = replaced;
            } else {
                *value = HeaderValue::from_static("");
            }
        }
    }
}

fn full(text: String) -> OutBody {
    http_body_util::Full::new(Bytes::from(text))
        .map_err(|never: Infallible| match never {})
        .boxed()
}

/// A body passed through a scrubber: a request's searched for a stand-in,
/// which ends it, or a response's with each credential replaced. What could
/// still be the start of a form is held back until the next piece or the
/// end, so the bytes holding one never pass whole.
struct Scanned {
    inner: Incoming,
    scrubber: Scrubber,
    /// Set, and the body ended in an error, when a search finds a stand-in.
    tripped: Option<Arc<AtomicBool>>,
    /// Trailers waiting for the held bytes before them.
    trailers: Option<HeaderMap>,
    done: bool,
}

impl Scanned {
    fn found(&self) -> bool {
        self.tripped.is_some() && self.scrubber.found()
    }

    fn trip(&self) -> BoxError {
        if let Some(tripped) = &self.tripped {
            tripped.store(true, Ordering::SeqCst);
        }
        BoxError::from("a stand-in was sent in a request's body")
    }
}

impl Body for Scanned {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        loop {
            if this.done {
                return Poll::Ready(this.trailers.take().map(|t| Ok(Frame::trailers(t))));
            }
            match ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => {
                        let out = this.scrubber.feed(&data);
                        if this.found() {
                            return Poll::Ready(Some(Err(this.trip())));
                        }
                        if !out.is_empty() {
                            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
                        }
                    }
                    Err(frame) => {
                        if let Ok(mut trailers) = frame.into_trailers() {
                            if this.tripped.is_some() {
                                for value in trailers.values() {
                                    let mut search = this.scrubber.clone();
                                    let _ = search.feed(value.as_bytes());
                                    let _ = search.finish();
                                    if search.found() {
                                        return Poll::Ready(Some(Err(this.trip())));
                                    }
                                }
                            } else {
                                scrub_headers(&mut trailers, &this.scrubber);
                            }
                            this.trailers = Some(trailers);
                        }
                    }
                },
                Some(Err(error)) => return Poll::Ready(Some(Err(BoxError::from(error)))),
                None => {
                    this.done = true;
                    let rest = this.scrubber.finish();
                    if this.found() {
                        return Poll::Ready(Some(Err(this.trip())));
                    }
                    if !rest.is_empty() {
                        return Poll::Ready(Some(Ok(Frame::data(Bytes::from(rest)))));
                    }
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        // An empty body stays one, so no length is added to a request that
        // had none (a `GET`'s `Content-Length: 0`): nothing else changes.
        self.trailers.is_none()
            && (self.done || (self.inner.is_end_stream() && !self.scrubber.holding()))
    }

    fn size_hint(&self) -> SizeHint {
        // Byte for byte, or unchanged: the inner body's own length.
        self.inner.size_hint()
    }
}

/// The server's end, counted and budgeted as a tunnel's is, its activity
/// kept for the idle bound.
struct Metered {
    inner: TcpStream,
    shared: Arc<Shared>,
    host: String,
    port: u16,
    activity: Arc<AtomicU64>,
    started: tokio::time::Instant,
    exhausted: Arc<AtomicBool>,
}

impl Metered {
    fn spend(&self, direction: Direction, n: usize) -> std::io::Result<()> {
        if n == 0 {
            return Ok(());
        }
        if !self.shared.budget.take(direction, n as u64) {
            self.exhausted.store(true, Ordering::SeqCst);
            return Err(std::io::Error::other(
                "the process's egress budget is spent",
            ));
        }
        self.shared
            .counted(&self.host, self.port, direction, n as u64);
        self.activity.store(
            u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
        Ok(())
    }

    fn spent(&self) -> Option<std::io::Error> {
        self.exhausted
            .load(Ordering::SeqCst)
            .then(|| std::io::Error::other("the process's egress budget is spent"))
    }
}

impl AsyncRead for Metered {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let Some(spent) = this.spent() {
            return Poll::Ready(Err(spent));
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        let n = buf.filled().len() - before;
        Poll::Ready(this.spend(Direction::Received, n))
    }
}

impl AsyncWrite for Metered {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if let Some(spent) = this.spent() {
            return Poll::Ready(Err(spent));
        }
        let n = ready!(Pin::new(&mut this.inner).poll_write(cx, buf))?;
        this.spend(Direction::Sent, n)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
