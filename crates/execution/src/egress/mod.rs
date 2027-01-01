//! The egress gateway: a process's only way out of its sandbox.
//!
//! A process granted `network.connect` keeps a network namespace of its own
//! with loopback alone, so nothing it does routes out. Its sandbox shows it
//! one Unix socket, bound read-only at [`SOCKET_TARGET`], whose other end is
//! an [`EgressGateway`] the host runs for that process alone; and a
//! forwarder inside ([`forwarder`]), started before the command, under the
//! same filter and in the same cgroup, listens on `127.0.0.1:`[`PROXY_PORT`]
//! and relays each connection to it, since tools speak to a TCP proxy and an
//! unprivileged host cannot listen inside another user namespace's network.
//! The proxy variables ([`PROXY_ENVIRONMENT`]) are constants of the backend.
//!
//! # What the gateway does with a connection
//!
//! 1. Reads one request head, strictly and within bounds ([`request`]):
//!    `CONNECT host:port` for TLS, or an absolute-form request for plain
//!    HTTP. Anything else is refused, `PROTOCOL_REFUSED`.
//! 2. Checks the destination against the process's grant
//!    ([`oath_core::egress::NetworkDestination::covers`]): a name against its
//!    `HOST` and `HOST_SUFFIX` destinations, a literal address against its
//!    `ADDRESS_RANGE` ones. `NOT_GRANTED` otherwise, and nothing resolved.
//! 3. Applies the process's limits ([`LIMITS`]): connections at once, new
//!    connections a minute, bytes each way. `LIMIT_REACHED`.
//! 4. Resolves a name with the host's resolver, only now, and checks every
//!    address ([`address`]); one refused refuses the name,
//!    `ADDRESS_REFUSED`, and no address is `NOT_RESOLVED`. A literal is
//!    checked the same way. What the process holds `network.lan` for is
//!    reached at the addresses its question gave and at no other
//!    ([`own_network`]).
//! 5. Connects to an address it checked, never resolving again, which closes
//!    rebinding; answers `CONNECT` and tunnels, or forwards the plain HTTP
//!    request in origin form; and relays ([`relay`]) until either end
//!    closes, the budget is spent, or nothing moves for the idle bound.
//!
//! A refusal, and an answer that a server could not be reached, is written
//! whole, the gateway's side shut, and then closed lingering
//! ([`EgressLimits::linger`]): what the process still sends is read and
//! dropped until it closes, or for a bounded time and number of bytes, so
//! the answer is not lost to the reset a close with unread bytes sends its
//! end ("a refusal's lingering close").
//!
//! The host a `CONNECT` names is not tied to the name the client's TLS then
//! sends, so a shared front can carry another site's traffic: accepted, not
//! closed, and every address check still holds.
//!
//! # What it records
//!
//! `egress.denied` for a refusal, at once for the first of each destination
//! and reason, the rest counted and recorded once more when the process
//! ends, for at most [`MAX_REFUSED_DESTINATIONS`] destinations, those past
//! it counted as one; a host is recorded with no stand-in in it; and, when
//! it ends, one `egress.used` per destination it reached:
//! connections, bytes each way, first and last, and the binding a stand-in
//! was swapped for there. Never a body or a header. The records go through an
//! [`EgressSink`], the ledger's in production.
//!
//! # Stand-ins, and terminating TLS
//!
//! A process holding a stand-in ([`stand_in`]) has its gateway terminate
//! TLS for its stand-ins' destinations alone (the private `terminate`), with a leaf
//! the host's own authority signs ([`authority`]), and swap the stand-in
//! for the credential in the header its binding's form names. Every other `CONNECT`
//! is tunnelled untouched. A stand-in the gateway sees anywhere else is refused,
//! `STAND_IN_ELSEWHERE`: in any request head it reads, a `CONNECT`'s and a plain
//! HTTP request's, and in every byte a plain HTTP request sends after its head, as
//! well as in a terminated request's target, other headers and body. Inside a
//! tunnel it sees nothing, and a stand-in sent there reaches its server as the
//! random bytes it is.

pub mod address;
pub mod authority;
pub mod certificate;
pub mod forwarder;
pub mod own_network;
pub mod relay;
pub mod request;
pub mod resolve;
pub mod stand_in;
mod terminate;

pub use terminate::{MAX_TERMINATED_HEAD_BYTES, MAX_TERMINATED_HEADERS};
#[cfg(any(test, feature = "egress-test-seam"))]
#[doc(hidden)]
pub mod seam;

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use oath_core::egress::{AddressRange, EgressDenialReason, HostName, NetworkDestination, Port};
use oath_core::ids::{CredentialBindingId, ProcessId};
use oath_core::time::{Clock, Timestamp};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};

use self::own_network::Near;
use self::relay::{Budget, Direction, Ended};
use self::request::{Request, Target};
use self::resolve::{Connector, DirectConnector, Resolver, SystemResolver};

/// The port the forwarder listens on inside a sandbox, on loopback alone.
/// **Provisional**: the port squid made the convention.
pub const PROXY_PORT: u16 = 3128;

/// The proxy every tool inside is pointed at.
pub const PROXY_URL: &str = "http://127.0.0.1:3128";

/// The proxy variables a sandbox with network gets, constants of the
/// backend, its names recorded in the spec: the uppercase forms, the lowercase
/// ones some tools read alone (curl reads no uppercase `HTTP_PROXY`), and an
/// empty `NO_PROXY`, so nothing is sent around the gateway, which nothing could
/// reach anyway.
pub const PROXY_ENVIRONMENT: &[(&str, &str)] = &[
    ("HTTP_PROXY", PROXY_URL),
    ("HTTPS_PROXY", PROXY_URL),
    ("http_proxy", PROXY_URL),
    ("https_proxy", PROXY_URL),
    ("NO_PROXY", ""),
];

/// The proxy of a command whose loopback is shared with its worker's others:
/// at an address of its own there.
#[must_use]
pub fn proxy_url_at(address: std::net::Ipv4Addr) -> String {
    format!("http://{address}:{PROXY_PORT}")
}

/// Such a command's `NO_PROXY`: what another command serves on their loopback
/// is reached there and not through the gateway, which reaches nothing of it.
pub const SHARED_NO_PROXY: &str = "localhost,127.0.0.1";

/// Where a sandbox with network shows its gateway's socket, read-only.
pub const SOCKET_TARGET: &str = "/run/oath/egress.sock";

/// Where a sandbox with network shows the forwarder's executable, the
/// installed binary, read-only.
pub const FORWARDER_TARGET: &str = "/opt/oath/bin/oath";

/// Where the sandbox of a process holding a stand-in shows its bundle of
/// the system's roots and the host's authority, read-only.
pub const AUTHORITY_BUNDLE_TARGET: &str = "/run/oath/certificates.pem";

/// The variables that name [`AUTHORITY_BUNDLE_TARGET`] in the sandbox of a
/// process holding a stand-in, constants of the backend, and in no other
/// sandbox (**Provisional**: the common tools' names, OpenSSL's and so Python's
/// and curl's, requests', Node's, curl's own and git's).
pub const AUTHORITY_ENVIRONMENT: &[(&str, &str)] = &[
    ("SSL_CERT_FILE", AUTHORITY_BUNDLE_TARGET),
    ("REQUESTS_CA_BUNDLE", AUTHORITY_BUNDLE_TARGET),
    ("NODE_EXTRA_CA_CERTS", AUTHORITY_BUNDLE_TARGET),
    ("CURL_CA_BUNDLE", AUTHORITY_BUNDLE_TARGET),
    ("GIT_SSL_CAINFO", AUTHORITY_BUNDLE_TARGET),
];

/// The bundle's name in a host's own directory of sockets.
pub const AUTHORITY_BUNDLE_FILE: &str = "authority-bundle.pem";

/// A process's egress limits (rate limiting).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressLimits {
    /// Connections open at once, through the gateway to a server.
    pub concurrent: usize,
    /// New connections in any minute.
    pub per_minute: usize,
    /// Bytes each way, across every connection of the process.
    pub bytes_each_way: u64,
    /// How long a connection may carry nothing either way.
    pub idle: Duration,
    /// Connections whose request has not been read yet, at once.
    pub pending: usize,
    /// How long a connection has to send its whole request head.
    pub head_deadline: Duration,
    /// How long resolving a name, and connecting, may each take.
    pub connect_timeout: Duration,
    /// How long a connection answered with a refusal is read on after its
    /// answer, before it is closed whatever its process still sends.
    pub linger: Duration,
    /// How many bytes it is read on for, at most.
    pub linger_bytes: usize,
    /// Connections read on after their answer, at once: one past it is
    /// closed at once.
    pub lingering: usize,
}

/// The limits every gateway applies.
///
/// **Provisional**: 32 connections at once, 120 new a minute, 4 GiB each way
/// and five minutes idle, so a dependency install fits and a process cannot use
/// the host as an unmetered pipe. Beside them, bounds of this unit's own: 32
/// connections waiting to be read, 30 seconds to send a request's head, and 30
/// seconds to resolve or to connect.
///
/// And a refusal's lingering close, **Provisional**: five seconds, 256 KiB and
/// 32 connections at once. A close with bytes unread resets the connection, and
/// the forwarder's TCP client can lose the answer to it, so the gateway reads
/// on until the process closes; five seconds is long enough for a client that
/// has sent its request to read its answer and close, even on a loaded host,
/// 256 KiB covers a request's body sent before its answer is read, and 32, the
/// bound on connections waiting to be read, keeps what lingers to the same
/// order. Past any of them the connection is closed as before: the answer may
/// then be lost, and the gateway holds nothing.
pub const LIMITS: EgressLimits = EgressLimits {
    concurrent: 32,
    per_minute: 120,
    bytes_each_way: 4 << 30,
    idle: Duration::from_secs(5 * 60),
    pending: 32,
    head_deadline: Duration::from_secs(30),
    connect_timeout: Duration::from_secs(30),
    linger: Duration::from_secs(5),
    linger_bytes: 256 * 1024,
    lingering: 32,
};

/// The limits of a browser's gateway.
///
/// **Provisional**: one page may load its parts from dozens of hosts in a few
/// seconds, several connections to each, where a command's 32 at once and 120 a
/// minute would leave some of it missing. The bytes are a command's.
pub const BROWSER_LIMITS: EgressLimits = EgressLimits {
    concurrent: 512,
    per_minute: 6_000,
    pending: 256,
    lingering: 256,
    ..LIMITS
};

/// The most destinations, each with its reason, a process's refusals are
/// recorded for one by one.
///
/// **Provisional**, the bound `workspace.protected_path.attempted` names its
/// paths by: a refusal of a destination and reason not yet refused, once this
/// many are, is counted with every other such refusal for that reason under one
/// destination, host empty and port 0, as a request whose destination could not
/// be read is (choice 6). So a process asking for a new destination each time
/// records at most this many `egress.denied` at once, one more for each reason,
/// and as many again when it ends, and the gateway holds no more than that in
/// memory, however long it runs.
pub const MAX_REFUSED_DESTINATIONS: usize = 64;

/// One refusal the gateway made, or the rest of one destination's, counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressRefusal {
    /// The host the process asked for, as it asked, or empty when no request
    /// could be read.
    pub host: String,
    /// The port, or 0 when no request could be read.
    pub port: u16,
    /// The refused address, for `ADDRESS_REFUSED`.
    pub address: Option<IpAddr>,
    /// Why.
    pub reason: EgressDenialReason,
    /// How many refusals this accounts for.
    pub refusals: u32,
}

/// What a process sent to and received from one destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressUsage {
    /// The binding a stand-in was swapped for there, the first when there
    /// were two.
    pub binding_id: Option<CredentialBindingId>,
    /// The host, as it asked.
    pub host: String,
    /// The port.
    pub port: u16,
    /// Its connections there.
    pub connections: u32,
    /// The bytes it sent there.
    pub bytes_sent: u64,
    /// The bytes it received from there.
    pub bytes_received: u64,
    /// When its first connection opened.
    pub first_at: Timestamp,
    /// When its last connection closed.
    pub last_at: Timestamp,
}

/// What a gateway left to record when its process ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressSummary {
    /// Each destination it reached.
    pub used: Vec<EgressUsage>,
    /// The refusals after each destination's first, counted.
    pub refusals: Vec<EgressRefusal>,
}

/// Where a gateway's records go: the ledger's, in production.
pub trait EgressSink: Send + Sync {
    /// A destination's first refusal of its kind, at once.
    fn denied(&self, refusal: &EgressRefusal);
    /// What is left to record, when the process ends.
    fn finished(&self, summary: &EgressSummary);
}

/// What policy denies of a way out that is open to any site or any machine: nobody was asked about each
/// place it leads to, so each is judged as it is reached.
pub trait DeniedPlaces: Send + Sync {
    /// Whether a rule denies `requested`, or `address`, where that was found to be. Where `requested` is an
    /// address itself, a rule that denies a name cannot be judged, and is taken to deny it.
    fn denies(&self, requested: &NetworkDestination, address: IpAddr) -> bool;
}

/// How often what is open on a way out that is open is judged again by the rules. **Provisional**: a
/// person who says no sees it hold as soon as they look.
const JUDGED_AGAIN: Duration = Duration::from_secs(2);

/// Where one process may connect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reach {
    /// What its `network.connect` covers, at public addresses alone.
    pub destinations: Vec<NetworkDestination>,
    /// What its `network.lan` covers of its person's own network: each name, and
    /// the addresses it was asked for at.
    pub local_network: Vec<NetworkDestination>,
    /// What its pages may load besides, for a browser of the host's.
    pub loads: Loads,
    /// What it may reach whatever it is called, for a server its person's editor passed.
    pub open: oath_core::egress::OpenNetwork,
}

/// What the pages of a browser may load from hosts nobody was asked about.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Loads {
    /// Nothing: what is not named is refused.
    #[default]
    Nothing,
    /// From any host at a public address, as nearly every page of the web does.
    Anything,
    /// From those it already had, and no other: a script its agent wrote has run in
    /// one of its pages, and could send what it likes to a host of its choosing.
    WhatItHad,
}

impl From<Vec<NetworkDestination>> for Reach {
    fn from(destinations: Vec<NetworkDestination>) -> Self {
        Self {
            destinations,
            ..Self::default()
        }
    }
}

impl Reach {
    /// Whether it covers `requested`, wherever that turns out to be.
    fn covers(&self, requested: &NetworkDestination, had: bool) -> bool {
        covered(&self.destinations, requested)
            || covered(&self.local_network, requested)
            || !self.open.is_shut()
            || match self.loads {
                Loads::Nothing => false,
                Loads::Anything => true,
                Loads::WhatItHad => had,
            }
    }

    /// Those of `addresses` a connection to `requested` may be made to, or the one
    /// that refuses it. A name on the web at any address it may not be at is
    /// refused whole; one asked for on its person's own network is reached where it
    /// was then.
    fn reached(
        &self,
        requested: &NetworkDestination,
        addresses: &[IpAddr],
        near: fn(IpAddr) -> Near,
    ) -> Result<Vec<IpAddr>, Option<IpAddr>> {
        // Nobody was asked about a place an open way leads to: never this computer, by any address of
        // its, nor by the web's what is beside it.
        let named =
            covered(&self.destinations, requested) || covered(&self.local_network, requested);
        if !self.open.is_shut()
            && !named
            && let Some(refused) = addresses.iter().find(|address| match near(**address) {
                Near::Here => true,
                Near::Beside => !self.open.own_network,
                Near::Away => false,
            })
        {
            return Err(Some(*refused));
        }
        let public =
            covered(&self.destinations, requested) || self.loads != Loads::Nothing || self.open.web;
        if !covered(&self.local_network, requested) && !self.open.own_network {
            return match addresses.iter().find(|a| address::refused(**a).is_some()) {
                Some(refused) => Err(Some(*refused)),
                None => Ok(addresses.to_vec()),
            };
        }
        let reached: Vec<IpAddr> = addresses
            .iter()
            .copied()
            .filter(|address| {
                (public && address::refused(*address).is_none())
                    || (oath_core::address::on_own_network(*address)
                        && (self.open.own_network
                            || own_network::one(address::canonical(*address)).is_ok_and(|range| {
                                let port = requested.port();
                                covered(
                                    &self.local_network,
                                    &NetworkDestination::AddressRange { range, port },
                                )
                            })))
            })
            .collect();
        if reached.is_empty() {
            Err(addresses.first().copied())
        } else {
            Ok(reached)
        }
    }
}

fn covered(held: &[NetworkDestination], requested: &NetworkDestination) -> bool {
    held.iter().any(|held| held.covers(requested))
}

/// The host's side of every gateway: where their sockets are made, and how
/// names are resolved and addresses reached.
pub struct EgressHost {
    root: PathBuf,
    forwarder: forwarder::Forwarder,
    directory: OnceLock<Result<PathBuf, String>>,
    resolver: Arc<dyn Resolver>,
    /// Where names on its person's own network were found.
    own_network: own_network::OwnNetwork,
    /// Where an address is, seen from this computer.
    near: fn(IpAddr) -> Near,
    connector: Arc<dyn Connector>,
    limits: EgressLimits,
    /// The host's certificate authority, for a process holding a stand-in;
    /// `None` for a host that keeps none, whose every such process is
    /// refused its sandbox.
    authority: Option<Arc<authority::HostAuthority>>,
    /// The roots a terminated connection's server is verified against: the
    /// system's, read at their first use.
    roots: OnceLock<Arc<Roots>>,
    /// The bundle last written, by the authority's certificate it holds.
    bundle: Mutex<Option<(Vec<u8>, PathBuf)>>,
}

/// The roots a server is verified against, and as a sandbox is given them.
#[derive(Debug)]
struct Roots {
    store: Arc<rustls::RootCertStore>,
    certificates: Vec<rustls::pki_types::CertificateDer<'static>>,
}

impl Roots {
    fn of(certificates: Vec<rustls::pki_types::CertificateDer<'static>>) -> Self {
        let mut store = rustls::RootCertStore::empty();
        let (_, unreadable) = store.add_parsable_certificates(certificates.iter().cloned());
        if unreadable > 0 {
            tracing::debug!(unreadable, "some of the system's roots could not be read");
        }
        Self {
            store: Arc::new(store),
            certificates,
        }
    }

    /// The system's, as every other program on the host finds them.
    fn system() -> Self {
        let found = rustls_native_certs::load_native_certs();
        for error in &found.errors {
            tracing::debug!(%error, "a system root could not be read");
        }
        Self::of(found.certs)
    }
}

impl std::fmt::Debug for EgressHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressHost")
            .field("root", &self.root)
            .field("forwarder", &self.forwarder)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// The directory every host's gateway sockets go under: `egress` in the
/// host's runtime directory, `$XDG_RUNTIME_DIR/oath`. `None` when the platform
/// names no runtime directory: no gateway is then run, and a process granted
/// network is refused its sandbox.
#[must_use]
pub fn default_root() -> Option<PathBuf> {
    std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(|dir| PathBuf::from(dir).join("oath").join("egress"))
}

impl EgressHost {
    /// The host's gateways under `root`, each process's forwarder
    /// `forwarder`, resolving with the host's resolver, connecting directly,
    /// with [`LIMITS`]: the only way a build that serves a person makes one.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>, forwarder: forwarder::Forwarder) -> Self {
        Self {
            root: root.into(),
            forwarder,
            directory: OnceLock::new(),
            resolver: Arc::new(SystemResolver),
            own_network: own_network::OwnNetwork::new(Arc::new(SystemResolver)),
            connector: Arc::new(DirectConnector),
            limits: LIMITS,
            authority: None,
            roots: OnceLock::new(),
            bundle: Mutex::new(None),
            near: own_network::near,
        }
    }

    /// The same host, keeping its certificate authority in the state
    /// directory `authority` names, for the processes that hold a stand-in.
    #[must_use]
    pub fn with_authority(mut self, authority: authority::HostAuthority) -> Self {
        self.authority = Some(Arc::new(authority));
        self
    }

    /// The same host, verifying a terminated connection's server against
    /// `roots` rather than the system's, and giving a stand-in's sandbox
    /// those: a test's own, whose loopback server's certificate they sign
    /// ([`seam`]).
    #[cfg(any(test, feature = "egress-test-seam"))]
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_roots(self, roots: Vec<rustls::pki_types::CertificateDer<'static>>) -> Self {
        let _ = self.roots.set(Arc::new(Roots::of(roots)));
        self
    }

    /// Its person's own network, as a process asks to reach it.
    #[must_use]
    pub const fn own_network(&self) -> &own_network::OwnNetwork {
        &self.own_network
    }

    fn roots(&self) -> Arc<Roots> {
        Arc::clone(self.roots.get_or_init(|| Arc::new(Roots::system())))
    }

    /// The bundle a stand-in's sandbox is given, written into this host's
    /// own directory when the authority it holds is not the one last
    /// written.
    fn bundle(&self, roots: &Roots, authority: &authority::Authority) -> io::Result<PathBuf> {
        let mut last = self
            .bundle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((written, path)) = last.as_ref()
            && written.as_slice() == authority.certificate().as_ref()
        {
            return Ok(path.clone());
        }
        let path = self
            .directory()
            .map_err(io::Error::other)?
            .join(AUTHORITY_BUNDLE_FILE);
        let text = authority::bundle(&roots.certificates, authority.certificate());
        crate::account::write_private(&path, text.as_bytes()).map_err(io::Error::other)?;
        *last = Some((authority.certificate().to_vec(), path.clone()));
        Ok(path)
    }

    /// A test's gateways: its resolver, its connector and its limits, the
    /// address policy unchanged ([`seam`]).
    #[cfg(any(test, feature = "egress-test-seam"))]
    #[doc(hidden)]
    #[must_use]
    pub fn with_seam(
        root: impl Into<PathBuf>,
        forwarder: forwarder::Forwarder,
        resolver: Arc<dyn Resolver>,
        connector: Arc<dyn Connector>,
        limits: EgressLimits,
    ) -> Self {
        Self {
            root: root.into(),
            forwarder,
            directory: OnceLock::new(),
            own_network: own_network::OwnNetwork::new(Arc::clone(&resolver)),
            near: own_network::near,
            resolver,
            connector,
            limits,
            authority: None,
            roots: OnceLock::new(),
            bundle: Mutex::new(None),
        }
    }

    /// The same, for a test: an address is where `near` says.
    #[cfg(any(test, feature = "egress-test-seam"))]
    #[doc(hidden)]
    #[must_use]
    pub fn with_near(mut self, near: fn(IpAddr) -> Near) -> Self {
        self.near = near;
        self
    }

    /// This host's own directory of sockets, made `0700` at its first use:
    /// `<root>/<pid>-<start time>`, named so a later host can tell a dead
    /// host's from a live one's ([`remove_dead_hosts`]).
    ///
    /// # Errors
    ///
    /// Returns why no socket can be made: a directory that is not this
    /// user's alone, or one that cannot be made.
    pub fn directory(&self) -> Result<&Path, String> {
        self.directory
            .get_or_init(|| {
                let start = own_start_time().ok_or("this host's start time cannot be read")?;
                let directory = self
                    .root
                    .join(host_directory_name(std::process::id(), start));
                private_directory(&self.root)?;
                private_directory(&directory)?;
                Ok(directory)
            })
            .as_deref()
            .map_err(Clone::clone)
    }

    /// Start `process`'s gateway, reaching `reach` alone, recording
    /// through `sink`. Must be called within a Tokio runtime, whose tasks
    /// serve it until it is finished or dropped.
    ///
    /// # Errors
    ///
    /// Returns why its socket could not be made.
    pub fn open(
        &self,
        process: ProcessId,
        reach: impl Into<Reach>,
        clock: Arc<dyn Clock>,
        sink: Arc<dyn EgressSink>,
    ) -> io::Result<EgressGateway> {
        self.open_holding(process, reach, clock, sink, stand_in::StandIns::none())
    }

    /// Start `process`'s gateway as [`EgressHost::open`] does, the process
    /// holding `stand_ins`: its gateway terminates TLS for their
    /// destinations and swaps them, and the bundle its sandbox trusts is
    /// written.
    ///
    /// # Errors
    ///
    /// Returns why its socket could not be made, or, for a process holding
    /// a stand-in, why the host's authority or the bundle could not be had:
    /// a host that keeps no authority runs no such process.
    pub fn open_holding(
        &self,
        process: ProcessId,
        reach: impl Into<Reach>,
        clock: Arc<dyn Clock>,
        sink: Arc<dyn EgressSink>,
        stand_ins: stand_in::StandIns,
    ) -> io::Result<EgressGateway> {
        self.start(
            process,
            reach.into(),
            clock,
            sink,
            stand_ins,
            self.limits,
            None,
        )
    }

    /// Start `process`'s gateway where its reach is open, each place it leads to judged by `denied`.
    ///
    /// # Errors
    ///
    /// Returns why its socket could not be made.
    pub fn open_openly(
        &self,
        process: ProcessId,
        reach: Reach,
        clock: Arc<dyn Clock>,
        sink: Arc<dyn EgressSink>,
        denied: Arc<dyn DeniedPlaces>,
    ) -> io::Result<EgressGateway> {
        let none = stand_in::StandIns::none();
        self.start(process, reach, clock, sink, none, self.limits, Some(denied))
    }

    /// Start the gateway of a browser, which is held to a browser's limits and may be
    /// told more as it runs ([`EgressGateway::told`]).
    ///
    /// # Errors
    ///
    /// Returns why its socket could not be made.
    pub fn open_for_a_browser(
        &self,
        process: ProcessId,
        reach: Reach,
        clock: Arc<dyn Clock>,
        sink: Arc<dyn EgressSink>,
    ) -> io::Result<EgressGateway> {
        let none = stand_in::StandIns::none();
        self.start(process, reach, clock, sink, none, BROWSER_LIMITS, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn start(
        &self,
        process: ProcessId,
        reach: Reach,
        clock: Arc<dyn Clock>,
        sink: Arc<dyn EgressSink>,
        stand_ins: stand_in::StandIns,
        limits: EgressLimits,
        denied: Option<Arc<dyn DeniedPlaces>>,
    ) -> io::Result<EgressGateway> {
        // An open way out with nothing to judge it by is shut.
        let reach = Reach {
            open: denied
                .as_ref()
                .map_or_else(Default::default, |_| reach.open),
            ..reach
        };
        let directory = self.directory().map_err(io::Error::other)?;
        let (termination, authority_bundle) = if stand_ins.is_empty() {
            (None, None)
        } else {
            let authority = self
                .authority
                .as_ref()
                .ok_or_else(|| {
                    io::Error::other(
                        "this host keeps no certificate authority, which a stand-in needs",
                    )
                })?
                .current()
                .map_err(io::Error::other)?;
            let roots = self.roots();
            let bundle = self.bundle(&roots, &authority)?;
            (
                Some(terminate::Termination {
                    process,
                    stand_ins,
                    authority,
                    roots: Arc::clone(&roots.store),
                }),
                Some(bundle),
            )
        };
        let socket = directory.join(format!("{process}.sock"));
        let listener = UnixListener::bind(&socket)?;
        // The directory is this user's alone; the socket is too.
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
        let shared = Arc::new(Shared {
            termination,
            reach: Mutex::new(reach),
            denied,
            pins: Mutex::default(),
            told: tokio::sync::watch::Sender::new(()),
            resolver: Arc::clone(&self.resolver),
            connector: Arc::clone(&self.connector),
            near: self.near,
            limits,
            clock,
            sink,
            budget: Budget::new(limits.bytes_each_way),
            established: AtomicUsize::new(0),
            pending: AtomicUsize::new(0),
            lingering: AtomicUsize::new(0),
            state: Mutex::new(State::default()),
        });
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let accept = tokio::spawn(accept(Arc::clone(&shared), listener, stopped));
        Ok(EgressGateway {
            socket,
            authority_bundle,
            shared,
            accept: Some(accept),
            stop,
            finished: false,
        })
    }
}

/// The name of a host's own directory of sockets.
#[must_use]
pub fn host_directory_name(pid: u32, start: u64) -> String {
    format!("{pid}-{start}")
}

/// Remove this host's own directory under `root`, where nothing is in it any more: a process that
/// ran a gateway and is about to end leaves no directory for the next host to remove.
pub fn remove_own_directory(root: &Path) {
    if let Some(start) = own_start_time() {
        let _ = std::fs::remove_dir(root.join(host_directory_name(std::process::id(), start)));
    }
}

/// The pid and start time a host's directory's name gives, when the name is
/// exactly one [`host_directory_name`] makes.
#[must_use]
pub fn parse_host_directory_name(name: &str) -> Option<(u32, u64)> {
    let (pid, start) = name.split_once('-')?;
    let pid: u32 = pid.parse().ok()?;
    let start: u64 = start.parse().ok()?;
    (pid > 0 && host_directory_name(pid, start) == name).then_some((pid, start))
}

/// `path` as a directory of this user's alone: made `0700` if it is not
/// there, and refused if it is a link, not a directory, another's, or open
/// to anyone else.
fn private_directory(path: &Path) -> Result<(), String> {
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
                .map_err(|e| format!("{} could not be made: {e}", path.display()))?;
        }
        Err(e) => return Err(format!("{} could not be made: {e}", path.display())),
    }
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|e| format!("{} could not be read: {e}", path.display()))?;
    if !metadata.is_dir() {
        return Err(format!("{} is not a directory", path.display()));
    }
    if metadata.uid() != rustix::process::getuid().as_raw() {
        return Err(format!("{} is not this user's", path.display()));
    }
    if metadata.mode() & 0o077 != 0 {
        return Err(format!("{} is open to other users", path.display()));
    }
    Ok(())
}

/// This process's start time, in clock ticks since boot.
pub(crate) fn own_start_time() -> Option<u64> {
    let line = std::fs::read_to_string("/proc/self/stat").ok()?;
    line[line.rfind(')')? + 1..]
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

/// What [`remove_dead_hosts`] did.
#[derive(Debug, Default)]
pub struct Sweep {
    /// The dead hosts' directories removed.
    pub removed: Vec<PathBuf>,
    /// What could not be read or removed.
    pub failures: Vec<String>,
}

/// Remove, under `root`, the directory of every host whose process, by pid
/// and start time, is gone, with the sockets it left: a host that died
/// never removed its own. A live host's is left alone, and so is anything not
/// named exactly as a host names its directory, a link, or a file; within a
/// dead host's, only sockets are removed, and the directory only once it is
/// empty.
#[must_use]
pub fn remove_dead_hosts(
    root: &Path,
    processes: &dyn crate::sandbox::orphans::ProcessTable,
) -> Sweep {
    sweep_dead_hosts(root, processes, remove_sockets)
}

/// [`remove_dead_hosts`], each dead host's directory removed by `remove`.
pub(crate) fn sweep_dead_hosts(
    root: &Path,
    processes: &dyn crate::sandbox::orphans::ProcessTable,
    remove: impl Fn(&Path) -> io::Result<()>,
) -> Sweep {
    let mut sweep = Sweep::default();
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return sweep,
        Err(e) => {
            sweep
                .failures
                .push(format!("{} could not be read: {e}", root.display()));
            return sweep;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some((pid, start)) = entry
            .file_name()
            .to_str()
            .and_then(parse_host_directory_name)
        else {
            continue;
        };
        if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        if processes.start_time(pid) == Some(start) {
            continue;
        }
        match remove(&path) {
            Ok(()) => sweep.removed.push(path),
            Err(e) => sweep
                .failures
                .push(format!("{} could not be removed: {e}", path.display())),
        }
    }
    sweep
}

fn remove_sockets(directory: &Path) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt as _;
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        // Its sockets, and the bundle it gave its stand-ins' sandboxes,
        // which holds certificates alone.
        if kind.is_socket() || (kind.is_file() && entry.file_name() == AUTHORITY_BUNDLE_FILE) {
            std::fs::remove_file(entry.path())?;
        }
    }
    std::fs::remove_dir(directory)
}

/// One process's gateway. Finishing it, or dropping it, stops it, removes
/// its socket and records what is left; a gateway never outlives its
/// process's end.
pub struct EgressGateway {
    socket: PathBuf,
    authority_bundle: Option<PathBuf>,
    shared: Arc<Shared>,
    accept: Option<tokio::task::JoinHandle<()>>,
    stop: tokio::sync::watch::Sender<bool>,
    finished: bool,
}

impl std::fmt::Debug for EgressGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressGateway")
            .field("socket", &self.socket)
            .field("reach", &*self.shared.reach())
            .finish_non_exhaustive()
    }
}

/// What the host tells a browser's gateway while it runs. Cloned, it is the same.
#[derive(Clone)]
pub struct Told(Arc<Shared>);

impl std::fmt::Debug for Told {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Told").field(&*self.0.reach()).finish()
    }
}

impl Told {
    /// Let its browser reach these too, `local_network` with the addresses each was
    /// asked for at.
    pub fn allow(
        &self,
        destinations: impl IntoIterator<Item = NetworkDestination>,
        local_network: impl IntoIterator<Item = NetworkDestination>,
    ) {
        let mut reach = self.0.reach();
        for destination in destinations {
            if !reach.destinations.contains(&destination) {
                reach.destinations.push(destination);
            }
        }
        for destination in local_network {
            if !reach.local_network.contains(&destination) {
                reach.local_network.push(destination);
            }
        }
    }

    /// Let its browser reach these and nothing else it was told of before, but what its pages
    /// may load. What is open to any other is ended.
    pub fn reach(
        &self,
        destinations: Vec<NetworkDestination>,
        local_network: Vec<NetworkDestination>,
    ) {
        {
            let mut reach = self.0.reach();
            reach.destinations = destinations;
            reach.local_network = local_network;
        }
        self.0.told.send_replace(());
    }

    /// Know the machine at `host` and `port` by the certificate whose digest is `only` from here on:
    /// its browser reaches it while it shows that one, and not at all where it shows another. What was
    /// open to it before that is ended.
    ///
    /// # Errors
    ///
    /// Why it cannot be.
    pub fn pin(&self, host: &str, port: u16, only: &str) -> Result<(), String> {
        let pin = certificate::Pin::of(host, only)?;
        self.0.pins().insert((host.to_ascii_lowercase(), port), pin);
        self.0.told.send_replace(());
        Ok(())
    }

    /// Say what its pages may load from here on. What is open stays open.
    pub fn loads(&self, loads: Loads) {
        self.0.reach().loads = loads;
    }

    /// Whether it was told of `requested`, by name or by address.
    #[must_use]
    pub fn named(&self, requested: &NetworkDestination) -> bool {
        let reach = self.0.reach();
        covered(&reach.destinations, requested) || covered(&reach.local_network, requested)
    }
}

impl EgressGateway {
    /// What the host tells it while it runs: a browser's alone.
    #[must_use]
    pub fn told(&self) -> Told {
        Told(Arc::clone(&self.shared))
    }

    /// Its socket on the host, which the sandbox binds at [`SOCKET_TARGET`].
    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// What its process's sandbox binds: its socket, and the forwarder
    /// `host` runs.
    #[must_use]
    pub fn binding(&self, host: &EgressHost) -> crate::sandbox::EgressBinding {
        crate::sandbox::EgressBinding {
            socket: self.socket.clone(),
            forwarder: host.forwarder.clone(),
            authority_bundle: self.authority_bundle.clone(),
        }
    }

    /// Stop it once its process has ended: no new connection is taken, those
    /// still open are ended and waited for, the socket is removed, and what
    /// is left is recorded.
    pub async fn finish(mut self) {
        let _ = self.stop.send(true);
        if let Some(accept) = self.accept.take() {
            let _ = accept.await;
        }
        self.close();
    }

    fn close(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        if let Some(accept) = self.accept.take() {
            accept.abort();
        }
        let _ = std::fs::remove_file(&self.socket);
        let summary = self.shared.summary();
        self.shared.sink.finished(&summary);
    }
}

impl Drop for EgressGateway {
    fn drop(&mut self) {
        // Dropped unfinished, as a host stopping drops its tasks: ended at
        // once, its socket removed and its records kept.
        let _ = self.stop.send(true);
        self.close();
    }
}

/// What one gateway's connections share.
struct Shared {
    /// What its process's stand-ins need, when it holds any.
    termination: Option<terminate::Termination>,
    /// Told more as it runs, for a browser; fixed for every other process.
    reach: Mutex<Reach>,
    /// What policy denies of it, where it is open.
    denied: Option<Arc<dyn DeniedPlaces>>,
    /// The machines known by their own certificate, by name and port, likewise.
    pins: Mutex<std::collections::HashMap<(String, u16), certificate::Pin>>,
    /// Marked as either is changed, by which what is open and no longer let is ended.
    told: tokio::sync::watch::Sender<()>,
    resolver: Arc<dyn Resolver>,
    connector: Arc<dyn Connector>,
    near: fn(IpAddr) -> Near,
    limits: EgressLimits,
    clock: Arc<dyn Clock>,
    sink: Arc<dyn EgressSink>,
    budget: Budget,
    established: AtomicUsize,
    pending: AtomicUsize,
    lingering: AtomicUsize,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// When each connection admitted in the last minute was.
    recent: VecDeque<tokio::time::Instant>,
    /// Each destination reached.
    used: BTreeMap<(String, u16), Used>,
    /// Each destination refused, by reason: how many after the first.
    refused: BTreeMap<(String, u16, Reason), Refused>,
}

/// A refusal's reason, ordered, for a map's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reason {
    NotGranted,
    AddressRefused,
    NotResolved,
    ProtocolRefused,
    LimitReached,
    StandInElsewhere,
    StandInRevoked,
    ServerNotVerified,
    DeniedByRule,
}

impl Reason {
    const fn recorded(self) -> EgressDenialReason {
        match self {
            Self::NotGranted => EgressDenialReason::NotGranted,
            Self::AddressRefused => EgressDenialReason::AddressRefused,
            Self::NotResolved => EgressDenialReason::NotResolved,
            Self::ProtocolRefused => EgressDenialReason::ProtocolRefused,
            Self::LimitReached => EgressDenialReason::LimitReached,
            Self::StandInElsewhere => EgressDenialReason::StandInElsewhere,
            Self::StandInRevoked => EgressDenialReason::StandInRevoked,
            Self::ServerNotVerified => EgressDenialReason::ServerNotVerified,
            Self::DeniedByRule => EgressDenialReason::DeniedByRule,
        }
    }

    /// What the process is told, and with which status.
    const fn status(self) -> (u16, &'static str, &'static str) {
        match self {
            Self::NotGranted => (403, "Forbidden", "nothing this process was granted covers"),
            Self::AddressRefused => (
                403,
                "Forbidden",
                "an address no grant of this process reaches, one of the person's own network that \
                 network.lan was not asked for or this computer's own, is",
            ),
            Self::NotResolved => (502, "Bad Gateway", "no address was found for"),
            Self::ProtocolRefused => (400, "Bad Request", "the request was not one served, for"),
            Self::LimitReached => (429, "Too Many Requests", "an egress limit was reached, for"),
            Self::StandInElsewhere => (
                403,
                "Forbidden",
                "a stand-in goes only where its binding's form puts it, at its destinations; not",
            ),
            Self::StandInRevoked => (
                403,
                "Forbidden",
                "the stand-in's binding, or this process's secrets.use, is no longer in force, for",
            ),
            Self::ServerNotVerified => (
                502,
                "Bad Gateway",
                "the server's certificate could not be verified, for",
            ),
            Self::DeniedByRule => (
                403,
                "Forbidden",
                "a rule of the person's or this computer's denies it, or denies a name that an \
                 address asked for by itself may be",
            ),
        }
    }
}

struct Used {
    binding: Option<CredentialBindingId>,
    connections: u32,
    open: u32,
    bytes_sent: u64,
    bytes_received: u64,
    first_at: Timestamp,
    last_at: Timestamp,
}

struct Refused {
    address: Option<IpAddr>,
    more: u32,
}

/// Decrements its counter when dropped.
struct Slot<'a>(&'a AtomicUsize);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Take a slot of `counter`'s `limit`, if one is free.
fn slot(counter: &AtomicUsize, limit: usize) -> Option<Slot<'_>> {
    let before = counter.fetch_add(1, Ordering::SeqCst);
    let slot = Slot(counter);
    (before < limit).then_some(slot)
}

impl Shared {
    fn reach(&self) -> std::sync::MutexGuard<'_, Reach> {
        self.reach
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether `requested` may be asked for, wherever it turns out to be.
    fn covers(&self, requested: &NetworkDestination, host: &str, port: u16) -> bool {
        let had = self.lock().used.contains_key(&(host.to_owned(), port));
        self.reach().covers(requested, had)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Refuse `host:port` for `reason`: recorded at once the first time,
    /// counted after; past [`MAX_REFUSED_DESTINATIONS`], counted under one
    /// destination for the reason, host empty and port 0. The host is
    /// recorded, and logged, without a stand-in in it.
    fn refuse(&self, host: &str, port: u16, reason: Reason, address: Option<IpAddr>) {
        let host = self.recorded_host(host);
        let (host, port, address, first) = {
            let mut state = self.lock();
            let mut key = (host, port, reason);
            let mut address = address;
            if !state.refused.contains_key(&key) && state.refused.len() >= MAX_REFUSED_DESTINATIONS
            {
                key = (String::new(), 0, reason);
                address = None;
            }
            let first = match state.refused.get_mut(&key) {
                Some(refused) => {
                    refused.more = refused.more.saturating_add(1);
                    false
                }
                None => {
                    state
                        .refused
                        .insert(key.clone(), Refused { address, more: 0 });
                    true
                }
            };
            (key.0, key.1, address, first)
        };
        tracing::debug!(%host, port, ?reason, ?address, "the egress gateway refused a connection");
        if first {
            self.sink.denied(&EgressRefusal {
                host,
                port,
                address,
                reason: reason.recorded(),
                refusals: 1,
            });
        }
    }

    /// `host` as a record or a log line holds it: cut to the longest a host
    /// name may be, and with no stand-in in it (a stand-in is never recorded).
    /// Each stand-in as it is is replaced by the marker captured output's are;
    /// a host still holding one in another form is replaced whole.
    fn recorded_host(&self, host: &str) -> String {
        let Some(termination) = &self.termination else {
            return cut(host);
        };
        let stand_ins = &termination.stand_ins;
        if stand_ins.found_in(host.as_bytes()).is_empty() {
            return cut(host);
        }
        let marker = String::from_utf8_lossy(crate::scrub::REDACTED).into_owned();
        let mut scrubbed = host.to_owned();
        for stand_in in stand_ins.iter() {
            scrubbed = scrubbed.replace(stand_in.token(), &marker);
        }
        if !stand_ins.found_in(scrubbed.as_bytes()).is_empty() {
            scrubbed = marker;
        }
        cut(&scrubbed)
    }

    fn summary(&self) -> EgressSummary {
        let now = self.clock.now();
        let state = self.lock();
        EgressSummary {
            used: state
                .used
                .iter()
                .map(|((host, port), used)| EgressUsage {
                    binding_id: used.binding,
                    host: host.clone(),
                    port: *port,
                    connections: used.connections,
                    bytes_sent: used.bytes_sent,
                    bytes_received: used.bytes_received,
                    first_at: used.first_at,
                    // A connection still open when its process ended closed
                    // then.
                    last_at: if used.open > 0 { now } else { used.last_at },
                })
                .collect(),
            refusals: state
                .refused
                .iter()
                .filter(|(_, refused)| refused.more > 0)
                .map(|((host, port, reason), refused)| EgressRefusal {
                    host: host.clone(),
                    port: *port,
                    address: refused.address,
                    reason: reason.recorded(),
                    refusals: refused.more,
                })
                .collect(),
        }
    }

    /// Admit one more connection under the rate limit, or say it is past it.
    fn admit(&self) -> bool {
        let now = tokio::time::Instant::now();
        let mut state = self.lock();
        while state
            .recent
            .front()
            .is_some_and(|at| now.duration_since(*at) >= Duration::from_secs(60))
        {
            state.recent.pop_front();
        }
        if state.recent.len() >= self.limits.per_minute {
            return false;
        }
        state.recent.push_back(now);
        true
    }

    fn opened(&self, host: &str, port: u16) {
        let now = self.clock.now();
        let mut state = self.lock();
        let used = state.used.entry((host.to_owned(), port)).or_insert(Used {
            binding: None,
            connections: 0,
            open: 0,
            bytes_sent: 0,
            bytes_received: 0,
            first_at: now,
            last_at: now,
        });
        used.connections = used.connections.saturating_add(1);
        used.open = used.open.saturating_add(1);
    }

    fn counted(&self, host: &str, port: u16, direction: Direction, n: u64) {
        let mut state = self.lock();
        if let Some(used) = state.used.get_mut(&(host.to_owned(), port)) {
            match direction {
                Direction::Sent => used.bytes_sent = used.bytes_sent.saturating_add(n),
                Direction::Received => used.bytes_received = used.bytes_received.saturating_add(n),
            }
        }
    }

    /// A stand-in for `binding` was swapped at `host:port`.
    fn swapped(&self, host: &str, port: u16, binding: CredentialBindingId) {
        let mut state = self.lock();
        if let Some(used) = state.used.get_mut(&(host.to_owned(), port)) {
            used.binding.get_or_insert(binding);
        }
    }

    fn closed(&self, host: &str, port: u16) {
        let now = self.clock.now();
        let mut state = self.lock();
        if let Some(used) = state.used.get_mut(&(host.to_owned(), port)) {
            used.open = used.open.saturating_sub(1);
            used.last_at = now;
        }
    }

    /// Answer a refusal for `reason`, naming `what`, and close lingering.
    async fn answer(&self, stream: &mut UnixStream, reason: Reason, what: &str) {
        let (status, phrase, text) = reason.status();
        let text = if what.is_empty() {
            text.trim_end_matches(", for").to_owned()
        } else {
            format!("{text} {what}")
        };
        self.close_answered(stream, &response(status, phrase, &text))
            .await;
    }

    /// Write `answer` whole, shut the gateway's side, and close lingering: read
    /// and drop what the process still sends until it closes, for
    /// [`EgressLimits::linger`] and [`EgressLimits::linger_bytes`] at most, and
    /// only while fewer than [`EgressLimits::lingering`] connections do, one
    /// past it closed at once. A close with bytes unread resets the connection:
    /// its other end, the forwarder, then fails its next write, and a TCP peer
    /// is sent a reset that can discard the answer before it is read.
    async fn close_answered(&self, stream: &mut UnixStream, answer: &[u8]) {
        let _ = stream.write_all(answer).await;
        let _ = stream.shutdown().await;
        let Some(_lingering) = slot(&self.lingering, self.limits.lingering) else {
            return;
        };
        let _ =
            tokio::time::timeout(self.limits.linger, drain(stream, self.limits.linger_bytes)).await;
    }

    /// Serve one connection from the sandbox.
    async fn serve(self: Arc<Self>, mut stream: UnixStream) {
        let Some(waiting) = slot(&self.pending, self.limits.pending) else {
            self.refuse("", 0, Reason::LimitReached, None);
            self.answer(&mut stream, Reason::LimitReached, "").await;
            return;
        };
        let read = tokio::time::timeout(self.limits.head_deadline, read_head(&mut stream)).await;
        drop(waiting);
        let (head, leftover) = match read {
            Ok(Ok(Some(read))) => read,
            // Closed, or failed, before it asked anything: nothing to refuse.
            Ok(Ok(None) | Err(HeadError::Io)) => return,
            Err(_) | Ok(Err(HeadError::TooLong)) => {
                self.refuse("", 0, Reason::ProtocolRefused, None);
                self.answer(&mut stream, Reason::ProtocolRefused, "").await;
                return;
            }
        };
        let request = match request::parse(&head) {
            Ok(request) => request,
            Err(why) => {
                self.refuse("", 0, Reason::ProtocolRefused, None);
                self.answer(&mut stream, Reason::ProtocolRefused, why.0)
                    .await;
                return;
            }
        };
        let (target, port) = request.destination();
        let (target, port) = (target.clone(), port);
        let host = target.display();
        let requested = requested(&target, port);
        // A stand-in in a head the gateway reads, a `CONNECT`'s or a plain
        // HTTP request's, is where no form puts it; and in the host it names,
        // as the gateway reads it, whatever case it was sent in. Recorded with
        // the stand-in replaced.
        if let Some(termination) = &self.termination
            && (!termination.stand_ins.found_in(&head).is_empty()
                || !termination.stand_ins.found_in(host.as_bytes()).is_empty())
        {
            self.refuse(&host, port, Reason::StandInElsewhere, None);
            self.answer(
                &mut stream,
                Reason::StandInElsewhere,
                &format!("{}:{port}", self.recorded_host(&host)),
            )
            .await;
            return;
        }
        let Some(requested) = requested.filter(|asked| self.covers(asked, &host, port)) else {
            self.refuse(&host, port, Reason::NotGranted, None);
            self.answer(&mut stream, Reason::NotGranted, &format!("{host}:{port}"))
                .await;
            return;
        };
        let Some(established) = (!self.budget.exhausted())
            .then(|| slot(&self.established, self.limits.concurrent))
            .flatten()
            .filter(|_| self.admit())
        else {
            self.refuse(&host, port, Reason::LimitReached, None);
            self.answer(&mut stream, Reason::LimitReached, &format!("{host}:{port}"))
                .await;
            return;
        };
        // The fault matrix's host killed while its gateway serves a
        // connection: admitted, nothing resolved or dialled.
        oath_core::failpoint!("egress.connection_admitted");
        let addresses = match &target {
            Target::Address(address) => vec![*address],
            Target::Name(name) => {
                let resolved = tokio::time::timeout(
                    self.limits.connect_timeout,
                    self.resolver.resolve(name, port),
                )
                .await;
                match resolved {
                    Ok(Ok(addresses)) if !addresses.is_empty() => addresses,
                    _ => {
                        self.refuse(&host, port, Reason::NotResolved, None);
                        // Its slot freed before it lingers, as for every
                        // refusal before a server is reached.
                        drop(established);
                        self.answer(&mut stream, Reason::NotResolved, &format!("{host}:{port}"))
                            .await;
                        return;
                    }
                }
            }
        };
        // Every address checked before any is used.
        let reached = (self.reach())
            .reached(&requested, &addresses, self.near)
            .map_err(|refused| (Reason::AddressRefused, refused))
            .and_then(|reached| {
                self.but_what_is_denied(&requested, reached)
                    .map_err(|refused| (Reason::DeniedByRule, refused))
            });
        let addresses = match reached {
            Ok(addresses) => addresses,
            Err((reason, refused)) => {
                self.refuse(&host, port, reason, refused);
                drop(established);
                self.answer(&mut stream, reason, &format!("{host}:{port}"))
                    .await;
                return;
            }
        };
        let mut server = None;
        for checked in addresses {
            let to = SocketAddr::new(address::canonical(checked), port);
            if let Ok(connected) = self
                .connector
                .connect(to, self.limits.connect_timeout)
                .await
            {
                server = Some((connected, to.ip()));
                break;
            }
        }
        let Some((mut server, at)) = server else {
            tracing::debug!(%host, port, "the egress gateway could not reach a granted destination");
            drop(established);
            self.close_answered(
                &mut stream,
                &response(502, "Bad Gateway", "the server could not be reached"),
            )
            .await;
            return;
        };
        self.opened(&host, port);
        let terminated = matches!(request, Request::Connect { .. })
            && self
                .termination
                .as_ref()
                .is_some_and(|termination| termination.stand_ins.terminates(&requested));
        if terminated {
            let ended = terminate::run(
                Arc::clone(&self),
                stream,
                server,
                &target,
                requested,
                &host,
                port,
            )
            .await;
            match ended {
                Ok(Ended::Exhausted(_)) => self.refuse(&host, port, Reason::LimitReached, None),
                Ok(_) => {}
                Err((terminate::Refused::NotVerified, mut stream)) => {
                    self.refuse(&host, port, Reason::ServerNotVerified, None);
                    self.answer(
                        &mut stream,
                        Reason::ServerNotVerified,
                        &format!("{host}:{port}"),
                    )
                    .await;
                }
                Err((terminate::Refused::Unreachable, mut stream)) => {
                    self.close_answered(
                        &mut stream,
                        &response(
                            502,
                            "Bad Gateway",
                            "the server could not be reached over TLS",
                        ),
                    )
                    .await;
                }
            }
            self.closed(&host, port);
            return;
        }
        let pin = matches!(request, Request::Connect { .. })
            .then(|| (self.pins().get(&(host.to_ascii_lowercase(), port))).cloned())
            .flatten();
        if let Some(pin) = pin {
            self.relay_pinned(&pin, stream, server, &host, port).await;
            self.closed(&host, port);
            return;
        }
        // A plain HTTP request's every byte after its head, those read with
        // it included, is searched for a stand-in, which ends the
        // connection before the bytes holding it are sent.
        let mut searched: Option<(crate::scrub::Scrubber, Vec<u8>)> = None;
        let to_server = match request {
            Request::Connect { .. } => {
                if stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .is_err()
                {
                    self.closed(&host, port);
                    return;
                }
                leftover
            }
            Request::Forward { head, .. } => match &self.termination {
                Some(termination) => {
                    let mut scrubber = termination.stand_ins.detector();
                    let released = scrubber.feed(&leftover);
                    if scrubber.found() {
                        self.refuse(&host, port, Reason::StandInElsewhere, None);
                        self.answer(
                            &mut stream,
                            Reason::StandInElsewhere,
                            &format!("{host}:{port}"),
                        )
                        .await;
                        self.closed(&host, port);
                        return;
                    }
                    searched = Some((scrubber, released));
                    head
                }
                None => {
                    let mut out = head;
                    out.extend_from_slice(&leftover);
                    out
                }
            },
        };
        let ended = if to_server.is_empty() {
            Ended::Closed
        } else if !self.budget.take(Direction::Sent, to_server.len() as u64) {
            Ended::Exhausted(Direction::Sent)
        } else if server.write_all(&to_server).await.is_ok() {
            self.counted(&host, port, Direction::Sent, to_server.len() as u64);
            Ended::Closed
        } else {
            self.closed(&host, port);
            return;
        };
        let ended = match (ended, searched) {
            (Ended::Closed, Some((scrubber, pending))) => {
                let found = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let searched = Searched {
                    inner: stream,
                    scrubber,
                    found: Arc::clone(&found),
                    pending,
                    eof: false,
                };
                let ended = self.tunnel(searched, server, &host, port, at).await;
                if found.load(Ordering::SeqCst) {
                    self.refuse(&host, port, Reason::StandInElsewhere, None);
                }
                ended
            }
            (Ended::Closed, None) => self.tunnel(stream, server, &host, port, at).await,
            (ended, _) => ended,
        };
        if matches!(ended, Ended::Exhausted(_)) {
            self.refuse(&host, port, Reason::LimitReached, None);
        }
        self.closed(&host, port);
    }

    /// Relay a browser's connection to a machine that is known by its certificate: TLS ended with it
    /// here, refused where it shows another, and the browser spoken to in its place.
    async fn relay_pinned(
        &self,
        pin: &certificate::Pin,
        mut browser: UnixStream,
        server: tokio::net::TcpStream,
        host: &str,
        port: u16,
    ) {
        let within = self.limits.connect_timeout;
        let machine = match tokio::time::timeout(within, pin.reach(server, host)).await {
            Ok(Ok(machine)) => machine,
            Ok(Err(error)) => {
                tracing::debug!(%host, port, %error, "a machine is not the one its person compared");
                self.refuse(host, port, Reason::ServerNotVerified, None);
                let what = format!("{host}:{port}");
                self.answer(&mut browser, Reason::ServerNotVerified, &what)
                    .await;
                return;
            }
            Err(_) => {
                let why = "the server could not be reached over TLS";
                self.close_answered(&mut browser, &response(502, "Bad Gateway", why))
                    .await;
                return;
            }
        };
        if browser
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let stood_in = tokio::time::timeout(self.limits.head_deadline, pin.stand_in(browser));
        let Ok(Ok(browser)) = stood_in.await else {
            return;
        };
        let counted = |direction: Direction, n: u64| self.counted(host, port, direction, n);
        let idle = self.limits.idle;
        let relayed = relay::relay(browser, machine, &self.budget, idle, &counted);
        let ended = self
            .while_let(relayed, self.lets_go_on(host, port, None))
            .await;
        if matches!(ended, Ended::Exhausted(_)) {
            self.refuse(host, port, Reason::LimitReached, None);
        }
    }

    /// Relay a connection the gateway has opened, untouched: a tunnel, or a
    /// plain HTTP request after its head.
    async fn tunnel<C>(
        &self,
        client: C,
        server: tokio::net::TcpStream,
        host: &str,
        port: u16,
        at: IpAddr,
    ) -> Ended
    where
        C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let counted = |direction: Direction, n: u64| self.counted(host, port, direction, n);
        let relayed = relay::relay(client, server, &self.budget, self.limits.idle, &counted);
        // One that began before its machine was known by its certificate is held to none.
        let goes_on = self.lets_go_on(host, port, Some(at));
        let is_let =
            || goes_on() && !(self.pins()).contains_key(&(host.to_ascii_lowercase(), port));
        self.while_let(relayed, is_let).await
    }

    /// `addresses`, where `requested` is, without those a rule denies; or the one that leaves none.
    fn but_what_is_denied(
        &self,
        requested: &NetworkDestination,
        addresses: Vec<IpAddr>,
    ) -> Result<Vec<IpAddr>, Option<IpAddr>> {
        let Some(denied) = &self.denied else {
            return Ok(addresses);
        };
        let first = addresses.first().copied();
        let left: Vec<IpAddr> = (addresses.into_iter())
            .filter(|address| !denied.denies(requested, *address))
            .collect();
        if left.is_empty() {
            Err(first)
        } else {
            Ok(left)
        }
    }

    fn pins(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<(String, u16), certificate::Pin>> {
        (self.pins.lock()).unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether what is open to `host` and `port` may stay so, asked as often as what this was told
    /// changes: to a machine of a person's own network, for as long as it is let as one, whatever
    /// pages may load of the web.
    /// And, where its way out is open, to any place for as long as no rule denies it, `at` where it is.
    fn lets_go_on(&self, host: &str, port: u16, at: Option<IpAddr>) -> impl Fn() -> bool {
        let target = host
            .parse()
            .map_or_else(|_| Target::Name(host.to_owned()), Target::Address);
        let to = requested(&target, port);
        let is_near =
            |reach: &Reach| (to.as_ref()).is_some_and(|to| covered(&reach.local_network, to));
        let was_near = is_near(&self.reach());
        move || {
            let reach = self.reach();
            if let (Some(denied), Some(to), Some(at)) = (&self.denied, &to, at)
                && denied.denies(to, at)
            {
                return false;
            }
            to.as_ref().is_some_and(|to| {
                if was_near {
                    covered(&reach.local_network, to)
                } else {
                    reach.covers(to, true)
                }
            })
        }
    }

    /// What `relayed` comes to, ended as soon as what this was told no longer has it be let.
    async fn while_let(
        &self,
        relayed: impl Future<Output = Ended>,
        is_let: impl Fn() -> bool,
    ) -> Ended {
        let mut told = self.told.subscribe();
        tokio::pin!(relayed);
        // Nothing tells it of a rule made meanwhile, so where rules are what it is judged by it looks.
        let looks_again = self.denied.is_some();
        while is_let() {
            tokio::select! {
                ended = &mut relayed => return ended,
                () = tokio::time::sleep(JUDGED_AGAIN), if looks_again => {}
                changed = told.changed() => if changed.is_err() {
                    return relayed.await;
                },
            }
        }
        Ended::Closed
    }
}

/// Whether `name`'s last part is a number, in tens, in eights or in sixteens.
fn ends_in_a_number(name: &str) -> bool {
    let last = name
        .trim_end_matches('.')
        .rsplit('.')
        .next()
        .unwrap_or_default();
    let lowered = last.to_ascii_lowercase();
    let digits = lowered.strip_prefix("0x");
    digits.map_or_else(
        || !lowered.is_empty() && lowered.bytes().all(|b| b.is_ascii_digit()),
        |digits| digits.bytes().all(|b| b.is_ascii_hexdigit()),
    )
}

/// What `target:port` asks for, as a destination a grant could cover;
/// `None` for what no grant names.
fn requested(target: &Target, port: u16) -> Option<NetworkDestination> {
    let port = Port::new(port).ok()?;
    Some(match target {
        // An address written some other way, `0x5d.184.215.14` or `1572395790`, which a resolver reads as
        // one and no rule does: no name of a site's ends so.
        Target::Name(name) if ends_in_a_number(name) => return None,
        Target::Name(name) => NetworkDestination::Host {
            // Of one label too, which only a grant of a person's own network
            // covers.
            host: HostName::on_own_network(name).ok()?,
            port,
        },
        Target::Address(address) => {
            let prefix = if address.is_ipv4() { 32 } else { 128 };
            NetworkDestination::AddressRange {
                range: AddressRange::new(*address, prefix).ok()?,
                port,
            }
        }
    })
}

/// A process's end of a plain HTTP connection, what it sends searched for a
/// stand-in: what could still be the start of one is held back, and one
/// found ends the reading in an error before its bytes are passed on.
struct Searched {
    inner: UnixStream,
    scrubber: crate::scrub::Scrubber,
    found: Arc<std::sync::atomic::AtomicBool>,
    pending: Vec<u8>,
    eof: bool,
}

impl tokio::io::AsyncRead for Searched {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.pending.is_empty() {
                let n = this.pending.len().min(buf.remaining());
                buf.put_slice(&this.pending[..n]);
                this.pending.drain(..n);
                return std::task::Poll::Ready(Ok(()));
            }
            if this.eof {
                return std::task::Poll::Ready(Ok(()));
            }
            let mut chunk = [0u8; 8192];
            let mut read = tokio::io::ReadBuf::new(&mut chunk);
            std::task::ready!(std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
            let out = if read.filled().is_empty() {
                this.eof = true;
                this.scrubber.finish()
            } else {
                this.scrubber.feed(read.filled())
            };
            if this.scrubber.found() {
                this.found.store(true, Ordering::SeqCst);
                return std::task::Poll::Ready(Err(io::Error::other(
                    "a stand-in was sent in plain HTTP",
                )));
            }
            this.pending = out;
        }
    }
}

impl tokio::io::AsyncWrite for Searched {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// A host as a record holds it, cut to the longest a host name may be.
fn cut(host: &str) -> String {
    let mut end = host.len().min(oath_core::egress::MAX_HOST_NAME_BYTES);
    while !host.is_char_boundary(end) {
        end -= 1;
    }
    host[..end].to_owned()
}

enum HeadError {
    TooLong,
    Io,
}

impl From<io::Error> for HeadError {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

/// Read one request head, and what followed it in the same reads. `None`
/// for a connection closed before it was whole.
async fn read_head(stream: &mut UnixStream) -> Result<Option<(Vec<u8>, Vec<u8>)>, HeadError> {
    let mut buffer: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(None);
        }
        let searched_from = buffer.len().saturating_sub(3);
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(end) = request::head_end(&buffer[searched_from..]).map(|e| e + searched_from) {
            let leftover = buffer.split_off(end);
            return Ok(Some((buffer, leftover)));
        }
        if buffer.len() > request::MAX_HEAD_BYTES {
            return Err(HeadError::TooLong);
        }
    }
}

fn response(status: u16, phrase: &str, text: &str) -> Vec<u8> {
    let body = format!("oath egress gateway: {text}\n");
    format!(
        "HTTP/1.1 {status} {phrase}\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Read and drop what `stream` sends until it closes or fails, or `bytes`
/// have been read, rounded up to the 8 KiB read that passes them: a
/// lingering close's reading, the gateway's and the forwarder's, whose
/// caller bounds its time.
async fn drain<R>(stream: &mut R, bytes: usize)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut chunk = [0u8; 8192];
    let mut left = bytes;
    while left > 0 {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(read) => left = left.saturating_sub(read),
        }
    }
}

/// Take connections until told to stop, then end those still open.
async fn accept(
    shared: Arc<Shared>,
    listener: UnixListener,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    connections.spawn(Arc::clone(&shared).serve(stream));
                }
                Err(error) => {
                    tracing::warn!(%error, "the egress gateway could not take a connection");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    connections.shutdown().await;
}

/// The ledger's sink: `egress.denied` and `egress.used` on the stream of the
/// operation that ran the process, or its task's, attributed as its
/// `process.started` is.
pub(crate) struct LedgerSink {
    pub writer: Arc<oath_store::EventWriter>,
    pub clock: Arc<dyn Clock>,
    pub context: crate::capability::CapabilityContext,
    pub process_id: ProcessId,
}

impl LedgerSink {
    fn commit(&self, events: Vec<oath_core::event::DomainEvent>) {
        use oath_core::event::{NewEvent, StreamRef};
        let context = &self.context;
        let stream = match context.operation {
            Some(operation) => StreamRef::operation(operation.operation_id),
            None => StreamRef::task(context.task_id),
        };
        let now = self.clock.now();
        let batch = events
            .into_iter()
            .map(|event| {
                let builder = NewEvent::builder(stream.clone(), now, event)
                    .principal(context.principal_id)
                    .session(context.session_id)
                    .task(context.task_id)
                    .agent(context.agent_id)
                    .workspace(context.workspace_id);
                let event = match context.operation {
                    Some(operation) => builder.caused_by(operation.requested_by),
                    None => builder,
                }
                .build();
                (event, Vec::new())
            })
            .collect::<Vec<_>>();
        if batch.is_empty() {
            return;
        }
        if let Err(error) = self.writer.commit_all(batch) {
            tracing::warn!(%error, "could not record the egress gateway's audit");
        }
    }

    fn denial(&self, refusal: &EgressRefusal) -> oath_core::event::DomainEvent {
        oath_core::event::DomainEvent::EgressDenied(oath_core::event::EgressDenied {
            process_id: self.process_id,
            operation_id: self.context.operation.map(|o| o.operation_id),
            host: refusal.host.clone(),
            port: refusal.port,
            address: refusal.address,
            reason: refusal.reason,
            refusals: refusal.refusals,
        })
    }
}

impl EgressSink for LedgerSink {
    fn denied(&self, refusal: &EgressRefusal) {
        self.commit(vec![self.denial(refusal)]);
    }

    fn finished(&self, summary: &EgressSummary) {
        let mut events: Vec<_> = summary
            .used
            .iter()
            .map(|used| {
                oath_core::event::DomainEvent::EgressUsed(oath_core::event::EgressUsed {
                    process_id: self.process_id,
                    operation_id: self.context.operation.map(|o| o.operation_id),
                    host: used.host.clone(),
                    port: used.port,
                    connections: used.connections,
                    bytes_sent: used.bytes_sent,
                    bytes_received: used.bytes_received,
                    first_at: used.first_at,
                    last_at: used.last_at,
                    binding_id: used.binding_id,
                })
            })
            .collect();
        events.extend(summary.refusals.iter().map(|r| self.denial(r)));
        self.commit(events);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A server let reach the web reaches no machine of its person's own network, one let reach that no
    // site, and neither this computer itself or a cloud's own address, whatever name leads there.
    #[test]
    fn what_is_let_reach_the_web_or_an_own_network_reaches_that_alone() {
        let (public, own, here, metadata) = (
            "93.184.216.34".parse::<IpAddr>().unwrap(),
            "192.168.1.13".parse::<IpAddr>().unwrap(),
            "127.0.0.1".parse::<IpAddr>().unwrap(),
            "169.254.169.254".parse::<IpAddr>().unwrap(),
        );
        let asked = NetworkDestination::Host {
            host: HostName::on_own_network("somewhere.example").unwrap(),
            port: Port::new(443).unwrap(),
        };
        // This computer, and another of the same house, at addresses the whole internet may reach.
        fn near(address: IpAddr) -> Near {
            match address.to_string().as_str() {
                "93.184.216.5" | "192.168.1.2" => Near::Here,
                "93.184.216.9" | "192.168.1.13" => Near::Beside,
                _ => Near::Away,
            }
        }
        let [this, mine, beside] =
            ["93.184.216.5", "192.168.1.2", "93.184.216.9"].map(|at| at.parse().unwrap());
        let reached = |web, own_network, addresses: &[IpAddr]| {
            let reach = Reach {
                open: oath_core::egress::OpenNetwork { web, own_network },
                ..Reach::default()
            };
            let covered = reach.covers(&asked, false);
            covered
                .then(|| reach.reached(&asked, addresses, near).ok())
                .flatten()
        };
        for (web, own_network, may) in [
            (false, false, [false, false]),
            (true, false, [true, false]),
            (false, true, [false, true]),
            (true, true, [true, true]),
        ] {
            assert_eq!(reached(web, own_network, &[public]).is_some(), may[0]);
            assert_eq!(reached(web, own_network, &[own]).is_some(), may[1]);
            let house = reached(web, own_network, &[beside]).is_some();
            assert_eq!(house, web && own_network, "a machine of the house");
            for never in [here, metadata, this, mine] {
                assert_eq!(reached(web, own_network, &[never]), None, "{never}");
            }
        }
        assert_eq!(
            reached(true, false, &[public, own]),
            None,
            "a name at both is refused whole"
        );
        assert_eq!(reached(false, true, &[public, own]), Some(vec![own]));
    }

    // An address is one however it is written, and is never taken for a name.
    #[test]
    fn an_address_written_as_a_number_is_no_name() {
        for written in [
            "0x5d.0xb8.0xd8.0x22",
            "1572395790",
            "0135.0270.0330.042",
            "93.184.55330",
            "a.0x",
        ] {
            let asked = requested(&Target::Name(written.to_owned()), 443);
            assert_eq!(asked, None, "{written}");
        }
        for name in ["example.com", "nas", "x1.y2", "0x.example"] {
            assert!(
                requested(&Target::Name(name.to_owned()), 443).is_some(),
                "{name}"
            );
        }
    }

    #[test]
    fn a_hosts_directory_name_reads_back_only_as_a_host_writes_it() {
        assert_eq!(
            parse_host_directory_name("4242-1234567"),
            Some((4242, 1234567))
        );
        for name in [
            "0-1", "+1-2", "01-2", "1-02", "1-2-3", "a-1", "1-", "-1", "1", "",
        ] {
            assert_eq!(parse_host_directory_name(name), None, "{name}");
        }
    }

    #[derive(Default)]
    struct Table(BTreeMap<u32, u64>);

    impl crate::sandbox::orphans::ProcessTable for Table {
        fn start_time(&self, pid: u32) -> Option<u64> {
            self.0.get(&pid).copied()
        }
    }

    #[test]
    fn a_dead_hosts_sockets_are_removed_and_a_live_hosts_and_anything_else_left() {
        // A host's death leaves no socket a later host trips over, and nothing
        // but a dead host's is touched.
        let root = tempfile::tempdir().unwrap();
        let dead = root.path().join("100-5");
        let reused = root.path().join("200-5");
        let live = root.path().join("300-7");
        let odd = root.path().join("not-a-host");
        for dir in [&dead, &reused, &live, &odd] {
            std::fs::create_dir(dir).unwrap();
        }
        let listeners: Vec<_> = [&dead, &reused, &live, &odd]
            .iter()
            .map(|dir| std::os::unix::net::UnixListener::bind(dir.join("p.sock")).unwrap())
            .collect();
        std::fs::write(dead.join("kept-file"), b"x").unwrap();
        std::os::unix::fs::symlink(&live, root.path().join("400-9")).unwrap();
        let table = Table(BTreeMap::from([(200, 6), (300, 7), (400, 1)]));
        let sweep = remove_dead_hosts(root.path(), &table);
        // The dead host's directory still holds a file it did not make as a
        // socket: its sockets are gone and the directory is left.
        assert!(!dead.join("p.sock").exists());
        assert!(dead.join("kept-file").exists());
        assert_eq!(sweep.failures.len(), 1, "{sweep:?}");
        // A pid reused by a process started at another time is a dead host.
        assert!(!reused.exists());
        assert!(sweep.removed.contains(&reused));
        assert!(live.join("p.sock").exists(), "a live host's");
        assert!(odd.join("p.sock").exists(), "not a host's");
        assert!(root.path().join("400-9").exists(), "a link is not followed");
        drop(listeners);
    }

    #[test]
    fn a_hosts_socket_directory_is_its_users_alone_or_refused() {
        let root = tempfile::tempdir().unwrap();
        let made = root.path().join("a/b");
        private_directory(&made).unwrap();
        assert_eq!(std::fs::metadata(&made).unwrap().mode() & 0o777, 0o700);
        let open = root.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            private_directory(&open)
                .unwrap_err()
                .contains("open to other users")
        );
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&made, &link).unwrap();
        assert!(
            private_directory(&link)
                .unwrap_err()
                .contains("not a directory")
        );
    }
}
