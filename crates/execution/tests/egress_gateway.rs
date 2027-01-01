//! The egress gateway.
//!
//! A process granted `network.connect` reaches its destinations through the
//! gateway the host runs for it, and nothing else: no other host or port,
//! no address of a refused class however it is named, no name resolved
//! inside, no route but the proxy. Each connection and each refusal is
//! recorded, and no body is.
//!
//! The cases that launch run real sandboxes, and need bubblewrap and
//! `/usr/bin/python3`, which drives each probe inside. A test's server
//! listens on loopback, which the gateway refuses by design: the gateway is
//! given a test's resolver, answering a public address for each test name,
//! and a test's connector, which dials the server for that one checked
//! address and refuses every other without dialling it
//! (`oath_execution::egress::seam`, a test build's alone). The address
//! policy is never replaced, and nothing reaches the internet.
//!
//! The forwarder inside is this test binary, re-run as the ignored helper
//! [`forwarder`], since a library's tests have no installed `oath`.

use crate::common;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::World;
use oath_core::capability::{ApprovalResolution, ApprovalRisk, ResourceScope};
use oath_core::egress::EgressDenialReason;
use oath_core::event::{
    DomainEvent, EgressDenied, EgressUsed, EventEnvelope, GlobalSeq, NewEvent, StreamRef,
};
use oath_core::ids::OperationId;
use oath_core::sandbox::{MountSource, NetworkPolicy};
use oath_execution::capability::process::{
    ExecOutcome, ExecRequest, LocalProcess, ProcessCapability, ProcessControl, ProcessElevation,
    ProcessGrantRequest, StartRequest,
};
use oath_execution::egress::forwarder::Forwarder;
use oath_execution::egress::own_network::Near;
use oath_execution::egress::seam::{MappedConnector, ScriptedResolver};
use oath_execution::egress::{EgressHost, EgressLimits, LIMITS};
use oath_execution::sandbox::SandboxBackend;
use oath_execution::{
    ApprovalDesk, ApprovalOutcome, BubblewrapBackend, CapabilityContext, OperationBinding,
    PolicyBroker, ProcessSupervisor, ResultPayload, SupportedCapabilities, Unjournaled,
    WorkspaceRoot,
};
use oath_store::{EventQuery, EventStore as _, SqliteEventStore, StateMutation};

/// The public address every test name answers, which the test's connector
/// maps to the server: `example.com`'s, a global address the tests never
/// dial.
const PUBLIC: &str = "93.184.215.14";

/// The same, in IPv6.
const PUBLIC6: &str = "2606:2800:21f:cb07:6820:80da:af6b:8b2c";

/// A machine of the person's own network, which the test's connector maps to the
/// server too.
const NAS: &str = "192.168.1.13";

/// A distinctive payload, which no record may carry.
const PAYLOAD: &str = "body-that-no-record-holds-4hQ9";

/// What the test server answers a plain HTTP request with: no record may
/// carry it either.
pub(crate) const SERVED: &str = "served-body-no-record-holds-Zx81";

// ── The forwarder ──────────────────────────────────────────────────────────

/// The arguments this binary is given to run [`forwarder`] alone, before
/// its step's name.
fn forwarder_arguments() -> Vec<OsString> {
    [
        "--exact",
        "egress_gateway::forwarder",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
        "--",
    ]
    .map(OsString::from)
    .to_vec()
}

/// The forwarder the backend starts inside each sandbox with network: this
/// test binary, re-run as the helper below.
pub(crate) fn test_forwarder() -> Forwarder {
    Forwarder::new(std::env::current_exe().unwrap(), forwarder_arguments())
}

#[test]
#[ignore = "run inside a sandbox by its launch, as its egress forwarder"]
fn forwarder() {
    // Only as a sandbox's launch runs it: its step's name last, after the
    // `--` the test's arguments end with. Run any other way, it does
    // nothing.
    let arguments: Vec<OsString> = std::env::args_os().collect();
    let step = arguments.last().and_then(|a| a.to_str());
    if !matches!(step, Some("start" | "serve")) || !arguments.iter().any(|a| a == "--") {
        return;
    }
    std::process::exit(oath_execution::egress::forwarder::run(&arguments));
}

// ── The test server ────────────────────────────────────────────────────────

/// A server on loopback: a line `ECHO <text>` is echoed back; a plain HTTP
/// request is answered [`SERVED`] and its head kept; anything else is held
/// open, read and dropped.
struct Server {
    port: u16,
    heads: Arc<Mutex<Vec<String>>>,
    connections: Arc<Mutex<u32>>,
}

impl Server {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let heads = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(Mutex::new(0));
        let (kept, counted) = (Arc::clone(&heads), Arc::clone(&connections));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                *counted.lock().unwrap() += 1;
                let kept = Arc::clone(&kept);
                std::thread::spawn(move || serve(stream, &kept));
            }
        });
        Self {
            port,
            heads,
            connections,
        }
    }

    fn connections(&self) -> u32 {
        *self.connections.lock().unwrap()
    }
}

fn serve(mut stream: std::net::TcpStream, heads: &Mutex<Vec<String>>) {
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(1) => seen.push(byte[0]),
            _ => return,
        }
        if seen.starts_with(b"ECHO ") && seen.ends_with(b"\n") {
            let _ = stream.write_all(&seen[5..]);
            let mut rest = [0u8; 65536];
            while let Ok(n) = stream.read(&mut rest) {
                if n == 0 || stream.write_all(&rest[..n]).is_err() {
                    return;
                }
            }
            return;
        }
        if seen.ends_with(b"\r\n\r\n") {
            break;
        }
        if seen.len() > 65536 {
            return;
        }
    }
    heads
        .lock()
        .unwrap()
        .push(String::from_utf8_lossy(&seen).into_owned());
    let _ = stream.write_all(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{SERVED}",
            SERVED.len()
        )
        .as_bytes(),
    );
}

// ── The lab ────────────────────────────────────────────────────────────────

pub(crate) struct Lab {
    world: World,
    workspace: PathBuf,
    egress_root: PathBuf,
    server: Server,
    resolver: Arc<ScriptedResolver>,
    connector: Arc<MappedConnector>,
    host: Arc<EgressHost>,
    /// What its supervisor makes of Landlock's restriction, when a test
    /// says.
    landlock: Option<oath_execution::sandbox::landlock::Landlock>,
}

/// Each name the tests resolve, and what it answers.
fn names(public: IpAddr) -> Vec<(&'static str, Vec<Vec<IpAddr>>)> {
    let ip = |text: &str| text.parse::<IpAddr>().unwrap();
    vec![
        ("service.example.com", vec![vec![public]]),
        ("service6.example.com", vec![vec![ip(PUBLIC6)]]),
        ("loopback.example.com", vec![vec![ip("127.0.0.1")]]),
        ("loopback6.example.com", vec![vec![ip("::1")]]),
        ("unspecified.example.com", vec![vec![ip("0.0.0.0")]]),
        ("metadata.example.com", vec![vec![ip("169.254.169.254")]]),
        ("metadata6.example.com", vec![vec![ip("fd00:ec2::254")]]),
        ("linklocal6.example.com", vec![vec![ip("fe80::1")]]),
        ("private.example.com", vec![vec![ip("192.168.1.23")]]),
        ("nas.local", vec![vec![ip("fe80::13"), ip(NAS)]]),
        ("nas", vec![vec![ip(NAS)]]),
        ("moved.local", vec![vec![ip(NAS)], vec![ip("192.168.1.99")]]),
        ("taken.example.com", vec![vec![ip(NAS)], vec![public]]),
        ("shared.example.com", vec![vec![ip("100.64.0.1")]]),
        ("unique-local.example.com", vec![vec![ip("fc00::1")]]),
        ("multicast.example.com", vec![vec![ip("224.0.0.1")]]),
        ("broadcast.example.com", vec![vec![ip("255.255.255.255")]]),
        ("reserved.example.com", vec![vec![ip("240.0.0.1")]]),
        ("mapped.example.com", vec![vec![ip("::ffff:127.0.0.1")]]),
        (
            "mapped-metadata.example.com",
            vec![vec![ip("::ffff:169.254.169.254")]],
        ),
        ("mixed.example.com", vec![vec![public, ip("10.0.0.1")]]),
        (
            "rebind.example.com",
            vec![vec![public], vec![ip("127.0.0.1")]],
        ),
    ]
}

impl Lab {
    pub(crate) fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub(crate) fn database(&self) -> &Arc<oath_store::Database> {
        &self.world.db
    }

    pub(crate) fn new() -> Self {
        Self::with_limits(LIMITS)
    }

    fn with_limits(limits: EgressLimits) -> Self {
        let world = World::new();
        let workspace = world.dir.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let egress_root = world.dir.path().join("run/egress");
        let server = Server::start();
        let mut resolver = ScriptedResolver::new();
        for (name, answers) in names(PUBLIC.parse().unwrap()) {
            resolver = resolver.answering(name, answers);
        }
        let resolver = Arc::new(resolver);
        let local = SocketAddr::from(([127, 0, 0, 1], server.port));
        let connector = Arc::new(
            MappedConnector::new()
                .standing(SocketAddr::new(PUBLIC.parse().unwrap(), server.port), local)
                .standing(
                    SocketAddr::new(PUBLIC6.parse().unwrap(), server.port),
                    local,
                )
                .standing(SocketAddr::new(NAS.parse().unwrap(), server.port), local)
                .standing(SocketAddr::from(([192, 168, 1, 99], server.port)), local),
        );
        let host = Arc::new(
            EgressHost::with_seam(
                &egress_root,
                test_forwarder(),
                Arc::clone(&resolver) as _,
                Arc::clone(&connector) as _,
                limits,
            )
            .with_near(|address| {
                // None of the addresses here is this machine's, wherever the tests are run.
                if address.is_loopback() {
                    Near::Here
                } else {
                    Near::Away
                }
            }),
        );
        Self {
            world,
            workspace,
            egress_root,
            server,
            resolver,
            connector,
            host,
            landlock: None,
        }
    }

    /// The same, where each of `names` is at its address, and `at` serves them all on port 80.
    pub(crate) fn of_the_web(names: &[(&str, &str)], at: SocketAddr) -> Self {
        let mut lab = Self::with_limits(LIMITS);
        let (mut resolver, mut connector) = (ScriptedResolver::new(), MappedConnector::new());
        for (name, address) in names {
            let address: IpAddr = address.parse().unwrap();
            resolver = resolver.answering(name, vec![vec![address]]);
            connector = connector.standing(SocketAddr::new(address, 80), at);
        }
        lab.resolver = Arc::new(resolver);
        lab.connector = Arc::new(connector);
        lab.host = Arc::new(EgressHost::with_seam(
            &lab.egress_root,
            test_forwarder(),
            Arc::clone(&lab.resolver) as _,
            Arc::clone(&lab.connector) as _,
            LIMITS,
        ));
        lab
    }

    pub(crate) fn port(&self) -> u16 {
        self.server.port
    }

    /// Every destination the cases grant: each test name below
    /// `example.com`, the public address's range, and ranges of five
    /// refused classes, all on the server's port.
    fn destinations(&self) -> Vec<String> {
        let p = self.port();
        vec![
            format!("*.example.com:{p}"),
            format!("93.184.215.0/24:{p}"),
            format!("127.0.0.0/8:{p}"),
            format!("169.254.0.0/16:{p}"),
            format!("[fd00::/8]:{p}"),
            format!("10.0.0.0/8:{p}"),
            format!("[::1]:{p}"),
        ]
    }

    fn broker(&self) -> Arc<PolicyBroker> {
        Arc::new(PolicyBroker::new(
            self.world.db.clone(),
            self.world.writer.clone(),
            self.world.clock.clone(),
            [
                "process.exec",
                "process.spawn_background",
                "process.signal",
                "filesystem.read",
            ]
            .iter()
            .map(|c| self.world.host_grant(c))
            .collect(),
            SupportedCapabilities::this_build(),
        ))
    }

    pub(crate) fn supervisor(&self, egress: bool) -> Arc<ProcessSupervisor> {
        let supervisor = ProcessSupervisor::new(
            Arc::new(bubblewrap()) as Arc<dyn SandboxBackend>,
            self.world.writer.clone(),
            self.world.clock.clone(),
            Arc::new(
                oath_store::artifact::LocalCasArtifactStore::open(
                    self.world.dir.path().join("artifacts"),
                    self.world.db.clone(),
                    self.world.clock.clone(),
                )
                .unwrap(),
            ),
        );
        let masks = self.world.dir.path().join("masks");
        std::fs::create_dir_all(&masks).unwrap();
        let supervisor = supervisor.with_masks_in(masks);
        let supervisor = match &self.landlock {
            Some(landlock) => supervisor.with_landlock(landlock.clone()),
            None => supervisor,
        };
        Arc::new(if egress {
            supervisor.with_egress(Arc::clone(&self.host))
        } else {
            supervisor
        })
    }

    pub(crate) fn process(&self, egress: bool) -> LocalProcess {
        LocalProcess::new(
            WorkspaceRoot::open(&self.workspace).unwrap(),
            self.broker(),
            self.supervisor(egress),
        )
    }

    pub(crate) fn operation(&self, kind: &str) -> OperationBinding {
        let operation_id: OperationId = self.world.ids.next_id();
        let w = &self.world;
        let requested = w
            .writer
            .commit(
                NewEvent::builder(
                    StreamRef::operation(operation_id),
                    w.now(),
                    DomainEvent::ToolCallRequested(oath_core::event::ToolCallRequested {
                        operation_id,
                        tool_name: kind.into(),
                        arguments: oath_core::event::ContentRef::inline("{}").unwrap(),
                        place: None,
                    }),
                )
                .principal(w.principal_id)
                .build(),
                vec![StateMutation::InsertOperation(Box::new(
                    oath_core::operation::Operation {
                        id: operation_id,
                        kind: kind.into(),
                        principal_id: w.principal_id,
                        agent_id: Some(w.agent_id),
                        task_id: Some(w.task_id),
                        status: oath_core::operation::OperationStatus::Requested,
                        idempotency_key: None,
                        recovery_strategy: oath_core::operation::RecoveryStrategy::JournalReconcile,
                        input_ref: None,
                        output_ref: None,
                        requested_at: w.now(),
                        started_at: None,
                        dispatched_at: None,
                        finished_at: None,
                        error: None,
                        resolution: None,
                        resolved_by: None,
                        resolved_at: None,
                    },
                ))],
            )
            .unwrap();
        OperationBinding {
            operation_id,
            requested_by: requested.id,
        }
    }

    pub(crate) fn context(&self, operation: OperationBinding) -> CapabilityContext {
        CapabilityContext {
            principal_id: self.world.principal_id,
            agent_id: self.world.agent_id,
            task_id: self.world.task_id,
            session_id: self.world.session_id,
            workspace_id: self.world.workspace_id,
            operation: Some(operation),
        }
    }

    /// The person's standing answer for the session over `destinations`,
    /// which waives the built-in rule's question.
    fn allow_network(&self, destinations: &[String]) {
        self.allow("network.connect", destinations);
    }

    /// The same, for `capability`.
    fn allow(&self, capability: &str, destinations: &[String]) {
        let mut request = self.world.request(capability);
        request.resource_scope = ResourceScope::Network {
            destinations: destinations
                .iter()
                .map(|d| oath_core::egress::NetworkDestination::on_own_network(d).unwrap())
                .collect(),
        };
        let desk = ApprovalDesk::new(
            self.world.db.clone(),
            self.world.writer.clone(),
            self.world.clock.clone() as Arc<dyn oath_core::time::Clock>,
        );
        let raised = desk
            .raise(
                &request,
                Some(self.operation("exec").operation_id),
                "a process asks for network",
                ApprovalRisk::Unknown,
            )
            .unwrap();
        assert!(matches!(
            desk.resolve(
                raised.id,
                ApprovalResolution::AllowedSession,
                self.world.principal_id
            )
            .unwrap(),
            ApprovalOutcome::Granted { .. }
        ));
    }

    /// Run `argv` as an `exec` granted `destinations`, through this lab's
    /// gateway when `egress`.
    fn exec(&self, argv: &[&str], destinations: &[String], egress: bool) -> ExecOutcome {
        let process = self.process(egress);
        let operation = self.operation("exec");
        let request = ExecRequest {
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
            cwd: None,
            timeout_ms: Some(60_000),
            reads_only: false,
            elevation: network(destinations),
            wait_seconds: None,
        };
        runtime()
            .block_on(async {
                let authorization =
                    process.authorize_exec(&self.context(operation), &request.elevation)?;
                process
                    .exec_authorized(authorization, &request, None, &mut Unjournaled)
                    .await
            })
            .unwrap()
    }

    /// Run the probe with `actions`, granted every destination, and return
    /// what each action found.
    fn probe(&self, actions: &serde_json::Value) -> Vec<serde_json::Value> {
        let destinations = self.destinations();
        self.allow_network(&destinations);
        let outcome = self.exec(
            &["/usr/bin/python3", "-c", PROBE, &actions.to_string()],
            &destinations,
            true,
        );
        assert!(
            outcome.succeeded(),
            "{}\n{}\n{}",
            outcome.summary,
            text(&outcome.stdout),
            text(&outcome.stderr)
        );
        let out = text(&outcome.stdout);
        // Found anywhere in its line: a test's own Landlock step, this test
        // binary, may print its harness's words before the command's.
        let line = out
            .lines()
            .find_map(|l| l.split_once("probe=").map(|(_, found)| found))
            .unwrap_or_else(|| panic!("{out}\n{}", text(&outcome.stderr)));
        serde_json::from_str(line).unwrap()
    }

    fn events(&self) -> Vec<EventEnvelope> {
        SqliteEventStore::from_writer(&self.world.writer)
            .read(&EventQuery::after(GlobalSeq::new(0)))
            .unwrap()
    }

    fn used(&self) -> Vec<EgressUsed> {
        self.events()
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::EgressUsed(used) => Some(used),
                _ => None,
            })
            .collect()
    }

    fn denied(&self) -> Vec<EgressDenied> {
        self.events()
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::EgressDenied(denied) => Some(denied),
                _ => None,
            })
            .collect()
    }

    /// Every socket left under the egress root.
    fn sockets(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let Ok(hosts) = std::fs::read_dir(&self.egress_root) else {
            return out;
        };
        for host in hosts.flatten() {
            if let Ok(entries) = std::fs::read_dir(host.path()) {
                out.extend(entries.flatten().map(|e| e.path()));
            }
        }
        out
    }
}

fn network(destinations: &[String]) -> ProcessElevation {
    if destinations.is_empty() {
        return ProcessElevation::default();
    }
    ProcessElevation {
        grants: vec![ProcessGrantRequest {
            capability: "network.connect".into(),
            destinations: destinations.to_vec(),
            paths: Vec::new(),
        }],
        env_refs: BTreeMap::new(),
    }
}

fn bubblewrap() -> BubblewrapBackend {
    let backend = BubblewrapBackend::locate();
    if let Err(refusal) = runtime().block_on(backend.probe()) {
        panic!(
            "this host cannot build the sandbox these tests exercise ({:?}: {})",
            refusal.reason, refusal.detail
        );
    }
    backend
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn text(payload: &ResultPayload) -> String {
    match payload {
        ResultPayload::Inline { text } => text.clone(),
        other => panic!("expected an inline result, got {other:?}"),
    }
}

/// The probe every case runs inside: each action in turn, its findings
/// printed as one JSON line.
const PROBE: &str = r#"
import json, os, socket, sys, time, urllib.request

def status_of(s):
    head = b''
    while b'\r\n\r\n' not in head:
        chunk = s.recv(1)
        if not chunk:
            break
        head += chunk
    parts = head.split(b' ')
    return parts[1].decode() if len(parts) > 1 else 'closed'

def proxy():
    return socket.create_connection(('127.0.0.1', 3128), timeout=20)

def run(action):
    op = action['op']
    try:
        if op == 'connect':
            s = proxy()
            s.sendall(('CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n'
                       % (action['host'], action['port'], action['host'], action['port'])).encode())
            status = status_of(s)
            reply = ''
            if status == '200' and 'payload' in action:
                # Given reversed, so the bytes sent are on no command line,
                # which the process's record names.
                s.sendall(b'ECHO ' + action['payload'][::-1].encode() + b'\n')
                data = b''
                while not data.endswith(b'\n'):
                    c = s.recv(4096)
                    if not c:
                        break
                    data += c
                reply = data.decode()
            if action.get('hold'):
                return {'status': status, 'socket': s}
            s.close()
            return {'status': status, 'reply': reply}
        if op == 'get':
            with urllib.request.urlopen(action['url'], timeout=20) as r:
                return {'status': str(r.status), 'body': r.read().decode()}
        if op == 'raw':
            s = proxy()
            sent = action['bytes'] + 'a' * action.get('fill', 0)
            if action.get('fill'):
                sent += '\r\n\r\n'
            s.sendall(sent.encode('latin-1'))
            if action.get('shut'):
                s.shutdown(socket.SHUT_WR)
            return {'status': status_of(s)}
        if op == 'flood':
            # Its head, then `fill` more bytes sent on, whatever was answered
            # meanwhile, before its answer is read: a client that sends its
            # whole request before it reads.
            s = proxy()
            sent = 0
            try:
                s.sendall(action['bytes'].encode('latin-1'))
                chunk = b'a' * 65536
                while sent < action['fill']:
                    s.sendall(chunk)
                    sent += len(chunk)
            except OSError:
                pass
            return {'status': status_of(s), 'sent': sent}
        if op == 'direct':
            family = socket.AF_INET6 if ':' in action['host'] else socket.AF_INET
            s = socket.socket(family, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((action['host'], action['port']))
            s.close()
            return {'status': 'connected'}
        if op == 'udp':
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.sendto(b'x', (action['host'], action['port']))
            return {'status': 'sent'}
        if op == 'resolve':
            return {'status': 'resolved', 'addresses': [a[4][0] for a in socket.getaddrinfo(action['name'], 80)]}
        if op == 'env':
            return {'status': 'ok', 'env': dict(os.environ)}
        if op == 'exists':
            return {'status': str(os.path.exists(action['path']))}
        if op == 'sleep':
            time.sleep(action['seconds'])
            return {'status': 'slept'}
        if op == 'write':
            # Every way to change what is at a path, each of which changes
            # nothing if it were let through: opened for writing, its mode
            # set to what it is, truncated to its size, or a file made in
            # it; each refusal's errno.
            path = action['path']
            found = {'status': 'refused'}
            def tried(name, attempt):
                try:
                    attempt()
                    found[name] = 'done'
                    found['status'] = 'changed'
                except OSError as e:
                    found[name] = e.errno
            mode = os.stat(path).st_mode & 0o7777
            if os.path.isdir(path):
                tried('create', lambda: os.close(os.open(os.path.join(path, 'oath-planted'), os.O_WRONLY | os.O_CREAT, 0o644)))
            else:
                tried('open', lambda: os.close(os.open(path, os.O_WRONLY | os.O_APPEND)))
                tried('truncate', lambda: os.truncate(path, os.stat(path).st_size))
            tried('chmod', lambda: os.chmod(path, mode))
            return found
        if op == 'bend':
            # The forwarder's server: written through its image, traced if
            # the kernel lets the command, and killed.
            import ctypes
            server = None
            for entry in os.listdir('/proc'):
                if entry.isdigit():
                    try:
                        line = open('/proc/%s/cmdline' % entry, 'rb').read().split(b'\0')
                    except OSError:
                        continue
                    if line[0].decode() == action['binary'] and b'serve' in line:
                        server = int(entry)
            if server is None:
                return {'status': 'absent'}
            found = {'status': 'bent'}
            try:
                os.close(os.open('/proc/%d/exe' % server, os.O_WRONLY | os.O_APPEND))
                found['exe'] = 'written'
            except OSError as e:
                found['exe'] = 'refused %d' % e.errno
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.ptrace(16, server, 0, 0) == 0:
                os.waitpid(server, 0x40000000)
                found['trace'] = 'traced'
            else:
                found['trace'] = 'refused %d' % ctypes.get_errno()
            os.kill(server, 9)
            for _ in range(200):
                if not os.path.exists('/proc/%d' % server):
                    break
                time.sleep(0.05)
            found['kill'] = 'gone' if not os.path.exists('/proc/%d' % server) else 'alive'
            return found
        if op == 'gateway':
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(20)
            s.connect(action['socket'])
            s.sendall(('CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n'
                       % (action['host'], action['port'], action['host'], action['port'])).encode())
            return {'status': status_of(s)}
    except Exception as e:
        return {'status': 'error', 'error': type(e).__name__, 'errno': getattr(e, 'errno', None)}
    return {'status': 'unknown'}

held = []
out = []
for action in json.loads(sys.argv[1]):
    if action['op'] == 'release':
        for s in held:
            s.close()
        held = []
        out.append({'status': 'released'})
        continue
    found = run(action)
    if 'socket' in found:
        held.append(found.pop('socket'))
    out.append(found)
print('probe=' + json.dumps(out))
"#;

/// `text` reversed, as the probe is given a payload.
fn reversed(text: &str) -> String {
    text.chars().rev().collect()
}

fn statuses(found: &[serde_json::Value]) -> Vec<String> {
    found
        .iter()
        .map(|f| f["status"].as_str().unwrap().to_owned())
        .collect()
}

/// The JSON of every event recorded, to search for what must never be in
/// one.
fn recorded(lab: &Lab) -> String {
    lab.events()
        .iter()
        .map(|e| serde_json::to_string(&e.payload).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

// ── Reaching a destination ─────────────────────────────────────────────────

// A process granted `network.connect` to a destination reaches it through the
// gateway, by `CONNECT` and by a plain HTTP request in absolute form, which a
// tool reaches through the proxy variables alone; the gateway resolved the
// name, connected only to the address it checked, sent the server its own
// `Host` and `Connection: close`, and recorded one `egress.used` with the
// connections and the bytes each way, and no body.
#[cfg(target_os = "linux")]
#[test]
fn a_process_granted_a_destination_reaches_it_through_the_gateway_and_its_use_is_recorded() {
    let lab = Lab::new();
    let p = lab.port();
    let found = lab.probe(&serde_json::json!([
        {"op": "connect", "host": "service.example.com", "port": p, "payload": reversed(PAYLOAD)},
        {"op": "get", "url": format!("http://service.example.com:{p}/a/path?q=1")},
        {"op": "connect", "host": "service6.example.com", "port": p, "payload": "xis"},
    ]));
    assert_eq!(found[0]["status"], "200");
    assert_eq!(found[0]["reply"], format!("{PAYLOAD}\n"));
    assert_eq!(found[1]["status"], "200", "{found:?}");
    assert_eq!(found[1]["body"], SERVED);
    assert_eq!(found[2]["reply"], "six\n");

    let heads = lab.server.heads.lock().unwrap().clone();
    assert_eq!(heads.len(), 1, "{heads:?}");
    let head = &heads[0];
    assert!(head.starts_with("GET /a/path?q=1 HTTP/1.1\r\n"), "{head}");
    assert!(
        head.contains(&format!("Host: service.example.com:{p}\r\n")),
        "{head}"
    );
    assert!(head.contains("Connection: close\r\n"), "{head}");
    assert!(!head.to_ascii_lowercase().contains("proxy-"), "{head}");

    assert_eq!(
        lab.resolver.asked(),
        [
            "service.example.com",
            "service.example.com",
            "service6.example.com"
        ]
    );
    let public = SocketAddr::new(PUBLIC.parse().unwrap(), p);
    let public6 = SocketAddr::new(PUBLIC6.parse().unwrap(), p);
    assert_eq!(lab.connector.asked(), [public, public, public6]);

    let used = lab.used();
    assert_eq!(used.len(), 2, "{used:?}");
    let service = used
        .iter()
        .find(|u| u.host == "service.example.com")
        .unwrap();
    assert_eq!(service.port, p);
    assert_eq!(service.connections, 2);
    // The tunnel's echo line, and the forwarded head; back, the echo and
    // the whole response.
    let echoed = format!("ECHO {PAYLOAD}\n").len() as u64;
    assert!(service.bytes_sent > echoed, "{service:?}");
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{SERVED}",
        SERVED.len()
    );
    assert_eq!(
        service.bytes_received,
        (PAYLOAD.len() + 1 + response.len()) as u64
    );
    assert!(service.binding_id.is_none());
    assert!(lab.denied().is_empty(), "{:?}", lab.denied());
    // Never a body, sent or received.
    let all = recorded(&lab);
    for body in [PAYLOAD, SERVED] {
        assert!(!all.contains(body), "{body} recorded");
    }
    // Before its end, and on its operation's stream.
    let events = lab.events();
    let used_at = events
        .iter()
        .position(|e| matches!(e.payload, DomainEvent::EgressUsed(_)))
        .unwrap();
    let ended_at = events
        .iter()
        .position(|e| matches!(e.payload, DomainEvent::ProcessEnded(_)))
        .unwrap();
    assert!(used_at < ended_at);
    assert_eq!(events[used_at].stream, events[ended_at].stream);
}

// A sandbox restricted by Landlock reaches its gateway as before, its forwarder
// restricted with its command and the gateway's socket alone allowed, its spec
// saying APPLIED. **Needs a kernel offering the restriction**: where the host's
// probe says it is unavailable, this says so and checks nothing, never failing.
#[test]
fn a_sandbox_restricted_by_landlock_still_reaches_its_gateway() {
    use oath_execution::sandbox::landlock::{Landlock, Probe, probe};
    if probe() == Probe::Unavailable {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "skipped: this kernel offers no Landlock restriction on named sockets"
        );
        return;
    }
    let mut lab = Lab::new();
    lab.landlock = Some(Landlock::new(
        Probe::Offered,
        Some(crate::sandbox_adversarial::test_landlock_step()),
    ));
    let p = lab.port();
    let found = lab.probe(&serde_json::json!([
        {"op": "connect", "host": "service.example.com", "port": p, "payload": reversed(PAYLOAD)},
    ]));
    assert_eq!(found[0]["status"], "200", "{found:?}");
    assert_eq!(found[0]["reply"], format!("{PAYLOAD}\n"));
    let reader = lab.world.db.reader().unwrap();
    let spec = oath_store::repository::sandbox::list_for_task(&reader, lab.world.task_id)
        .unwrap()
        .pop()
        .unwrap()
        .spec;
    assert_eq!(
        spec.landlock,
        Some(oath_core::sandbox::LandlockRestriction::Applied)
    );
}

// Inside a networked sandbox the host's own binary, bound
// read-only as the forwarder at `/opt/oath/bin/oath` and, where the kernel
// offers Landlock's restriction, as the Landlock step at
// `/opt/oath/bin/oath-landlock`, is written through neither place, nor through
// the forwarder's `/proc/<pid>/exe`, nor are the certificate roots the sandbox
// is shown; the binary on the host, owned by its user as a build or `cargo
// install` leaves it, is unchanged. And the command may try to trace the
// forwarder and may kill it, which changes nothing the gateway allows: a
// destination not granted is still refused through the gateway's own socket,
// and one granted still reached.
#[cfg(target_os = "linux")]
#[test]
fn the_host_binary_is_written_through_no_place_and_bending_its_forwarder_changes_nothing() {
    use oath_execution::sandbox::landlock::{Landlock, Probe, TARGET, probe};
    let mut lab = Lab::new();
    let landlock = probe() == Probe::Offered;
    if landlock {
        lab.landlock = Some(Landlock::new(
            Probe::Offered,
            Some(crate::sandbox_adversarial::test_landlock_step()),
        ));
    } else {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "this kernel offers no Landlock restriction, so no Landlock step is bound: its place is not checked"
        );
    }
    let binary = std::env::current_exe().unwrap();
    let digest = || blake3::hash(&std::fs::read(&binary).unwrap());
    let before = digest();
    let p = lab.port();
    let layout = oath_execution::sandbox::SystemLayout::discover();
    let forwarder = oath_execution::egress::FORWARDER_TARGET;
    let mut actions = vec![serde_json::json!({"op": "write", "path": forwarder})];
    if landlock {
        actions.push(serde_json::json!({"op": "write", "path": TARGET}));
    }
    for certificates in layout.certificates() {
        actions.push(serde_json::json!({"op": "write", "path": certificates}));
    }
    let socket = oath_execution::egress::SOCKET_TARGET;
    actions.extend([
        serde_json::json!({"op": "bend", "binary": forwarder}),
        serde_json::json!({"op": "connect", "host": "service.example.com", "port": p}),
        serde_json::json!({"op": "gateway", "socket": socket, "host": "service.example.com", "port": p}),
        serde_json::json!({"op": "gateway", "socket": socket, "host": "elsewhere.invalid", "port": p}),
    ]);
    let found = lab.probe(&serde_json::Value::Array(actions));
    let (written, rest) = found.split_at(found.len() - 4);
    assert!(written.len() >= 2, "a certificate root is shown: {found:?}");
    for attempt in written {
        assert_eq!(attempt["status"], "refused", "{found:?}");
        // Read-only where it is mounted, whatever else refuses it first: a
        // running binary is busy for writing, a root's file is not the
        // user's, but its mode is refused by the mount alone.
        assert_eq!(attempt["chmod"], 30, "EROFS: {found:?}");
    }
    let bent = &rest[0];
    assert_eq!(bent["status"], "bent", "{found:?}");
    assert!(
        bent["exe"]
            .as_str()
            .is_some_and(|e| e.starts_with("refused")),
        "{bent:?}"
    );
    assert!(
        bent["trace"]
            .as_str()
            .is_some_and(|t| t == "traced" || t.starts_with("refused")),
        "{bent:?}"
    );
    assert_eq!(bent["kill"], "gone", "{bent:?}");
    assert_eq!(
        rest[1]["status"], "error",
        "the proxy's port went with it: {found:?}"
    );
    assert_eq!(
        rest[2]["status"], "200",
        "a granted destination is still reached: {found:?}"
    );
    assert_eq!(
        rest[3]["status"], "403",
        "one not granted is still refused: {found:?}"
    );
    assert!(
        lab.denied()
            .iter()
            .any(|d| d.host == "elsewhere.invalid" && d.reason == EgressDenialReason::NotGranted),
        "and its refusal recorded"
    );
    assert_eq!(digest(), before, "the binary on the host is unchanged");
}

// ── Refusals ───────────────────────────────────────────────────────────────

// Another host, a port not granted, and every refused address class, named by a
// name that resolves to it, by a literal a range covers, or in its IPv4-mapped
// form, are each refused and recorded with their reason, and the server never
// hears of them. A name not granted is never resolved, and an address refused
// is never dialled.
#[cfg(target_os = "linux")]
#[test]
fn another_host_another_port_and_every_refused_address_class_are_refused_and_recorded() {
    let lab = Lab::new();
    let p = lab.port();
    let refused_names = [
        "loopback.example.com",
        "loopback6.example.com",
        "unspecified.example.com",
        "metadata.example.com",
        "metadata6.example.com",
        "linklocal6.example.com",
        "private.example.com",
        "shared.example.com",
        "unique-local.example.com",
        "multicast.example.com",
        "broadcast.example.com",
        "reserved.example.com",
        "mapped.example.com",
        "mapped-metadata.example.com",
        "mixed.example.com",
    ];
    let mut actions = vec![
        serde_json::json!({"op": "connect", "host": "other.test", "port": p}),
        serde_json::json!({"op": "connect", "host": "service.example.com", "port": p + 1}),
        serde_json::json!({"op": "connect", "host": "example.com", "port": p}),
        serde_json::json!({"op": "connect", "host": "nowhere.example.com", "port": p}),
    ];
    for name in refused_names {
        actions.push(serde_json::json!({"op": "connect", "host": name, "port": p}));
    }
    for literal in [
        "127.0.0.1",
        "169.254.169.254",
        "10.1.2.3",
        "[fd00:ec2::254]",
        "[::ffff:127.0.0.1]",
        "[::1]",
    ] {
        actions.push(serde_json::json!({"op": "connect", "host": literal, "port": p}));
    }
    // A literal public address its range covers is reached.
    actions.push(serde_json::json!({"op": "connect", "host": PUBLIC, "port": p, "payload": "til"}));
    let found = lab.probe(&serde_json::Value::Array(actions));
    let statuses = statuses(&found);
    assert_eq!(&statuses[..2], ["403", "403"], "{found:?}");
    assert_eq!(statuses[2], "403", "a suffix does not cover its own domain");
    assert_eq!(statuses[3], "502", "not resolved");
    for (i, name) in refused_names.iter().enumerate() {
        assert_eq!(statuses[4 + i], "403", "{name}: {found:?}");
    }
    for status in &statuses[4 + refused_names.len()..statuses.len() - 1] {
        assert_eq!(status, "403", "{found:?}");
    }
    assert_eq!(found.last().unwrap()["reply"], "lit\n");
    assert_eq!(lab.server.connections(), 1, "only the granted literal");

    let denied = lab.denied();
    let reason = |host: &str, port: u16| {
        denied
            .iter()
            .find(|d| d.host == host && d.port == port)
            .unwrap_or_else(|| panic!("{host}:{port} not recorded: {denied:?}"))
    };
    assert_eq!(
        reason("other.test", p).reason,
        EgressDenialReason::NotGranted
    );
    assert_eq!(
        reason("service.example.com", p + 1).reason,
        EgressDenialReason::NotGranted
    );
    assert_eq!(
        reason("nowhere.example.com", p).reason,
        EgressDenialReason::NotResolved
    );
    for name in refused_names {
        let denial = reason(name, p);
        assert_eq!(denial.reason, EgressDenialReason::AddressRefused, "{name}");
        let address = denial.address.expect("the refused address");
        assert!(
            oath_execution::egress::address::refused(address).is_some(),
            "{name}: {address}"
        );
        assert_eq!(denial.refusals, 1);
    }
    assert_eq!(
        reason("mixed.example.com", p).address,
        Some("10.0.0.1".parse().unwrap()),
        "one refused address refuses the name"
    );
    for literal in [
        "127.0.0.1",
        "169.254.169.254",
        "10.1.2.3",
        "fd00:ec2::254",
        "::1",
    ] {
        assert_eq!(
            reason(literal, p).reason,
            EgressDenialReason::AddressRefused,
            "{literal}"
        );
    }
    // A mapped literal cannot be granted, whatever range is.
    assert_eq!(
        reason("::ffff:127.0.0.1", p).reason,
        EgressDenialReason::NotGranted
    );
    let asked = lab.resolver.asked();
    assert!(
        !asked
            .iter()
            .any(|n| n == "other.test" || n == "example.com"),
        "{asked:?}"
    );
    let public = SocketAddr::new(PUBLIC.parse().unwrap(), p);
    assert_eq!(
        lab.connector.asked(),
        [public],
        "only what passed was dialled"
    );
    // Each refused destination's process: the one that ran.
    let process_ids: std::collections::BTreeSet<_> = denied.iter().map(|d| d.process_id).collect();
    assert_eq!(process_ids.len(), 1);
}

// The gateway connects to the address it checked and never resolves again,
// which closes rebinding. A name that answers a public address and then a
// loopback one reaches the server through the first, resolved once for its
// connection; its next connection, resolved again, is refused for the loopback
// address it then answers.
#[cfg(target_os = "linux")]
#[test]
fn dns_rebinding_is_closed_by_connecting_to_the_address_checked() {
    let lab = Lab::new();
    let p = lab.port();
    let found = lab.probe(&serde_json::json!([
        {"op": "connect", "host": "rebind.example.com", "port": p, "payload": "tsrif"},
        {"op": "connect", "host": "rebind.example.com", "port": p, "payload": "dnoces"},
    ]));
    assert_eq!(found[0]["reply"], "first\n");
    assert_eq!(found[1]["status"], "403");
    assert_eq!(
        lab.resolver.asked(),
        ["rebind.example.com", "rebind.example.com"]
    );
    assert_eq!(
        lab.connector.asked(),
        [SocketAddr::new(PUBLIC.parse().unwrap(), p)]
    );
    let denied = lab.denied();
    assert_eq!(denied.len(), 1, "{denied:?}");
    assert_eq!(denied[0].reason, EgressDenialReason::AddressRefused);
    assert_eq!(denied[0].address, Some("127.0.0.1".parse().unwrap()));
    assert_eq!(lab.server.connections(), 1);
}

// (adversarial): hostile requests from inside, through the forwarder, are
// answered 400 and harm nothing: the gateway serves the next good one, and
// records the protocol refusals once with the rest counted.
#[cfg(target_os = "linux")]
#[test]
fn hostile_requests_from_inside_are_refused_and_the_gateway_goes_on() {
    let lab = Lab::new();
    let p = lab.port();
    let found = lab.probe(&serde_json::json!([
        {"op": "raw", "bytes": "GET / HTTP/1.1\r\nHost: x\r\n\r\n"},
        {"op": "raw", "bytes": format!("CONNECT service.example.com:{p} HTTP/1.1\nX: y\n\n\r\n\r\n")},
        {"op": "raw", "bytes": "\u{5}\u{1}\u{0}", "shut": true},
        {"op": "raw", "bytes": format!("CONNECT service.example.com:{p} HTTP/1.1\r\nX: "), "fill": 20_000},
        {"op": "raw", "bytes": format!("GET https://service.example.com:{p}/ HTTP/1.1\r\n\r\n")},
        {"op": "connect", "host": "service.example.com", "port": p, "payload": "doog"},
    ]));
    assert_eq!(
        statuses(&found),
        ["400", "400", "closed", "400", "400", "200"],
        "{found:?}"
    );
    assert_eq!(found[5]["reply"], "good\n");
    let denied = lab.denied();
    let protocol: Vec<_> = denied
        .iter()
        .filter(|d| d.reason == EgressDenialReason::ProtocolRefused)
        .collect();
    assert_eq!(
        protocol.len(),
        2,
        "the first, and the rest when it ended: {denied:?}"
    );
    assert_eq!(protocol[0].refusals, 1);
    assert_eq!(protocol[1].refusals, 3);
    assert_eq!(lab.server.connections(), 1);
}

// A refusal's lingering close: a head past its bound, from a client inside that
// sends on before it reads, is answered 400 and the answer reaches it through
// the forwarder. Closed with the rest unread, the gateway's socket would fail
// the forwarder's next write, which ended the relay before the answer was
// passed on.
#[cfg(target_os = "linux")]
#[test]
fn a_refusal_of_a_head_past_its_bound_reaches_a_client_that_keeps_sending() {
    // Within the gateway's lingering bound, past what the sockets between
    // hold, so its bytes are unread when it is answered.
    const FILL: usize = 192 * 1024;
    let lab = Lab::new();
    let p = lab.port();
    let flood = serde_json::json!({
        "op": "flood",
        "bytes": format!("CONNECT service.example.com:{p} HTTP/1.1\r\nX: "),
        "fill": FILL,
    });
    let found = lab.probe(&serde_json::Value::Array(vec![flood; 10]));
    assert_eq!(statuses(&found), ["400"; 10], "{found:?}");
    for f in &found {
        assert_eq!(f["sent"], FILL, "{found:?}");
    }
}

// Where the gateway reads nothing on after its answer, as past its bound on
// connections lingering at once, the forwarder still passes the answer on to a
// client inside that sends on before it reads: its way to the gateway failing
// ends neither the way back nor the connection.
#[cfg(target_os = "linux")]
#[test]
fn a_refusal_the_gateway_does_not_read_on_after_still_reaches_its_client_through_the_forwarder() {
    let lab = Lab::with_limits(small(|l| l.lingering = 0));
    let p = lab.port();
    let flood = serde_json::json!({
        "op": "flood",
        "bytes": format!("CONNECT service.example.com:{p} HTTP/1.1\r\nX: "),
        "fill": 192 * 1024,
    });
    // Thirty: through the sandbox the loss was a race the forwarder lost
    // on about one connection in nine.
    let found = lab.probe(&serde_json::Value::Array(vec![flood; 30]));
    assert_eq!(statuses(&found), ["400"; 30], "{found:?}");
}

// A process's limits hold through its sandbox: with three new connections a
// minute, its fourth is refused `LIMIT_REACHED`.
#[cfg(target_os = "linux")]
#[test]
fn a_processs_limits_hold_through_its_sandbox() {
    let mut limits = LIMITS;
    limits.per_minute = 3;
    let lab = Lab::with_limits(limits);
    let p = lab.port();
    let connect = serde_json::json!({"op": "connect", "host": "service.example.com", "port": p});
    let found = lab.probe(&serde_json::json!([
        connect, connect, connect, connect, connect
    ]));
    assert_eq!(statuses(&found), ["200", "200", "200", "429", "429"]);
    let denied = lab.denied();
    assert_eq!(denied[0].reason, EgressDenialReason::LimitReached);
    assert_eq!(
        denied.last().unwrap().refusals,
        1,
        "the rest, counted: {denied:?}"
    );
    assert_eq!(lab.used()[0].connections, 3);
}

// The sandbox resolves nothing but itself: no resolver configuration is in it,
// and a lookup of the very name its gateway resolves fails inside, asking the
// gateway's resolver nothing. `localhost` is its own loopback.
#[cfg(target_os = "linux")]
#[test]
fn the_sandbox_resolves_nothing_itself() {
    let lab = Lab::new();
    let found = lab.probe(&serde_json::json!([
        {"op": "resolve", "name": "service.example.com"},
        {"op": "resolve", "name": "example.com"},
        {"op": "exists", "path": "/etc/resolv.conf"},
        {"op": "exists", "path": "/etc/nsswitch.conf"},
        {"op": "resolve", "name": "localhost"},
    ]));
    assert_eq!(found[0]["status"], "error", "{found:?}");
    assert_eq!(found[1]["status"], "error", "{found:?}");
    assert_eq!(&statuses(&found)[2..4], ["False", "False"]);
    assert_ne!(found[4]["status"], "error", "{found:?}");
    assert!(lab.resolver.asked().is_empty());
}

// A granted process reaches nothing but through the proxy. Its network
// namespace has loopback alone, so a direct connection to the server's address
// and port is refused, to a public address has no route, and a datagram goes
// nowhere; the server hears nothing.
#[cfg(target_os = "linux")]
#[test]
fn a_granted_process_reaches_nothing_but_through_the_proxy() {
    let lab = Lab::new();
    let p = lab.port();
    let found = lab.probe(&serde_json::json!([
        {"op": "direct", "host": "127.0.0.1", "port": p},
        {"op": "direct", "host": PUBLIC, "port": p},
        {"op": "direct", "host": PUBLIC, "port": 443},
        {"op": "direct", "host": "169.254.169.254", "port": 80},
        {"op": "direct", "host": PUBLIC6, "port": 443},
        {"op": "udp", "host": "8.8.8.8", "port": 53},
    ]));
    for (i, finding) in found.iter().enumerate() {
        assert_eq!(finding["status"], "error", "{i}: {found:?}");
    }
    assert_eq!(found[0]["error"], "ConnectionRefusedError");
    assert_eq!(found[1]["errno"], 101, "ENETUNREACH: {found:?}");
    assert_eq!(found[5]["errno"], 101, "ENETUNREACH: {found:?}");
    assert_eq!(lab.server.connections(), 0);
    assert!(lab.connector.asked().is_empty());
}

// A process granted nothing has no network, as before: no gateway is made for
// it, no proxy listens inside, no socket or forwarder is bound, no proxy
// variable is set, and its spec is `OFF` with none of the gateway's mounts.
#[cfg(target_os = "linux")]
#[test]
fn a_process_granted_nothing_has_no_network_as_before() {
    let lab = Lab::new();
    let actions = serde_json::json!([
        {"op": "direct", "host": "127.0.0.1", "port": 3128},
        {"op": "exists", "path": "/run/oath/egress.sock"},
        {"op": "exists", "path": "/opt/oath/bin/oath"},
        {"op": "env"},
    ]);
    let outcome = lab.exec(
        &["/usr/bin/python3", "-c", PROBE, &actions.to_string()],
        &[],
        true,
    );
    assert!(outcome.succeeded(), "{}", outcome.summary);
    let out = text(&outcome.stdout);
    let found: Vec<serde_json::Value> =
        serde_json::from_str(out.lines().find_map(|l| l.strip_prefix("probe=")).unwrap()).unwrap();
    assert_eq!(found[0]["error"], "ConnectionRefusedError");
    assert_eq!(found[1]["status"], "False");
    assert_eq!(found[2]["status"], "False");
    let env = found[3]["env"].as_object().unwrap();
    for name in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "NO_PROXY",
    ] {
        assert!(!env.contains_key(name), "{name}");
    }
    assert!(lab.sockets().is_empty());
    let reader = lab.world.db.reader().unwrap();
    let started = lab
        .events()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::ProcessStarted(started) => Some(started),
            _ => None,
        })
        .unwrap();
    let sandbox = oath_store::repository::sandbox::get(&reader, started.sandbox_id)
        .unwrap()
        .unwrap();
    assert_eq!(sandbox.spec.network, NetworkPolicy::Off);
    assert!(!sandbox.spec.mounts.iter().any(|m| matches!(
        m.source,
        MountSource::EgressSocket | MountSource::HostBinary | MountSource::CertificateBundle
    )));
}

// Row: a process granted network on a host that runs no gateway is refused its
// sandbox, `RESTRICTION_UNAVAILABLE`, recorded, and nothing runs.
#[cfg(target_os = "linux")]
#[test]
fn a_host_that_runs_no_gateway_refuses_a_process_granted_network() {
    let lab = Lab::new();
    let destinations = lab.destinations();
    lab.allow_network(&destinations);
    let process = lab.process(false);
    let operation = lab.operation("exec");
    let request = ExecRequest {
        argv: vec!["touch".into(), "/workspace/ran".into()],
        cwd: None,
        timeout_ms: Some(20_000),
        reads_only: false,
        elevation: network(&destinations),
        wait_seconds: None,
    };
    let refused = runtime()
        .block_on(async {
            let authorization =
                process.authorize_exec(&lab.context(operation), &request.elevation)?;
            process
                .exec_authorized(authorization, &request, None, &mut Unjournaled)
                .await
        })
        .unwrap_err();
    assert!(
        matches!(
            refused,
            oath_execution::CapabilityError::SandboxDenied {
                reason: oath_core::sandbox::SandboxDenialReason::RestrictionUnavailable
            }
        ),
        "{refused:?}"
    );
    assert!(!lab.workspace.join("ran").exists());
    assert!(
        lab.events()
            .iter()
            .any(|e| matches!(&e.payload, DomainEvent::SandboxDenied(d)
        if d.operation_id == Some(operation.operation_id)))
    );
}

// A forwarder that cannot start inside the sandbox refuses it at the
// preflight's trial, `RESTRICTION_UNAVAILABLE`, recorded, with nothing run and
// no socket left behind.
#[cfg(target_os = "linux")]
#[test]
fn a_forwarder_that_cannot_start_refuses_the_sandbox() {
    let mut lab = Lab::new();
    lab.host = Arc::new(EgressHost::with_seam(
        &lab.egress_root,
        Forwarder::new("/usr/bin/false", Vec::new()),
        Arc::clone(&lab.resolver) as _,
        Arc::clone(&lab.connector) as _,
        LIMITS,
    ));
    let destinations = lab.destinations();
    lab.allow_network(&destinations);
    let process = lab.process(true);
    let operation = lab.operation("exec");
    let request = ExecRequest {
        argv: vec!["touch".into(), "/workspace/ran".into()],
        cwd: None,
        timeout_ms: Some(20_000),
        reads_only: false,
        elevation: network(&destinations),
        wait_seconds: None,
    };
    let refused = runtime()
        .block_on(async {
            let authorization =
                process.authorize_exec(&lab.context(operation), &request.elevation)?;
            process
                .exec_authorized(authorization, &request, None, &mut Unjournaled)
                .await
        })
        .unwrap_err();
    assert!(
        matches!(
            refused,
            oath_execution::CapabilityError::SandboxDenied {
                reason: oath_core::sandbox::SandboxDenialReason::RestrictionUnavailable
            }
        ),
        "{refused:?}"
    );
    assert!(!lab.workspace.join("ran").exists());
    assert!(lab.sockets().is_empty());
}

/// Asks its proxy for a way to each place it is given, and says how each was answered.
#[cfg(target_os = "linux")]
const ASKS: &str = r#"
import os, socket, sys
host, port = os.environ["HTTPS_PROXY"].split("//")[1].strip("/").split(":")
for to in sys.argv[1:]:
    way = socket.create_connection((host, int(port)))
    way.sendall(f"CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n\r\n".encode())
    print(way.recv(64).split()[1].decode(), flush=True)
    way.close()
"#;

/// The server's process a test starts, run by `script` and given `network`.
#[cfg(target_os = "linux")]
async fn a_server(
    lab: &Lab,
    supervisor: &ProcessSupervisor,
    script: &str,
    args: Vec<String>,
    network: oath_core::egress::OpenNetwork,
) -> oath_execution::background::Channelled {
    let context = CapabilityContext {
        operation: None,
        ..lab.context(lab.operation("mcp"))
    };
    supervisor
        .start_extension(oath_execution::supervisor::Launch {
            context: &context,
            access: oath_execution::sandbox::WorkspaceAccess::Hidden,
            workspace_root: &lab.workspace,
            cwd: "/home/agent".into(),
            command: oath_core::process::CommandLine {
                program: "/usr/bin/python3".into(),
                args: ["-c".to_owned(), script.to_owned()]
                    .into_iter()
                    .chain(args)
                    .collect(),
            },
            timeout: Duration::MAX,
            cancel: None,
            python_runtime: None,
            extensions: Vec::new(),
            dispatch: None,
            protection: oath_execution::protected::Protection::default(),
            elevated: oath_execution::supervisor::Elevated {
                given: Some(oath_execution::given::Given {
                    network,
                    ..oath_execution::given::Given::default()
                }),
                ..oath_execution::supervisor::Elevated::none()
            },
        })
        .await
        .unwrap()
}

/// A rule that denies `capability` over `place`.
#[cfg(target_os = "linux")]
fn denying(lab: &Lab, capability: &str, place: &str) -> oath_core::capability::PolicyRule {
    use oath_core::capability::{
        PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope, ResourceMatch,
    };
    PolicyRule {
        id: lab.world.ids.next_id(),
        scope: PolicyScope::Global,
        effect: PolicyEffect::Deny,
        matcher: PolicyMatcher::Capability {
            capability: capability.parse().unwrap(),
            resource: ResourceMatch::Scope {
                resource_scope: ResourceScope::Network {
                    destinations: vec![place.parse().unwrap()],
                },
            },
        },
        constraints: Default::default(),
        source: PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: None,
        created_at: lab.world.now(),
        revoked_at: None,
    }
}

const WEB: oath_core::egress::OpenNetwork = oath_core::egress::OpenNetwork {
    web: true,
    own_network: false,
};

// A server its person let reach the web reaches any site nobody was asked about, and no machine of their
// network, nor this computer; let reach their network, it reaches that; and neither reaches what a rule
// of theirs denies, by its name or by the address a name may be at.
#[cfg(target_os = "linux")]
#[test]
fn an_open_way_out_leads_anywhere_it_was_opened_to_but_where_a_rule_denies() {
    use oath_core::egress::OpenNetwork;
    use tokio::io::AsyncReadExt as _;
    let lab = Lab::new();
    let p = lab.port();
    let supervisor = lab.supervisor(true);
    let asked = |network: OpenNetwork| -> Vec<String> {
        let places = [
            "service.example.com",
            "service6.example.com",
            PUBLIC,
            "nas",
            "loopback.example.com",
            "metadata.example.com",
        ];
        let places = places.iter().map(|place| format!("{place}:{p}")).collect();
        runtime().block_on(async {
            let mut channelled = a_server(&lab, &supervisor, ASKS, places, network).await;
            let mut said = String::new();
            channelled.stdout.read_to_string(&mut said).await.unwrap();
            channelled.control.ended().await;
            said.lines().map(str::to_owned).collect()
        })
    };
    assert_eq!(asked(WEB), ["200", "200", "200", "403", "403", "403"]);
    let both = OpenNetwork {
        own_network: true,
        ..WEB
    };
    assert_eq!(asked(both), ["200", "200", "200", "200", "403", "403"]);
    lab.world.store_rule(&denying(
        &lab,
        "network.connect",
        &format!("service6.example.com:{p}"),
    ));
    // The address may be the name's, which nothing here says.
    assert_eq!(asked(both), ["200", "403", "403", "200", "403", "403"]);
    let refused = lab
        .events()
        .into_iter()
        .filter_map(|event| match event.payload {
            DomainEvent::EgressDenied(denied) => Some((denied.host, denied.reason)),
            _ => None,
        });
    let by_rule: Vec<String> = refused
        .filter(|(_, reason)| *reason == EgressDenialReason::DeniedByRule)
        .map(|(host, _)| host)
        .collect();
    assert_eq!(by_rule, ["service6.example.com", PUBLIC]);
}

/// Holds a connection to the place it is given, saying when it is open and when it ends.
const HOLDS: &str = r#"
import os, socket, sys
host, port = os.environ["HTTPS_PROXY"].split("//")[1].strip("/").split(":")
way = socket.create_connection((host, int(port)))
way.sendall(f"CONNECT {sys.argv[1]} HTTP/1.1\r\n\r\n".encode())
print(way.recv(64).split()[1].decode(), flush=True)
while way.recv(64):
    pass
print("ended", flush=True)
"#;

// What is open when a person says no to a place does not stay so.
#[cfg(target_os = "linux")]
#[test]
fn a_connection_that_is_open_ends_when_a_rule_comes_to_deny_its_place() {
    use tokio::io::{AsyncBufReadExt as _, BufReader};
    let lab = Lab::new();
    let place = format!("service.example.com:{}", lab.port());
    let supervisor = lab.supervisor(true);
    runtime().block_on(async {
        let args = vec![place.clone()];
        let channelled = a_server(&lab, &supervisor, HOLDS, args, WEB).await;
        let mut said = BufReader::new(channelled.stdout).lines();
        assert_eq!(said.next_line().await.unwrap().as_deref(), Some("200"));
        lab.world
            .store_rule(&denying(&lab, "network.connect", &place));
        let ended = tokio::time::timeout(Duration::from_secs(30), said.next_line()).await;
        assert_eq!(ended.unwrap().unwrap().as_deref(), Some("ended"));
        channelled.control.ended().await;
    });
}

/// Says what it may read, keeps a word in its home, and says what was there.
const LOOKS: &str = r#"
import os, sys
for at in sys.argv[1:]:
    try:
        print(open(at).read().strip() or "nothing", flush=True)
    except OSError as error:
        print(type(error).__name__, flush=True)
kept = os.path.join(os.environ["HOME"], "kept")
print(open(kept).read() if os.path.exists(kept) else "new", flush=True)
open(kept, "w").write("kept")
print(os.path.exists("/home/agent/.cache/oath-build"), flush=True)
"#;

// A server is shown the folders it is run from with what is secret in them masked, by the whole way to each
// and not by its name alone, and a file its person named, whatever it holds; its home is its own and is
// there when it runs again; and the cache their builds run what is in is not its.
#[cfg(target_os = "linux")]
#[test]
fn a_server_sees_what_it_is_shown_and_keeps_its_own_home() {
    use tokio::io::AsyncReadExt as _;
    let lab = Lab::new();
    // Nothing of this host's is shown over a sandbox's own places, `/tmp` among them.
    let at = tempfile::Builder::new()
        .prefix("oath-given-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let at = std::fs::canonicalize(at.path()).unwrap();
    let file = |name: &str, text: &str| {
        let file = at.join(name);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, text).unwrap();
        file
    };
    let shown = [
        file("server/main.py", "its code"),
        file("server/.env", "a secret"),
        file(".docker/config.json", "a sign-in"),
        file("app/.env", "what it was named"),
        file("app/other.txt", "not its"),
    ];
    let reserved = oath_execution::reserved::ReservedDirectories::with_homes(
        [at.join("nobody")],
        Vec::<(std::path::PathBuf, &str)>::new(),
    );
    let toolchain = oath_execution::sandbox::toolchain::Toolchain::judge(
        &oath_execution::sandbox::toolchain::ToolchainDeclaration {
            cache: true,
            ..Default::default()
        },
        None,
        &reserved,
        Some(&at.join("builds")),
    );
    assert!(toolchain.cache().is_some());
    let supervisor = lab.supervisor(true);
    supervisor.take(Some(Arc::new(toolchain)), reserved);
    let context = CapabilityContext {
        operation: None,
        ..lab.context(lab.operation("mcp"))
    };
    let run = || {
        runtime().block_on(async {
            let mut channelled = supervisor
                .start_extension(oath_execution::supervisor::Launch {
                    context: &context,
                    access: oath_execution::sandbox::WorkspaceAccess::Hidden,
                    workspace_root: &lab.workspace,
                    cwd: "/home/agent".into(),
                    command: oath_core::process::CommandLine {
                        program: "/usr/bin/python3".into(),
                        args: ["-c".to_owned(), LOOKS.to_owned()]
                            .into_iter()
                            .chain(shown.iter().map(|at| at.to_str().unwrap().to_owned()))
                            .collect(),
                    },
                    timeout: Duration::MAX,
                    cancel: None,
                    python_runtime: None,
                    extensions: Vec::new(),
                    dispatch: None,
                    protection: oath_execution::protected::Protection::default(),
                    elevated: oath_execution::supervisor::Elevated {
                        given: Some(oath_execution::given::Given {
                            folders: vec![
                                at.join("server"),
                                at.join(".docker"),
                                at.join("app/.env"),
                            ],
                            home: Some(at.join("homes/one")),
                            ..oath_execution::given::Given::default()
                        }),
                        ..oath_execution::supervisor::Elevated::none()
                    },
                })
                .await
                .unwrap();
            let mut said = String::new();
            channelled.stdout.read_to_string(&mut said).await.unwrap();
            channelled.control.ended().await;
            said.lines().map(str::to_owned).collect::<Vec<_>>()
        })
    };
    let seen = |home: &str| {
        [
            "its code",
            "nothing",
            "nothing",
            "what it was named",
            "FileNotFoundError",
            home,
            "False",
        ]
        .map(str::to_owned)
    };
    assert_eq!(run(), seen("new"));
    assert_eq!(run(), seen("kept"));
}

// The proxy variables are constants of the backend, named in the spec, and a
// sandbox with network gets the host's certificate roots read-only, where the
// system keeps them.
#[cfg(target_os = "linux")]
#[test]
fn a_sandbox_with_network_has_the_proxy_variables_and_the_hosts_certificate_roots() {
    let lab = Lab::new();
    let layout = oath_execution::sandbox::SystemLayout::discover();
    let mut actions = vec![serde_json::json!({"op": "env"})];
    for certificates in layout.certificates() {
        actions.push(serde_json::json!({"op": "exists", "path": certificates}));
    }
    let found = lab.probe(&serde_json::Value::Array(actions));
    let env = found[0]["env"].as_object().unwrap();
    for (name, value) in oath_execution::egress::PROXY_ENVIRONMENT {
        assert_eq!(
            env.get(*name).and_then(|v| v.as_str()),
            Some(*value),
            "{name}"
        );
    }
    for finding in &found[1..] {
        assert_eq!(finding["status"], "True", "{found:?}");
    }
    let reader = lab.world.db.reader().unwrap();
    let started = lab
        .events()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::ProcessStarted(started) => Some(started),
            _ => None,
        })
        .unwrap();
    let spec = oath_store::repository::sandbox::get(&reader, started.sandbox_id)
        .unwrap()
        .unwrap()
        .spec;
    assert!(
        matches!(spec.network, NetworkPolicy::Gateway { ref destinations, .. } if destinations.len() == 7)
    );
    for (name, _) in oath_execution::egress::PROXY_ENVIRONMENT {
        assert!(spec.environment.iter().any(|n| n == name), "{name}");
    }
    let bundles: Vec<&str> = spec
        .mounts
        .iter()
        .filter(|m| m.source == MountSource::CertificateBundle)
        .map(|m| m.target.as_str())
        .collect();
    assert_eq!(bundles, layout.certificates());
    assert!(
        spec.mounts
            .iter()
            .all(|m| m.host_path.is_none() || m.source == MountSource::HostSystem)
    );
}

// ── Lifecycle ──────────────────────────────────────────────────────────────

/// The pids in a cgroup's `cgroup.procs`.
fn procs(cgroup: &Path) -> Vec<u32> {
    std::fs::read_to_string(cgroup.join("cgroup.procs"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.parse().ok())
        .collect()
}

fn cmdline(pid: u32) -> String {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| String::from_utf8_lossy(&b).replace('\0', " "))
        .unwrap_or_default()
}

// The forwarder starts inside, before the command, under the same filter and in
// the same cgroup; a signal the person sends still reaches the command, not the
// forwarder beside it; and when the process ends, its gateway and its socket
// are gone.
#[cfg(target_os = "linux")]
#[test]
fn the_forwarder_runs_filtered_in_the_sandboxs_cgroup_and_the_gateway_ends_with_the_process() {
    use oath_execution::capability::process::ControlOutcome;
    let lab = Lab::new();
    let destinations = lab.destinations();
    lab.allow_network(&destinations);
    let process = lab.process(true);
    let script = format!(
        "import signal, socket, sys, time\n\
         signal.signal(signal.SIGTERM, lambda *a: sys.exit(7))\n\
         s = socket.create_connection(('127.0.0.1', 3128))\n\
         s.sendall(b'CONNECT service.example.com:{} HTTP/1.1\\r\\n\\r\\n')\n\
         head = b''\n\
         while not head.endswith(b'\\r\\n\\r\\n'):\n    head += s.recv(1)\n\
         s.sendall(b'ECHO held\\n')\n\
         print('ready', s.recv(64).decode().strip(), flush=True)\n\
         s.close()\n\
         while True:\n    time.sleep(0.05)\n",
        lab.port()
    );
    let control = |control: ProcessControl| {
        let process = &process;
        let context = lab.context(lab.operation("process.control"));
        async move {
            let authorization = process.authorize_control(&context, &control).unwrap();
            process
                .control_authorized(authorization, &control, &mut Unjournaled)
                .await
                .unwrap()
        }
    };
    runtime().block_on(async {
        let operation = lab.operation("process.start");
        let request = StartRequest {
            argv: vec!["/usr/bin/python3".into(), "-c".into(), script.clone()],
            cwd: None,
            elevation: network(&destinations),
        };
        let authorization = process
            .authorize_start(&lab.context(operation), &request.elevation)
            .unwrap();
        let process_id = process
            .start_authorized(authorization, &request, &mut Unjournaled)
            .await
            .unwrap()
            .process_id;
        // Ready: the command printed, so its forwarder had said it was
        // listening before it started.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let read = control(ProcessControl::Read {
                process_id,
                stdout_from: 0,
                stderr_from: 0,
                max_bytes: None,
            })
            .await;
            let ControlOutcome::Read { stdout, .. } = read else {
                panic!("{read:?}");
            };
            if stdout.text.contains("ready held") {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "never ready");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let sockets = lab.sockets();
        assert_eq!(sockets.len(), 1, "{sockets:?}");
        assert!(sockets[0].ends_with(format!("{process_id}.sock")));
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&sockets[0]).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(sockets[0].parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let subtree = oath_execution::sandbox::cgroup::HostSubtree::host().unwrap();
        let cgroups: Vec<PathBuf> = std::fs::read_dir(subtree.sandboxes())
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("sandbox-")
            })
            .collect();
        let (cgroup, server) = cgroups
            .iter()
            .find_map(|cgroup| {
                procs(cgroup)
                    .into_iter()
                    .find(|pid| {
                        let line = cmdline(*pid);
                        line.starts_with(oath_execution::egress::FORWARDER_TARGET)
                            && line.trim_end().ends_with(" serve")
                    })
                    .map(|pid| (cgroup.clone(), pid))
            })
            .expect("the forwarder's server runs in a sandbox's cgroup");
        let status = std::fs::read_to_string(format!("/proc/{server}/status")).unwrap();
        assert!(status.contains("Seccomp:\t2"), "{status}");
        assert!(status.contains("Seccomp_filters:\t1"), "{status}");
        // The command, by the person's signal, not the forwarder beside it.
        let signalled = control(ProcessControl::Signal {
            process_id,
            signal: oath_execution::sandbox::ProcessSignal::Terminate,
        })
        .await;
        assert!(
            matches!(signalled, ControlOutcome::Signalled),
            "{signalled:?}"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let report = loop {
            let ControlOutcome::Report(report) =
                control(ProcessControl::Status { process_id }).await
            else {
                panic!("a report");
            };
            if report.status != oath_core::process::ProcessStatus::Running {
                break report;
            }
            assert!(tokio::time::Instant::now() < deadline, "never ended");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(
            report.exit_code,
            Some(7),
            "the command's own handler ended it"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while !lab.sockets().is_empty() || cgroup.exists() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the gateway outlived its process"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!Path::new(&format!("/proc/{server}")).exists());
    });
    // A held process's use, recorded before its end.
    let used = lab.used();
    assert_eq!(used.len(), 1, "{used:?}");
    assert_eq!(used[0].connections, 1);
    let events = lab.events();
    let used_at = events
        .iter()
        .position(|e| matches!(e.payload, DomainEvent::EgressUsed(_)))
        .unwrap();
    let ended_at = events
        .iter()
        .position(|e| matches!(e.payload, DomainEvent::ProcessEnded(_)))
        .unwrap();
    assert!(used_at < ended_at);
}

// ── The gateway alone ──────────────────────────────────────────────────────

/// A sink keeping what it is given.
#[derive(Default)]
struct Kept {
    denied: Mutex<Vec<oath_execution::egress::EgressRefusal>>,
    finished: Mutex<Vec<oath_execution::egress::EgressSummary>>,
}

impl oath_execution::egress::EgressSink for Kept {
    fn denied(&self, refusal: &oath_execution::egress::EgressRefusal) {
        self.denied.lock().unwrap().push(refusal.clone());
    }
    fn finished(&self, summary: &oath_execution::egress::EgressSummary) {
        self.finished.lock().unwrap().push(summary.clone());
    }
}

/// A gateway on its own, granted `*.example.com` and the public range on
/// the lab's server's port, with `limits`, its socket spoken to directly.
struct Alone {
    lab: Lab,
    kept: Arc<Kept>,
    gateway: Option<oath_execution::egress::EgressGateway>,
}

impl Alone {
    fn new(limits: EgressLimits) -> Self {
        let lab = Lab::with_limits(limits);
        let kept = Arc::new(Kept::default());
        let p = lab.port();
        let destinations = vec![
            format!("*.example.com:{p}").parse().unwrap(),
            format!("93.184.215.0/24:{p}").parse().unwrap(),
        ];
        let gateway = {
            let _entered = RUNTIME.enter();
            lab.host
                .open(
                    lab.world.ids.next_id(),
                    destinations,
                    lab.world.clock.clone(),
                    Arc::clone(&kept) as _,
                )
                .unwrap()
        };
        Self {
            lab,
            kept,
            gateway: Some(gateway),
        }
    }

    fn connect(&self) -> std::os::unix::net::UnixStream {
        let stream =
            std::os::unix::net::UnixStream::connect(self.gateway.as_ref().unwrap().socket())
                .unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        stream
    }

    /// Send `bytes` on a new connection and read the status it is answered.
    fn ask(&self, bytes: &[u8]) -> String {
        let mut stream = self.connect();
        stream.write_all(bytes).unwrap();
        status_line(&mut stream)
    }

    fn tunnel(&self, payload: &str) -> (std::os::unix::net::UnixStream, String) {
        let p = self.lab.port();
        let mut stream = self.connect();
        stream
            .write_all(format!("CONNECT service.example.com:{p} HTTP/1.1\r\n\r\n").as_bytes())
            .unwrap();
        let status = status_line(&mut stream);
        if status == "200" && !payload.is_empty() {
            stream
                .write_all(format!("ECHO {payload}\n").as_bytes())
                .unwrap();
        }
        (stream, status)
    }

    fn finish(&mut self) -> oath_execution::egress::EgressSummary {
        let gateway = self.gateway.take().unwrap();
        RUNTIME.block_on(gateway.finish());
        self.kept.finished.lock().unwrap().pop().unwrap()
    }
}

/// The runtime every gateway on its own is served on, for as long as the
/// test binary runs.
static RUNTIME: std::sync::LazyLock<tokio::runtime::Runtime> = std::sync::LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
});

fn status_line(stream: &mut std::os::unix::net::UnixStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&head)
        .split(' ')
        .nth(1)
        .unwrap_or("closed")
        .to_owned()
}

fn read_line(stream: &mut std::os::unix::net::UnixStream) -> String {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while !line.ends_with(b"\n") {
        match stream.read(&mut byte) {
            Ok(1) => line.push(byte[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&line).into_owned()
}

// What is open goes on while it is let, and ends as it is not: where the host lets a browser reach
// other places than these, and where a machine is known by its certificate from then on, which what
// began before was held to by nobody.
#[test]
fn what_is_open_is_ended_as_it_is_let_no_more() {
    let alone = Alone::new(LIMITS);
    let told = alone.gateway.as_ref().unwrap().told();
    let p = alone.lab.port();
    let service = || vec![format!("service.example.com:{p}").parse().unwrap()];
    let goes_on = |stream: &mut std::os::unix::net::UnixStream| {
        stream.write_all(b"ECHO again\n").unwrap();
        assert!(read_line(stream).contains("again"));
    };
    let (mut stream, status) = alone.tunnel("one");
    assert_eq!(status, "200");
    assert!(read_line(&mut stream).contains("one"));
    told.reach(service(), Vec::new());
    goes_on(&mut stream);
    told.reach(Vec::new(), Vec::new());
    assert_eq!(read_line(&mut stream), "", "it is let no more");
    assert_eq!(alone.tunnel("").1, "403");

    told.reach(service(), Vec::new());
    let (mut stream, status) = alone.tunnel("two");
    assert_eq!(status, "200");
    assert!(read_line(&mut stream).contains("two"));
    let digest = vec!["AB"; 32].join(":");
    told.pin("elsewhere.example.com", p, &digest).unwrap();
    goes_on(&mut stream);
    told.pin("service.example.com", p, &digest).unwrap();
    assert_eq!(read_line(&mut stream), "", "it was held to none");

    // A machine of their own network is let as one and as nothing else, whatever pages may load.
    told.loads(oath_execution::egress::Loads::Anything);
    let machine = ["nas.local", NAS].map(|at| {
        oath_core::egress::NetworkDestination::on_own_network(&format!("{at}:{p}")).unwrap()
    });
    told.reach(Vec::new(), machine.to_vec());
    let mut stream = alone.connect();
    let connect = format!("CONNECT nas.local:{p} HTTP/1.1\r\n\r\nECHO three\n");
    stream.write_all(connect.as_bytes()).unwrap();
    assert_eq!(status_line(&mut stream), "200");
    assert!(read_line(&mut stream).contains("three"));
    told.reach(Vec::new(), Vec::new());
    assert_eq!(read_line(&mut stream), "", "nor by what may be loaded");
}

fn small(change: impl FnOnce(&mut EgressLimits)) -> EgressLimits {
    let mut limits = LIMITS;
    change(&mut limits);
    limits
}

// (adversarial): the gateway parses hostile input. Each malformed, oversized or
// unserved request is answered 400 and closed, recorded once as
// `PROTOCOL_REFUSED` with the rest counted, never with what it said; and the
// gateway goes on serving a good request after.
#[cfg(target_os = "linux")]
#[test]
fn malformed_or_oversized_requests_are_refused_without_harm() {
    let mut alone = Alone::new(LIMITS);
    let p = alone.lab.port();
    let mut long = format!("CONNECT service.example.com:{p} HTTP/1.1\r\nX: ").into_bytes();
    long.extend(std::iter::repeat_n(b'a', 64 * 1024));
    long.extend_from_slice(b"\r\n\r\n");
    let mut many = format!("CONNECT service.example.com:{p} HTTP/1.1\r\n").into_bytes();
    for n in 0..200 {
        many.extend_from_slice(format!("X{n}: y\r\n").as_bytes());
    }
    many.extend_from_slice(b"\r\n");
    let hostile: Vec<Vec<u8>> = vec![
        b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03garbage-tls-hello\r\n\r\n".to_vec(),
        b"GET / HTTP/1.1\r\nHost: service.example.com\r\n\r\n".to_vec(),
        format!("GET https://service.example.com:{p}/ HTTP/1.1\r\n\r\n").into_bytes(),
        format!("GET http://u:secret-in-uri@service.example.com:{p}/ HTTP/1.1\r\n\r\n")
            .into_bytes(),
        format!("CONNECT service.example.com:{p} HTTP/1.1\nHost: x\n\n\r\n\r\n").into_bytes(),
        format!("CONNECT service.example.com:{p} HTTP/1.1\r\nX: a\0b\r\n\r\n").into_bytes(),
        format!("CONNECT service.example.com:{p} HTTP/1.1\r\n folded\r\n\r\n").into_bytes(),
        b"CONNECT service.example.com HTTP/1.1\r\n\r\n".to_vec(),
        b"CONNECT service.example.com:99999 HTTP/1.1\r\n\r\n".to_vec(),
        format!("SOCKS5 service.example.com:{p} HTTP/1.1\r\n\r\n").into_bytes(),
        format!("GET http://service.example.com:{p}/ HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n")
            .into_bytes(),
        many,
        long,
    ];
    for bytes in &hostile {
        assert_eq!(
            alone.ask(bytes),
            "400",
            "{:?}",
            String::from_utf8_lossy(&bytes[..bytes.len().min(80)])
        );
    }
    // A head that never ends is refused once it passes its bound, not read
    // on until its deadline.
    let mut endless = alone.connect();
    endless
        .write_all(format!("CONNECT service.example.com:{p} HTTP/1.1\r\nX: ").as_bytes())
        .unwrap();
    endless.write_all(&[b'a'; 16 * 1024]).unwrap();
    endless
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert_eq!(status_line(&mut endless), "400");
    // A SOCKS greeting is no HTTP head: it is closed unanswered.
    let mut socks = alone.connect();
    socks.write_all(&[0x05, 0x01, 0x00]).unwrap();
    socks.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(status_line(&mut socks), "closed");
    // Still serving.
    let (mut good, status) = alone.tunnel("after");
    assert_eq!(status, "200");
    assert_eq!(read_line(&mut good), "after\n");
    drop(good);
    let summary = alone.finish();
    let denied = alone.kept.denied.lock().unwrap().clone();
    assert_eq!(denied.len(), 1, "{denied:?}");
    assert_eq!(denied[0].reason, EgressDenialReason::ProtocolRefused);
    assert_eq!((denied[0].host.as_str(), denied[0].port), ("", 0));
    let rest: Vec<_> = summary
        .refusals
        .iter()
        .filter(|r| r.reason == EgressDenialReason::ProtocolRefused)
        .collect();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].refusals as usize, hostile.len());
    let everything = format!("{denied:?}{summary:?}");
    assert!(!everything.contains("secret-in-uri"));
    assert_eq!(alone.lab.server.connections(), 1, "only the good request");
}

// Connections at once. With two allowed, a third is refused `LIMIT_REACHED`
// while two are open, and taken once one closes.
#[cfg(target_os = "linux")]
#[test]
fn connections_at_once_are_limited() {
    let mut alone = Alone::new(small(|l| l.concurrent = 2));
    let (mut first, a) = alone.tunnel("one");
    let (_second, b) = alone.tunnel("two");
    assert_eq!((a.as_str(), b.as_str()), ("200", "200"));
    assert_eq!(read_line(&mut first), "one\n");
    let (_, third) = alone.tunnel("three");
    assert_eq!(third, "429");
    drop(first);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let (_, status) = alone.tunnel("");
        if status == "200" {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "a slot was never freed"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let summary = alone.finish();
    let denied = alone.kept.denied.lock().unwrap().clone();
    assert_eq!(denied[0].reason, EgressDenialReason::LimitReached);
    assert_eq!(denied[0].host, "service.example.com");
    assert!(summary.used[0].connections >= 3);
}

// New connections a minute. With three allowed, a fourth is refused
// `LIMIT_REACHED`, and every later one in the minute too, counted.
#[cfg(target_os = "linux")]
#[test]
fn new_connections_a_minute_are_limited() {
    let mut alone = Alone::new(small(|l| l.per_minute = 3));
    for n in 0..3 {
        let (mut stream, status) = alone.tunnel(&format!("n{n}"));
        assert_eq!(status, "200");
        assert_eq!(read_line(&mut stream), format!("n{n}\n"));
    }
    for _ in 0..3 {
        assert_eq!(alone.tunnel("").1, "429");
    }
    let summary = alone.finish();
    let denied = alone.kept.denied.lock().unwrap().clone();
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].reason, EgressDenialReason::LimitReached);
    assert_eq!(summary.refusals[0].refusals, 2, "the rest, counted");
    assert_eq!(summary.used[0].connections, 3);
}

// Bytes each way. Past the process's bound a connection is cut, recorded
// `LIMIT_REACHED`, and every later connection refused; what is recorded used
// never passes the bound.
#[cfg(target_os = "linux")]
#[test]
fn bytes_each_way_are_limited() {
    let mut alone = Alone::new(small(|l| l.bytes_each_way = 64));
    let (mut stream, status) = alone.tunnel("");
    assert_eq!(status, "200");
    stream.write_all(b"ECHO ").unwrap();
    let _ = stream.write_all(&[b'x'; 200]);
    let mut got = Vec::new();
    let _ = stream.read_to_end(&mut got);
    assert!(got.len() <= 64, "{}", got.len());
    assert_eq!(alone.tunnel("").1, "429");
    let summary = alone.finish();
    let denied = alone.kept.denied.lock().unwrap().clone();
    assert_eq!(denied[0].reason, EgressDenialReason::LimitReached);
    assert!(summary.used[0].bytes_sent <= 64, "{summary:?}");
}

// Five minutes idle, here a fraction of a second. A tunnel that carries nothing
// is closed by the gateway.
#[cfg(target_os = "linux")]
#[test]
fn an_idle_connection_is_closed() {
    let mut alone = Alone::new(small(|l| l.idle = Duration::from_millis(300)));
    let (mut stream, status) = alone.tunnel("");
    assert_eq!(status, "200");
    let began = std::time::Instant::now();
    let mut byte = [0u8; 1];
    assert_eq!(stream.read(&mut byte).unwrap(), 0, "closed");
    assert!(began.elapsed() < Duration::from_secs(10));
    let summary = alone.finish();
    assert_eq!(summary.used[0].connections, 1);
    assert!(alone.kept.denied.lock().unwrap().is_empty());
}

// A process cannot hold the gateway's readers: connections waiting to be
// read are bounded, the one past the bound refused at once, and a request
// not sent within its deadline is refused `PROTOCOL_REFUSED`.
#[cfg(target_os = "linux")]
#[test]
fn connections_that_say_nothing_are_bounded_and_timed_out() {
    let mut alone = Alone::new(small(|l| {
        l.pending = 2;
        l.head_deadline = Duration::from_millis(500);
    }));
    let silent: Vec<_> = (0..2).map(|_| alone.connect()).collect();
    std::thread::sleep(Duration::from_millis(100));
    let mut third = alone.connect();
    assert_eq!(status_line(&mut third), "429");
    let mut slow = silent.into_iter().next().unwrap();
    slow.write_all(b"CONNECT service.example.com:1").unwrap();
    assert_eq!(status_line(&mut slow), "400");
    let summary = alone.finish();
    let denied = alone.kept.denied.lock().unwrap().clone();
    let reasons: Vec<_> = denied.iter().map(|d| d.reason).collect();
    assert!(
        reasons.contains(&EgressDenialReason::LimitReached),
        "{denied:?}"
    );
    assert!(
        reasons.contains(&EgressDenialReason::ProtocolRefused),
        "{denied:?}"
    );
    assert!(summary.used.is_empty());
}

// ── A refusal's lingering close ─────────────────────────────

/// A `CONNECT` whose head runs `extra` bytes past its bound, never ended.
fn past_the_bound(port: u16, extra: usize) -> Vec<u8> {
    let mut head = format!("CONNECT service.example.com:{port} HTTP/1.1\r\nX: ").into_bytes();
    head.extend(std::iter::repeat_n(
        b'a',
        oath_execution::egress::request::MAX_HEAD_BYTES + extra,
    ));
    head
}

/// Whether the gateway closes `stream` within `within`: a byte written
/// every 20 milliseconds until a write fails, as each does once it has
/// closed. A connection it reads on takes each.
fn closed_within(stream: &mut std::os::unix::net::UnixStream, within: Duration) -> bool {
    let until = std::time::Instant::now() + within;
    while std::time::Instant::now() < until {
        if stream.write_all(b"a").is_err() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

// A refusal, and an answer that a server could not be reached, is written, and
// the gateway reads on what its client still sends until the client closes, so
// the client reads its answer and then the gateway's close, never a reset: a
// head past its bound, a destination not granted, one not resolved, and one
// unreachable, each sent on past, and more sent a moment after its answer.
// Closed with those bytes unread, the connection would be reset: the read after
// the answer failing here, and through the forwarder the answer itself lost.
#[cfg(target_os = "linux")]
#[test]
fn a_refusal_is_read_on_until_its_client_closes() {
    let alone = Alone::new(LIMITS);
    let p = alone.lab.port();
    let sent_on = |head: String| {
        let mut bytes = head.into_bytes();
        bytes.extend(std::iter::repeat_n(b'a', 64 * 1024));
        bytes
    };
    for (bytes, status) in [
        (past_the_bound(p, 64 * 1024), "400 Bad Request"),
        (
            sent_on(format!("CONNECT other.test:{p} HTTP/1.1\r\n\r\n")),
            "403 Forbidden",
        ),
        (
            sent_on(format!("CONNECT nowhere.example.com:{p} HTTP/1.1\r\n\r\n")),
            "502 Bad Gateway",
        ),
        (
            sent_on(format!("CONNECT 93.184.215.99:{p} HTTP/1.1\r\n\r\n")),
            "502 Bad Gateway",
        ),
    ] {
        let mut stream = alone.connect();
        stream.write_all(&bytes).unwrap();
        // And more a moment later, after the gateway has answered.
        std::thread::sleep(Duration::from_millis(100));
        stream
            .write_all(&[b'a'; 16 * 1024])
            .unwrap_or_else(|e| panic!("{status}: closed before its client: {e}"));
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut answer = Vec::new();
        stream
            .read_to_end(&mut answer)
            .unwrap_or_else(|e| panic!("{status}: a reset, not the gateway's close: {e}"));
        assert!(
            answer.starts_with(format!("HTTP/1.1 {status}\r\n").as_bytes()),
            "{}",
            String::from_utf8_lossy(&answer)
        );
    }
}

// The gateway's reading on is bounded in bytes. A client that sends on without
// end has its connection closed once the bound is read, its writes then
// failing, and its answer is still there to read.
#[cfg(target_os = "linux")]
#[test]
fn a_refused_client_that_sends_on_is_closed_past_the_lingering_bytes() {
    let alone = Alone::new(small(|l| {
        l.linger = Duration::from_secs(60);
        l.linger_bytes = 64 * 1024;
    }));
    let mut stream = alone.connect();
    stream
        .write_all(&past_the_bound(alone.lab.port(), 0))
        .unwrap();
    let chunk = [b'a'; 64 * 1024];
    let mut sent = 0usize;
    while sent < 64 << 20 {
        if stream.write_all(&chunk).is_err() {
            break;
        }
        sent += chunk.len();
    }
    assert!(sent < 8 << 20, "read on past its bound: {sent} bytes");
    assert_eq!(status_line(&mut stream), "400");
}

// The gateway's reading on is bounded in time. A client that trickles bytes on,
// never reaching the bound in bytes, has its connection closed once the time is
// up. The time is measured from before the request is sent, which the gateway's
// lingering cannot begin before, so the lower bound holds however late this
// thread wakes.
#[cfg(target_os = "linux")]
#[test]
fn a_refused_client_that_trickles_on_is_closed_past_the_lingering_time() {
    let alone = Alone::new(small(|l| l.linger = Duration::from_millis(300)));
    let mut stream = alone.connect();
    let began = std::time::Instant::now();
    stream
        .write_all(&past_the_bound(alone.lab.port(), 0))
        .unwrap();
    assert_eq!(status_line(&mut stream), "400");
    assert!(
        closed_within(&mut stream, Duration::from_secs(10)),
        "read on past its time"
    );
    assert!(
        began.elapsed() >= Duration::from_millis(300),
        "closed before its lingering time"
    );
}

// The connections read on at once are bounded. With one allowed, a second
// refusal while the first lingers is closed at once, and the first is still
// read on; once the first's client closes, a third is read on in its place.
#[cfg(target_os = "linux")]
#[test]
fn refusals_read_on_at_once_are_bounded() {
    let alone = Alone::new(small(|l| {
        l.linger = Duration::from_secs(60);
        l.lingering = 1;
    }));
    let p = alone.lab.port();
    let mut first = alone.connect();
    first.write_all(&past_the_bound(p, 0)).unwrap();
    // Its answer ends at once, the gateway's side shut, while it is read on.
    first
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut answer = Vec::new();
    first
        .read_to_end(&mut answer)
        .expect("the answer ended while it is read on");
    assert!(answer.starts_with(b"HTTP/1.1 400 "));
    std::thread::sleep(Duration::from_millis(200));
    let mut second = alone.connect();
    second.write_all(&past_the_bound(p, 0)).unwrap();
    assert_eq!(status_line(&mut second), "400");
    assert!(
        closed_within(&mut second, Duration::from_secs(10)),
        "the second was read on past the bound"
    );
    assert!(
        !closed_within(&mut first, Duration::from_millis(300)),
        "the first was not read on"
    );
    // Its client's close ends the first's reading on, and frees its place.
    drop(first);
    std::thread::sleep(Duration::from_millis(200));
    let mut third = alone.connect();
    third.write_all(&past_the_bound(p, 0)).unwrap();
    assert_eq!(status_line(&mut third), "400");
    assert!(
        !closed_within(&mut third, Duration::from_millis(300)),
        "a closed client's place was kept"
    );
}

// A refusal made before a server is reached frees its connection's slot before
// it lingers, so a process's own refused connection, held open, keeps none of
// its connections at once: with one allowed, a tunnel is taken beside each, not
// resolved, refused by its address, or unreachable.
#[cfg(target_os = "linux")]
#[test]
fn a_refusal_before_a_server_is_reached_frees_its_slot_while_it_lingers() {
    let alone = Alone::new(small(|l| {
        l.concurrent = 1;
        l.linger = Duration::from_secs(60);
    }));
    let p = alone.lab.port();
    let mut held = Vec::new();
    for (asked, status) in [
        (format!("nowhere.example.com:{p}"), "502"),
        (format!("private.example.com:{p}"), "403"),
        (format!("93.184.215.99:{p}"), "502"),
    ] {
        // Once the tunnel before it has let its slot go.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let refused = loop {
            let mut refused = alone.connect();
            refused
                .write_all(format!("CONNECT {asked} HTTP/1.1\r\n\r\n").as_bytes())
                .unwrap();
            let found = status_line(&mut refused);
            if found != "429" {
                assert_eq!(found, status, "{asked}");
                break refused;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "a slot was never freed"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        held.push(refused);
        loop {
            let (mut good, status) = alone.tunnel("beside");
            if status == "200" {
                assert_eq!(read_line(&mut good), "beside\n");
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{asked} kept its slot while it lingered"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    drop(held);
}

// Audit: the first refusal of a destination is recorded at once, and the rest
// counted and recorded once when the process ends; a gateway dropped
// unfinished, as a host stopping drops it, still records, and removes its
// socket.
#[cfg(target_os = "linux")]
#[test]
fn a_destinations_refusals_after_its_first_are_counted_and_a_dropped_gateway_still_records() {
    let mut alone = Alone::new(LIMITS);
    let p = alone.lab.port();
    for _ in 0..4 {
        assert_eq!(
            alone.ask(format!("CONNECT other.test:{p} HTTP/1.1\r\n\r\n").as_bytes()),
            "403"
        );
    }
    let (mut stream, _) = alone.tunnel("kept");
    assert_eq!(read_line(&mut stream), "kept\n");
    assert_eq!(alone.kept.denied.lock().unwrap().len(), 1);
    let socket = alone.gateway.as_ref().unwrap().socket().to_owned();
    // Dropped, not finished.
    drop(alone.gateway.take());
    assert!(!socket.exists());
    let summary = alone.kept.finished.lock().unwrap().pop().unwrap();
    assert_eq!(summary.refusals.len(), 1);
    assert_eq!(summary.refusals[0].refusals, 3);
    assert_eq!(summary.refusals[0].host, "other.test");
    assert_eq!(summary.used.len(), 1);
    assert_eq!(summary.used[0].connections, 1);
    drop(stream);
}

// Audit: a process asking for a new destination each time cannot flood the
// ledger. Past `MAX_REFUSED_DESTINATIONS` destinations, each further one's
// refusal is counted under one destination, host empty and port 0, recorded at
// once the first time and with the rest's number when the process ends; every
// refusal is accounted for, and nothing past the bound is recorded by name.
#[cfg(target_os = "linux")]
#[test]
fn refusals_of_ever_new_destinations_are_recorded_within_a_bound_and_the_rest_counted() {
    use oath_execution::egress::MAX_REFUSED_DESTINATIONS;
    let mut alone = Alone::new(LIMITS);
    let p = alone.lab.port();
    let asked = MAX_REFUSED_DESTINATIONS * 3;
    for n in 0..asked {
        assert_eq!(
            alone.ask(format!("CONNECT h{n}.invalid:{p} HTTP/1.1\r\n\r\n").as_bytes()),
            "403",
            "{n}"
        );
    }
    let summary = alone.finish();
    let denied = alone.kept.denied.lock().unwrap().clone();
    // Recorded at once: the bound's destinations by name, and one for the
    // rest.
    assert_eq!(denied.len(), MAX_REFUSED_DESTINATIONS + 1, "{denied:?}");
    let named = denied.iter().filter(|d| !d.host.is_empty()).count();
    assert_eq!(named, MAX_REFUSED_DESTINATIONS);
    assert!(
        denied
            .iter()
            .all(|d| d.reason == EgressDenialReason::NotGranted)
    );
    let rest: Vec<_> = denied.iter().filter(|d| d.host.is_empty()).collect();
    assert_eq!((rest[0].port, rest[0].refusals), (0, 1));
    // Recorded when it ends: the rest's number, under that one destination.
    assert_eq!(summary.refusals.len(), 1, "{:?}", summary.refusals);
    assert_eq!(
        (summary.refusals[0].host.as_str(), summary.refusals[0].port),
        ("", 0)
    );
    let recorded: usize = denied
        .iter()
        .chain(&summary.refusals)
        .map(|d| d.refusals as usize)
        .sum();
    assert_eq!(recorded, asked, "every refusal accounted for");
    let everything = format!("{denied:?}{summary:?}");
    assert!(
        !everything.contains(&format!("h{MAX_REFUSED_DESTINATIONS}.invalid")),
        "nothing past the bound by name"
    );
}

// ── An extension's launch ──────────────────────────────────────────────────

/// Launch the probe with `actions` as an extension's channelled process, a
/// local MCP server's or a skill's runner's, holding what `declared` was
/// granted at `authorization`'s launch, and return what each action found,
/// read from its channel, with the process's identity.
fn launch_probe(
    lab: &Lab,
    supervisor: &Arc<ProcessSupervisor>,
    context: CapabilityContext,
    elevated: oath_execution::supervisor::Elevated,
    actions: &serde_json::Value,
) -> (Vec<serde_json::Value>, oath_core::ids::ProcessId) {
    use tokio::io::AsyncBufReadExt as _;
    let owner = CapabilityContext {
        operation: None,
        ..context
    };
    runtime().block_on(async {
        let channelled = supervisor
            .start_extension(oath_execution::supervisor::Launch {
                context: &owner,
                access: oath_execution::sandbox::WorkspaceAccess::Hidden,
                workspace_root: &lab.workspace,
                cwd: oath_execution::sandbox::HOME_TARGET.to_owned(),
                command: oath_core::process::CommandLine {
                    program: "/usr/bin/python3".into(),
                    args: vec!["-c".into(), PROBE.into(), actions.to_string()],
                },
                timeout: Duration::MAX,
                cancel: None,
                python_runtime: None,
                extensions: Vec::new(),
                dispatch: None,
                protection: oath_execution::protected::Protection::classified(
                    oath_execution::protected::ClassifiedPaths::none(),
                ),
                elevated,
            })
            .await
            .unwrap();
        let process_id = channelled.process_id;
        let control = Arc::clone(&channelled.control);
        let mut lines = tokio::io::BufReader::new(oath_execution::scrub::lines(
            channelled.stdout,
            channelled.scrubber,
        ))
        .lines();
        let mut found = None;
        while let Some(line) = lines.next_line().await.unwrap() {
            if let Some(json) = line.strip_prefix("probe=") {
                found = Some(serde_json::from_str(json).unwrap());
            }
        }
        drop(channelled.stdin);
        control.ended().await;
        (
            found.unwrap_or_else(|| panic!("{}", control.stderr_tail(4096))),
            process_id,
        )
    })
}

// A local server's or a skill's runner's launch, authorized from its
// declaration through per-process grants, runs through an egress gateway of its
// own exactly as a process granted network does. It reaches a destination it
// declared; a destination it did not declare is refused, though the person's
// standing answer covers it, since a process holds what it names and nothing
// more; a name it declared that resolves to a metadata, private or loopback
// address is refused at the address, never dialled; its use and refusals are
// recorded on the stream of its owner before its end; and its own grants,
// minted for its process, end with it. A kernel's channel, which never asks,
// still refuses anything held.
#[cfg(target_os = "linux")]
#[test]
fn an_extensions_launch_reaches_only_its_declared_destinations_and_no_refused_address_they_name() {
    let lab = Lab::new();
    let p = lab.port();
    // The person's standing answer covers every test name below
    // `example.com`: wider than the declaration, which is all the
    // process is granted.
    lab.allow_network(&lab.destinations());
    let declared = oath_core::extension::LaunchDeclaration {
        network: [
            "service.example.com",
            "metadata.example.com",
            "private.example.com",
            "loopback.example.com",
        ]
        .map(|host| format!("{host}:{p}").parse().unwrap())
        .to_vec(),
        env: BTreeMap::new(),
        local_network: Vec::new(),
    };
    let extension_id: oath_core::ids::ExtensionId = lab.world.ids.next_id();
    let supervisor = lab.supervisor(true);
    let broker = lab.broker();
    let context = lab.context(lab.operation("mcp.probe.call"));
    let authorization = oath_execution::capability::process::authorize_launch(
        &context,
        broker.as_ref(),
        None,
        supervisor.next_process_id(),
        extension_id,
        &declared,
        None,
    )
    .unwrap();
    assert!(oath_execution::capability::process::authorizes_launch(
        &authorization,
        extension_id
    ));
    let other: oath_core::ids::ExtensionId = lab.world.ids.next_id();
    assert!(
        oath_execution::capability::process::launch_elevation(&authorization, other, None)
            .unwrap()
            .is_none(),
        "a launch authorized for one extension holds nothing for another"
    );
    // A kernel's channel refuses what a launch holds.
    let elevated = || {
        oath_execution::capability::process::launch_elevation(&authorization, extension_id, None)
            .unwrap()
            .unwrap()
    };
    let refused = runtime().block_on(supervisor.start_channelled(
        oath_execution::supervisor::Launch {
            context: &context,
            access: oath_execution::sandbox::WorkspaceAccess::Hidden,
            workspace_root: &lab.workspace,
            cwd: oath_execution::sandbox::HOME_TARGET.to_owned(),
            command: oath_core::process::CommandLine {
                program: "/usr/bin/true".into(),
                args: Vec::new(),
            },
            timeout: Duration::MAX,
            cancel: None,
            python_runtime: None,
            extensions: Vec::new(),
            dispatch: None,
            protection: oath_execution::protected::Protection::classified(
                oath_execution::protected::ClassifiedPaths::none(),
            ),
            elevated: elevated(),
        },
    ));
    assert!(refused.is_err(), "a kernel's channel holds nothing");

    let (found, process_id) = launch_probe(
        &lab,
        &supervisor,
        context,
        elevated(),
        &serde_json::json!([
            {"op": "connect", "host": "service.example.com", "port": p, "payload": reversed(PAYLOAD)},
            {"op": "connect", "host": "service6.example.com", "port": p},
            {"op": "connect", "host": "metadata.example.com", "port": p},
            {"op": "connect", "host": "private.example.com", "port": p},
            {"op": "connect", "host": "loopback.example.com", "port": p},
            {"op": "direct", "host": "127.0.0.1", "port": p},
        ]),
    );
    assert_eq!(found[0]["status"], "200", "{found:?}");
    assert_eq!(found[0]["reply"], format!("{PAYLOAD}\n"));
    for refused in &found[1..5] {
        assert_ne!(refused["status"], "200", "{found:?}");
    }
    assert_ne!(
        found[5]["status"], "connected",
        "nothing routes out but the proxy"
    );

    let denied = lab.denied();
    let reason = |host: &str| {
        denied
            .iter()
            .find(|d| d.host == host)
            .map(|d| d.reason)
            .unwrap_or_else(|| panic!("{host} refused and recorded: {denied:?}"))
    };
    assert_eq!(
        reason("service6.example.com"),
        EgressDenialReason::NotGranted
    );
    for host in [
        "metadata.example.com",
        "private.example.com",
        "loopback.example.com",
    ] {
        assert_eq!(reason(host), EgressDenialReason::AddressRefused, "{host}");
    }
    assert!(
        denied.iter().all(|d| d.process_id == process_id),
        "recorded as the launched process's"
    );
    // Asked of the resolver only for what it declared, and the refused
    // classes never dialled: the connector maps the public address alone.
    assert!(
        !lab.resolver
            .asked()
            .iter()
            .any(|name| name == "service6.example.com"),
        "an undeclared name is never resolved"
    );
    let used = lab.used();
    assert_eq!(used.len(), 1, "{used:?}");
    assert_eq!(used[0].host, "service.example.com");
    assert_eq!(used[0].process_id, process_id);
    let events = lab.events();
    let at = |find: &dyn Fn(&DomainEvent) -> bool| events.iter().position(|e| find(&e.payload));
    let used_at = at(&|e| matches!(e, DomainEvent::EgressUsed(_))).unwrap();
    let ended_at =
        at(&|e| matches!(e, DomainEvent::ProcessEnded(ended) if ended.process_id == process_id))
            .expect("its end recorded");
    assert!(used_at < ended_at, "its use recorded before its end");
    // Its own grant, minted for its process alone, ended with it.
    let reader = lab.world.db.reader().unwrap();
    let own: Vec<_> = events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::CapabilityGrantIssued(issued)
                if issued.subject == oath_core::capability::GrantSubject::Process(process_id) =>
            {
                oath_store::repository::grant::get(&reader, issued.grant_id).unwrap()
            }
            _ => None,
        })
        .collect();
    assert!(!own.is_empty(), "the launch's grant is the process's own");
    assert!(
        own.iter()
            .all(|g| g.status != oath_core::capability::GrantStatus::Active),
        "{own:?}"
    );
    assert!(lab.sockets().is_empty(), "its gateway's socket removed");
}

// ── The person's own network ───────────────────────────────────────────────

/// Ask for `named` on the person's own network, have them say yes to what they were
/// asked, and run the probe with `actions`: what was asked, and what each found.
fn on_their_network(
    lab: &Lab,
    named: &[String],
    actions: &serde_json::Value,
) -> (Vec<String>, Vec<serde_json::Value>) {
    let process = lab.process(true);
    let request = ExecRequest {
        argv: ["/usr/bin/python3", "-c", PROBE, &actions.to_string()]
            .map(ToOwned::to_owned)
            .to_vec(),
        cwd: None,
        timeout_ms: Some(60_000),
        reads_only: false,
        elevation: ProcessElevation {
            grants: vec![ProcessGrantRequest {
                capability: "network.lan".into(),
                destinations: named.to_vec(),
                paths: Vec::new(),
            }],
            env_refs: BTreeMap::new(),
        },
        wait_seconds: None,
    };
    let context = lab.context(lab.operation("exec"));
    let authorize = || process.authorize_exec(&context, &request.elevation);
    // Nothing is asked before it is known where each is.
    let Err(oath_execution::CapabilityError::NamesToFind { names }) = authorize() else {
        panic!("a name is found before it is asked about");
    };
    let rt = runtime();
    rt.block_on(process.find(&names));
    let Err(oath_execution::CapabilityError::ApprovalRequired {
        capability,
        resource_scope: ResourceScope::Network { destinations },
        ..
    }) = authorize()
    else {
        panic!("the person is asked");
    };
    assert_eq!(capability.to_string(), "network.lan");
    let asked: Vec<String> = destinations.iter().map(ToString::to_string).collect();
    lab.allow("network.lan", &asked);
    let outcome = rt
        .block_on(async {
            let authorization = authorize()?;
            process
                .exec_authorized(authorization, &request, None, &mut Unjournaled)
                .await
        })
        .unwrap();
    let out = text(&outcome.stdout);
    let found = out
        .lines()
        .find_map(|line| line.split_once("probe=").map(|(_, found)| found))
        .unwrap_or_else(|| panic!("{out}\n{}", text(&outcome.stderr)));
    (asked, serde_json::from_str(found).unwrap())
}

// A machine of the person's own network is asked for by its name and where it is, and
// is then reached there, and nothing else of that network is: no other port, no other
// machine, no address by its number that was not asked for.
#[cfg(target_os = "linux")]
#[test]
fn a_machine_of_the_persons_own_network_is_reached_where_they_were_told_it_is() {
    let lab = Lab::new();
    let port = lab.port();
    let connect =
        |host: &str, port: u16| serde_json::json!({ "op": "connect", "host": host, "port": port });
    let (asked, found) = on_their_network(
        &lab,
        &[format!("nas.local:{port}"), format!("nas:{port}")],
        &serde_json::json!([
            { "op": "get", "url": format!("http://nas.local:{port}/") },
            connect(NAS, port),
            connect("nas", port),
            connect("nas.local", port.wrapping_add(1).max(1)),
            connect("private.example.com", port),
            connect("192.168.1.99", port),
            connect("service.example.com", port),
        ]),
    );
    assert_eq!(
        asked,
        [
            format!("nas.local:{port}"),
            format!("{NAS}:{port}"),
            format!("nas:{port}")
        ]
    );
    assert_eq!(found[0]["body"], SERVED);
    assert_eq!(found[1]["status"], "200", "its address by its number");
    assert_eq!(found[2]["status"], "200", "and by a name of one word");
    for refused in &found[3..] {
        assert_eq!(refused["status"], "403", "{found:?}");
    }
    // Its sandbox's record says which it was let reach.
    let spec: String = lab
        .world
        .db
        .reader()
        .unwrap()
        .query_row("SELECT spec FROM sandboxes", [], |row| row.get(0))
        .unwrap();
    assert!(spec.contains("\"local_network\":["), "{spec}");
}

// Whoever answers for a name cannot send the process on once its person said yes: a name
// that has moved, to another machine of theirs or out onto the web, is refused.
#[cfg(target_os = "linux")]
#[test]
fn a_name_that_moves_after_the_person_said_yes_is_not_followed() {
    let lab = Lab::new();
    let port = lab.port();
    let connect = |host: &str| serde_json::json!({ "op": "connect", "host": host, "port": port });
    let (_, found) = on_their_network(
        &lab,
        &[
            format!("moved.local:{port}"),
            format!("taken.example.com:{port}"),
        ],
        &serde_json::json!([connect("moved.local"), connect("taken.example.com")]),
    );
    for refused in &found {
        assert_eq!(refused["status"], "403", "{found:?}");
    }
    assert_eq!(lab.server.connections(), 0);
    assert!(
        lab.denied()
            .iter()
            .all(|denied| denied.reason == EgressDenialReason::AddressRefused)
    );
}

// Asked for as a site on the web, a machine of the person's own network is not reached,
// and what is on the web is not asked for as theirs.
#[cfg(target_os = "linux")]
#[test]
fn neither_grant_reaches_what_the_other_is_for() {
    let lab = Lab::new();
    let port = lab.port();
    let site = format!("nas.local:{port}");
    lab.allow_network(std::slice::from_ref(&site));
    let outcome = lab.exec(
        &[
            "/usr/bin/python3",
            "-c",
            PROBE,
            &serde_json::json!([{ "op": "connect", "host": "nas.local", "port": port }])
                .to_string(),
        ],
        &[site],
        true,
    );
    assert!(
        text(&outcome.stdout).contains("403"),
        "{:?}",
        outcome.stdout
    );
    assert_eq!(lab.server.connections(), 0);

    let process = lab.process(true);
    let elevation = ProcessElevation {
        grants: vec![ProcessGrantRequest {
            capability: "network.lan".into(),
            destinations: vec![format!("{PUBLIC}:{port}")],
            paths: Vec::new(),
        }],
        env_refs: BTreeMap::new(),
    };
    let refused = process
        .authorize_exec(&lab.context(lab.operation("exec")), &elevation)
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("which network.connect reaches"),
        "{refused}"
    );
}

// ── What a worker's commands share ─────────────────────────────────────────

/// Run each script at once, each a command of its own through the process
/// capability beside it, and return what each printed.
async fn at_once(lab: &Lab, commands: Vec<(LocalProcess, String, Vec<String>)>) -> Vec<String> {
    let mut running = Vec::new();
    for (process, script, destinations) in commands {
        let context = lab.context(lab.operation("exec"));
        running.push(async move {
            let request = ExecRequest {
                argv: vec!["/usr/bin/python3".into(), "-c".into(), script],
                cwd: None,
                timeout_ms: Some(60_000),
                reads_only: false,
                elevation: network(&destinations),
                wait_seconds: None,
            };
            let authorization = process
                .authorize_exec(&context, &request.elevation)
                .unwrap();
            let outcome = process
                .exec_authorized(authorization, &request, None, &mut Unjournaled)
                .await
                .unwrap();
            let out = text(&outcome.stdout);
            assert!(outcome.succeeded(), "{out}\n{}", text(&outcome.stderr));
            // Past what this test binary prints as the sandbox's steps.
            out.rsplit_once("said=")
                .unwrap_or_else(|| panic!("{out}"))
                .1
                .trim()
                .to_owned()
        });
    }
    futures_util::future::join_all(running).await
}

/// Words every script here starts with.
const SHARED: &str = r#"
import http.server, os, socket, threading, time, urllib.request
def serve(port, seconds):
    class Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.end_headers(); self.wfile.write(b"a page")
        def log_message(self, *a): pass
    s = http.server.HTTPServer(("127.0.0.1", port), Page)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    time.sleep(seconds)
def reach(url, tries=40):
    for _ in range(tries):
        try: return urllib.request.urlopen(url, timeout=5).read().decode()
        except OSError as e: why = type(e).__name__; time.sleep(0.1)
    return "no: " + why
def raw(address, port, said):
    try:
        s = socket.create_connection((address, port), 3); s.settimeout(3)
        s.sendall(said.encode()); return s.recv(200).decode() or "closed"
    except OSError as e: return "no: " + type(e).__name__
"#;

/// What the commands of the worker `name` share, its folder in `lab`'s.
fn shared(
    rt: &tokio::runtime::Runtime,
    lab: &Lab,
    name: &str,
) -> oath_execution::sandbox::shared::Shared {
    rt.block_on(oath_execution::sandbox::shared::Shared::make(
        Path::new("/usr/bin/bwrap"),
        lab.world.dir.path().join(name),
    ))
    .unwrap()
}

// An agent's own are made when its first command runs, not before: two commands of it then meet
// on localhost and in `/tmp`, another agent's meet neither, and the folder goes with the last
// that holds it. One a stopped host left is removed by the next, and one in use is not.
#[cfg(target_os = "linux")]
#[test]
fn an_agents_commands_meet_in_a_loopback_and_a_folder_of_its_own() {
    use oath_execution::sandbox::shared::{Folder, Own};
    let lab = Lab::new();
    bubblewrap();
    let rt = runtime();
    let all = lab.world.dir.path().join("agents");
    std::fs::create_dir_all(&all).unwrap();
    let own = |name: &str| Arc::new(Own::at("/usr/bin/bwrap", all.join(name)).unwrap());
    let (one, other) = (own("one"), own("other"));
    assert!(
        !all.join("one/tmp").exists(),
        "nothing is made until it is needed"
    );
    let script = |body: &str| format!("{SHARED}\n{body}");
    let said = rt.block_on(at_once(
        &lab,
        vec![
            (
                lab.process(false).sharing_its_own(Arc::clone(&one)),
                script(
                    "open('/tmp/note', 'w').write('left'); serve(8124, 6); print('said=served')",
                ),
                Vec::new(),
            ),
            (
                lab.process(false).sharing_its_own(Arc::clone(&one)),
                script(
                    "said = reach('http://localhost:8124/'); \
                     print('said=' + said + ' ' + open('/tmp/note').read())",
                ),
                Vec::new(),
            ),
            (
                lab.process(false).sharing_its_own(Arc::clone(&other)),
                script(
                    "print('said=' + reach('http://localhost:8124/', 15) + ' ' + \
                     str(os.listdir('/tmp')))",
                ),
                Vec::new(),
            ),
        ],
    ));
    assert_eq!(said, ["served", "a page left", "no: URLError []"]);

    // A host that starts beside this one leaves what is in use, and takes what is not.
    let left = all.join("left");
    std::fs::create_dir_all(left.join("tmp/kept")).unwrap();
    std::fs::write(left.join("in-use"), "").unwrap();
    std::fs::set_permissions(&left, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    Folder::sweep(&all);
    assert!(all.join("one").exists() && all.join("other").exists());
    assert!(!left.exists(), "its host is gone");
    drop(one);
    assert!(!all.join("one").exists());
}

// A delegated worker's commands reach what one another serve on localhost, each
// in a sandbox of its own. Nobody else's do: not another worker's, not a command
// with a loopback of its own, not the host; and they reach nothing of the
// host's.
#[cfg(target_os = "linux")]
#[test]
fn a_workers_commands_reach_one_anothers_servers_and_nobody_elses_do() {
    let lab = Lab::new();
    bubblewrap();
    let rt = runtime();
    let (own, other) = (shared(&rt, &lab, "own"), shared(&rt, &lab, "other"));
    let hosts = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let hosts_port = hosts.local_addr().unwrap().port();
    let script = |body: &str| format!("{SHARED}\n{body}");
    let page = "print('said=' + reach('http://localhost:8123/', 15))";
    let said = rt.block_on(at_once(
        &lab,
        vec![
            (
                lab.process(false).sharing(own.clone()),
                script("serve(8123, 6); print('said=served')"),
                Vec::new(),
            ),
            (
                lab.process(false).sharing(own.clone()),
                script(&format!(
                    "print('said=' + reach('http://localhost:8123/') + ', the host ' + \
                     raw('127.0.0.1', {hosts_port}, 'x') + ', processes ' + \
                     str(len([p for p in os.listdir('/proc') if p.isdigit()]) < 6))"
                )),
                Vec::new(),
            ),
            (lab.process(false).sharing(other), script(page), Vec::new()),
            (lab.process(false), script(page), Vec::new()),
        ],
    ));
    assert_eq!(said[0], "served");
    assert_eq!(
        said[1], "a page, the host no: ConnectionRefusedError, processes True",
        "it reaches the other's server, and sees none of its processes"
    );
    assert_eq!(said[2], "no: URLError", "another worker's");
    assert_eq!(said[3], "no: URLError", "a command with its own loopback");
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", 8123)).is_err(),
        "nor the host"
    );
    // The record says which shared one.
    let reader = lab.world.db.reader().unwrap();
    let sharing: i64 = reader
        .query_row(
            "SELECT count(*) FROM sandboxes WHERE json_extract(spec, '$.shared_loopback')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(sharing, 3);
}

// A site granted to one of a worker's commands is that one's: another of its
// commands, on the same loopback, can find the first's proxy and is served
// nothing through it. The one it was granted to reaches both the site and what
// the others serve.
#[cfg(target_os = "linux")]
#[test]
fn a_site_granted_to_one_of_a_workers_commands_serves_no_other_of_them() {
    let lab = Lab::new();
    bubblewrap();
    let p = lab.port();
    let site = format!("service.example.com:{p}");
    lab.allow_network(std::slice::from_ref(&site));
    let rt = runtime();
    let own = shared(&rt, &lab, "own");
    let script = |body: String| format!("{SHARED}\n{body}");
    let connect = format!("CONNECT {site} HTTP/1.1\\r\\nHost: {site}\\r\\n\\r\\n");
    let said = rt.block_on(at_once(
        &lab,
        vec![
            (
                lab.process(true).sharing(own.clone()),
                script(format!(
                    "proxy = os.environ['HTTP_PROXY']\n\
                     got = reach('http://{site}/')\n\
                     beside = reach('http://localhost:8124/')\n\
                     time.sleep(3)\n\
                     print('said=' + str(got == {SERVED:?}) + ' ' + beside + ' ' + \
                     os.environ['NO_PROXY'] + ' ' + str(proxy != 'http://127.0.0.1:3128'))"
                )),
                vec![site.clone()],
            ),
            (
                lab.process(false).sharing(own.clone()),
                // Every listener on the loopback is there for it to see.
                script(format!(
                    "threading.Thread(target=serve, args=(8124, 60), daemon=True).start()\n\
                     found = None\n\
                     while not found:\n\
                     \x20   for line in open('/proc/net/tcp').read().splitlines()[1:]:\n\
                     \x20       address, port = line.split()[1].split(':')\n\
                     \x20       if port == '0C38' and line.split()[3] == '0A':\n\
                     \x20           found = '.'.join(str(b) for b in bytes.fromhex(address)[::-1])\n\
                     \x20   time.sleep(0.05)\n\
                     found = raw(found, 3128, '{connect}')\n\
                     time.sleep(3)\n\
                     print('said=' + found)"
                )),
                Vec::new(),
            ),
        ],
    ));
    assert_eq!(said[0], "True a page localhost,127.0.0.1 True");
    assert!(
        said[1] == "closed" || said[1] == "no: ConnectionResetError",
        "its proxy says nothing to another sandbox: {}",
        said[1]
    );
    assert_eq!(lab.used().iter().map(|u| u.connections).sum::<u32>(), 1);
}

// What one of a worker's commands leaves in /tmp the next finds, and a server
// listening at a socket there answers it, under Landlock's restriction on such
// sockets as without it. Nobody else's command finds either; a socket in a
// folder no worker's alone is as refused as ever.
#[cfg(target_os = "linux")]
#[test]
fn a_workers_commands_share_their_tmp_and_the_sockets_in_it() {
    use oath_execution::sandbox::landlock::{Landlock, Probe, probe};
    let mut lab = Lab::new();
    bubblewrap();
    let offered = probe() == Probe::Offered;
    if offered {
        lab.landlock = Some(Landlock::new(
            Probe::Offered,
            Some(crate::sandbox_adversarial::test_landlock_step()),
        ));
    }
    let rt = runtime();
    let (own, other) = (shared(&rt, &lab, "own"), shared(&rt, &lab, "other"));
    let script = |body: &str| format!("{SHARED}\n{body}");
    let look = script(
        "def at(path):\n\
         \x20   for _ in range(60):\n\
         \x20       try:\n\
         \x20           s = socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(path)\n\
         \x20           return s.recv(20).decode()\n\
         \x20       except OSError as e: why = type(e).__name__; time.sleep(0.05)\n\
         \x20   return 'no: ' + why\n\
         answered = at('/tmp/db.sock')\n\
         print('said=' + answered + ', ' + ' '.join(sorted(os.listdir('/tmp'))))",
    );
    let said = rt.block_on(at_once(
        &lab,
        vec![
            (
                lab.process(false).sharing(own.clone()),
                script(
                    "open('/tmp/left', 'w').write('by the first')\n\
                     s = socket.socket(socket.AF_UNIX); s.bind('/tmp/db.sock'); s.listen()\n\
                     s.settimeout(20)\n\
                     c, _ = s.accept(); c.sendall(b'a row'); time.sleep(1)\n\
                     print('said=' + open('/tmp/left').read())",
                ),
                Vec::new(),
            ),
            (
                lab.process(false).sharing(own.clone()),
                look.clone(),
                Vec::new(),
            ),
            (lab.process(false).sharing(other), look.clone(), Vec::new()),
            (lab.process(false), look, Vec::new()),
        ],
    ));
    assert_eq!(said[0], "by the first");
    assert_eq!(said[1], "a row, db.sock left");
    assert_eq!(said[2], "no: FileNotFoundError,", "another worker's");
    assert_eq!(said[3], "no: FileNotFoundError,", "a command of its own");
    // Kept as long as the worker is, for its next command.
    let next = rt.block_on(at_once(
        &lab,
        vec![(
            lab.process(false).sharing(own.clone()),
            script("print('said=' + open('/tmp/left').read())"),
            Vec::new(),
        )],
    ));
    assert_eq!(next, ["by the first"]);

    // A folder others may enter is no worker's own, whenever it became so.
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(own.tmp(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let context = lab.context(lab.operation("exec"));
    let refused = rt
        .block_on(lab.process(false).sharing(own).exec(
            &context,
            &ExecRequest {
                argv: vec!["/usr/bin/true".into()],
                cwd: None,
                timeout_ms: None,
                reads_only: false,
                elevation: network(&[]),
                wait_seconds: None,
            },
        ))
        .unwrap_err();
    assert!(
        matches!(
            refused,
            oath_execution::CapabilityError::SandboxDenied {
                reason: oath_core::sandbox::SandboxDenialReason::RestrictionUnavailable
            }
        ),
        "{refused}"
    );
}
