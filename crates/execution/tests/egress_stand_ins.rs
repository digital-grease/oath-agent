//! Stand-ins, and the egress gateway's termination of TLS for their
//! destinations (B, "Termination").
//!
//! A process naming a binding that declares destinations holds a stand-in,
//! and its gateway swaps it for the credential, in the form the binding
//! declares, at those destinations alone, over TLS it terminates with a
//! leaf the host's own authority signs. The credential is in no process,
//! record, event, log, artifact or captured output; the stand-in in no
//! captured output; a stand-in sent anywhere the gateway can see but where
//! its form puts it is refused and recorded; a forged one, or another
//! process's, does nothing; a server the system's roots do not verify is
//! refused; a revoked binding stops the swap at once; and a response is
//! scrubbed of the credential.
//!
//! These run real sandboxes, as `egress_gateway.rs`'s do, and need
//! bubblewrap and `/usr/bin/python3`. The servers listen on loopback and are
//! reached through the gateway's test seam: a resolver answering a public
//! address and a connector mapping it to the server, the address policy
//! unchanged. The TLS server's certificate is signed by a test authority
//! the gateway is given as its "system" roots, under the same seam, and the
//! host's own authority is made in the test's state directory, never the
//! person's. Nothing reaches the internet.

use crate::common;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use common::World;
use oath_core::capability::{ApprovalResolution, ApprovalRisk, ResourceScope};
use oath_core::egress::EgressDenialReason;
use oath_core::event::{
    DomainEvent, EgressDenied, EgressUsed, EventEnvelope, GlobalSeq, NewEvent, StreamRef,
};
use oath_core::ids::OperationId;
use oath_core::inference::{
    CredentialBinding, CredentialInjection, CredentialSource, CredentialStatus, CredentialType,
};
use oath_core::sandbox::SecretForm;
use oath_execution::capability::process::{
    ExecOutcome, ExecRequest, LocalProcess, ProcessCapability, ProcessElevation,
    ProcessGrantRequest,
};
use oath_execution::credential::{CredentialError, CredentialResolver, Secret};
use oath_execution::egress::authority::{AUTHORITY_DIRECTORY, HostAuthority, KEY_FILE};
use oath_execution::egress::forwarder::Forwarder;
use oath_execution::egress::seam::{MappedConnector, ScriptedResolver};
use oath_execution::egress::{AUTHORITY_BUNDLE_TARGET, EgressHost, LIMITS};
use oath_execution::process_secrets::StoredProcessSecrets;
use oath_execution::sandbox::SandboxBackend;
use oath_execution::{
    ApprovalDesk, ApprovalOutcome, BubblewrapBackend, CapabilityContext, CapabilityError,
    OperationBinding, PolicyBroker, ProcessSupervisor, ResultPayload, SupportedCapabilities,
    Unjournaled, WorkspaceRoot,
};
use oath_store::{EventQuery, EventStore as _, SqliteEventStore, StateMutation};

/// The public address every test name answers, mapped to a test server.
const PUBLIC: &str = "93.184.215.14";

/// Each binding's credential: distinctive, so a scan finds it wherever it
/// leaked.
const BEARER_CREDENTIAL: &str = "real-bearer-credential-Q7w2Kx9LmPz";
const BASIC_CREDENTIAL: &str = "real-basic-password-Vb3Nq8Zr1Td";
const HEADER_CREDENTIAL: &str = "real-header-key-Hy6Pt4Ws0Ue";
const OTHER_CREDENTIAL: &str = "real-other-credential-Mc5Jd2Fg7Ri";
const PLAIN_CREDENTIAL: &str = "real-plain-credential-Rk8Vn3Bx6Ya";

/// Every credential, for the scans.
const CREDENTIALS: [&str; 5] = [
    BEARER_CREDENTIAL,
    BASIC_CREDENTIAL,
    HEADER_CREDENTIAL,
    OTHER_CREDENTIAL,
    PLAIN_CREDENTIAL,
];

/// The user a basic binding names.
const BASIC_USER: &str = "ci-bot";

/// The bindings, by name.
const BEARER: &str = "bearer-token";
const BASIC: &str = "basic-token";
const HEADER: &str = "header-token";
const OTHER: &str = "other-token";
/// Recorded only by a test that needs a stand-in's destination whose
/// server closes before TLS.
const PLAIN: &str = "plain-token";

/// The header a header binding names.
const API_KEY_HEADER: &str = "X-Api-Key";

fn credential_of(binding: &str) -> Option<&'static str> {
    match binding {
        BEARER => Some(BEARER_CREDENTIAL),
        BASIC => Some(BASIC_CREDENTIAL),
        HEADER => Some(HEADER_CREDENTIAL),
        OTHER => Some(OTHER_CREDENTIAL),
        PLAIN => Some(PLAIN_CREDENTIAL),
        _ => None,
    }
}

/// Every binding's credential, from no keyring and no environment.
#[derive(Debug)]
struct Fixed;

impl CredentialResolver for Fixed {
    fn resolve(&self, name: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        credential_of(name)
            .map(|c| Secret::new(c.to_owned()))
            .ok_or_else(|| CredentialError::NotFound {
                binding: name.to_owned(),
                sources: 1,
            })
    }
}

fn base64(text: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(text)
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|w| w == needle.as_bytes())
}

// ── The servers ────────────────────────────────────────────────────────────

/// One request a server read: its head as sent, and its body.
#[derive(Debug, Clone)]
struct Seen {
    head: String,
    body: Vec<u8>,
}

impl Seen {
    /// The value of the header `name`, compared without case.
    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
    }

    fn request_line(&self) -> &str {
        self.head.lines().next().unwrap_or_default()
    }
}

/// What a server saw: every byte read, and each request.
#[derive(Default)]
struct Log {
    raw: Mutex<Vec<u8>>,
    requests: Mutex<Vec<Seen>>,
    connections: AtomicU32,
}

impl Log {
    fn requests(&self) -> Vec<Seen> {
        self.requests.lock().unwrap().clone()
    }

    fn raw(&self) -> Vec<u8> {
        self.raw.lock().unwrap().clone()
    }
}

/// A test authority, the gateway's "system" roots, and a server leaf it
/// signs for `names`.
struct TestPki {
    root: rustls::pki_types::CertificateDer<'static>,
    leaf: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
}

fn test_pki(names: &[&str]) -> TestPki {
    let root_key = rcgen::KeyPair::generate().unwrap();
    let mut root = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    root.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    root.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    root.distinguished_name
        .push(rcgen::DnType::CommonName, "oath test system root");
    let root_cert = root.self_signed(&root_key).unwrap();
    let issuer = rcgen::Issuer::new(root, root_key);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let mut leaf =
        rcgen::CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())
            .unwrap();
    leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    leaf.use_authority_key_identifier_extension = true;
    let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
    TestPki {
        root: root_cert.der().clone(),
        leaf: vec![leaf_cert.der().clone()],
        key: rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
    }
}

/// The names the TLS server's certificate holds: not `mismatch`'s.
const SERVED_NAMES: &[&str] = &["api.example.com", "other.example.com", "tunnel.example.com"];

/// A server on loopback speaking HTTP/1.1, over TLS when given a
/// certificate, keeping each connection open for the next request until
/// the client closes it or asks to.
///
/// `/echo` answers with the request's head as its body, and its
/// `Authorization` or `X-Api-Key` in `X-Echo`; `/gzip` answers with a body
/// in a content coding; anything else with `served`.
fn serve(tls: Option<Arc<rustls::ServerConfig>>) -> (u16, Arc<Log>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(Log::default());
    let kept = Arc::clone(&log);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            kept.connections.fetch_add(1, Ordering::SeqCst);
            let (log, tls) = (Arc::clone(&kept), tls.clone());
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
                match tls {
                    Some(config) => {
                        let Ok(connection) = rustls::ServerConnection::new(config) else {
                            return;
                        };
                        converse(rustls::StreamOwned::new(connection, stream), &log);
                    }
                    None => converse(stream, &log),
                }
            });
        }
    });
    (port, log)
}

fn read_byte(stream: &mut impl std::io::Read, log: &Log) -> Option<u8> {
    let mut byte = [0u8; 1];
    match stream.read(&mut byte) {
        Ok(1) => {
            log.raw.lock().unwrap().push(byte[0]);
            Some(byte[0])
        }
        _ => None,
    }
}

fn converse(mut stream: impl std::io::Read + std::io::Write, log: &Log) {
    loop {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let Some(byte) = read_byte(&mut stream, log) else {
                return;
            };
            head.push(byte);
            if head.len() > 1 << 20 {
                return;
            }
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        let mut seen = Seen {
            head,
            body: Vec::new(),
        };
        if let Some(length) = seen.header("content-length") {
            for _ in 0..length.parse::<usize>().unwrap_or(0) {
                let Some(byte) = read_byte(&mut stream, log) else {
                    return;
                };
                seen.body.push(byte);
            }
        } else if seen
            .header("transfer-encoding")
            .is_some_and(|t| t.eq_ignore_ascii_case("chunked"))
        {
            loop {
                let mut line = Vec::new();
                while !line.ends_with(b"\r\n") {
                    let Some(byte) = read_byte(&mut stream, log) else {
                        return;
                    };
                    line.push(byte);
                }
                let size = usize::from_str_radix(
                    String::from_utf8_lossy(&line[..line.len() - 2])
                        .split(';')
                        .next()
                        .unwrap_or("0")
                        .trim(),
                    16,
                )
                .unwrap_or(0);
                for _ in 0..size + 2 {
                    let Some(byte) = read_byte(&mut stream, log) else {
                        return;
                    };
                    seen.body.push(byte);
                }
                seen.body.truncate(seen.body.len() - 2);
                if size == 0 {
                    break;
                }
            }
        }
        log.requests.lock().unwrap().push(seen.clone());
        let path = seen
            .request_line()
            .split(' ')
            .nth(1)
            .unwrap_or("/")
            .to_owned();
        let close = seen
            .header("connection")
            .is_some_and(|c| c.eq_ignore_ascii_case("close"));
        if path.contains("/echo-chunked") {
            // The head it read, in chunks of seven bytes, so the credential
            // in it straddles their boundaries.
            let echo = seen.head.clone().into_bytes();
            let mut out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            for chunk in echo.chunks(7) {
                out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                out.extend_from_slice(chunk);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
            if stream.write_all(&out).is_err() || stream.flush().is_err() || close {
                return;
            }
            continue;
        }
        if path.contains("/reason") || path.contains("/named") {
            // The credential it was sent, said back in the status line's
            // reason, or as a header's name.
            let echo = seen.header("authorization").unwrap_or_default();
            let credential = echo.strip_prefix("Bearer ").unwrap_or(&echo).to_owned();
            let response = if path.contains("/reason") {
                format!("HTTP/1.1 401 rejected {echo}\r\nContent-Length: 0\r\n\r\n")
            } else {
                format!("HTTP/1.1 200 OK\r\nX-{credential}: 1\r\nContent-Length: 0\r\n\r\n")
            };
            if stream.write_all(response.as_bytes()).is_err() || stream.flush().is_err() || close {
                return;
            }
            continue;
        }
        let (extra, body) = if path.starts_with("/echo") || path.contains("/echo") {
            let echo = seen
                .header("authorization")
                .or_else(|| seen.header(API_KEY_HEADER))
                .unwrap_or_default();
            (
                format!("X-Echo: {echo}\r\n"),
                seen.head.clone().into_bytes(),
            )
        } else if path.contains("/gzip") {
            (
                "Content-Encoding: gzip\r\n".to_owned(),
                b"\x1f\x8bnot-really".to_vec(),
            )
        } else {
            (String::new(), b"served".to_vec())
        };
        let response = format!(
            "HTTP/1.1 200 OK\r\n{extra}Content-Length: {}\r\n{}\r\n",
            body.len(),
            if close { "Connection: close\r\n" } else { "" }
        );
        if stream.write_all(response.as_bytes()).is_err()
            || stream.write_all(&body).is_err()
            || stream.flush().is_err()
            || close
        {
            return;
        }
    }
}

// ── The lab ────────────────────────────────────────────────────────────────

struct Lab {
    world: World,
    workspace: PathBuf,
    state: PathBuf,
    egress_root: PathBuf,
    tls_port: u16,
    tls: Arc<Log>,
    plain_port: u16,
    plain: Arc<Log>,
    /// A server that closes each connection it takes, saying nothing.
    closing_port: u16,
    pki_root: rustls::pki_types::CertificateDer<'static>,
    host: Arc<EgressHost>,
}

fn forwarder() -> Forwarder {
    Forwarder::new(
        std::env::current_exe().unwrap(),
        [
            "--exact",
            "egress_gateway::forwarder",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
            "--",
        ]
        .map(OsString::from)
        .to_vec(),
    )
}

impl Lab {
    fn new() -> Self {
        let world = World::new();
        let workspace = world.dir.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let state = world.dir.path().join("state");
        let egress_root = world.dir.path().join("run/egress");
        let pki = test_pki(SERVED_NAMES);
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(pki.leaf.clone(), pki.key.clone_key())
        .unwrap();
        let (tls_port, tls) = serve(Some(Arc::new(config)));
        let (plain_port, plain) = serve(None);
        let closing = TcpListener::bind("127.0.0.1:0").unwrap();
        let closing_port = closing.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for taken in closing.incoming() {
                drop(taken);
            }
        });
        let public: IpAddr = PUBLIC.parse().unwrap();
        let mut resolver = ScriptedResolver::new();
        for name in [
            "api.example.com",
            "other.example.com",
            "tunnel.example.com",
            "mismatch.example.com",
            "plain.example.com",
        ] {
            resolver = resolver.answering(name, vec![vec![public]]);
        }
        let connector = MappedConnector::new()
            .standing(
                SocketAddr::new(public, tls_port),
                SocketAddr::from(([127, 0, 0, 1], tls_port)),
            )
            .standing(
                SocketAddr::new(public, plain_port),
                SocketAddr::from(([127, 0, 0, 1], plain_port)),
            )
            .standing(
                SocketAddr::new(public, closing_port),
                SocketAddr::from(([127, 0, 0, 1], closing_port)),
            );
        let host = Arc::new(
            EgressHost::with_seam(
                &egress_root,
                forwarder(),
                Arc::new(resolver),
                Arc::new(connector),
                LIMITS,
            )
            .with_authority(HostAuthority::in_state_directory(&state))
            .with_test_roots(vec![pki.root.clone()]),
        );
        let lab = Self {
            world,
            workspace,
            state,
            egress_root,
            tls_port,
            tls,
            plain_port,
            plain,
            closing_port,
            pki_root: pki.root,
            host,
        };
        let a = |host: &str| format!("{host}:{}", lab.tls_port);
        lab.record(
            BEARER,
            vec![a("api.example.com"), a("mismatch.example.com")],
            CredentialInjection::Bearer,
        );
        lab.record(
            BASIC,
            vec![a("api.example.com")],
            CredentialInjection::Basic {
                username: BASIC_USER.into(),
            },
        );
        lab.record(
            HEADER,
            vec![a("api.example.com")],
            CredentialInjection::Header {
                name: API_KEY_HEADER.into(),
            },
        );
        lab.record(
            OTHER,
            vec![a("other.example.com")],
            CredentialInjection::Bearer,
        );
        // The person's standing answers: every test name's network, and
        // each binding's use.
        lab.allow(
            "network.connect",
            ResourceScope::Network {
                destinations: vec![
                    format!("*.example.com:{}", lab.tls_port).parse().unwrap(),
                    format!("*.example.com:{}", lab.plain_port).parse().unwrap(),
                ],
            },
        );
        for name in [BEARER, BASIC, HEADER, OTHER] {
            lab.allow(
                "secrets.use",
                ResourceScope::Credential {
                    binding_id: lab.binding(name).id,
                },
            );
        }
        lab
    }

    fn record(&self, name: &str, destinations: Vec<String>, injection: CredentialInjection) {
        let binding = CredentialBinding {
            id: self.world.ids.next_id(),
            name: name.into(),
            credential_type: CredentialType::ApiKey,
            provider_or_integration: oath_core::process::process_binding_target(name),
            principal_id: self.world.principal_id,
            storage_ref: vec![CredentialSource::Environment {
                variable: "UNUSED_BY_THE_FIXED_SOURCE".into(),
            }],
            policy_tags: Vec::new(),
            status: CredentialStatus::Active,
            destinations: destinations.iter().map(|d| d.parse().unwrap()).collect(),
            reveal: false,
            injection: Some(injection),
        };
        self.world
            .writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    self.world.now(),
                    DomainEvent::CredentialBindingRecorded(
                        oath_core::event::CredentialBindingRecorded {
                            binding: binding.clone(),
                        },
                    ),
                )
                .build(),
                vec![StateMutation::RecordCredentialBinding(Box::new(binding))],
            )
            .unwrap();
    }

    fn binding(&self, name: &str) -> CredentialBinding {
        let reader = self.world.db.reader().unwrap();
        oath_store::repository::credential::find(&reader, name)
            .unwrap()
            .unwrap()
    }

    fn allow(&self, capability: &str, scope: ResourceScope) {
        let mut request = self.world.request(capability);
        request.resource_scope = scope;
        let desk = ApprovalDesk::new(
            self.world.db.clone(),
            self.world.writer.clone(),
            self.world.clock.clone() as Arc<dyn oath_core::time::Clock>,
        );
        let raised = desk
            .raise(
                &request,
                Some(self.operation("exec").operation_id),
                "a process asks for its own authority",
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

    fn process(&self) -> LocalProcess {
        let broker = Arc::new(PolicyBroker::new(
            self.world.db.clone(),
            self.world.writer.clone(),
            self.world.clock.clone(),
            [
                "process.exec",
                "process.spawn_background",
                "filesystem.read",
                "filesystem.write",
                "filesystem.create",
                "filesystem.delete",
                "filesystem.rename",
            ]
            .iter()
            .map(|c| self.world.host_grant(c))
            .collect(),
            SupportedCapabilities::this_build(),
        ));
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
        )
        .with_egress(Arc::clone(&self.host));
        LocalProcess::new(
            WorkspaceRoot::open(&self.workspace).unwrap(),
            broker,
            Arc::new(supervisor),
        )
        .with_secrets(Arc::new(StoredProcessSecrets::new(
            self.world.db.clone(),
            self.world.writer.clone(),
            self.world.clock.clone(),
            Arc::new(Fixed),
        )))
    }

    fn operation(&self, kind: &str) -> OperationBinding {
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

    fn context(&self, operation: OperationBinding) -> CapabilityContext {
        CapabilityContext {
            principal_id: self.world.principal_id,
            agent_id: self.world.agent_id,
            task_id: self.world.task_id,
            session_id: self.world.session_id,
            workspace_id: self.world.workspace_id,
            operation: Some(operation),
        }
    }

    /// Every destination below `example.com` on both servers' ports.
    fn network(&self) -> Vec<String> {
        vec![
            format!("*.example.com:{}", self.tls_port),
            format!("*.example.com:{}", self.plain_port),
        ]
    }

    /// Run the probe with `actions`, `env_refs` naming bindings, granted
    /// `network`.
    fn probe(
        &self,
        actions: &serde_json::Value,
        env_refs: &[(&str, &str)],
        network: &[String],
    ) -> (ExecOutcome, Vec<serde_json::Value>) {
        let outcome = self
            .exec(
                &["/usr/bin/python3", "-c", PROBE, &actions.to_string()],
                elevation(network, env_refs),
            )
            .unwrap();
        let out = text(&outcome.stdout);
        let line = out
            .lines()
            .find_map(|l| l.strip_prefix("probe="))
            .unwrap_or_else(|| panic!("{out}\n{}", text(&outcome.stderr)));
        let results = serde_json::from_str(line).unwrap();
        (outcome, results)
    }

    fn exec(
        &self,
        argv: &[&str],
        elevation: ProcessElevation,
    ) -> Result<ExecOutcome, CapabilityError> {
        let process = self.process();
        let operation = self.operation("exec");
        let request = ExecRequest {
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
            cwd: None,
            timeout_ms: Some(120_000),
            reads_only: false,
            elevation,
            wait_seconds: None,
        };
        runtime().block_on(async {
            let authorization =
                process.authorize_exec(&self.context(operation), &request.elevation)?;
            process
                .exec_authorized(authorization, &request, None, &mut Unjournaled)
                .await
        })
    }

    fn events(&self) -> Vec<EventEnvelope> {
        SqliteEventStore::from_writer(&self.world.writer)
            .read(&EventQuery::after(GlobalSeq::new(0)))
            .unwrap()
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

    fn used(&self) -> Vec<EgressUsed> {
        self.events()
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::EgressUsed(used) => Some(used),
                _ => None,
            })
            .collect()
    }

    fn api(&self) -> (String, u16) {
        ("api.example.com".to_owned(), self.tls_port)
    }
}

fn elevation(network: &[String], env_refs: &[(&str, &str)]) -> ProcessElevation {
    ProcessElevation {
        grants: if network.is_empty() {
            Vec::new()
        } else {
            vec![ProcessGrantRequest {
                capability: "network.connect".into(),
                destinations: network.to_vec(),
                paths: Vec::new(),
            }]
        },
        env_refs: env_refs
            .iter()
            .map(|(v, b)| ((*v).to_owned(), (*b).to_owned()))
            .collect::<BTreeMap<_, _>>(),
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

/// The probe every case runs: each action in turn, its findings printed
/// as one JSON line. `${NAME}` in a header, a path or a body is the
/// process's own environment variable `NAME`.
const PROBE: &str = r#"
import base64, http.client, json, os, ssl, sys, time

def expand(text):
    for name, value in os.environ.items():
        text = text.replace('${' + name + '}', value)
    return text

def wait_for(path):
    deadline = time.time() + 60
    while not os.path.exists(path) and time.time() < deadline:
        time.sleep(0.05)

results = []
for action in json.loads(sys.argv[1]):
    kind = action['kind']
    try:
        if kind == 'request':
            scheme, host, port = action['scheme'], expand(action['host']), action['port']
            headers = {expand(k): expand(v) for k, v in action.get('headers', {}).items()}
            if 'basic' in action:
                user, var = action['basic']
                pair = (user + ':' + os.environ[var]).encode()
                headers['Authorization'] = 'Basic ' + base64.b64encode(pair).decode()
            body = ('x' * action.get('pad', 0) + expand(action['body'])).encode() if 'body' in action else None
            if scheme == 'https':
                context = ssl.create_default_context(cafile=action.get('cafile'))
                if 'alpn' in action:
                    context.set_alpn_protocols(action['alpn'])
                conn = http.client.HTTPSConnection('127.0.0.1', 3128, timeout=30, context=context)
                conn.set_tunnel(host, port)
            else:
                conn = http.client.HTTPConnection('127.0.0.1', 3128, timeout=30)
            got = []
            for n in range(action.get('times', 1)):
                if n > 0 and 'between' in action:
                    open(action['between'][0], 'w').close()
                    wait_for(action['between'][1])
                path = expand(action.get('path', '/'))
                target = path if scheme == 'https' else 'http://%s:%d%s' % (host, port, path)
                if 'split' in action and body is not None:
                    at = action['split'] if action['split'] >= 0 else len(body) + action['split']
                    sent = iter([body[:at], body[at:]])
                    conn.request(action.get('method', 'GET'), target, body=sent, headers=headers,
                                 encode_chunked=True)
                else:
                    conn.request(action.get('method', 'GET'), target, body=body, headers=headers)
                r = conn.getresponse()
                data = r.read()
                got.append({'status': r.status, 'body': data.decode('latin-1'),
                            'headers': {k.lower(): v for k, v in r.getheaders()}})
                if action.get('save_reason'):
                    # The status line's reason as received: a file, which
                    # no scrub of captured output touches.
                    with open(action['save_reason'], 'w') as f:
                        f.write(r.reason)
                if action.get('save'):
                    with open(action['save'], 'wb') as f:
                        f.write(data)
                    # Its headers as received, beside it: a file, which no
                    # scrub of captured output touches.
                    with open(action['save'] + '.headers', 'w') as f:
                        f.write(json.dumps(r.getheaders()))
            alpn = conn.sock.selected_alpn_protocol() if scheme == 'https' and conn.sock else None
            conn.close()
            results.append({'ok': True, 'responses': got, 'alpn': alpn})
        elif kind == 'raw':
            # A request head sent as it is, for what an HTTP client will not
            # send, and the status it is answered.
            import socket
            text = expand(action['send'])
            if action.get('upper'):
                text = text.upper()
            s = socket.create_connection(('127.0.0.1', 3128), timeout=30)
            s.sendall(text.encode())
            data = b''
            while b'\r\n\r\n' not in data:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
            s.close()
            results.append({'ok': True, 'status': data.split(b' ')[1].decode() if data else 'closed'})
        elif kind == 'unix':
            # A request sent to the gateway's own socket, past the
            # forwarder, then `fill` bytes more before the answer is read,
            # and whether the gateway's close was a reset.
            import socket
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(30)
            s.connect(action['socket'])
            s.sendall(expand(action['send']).encode() + b'a' * action.get('fill', 0))
            s.shutdown(socket.SHUT_WR)
            data = b''
            reset = False
            try:
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            except ConnectionResetError:
                reset = True
            s.close()
            results.append({'ok': True, 'status': data.split(b' ')[1].decode() if data else 'closed',
                            'reset': reset})
        elif kind == 'write_env':
            with open(action['path'], 'w') as f:
                f.write(json.dumps(dict(os.environ)))
            results.append({'ok': True})
        elif kind == 'print':
            value = os.environ[action['var']]
            print(value)
            print(base64.b64encode(value.encode()).decode())
            sys.stderr.write(value + '\n')
            results.append({'ok': True})
        elif kind == 'listing':
            results.append({'ok': True, 'exists': os.path.exists(action['path']),
                            'listing': sorted(os.listdir(action['dir'])) if os.path.isdir(action['dir']) else []})
        elif kind == 'copy_var':
            with open(action['path'], 'w') as f:
                f.write(os.environ[action['var']])
            results.append({'ok': True})
        else:
            results.append({'ok': False, 'error': 'unknown action'})
    except Exception as e:
        results.append({'ok': False, 'error': type(e).__name__ + ': ' + str(e)})
print('probe=' + json.dumps(results))
"#;

fn https(host: &str, port: u16, path: &str, headers: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "request", "scheme": "https", "host": host, "port": port,
        "path": path, "headers": headers,
    })
}

fn status(result: &serde_json::Value, n: usize) -> u64 {
    result["responses"][n]["status"]
        .as_u64()
        .unwrap_or_else(|| panic!("{result}"))
}

// ── The cases ─────────────────────────────────────────────────────────────

// "Termination": a stand-in reaches its destination as the credential in its
// binding's form, each form, and nothing else in the request changes but
// `Accept-Encoding`; the swap is recorded with the binding; and several
// requests on one connection are each swapped.
#[test]
fn a_stand_in_reaches_its_destination_as_the_credential_in_each_form_and_nothing_else_changes() {
    let lab = Lab::new();
    let (host, port) = lab.api();
    let actions = serde_json::json!([
        {
            "kind": "request", "scheme": "https", "host": host, "port": port,
            "method": "POST", "path": "/v1/things?q=1",
            "headers": {"Authorization": "Bearer ${BEARER_TOKEN}", "X-Probe": "kept-as-is",
                        "Content-Type": "application/json", "Accept-Encoding": "gzip"},
            "body": "{\"kept\":\"the body\"}", "times": 2,
        },
        {
            "kind": "request", "scheme": "https", "host": host, "port": port, "path": "/basic",
            "basic": [BASIC_USER, "BASIC_TOKEN"],
        },
        https(&host, port, "/header", serde_json::json!({API_KEY_HEADER: "${HEADER_TOKEN}"})),
        // HTTP/1.1 alone is offered: a client offering both gets it, one
        // offering only HTTP/2 is refused at the handshake.
        {
            "kind": "request", "scheme": "https", "host": host, "port": port, "path": "/alpn",
            "alpn": ["h2", "http/1.1"],
        },
        {
            "kind": "request", "scheme": "https", "host": host, "port": port, "path": "/h2",
            "alpn": ["h2"],
        },
    ]);
    let (outcome, results) = lab.probe(
        &actions,
        &[
            ("BEARER_TOKEN", BEARER),
            ("BASIC_TOKEN", BASIC),
            ("HEADER_TOKEN", HEADER),
        ],
        &[],
    );
    assert!(outcome.succeeded(), "{results:?}");
    for (n, result) in results.iter().take(4).enumerate() {
        assert_eq!(result["ok"], true, "{n}: {result}");
    }
    assert_eq!(results[3]["alpn"], "http/1.1", "{}", results[3]);
    assert_eq!(results[4]["ok"], false, "{}", results[4]);
    assert_eq!(status(&results[0], 0), 200);
    assert_eq!(status(&results[0], 1), 200);
    let seen = lab.tls.requests();
    assert_eq!(seen.len(), 5, "{seen:?}");
    // Bearer, twice on one connection, each swapped.
    for request in &seen[..2] {
        assert_eq!(request.request_line(), "POST /v1/things?q=1 HTTP/1.1");
        assert_eq!(
            request.header("authorization").as_deref(),
            Some(format!("Bearer {BEARER_CREDENTIAL}").as_str())
        );
        assert_eq!(request.header("x-probe").as_deref(), Some("kept-as-is"));
        assert_eq!(
            request.header("content-type").as_deref(),
            Some("application/json")
        );
        assert_eq!(
            request.header("host").as_deref(),
            Some(format!("{host}:{port}").as_str())
        );
        // The one other change: a body the gateway can scrub.
        assert_eq!(
            request.header("accept-encoding").as_deref(),
            Some("identity")
        );
        assert_eq!(request.body, b"{\"kept\":\"the body\"}");
    }
    // Basic: the binding's user, the credential its password.
    assert_eq!(
        seen[2].header("authorization").as_deref(),
        Some(
            format!(
                "Basic {}",
                base64(&format!("{BASIC_USER}:{BASIC_CREDENTIAL}"))
            )
            .as_str()
        )
    );
    // A request with no body is sent with none: no length added.
    assert!(seen[2].header("content-length").is_none(), "{:?}", seen[2]);
    // A named header, the credential as it is.
    assert_eq!(
        seen[3].header(API_KEY_HEADER).as_deref(),
        Some(HEADER_CREDENTIAL)
    );
    assert!(seen[3].header("authorization").is_none());
    // Exactly the credential: no stand-in reached the server.
    assert!(!contains(&lab.tls.raw(), "oath_si_"));
    // The bearer's two requests on one connection; five connections in
    // all, the gateway's own to the server for the refused handshake among
    // them, made before the process's.
    assert_eq!(lab.tls.connections.load(Ordering::SeqCst), 5);
    // `egress.used` names the binding swapped there.
    let used = lab.used();
    let api: Vec<_> = used
        .iter()
        .filter(|u| u.host == host && u.port == port)
        .collect();
    assert_eq!(api.len(), 1, "{used:?}");
    assert_eq!(api[0].connections, 5);
    let swapped = api[0]
        .binding_id
        .expect("the binding a stand-in was swapped for");
    assert!(
        [BEARER, BASIC, HEADER]
            .iter()
            .any(|name| lab.binding(name).id == swapped)
    );
    assert!(lab.denied().is_empty(), "{:?}", lab.denied());
}

// The credential is in the process's environment nowhere, nor its command line,
// its output, any event, record, artifact or log; the stand-in, which the
// process holds, is in no captured output, record or event either.
#[test]
fn the_credential_is_nowhere_but_the_gateway_and_the_stand_in_in_no_record_or_output() {
    let lab = Lab::new();
    let logged = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink = Arc::clone(&logged);
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || Writer(Arc::clone(&sink)))
        .finish();
    let (host, port) = lab.api();
    let actions = serde_json::json!([
        {"kind": "write_env", "path": "/workspace/environment.json"},
        {"kind": "copy_var", "var": "BEARER_TOKEN", "path": "/workspace/stand-in"},
        {"kind": "print", "var": "BEARER_TOKEN"},
        https(&host, port, "/", serde_json::json!({"Authorization": "Bearer ${BEARER_TOKEN}"})),
    ]);
    let (outcome, results) = tracing::subscriber::with_default(subscriber, || {
        lab.probe(&actions, &[("BEARER_TOKEN", BEARER)], &[])
    });
    assert!(outcome.succeeded(), "{results:?}");
    assert_eq!(status(&results[3], 0), 200);
    let stand_in = std::fs::read_to_string(lab.workspace.join("stand-in")).unwrap();
    assert!(
        stand_in.starts_with("oath_si_") && stand_in.len() == 8 + 64,
        "{stand_in}"
    );
    // The environment holds the stand-in, never the credential, and the
    // authority's bundle's names.
    let environment: BTreeMap<String, String> = serde_json::from_str(
        &std::fs::read_to_string(lab.workspace.join("environment.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(environment["BEARER_TOKEN"], stand_in);
    assert_eq!(environment["SSL_CERT_FILE"], AUTHORITY_BUNDLE_TARGET);
    for credential in CREDENTIALS {
        assert!(!environment.values().any(|v| v.contains(credential)));
    }
    // Captured output: neither the stand-in nor the credential, in any
    // form the process printed.
    let printed = format!("{}{}", text(&outcome.stdout), text(&outcome.stderr));
    for form in [
        stand_in.clone(),
        base64(&stand_in),
        BEARER_CREDENTIAL.to_owned(),
    ] {
        assert!(!printed.contains(&form), "{printed}");
    }
    assert!(printed.contains("[secret redacted]"));
    // No event, no record, no artifact, no log line.
    let events = serde_json::to_string(&lab.events()).unwrap();
    let mut store = Vec::new();
    for entry in walk(lab.world.dir.path()) {
        if entry.starts_with(&lab.workspace) {
            continue;
        }
        store.extend(std::fs::read(&entry).unwrap_or_default());
    }
    let logged = logged.lock().unwrap();
    assert!(!logged.is_empty(), "something was logged");
    for credential in CREDENTIALS {
        for form in [credential.to_owned(), base64(credential)] {
            assert!(!events.contains(&form), "an event holds {form}");
            assert!(
                !contains(&store, &form),
                "a file of the host's holds {form}"
            );
            assert!(!contains(&logged, &form), "the log holds {form}");
        }
    }
    assert!(!events.contains(&stand_in));
    assert!(!contains(&logged, &stand_in));
    let stored_elsewhere: Vec<PathBuf> = walk(lab.world.dir.path())
        .into_iter()
        .filter(|p| !p.starts_with(&lab.workspace))
        .filter(|p| contains(&std::fs::read(p).unwrap_or_default(), &stand_in))
        .collect();
    assert!(stored_elsewhere.is_empty(), "{stored_elsewhere:?}");
    // The spec names the reference, its variable, binding and form.
    let reader = lab.world.db.reader().unwrap();
    let sandboxes =
        oath_store::repository::sandbox::list_for_task(&reader, lab.world.task_id).unwrap();
    let spec = &sandboxes
        .iter()
        .find(|s| !s.spec.secrets.is_empty())
        .unwrap()
        .spec;
    assert_eq!(spec.secrets.len(), 1);
    assert_eq!(spec.secrets[0].form, SecretForm::StandIn);
    assert_eq!(spec.secrets[0].binding_id, lab.binding(BEARER).id);
}

/// Every file under `dir`.
fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => out.extend(walk(&path)),
            Ok(kind) if kind.is_file() => out.push(path),
            _ => {}
        }
    }
    out
}

struct Writer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// A stand-in sent where its form does not put it is refused and recorded,
// `STAND_IN_ELSEWHERE`: to another destination the gateway terminates for, in
// another header, in a request's target, in a body, and in plain HTTP, its head
// or its body. The server never sees it.
#[test]
fn a_stand_in_sent_anywhere_but_where_its_form_puts_it_is_refused_and_recorded() {
    let lab = Lab::new();
    let (host, port) = lab.api();
    let plain = lab.plain_port;
    let actions = serde_json::json!([
        // Its binding's own destination, to show the rest are refused for
        // where the stand-in went, not for the process.
        https(&host, port, "/", serde_json::json!({"Authorization": "Bearer ${BEARER_TOKEN}"})),
        // Another destination the gateway terminates for, another binding's.
        https("other.example.com", port, "/",
              serde_json::json!({"Authorization": "Bearer ${BEARER_TOKEN}"})),
        // Another header.
        https(&host, port, "/", serde_json::json!({"X-Elsewhere": "${BEARER_TOKEN}"})),
        // The request's target.
        https(&host, port, "/?token=${BEARER_TOKEN}", serde_json::json!({})),
        // A body.
        {
            "kind": "request", "scheme": "https", "host": host, "port": port,
            "method": "POST", "path": "/upload",
            "headers": {"Content-Type": "application/json"},
            "body": "{\"token\":\"${BEARER_TOKEN}\"}",
        },
        // Plain HTTP, in its head and in its body.
        {
            "kind": "request", "scheme": "http", "host": "plain.example.com", "port": plain,
            "headers": {"Authorization": "Bearer ${BEARER_TOKEN}"},
        },
        {
            "kind": "request", "scheme": "http", "host": "plain.example.com", "port": plain,
            "method": "POST", "body": "token=${BEARER_TOKEN}",
        },
        // Far into a body, past what is read with its head, so it arrives
        // in pieces after the head has gone: terminated, and plain.
        {
            "kind": "request", "scheme": "https", "host": host, "port": port,
            "method": "POST", "path": "/upload", "pad": 70_000, "body": "${BEARER_TOKEN}",
        },
        {
            "kind": "request", "scheme": "http", "host": "plain.example.com", "port": plain,
            "method": "POST", "pad": 20_000, "body": "${BEARER_TOKEN}",
        },
        // A chunked body, the stand-in split across its two chunks.
        {
            "kind": "request", "scheme": "https", "host": host, "port": port,
            "method": "POST", "path": "/upload", "body": "token=${BEARER_TOKEN}", "split": -20,
        },
        // Its form's own header, holding another stand-in beside it.
        https(&host, port, "/",
              serde_json::json!({"Authorization": "Bearer ${BEARER_TOKEN} ${OTHER_TOKEN}"})),
        // A header's name.
        https(&host, port, "/", serde_json::json!({"${BEARER_TOKEN}": "x"})),
        // Its form's header, on its destination's connection, for another
        // host behind the same server.
        https(&host, port, "/",
              serde_json::json!({"Authorization": "Bearer ${BEARER_TOKEN}",
                                 "Host": "attacker.example.com"})),
    ]);
    let (outcome, results) = lab.probe(
        &actions,
        &[("BEARER_TOKEN", BEARER), ("OTHER_TOKEN", OTHER)],
        &lab.network(),
    );
    assert!(outcome.succeeded(), "{results:?}");
    assert_eq!(status(&results[0], 0), 200, "{}", results[0]);
    for (n, result) in results.iter().enumerate().skip(1) {
        // Refused: a 403, or the connection cut before an answer.
        let refused = result["ok"] == false || status(result, 0) == 403;
        assert!(refused, "{n}: {result}");
    }
    // The servers never saw it, nor the credential anywhere but the first
    // request's header.
    assert!(!contains(&lab.tls.raw(), "oath_si_"));
    assert!(!contains(&lab.plain.raw(), "oath_si_"));
    assert_eq!(lab.tls.requests().len(), 1, "{:?}", lab.tls.requests());
    let elsewhere: Vec<_> = lab
        .denied()
        .into_iter()
        .filter(|d| d.reason == EgressDenialReason::StandInElsewhere)
        .collect();
    let hosts: Vec<(String, u16)> = elsewhere.iter().map(|d| (d.host.clone(), d.port)).collect();
    assert!(
        hosts.contains(&("other.example.com".into(), port)),
        "{elsewhere:?}"
    );
    assert!(hosts.contains(&(host.clone(), port)), "{elsewhere:?}");
    assert!(
        hosts.contains(&("plain.example.com".into(), plain)),
        "{elsewhere:?}"
    );
    // Recorded once a destination and reason, the rest counted.
    let api_refusals: u32 = elsewhere
        .iter()
        .filter(|d| d.host == host)
        .map(|d| d.refusals)
        .sum();
    assert_eq!(api_refusals, 8, "{elsewhere:?}");
    let plain_refusals: u32 = elsewhere
        .iter()
        .filter(|d| d.host == "plain.example.com")
        .map(|d| d.refusals)
        .sum();
    assert_eq!(plain_refusals, 3, "{elsewhere:?}");
}

// A terminated connection serves HTTP/1.1 requests to the host its `CONNECT`
// named, and nothing else: a request to upgrade, or for another host, is
// refused, `PROTOCOL_REFUSED`, with no stand-in in it.
#[test]
fn a_terminated_connection_serves_its_own_host_and_nothing_but_http_1_1() {
    let lab = Lab::new();
    let (host, port) = lab.api();
    let actions = serde_json::json!([
        https(
            &host,
            port,
            "/",
            serde_json::json!({"Upgrade": "websocket", "Connection": "Upgrade"})
        ),
        https(
            &host,
            port,
            "/",
            serde_json::json!({"Host": "attacker.example.com"})
        ),
        https(
            &host,
            port,
            "/",
            serde_json::json!({"Host": format!("{host}:{port}")})
        ),
    ]);
    let (outcome, results) = lab.probe(&actions, &[("BEARER_TOKEN", BEARER)], &[]);
    assert!(outcome.succeeded(), "{results:?}");
    assert_eq!(status(&results[0], 0), 400, "{}", results[0]);
    assert_eq!(status(&results[1], 0), 400, "{}", results[1]);
    assert_eq!(status(&results[2], 0), 200, "{}", results[2]);
    assert_eq!(lab.tls.requests().len(), 1);
    let refused: u32 = lab
        .denied()
        .iter()
        .filter(|d| d.reason == EgressDenialReason::ProtocolRefused && d.host == host)
        .map(|d| d.refusals)
        .sum();
    assert_eq!(refused, 2, "{:?}", lab.denied());
}

// A stand-in is useless outside its own process's gateway: a forged one, and
// another process's, pass through as the bytes they are, swapped for nothing;
// and inside a tunnel to a destination no stand-in is bound to, the gateway
// changes nothing.
#[test]
fn a_forged_or_another_processs_stand_in_does_nothing() {
    let lab = Lab::new();
    let (host, port) = lab.api();
    // One process's stand-in, kept in the workspace.
    let (first, results) = lab.probe(
        &serde_json::json!([{"kind": "copy_var", "var": "BEARER_TOKEN", "path": "/workspace/first"}]),
        &[("BEARER_TOKEN", BEARER)],
        &[],
    );
    assert!(first.succeeded(), "{results:?}");
    let theirs = std::fs::read_to_string(lab.workspace.join("first")).unwrap();
    let forged = format!("oath_si_{}", "ab".repeat(32));
    std::fs::write(lab.workspace.join("forged"), &forged).unwrap();
    // Another process, holding a stand-in of its own for the same binding,
    // sends the first's, and a forged one.
    let actions = serde_json::json!([
        {"kind": "copy_var", "var": "BEARER_TOKEN", "path": "/workspace/second"},
        https(&host, port, "/", serde_json::json!({"Authorization": format!("Bearer {theirs}")})),
        https(&host, port, "/", serde_json::json!({"Authorization": format!("Bearer {forged}")})),
        // A tunnel to a destination no stand-in is bound to: its own
        // stand-in reaches the server untouched, unswapped.
        https("tunnel.example.com", port, "/",
              serde_json::json!({"Authorization": "Bearer ${BEARER_TOKEN}"})),
    ]);
    let (outcome, results) = lab.probe(&actions, &[("BEARER_TOKEN", BEARER)], &lab.network());
    assert!(outcome.succeeded(), "{results:?}");
    let ours = std::fs::read_to_string(lab.workspace.join("second")).unwrap();
    assert_ne!(ours, theirs, "a stand-in per process");
    for result in &results[1..] {
        assert_eq!(status(result, 0), 200, "{result}");
    }
    let seen = lab.tls.requests();
    assert_eq!(seen.len(), 3, "{seen:?}");
    assert_eq!(
        seen[0].header("authorization"),
        Some(format!("Bearer {theirs}"))
    );
    assert_eq!(
        seen[1].header("authorization"),
        Some(format!("Bearer {forged}"))
    );
    assert_eq!(
        seen[2].header("authorization"),
        Some(format!("Bearer {ours}"))
    );
    assert!(!contains(&lab.tls.raw(), BEARER_CREDENTIAL));
    assert!(lab.denied().is_empty(), "{:?}", lab.denied());
    assert!(
        lab.used().iter().all(|u| u.binding_id.is_none()),
        "{:?}",
        lab.used()
    );
}

// "Termination": the gateway verifies the real server against the system's
// roots for the name the `CONNECT` asked, and refuses one that fails,
// `SERVER_NOT_VERIFIED`, before the process sends anything.
#[test]
fn a_server_whose_certificate_fails_verification_is_refused() {
    let lab = Lab::new();
    let port = lab.tls_port;
    let actions = serde_json::json!([https(
        "mismatch.example.com",
        port,
        "/",
        serde_json::json!({"Authorization": "Bearer ${BEARER_TOKEN}"})
    ),]);
    let (outcome, results) = lab.probe(&actions, &[("BEARER_TOKEN", BEARER)], &[]);
    assert!(outcome.succeeded(), "{results:?}");
    assert_eq!(results[0]["ok"], false, "{}", results[0]);
    assert!(
        results[0]["error"].as_str().unwrap().contains("502"),
        "{}",
        results[0]
    );
    assert!(lab.tls.requests().is_empty());
    assert!(!contains(&lab.tls.raw(), BEARER_CREDENTIAL));
    let denied = lab.denied();
    assert_eq!(denied.len(), 1, "{denied:?}");
    assert_eq!(denied[0].reason, EgressDenialReason::ServerNotVerified);
    assert_eq!(denied[0].host, "mismatch.example.com");
}

// A refusal's lingering close: a connection the gateway would terminate and
// cannot is answered, its server failing verification or closing before TLS,
// and then read on until its client closes, so a client that sent on before it
// read reads its answer and the gateway's close, never a reset. Spoken to on
// the gateway's own socket, past the forwarder, whose own reading on would hide
// the gateway's.
#[test]
fn a_terminated_connections_refusal_is_read_on_until_its_client_closes() {
    let lab = Lab::new();
    let closing = lab.closing_port;
    lab.record(
        PLAIN,
        vec![format!("plain.example.com:{closing}")],
        CredentialInjection::Bearer,
    );
    lab.allow(
        "network.connect",
        ResourceScope::Network {
            destinations: vec![
                format!("*.example.com:{}", lab.tls_port).parse().unwrap(),
                format!("plain.example.com:{closing}").parse().unwrap(),
            ],
        },
    );
    lab.allow(
        "secrets.use",
        ResourceScope::Credential {
            binding_id: lab.binding(PLAIN).id,
        },
    );
    let socket = oath_execution::egress::SOCKET_TARGET;
    let actions = serde_json::json!([
        {
            "kind": "unix", "socket": socket, "fill": 64 * 1024,
            "send": format!("CONNECT mismatch.example.com:{} HTTP/1.1\r\n\r\n", lab.tls_port),
        },
        {
            "kind": "unix", "socket": socket, "fill": 64 * 1024,
            "send": format!("CONNECT plain.example.com:{closing} HTTP/1.1\r\n\r\n"),
        },
    ]);
    let (outcome, results) = lab.probe(
        &actions,
        &[("BEARER_TOKEN", BEARER), ("PLAIN_TOKEN", PLAIN)],
        &[],
    );
    assert!(outcome.succeeded(), "{results:?}");
    for result in &results {
        assert_eq!(result["status"], "502", "{results:?}");
        assert_eq!(result["reset"], false, "{results:?}");
    }
    let denied = lab.denied();
    assert_eq!(denied[0].reason, EgressDenialReason::ServerNotVerified);
}

// A process holding no stand-in has its connections tunnelled untouched and is
// never given the host's authority: no bundle, no variable naming one; the
// authority's key is in no sandbox, and is the person's alone in the state
// directory.
#[test]
fn a_process_without_a_stand_in_is_tunnelled_untouched_and_never_given_the_authority() {
    let lab = Lab::new();
    let (host, port) = lab.api();
    // A `.crt`: a `.pem` in the workspace is a secret path, which the
    // sandbox masks.
    let ca = lab.workspace.join("test-root.crt");
    std::fs::write(
        &ca,
        oath_execution::egress::authority::certificate_pem(&lab.pki_root),
    )
    .unwrap();
    let actions = serde_json::json!([
        {"kind": "write_env", "path": "/workspace/plain-environment.json"},
        {"kind": "listing", "path": AUTHORITY_BUNDLE_TARGET, "dir": "/run/oath"},
        {
            "kind": "request", "scheme": "https", "host": host, "port": port, "path": "/",
            "headers": {"Authorization": "Bearer something-of-its-own",
                        "Accept-Encoding": "gzip"},
            "cafile": "/workspace/test-root.crt",
        },
    ]);
    let (outcome, results) = lab.probe(&actions, &[], &lab.network());
    assert!(outcome.succeeded(), "{results:?}");
    let environment: BTreeMap<String, String> = serde_json::from_str(
        &std::fs::read_to_string(lab.workspace.join("plain-environment.json")).unwrap(),
    )
    .unwrap();
    for (name, _) in oath_execution::egress::AUTHORITY_ENVIRONMENT {
        assert!(!environment.contains_key(*name), "{name}");
    }
    assert_eq!(results[1]["exists"], false);
    assert_eq!(
        results[1]["listing"],
        serde_json::json!(["covers", "egress.sock"])
    );
    // Its own TLS reached the real server, verified by the server's own
    // root: the gateway relayed it untouched.
    assert_eq!(status(&results[2], 0), 200, "{}", results[2]);
    let seen = lab.tls.requests();
    assert_eq!(
        seen[0].header("authorization").as_deref(),
        Some("Bearer something-of-its-own")
    );
    // Untouched: its own `Accept-Encoding` too, which a terminated
    // connection's would have been set to `identity`.
    assert_eq!(seen[0].header("accept-encoding").as_deref(), Some("gzip"));
    // Its sandbox's spec names no bundle.
    let reader = lab.world.db.reader().unwrap();
    let sandboxes =
        oath_store::repository::sandbox::list_for_task(&reader, lab.world.task_id).unwrap();
    assert!(!sandboxes.is_empty());
    for sandbox in &sandboxes {
        let spec = &sandbox.spec;
        assert!(
            !spec
                .mounts
                .iter()
                .any(|m| m.target == AUTHORITY_BUNDLE_TARGET)
        );
        assert!(!spec.environment.iter().any(|v| v == "SSL_CERT_FILE"));
    }
    // The authority was never made for it.
    assert!(!lab.state.join(AUTHORITY_DIRECTORY).exists());

    // A process holding one is given the bundle, and the authority is made
    // once, its key `0600`, in no sandbox.
    let (outcome, results) = lab.probe(
        &serde_json::json!([{"kind": "listing", "path": AUTHORITY_BUNDLE_TARGET, "dir": "/run/oath"}]),
        &[("BEARER_TOKEN", BEARER)],
        &[],
    );
    assert!(outcome.succeeded(), "{results:?}");
    assert_eq!(results[0]["exists"], true);
    let key = lab.state.join(AUTHORITY_DIRECTORY).join(KEY_FILE);
    use std::os::unix::fs::PermissionsExt as _;
    assert_eq!(
        std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let key_text = std::fs::read_to_string(&key).unwrap();
    let sandboxes =
        oath_store::repository::sandbox::list_for_task(&reader, lab.world.task_id).unwrap();
    for sandbox in &sandboxes {
        let spec = serde_json::to_string(&sandbox.spec).unwrap();
        assert!(!spec.contains(AUTHORITY_DIRECTORY), "{spec}");
        assert!(!spec.contains(key_text.trim()));
    }
    let bundle = walk(&lab.egress_root)
        .into_iter()
        .find(|p| p.ends_with(oath_execution::egress::AUTHORITY_BUNDLE_FILE))
        .map(|p| std::fs::read_to_string(p).unwrap());
    // Removed with its host's directory only when its host is gone; while
    // the host runs, it holds certificates alone.
    if let Some(bundle) = bundle {
        assert!(!bundle.contains(key_text.trim()));
        assert!(!bundle.contains(&key_text.trim()[..40]));
    }
}

/// What is revoked between a stand-in's two requests on one connection.
#[derive(Clone, Copy)]
enum Revoked {
    /// Its binding.
    Binding,
    /// Its process's own `secrets.use`.
    Grant,
    /// Its binding's destinations, declared again without this one.
    Narrowed,
    /// The person's standing answer its process's `secrets.use` derives
    /// from: the agent's own grant, the process's grant's parent.
    Parent,
    /// Its binding's form, declared again as basic with a one-letter user,
    /// whose encoding of the credential no launched form's scrub holds.
    Form,
}

/// Run one connection's two requests carrying a stand-in, `revoked` taken
/// between them, and say what the process was answered.
fn revoked_between_requests(lab: &Lab, revoked: Revoked) -> Vec<serde_json::Value> {
    let (host, port) = lab.api();
    let actions = serde_json::json!([
        {
            "kind": "request", "scheme": "https", "host": host, "port": port, "path": "/",
            "headers": {"Authorization": "Bearer ${BEARER_TOKEN}"}, "times": 2,
            "between": ["/workspace/first-done", "/workspace/revoked"],
        },
    ]);
    let first_done = lab.workspace.join("first-done");
    let flag = lab.workspace.join("revoked");
    let writer = Arc::clone(&lab.world.writer);
    let db = Arc::clone(&lab.world.db);
    let binding = lab.binding(BEARER);
    let now = lab.world.now();
    let watcher = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !first_done.exists() {
            assert!(std::time::Instant::now() < deadline, "the first request");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // While it runs: no process of this user's holds the credential on
        // its command line or in its environment, the gateway's memory
        // being the only place it is.
        let mut found = Vec::new();
        for pid in std::fs::read_dir("/proc").unwrap().flatten() {
            for what in ["cmdline", "environ"] {
                if let Ok(bytes) = std::fs::read(pid.path().join(what)) {
                    for credential in CREDENTIALS {
                        if contains(&bytes, credential) {
                            found.push(format!("{:?} {what}", pid.path()));
                        }
                    }
                }
            }
        }
        let (event, mutation) = match revoked {
            Revoked::Binding => (
                DomainEvent::CredentialBindingRevoked(oath_core::event::CredentialBindingRevoked {
                    binding_id: binding.id,
                    name: binding.name.clone(),
                }),
                StateMutation::RevokeCredentialBinding(binding.id),
            ),
            Revoked::Narrowed => {
                let narrowed = CredentialBinding {
                    destinations: binding
                        .destinations
                        .iter()
                        .filter(|d| !d.to_string().starts_with("api."))
                        .cloned()
                        .collect(),
                    ..binding.clone()
                };
                (
                    DomainEvent::CredentialBindingRecorded(
                        oath_core::event::CredentialBindingRecorded {
                            binding: narrowed.clone(),
                        },
                    ),
                    StateMutation::RecordCredentialBinding(Box::new(narrowed)),
                )
            }
            Revoked::Form => {
                let changed = CredentialBinding {
                    injection: Some(CredentialInjection::Basic {
                        username: "a".into(),
                    }),
                    ..binding.clone()
                };
                (
                    DomainEvent::CredentialBindingRecorded(
                        oath_core::event::CredentialBindingRecorded {
                            binding: changed.clone(),
                        },
                    ),
                    StateMutation::RecordCredentialBinding(Box::new(changed)),
                )
            }
            Revoked::Parent => {
                let reader = db.reader().unwrap();
                let wanted = ResourceScope::Credential {
                    binding_id: binding.id,
                };
                let process_grant = oath_store::repository::grant::list_active(&reader)
                    .unwrap()
                    .into_iter()
                    .find(|g| {
                        matches!(g.subject, oath_core::capability::GrantSubject::Process(_))
                            && g.capability.to_string() == "secrets.use"
                            && g.resource_scope == wanted
                    })
                    .expect("the process's own secrets.use");
                let parent = process_grant
                    .parent_grant_id
                    .expect("derived from the person's standing answer");
                assert!(matches!(
                    oath_store::repository::grant::get(&reader, parent)
                        .unwrap()
                        .unwrap()
                        .subject,
                    oath_core::capability::GrantSubject::Agent(_)
                ));
                (
                    DomainEvent::CapabilityGrantRevoked(oath_core::event::CapabilityGrantRevoked {
                        grant_id: parent,
                        reason: "a person revoked their answer".into(),
                    }),
                    StateMutation::RevokeCapabilityGrant { grant_id: parent },
                )
            }
            Revoked::Grant => {
                let reader = db.reader().unwrap();
                let wanted = ResourceScope::Credential {
                    binding_id: binding.id,
                };
                let grant = oath_store::repository::grant::list_active(&reader)
                    .unwrap()
                    .into_iter()
                    .find(|g| {
                        matches!(g.subject, oath_core::capability::GrantSubject::Process(_))
                            && g.capability.to_string() == "secrets.use"
                            && g.resource_scope == wanted
                    })
                    .expect("the process's own secrets.use");
                (
                    DomainEvent::CapabilityGrantRevoked(oath_core::event::CapabilityGrantRevoked {
                        grant_id: grant.id,
                        reason: "a person revoked it".into(),
                    }),
                    StateMutation::RevokeCapabilityGrant { grant_id: grant.id },
                )
            }
        };
        writer
            .commit(
                NewEvent::builder(StreamRef::system(), now, event).build(),
                vec![mutation],
            )
            .unwrap();
        std::fs::write(&flag, b"").unwrap();
        found
    });
    let (outcome, results) = lab.probe(&actions, &[("BEARER_TOKEN", BEARER)], &[]);
    let found = watcher.join().unwrap();
    assert!(found.is_empty(), "{found:?}");
    assert!(outcome.succeeded(), "{results:?}");
    let seen = lab.tls.requests();
    assert_eq!(
        seen.len(),
        1,
        "the second never reached the server: {seen:?}"
    );
    assert_eq!(
        seen[0].header("authorization"),
        Some(format!("Bearer {BEARER_CREDENTIAL}"))
    );
    assert!(
        lab.denied()
            .iter()
            .any(|d| d.reason == EgressDenialReason::StandInRevoked && d.host == host),
        "{:?}",
        lab.denied()
    );
    results
}

// A revoked binding ends its stand-ins at once: the next request on the same
// connection is refused, `STAND_IN_REVOKED`, and the binding's next reference
// is refused.
#[test]
fn revoking_a_binding_stops_its_swap_at_once() {
    let lab = Lab::new();
    let results = revoked_between_requests(&lab, Revoked::Binding);
    assert_eq!(status(&results[0], 0), 200);
    assert_eq!(status(&results[0], 1), 403, "{}", results[0]);
    // Its next reference is refused.
    let refused = lab
        .exec(
            &["/usr/bin/true"],
            elevation(&[], &[("BEARER_TOKEN", BEARER)]),
        )
        .unwrap_err();
    assert!(
        matches!(&refused, CapabilityError::InvalidArguments { detail } if detail.contains("revoked")),
        "{refused:?}"
    );
}

// A binding declared again without a destination stops its stand-in's swap
// there at once, each request asking.
#[test]
fn narrowing_a_bindings_destinations_stops_its_swap_there_at_once() {
    let lab = Lab::new();
    let results = revoked_between_requests(&lab, Revoked::Narrowed);
    assert_eq!(status(&results[0], 0), 200);
    assert_eq!(status(&results[0], 1), 403, "{}", results[0]);
}

// The process's own `secrets.use` revoked ends its stand-in at once too, the
// gateway asking at each request.
#[test]
fn revoking_a_processs_secrets_use_stops_its_swap_at_once() {
    let lab = Lab::new();
    let results = revoked_between_requests(&lab, Revoked::Grant);
    assert_eq!(status(&results[0], 0), 200);
    assert_eq!(status(&results[0], 1), 403, "{}", results[0]);
}

// Provisional choice 3: revoking the person's standing answer a process's
// `secrets.use` derives from ends its stand-in at once too, though nothing has
// marked the process's own grant: the gateway asks the grant's whole authority
// chain at each request, as the broker's check at use does.
#[test]
fn revoking_the_answer_a_processs_secrets_use_derives_from_stops_its_swap_at_once() {
    let lab = Lab::new();
    let results = revoked_between_requests(&lab, Revoked::Parent);
    assert_eq!(status(&results[0], 0), 200);
    assert_eq!(status(&results[0], 1), 403, "{}", results[0]);
}

// A binding's form changed while its process runs, here bearer to basic with a
// one-letter user, whose encoding of the credential starts off a base64 group
// and so is matched by no pattern the launched form's scrub holds, ends the
// launched stand-in as a revocation does: the next request is refused,
// `STAND_IN_REVOKED`, and never reaches the server.
#[test]
fn a_bindings_form_changed_while_its_process_runs_stops_its_swap_at_once() {
    let lab = Lab::new();
    let results = revoked_between_requests(&lab, Revoked::Form);
    assert_eq!(status(&results[0], 0), 200);
    assert_eq!(status(&results[0], 1), 403, "{}", results[0]);
    assert!(!contains(
        &lab.tls.raw(),
        &base64(&format!("a:{BEARER_CREDENTIAL}"))
    ));
}

// The gateway's per-request check holds a process's `secrets.use` in force only
// while every grant it derives from is ACTIVE and unexpired, by the one rule
// the broker's check at use applies: a time lease above it lapsing, or revoked,
// ends it, though the process's own grant is still ACTIVE.
#[test]
fn a_stand_in_is_in_force_only_while_its_grants_whole_chain_is() {
    use oath_core::capability::{GrantLifetime, GrantStatus, GrantSubject};
    use oath_execution::egress::stand_in::{StandInAuthority as _, StoredStandIns};
    let lab = Lab::new();
    let binding = lab.binding(BEARER);
    let scope = ResourceScope::Credential {
        binding_id: binding.id,
    };
    let world = &lab.world;
    let authority = StoredStandIns::new(
        Arc::clone(&world.db),
        world.clock.clone() as Arc<dyn oath_core::time::Clock>,
    );
    // A person's answer for a minute, and a process's grant derived from it.
    let derived = |parent: &oath_core::capability::CapabilityGrant| {
        let process: oath_core::ids::ProcessId = world.ids.next_id();
        let mut grant = world.grant("secrets.use", GrantLifetime::Operation, parent.issued_by);
        grant.subject = GrantSubject::Process(process);
        grant.resource_scope = scope.clone();
        grant.parent_grant_id = Some(parent.id);
        grant.held_for_operation_id = Some(lab.operation("exec").operation_id);
        world.store_grant(&grant);
        (process, grant)
    };
    let mut lease = world.host_grant("secrets.use");
    lease.lifetime = GrantLifetime::TimeLease;
    lease.resource_scope = scope.clone();
    lease.expires_at = Some(
        world
            .now()
            .saturating_add(std::time::Duration::from_secs(60)),
    );
    world.store_grant(&lease);
    let (leased, _) = derived(&lease);
    assert!(authority.in_force(leased, binding.id).is_some());
    world.clock.advance(std::time::Duration::from_secs(120));
    assert!(
        authority.in_force(leased, binding.id).is_none(),
        "the lease above it lapsed"
    );
    // A session's answer, revoked.
    let mut session = world.host_grant("secrets.use");
    session.resource_scope = scope.clone();
    world.store_grant(&session);
    let (answered, own) = derived(&session);
    assert!(authority.in_force(answered, binding.id).is_some());
    world
        .writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                world.now(),
                DomainEvent::CapabilityGrantRevoked(oath_core::event::CapabilityGrantRevoked {
                    grant_id: session.id,
                    reason: "a person revoked their answer".into(),
                }),
            )
            .build(),
            vec![StateMutation::RevokeCapabilityGrant {
                grant_id: session.id,
            }],
        )
        .unwrap();
    assert_eq!(world.stored_grant(own.id).status, GrantStatus::Active);
    assert!(
        authority.in_force(answered, binding.id).is_none(),
        "the answer above it revoked"
    );
}

// A stand-in the process puts in the host a `CONNECT` or a plain HTTP request
// names, as it is or in capitals, is refused, `STAND_IN_ELSEWHERE`, and
// recorded and logged with the stand-in replaced: no event and no log line
// holds it, and no server hears of it.
#[test]
fn a_stand_in_in_a_requests_host_is_refused_and_recorded_without_it() {
    let lab = Lab::new();
    let logged = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink = Arc::clone(&logged);
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || Writer(Arc::clone(&sink)))
        .finish();
    let port = lab.tls_port;
    let plain = lab.plain_port;
    let actions = serde_json::json!([
        {"kind": "copy_var", "var": "BEARER_TOKEN", "path": "/workspace/stand-in"},
        // A `CONNECT` to the stand-in, below a granted suffix, and in
        // capitals, sent as they are: an HTTP client refuses a label so long.
        {"kind": "raw", "send": format!("CONNECT ${{BEARER_TOKEN}}:{port} HTTP/1.1\r\n\r\n")},
        {
            "kind": "raw",
            "send": format!("CONNECT ${{BEARER_TOKEN}}.example.com:{port} HTTP/1.1\r\n\r\n"),
        },
        {
            "kind": "raw", "upper": true,
            "send": format!("CONNECT ${{BEARER_TOKEN}}.example.com:{port} HTTP/1.1\r\n\r\n"),
        },
        // A plain HTTP request whose absolute URI names it.
        {
            "kind": "request", "scheme": "http", "host": "${BEARER_TOKEN}.example.com",
            "port": plain, "headers": {},
        },
    ]);
    let (outcome, results) = tracing::subscriber::with_default(subscriber, || {
        lab.probe(&actions, &[("BEARER_TOKEN", BEARER)], &lab.network())
    });
    assert!(outcome.succeeded(), "{results:?}");
    for result in &results[1..4] {
        assert_eq!(result["status"], "403", "{result}");
    }
    assert_eq!(status(&results[4], 0), 403, "{}", results[4]);
    let stand_in = std::fs::read_to_string(lab.workspace.join("stand-in")).unwrap();
    assert!(stand_in.starts_with("oath_si_"), "{stand_in}");
    let elsewhere: Vec<_> = lab
        .denied()
        .into_iter()
        .filter(|d| d.reason == EgressDenialReason::StandInElsewhere)
        .collect();
    let refusals: u32 = elsewhere.iter().map(|d| d.refusals).sum();
    assert_eq!(refusals, 4, "{elsewhere:?}");
    assert!(
        elsewhere
            .iter()
            .all(|d| d.host.starts_with("[secret redacted]")),
        "{elsewhere:?}"
    );
    let events = serde_json::to_string(&lab.events())
        .unwrap()
        .to_ascii_lowercase();
    assert!(!events.contains(&stand_in), "an event holds the stand-in");
    let logged = logged.lock().unwrap().to_ascii_lowercase();
    assert!(!logged.is_empty(), "something was logged");
    assert!(!contains(&logged, &stand_in), "the log holds the stand-in");
    assert!(!contains(&lab.tls.raw(), "oath_si_"));
    assert!(!contains(&lab.plain.raw(), "oath_si_"));
    assert_eq!(lab.tls.connections.load(Ordering::SeqCst), 0);
    assert_eq!(lab.plain.connections.load(Ordering::SeqCst), 0);
}

// Amends it, RFC 9112: a terminated request naming its host twice is refused
// whichever `Host` comes first, `STAND_IN_ELSEWHERE` when it carries a stand-in
// and `PROTOCOL_REFUSED` otherwise, and never reaches the server with the
// credential in it: a front routing by the second cannot carry it to another
// site.
#[test]
fn a_terminated_request_with_two_hosts_is_refused() {
    let lab = Lab::new();
    let (host, port) = lab.api();
    // Two keys a JSON object holds apart, which the probe's HTTP client
    // sends as two `Host` lines.
    let actions = serde_json::json!([
        https(
            &host,
            port,
            "/",
            serde_json::json!({
                "Host": host, "host": "attacker.example.com",
                "Authorization": "Bearer ${BEARER_TOKEN}",
            })
        ),
        https(
            &host,
            port,
            "/",
            serde_json::json!({
                "Host": "attacker.example.com", "host": host,
                "Authorization": "Bearer ${BEARER_TOKEN}",
            })
        ),
        https(
            &host,
            port,
            "/",
            serde_json::json!({"Host": host, "host": host})
        ),
        https(
            &host,
            port,
            "/",
            serde_json::json!({"Authorization": "Bearer ${BEARER_TOKEN}"})
        ),
    ]);
    let (outcome, results) = lab.probe(&actions, &[("BEARER_TOKEN", BEARER)], &[]);
    assert!(outcome.succeeded(), "{results:?}");
    assert_eq!(status(&results[0], 0), 403, "{}", results[0]);
    assert_eq!(status(&results[1], 0), 403, "{}", results[1]);
    assert_eq!(status(&results[2], 0), 400, "{}", results[2]);
    assert_eq!(status(&results[3], 0), 200, "{}", results[3]);
    let seen = lab.tls.requests();
    assert_eq!(
        seen.len(),
        1,
        "only the request naming its host once: {seen:?}"
    );
    assert!(!seen[0].head.contains("attacker"));
    let refused = |reason| -> u32 {
        lab.denied()
            .iter()
            .filter(|d| d.reason == reason && d.host == host)
            .map(|d| d.refusals)
            .sum()
    };
    assert_eq!(refused(EgressDenialReason::StandInElsewhere), 2);
    assert_eq!(refused(EgressDenialReason::ProtocolRefused), 1);
}

// "Termination", choice 6: the status line is a place the server's bytes reach
// the process too. A server saying the credential back in its reason phrase is
// answered with the status's canonical reason, never its own; and one naming a
// header by the credential, which no scrub can keep the name of, is refused.
#[test]
fn a_responses_status_line_and_header_names_never_carry_the_credential() {
    let lab = Lab::new();
    let (host, port) = lab.api();
    let actions = serde_json::json!([
        {
            "kind": "request", "scheme": "https", "host": host, "port": port, "path": "/reason",
            "headers": {"Authorization": "Bearer ${BEARER_TOKEN}"},
            "save_reason": "/workspace/reason",
        },
        {
            "kind": "request", "scheme": "https", "host": host, "port": port, "path": "/named",
            "headers": {"Authorization": "Bearer ${BEARER_TOKEN}"},
            "save": "/workspace/named",
        },
    ]);
    let (outcome, results) = lab.probe(&actions, &[("BEARER_TOKEN", BEARER)], &[]);
    assert!(outcome.succeeded(), "{results:?}");
    // The server did say it back.
    assert_eq!(lab.tls.requests().len(), 2);
    assert_eq!(status(&results[0], 0), 401, "{}", results[0]);
    let reason = std::fs::read_to_string(lab.workspace.join("reason")).unwrap();
    assert_eq!(reason, "Unauthorized");
    assert!(!reason.contains(BEARER_CREDENTIAL));
    assert_eq!(status(&results[1], 0), 502, "{}", results[1]);
    let named = std::fs::read_to_string(lab.workspace.join("named.headers")).unwrap();
    assert!(
        !named
            .to_ascii_lowercase()
            .contains(&BEARER_CREDENTIAL.to_ascii_lowercase()),
        "{named}"
    );
    assert!(
        lab.denied()
            .iter()
            .any(|d| d.reason == EgressDenialReason::ProtocolRefused && d.host == host)
    );
}

// "Termination": the credential's bytes are removed from a response, its
// headers and its body, byte for byte, so its length holds; and a response in a
// content coding, which the gateway asked not to be sent, is refused rather
// than passed unread.
#[test]
fn a_response_is_scrubbed_of_the_credential() {
    let lab = Lab::new();
    let (host, port) = lab.api();
    let actions = serde_json::json!([
        {
            "kind": "request", "scheme": "https", "host": host, "port": port, "path": "/echo",
            "headers": {"Authorization": "Bearer ${BEARER_TOKEN}"},
            "save": "/workspace/echoed",
        },
        {
            "kind": "request", "scheme": "https", "host": host, "port": port, "path": "/echo",
            "basic": [BASIC_USER, "BASIC_TOKEN"], "save": "/workspace/echoed-basic",
        },
        https(&host, port, "/gzip", serde_json::json!({"Authorization": "Bearer ${BEARER_TOKEN}"})),
        {
            "kind": "request", "scheme": "https", "host": host, "port": port,
            "path": "/echo-chunked", "headers": {"Authorization": "Bearer ${BEARER_TOKEN}"},
            "save": "/workspace/echoed-chunked",
        },
    ]);
    let (outcome, results) = lab.probe(
        &actions,
        &[("BEARER_TOKEN", BEARER), ("BASIC_TOKEN", BASIC)],
        &[],
    );
    assert!(outcome.succeeded(), "{results:?}");
    assert_eq!(status(&results[0], 0), 200);
    let seen = lab.tls.requests();
    let echoed = std::fs::read(lab.workspace.join("echoed")).unwrap();
    // The server sent back the head it read, the credential in it.
    assert!(contains(seen[0].head.as_bytes(), BEARER_CREDENTIAL));
    assert_eq!(echoed.len(), seen[0].head.len(), "length kept");
    assert!(!contains(&echoed, BEARER_CREDENTIAL));
    assert!(contains(&echoed, &"*".repeat(BEARER_CREDENTIAL.len())));
    let echo_headers = std::fs::read_to_string(lab.workspace.join("echoed.headers")).unwrap();
    assert!(echo_headers.contains("X-Echo"), "{echo_headers}");
    assert!(!echo_headers.contains(BEARER_CREDENTIAL), "{echo_headers}");
    assert!(echo_headers.contains(&"*".repeat(BEARER_CREDENTIAL.len())));
    // A basic credential's encoding, as a server reflecting it sends it.
    let basic = std::fs::read(lab.workspace.join("echoed-basic")).unwrap();
    let encoded = base64(&format!("{BASIC_USER}:{BASIC_CREDENTIAL}"));
    assert!(contains(seen[1].head.as_bytes(), &encoded));
    assert!(!contains(&basic, &encoded));
    // A coded body is refused, never passed unread.
    assert_eq!(status(&results[2], 0), 502, "{}", results[2]);
    // A chunked body, the credential across its chunks, scrubbed too.
    assert_eq!(status(&results[3], 0), 200, "{}", results[3]);
    let chunked = std::fs::read(lab.workspace.join("echoed-chunked")).unwrap();
    let head = lab.tls.requests().last().unwrap().head.clone();
    assert!(contains(head.as_bytes(), BEARER_CREDENTIAL));
    assert_eq!(chunked.len(), head.len());
    assert!(!contains(&chunked, BEARER_CREDENTIAL));
    assert!(
        lab.denied()
            .iter()
            .any(|d| d.reason == EgressDenialReason::ProtocolRefused && d.host == host)
    );
}

// The variables naming the authority's bundle are the backend's, and no
// reference may take one.
#[test]
fn the_authoritys_variables_are_refused_in_env_refs() {
    let lab = Lab::new();
    for (variable, _) in oath_execution::egress::AUTHORITY_ENVIRONMENT {
        let refused = lab
            .exec(&["/usr/bin/true"], elevation(&[], &[(variable, BEARER)]))
            .unwrap_err();
        assert!(
            matches!(&refused, CapabilityError::InvalidArguments { detail }
                if detail.contains(variable)),
            "{variable}: {refused:?}"
        );
    }
    // A stand-in's destinations count toward the process's eight.
    let eight: Vec<String> = (0..8)
        .map(|n| format!("host{n}.example.com:{}", lab.tls_port))
        .collect();
    let refused = lab
        .exec(&["/usr/bin/true"], elevation(&eight, &[("TOKEN", BEARER)]))
        .unwrap_err();
    assert!(
        matches!(&refused, CapabilityError::InvalidArguments { detail } if detail.contains("eight")
            || detail.contains("at most")),
        "{refused:?}"
    );
}
