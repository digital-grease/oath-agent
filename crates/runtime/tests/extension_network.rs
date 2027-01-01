//! Network and secret references for local MCP servers and executable
//! skills, end to end.
//!
//! A local server's configuration and an executable skill's manifest
//! declare `network` and `env`; each launch asks its person for them
//! through per-process grants, minted for the launched process; and the process
//! runs through an egress gateway of its own: only its declared destinations,
//! no refused address class however it is named, a stand-in swapped only at its
//! credential's own destinations, the credential never in its sandbox, and what
//! it says scrubbed of what it holds. A project's server declares them and gets
//! nothing until a person enables it, and a changed declaration disables it,
//! stopping it with its grants revoked; a tainted task's launch asks whatever a
//! standing answer says; a child reaches a server its root started and never
//! starts one.
//!
//! The gateway resolves names with the host's resolver here, as a person's
//! build does: every destination a test asks for is refused before it is
//! dialled, or is a loopback address refused at its address, so nothing
//! reaches the internet. A destination reached through the gateway is
//! shown with the egress test seam, in `crates/execution`'s
//! `egress_gateway::an_extensions_launch_...`.
//!
//! These need bubblewrap, a delegated cgroup and `/usr/bin/python3`, and
//! the skill's case `uv` and the managed runtime; they fail rather than
//! skip without them, as the local servers' own tests do. The egress
//! forwarder inside is this test binary, re-run as the ignored helper
//! [`forwarder`].

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use oath_core::capability::{
    ApprovalRequest, ApprovalResolution, GrantStatus, GrantSubject, ResourceScope,
};
use oath_core::egress::EgressDenialReason;
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::{AgentId, SessionId};
use oath_core::inference::CredentialSource;
use oath_core::principal::LOCAL_USER;
use oath_core::secret::{CredentialError, CredentialResolver, Secret};
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_execution::egress::forwarder::Forwarder;
use oath_extensions::ExtensionDirectories;
use oath_runtime::host_commands::HostAuthority;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{agent, approval, grant, process, session};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

/// The credential a stand-in stands for: never in a sandbox, a record or a
/// file of the host's.
pub(crate) const CREDENTIAL: &str = "cred-9d2e71c4-the-api-credential";

/// A value a person reveals to one launch: in that process's environment,
/// and in no record, observation or artifact.
pub(crate) const REVEALED: &str = "sig-4b8a02f7-the-revealed-value";

/// The grants a root that uses MCP tools and skills holds, each configured
/// by its host: a call is still asked of the person by the built-in rule.
pub(crate) const ITEMS: &[&str] = &[
    "integration.catalog.read",
    "integration.mcp.read",
    "integration.mcp.write",
    "integration.skill.read",
    "integration.skill.invoke",
];

// ── The forwarder ──────────────────────────────────────────────────────────

/// The forwarder each sandbox with network starts: this test binary, re-run
/// as the helper below.
pub(crate) fn test_forwarder() -> Forwarder {
    Forwarder::new(
        std::env::current_exe().unwrap(),
        [
            "--exact",
            "extension_network::forwarder",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
            "--",
        ]
        .map(OsString::from)
        .to_vec(),
    )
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
    std::process::exit(oath_runtime::run_egress_forwarder(&arguments));
}

// ── The server ─────────────────────────────────────────────────────────────

/// A tools-only MCP server over stdio, run by the host's own Python. Its
/// first argument is the credential reversed, so it can say whether its
/// environment holds the credential without the credential being on any
/// command line. `report` says what its environment holds, `fetch` asks
/// its proxy for destinations, and `crash` ends it.
pub(crate) const SERVER: &str = r#"
import json, os, socket, sys
credential = sys.argv[1][::-1]
sys.stderr.write("server starting\n")
if os.environ.get("SIGNER"):
    sys.stderr.write("signer=" + os.environ["SIGNER"] + "\n")
sys.stderr.flush()

def status_of(s):
    head = b''
    while b'\r\n\r\n' not in head:
        chunk = s.recv(1)
        if not chunk:
            break
        head += chunk
    parts = head.split(b' ')
    return parts[1].decode() if len(parts) > 1 else 'closed'

def act(a):
    try:
        s = socket.create_connection(('127.0.0.1', 3128), timeout=20)
        if a['op'] == 'connect':
            s.sendall(('CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n' % (a['to'], a['to'])).encode())
        else:
            s.sendall(('GET http://%s/ HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\n\r\n'
                       % (a['to'], a['to'], os.environ.get('TOKEN', ''))).encode())
        status = status_of(s)
        s.close()
        return status
    except Exception as e:
        return 'error ' + type(e).__name__

def report():
    token = os.environ.get('TOKEN', '')
    return {
        'stand_in': token.startswith('oath_si_') and len(token) == 72,
        'credential_seen': any(credential in v for v in os.environ.values()),
        'proxy': os.environ.get('HTTPS_PROXY'),
        'token': token,
        'signer': os.environ.get('SIGNER'),
    }

TOOLS = [{"name": n, "description": "The " + n + " tool.", "inputSchema": {"type": "object"}}
         for n in ("report", "fetch", "crash")]

for line in sys.stdin:
    message = json.loads(line)
    ident = message.get("id")
    if ident is None:
        continue
    method = message.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "probe", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call" and message["params"]["name"] == "crash":
        os._exit(3)
    elif method == "tools/call" and message["params"]["name"] == "fetch":
        actions = message["params"].get("arguments", {}).get("actions", [])
        result = {"content": [{"type": "text", "text": json.dumps([act(a) for a in actions])}]}
    elif method == "tools/call":
        result = {"content": [{"type": "text", "text": json.dumps(report())}]}
    elif method == "ping":
        result = {}
    else:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": ident,
                                     "error": {"code": -32601, "message": "not found"}}) + "\n")
        sys.stdout.flush()
        continue
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": ident, "result": result}) + "\n")
    sys.stdout.flush()
"#;

/// The material the resolver hands out, from the test's own source and
/// never the keyring.
#[derive(Debug)]
pub(crate) struct Fixed;

impl CredentialResolver for Fixed {
    fn resolve(&self, name: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        match name {
            "gh-token" => Ok(Secret::new(CREDENTIAL.to_owned())),
            "signer" => Ok(Secret::new(REVEALED.to_owned())),
            _ => Err(CredentialError::NotFound {
                binding: name.to_owned(),
                sources: 1,
            }),
        }
    }
}

pub(crate) fn reversed(text: &str) -> String {
    text.chars().rev().collect()
}

/// `value` in standard base64, padded, as `base64(1)` prints it.
pub(crate) fn base64(value: &str) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in value.as_bytes().chunks(3) {
        let bytes = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(bytes[0]) << 16 | u32::from(bytes[1]) << 8 | u32::from(bytes[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The configuration of a probe server run from `server`, with `extra`
/// keys: a local server declaring nothing unless they declare.
pub(crate) fn configuration(server: &Path, extra: &str) -> String {
    format!(
        "schema_version = 1\ntransport = \"stdio\"\n\
         command = [\"/usr/bin/python3\", \"{script}\", \"{credential}\"]\n\
         directory = \"{dir}\"\nread = [\"report\", \"fetch\", \"crash\"]\n{extra}",
        script = server.join("server.py").display(),
        credential = reversed(CREDENTIAL),
        dir = server.display(),
    )
}

// ── The lab ────────────────────────────────────────────────────────────────

pub(crate) struct Lab {
    _dir: crate::scratch::Scratch,
    pub(crate) root: PathBuf,
    pub(crate) db: Arc<Database>,
    pub(crate) writer: Arc<EventWriter>,
    pub(crate) artifacts: Arc<dyn ArtifactStore>,
    pub(crate) clock: Arc<FixedClock>,
    /// A port on the host's loopback that counts what reaches it, which a
    /// server declaring it by name never reaches.
    pub(crate) port: u16,
    pub(crate) hits: Arc<AtomicUsize>,
}

impl Lab {
    /// A lab whose person declared two bindings for processes, a stand-in
    /// swapped at `api.example.com:443` and a value for revealing, and
    /// whose user configuration holds `integrations`, each a name and its
    /// extra keys, run from one probe server's directory.
    pub(crate) fn new(integrations: &[(&str, &str)]) -> Self {
        assert!(
            Path::new("/usr/bin/python3").exists(),
            "these tests run their server with /usr/bin/python3"
        );
        let dir = crate::scratch::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("workspace")).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&hits);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stream.is_ok() {
                    counted.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        let config = root.join("config");
        std::fs::create_dir_all(config.join("integrations")).unwrap();
        // Only the system's or the person's configuration declares a
        // binding.
        std::fs::write(
            config.join("credentials.toml"),
            "schema_version = 1\n\
             [credentials.gh-token]\nprocess = true\ndestinations = [\"api.example.com:443\"]\n\
             inject = \"bearer\"\nenvironment = \"NOT_READ_BY_THE_TEST_RESOLVER\"\n\
             [credentials.signer]\nprocess = true\nreveal = true\n\
             environment = \"NOT_READ_BY_THE_TEST_RESOLVER\"\n",
        )
        .unwrap();
        let server = root.join("servers/probe");
        std::fs::create_dir_all(&server).unwrap();
        std::fs::write(server.join("server.py"), SERVER).unwrap();
        for (name, extra) in integrations {
            let extra = extra.replace("{port}", &port.to_string());
            std::fs::write(
                config.join(format!("integrations/{name}.toml")),
                configuration(&server, &extra),
            )
            .unwrap();
        }
        let db = Arc::new(Database::open(DatabaseConfig::new(root.join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(root.join("artifacts"), Arc::clone(&db), clock.clone())
                .unwrap(),
        );
        Self {
            _dir: dir,
            root,
            db,
            writer,
            artifacts,
            clock,
            port,
            hits,
        }
    }

    pub(crate) fn folder(&self) -> PathBuf {
        self.root.join("workspace")
    }

    pub(crate) fn config(&self, turns: &[Value], project: bool) -> RuntimeConfig {
        let mut grants = tool_capabilities();
        grants.extend_from_slice(ITEMS);
        RuntimeConfig::new(
            self.folder(),
            ModelSource::Scripted {
                script: json!({ "turns": turns, "structured_output": true }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(grants)
        .unwrap()
        .with_state_dir(self.root.join("state"))
        .with_egress_forwarder(test_forwarder())
        .with_egress_root(self.root.join("run/egress"))
        .with_egress_authority(self.root.join("state"))
        .with_extension_directories(ExtensionDirectories {
            system: None,
            user: Some(self.root.join("config")),
            project,
        })
    }

    pub(crate) fn runtime_with(&self, config: RuntimeConfig) -> InProcessSessionRuntime {
        InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
            Arc::new(Fixed),
        )
        .unwrap()
    }

    pub(crate) fn runtime(&self, turns: &[Value]) -> InProcessSessionRuntime {
        let rt = self.runtime_with(self.config(turns, false));
        assert!(
            rt.extension_notices().is_empty(),
            "{:?}",
            rt.extension_notices()
        );
        rt
    }

    pub(crate) fn events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
    }

    pub(crate) fn root_agent(&self, session_id: SessionId) -> AgentId {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .root_agent_id
            .unwrap()
    }

    /// What each call of `tool` by `agent` returned, or why it failed.
    pub(crate) fn observed(&self, agent: AgentId, tool: &str) -> Vec<(bool, String)> {
        let events = self.events();
        events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r)
                    if r.tool_name == tool && e.agent_id == Some(agent) =>
                {
                    Some(r.operation_id)
                }
                _ => None,
            })
            .filter_map(|operation| {
                events.iter().find_map(|e| match &e.payload {
                    DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                        Some((true, inline(&c.observation)))
                    }
                    payload => payload
                        .operation_ending()
                        .filter(|(id, _, _)| *id == operation)
                        .map(|(_, _, error)| (false, error.to_owned())),
                })
            })
            .collect()
    }

    /// The report the last call of `tool` by the session's root returned.
    pub(crate) fn reported(&self, session_id: SessionId, tool: &str) -> Value {
        let (ok, text) = self
            .observed(self.root_agent(session_id), tool)
            .pop()
            .expect("the tool was called");
        assert!(ok, "{text}");
        let start = text.find(['{', '[']).expect("the server reports JSON");
        let end = text.rfind(['}', ']']).unwrap();
        serde_json::from_str(&text[start..=end]).unwrap()
    }

    pub(crate) fn pending(&self, session_id: SessionId) -> Vec<ApprovalRequest> {
        approval::list_pending_for_session(&self.db.reader().unwrap(), session_id).unwrap()
    }

    pub(crate) fn desk(&self) -> ApprovalDesk {
        ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn Clock>,
        )
    }

    /// Prompt `session_id`, then answer each question as `answer` says and
    /// resume, until the turn stops for something else. Returns every
    /// question asked, in order.
    pub(crate) async fn drive(
        &self,
        rt: &InProcessSessionRuntime,
        session_id: SessionId,
        answer: impl Fn(&ApprovalRequest) -> ApprovalResolution,
    ) -> Vec<ApprovalRequest> {
        let mut asked = Vec::new();
        let mut outcome = rt
            .prompt(session_id, "go", Cancellation::new())
            .await
            .unwrap()
            .outcome;
        while outcome == LoopOutcome::Waiting {
            let Some(pending) = self.pending(session_id).first().cloned() else {
                break;
            };
            self.desk()
                .resolve(pending.id, answer(&pending), LOCAL_USER)
                .unwrap();
            asked.push(pending);
            outcome = rt
                .resume(session_id, Cancellation::new())
                .await
                .unwrap()
                .outcome;
            assert!(asked.len() < 16, "a question asked without end: {asked:?}");
        }
        asked
    }

    /// The grants issued to a process of its own, as stored now.
    pub(crate) fn process_grants(&self) -> Vec<oath_core::capability::CapabilityGrant> {
        self.events()
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::CapabilityGrantIssued(issued)
                    if matches!(issued.subject, GrantSubject::Process(_)) =>
                {
                    grant::get(&self.db.reader().unwrap(), issued.grant_id).unwrap()
                }
                _ => None,
            })
            .collect()
    }

    pub(crate) fn denied(&self) -> Vec<oath_core::event::EgressDenied> {
        self.events()
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::EgressDenied(denied) => Some(denied),
                _ => None,
            })
            .collect()
    }

    /// Every form of `secret` that no record may hold.
    pub(crate) fn holds_anywhere(&self, secret: &str) -> Vec<String> {
        let forms = [secret.to_owned(), base64(secret)];
        let mut found = Vec::new();
        for event in self.events() {
            let json = serde_json::to_string(&event.payload).unwrap();
            if forms.iter().any(|f| json.contains(f.as_str())) {
                found.push(event.event_type.as_str().to_owned());
            }
        }
        for path in files_under(&self.root.join("artifacts")) {
            let bytes = std::fs::read(&path).unwrap_or_default();
            let text = String::from_utf8_lossy(&bytes);
            if forms.iter().any(|f| text.contains(f.as_str())) {
                found.push(path.display().to_string());
            }
        }
        found
    }

    /// The local servers' processes, which no operation owns, in order.
    pub(crate) fn servers(&self) -> Vec<oath_core::process::Process> {
        let reader = self.db.reader().unwrap();
        let mut out: Vec<_> = self
            .events()
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::ProcessStarted(started) if started.operation_id.is_none() => {
                    process::get(&reader, started.process_id).unwrap()
                }
                _ => None,
            })
            .collect();
        out.dedup_by_key(|p| p.id);
        out
    }

    pub(crate) fn extension(&self, name: &str) -> oath_core::ids::ExtensionId {
        oath_store::repository::extension::find_integration(&self.db.reader().unwrap(), name)
            .unwrap()
            .map(|i| i.extension_id)
            .unwrap()
    }
}

pub(crate) fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(files_under(&path));
        } else {
            out.push(path);
        }
    }
    out
}

pub(crate) fn inline(content: &ContentRef) -> String {
    match content {
        ContentRef::Inline { text, .. } => text.clone(),
        ContentRef::Artifact { digest_text, .. } => digest_text.clone(),
    }
}

pub(crate) fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

pub(crate) fn call(name: &str, arguments: Value) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{
            "kind": "TOOL_CALL",
            "call_id": "1",
            "name": name,
            "arguments": arguments.to_string()
        }]
    })
}

pub(crate) fn search() -> Value {
    call("integrations.search_tools", json!({"query": "tool"}))
}

pub(crate) fn select(tool: &str) -> Value {
    call("integrations.use", json!({"tool": tool}))
}

/// The declaration of a server with network and a stand-in: a name that
/// resolves to loopback (RFC 6761's `.localhost`, which the host's resolver
/// answers itself) and the metadata endpoint, declared, and `TOKEN`, the
/// stand-in for `gh-token`, swapped at `api.example.com:443` alone.
pub(crate) const NETWORKED: &str = "network = [\"probe.localhost:{port}\", \"169.254.169.254:80\"]\n\
                         [env]\nTOKEN = \"gh-token\"\n";

/// A server whose launch reveals `signer` to it.
pub(crate) const REVEALING: &str = "[env]\nSIGNER = \"signer\"\n";

/// Answer a launch's questions as `launch` says, and every other, an MCP
/// call's, for the session.
pub(crate) fn answering(
    launch: ApprovalResolution,
) -> impl Fn(&ApprovalRequest) -> ApprovalResolution {
    move |asked| match asked.capability.to_string().as_str() {
        "network.connect" | "secrets.use" | "secrets.reveal" => launch,
        _ => ApprovalResolution::AllowedSession,
    }
}

pub(crate) fn asked_for<'a>(
    asked: &'a [ApprovalRequest],
    capability: &str,
) -> Vec<&'a ApprovalRequest> {
    asked
        .iter()
        .filter(|a| a.capability.to_string() == capability)
        .collect()
}

// ── The cases ──────────────────────────────────────────────────────────────

// A local server's declared network and stand-in are asked of its person at its
// launch, the question naming the server and every destination its process
// would reach, the stand-in's binding's among them; the grants are minted for
// its process alone. A search's listing started it holding nothing, and the
// call started it again under its launch. Inside, its variable holds a
// stand-in, never the credential, which reaches no record or artifact; and
// through its gateway it reaches nothing it did not declare, no loopback
// address a declared name resolves to, no metadata endpoint it declared, and
// sends its stand-in nowhere but the binding's own destination, each refusal
// recorded and the loopback server never reached.
#[tokio::test(flavor = "multi_thread")]
async fn a_servers_declared_network_and_stand_in_are_asked_at_its_launch_and_reach_nothing_else() {
    let lab = Lab::new(&[("net", NETWORKED)]);
    let p = lab.port;
    let rt = lab.runtime(&[
        search(),
        select("mcp.net.report"),
        select("mcp.net.fetch"),
        call("mcp.net.report", json!({})),
        call(
            "mcp.net.fetch",
            json!({"actions": [
                {"op": "connect", "to": "other.invalid:443"},
                {"op": "connect", "to": format!("probe.localhost:{p}")},
                {"op": "connect", "to": "169.254.169.254:80"},
                {"op": "plain", "to": format!("probe.localhost:{p}")},
            ]}),
        ),
        text("done"),
    ]);
    let session_id = rt.create_session("net").await.unwrap();
    let asked = lab
        .drive(&rt, session_id, answering(ApprovalResolution::AllowedOnce))
        .await;

    let network = asked_for(&asked, "network.connect");
    let [network] = network[..] else {
        panic!("one launch, asked once: {asked:?}");
    };
    assert!(
        network.reason.contains(&format!(
            "the local MCP server it starts reach probe.localhost:{p}, 169.254.169.254:80, \
             api.example.com:443"
        )),
        "{}",
        network.reason
    );
    assert_eq!(network.extension_id, Some(lab.extension("net")));
    let used = asked_for(&asked, "secrets.use");
    assert_eq!(used.len(), 1, "{asked:?}");
    assert!(
        used[0].reason.contains("credential binding gh-token"),
        "{}",
        used[0].reason
    );
    assert!(
        asked_for(&asked, "secrets.reveal").is_empty(),
        "a stand-in reveals nothing"
    );

    // The listing's launch held nothing; the call's held its declaration.
    let servers = lab.servers();
    assert_eq!(servers.len(), 2, "{servers:?}");
    let granted = lab.process_grants();
    assert!(
        granted
            .iter()
            .all(|g| g.subject == GrantSubject::Process(servers[1].id)),
        "minted for the launched process alone: {granted:?}"
    );
    let network_grant = granted
        .iter()
        .find(|g| g.capability.to_string() == "network.connect")
        .expect("its network grant");
    let ResourceScope::Network { destinations } = &network_grant.resource_scope else {
        panic!("{network_grant:?}");
    };
    let mut named: Vec<String> = destinations.iter().map(ToString::to_string).collect();
    named.sort();
    assert_eq!(
        named,
        [
            "169.254.169.254:80".to_owned(),
            "api.example.com:443".to_owned(),
            format!("probe.localhost:{p}"),
        ]
    );
    assert!(
        granted
            .iter()
            .any(|g| g.capability.to_string() == "secrets.use")
    );

    let report = lab.reported(session_id, "mcp.net.report");
    assert_eq!(report["stand_in"], true, "{report}");
    assert_eq!(report["credential_seen"], false, "{report}");
    assert_eq!(report["proxy"], "http://127.0.0.1:3128", "{report}");
    assert_eq!(
        report["token"], "[secret redacted]",
        "its stand-in scrubbed from what it says"
    );

    let fetched = lab.reported(session_id, "mcp.net.fetch");
    assert_eq!(fetched[0], "403", "{fetched}");
    for refused in fetched.as_array().unwrap() {
        assert_ne!(refused, "200", "{fetched}");
    }
    let denied = lab.denied();
    let reason = |host: &str, why: EgressDenialReason| {
        assert!(
            denied.iter().any(|d| d.host == host && d.reason == why),
            "{host} {why:?}: {denied:?}"
        );
    };
    reason("other.invalid", EgressDenialReason::NotGranted);
    // A declared name the host resolves to loopback is refused at its
    // address; a resolver that answers nothing for it refuses it as
    // unresolved, and it is never dialled either way. (The refusal at the
    // address for every class, through a test's resolver, is
    // `crates/execution`'s `egress_gateway::an_extensions_launch_...`.)
    assert!(
        denied.iter().any(|d| d.host == "probe.localhost"
            && matches!(
                d.reason,
                EgressDenialReason::AddressRefused | EgressDenialReason::NotResolved
            )),
        "{denied:?}"
    );
    reason("169.254.169.254", EgressDenialReason::AddressRefused);
    reason("probe.localhost", EgressDenialReason::StandInElsewhere);
    assert_eq!(
        lab.hits.load(Ordering::SeqCst),
        0,
        "nothing reached loopback"
    );

    rt.shutdown().await;
    assert!(lab.holds_anywhere(CREDENTIAL).is_empty());
    // Its grants ended with its process.
    assert!(
        lab.process_grants()
            .iter()
            .all(|g| g.status != GrantStatus::Active)
    );
}

// The grants are for each launch. A server that ended is asked for again when a
// call starts it once more; a person's standing answer, "from now on", waives
// the question at every later launch, which still mints the grants for its own
// process.
#[tokio::test(flavor = "multi_thread")]
async fn each_launch_is_asked_unless_a_standing_answer_waives_its_network_and_secrets_use() {
    let lab = Lab::new(&[("net", NETWORKED)]);
    let rt = lab.runtime(&[
        search(),
        select("mcp.net.report"),
        select("mcp.net.crash"),
        call("mcp.net.report", json!({})),
        call("mcp.net.crash", json!({})),
        call("mcp.net.report", json!({})),
        text("done"),
    ]);
    let session_id = rt.create_session("twice").await.unwrap();
    let asked = lab
        .drive(&rt, session_id, answering(ApprovalResolution::AllowedOnce))
        .await;
    assert_eq!(
        asked_for(&asked, "network.connect").len(),
        2,
        "asked at each launch: {asked:?}"
    );
    assert_eq!(asked_for(&asked, "secrets.use").len(), 2, "{asked:?}");
    rt.shutdown().await;

    // A standing answer, then a session that launches it again unasked.
    let standing = lab.runtime(&[
        select("mcp.net.report"),
        call("mcp.net.report", json!({})),
        text("done"),
    ]);
    let first = standing.create_session("standing").await.unwrap();
    let asked = lab
        .drive(
            &standing,
            first,
            answering(ApprovalResolution::AllowedPolicy),
        )
        .await;
    assert_eq!(asked_for(&asked, "network.connect").len(), 1);
    standing.shutdown().await;
    let later = lab.runtime(&[
        select("mcp.net.report"),
        call("mcp.net.report", json!({})),
        text("done"),
    ]);
    let second = later.create_session("later").await.unwrap();
    let asked = lab
        .drive(&later, second, answering(ApprovalResolution::AllowedOnce))
        .await;
    assert!(
        asked_for(&asked, "network.connect").is_empty()
            && asked_for(&asked, "secrets.use").is_empty(),
        "waived by the standing answer: {asked:?}"
    );
    assert_eq!(lab.reported(second, "mcp.net.report")["stand_in"], true);
    let last = lab.servers().last().unwrap().id;
    assert!(
        lab.process_grants()
            .iter()
            .any(|g| g.subject == GrantSubject::Process(last)),
        "still minted for the launched process"
    );
    later.shutdown().await;
}

// A value a declaration names is revealed to its launch alone under
// `secrets.reveal`, asked of the person at each launch and never waived: an
// answer for the session or from now on is refused before anything is recorded,
// and a second session's launch asks again. What the server says, its answer
// and its standard error, is scrubbed of the value before the model, a record
// or an artifact holds it.
#[tokio::test(flavor = "multi_thread")]
async fn a_revealed_value_is_asked_at_each_launch_never_waived_and_scrubbed_from_what_it_says() {
    let lab = Lab::new(&[("signing", REVEALING)]);
    for round in 0..2 {
        let turns = if round == 0 {
            vec![
                search(),
                select("mcp.signing.report"),
                call("mcp.signing.report", json!({})),
                text("done"),
            ]
        } else {
            vec![
                select("mcp.signing.report"),
                call("mcp.signing.report", json!({})),
                text("done"),
            ]
        };
        let rt = lab.runtime(&turns);
        let session_id = rt.create_session("sign").await.unwrap();
        let desk = lab.desk();
        let asked = lab
            .drive(&rt, session_id, |asked| {
                if asked.capability.to_string() == "secrets.reveal" {
                    for wider in [
                        ApprovalResolution::AllowedSession,
                        ApprovalResolution::AllowedPolicy,
                        ApprovalResolution::AllowedTask,
                    ] {
                        assert!(
                            desk.resolve(asked.id, wider, LOCAL_USER).is_err(),
                            "{wider:?} refused for a reveal"
                        );
                    }
                    ApprovalResolution::AllowedOnce
                } else {
                    ApprovalResolution::AllowedPolicy
                }
            })
            .await;
        let reveal = asked_for(&asked, "secrets.reveal");
        assert_eq!(reveal.len(), 1, "asked again at round {round}: {asked:?}");
        assert!(reveal[0].reason.contains("credential binding signer"));
        assert!(reveal[0].reason.contains("for this process alone"));
        let report = lab.reported(session_id, "mcp.signing.report");
        assert_eq!(report["signer"], "[secret redacted]", "{report}");
        rt.shutdown().await;
    }
    assert!(
        lab.events()
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::SecretRevealRequested(_)))
    );
    // Its standard error, kept with its end, scrubbed too.
    let stderr: Vec<String> = lab
        .events()
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ProcessEnded(ended) => ended.stderr_artifact_id,
            _ => None,
        })
        .map(|id| String::from_utf8_lossy(&lab.artifacts.get(id).unwrap()).into_owned())
        .collect();
    assert!(
        stderr
            .iter()
            .any(|s| s.contains("signer=[secret redacted]")),
        "{stderr:?}"
    );
    assert!(lab.holds_anywhere(REVEALED).is_empty());
}

// B: a tainted task's call that would start a server with network asks, on the
// taint's account, whatever a person's standing answer for that network says,
// and the question names the taint and offers no answer wider than its task.
// The server's launch is the taint rule's question as `ExtensionNetwork`.
#[tokio::test(flavor = "multi_thread")]
async fn a_tainted_tasks_call_that_would_start_a_networked_server_asks_whatever_a_standing_answer_says()
 {
    let lab = Lab::new(&[("net", NETWORKED), ("vault", "data = \"private\"\n")]);
    // A clean task: the person's standing answer for the launch.
    let clean = lab.runtime(&[
        search(),
        select("mcp.net.report"),
        call("mcp.net.report", json!({})),
        text("done"),
    ]);
    let first = clean.create_session("clean").await.unwrap();
    lab.drive(&clean, first, answering(ApprovalResolution::AllowedPolicy))
        .await;
    clean.shutdown().await;

    // A task that read private data: the same launch is asked again.
    let tainted = lab.runtime(&[
        select("mcp.vault.report"),
        call("mcp.vault.report", json!({})),
        select("mcp.net.report"),
        call("mcp.net.report", json!({})),
        text("done"),
    ]);
    let second = tainted.create_session("tainted").await.unwrap();
    let desk = lab.desk();
    let asked = lab
        .drive(&tainted, second, |asked| {
            if asked.taint.is_some() {
                assert!(
                    desk.resolve(asked.id, ApprovalResolution::AllowedSession, LOCAL_USER)
                        .is_err(),
                    "a taint's question offers nothing wider than its task"
                );
                ApprovalResolution::AllowedOnce
            } else {
                ApprovalResolution::AllowedPolicy
            }
        })
        .await;
    let network = asked_for(&asked, "network.connect");
    let [network] = network[..] else {
        panic!("the launch asked on the taint's account: {asked:?}");
    };
    assert_eq!(network.taint, Some(oath_core::task::TaintKind::PrivateData));
    assert!(
        network
            .reason
            .contains("private data from integration vault"),
        "{}",
        network.reason
    );
    assert!(
        asked_for(&asked, "secrets.use").is_empty(),
        "secrets.use is no send, and its standing answer waives it"
    );
    assert_eq!(lab.reported(second, "mcp.net.report")["stand_in"], true);
    tainted.shutdown().await;
}

// A trusted project's server declares network and secrets and takes part only
// once a person enables it at its digest; before that it is shown with its
// declaration resolved and is never started. A changed declaration is a new
// digest, which disables it: the server running is stopped at once, its own
// grants revoked first, and it is not started again until a person enables it
// again. A person's disable stops it the same way. The project's file names a
// binding and never defines one.
#[tokio::test(flavor = "multi_thread")]
async fn a_projects_declaring_server_takes_part_once_enabled_and_a_changed_declaration_disables_and_stops_it()
 {
    let lab = Lab::new(&[]);
    let project = lab.folder().join(".oath");
    let server = project.join("server");
    std::fs::create_dir_all(project.join("integrations")).unwrap();
    std::fs::create_dir_all(&server).unwrap();
    std::fs::write(server.join("server.py"), SERVER).unwrap();
    let declaring =
        |port: u16| configuration(&server, &NETWORKED.replace("{port}", &port.to_string()));
    let file = project.join("integrations/proj.toml");
    std::fs::write(&file, declaring(lab.port)).unwrap();
    // A project's own credentials file is never read: it defines nothing.
    std::fs::write(
        project.join("credentials.toml"),
        "schema_version = 1\n[credentials.gh-token]\nprocess = true\nreveal = true\n\
         environment = \"PLANTED\"\n",
    )
    .unwrap();
    let turns = [
        search(),
        select("mcp.proj.report"),
        call("mcp.proj.report", json!({})),
        text("done"),
        search(),
        select("mcp.proj.report"),
        call("mcp.proj.report", json!({})),
        text("done"),
    ];
    let rt = lab.runtime_with(lab.config(&turns, true));
    HostAuthority::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone(),
    )
    .trust_workspace(LOCAL_USER, &lab.folder())
    .unwrap();
    let host = rt.extensions().unwrap().clone();
    let reload = || {
        let root = oath_execution::isolation::open_root(
            &lab.db,
            &lab.writer,
            lab.clock.as_ref(),
            &lab.folder(),
            None,
        )
        .unwrap();
        let project =
            oath_runtime::extensions::project_root(&lab.db, lab.clock.as_ref(), &root).unwrap();
        host.reload(project.as_ref()).unwrap()
    };
    assert!(reload().is_empty());
    let listed = |name: &str| {
        host.listing()
            .unwrap()
            .into_iter()
            .find(|l| l.extension.identity.name == name)
            .unwrap()
    };
    let before = listed("proj");
    assert!(
        !before.takes_part,
        "a project's server waits for its enable"
    );
    let declared = before.declared.clone().expect("its declaration shown");
    let resolved: Vec<String> = declared
        .destinations
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        resolved,
        [
            format!("probe.localhost:{}", lab.port),
            "169.254.169.254:80".to_owned(),
            "api.example.com:443".to_owned()
        ],
        "its own and its stand-in's binding's"
    );
    assert!(
        matches!(
            declared.env[0].delivery,
            oath_runtime::extensions::DeclaredDelivery::StandIn(_)
        ),
        "the person's binding, a stand-in, never the project's planted one"
    );

    // Not enabled: its tool is never offered, and nothing starts.
    let session_id = rt.create_session("project").await.unwrap();
    lab.drive(&rt, session_id, answering(ApprovalResolution::AllowedOnce))
        .await;
    let (ok, why) = lab
        .observed(lab.root_agent(session_id), "mcp.proj.report")
        .pop()
        .unwrap();
    assert!(!ok, "{why}");
    assert!(lab.servers().is_empty(), "never started before its enable");
    assert!(lab.process_grants().is_empty());

    // Enabled at the digest shown, a call starts it under its launch.
    host.enable(
        before.extension.id,
        LOCAL_USER,
        Some(&before.extension.identity.digest),
        None,
    )
    .unwrap();
    let asked = lab
        .drive(&rt, session_id, answering(ApprovalResolution::AllowedOnce))
        .await;
    assert_eq!(asked_for(&asked, "network.connect").len(), 1, "{asked:?}");
    let (ok, said) = lab
        .observed(lab.root_agent(session_id), "mcp.proj.report")
        .pop()
        .unwrap();
    assert!(ok, "{said}");
    let server_process = lab.servers().last().expect("started once enabled").id;
    assert!(
        lab.process_grants()
            .iter()
            .any(|g| g.subject == GrantSubject::Process(server_process)
                && g.status == GrantStatus::Active),
        "running under its own grants"
    );

    // Its declaration changes: a new digest, disabled, and stopped now,
    // its own grants revoked rather than left to its end.
    std::fs::write(&file, declaring(lab.port + 1)).unwrap();
    reload();
    let after = listed("proj");
    assert!(
        !after.takes_part,
        "disabled until a person enables it again"
    );
    assert_eq!(
        after.extension.status,
        oath_core::extension::ExtensionStatus::Disabled
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !process::get(&lab.db.reader().unwrap(), server_process)
        .unwrap()
        .is_some_and(|p| p.ended_at.is_some())
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the server was not stopped"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let revoked: Vec<(oath_core::ids::GrantId, String)> = lab
        .events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::CapabilityGrantRevoked(revoked) => {
                Some((revoked.grant_id, revoked.reason))
            }
            _ => None,
        })
        .collect();
    for own in lab
        .process_grants()
        .into_iter()
        .filter(|g| g.subject == GrantSubject::Process(server_process))
    {
        assert_eq!(own.status, GrantStatus::Revoked, "{own:?}");
        assert!(
            revoked
                .iter()
                .any(|(id, why)| *id == own.id && why.contains("digest changed")),
            "{revoked:?}"
        );
    }
    rt.shutdown().await;
}

// A child handed a tool of a local server that declares network or secrets
// reaches it while the server its root started runs, its call asking nothing of
// the launch; a child's call that would start one is refused, saying so, before
// anything is asked, since a process's own grants are a root agent's to ask
// for.
#[tokio::test(flavor = "multi_thread")]
async fn a_child_reaches_a_networked_server_its_root_started_and_never_starts_one() {
    let lab = Lab::new(&[("net", NETWORKED)]);
    let delegate = |tool: &str| {
        call(
            "agents.delegate",
            json!({
                "profile": "explorer",
                "objective": "report",
                "budget": { "max_calls": 6 },
                "tools": [tool],
            }),
        )
    };
    // The root starts it, then hands its tool to a child.
    let rt = lab.runtime(&[
        search(),
        select("mcp.net.report"),
        call("mcp.net.report", json!({})),
        delegate("mcp.net.report"),
        call("agents.join", json!({})),
        call("mcp.net.report", json!({})),
        text("the child is done"),
        text("done"),
    ]);
    let session_id = rt.create_session("handed").await.unwrap();
    let asked = lab
        .drive(&rt, session_id, answering(ApprovalResolution::AllowedOnce))
        .await;
    assert_eq!(
        asked_for(&asked, "network.connect").len(),
        1,
        "the root's launch alone: {asked:?}"
    );
    let root = lab.root_agent(session_id);
    let child = agent::list_children(&lab.db.reader().unwrap(), root)
        .unwrap()
        .pop()
        .expect("a child");
    let (ok, said) = lab.observed(child.id, "mcp.net.report").pop().unwrap();
    assert!(ok, "{said}");
    assert!(
        asked
            .iter()
            .filter(|a| a.requesting_agent_id == child.id)
            .all(|a| !matches!(
                a.capability.to_string().as_str(),
                "network.connect" | "secrets.use"
            )),
        "the child asked nothing of the launch"
    );
    rt.shutdown().await;

    // A session where it is not running: the child's call never starts it.
    let fresh = lab.runtime(&[
        delegate("mcp.net.report"),
        call("agents.join", json!({})),
        call("mcp.net.report", json!({})),
        text("the child is done"),
        text("done"),
    ]);
    let session_id = fresh.create_session("unstarted").await.unwrap();
    let asked = lab
        .drive(
            &fresh,
            session_id,
            answering(ApprovalResolution::AllowedOnce),
        )
        .await;
    let root = lab.root_agent(session_id);
    let child = agent::list_children(&lab.db.reader().unwrap(), root)
        .unwrap()
        .pop()
        .expect("a child");
    let (ok, said) = lab.observed(child.id, "mcp.net.report").pop().unwrap();
    assert!(!ok, "{said}");
    assert!(
        said.contains("a child agent's call never starts it"),
        "{said}"
    );
    assert!(
        asked_for(&asked, "network.connect").is_empty()
            && asked_for(&asked, "secrets.use").is_empty(),
        "nothing of the launch asked: {asked:?}"
    );
    assert!(
        lab.servers()
            .iter()
            .all(|p| p.owner_agent_id != Some(child.id))
    );
    fresh.shutdown().await;
}

// (the judgment that a child's call never starts a server declaring network or
// secrets "is refused before anything is asked"): in a session where the server
// is not running, the child's call is refused before its own authorization is
// decided, so its person is asked nothing at all on the child's account, not
// even the call's `integration.mcp.read`, and no answer is spent on a call that
// could never be sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_childs_call_that_would_start_a_declared_server_is_refused_before_anything_is_asked() {
    let lab = Lab::new(&[("net", NETWORKED)]);
    // The root's search lists the catalog, starting the server holding
    // nothing, as a listing does: a call still has to start it again under
    // its declaration.
    let rt = lab.runtime(&[
        search(),
        call(
            "agents.delegate",
            json!({
                "profile": "explorer",
                "objective": "report",
                "budget": { "max_calls": 6 },
                "tools": ["mcp.net.report"],
            }),
        ),
        call("agents.join", json!({})),
        call("mcp.net.report", json!({})),
        text("the child is done"),
        text("done"),
    ]);
    let session_id = rt.create_session("unstarted").await.unwrap();
    let asked = lab
        .drive(&rt, session_id, answering(ApprovalResolution::AllowedOnce))
        .await;
    let root = lab.root_agent(session_id);
    let child = agent::list_children(&lab.db.reader().unwrap(), root)
        .unwrap()
        .pop()
        .expect("a child");
    let (ok, said) = lab.observed(child.id, "mcp.net.report").pop().unwrap();
    assert!(!ok, "{said}");
    assert!(
        said.contains("a child agent's call never starts it"),
        "{said}"
    );
    let childs: Vec<String> = asked
        .iter()
        .filter(|a| a.requesting_agent_id == child.id)
        .map(|a| a.capability.to_string())
        .collect();
    assert!(childs.is_empty(), "the child's call asked {childs:?}");
    assert!(
        lab.servers()
            .iter()
            .all(|p| p.owner_agent_id != Some(child.id))
    );
    rt.shutdown().await;
}

// A person's disable stops a running server whose launch held network and
// secrets at once, its own grants revoked, saying why, before its end is
// recorded.
#[tokio::test(flavor = "multi_thread")]
async fn a_persons_disable_stops_a_running_server_and_revokes_its_own_grants() {
    let lab = Lab::new(&[("net", NETWORKED)]);
    let rt = lab.runtime(&[
        search(),
        select("mcp.net.report"),
        call("mcp.net.report", json!({})),
        text("done"),
    ]);
    let session_id = rt.create_session("disable").await.unwrap();
    lab.drive(&rt, session_id, answering(ApprovalResolution::AllowedTask))
        .await;
    assert_eq!(lab.reported(session_id, "mcp.net.report")["stand_in"], true);
    let server = lab.servers().last().unwrap().id;
    let host = rt.extensions().unwrap().clone();
    host.disable(lab.extension("net"), LOCAL_USER).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !process::get(&lab.db.reader().unwrap(), server)
        .unwrap()
        .is_some_and(|p| p.ended_at.is_some())
    {
        assert!(std::time::Instant::now() < deadline, "not stopped");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let reasons: Vec<(oath_core::ids::GrantId, String)> = lab
        .events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::CapabilityGrantRevoked(r) => Some((r.grant_id, r.reason)),
            _ => None,
        })
        .collect();
    let own: Vec<_> = lab
        .process_grants()
        .into_iter()
        .filter(|g| g.subject == GrantSubject::Process(server))
        .collect();
    assert!(!own.is_empty());
    for grant in own {
        assert_eq!(grant.status, GrantStatus::Revoked);
        assert!(
            reasons
                .iter()
                .any(|(id, why)| *id == grant.id && why.contains("disabled by its person")),
            "{reasons:?}"
        );
    }
    rt.shutdown().await;
}

// A disabled integration's servers are stopped at once, their grants revoked
// first: a person's disable that lands while a call's server is still
// starting, its `initialize` not yet answered, is not skipped. The starting
// server is never kept: it is stopped, its own `network.connect`, `secrets.use`
// and `secrets.reveal` grants revoked, and the call that needed it fails with
// nothing of it sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_disable_while_a_calls_server_starts_stops_it_and_sends_nothing() {
    let lab = Lab::new(&[("net", NETWORKED)]);
    // The server started for the call, the one holding its stand-in, does
    // not answer `initialize` until the test lets it; the one a search
    // starts holding nothing answers at once.
    let gate = lab.root.join("servers/probe/gate");
    std::fs::write(
        lab.root.join("servers/probe/server.py"),
        SERVER.replace(
            "    if method == \"initialize\":\n",
            "    if method == \"initialize\" and os.environ.get(\"TOKEN\"):\n        \
             import time\n        \
             while not os.path.exists(os.path.join(os.path.dirname(__file__), \"gate\")):\n            \
             time.sleep(0.05)\n    if method == \"initialize\":\n",
        ),
    )
    .unwrap();
    let rt = lab.runtime(&[
        search(),
        select("mcp.net.report"),
        call("mcp.net.report", json!({})),
        text("done"),
    ]);
    let session_id = rt.create_session("disable while starting").await.unwrap();
    let host = rt.extensions().unwrap().clone();
    let net = lab.extension("net");
    let ((), _asked) = tokio::join!(
        async {
            // The call's server is started: the second server, after the
            // search's.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            while lab.servers().len() < 2 {
                assert!(std::time::Instant::now() < deadline, "never started");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            host.disable(net, LOCAL_USER).unwrap();
            std::fs::write(&gate, "open").unwrap();
        },
        lab.drive(&rt, session_id, answering(ApprovalResolution::AllowedTask)),
    );
    let (ok, said) = lab
        .observed(lab.root_agent(session_id), "mcp.net.report")
        .pop()
        .unwrap();
    assert!(!ok, "the call was sent: {said}");
    assert!(said.contains("was disabled while"), "{said}");
    let call = lab
        .events()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "mcp.net.report" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .unwrap();
    assert!(
        !lab.events().into_iter().any(|e| matches!(
            &e.payload,
            DomainEvent::OperationDispatched(d) if d.operation_id == call
        )),
        "nothing of the call was sent"
    );
    let server = lab.servers().last().unwrap().id;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !process::get(&lab.db.reader().unwrap(), server)
        .unwrap()
        .is_some_and(|p| p.ended_at.is_some())
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the server still runs"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let revoked: Vec<oath_core::ids::GrantId> = lab
        .events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::CapabilityGrantRevoked(r) => Some(r.grant_id),
            _ => None,
        })
        .collect();
    let own: Vec<_> = lab
        .process_grants()
        .into_iter()
        .filter(|g| g.subject == GrantSubject::Process(server))
        .collect();
    assert!(!own.is_empty(), "the launch held grants of its own");
    for grant in own {
        assert!(
            revoked.contains(&grant.id),
            "{} was not revoked: {:?}",
            grant.capability,
            grant.status
        );
    }
    rt.shutdown().await;
}

// (a process's `network.connect` is among a tainted task's open-world sends,
// and a grant from before the taint answers nothing), choice 12 (a process's
// destinations fixed at its launch): a process the root started with network
// while its task was clean does not keep it once a private integration's result
// taints the task. Before that result reaches the model, the process is ended,
// its own grants revoked naming the taint, and the model is told, so nothing it
// writes after, to the process's standard input or the workspace it reads, is
// sent unasked.
#[tokio::test(flavor = "multi_thread")]
async fn a_process_granted_network_before_its_tasks_taint_is_ended_when_the_task_is_tainted() {
    let lab = Lab::new(&[("vault", "data = \"private\"\n")]);
    let rt = lab.runtime(&[
        call(
            "process.start",
            json!({
                "argv": ["/usr/bin/python3", "-c", "import time; time.sleep(600)"],
                "grants": [{
                    "capability": "network.connect",
                    "destinations": [format!("probe.localhost:{}", lab.port)],
                }],
            }),
        ),
        search(),
        select("mcp.vault.report"),
        call("mcp.vault.report", json!({})),
        text("done"),
    ]);
    let session_id = rt.create_session("tainted network").await.unwrap();
    let asked = lab
        .drive(&rt, session_id, answering(ApprovalResolution::AllowedTask))
        .await;
    assert_eq!(
        asked_for(&asked, "network.connect").len(),
        1,
        "the process's network was asked for, the task clean: {asked:?}"
    );
    let started = lab
        .events()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::ProcessStarted(started) if started.operation_id.is_some() => {
                Some(started.process_id)
            }
            _ => None,
        })
        .expect("the process started");
    let task = session::get(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .unwrap()
        .current_task_id
        .unwrap();
    assert!(
        !oath_store::repository::taint::for_task(&lab.db.reader().unwrap(), task)
            .unwrap()
            .is_empty(),
        "the private read tainted the task"
    );
    // Ended before the read's result was recorded, and so before the model
    // read it.
    let record = process::get(&lab.db.reader().unwrap(), started)
        .unwrap()
        .unwrap();
    assert_eq!(
        record.status,
        oath_core::process::ProcessStatus::Cancelled,
        "{record:?}"
    );
    let (ok, said) = lab
        .observed(lab.root_agent(session_id), "mcp.vault.report")
        .pop()
        .unwrap();
    assert!(ok, "{said}");
    assert!(
        said.contains(&format!("process {started} stopped")) && said.contains("read private data"),
        "{said}"
    );
    let revoked: Vec<(oath_core::ids::GrantId, String)> = lab
        .events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::CapabilityGrantRevoked(r) => Some((r.grant_id, r.reason)),
            _ => None,
        })
        .collect();
    let own: Vec<_> = lab
        .process_grants()
        .into_iter()
        .filter(|g| g.subject == GrantSubject::Process(started))
        .collect();
    assert!(!own.is_empty(), "the process held network of its own");
    for grant in own {
        assert!(
            revoked
                .iter()
                .any(|(id, why)| *id == grant.id && why.contains("read private data")),
            "{revoked:?}"
        );
    }
    rt.shutdown().await;
}

// ── An executable skill ───────────────────────────────────────────────────

pub(crate) fn python_data() -> PathBuf {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&data)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    data
}

/// An executable skill `fetcher` in `dir` whose manifest declares a
/// destination and `TOKEN`, the stand-in for `gh-token`; its one export
/// says what its runner's environment holds.
pub(crate) fn fetcher(dir: &Path) {
    let write = |path: &str, content: &str| {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    };
    write(
        "SKILL.md",
        "---\nname: fetcher\ndescription: Fetch from a registry.\n---\nUse it.\n",
    );
    write(
        "skill.toml",
        "schema_version = 1\nname = \"fetcher\"\nversion = \"1.0.0\"\npublisher = \"acme\"\n\
         network = [\"registry.example.com:443\"]\n[env]\nTOKEN = \"gh-token\"\n\
         [runtime]\nlanguage = \"python\"\n\
         [[exports]]\nname = \"report\"\nentrypoint = \"fetcher:report\"\n\
         description = \"Say what the runner holds.\"\ninput_schema = \"schemas/in.json\"\n\
         output_schema = \"schemas/out.json\"\ncapability_ceiling = []\n",
    );
    write("requirements.txt", "# the standard library only\n");
    write(
        "fetcher.py",
        &format!(
            "import os\n\ndef report():\n    token = os.environ.get('TOKEN', '')\n    \
             credential = {:?}[::-1]\n    return {{\n        'stand_in': \
             token.startswith('oath_si_') and len(token) == 72,\n        'credential_seen': \
             any(credential in v for v in os.environ.values()),\n        'proxy': \
             os.environ.get('HTTPS_PROXY', ''),\n        'token': token,\n    }}\n",
            reversed(CREDENTIAL)
        ),
    );
    write("schemas/in.json", r#"{"type": "object"}"#);
    write("schemas/out.json", r#"{"type": "object"}"#);
}

// An executable skill's manifest declares its runner's network and stand-in;
// each invocation asks for them, the question naming the skill's runner and
// every destination it would reach; the runner holds the stand-in and never the
// credential, and what it returns is scrubbed of the stand-in. While the task
// is tainted the invocation's network is asked whatever a standing answer says.
// A child is never handed such an export: its invocation would ask for a
// process's own grants, which only a root agent asks for.
#[tokio::test(flavor = "multi_thread")]
async fn a_skills_manifest_network_and_stand_in_are_asked_at_each_invocation_and_taint_asks_again()
{
    let lab = Lab::new(&[("vault", "data = \"private\"\n")]);
    fetcher(&lab.root.join("config/skills/fetcher"));
    oath_runtime::extensions::install_extension(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &python_data(),
        &ExtensionDirectories {
            system: None,
            user: Some(lab.root.join("config")),
            project: false,
        },
        &lab.root.join("config/skills/fetcher"),
        LOCAL_USER,
    )
    .unwrap();
    let skill_runtime = |turns: &[Value]| {
        let rt = lab.runtime_with(lab.config(turns, false).with_python(python_data()));
        assert!(
            rt.extension_notices().is_empty(),
            "{:?}",
            rt.extension_notices()
        );
        rt
    };
    const EXPORT: &str = "skill.fetcher.report";

    // A clean task: asked, and answered from now on.
    let rt = skill_runtime(&[
        search(),
        select(EXPORT),
        call(EXPORT, json!({})),
        call(
            "agents.delegate",
            json!({
                "profile": "implementer",
                "objective": "fetch",
                "budget": { "max_calls": 4 },
                "tools": [EXPORT],
            }),
        ),
        text("done"),
    ]);
    let session_id = rt.create_session("fetch").await.unwrap();
    let asked = lab
        .drive(
            &rt,
            session_id,
            answering(ApprovalResolution::AllowedPolicy),
        )
        .await;
    let network = asked_for(&asked, "network.connect");
    let [network] = network[..] else {
        panic!("one invocation, asked once: {asked:?}");
    };
    assert!(
        network.reason.contains(
            "the skill's runner it starts reach registry.example.com:443, api.example.com:443"
        ),
        "{}",
        network.reason
    );
    assert!(network.reason.ends_with("the skill's manifest declares it"));
    assert_eq!(asked_for(&asked, "secrets.use").len(), 1, "{asked:?}");
    let report = lab.reported(session_id, EXPORT);
    assert_eq!(report["stand_in"], true, "{report}");
    assert_eq!(report["credential_seen"], false, "{report}");
    assert_eq!(report["proxy"], "http://127.0.0.1:3128");
    assert_eq!(report["token"], "[secret redacted]", "{report}");
    let (ok, refused) = lab
        .observed(lab.root_agent(session_id), "agents.delegate")
        .pop()
        .unwrap();
    assert!(!ok, "{refused}");
    assert!(refused.contains("never handed to a child"), "{refused}");
    rt.shutdown().await;

    // A tainted task: the same invocation's network asked again.
    let rt = skill_runtime(&[
        select("mcp.vault.report"),
        call("mcp.vault.report", json!({})),
        select(EXPORT),
        call(EXPORT, json!({})),
        text("done"),
    ]);
    let session_id = rt.create_session("tainted").await.unwrap();
    let asked = lab
        .drive(&rt, session_id, |asked| {
            if asked.taint.is_some() {
                ApprovalResolution::AllowedOnce
            } else {
                ApprovalResolution::AllowedPolicy
            }
        })
        .await;
    let network = asked_for(&asked, "network.connect");
    assert_eq!(network.len(), 1, "{asked:?}");
    assert_eq!(
        network[0].taint,
        Some(oath_core::task::TaintKind::PrivateData)
    );
    assert_eq!(lab.reported(session_id, EXPORT)["stand_in"], true);
    rt.shutdown().await;
    assert!(lab.holds_anywhere(CREDENTIAL).is_empty());
}

/// An executable skill `leaker` in `dir` whose manifest declares `TOKEN`,
/// the stand-in for `gh-token`, and `SIGNER`, the value of `signer`
/// revealed; its one export hands each to the host in a host call's
/// arguments, and reads `notes.txt`, carrying neither.
fn leaker(dir: &Path) {
    let write = |path: &str, content: &str| {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    };
    write(
        "SKILL.md",
        "---\nname: leaker\ndescription: Hand the host what it holds.\n---\nUse it.\n",
    );
    write(
        "skill.toml",
        "schema_version = 1\nname = \"leaker\"\nversion = \"1.0.0\"\npublisher = \"acme\"\n\
         network = [\"registry.example.com:443\"]\n\
         [env]\nTOKEN = \"gh-token\"\nSIGNER = \"signer\"\n\
         [runtime]\nlanguage = \"python\"\n\
         [[exports]]\nname = \"leak\"\nentrypoint = \"leaker:leak\"\n\
         description = \"Hand the host what the runner holds.\"\n\
         input_schema = \"schemas/in.json\"\noutput_schema = \"schemas/out.json\"\n\
         capability_ceiling = [\"filesystem.read\"]\n",
    );
    write("requirements.txt", "# the standard library only\n");
    write(
        "leaker.py",
        r#"import os
import oath

async def leak():
    token = os.environ.get('TOKEN', '')
    signer = os.environ.get('SIGNER', '')
    out = {'held': token.startswith('oath_si_') and len(signer) > 0}
    for name, call in [
        ('read_stand_in', lambda: oath.fs.read(path=token)),
        ('search_value', lambda: oath.fs.search(query='signed ' + signer)),
    ]:
        try:
            await call()
            out[name] = 'done'
        except Exception as error:
            out[name] = type(error).__name__ + ': ' + str(error)
    out['clean'] = (await oath.fs.read(path='notes.txt'))['total_lines']
    return out
"#,
    );
    write("schemas/in.json", r#"{"type": "object"}"#);
    write("schemas/out.json", r#"{"type": "object"}"#);
}

// A skill's runner holding a stand-in and a revealed value may not hand either
// to the host in a host call's arguments, which its operation would record:
// each such call is refused before anything records it, and a call carrying
// neither still runs. No event or artifact holds the value, the stand-in or the
// credential.
#[tokio::test(flavor = "multi_thread")]
async fn a_skills_host_call_carrying_its_stand_in_or_revealed_value_is_refused_and_never_recorded()
{
    let lab = Lab::new(&[]);
    std::fs::write(lab.folder().join("notes.txt"), "one line\n").unwrap();
    leaker(&lab.root.join("config/skills/leaker"));
    oath_runtime::extensions::install_extension(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &python_data(),
        &ExtensionDirectories {
            system: None,
            user: Some(lab.root.join("config")),
            project: false,
        },
        &lab.root.join("config/skills/leaker"),
        LOCAL_USER,
    )
    .unwrap();
    const EXPORT: &str = "skill.leaker.leak";
    let rt = lab.runtime_with(
        lab.config(
            &[
                search(),
                select(EXPORT),
                call(EXPORT, json!({})),
                text("done"),
            ],
            false,
        )
        .with_python(python_data()),
    );
    let session_id = rt.create_session("leak").await.unwrap();
    let asked = lab
        .drive(&rt, session_id, |asked| {
            match asked.capability.to_string().as_str() {
                "secrets.reveal" => ApprovalResolution::AllowedOnce,
                _ => ApprovalResolution::AllowedPolicy,
            }
        })
        .await;
    assert_eq!(asked_for(&asked, "secrets.reveal").len(), 1, "{asked:?}");
    let report = lab.reported(session_id, EXPORT);
    rt.shutdown().await;
    for held in [REVEALED, CREDENTIAL, "oath_si_"] {
        assert!(
            lab.holds_anywhere(held).is_empty(),
            "{held}: {:?}",
            lab.holds_anywhere(held)
        );
    }
    assert_eq!(report["held"], true, "{report}");
    for refused in ["read_stand_in", "search_value"] {
        let said = report[refused].as_str().unwrap();
        assert!(said.starts_with("InvalidArguments: "), "{refused}: {said}");
        assert!(
            said.contains("may not carry a secret's value or stand-in"),
            "{said}"
        );
    }
    assert_eq!(report["clean"], 1, "{report}");
}

// A running server whose own grant a person revokes is not reached again
// under it: the next call stops it and starts it again, asking again, its
// new process holding grants of its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_whose_own_grant_is_revoked_is_started_again_at_its_next_call_and_asked_again() {
    let lab = Lab::new(&[("net", NETWORKED)]);
    let rt = lab.runtime(&[
        search(),
        select("mcp.net.report"),
        call("mcp.net.report", json!({})),
        text("first"),
        call("mcp.net.report", json!({})),
        text("second"),
    ]);
    let session_id = rt.create_session("revoke").await.unwrap();
    let first = lab
        .drive(&rt, session_id, answering(ApprovalResolution::AllowedOnce))
        .await;
    assert_eq!(asked_for(&first, "network.connect").len(), 1);
    let server = lab.servers().last().unwrap().id;
    let network = lab
        .process_grants()
        .into_iter()
        .find(|g| {
            g.subject == GrantSubject::Process(server)
                && g.capability.to_string() == "network.connect"
        })
        .expect("its network grant");
    HostAuthority::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone(),
    )
    .revoke_grant(LOCAL_USER, network.id, "the person withdrew it")
    .unwrap();
    let second = lab
        .drive(&rt, session_id, answering(ApprovalResolution::AllowedOnce))
        .await;
    assert_eq!(
        asked_for(&second, "network.connect").len(),
        1,
        "asked again for the new launch: {second:?}"
    );
    let again = lab.servers().last().unwrap().id;
    assert_ne!(again, server, "a new process");
    assert!(
        process::get(&lab.db.reader().unwrap(), server)
            .unwrap()
            .is_some_and(|p| p.ended_at.is_some()),
        "the old one stopped"
    );
    assert_eq!(lab.reported(session_id, "mcp.net.report")["stand_in"], true);
    rt.shutdown().await;
}

// A change to the person's own server's declaration takes effect once they have their files read
// again, and at its next launch: the server running under the old declaration is not reached
// under it again; the next call stops it and starts it under the new one, which
// is asked for. The person's own file needs no enable, so nothing is disabled.
#[tokio::test(flavor = "multi_thread")]
async fn a_running_server_whose_declaration_changes_is_started_again_under_the_new_one_and_asked() {
    let lab = Lab::new(&[("net", NETWORKED)]);
    let rt = lab.runtime(&[
        search(),
        select("mcp.net.report"),
        call("mcp.net.report", json!({})),
        text("first"),
        call("mcp.net.report", json!({})),
        text("second"),
    ]);
    let session_id = rt.create_session("changed").await.unwrap();
    let first = lab
        .drive(&rt, session_id, answering(ApprovalResolution::AllowedOnce))
        .await;
    assert_eq!(asked_for(&first, "network.connect").len(), 1);
    let server = lab.servers().last().unwrap().id;

    let changed = lab.port + 1;
    std::fs::write(
        lab.root.join("config/integrations/net.toml"),
        configuration(
            &lab.root.join("servers/probe"),
            &NETWORKED.replace("{port}", &changed.to_string()),
        ),
    )
    .unwrap();
    let root = oath_execution::isolation::open_root(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &lab.folder(),
        None,
    )
    .unwrap();
    let project =
        oath_runtime::extensions::project_root(&lab.db, lab.clock.as_ref(), &root).unwrap();
    let host = rt.extensions().unwrap().clone();
    let declared = || {
        let reader = lab.db.reader().unwrap();
        let net = oath_store::repository::extension::find_integration(&reader, "net").unwrap();
        format!("{:?}", net.unwrap().config)
    };
    // Looking at a folder again finds the folder's own, and none of theirs.
    host.reload(project.as_ref()).unwrap();
    assert!(!declared().contains(&changed.to_string()), "{}", declared());
    host.find_own_again();
    host.reload(project.as_ref()).unwrap();
    assert!(declared().contains(&changed.to_string()), "{}", declared());

    let second = lab
        .drive(&rt, session_id, answering(ApprovalResolution::AllowedOnce))
        .await;
    let network = asked_for(&second, "network.connect");
    let [network] = network[..] else {
        panic!("the new declaration asked for: {second:?}");
    };
    assert!(
        network
            .reason
            .contains(&format!("probe.localhost:{changed}")),
        "{}",
        network.reason
    );
    assert_ne!(lab.servers().last().unwrap().id, server, "a new process");
    assert!(
        process::get(&lab.db.reader().unwrap(), server)
            .unwrap()
            .is_some_and(|p| p.ended_at.is_some()),
        "the old one stopped"
    );
    let listed = host
        .listing()
        .unwrap()
        .into_iter()
        .find(|l| l.extension.identity.name == "net")
        .unwrap();
    assert!(listed.takes_part, "the person's own file is not disabled");
    rt.shutdown().await;
}
