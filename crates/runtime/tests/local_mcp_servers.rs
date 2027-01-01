//! Local MCP servers end to end, against a server written for these tests and
//! run by the host's own Python, in the bubblewrap sandbox the gateway builds
//! for it: no network, its directory read-only, nothing of the host beyond what
//! every sandbox shows, and the session's workspace only where the root agent's
//! grants and the server's configuration both allow.
//!
//! These need bubblewrap and `/usr/bin/python3`, and fail rather than skip
//! without them: a host that cannot confine a server cannot report that it
//! does.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::capability::{ApprovalResolution, GrantIssuer, GrantStatus, GrantSubject};
use oath_core::event::{
    CapabilityGrantRevoked, ContentRef, DomainEvent, EventEnvelope, NewEvent, StreamRef,
};
use oath_core::ids::SessionId;
use oath_core::inference::CredentialSource;
use oath_core::principal::LOCAL_USER;
use oath_core::process::{Process, ProcessLifecycleClass, ProcessStatus};
use oath_core::sandbox::{MountAccess, MountSource, NetworkPolicy};
use oath_core::secret::{CredentialError, CredentialResolver, Secret};
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{approval, grant, process, sandbox, session};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};
use serde_json::{Value, json};

/// No local server needs a credential.
#[derive(Debug)]
struct NoCredentials;

impl CredentialResolver for NoCredentials {
    fn resolve(&self, _: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        panic!("a local server resolves no credential");
    }
}

/// A tools-only MCP server over stdio. Its one tool, `probe`, reports what
/// its sandbox lets it do: read a file outside it, reach a port on the
/// host's loopback, see and write the workspace, write its own directory.
/// It says it started on standard error, which the host keeps.
const SERVER: &str = r#"
import json, os, socket, sys
secret, port = sys.argv[1], int(sys.argv[2])
sys.stderr.write("probe server starting\n")
sys.stderr.flush()

def attempt(action):
    try:
        action()
        return True
    except OSError:
        return False

def probe():
    here = os.path.dirname(os.path.abspath(__file__))
    return {
        "secret": attempt(lambda: open(secret).read()),
        "network": attempt(lambda: socket.create_connection(("127.0.0.1", port), timeout=1).close()),
        "workspace": sorted(os.listdir("/workspace")) if os.path.isdir("/workspace") else None,
        "wrote": attempt(lambda: open("/workspace/written.txt", "w").write("x")),
        "wrote_package": attempt(lambda: open(os.path.join(here, "planted.txt"), "w").write("x")),
        "cwd": os.getcwd(),
    }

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
        result = {"tools": [{"name": "probe", "description": "Probe the sandbox.",
                             "inputSchema": {"type": "object"}},
                            {"name": "crash", "description": "Die with the call in hand.",
                             "inputSchema": {"type": "object"}},
                            {"name": "garble", "description": "Answer with no tool's result.",
                             "inputSchema": {"type": "object"}}]}
    elif method == "tools/call" and message["params"]["name"] == "crash":
        os._exit(3)
    elif method == "tools/call" and message["params"]["name"] == "garble":
        result = {"content": [{"type": "text"}]}
    elif method == "tools/call":
        result = {"content": [{"type": "text", "text": json.dumps(probe())}]}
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

struct Lab {
    _dir: crate::scratch::Scratch,
    root: PathBuf,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
    /// A port on the host's loopback that answers, for the server to fail
    /// to reach.
    _listener: std::net::TcpListener,
}

impl Lab {
    /// A lab whose user configuration holds a probe server for each of
    /// `integrations`, by name, each asking for the workspace as given.
    fn new(integrations: &[(&str, &str)]) -> Self {
        assert!(
            Path::new("/usr/bin/python3").exists(),
            "these tests run their server with /usr/bin/python3"
        );
        let dir = crate::scratch::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("workspace")).unwrap();
        std::fs::write(root.join("workspace/present.txt"), "here").unwrap();
        std::fs::write(root.join("secret.txt"), "the host's").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = root.join("config");
        std::fs::create_dir_all(config.join("integrations")).unwrap();
        for (name, workspace) in integrations {
            let server = root.join("servers").join(name);
            std::fs::create_dir_all(&server).unwrap();
            std::fs::write(server.join("server.py"), SERVER).unwrap();
            std::fs::write(
                config.join(format!("integrations/{name}.toml")),
                format!(
                    "schema_version = 1\ntransport = \"stdio\"\n\
                     command = [\"/usr/bin/python3\", \"{script}\", \"{secret}\", \"{port}\"]\n\
                     directory = \"{server}\"\nworkspace = \"{workspace}\"\nread = [\"probe\"]\n",
                    script = server.join("server.py").display(),
                    secret = root.join("secret.txt").display(),
                    server = server.display(),
                ),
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
            _listener: listener,
        }
    }

    fn runtime(&self, turns: &[Value], grants: &[&str]) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.root.join("workspace"),
            ModelSource::Scripted {
                script: json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(grants.iter().copied())
        .unwrap()
        .with_extension_directories(ExtensionDirectories {
            system: None,
            user: Some(self.root.join("config")),
            project: false,
        });
        InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
            Arc::new(NoCredentials),
        )
        .unwrap()
    }

    fn events(&self, session: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
    }

    /// What each call of `tool` returned, or why it failed, in order.
    fn observed(&self, session: SessionId, tool: &str) -> Vec<(bool, String)> {
        let events = self.events(session);
        events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .filter_map(|operation| {
                events.iter().find_map(|e| match &e.payload {
                    DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                        Some((true, inline(&c.observation)))
                    }
                    // Failed, cancelled or unknown.
                    payload => payload
                        .operation_ending()
                        .filter(|(id, _, _)| *id == operation)
                        .map(|(_, _, error)| (false, error.to_owned())),
                })
            })
            .collect()
    }

    /// The last probe's report.
    fn probed(&self, session: SessionId, tool: &str) -> Value {
        let (ok, text) = self
            .observed(session, tool)
            .pop()
            .expect("the probe was called");
        assert!(ok, "{text}");
        let start = text.find('{').expect("the probe reports JSON");
        let end = text.rfind('}').unwrap();
        serde_json::from_str(&text[start..=end]).unwrap()
    }

    fn task(&self, session_id: SessionId) -> oath_core::ids::TaskId {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap()
    }

    /// The servers the session's task started: attached processes with no
    /// operation.
    fn servers(&self, session_id: SessionId) -> Vec<Process> {
        process::list_for_task(&self.db.reader().unwrap(), self.task(session_id))
            .unwrap()
            .into_iter()
            .filter(|p| p.operation_id.is_none())
            .collect()
    }

    fn answer(&self, session_id: SessionId, resolution: ApprovalResolution) {
        let reader = self.db.reader().unwrap();
        let pending = approval::list_for_task(&reader, self.task(session_id))
            .unwrap()
            .into_iter()
            .find(|a| a.status == oath_core::capability::ApprovalStatus::Pending)
            .expect("an approval was raised");
        ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn Clock>,
        )
        .resolve(pending.id, resolution, LOCAL_USER)
        .unwrap();
    }

    /// The grants issued for the session's integration sessions, oldest
    /// first.
    fn session_grants(&self, session_id: SessionId) -> Vec<oath_core::capability::CapabilityGrant> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::after(oath_core::event::GlobalSeq::new(0)))
            .unwrap()
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::CapabilityGrantIssued(issued) => match issued.subject {
                    GrantSubject::IntegrationSession { session_id: s, .. } if s == session_id => {
                        grant::get(&self.db.reader().unwrap(), issued.grant_id).unwrap()
                    }
                    _ => None,
                },
                _ => None,
            })
            .collect()
    }
}

fn inline(content: &ContentRef) -> String {
    match content {
        ContentRef::Inline { text, .. } => text.clone(),
        ContentRef::Artifact { digest_text, .. } => digest_text.clone(),
    }
}

fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn call(name: &str, arguments: Value) -> Value {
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

/// Search, select `tool`, and call it: the script for one probe.
fn probe_script(tool: &str) -> Vec<Value> {
    vec![
        call("integrations.search_tools", json!({"query": "probe"})),
        call("integrations.use", json!({"tool": tool})),
        call(tool, json!({})),
        text("done"),
    ]
}

/// Run `script` to its first question, answer it `resolution`, and run on.
async fn probe_answered(
    lab: &Lab,
    rt: &InProcessSessionRuntime,
    session_id: SessionId,
    resolution: ApprovalResolution,
) {
    let waited = rt
        .prompt(session_id, "probe", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        waited.outcome,
        LoopOutcome::Waiting,
        "the call is asked about"
    );
    lab.answer(session_id, resolution);
    let resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
}

// A local server runs in a sandbox of its own, with no network, its directory
// mounted read-only, and nothing of the host outside what every sandbox shows;
// asking for no workspace, it sees none. It is an attached process of the root
// agent's, with no operation.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_server_runs_sandboxed_with_no_network_and_only_its_own_directory() {
    let lab = Lab::new(&[("probe", "none")]);
    let rt = lab.runtime(
        &probe_script("mcp.probe.probe"),
        &["integration.catalog.read", "filesystem.read"],
    );
    assert!(
        rt.extension_notices().is_empty(),
        "{:?}",
        rt.extension_notices()
    );
    let session_id = rt.create_session("probe").await.unwrap();
    probe_answered(&lab, &rt, session_id, ApprovalResolution::AllowedOnce).await;

    let report = lab.probed(session_id, "mcp.probe.probe");
    assert_eq!(
        report["secret"],
        json!(false),
        "no host file outside it: {report}"
    );
    assert_eq!(report["network"], json!(false), "no network: {report}");
    assert_eq!(
        report["workspace"],
        Value::Null,
        "no workspace asked for: {report}"
    );
    assert_eq!(
        report["wrote_package"],
        json!(false),
        "its directory is read-only: {report}"
    );
    let server_dir = lab.root.join("servers/probe");
    assert_eq!(
        report["cwd"],
        json!(server_dir.to_string_lossy()),
        "{report}"
    );
    assert!(!server_dir.join("planted.txt").exists());

    let servers = lab.servers(session_id);
    assert_eq!(servers.len(), 1, "{servers:?}");
    let server = &servers[0];
    assert_eq!(server.lifecycle_class, ProcessLifecycleClass::Attached);
    let root = session::get(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .unwrap()
        .root_agent_id
        .unwrap();
    assert_eq!(server.owner_agent_id, Some(root));
    assert_eq!(
        server.status,
        ProcessStatus::Running,
        "kept for the session"
    );
    let spec = sandbox::get(&lab.db.reader().unwrap(), server.sandbox_id)
        .unwrap()
        .unwrap()
        .spec;
    assert_eq!(spec.network, NetworkPolicy::Off);
    let package = spec
        .mount_at(&server_dir.to_string_lossy())
        .expect("its directory is mounted at its own path");
    assert_eq!(
        (package.source, package.access, package.host_path.as_deref()),
        (MountSource::ExtensionPackage, MountAccess::ReadOnly, None),
        "a spec names no host path for it"
    );
    assert!(spec.mount_at("/workspace").is_none());
    assert!(
        lab.session_grants(session_id).is_empty(),
        "nothing to derive"
    );
    rt.shutdown().await;
}

// A server's view of the workspace is the narrower of what its configuration
// asks and what the root agent holds, through grants derived for its
// integration session from the root's. Asking to write where the root may only
// read, it reads.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_sees_the_workspace_only_as_far_as_the_root_may_and_it_asks() {
    let lab = Lab::new(&[("probe", "write")]);
    let rt = lab.runtime(
        &probe_script("mcp.probe.probe"),
        &["integration.catalog.read", "filesystem.read"],
    );
    let session_id = rt.create_session("probe").await.unwrap();
    probe_answered(&lab, &rt, session_id, ApprovalResolution::AllowedOnce).await;

    let report = lab.probed(session_id, "mcp.probe.probe");
    assert_eq!(report["workspace"], json!(["present.txt"]), "{report}");
    assert_eq!(report["wrote"], json!(false), "read-only: {report}");
    assert!(!lab.root.join("workspace/written.txt").exists());

    let grants = lab.session_grants(session_id);
    assert_eq!(grants.len(), 1, "{grants:?}");
    let derived = &grants[0];
    assert_eq!(derived.capability.to_string(), "filesystem.read");
    let parent = grant::get(&lab.db.reader().unwrap(), derived.parent_grant_id.unwrap())
        .unwrap()
        .unwrap();
    assert!(
        matches!(parent.subject, GrantSubject::Agent(_)),
        "the root's"
    );
    assert_eq!(
        derived.issued_by,
        GrantIssuer::Delegation {
            parent_grant_id: parent.id
        }
    );
    let server = &lab.servers(session_id)[0];
    let spec = sandbox::get(&lab.db.reader().unwrap(), server.sandbox_id)
        .unwrap()
        .unwrap()
        .spec;
    assert_eq!(
        spec.mount_at("/workspace").map(|m| m.access),
        Some(MountAccess::ReadOnly)
    );
    rt.shutdown().await;
}

// A sandbox is not changed in place, so a server whose view rests on a grant
// since revoked is stopped, and started again under what the session's grants
// give now.
#[tokio::test(flavor = "multi_thread")]
async fn revoking_a_grant_behind_a_servers_view_stops_it() {
    let lab = Lab::new(&[("probe", "write")]);
    let mut turns = probe_script("mcp.probe.probe");
    turns.pop();
    turns.push(text("first"));
    turns.push(call("mcp.probe.probe", json!({})));
    turns.push(text("second"));
    let rt = lab.runtime(
        &turns,
        &[
            "integration.catalog.read",
            "filesystem.read",
            "filesystem.write",
            "filesystem.create",
            "filesystem.delete",
            "filesystem.rename",
        ],
    );
    let session_id = rt.create_session("probe").await.unwrap();
    probe_answered(&lab, &rt, session_id, ApprovalResolution::AllowedSession).await;
    assert_eq!(
        lab.probed(session_id, "mcp.probe.probe")["wrote"],
        json!(true)
    );
    let first = lab.servers(session_id);
    assert_eq!(first.len(), 1);
    let derived = lab.session_grants(session_id);
    assert_eq!(derived.len(), 5, "read and the four a writable view needs");

    // The root's write grant is revoked; what was derived from it lapses.
    let write = derived
        .iter()
        .find(|g| g.capability.to_string() == "filesystem.write")
        .unwrap()
        .parent_grant_id
        .unwrap();
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(write),
                lab.clock.now(),
                DomainEvent::CapabilityGrantRevoked(CapabilityGrantRevoked {
                    grant_id: write,
                    reason: "a test withdrew it".into(),
                }),
            )
            .build(),
            vec![StateMutation::RevokeCapabilityGrant { grant_id: write }],
        )
        .unwrap();

    let second = rt
        .prompt(session_id, "again", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(second.outcome, LoopOutcome::TurnComplete);
    let (ok, said) = lab.observed(session_id, "mcp.probe.probe").pop().unwrap();
    assert!(ok, "{said}");
    let servers = lab.servers(session_id);
    assert_eq!(servers.len(), 2, "started again: {servers:?}");
    let old = servers.iter().find(|p| p.id == first[0].id).unwrap();
    assert_eq!(old.status, ProcessStatus::Cancelled, "stopped");
    // Whatever the second rests on is live.
    let reader = lab.db.reader().unwrap();
    for derived in lab.session_grants(session_id).iter().skip(5) {
        let parent = grant::get(&reader, derived.parent_grant_id.unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(parent.status, GrantStatus::Active, "{parent:?}");
    }
    rt.shutdown().await;
}

// A write whose server dies with the call in hand is UNKNOWN, never FAILED, so
// it is not retried blindly; the connection it broke is not used again, and the
// next call starts the server afresh.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_whose_server_dies_mid_call_is_unknown_and_the_server_starts_again() {
    let lab = Lab::new(&[("probe", "none")]);
    let rt = lab.runtime(
        &[
            call("integrations.search_tools", json!({"query": "crash"})),
            call("integrations.use", json!({"tool": "mcp.probe.crash"})),
            call("mcp.probe.crash", json!({})),
            call("mcp.probe.crash", json!({})),
            text("done"),
        ],
        &["integration.catalog.read"],
    );
    let session_id = rt.create_session("crash").await.unwrap();
    probe_answered(&lab, &rt, session_id, ApprovalResolution::AllowedSession).await;
    let events = lab.events(session_id);
    let unknown = events
        .iter()
        .filter(|e| matches!(&e.payload, DomainEvent::OperationUnknown(_)))
        .count();
    assert_eq!(unknown, 2, "each cut-off write is UNKNOWN");
    let servers = lab.servers(session_id);
    assert_eq!(
        servers.len(),
        2,
        "started again for the second call: {servers:?}"
    );
    assert!(
        servers.iter().all(|p| p.status != ProcessStatus::Running),
        "{servers:?}"
    );
    rt.shutdown().await;
}

// An answer that is not a tool's result leaves the exchange at an unknown
// place, so the write is UNKNOWN, and the connection is not used again though
// its server still runs: the next call starts the server afresh.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_whose_answer_was_unreadable_is_not_used_again() {
    let lab = Lab::new(&[("probe", "none")]);
    let rt = lab.runtime(
        &[
            call("integrations.search_tools", json!({"query": "garble"})),
            call("integrations.use", json!({"tool": "mcp.probe.garble"})),
            call("mcp.probe.garble", json!({})),
            call("mcp.probe.garble", json!({})),
            text("done"),
        ],
        &["integration.catalog.read"],
    );
    let session_id = rt.create_session("garble").await.unwrap();
    probe_answered(&lab, &rt, session_id, ApprovalResolution::AllowedSession).await;
    let unknown = lab
        .events(session_id)
        .iter()
        .filter(|e| matches!(&e.payload, DomainEvent::OperationUnknown(_)))
        .count();
    assert_eq!(unknown, 2, "each unreadable answer to a write is UNKNOWN");
    let servers = lab.servers(session_id);
    assert_eq!(
        servers.len(),
        2,
        "the first server was stopped, not asked again: {servers:?}"
    );
    rt.shutdown().await;
}

// What a person configured decides as it reads now. A tool a person moved out
// of `read` is called as a write, and one they excluded is no longer offered,
// without waiting for the server to list its tools again.
#[tokio::test(flavor = "multi_thread")]
async fn a_tools_classification_follows_its_configuration_as_it_reads_now() {
    let lab = Lab::new(&[("probe", "none")]);
    let first = lab.runtime(
        &[
            call("integrations.search_tools", json!({"query": "probe"})),
            text("listed"),
        ],
        &["integration.catalog.read"],
    );
    let session_id = first.create_session("list").await.unwrap();
    first
        .prompt(session_id, "list", Cancellation::new())
        .await
        .unwrap();
    first.shutdown().await;
    // The person reclassifies probe as a write, and excludes crash.
    let config = lab.root.join("config/integrations/probe.toml");
    let text_now = std::fs::read_to_string(&config).unwrap();
    std::fs::write(
        &config,
        text_now.replace("read = [\"probe\"]", "read = []\nexclude = [\"crash\"]"),
    )
    .unwrap();
    let second = lab.runtime(
        &[
            call("integrations.use", json!({"tool": "mcp.probe.crash"})),
            call("integrations.use", json!({"tool": "mcp.probe.probe"})),
            call("mcp.probe.probe", json!({})),
            text("done"),
        ],
        &["integration.catalog.read"],
    );
    let session_id = second.create_session("again").await.unwrap();
    let waited = second
        .prompt(session_id, "again", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);
    let used = lab.observed(session_id, "integrations.use");
    assert!(
        !used[0].0 && used[0].1.contains("no longer offers"),
        "{used:?}"
    );
    let reader = lab.db.reader().unwrap();
    let asked =
        oath_store::repository::approval::list_for_task(&reader, lab.task(session_id)).unwrap();
    assert_eq!(asked[0].capability.to_string(), "integration.mcp.write");
    let call = lab
        .events(session_id)
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "mcp.probe.probe" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(
        oath_store::repository::operation::get(&reader, call)
            .unwrap()
            .unwrap()
            .recovery_strategy,
        oath_core::operation::RecoveryStrategy::NonIdempotentAmbiguous
    );
    second.shutdown().await;
}

// A session runs four local servers at once; a search that starts a fifth stops the one that was
// longest not asked for, and finds the tools of them all.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_runs_four_local_servers_at_once_and_the_longest_unused_makes_room() {
    let names = ["a", "b", "c", "d", "e"];
    let integrations: Vec<(&str, &str)> = names.iter().map(|n| (*n, "none")).collect();
    let lab = Lab::new(&integrations);
    let rt = lab.runtime(
        &[
            call("integrations.search_tools", json!({"query": "probe"})),
            text("done"),
        ],
        &["integration.catalog.read"],
    );
    let session_id = rt.create_session("probe").await.unwrap();
    let outcome = rt
        .prompt(session_id, "find", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    let servers = lab.servers(session_id);
    assert_eq!(servers.len(), 5, "{servers:?}");
    let running = (servers.iter()).filter(|p| p.status == ProcessStatus::Running);
    assert_eq!(running.count(), 4, "{servers:?}");
    let (ok, found) = lab
        .observed(session_id, "integrations.search_tools")
        .pop()
        .unwrap();
    assert!(ok, "{found}");
    let listed = names
        .iter()
        .filter(|n| found.contains(&format!("mcp.{n}.probe")))
        .count();
    assert_eq!(listed, 5, "{found}");
    rt.shutdown().await;
}

// A session's servers stop when it closes, each recorded with its standard
// error kept as an artifact.
#[tokio::test(flavor = "multi_thread")]
async fn closing_a_session_stops_its_servers_and_keeps_what_they_said() {
    let lab = Lab::new(&[("probe", "none")]);
    let rt = lab.runtime(
        &[
            call("integrations.search_tools", json!({"query": "probe"})),
            text("done"),
        ],
        &["integration.catalog.read"],
    );
    let session_id = rt.create_session("probe").await.unwrap();
    rt.prompt(session_id, "find", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(lab.servers(session_id)[0].status, ProcessStatus::Running);

    rt.close_session(LOCAL_USER, session_id, &Cancellation::new())
        .await
        .unwrap();
    let server = &lab.servers(session_id)[0];
    assert_eq!(server.status, ProcessStatus::Cancelled);
    let stderr = server
        .stderr_artifact_id
        .expect("its standard error is kept");
    let said = String::from_utf8(lab.artifacts.get(stderr).unwrap()).unwrap();
    assert!(said.contains("probe server starting"), "{said}");
}

// (as built): a session whose turn started a local server is deleted without
// being closed or archived first. The server runs on after its turn, and no
// person-facing act stops one, so it is no refusal: the deletion ends it first,
// as an archive would. The preview ends nothing and leaves it running; the
// deletion's commit, which refuses any process still running, is made once it
// has ended.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_whose_local_server_runs_is_previewed_and_deleted_without_closing() {
    let lab = Lab::new(&[("probe", "none")]);
    let rt = lab.runtime(
        &[
            call("integrations.search_tools", json!({"query": "probe"})),
            text("done"),
        ],
        &["integration.catalog.read"],
    );
    let session_id = rt.create_session("probe").await.unwrap();
    rt.prompt(session_id, "find", Cancellation::new())
        .await
        .unwrap();
    let server = lab.servers(session_id).remove(0);
    assert_eq!(server.status, ProcessStatus::Running);

    let previewed = rt
        .delete(LOCAL_USER, session_id, false, Cancellation::new())
        .await
        .expect("a running server is no refusal");
    assert!(!previewed.deleted);
    assert_eq!(
        process::get(&lab.db.reader().unwrap(), server.id)
            .unwrap()
            .unwrap()
            .status,
        ProcessStatus::Running,
        "the preview ended nothing"
    );

    let deleted = rt
        .delete(LOCAL_USER, session_id, true, Cancellation::new())
        .await
        .expect("deleted without a close or an archive");
    assert!(deleted.deleted);
    assert_eq!(
        deleted.report.removed.processes,
        previewed.report.removed.processes
    );
    assert!(
        session::get(&lab.db.reader().unwrap(), session_id)
            .unwrap()
            .is_none()
    );
    assert!(
        process::get(&lab.db.reader().unwrap(), server.id)
            .unwrap()
            .is_none(),
        "its record went with the session, once it had ended"
    );
    rt.shutdown().await;
}

// What a server of an editor's may do is said of an editor's alone: one its person configured has that in
// its configuration.
#[tokio::test(flavor = "multi_thread")]
async fn what_an_editors_server_may_do_is_said_of_no_other() {
    let lab = Lab::new(&[("probe", "none")]);
    let rt = lab.runtime(&[], &[]);
    rt.create_session("probe").await.unwrap();
    let host = rt.extensions().unwrap();
    let probe = host
        .listing()
        .unwrap()
        .into_iter()
        .find(|one| one.extension.identity.name == "probe")
        .unwrap();
    let said = host.enable_editor_server(
        probe.extension.id,
        oath_core::principal::LOCAL_USER,
        None,
        oath_core::extension::EditorServerReach {
            web: true,
            ..Default::default()
        },
    );
    let refused = said.unwrap_err();
    assert!(
        matches!(
            refused,
            oath_runtime::RuntimeError::Enablement(
                oath_extensions::enablement::EnablementError::NotAnEditors
            )
        ),
        "{refused:?}"
    );
    rt.shutdown().await;
}
