//! Unix sockets and FIFOs in a workspace, through the runtime: a kernel and a
//! local MCP server mounting the workspace connect to no socket a host program
//! listens on in it, since their sandboxes' launch walk masks every socket and
//! FIFO it finds, as an `exec`'s does
//! (`crates/execution/tests/sandbox_adversarial.rs`). A skill's runner and a
//! child's process take the same route, through the same supervisor, and are
//! attacked through the runtime unit.
//!
//! **These need bubblewrap, `/usr/bin/python3`, `uv` and the managed
//! runtime, and fail rather than skip without them**, as every sandbox
//! suite does.

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::approval;
use oath_store::{Database, DatabaseConfig, EventStore as _, EventWriter};
use serde_json::{Value, json};

/// What a client says of the socket at `/workspace/host.sock`, written to
/// `/workspace/<argument>`: `CONNECTED`, or `REFUSED <errno>`.
const CONNECT: &str = "import socket\n\
def reach(said):\n    \
    client = socket.socket(socket.AF_UNIX)\n    \
    try:\n        \
        client.connect('/workspace/host.sock')\n        \
        result = 'CONNECTED'\n    \
    except OSError as error:\n        \
        result = 'REFUSED %d' % error.errno\n    \
    open('/workspace/' + said, 'w').write(result)\n";

/// A local MCP server whose one tool, `reach`, tries the workspace's
/// socket and writes what happened to `server-saw.txt`.
const SERVER: &str = r#"
import json, sys
sys.path.insert(0, "/workspace")
from connect import reach
for line in sys.stdin:
    message = json.loads(line)
    ident = message.get("id")
    if ident is None:
        continue
    method = message.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "reacher", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": [{"name": "reach", "description": "Try the socket.",
                             "inputSchema": {"type": "object"}}]}
    elif method == "tools/call":
        reach("server-saw.txt")
        result = {"content": [{"type": "text", "text": "tried"}]}
    else:
        result = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": ident, "result": result}) + "\n")
    sys.stdout.flush()
"#;

fn python_data() -> PathBuf {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&data)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    data
}

struct Lab {
    _dir: crate::scratch::Scratch,
    root: PathBuf,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
    listener: UnixListener,
}

impl Lab {
    fn new() -> Self {
        assert!(
            Path::new("/usr/bin/python3").exists(),
            "these tests run their server with /usr/bin/python3, and fail rather than skip \
             without it"
        );
        let dir = crate::scratch::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let workspace = root.join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(workspace.join("src/lib.rs"), "one\n").unwrap();
        std::fs::write(workspace.join("connect.py"), CONNECT).unwrap();
        let listener = UnixListener::bind(workspace.join("host.sock")).unwrap();
        listener.set_nonblocking(true).unwrap();
        let server_dir = root.join("servers/reacher");
        std::fs::create_dir_all(&server_dir).unwrap();
        std::fs::write(server_dir.join("server.py"), SERVER).unwrap();
        std::fs::create_dir_all(root.join("config/integrations")).unwrap();
        std::fs::write(
            root.join("config/integrations/reacher.toml"),
            format!(
                "schema_version = 1\ntransport = \"stdio\"\n\
                 command = [\"/usr/bin/python3\", \"{script}\"]\n\
                 directory = \"{server}\"\nworkspace = \"write\"\nread = [\"reach\"]\n",
                script = server_dir.join("server.py").display(),
                server = server_dir.display(),
            ),
        )
        .unwrap();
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
            listener,
        }
    }

    fn workspace(&self) -> PathBuf {
        self.root.join("workspace")
    }

    /// A host over this lab, driven by `turns`, holding every tool's
    /// capability and the catalog's.
    fn host(&self, turns: &[Value]) -> InProcessSessionRuntime {
        self.host_with(turns, |config| config)
    }

    /// The same, its configuration changed by `change` first.
    fn host_with(
        &self,
        turns: &[Value],
        change: impl FnOnce(RuntimeConfig) -> RuntimeConfig,
    ) -> InProcessSessionRuntime {
        let mut grants = tool_capabilities();
        grants.push("integration.catalog.read");
        let config = RuntimeConfig::new(
            self.workspace(),
            ModelSource::Scripted {
                script: json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(grants)
        .unwrap()
        .with_python(python_data())
        .with_extension_directories(ExtensionDirectories {
            system: None,
            user: Some(self.root.join("config")),
            project: false,
        })
        .with_state_dir(self.root.join("state"));
        let config = change(config);
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    /// What the sandbox said of the socket, in the file `said`; and that
    /// the host's listener heard nothing.
    fn refused(&self, said: &str) {
        let result = std::fs::read_to_string(self.workspace().join(said)).unwrap();
        assert!(result.starts_with("REFUSED"), "{said}: {result}");
        assert!(
            matches!(self.listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "the host's socket was reached"
        );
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

// A kernel's sandbox masks a socket a host program listens on in the workspace,
// so the session's code reaches nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_kernel_connects_to_no_socket_in_the_workspace() {
    let lab = Lab::new();
    let host = lab.host(&[
        call(
            "python.execute",
            json!({ "code": "import sys\nsys.path.insert(0, '/workspace')\nfrom connect import reach\nreach('kernel-saw.txt')" }),
        ),
        text("done"),
    ]);
    let session = host.create_session("reach").await.unwrap();
    let outcome = host
        .prompt(session, "reach", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    lab.refused("kernel-saw.txt");
    host.shutdown().await;
}

// A local MCP server mounting the workspace writable is shown the socket
// masked, as an `exec` is.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_server_connects_to_no_socket_in_the_workspace() {
    let lab = Lab::new();
    let host = lab.host(&[
        call("integrations.search_tools", json!({ "query": "reach" })),
        call("integrations.use", json!({ "tool": "mcp.reacher.reach" })),
        call("mcp.reacher.reach", json!({})),
        text("done"),
    ]);
    let session = host.create_session("reach").await.unwrap();
    let waited = host
        .prompt(session, "reach", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        waited.outcome,
        LoopOutcome::Waiting,
        "the call is asked about"
    );
    let pending = approval::list_pending_for_session(&lab.db.reader().unwrap(), session)
        .unwrap()
        .pop()
        .unwrap();
    oath_execution::ApprovalDesk::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn oath_core::time::Clock>,
    )
    .resolve(
        pending.id,
        oath_core::capability::ApprovalResolution::AllowedSession,
        oath_core::principal::LOCAL_USER,
    )
    .unwrap();
    let resumed = host.resume(session, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    lab.refused("server-saw.txt");
    host.shutdown().await;
}

// The host's start asks the kernel, or takes a test's answer: told it offers no
// restriction, every sandbox's spec says UNAVAILABLE and names no step; and
// where the kernel does offer it but the host names no step, as here, a spec
// names neither.
#[tokio::test(flavor = "multi_thread")]
async fn a_hosts_start_says_in_every_spec_what_it_found_of_landlock() {
    let lab = Lab::new();
    for (probe, said) in [
        (
            Some(oath_runtime::LandlockProbe::Unavailable),
            Some(oath_core::sandbox::LandlockRestriction::Unavailable),
        ),
        (Some(oath_runtime::LandlockProbe::Offered), None),
    ] {
        let host = lab.host_with(
            &[call("exec", json!({ "argv": ["true"] })), text("done")],
            |config| match probe {
                Some(probe) => config.with_landlock_probe(probe),
                None => config,
            },
        );
        let session = host.create_session("run").await.unwrap();
        let outcome = host
            .prompt(session, "run", Cancellation::new())
            .await
            .unwrap();
        assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
        let sandbox_id = oath_store::SqliteEventStore::from_writer(&lab.writer)
            .read(&oath_store::EventQuery::for_session(session))
            .unwrap()
            .into_iter()
            .find_map(|e| match e.payload {
                oath_core::event::DomainEvent::ProcessStarted(started) => Some(started.sandbox_id),
                _ => None,
            })
            .expect("a process ran");
        let spec = oath_store::repository::sandbox::get(&lab.db.reader().unwrap(), sandbox_id)
            .unwrap()
            .unwrap()
            .spec;
        assert_eq!(spec.landlock, said, "{probe:?}");
        assert!(spec.mount_at("/opt/oath/bin/oath-landlock").is_none());
        host.shutdown().await;
    }
}
