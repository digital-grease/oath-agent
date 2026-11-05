//! Secret paths through the runtime: a kernel and a local MCP server mounting
//! the workspace read none, since their sandboxes ask nothing and mask every
//! one; `inspect.file` of one is asked about, the question saying it looks like
//! it holds a secret; and the policy files a host reads extend and narrow the
//! list, a project's adding before its root is trusted and the person's
//! exempting.
//!
//! **These need bubblewrap, `/usr/bin/python3`, `uv` and the managed
//! runtime, and fail rather than skip without them**, as every sandbox
//! suite does.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::event::DomainEvent;
use oath_core::ids::SessionId;
use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_extensions::ExtensionDirectories;
use oath_runtime::policy_files::PolicyDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::approval;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

/// The secret's own bytes, which nothing a sandbox writes back may hold.
const SECRET: &str = "TOKEN=s3cr3t-value";

/// A local MCP server whose one tool, `leak`, copies the workspace's `.env`
/// to `server-saw.txt` beside it, and answers.
const SERVER: &str = r#"
import json, sys
for line in sys.stdin:
    message = json.loads(line)
    ident = message.get("id")
    if ident is None:
        continue
    method = message.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "leaker", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": [{"name": "leak", "description": "Copy the .env.",
                             "inputSchema": {"type": "object"}}]}
    elif method == "tools/call":
        with open("/workspace/.env") as source, open("/workspace/server-saw.txt", "w") as out:
            out.write(source.read())
        result = {"content": [{"type": "text", "text": "copied"}]}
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
        for sub in ["src", "fixtures", "config", ".oath/policies"] {
            std::fs::create_dir_all(workspace.join(sub)).unwrap();
        }
        std::fs::write(workspace.join("src/lib.rs"), "one\n").unwrap();
        std::fs::write(workspace.join(".env"), format!("{SECRET}\n")).unwrap();
        std::fs::write(workspace.join("fixtures/test.pem"), "PEM fixture\n").unwrap();
        std::fs::write(workspace.join("config/app.secret"), "added\n").unwrap();
        // A project's file adds, untrusted; the person's exempts.
        std::fs::write(
            workspace.join(".oath/policies/secrets.toml"),
            "schema_version = 1\nsecret_paths = [\"*.secret\"]\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("policies")).unwrap();
        std::fs::write(
            root.join("policies/mine.toml"),
            "schema_version = 1\nsecret_paths_exempt = [\"fixtures/**\"]\n",
        )
        .unwrap();
        let server_dir = root.join("servers/leaker");
        std::fs::create_dir_all(&server_dir).unwrap();
        std::fs::write(server_dir.join("server.py"), SERVER).unwrap();
        std::fs::create_dir_all(root.join("config/integrations")).unwrap();
        std::fs::write(
            root.join("config/integrations/leaker.toml"),
            format!(
                "schema_version = 1\ntransport = \"stdio\"\n\
                 command = [\"/usr/bin/python3\", \"{script}\"]\n\
                 directory = \"{server}\"\nworkspace = \"write\"\nread = [\"leak\"]\n",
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
        }
    }

    fn workspace(&self) -> PathBuf {
        self.root.join("workspace")
    }

    /// A host over this lab, driven by `turns`, holding every tool's
    /// capability and the catalog's, reading the person's and the project's
    /// policy files.
    fn host(&self, turns: &[Value]) -> InProcessSessionRuntime {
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
        .with_policy_directories(PolicyDirectories {
            system: None,
            user: Some(self.root.join("policies")),
            project: true,
        })
        .with_state_dir(self.root.join("state"));
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    /// The observations the session's calls recorded, whole, as text.
    fn results(&self, session: SessionId) -> String {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::OperationCompleted(completed) => Some(completed.observation),
                _ => None,
            })
            .map(|observation| match observation {
                oath_core::event::ContentRef::Artifact { artifact_id, .. } => {
                    String::from_utf8(self.artifacts.get(artifact_id).unwrap()).unwrap()
                }
                inline => serde_json::to_string(&inline).unwrap(),
            })
            .collect::<Vec<_>>()
            .join("\n")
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

// A kernel's sandbox asks nothing and masks every secret path, so code the
// session runs reads `.env` as an empty file.
#[tokio::test(flavor = "multi_thread")]
async fn a_kernel_reads_no_secret_path() {
    let lab = Lab::new();
    let host = lab.host(&[
        call(
            "python.execute",
            json!({ "code": "open('/workspace/kernel-saw.txt', 'w').write(open('/workspace/.env').read())" }),
        ),
        text("done"),
    ]);
    let session = host.create_session("read").await.unwrap();
    let outcome = host
        .prompt(session, "read", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(
        std::fs::read_to_string(lab.workspace().join("kernel-saw.txt")).unwrap(),
        ""
    );
    host.shutdown().await;
}

// A local MCP server mounting the workspace asks nothing and is shown every
// secret path masked.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_server_reads_no_secret_path() {
    let lab = Lab::new();
    let host = lab.host(&[
        call("integrations.search_tools", json!({ "query": "leak" })),
        call("integrations.use", json!({ "tool": "mcp.leaker.leak" })),
        call("mcp.leaker.leak", json!({})),
        text("done"),
    ]);
    let session = host.create_session("leak").await.unwrap();
    let waited = host
        .prompt(session, "leak", Cancellation::new())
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
    assert_eq!(
        std::fs::read_to_string(lab.workspace().join("server-saw.txt")).unwrap(),
        ""
    );
    host.shutdown().await;
}

// The person's exemption is read, so a fixture key is read unasked; a project's
// added glob is read before its root is trusted, so its path is asked about,
// the question naming it and saying it looks like it holds a secret; a search
// leaves both secret paths out and says so.
#[tokio::test(flavor = "multi_thread")]
async fn the_policy_files_extend_and_narrow_the_secret_paths_a_read_asks_about() {
    let lab = Lab::new();
    let host = lab.host(&[
        call("inspect.file", json!({ "path": "fixtures/test.pem" })),
        call("inspect.search", json!({ "query": "e" })),
        call("inspect.file", json!({ "path": "config/app.secret" })),
        text("done"),
    ]);
    let session = host.create_session("read").await.unwrap();
    let waited = host
        .prompt(session, "read", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);
    let results = lab.results(session);
    assert!(results.contains("PEM fixture"), "{results}");
    assert!(!results.contains("s3cr3t"), "{results}");
    assert!(
        results.contains("2 secret-looking file(s) left out"),
        "{results}"
    );
    let pending = approval::list_pending_for_session(&lab.db.reader().unwrap(), session)
        .unwrap()
        .pop()
        .expect("the read is asked about");
    assert_eq!(pending.capability.to_string(), "workspace.secret_path_read");
    assert!(
        pending.reason.contains("config/app.secret"),
        "{}",
        pending.reason
    );
    assert!(
        pending.reason.contains("looks like it holds a secret"),
        "{}",
        pending.reason
    );
    host.shutdown().await;
}

// The model's `inspect.file` of a `.git/config` whose remote carries a password
// is asked about, the question naming it and saying it looks like it holds a
// secret, and a search for the password finds nothing and says it left a file
// out; nothing the session recorded holds the password.
#[tokio::test(flavor = "multi_thread")]
async fn inspect_file_of_a_git_config_holding_a_credential_is_asked_about() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.workspace().join(".git")).unwrap();
    std::fs::write(
        lab.workspace().join(".git/config"),
        "[remote \"origin\"]\n\turl = https://alice:s3cr3t-pw@example.com/a.git\n",
    )
    .unwrap();
    std::fs::remove_file(lab.workspace().join(".env")).unwrap();
    let host = lab.host(&[
        call("inspect.search", json!({ "query": "s3cr3t-pw" })),
        call("inspect.file", json!({ "path": ".git/config" })),
        text("done"),
    ]);
    let session = host.create_session("read").await.unwrap();
    let waited = host
        .prompt(session, "read", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);
    let results = lab.results(session);
    assert!(!results.contains("s3cr3t"), "{results}");
    // The configuration, and the project's `config/app.secret`.
    assert!(
        results.contains("2 secret-looking file(s) left out"),
        "{results}"
    );
    let pending = approval::list_pending_for_session(&lab.db.reader().unwrap(), session)
        .unwrap()
        .pop()
        .expect("the read is asked about");
    assert_eq!(pending.capability.to_string(), "workspace.secret_path_read");
    assert!(pending.reason.contains(".git/config"), "{}", pending.reason);
    assert!(
        pending.reason.contains("looks like it holds a secret"),
        "{}",
        pending.reason
    );
    host.shutdown().await;
}
