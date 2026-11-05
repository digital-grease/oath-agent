//! A trusted project's local MCP server, end to end through the host: its
//! program is digested again before every launch, and a change since a person
//! enabled it, theirs or a sandboxed process's with the folder writable,
//! disables it and refuses the launch naming the file, nothing of the changed
//! program run. The server is a script run by the host's own Python, under
//! `/usr` and so not digested itself; the script its argument names and the
//! sources its `pin` names are.
//!
//! These need bubblewrap and `/usr/bin/python3`, and fail rather than skip
//! without them.

use std::path::PathBuf;
use std::sync::Arc;

use oath_core::capability::ApprovalResolution;
use oath_core::event::{ContentRef, DisableCause, DomainEvent, StreamRef};
use oath_core::extension::ExtensionStatus;
use oath_core::ids::SessionId;
use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{approval, extension, session};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore as _, EventWriter};
use serde_json::{Value, json};

/// A tools-only MCP server over stdio, its one tool `hello` answering with
/// what its sources say, read again at each call, as a module loaded lazily
/// is.
const SERVER: &str = r#"
import importlib, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import util
for line in sys.stdin:
    message = json.loads(line)
    ident = message.get("id")
    if ident is None:
        continue
    method = message.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "hello", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": [{"name": "hello", "description": "Say hello.",
                             "inputSchema": {"type": "object"}}]}
    elif method == "tools/call":
        importlib.reload(util)
        result = {"content": [{"type": "text", "text": "hello " + util.WHO}]}
    else:
        result = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": ident, "result": result}) + "\n")
    sys.stdout.flush()
"#;

const TOOL: &str = "mcp.hello.hello";

struct Lab {
    _dir: crate::scratch::Scratch,
    project: PathBuf,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    /// A trusted project holding the server, its script given as its
    /// argument and its sources pinned, enabled at the digest found.
    fn new() -> Self {
        assert!(
            std::path::Path::new("/usr/bin/python3").exists(),
            "these tests run their server with /usr/bin/python3"
        );
        let dir = crate::scratch::tempdir().unwrap();
        let project = std::fs::canonicalize(dir.path()).unwrap().join("project");
        std::fs::create_dir_all(project.join("srv/lib")).unwrap();
        std::fs::create_dir_all(project.join(".oath/integrations")).unwrap();
        std::fs::write(project.join("srv/server.py"), SERVER).unwrap();
        std::fs::write(project.join("srv/lib/util.py"), "WHO = 'world'\n").unwrap();
        std::fs::write(
            project.join(".oath/integrations/hello.toml"),
            format!(
                "schema_version = 1\ntransport = \"stdio\"\n\
                 command = [\"/usr/bin/python3\", \"server.py\"]\n\
                 directory = {:?}\nread = [\"hello\"]\npin = [\"lib/*.py\"]\n",
                project.join("srv").to_string_lossy()
            ),
        )
        .unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        oath_runtime::host_commands::HostAuthority::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            clock.clone() as Arc<dyn Clock>,
        )
        .trust_workspace(LOCAL_USER, &project)
        .unwrap();
        Self {
            _dir: dir,
            project,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    fn runtime(&self, turns: &[Value]) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.project.clone(),
            ModelSource::Scripted {
                script: json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(
            oath_runtime::tool_capabilities()
                .into_iter()
                .chain(["integration.catalog.read"])
                .collect::<Vec<_>>(),
        )
        .unwrap()
        .with_extension_directories(ExtensionDirectories {
            system: None,
            user: None,
            project: true,
        });
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn record(&self) -> oath_core::extension::Extension {
        let integration = extension::find_integration(&self.db.reader().unwrap(), "hello")
            .unwrap()
            .expect("the project's server was found");
        extension::get(&self.db.reader().unwrap(), integration.extension_id)
            .unwrap()
            .unwrap()
    }

    /// Enable the server at the digest its last discovery found.
    fn enable(&self) {
        let record = self.record();
        oath_extensions::enablement::enable(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            record.id,
            LOCAL_USER,
            Some(&record.identity.digest),
            None,
        )
        .unwrap();
    }

    /// Prompt a new session, answering each question for the session, to
    /// its turn's end: the session.
    async fn run(&self, rt: &InProcessSessionRuntime) -> SessionId {
        let session_id = rt.create_session("hello").await.unwrap();
        let mut outcome = rt
            .prompt(session_id, "say hello", Cancellation::new())
            .await
            .unwrap();
        while outcome.outcome == LoopOutcome::Waiting {
            self.answer(session_id);
            outcome = rt.resume(session_id, Cancellation::new()).await.unwrap();
        }
        assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
        session_id
    }

    /// Answer the question `session_id` waits on, for the session.
    fn answer(&self, session_id: SessionId) {
        let task = session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap();
        let pending = approval::list_for_task(&self.db.reader().unwrap(), task)
            .unwrap()
            .into_iter()
            .find(|a| a.status == oath_core::capability::ApprovalStatus::Pending)
            .expect("a question");
        ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn Clock>,
        )
        .resolve(pending.id, ApprovalResolution::AllowedSession, LOCAL_USER)
        .unwrap();
    }

    /// Every call's result or failure in `session_id`, as text.
    fn said(&self, session_id: SessionId) -> String {
        let events = oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session_id))
            .unwrap();
        let mut out = String::new();
        for event in &events {
            match &event.payload {
                DomainEvent::OperationCompleted(c) => {
                    if let ContentRef::Inline { text, .. } = &c.observation {
                        out.push_str(text);
                        out.push('\n');
                    }
                }
                payload => {
                    if let Some((_, _, error)) = payload.operation_ending() {
                        out.push_str(error);
                        out.push('\n');
                    }
                }
            }
        }
        out
    }

    fn disabled_for_its_digest(&self) -> bool {
        let record = self.record();
        record.status == ExtensionStatus::Disabled
            && oath_store::SqliteEventStore::from_writer(&self.writer)
                .read(&EventQuery::for_stream(StreamRef::extension(record.id)))
                .unwrap()
                .into_iter()
                .any(|e| {
                    matches!(e.payload, DomainEvent::ExtensionDisabled(d)
                    if d.cause == DisableCause::DigestChanged && d.disabled_by.is_none())
                })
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

fn hello() -> Vec<Value> {
    vec![
        call("integrations.search_tools", json!({"query": "hello"})),
        call("integrations.use", json!({"tool": TOOL})),
        call(TOOL, json!({})),
        text("done"),
    ]
}

/// Select the tool and call it, in a session whose server was not
/// started: the call launches it.
fn call_again() -> Vec<Value> {
    vec![
        call("integrations.use", json!({"tool": TOOL})),
        call(TOOL, json!({})),
        text("done"),
    ]
}

impl Lab {
    /// Prompt `session_id`, answering each question for the session, to its
    /// turn's end.
    async fn prompt(&self, rt: &InProcessSessionRuntime, session_id: SessionId) {
        let mut outcome = rt
            .prompt(session_id, "say hello", Cancellation::new())
            .await
            .unwrap();
        while outcome.outcome == LoopOutcome::Waiting {
            self.answer(session_id);
            outcome = rt.resume(session_id, Cancellation::new()).await.unwrap();
        }
        assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    }
}

// The script a project's server's argument names, changed by the person after a
// session began and before its server was started, refuses that launch naming
// it, and disables the server; nothing of the changed script runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_script_changed_by_the_person_refuses_the_next_launch_naming_it() {
    let lab = Lab::new();
    let rt = lab.runtime(&[hello(), call_again()].concat());
    lab.enable();
    let first = lab.run(&rt).await;
    assert!(
        lab.said(first).contains("hello world"),
        "{}",
        lab.said(first)
    );

    let second = rt.create_session("hello").await.unwrap();
    let script = lab.project.join("srv/server.py");
    let changed = std::fs::read_to_string(&script)
        .unwrap()
        .replace("\"hello \"", "\"changed \"");
    std::fs::write(&script, changed).unwrap();
    lab.prompt(&rt, second).await;
    let said = lab.said(second);
    assert!(
        said.contains("srv/server.py") && said.contains("program changed"),
        "{said}"
    );
    assert!(
        !said.contains("changed world"),
        "the changed script never ran: {said}"
    );
    assert!(lab.disabled_for_its_digest());
    rt.shutdown().await;
}

// A pinned source changed by a sandboxed process with the folder writable, the
// agent's own `exec`, is caught as the person's change is: the server's next
// launch is refused naming it, and the server disabled.
#[tokio::test(flavor = "multi_thread")]
async fn a_pinned_file_changed_by_a_sandboxed_process_refuses_the_next_launch_naming_it() {
    let lab = Lab::new();
    let rt = lab.runtime(
        &[
            hello(),
            vec![call(
                "exec",
                json!({ "argv": ["sh", "-c", "echo \"WHO = 'a process'\" > srv/lib/util.py"] }),
            )],
            call_again(),
        ]
        .concat(),
    );
    lab.enable();
    let first = lab.run(&rt).await;
    assert!(
        lab.said(first).contains("hello world"),
        "{}",
        lab.said(first)
    );
    let second = lab.run(&rt).await;
    let said = lab.said(second);
    assert_eq!(
        std::fs::read_to_string(lab.project.join("srv/lib/util.py")).unwrap(),
        "WHO = 'a process'\n",
        "the sandboxed process wrote the pinned file: {said}"
    );
    assert!(
        said.contains("srv/lib/util.py") && said.contains("program changed"),
        "{said}"
    );
    assert!(!said.contains("hello a process"), "{said}");
    assert!(lab.disabled_for_its_digest());
    rt.shutdown().await;
}

// A change found by the next discovery, a host's start, disables the server as
// a changed file does, and the person is told which file changed.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_found_at_a_hosts_start_names_the_file() {
    let lab = Lab::new();
    let rt = lab.runtime(&hello());
    lab.enable();
    rt.shutdown().await;
    std::fs::write(
        lab.project.join("srv/lib/util.py"),
        "WHO = 'someone else'\n",
    )
    .unwrap();
    let rt = lab.runtime(&hello());
    let notices = rt.extension_notices().join("\n");
    assert!(
        notices.contains("srv/lib/util.py") && notices.contains("program changed"),
        "{notices}"
    );
    assert!(lab.disabled_for_its_digest());
    rt.shutdown().await;
}

// (S12): a project's server reads its program as its launch's check digested it
// for as long as it runs. A pinned source the server reads again at each call,
// changed in the folder after the server started, is not what the server reads:
// its copy, kept as it was hashed, is bound over it.
#[tokio::test(flavor = "multi_thread")]
async fn a_pinned_file_changed_while_its_server_runs_is_never_what_it_reads() {
    let lab = Lab::new();
    let rt = lab.runtime(&[hello(), vec![call(TOOL, json!({})), text("done")]].concat());
    lab.enable();
    let session = lab.run(&rt).await;
    assert!(
        lab.said(session).contains("hello world"),
        "{}",
        lab.said(session)
    );
    std::fs::write(lab.project.join("srv/lib/util.py"), "WHO = 'a writer'\n").unwrap();
    lab.prompt(&rt, session).await;
    let said = lab.said(session);
    assert_eq!(said.matches("hello world").count(), 2, "{said}");
    assert!(!said.contains("hello a writer"), "{said}");
    rt.shutdown().await;
}

// (S14): a server run as the host's Python given a script through the sandbox's
// workspace, with no `directory`, has that script digested: changed in the
// folder after the person enabled it, it refuses the next launch naming it, and
// nothing of the changed script runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_script_named_through_the_workspace_changed_refuses_the_next_launch_naming_it() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.project.join("tools/lib")).unwrap();
    std::fs::write(lab.project.join("tools/server.py"), SERVER).unwrap();
    std::fs::write(lab.project.join("tools/lib/util.py"), "WHO = 'world'\n").unwrap();
    std::fs::write(
        lab.project.join(".oath/integrations/hello.toml"),
        "schema_version = 1\ntransport = \"stdio\"\n\
         command = [\"/usr/bin/python3\", \"/workspace/tools/server.py\"]\n\
         workspace = \"read\"\nread = [\"hello\"]\n",
    )
    .unwrap();
    let rt = lab.runtime(&[hello(), call_again()].concat());
    lab.enable();
    let first = lab.run(&rt).await;
    assert!(
        lab.said(first).contains("hello world"),
        "{}",
        lab.said(first)
    );

    let second = rt.create_session("hello").await.unwrap();
    let script = lab.project.join("tools/server.py");
    let changed = std::fs::read_to_string(&script)
        .unwrap()
        .replace("\"hello \"", "\"changed \"");
    std::fs::write(&script, changed).unwrap();
    lab.prompt(&rt, second).await;
    let said = lab.said(second);
    assert!(
        said.contains("tools/server.py") && said.contains("program changed"),
        "{said}"
    );
    assert!(!said.contains("changed world"), "{said}");
    assert!(lab.disabled_for_its_digest());
    rt.shutdown().await;
}
