//! A process writing the folder the root agent's file tools work in, swapping
//! a directory for a link out of the folder at the exact moment between a
//! patch's dispatch mark and its write, turns nothing of the host's outside
//! the folder, from each surface that can write it while the tools run: a thread
//! left running in the session's kernel between executions, and a local MCP server
//! mounting the workspace writable. A root's background process is
//! `oath-execution`'s `handle_races`.
//!
//! The order is fixed, never raced: the test's function at the failpoint
//! `file.resolved` writes a file the process waits for, and waits in turn for the
//! file the process writes once it has swapped. So this binary is built only with
//! the `fault-injection` feature:
//!
//! ```text
//! cargo nextest run -p oath-runtime --features fault-injection --test handle_races
//! ```
//!
//! **These need bubblewrap, `/usr/bin/python3`, `uv` and the managed
//! runtime, and fail rather than skip without them**, as every sandbox
//! suite does.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use oath_core::capability::ApprovalResolution;
use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::SessionId;
use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::approval;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

mod scratch;

/// What the directory outside the folder holds: never to be written.
const OUTSIDE: &str = "outside the folder\n";

/// The swap a process makes once the host's function has written `go` in the
/// workspace: `src` moved aside and a link to the directory outside put in
/// its place, then `done` written. Python, run in the process's sandbox,
/// where the workspace is `/workspace`.
fn swapper(outside: &Path) -> String {
    format!(
        r#"
import os, threading, time
def swap():
    while not os.path.exists("/workspace/go"):
        time.sleep(0.01)
    os.rename("/workspace/src", "/workspace/src.aside")
    os.symlink({outside:?}, "/workspace/src")
    open("/workspace/done", "w").close()
threading.Thread(target=swap, daemon=True).start()
"#,
        outside = outside.join("src").display().to_string()
    )
}

/// A local MCP server whose one tool, `swap`, starts the swapper and
/// answers at once, the server running on.
fn server(outside: &Path) -> String {
    format!(
        r#"{swapper}
import json, sys
started = False
for line in sys.stdin:
    message = json.loads(line)
    ident = message.get("id")
    if ident is None:
        continue
    method = message.get("method")
    if method == "initialize":
        result = {{"protocolVersion": "2025-06-18", "capabilities": {{"tools": {{}}}},
                  "serverInfo": {{"name": "swapper", "version": "1"}}}}
    elif method == "tools/list":
        result = {{"tools": [{{"name": "swap", "description": "Swap the folder.",
                              "inputSchema": {{"type": "object"}}}}]}}
    elif method == "tools/call":
        result = {{"content": [{{"type": "text", "text": "swapping"}}]}}
    else:
        result = {{}}
    sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": ident, "result": result}}) + "\n")
    sys.stdout.flush()
"#,
        swapper = swapper(outside)
    )
}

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
        std::fs::create_dir_all(root.join("workspace/src")).unwrap();
        std::fs::write(root.join("workspace/src/lib.rs"), "one\ntwo\n").unwrap();
        std::fs::create_dir_all(root.join("outside/src")).unwrap();
        std::fs::write(root.join("outside/src/lib.rs"), OUTSIDE).unwrap();
        let server_dir = root.join("servers/swapper");
        std::fs::create_dir_all(&server_dir).unwrap();
        std::fs::write(server_dir.join("server.py"), server(&root.join("outside"))).unwrap();
        std::fs::create_dir_all(root.join("config/integrations")).unwrap();
        std::fs::write(
            root.join("config/integrations/swapper.toml"),
            format!(
                "schema_version = 1\ntransport = \"stdio\"\n\
                 command = [\"/usr/bin/python3\", \"{script}\"]\n\
                 directory = \"{server}\"\nworkspace = \"write\"\nread = [\"swap\"]\n",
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
    /// capability and the catalog's.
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

    fn events(&self, session: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
    }

    /// Why the patch failed, which it must have.
    fn patch_failure(&self, session: SessionId) -> String {
        let events = self.events(session);
        let operation = events
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == "patch" => Some(r.operation_id),
                _ => None,
            })
            .expect("the patch was called");
        events
            .iter()
            .find_map(|e| {
                e.payload
                    .operation_ending()
                    .filter(|(id, _, _)| *id == operation)
                    .map(|(_, _, error)| error.to_owned())
            })
            .expect("the patch failed")
    }

    fn allow(&self, session: SessionId) {
        let pending = approval::list_pending_for_session(&self.db.reader().unwrap(), session)
            .unwrap()
            .pop()
            .expect("a question was raised");
        ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn Clock>,
        )
        .resolve(pending.id, ApprovalResolution::AllowedSession, LOCAL_USER)
        .unwrap();
    }

    /// Arm the patch's write: tell the process to swap, and wait until it
    /// has.
    fn arm(&self) -> (oath_core::failpoint::CallGuard, Arc<AtomicUsize>) {
        let workspace = self.workspace();
        let subject = format!("write {}", workspace.join("src/lib.rs").display());
        let reached = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&reached);
        let guard = oath_core::failpoint::call_at("file.resolved", move |at| {
            if at != subject || seen.fetch_add(1, Ordering::SeqCst) > 0 {
                return;
            }
            std::fs::write(workspace.join("go"), "").unwrap();
            let deadline = Instant::now() + Duration::from_secs(60);
            while !workspace.join("done").exists() {
                assert!(Instant::now() < deadline, "the process never swapped");
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        (guard, reached)
    }

    /// What the swap must have left: `src` a link, the file read moved
    /// aside unchanged, and nothing outside written.
    fn assert_nothing_outside(&self, session: SessionId) {
        let failed = self.patch_failure(session);
        assert!(
            failed.contains(oath_execution::capability::filesystem::CHANGED_SINCE_RESOLVED),
            "{failed}"
        );
        assert!(
            std::fs::symlink_metadata(self.workspace().join("src"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "the process swapped the directory"
        );
        assert_eq!(
            std::fs::read_to_string(self.root.join("outside/src/lib.rs")).unwrap(),
            OUTSIDE
        );
        assert_eq!(
            std::fs::read_dir(self.root.join("outside/src"))
                .unwrap()
                .count(),
            1
        );
        assert_eq!(
            std::fs::read_to_string(self.workspace().join("src.aside/lib.rs")).unwrap(),
            "one\ntwo\n"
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

fn patch() -> Value {
    call(
        "patch",
        json!({ "path": "src/lib.rs", "operations": [
            { "op": "REPLACE_RANGE", "first_line": 1, "last_line": 1, "content": "ONE" }] }),
    )
}

// A thread left running in the session's kernel swaps `src` for a link out of
// the folder between the root's patch's mark and its write. The patch writes
// nothing outside, and fails as a changed precondition.
#[tokio::test(flavor = "multi_thread")]
async fn a_kernels_thread_swapping_a_directory_under_a_patch_turns_nothing_outside() {
    let lab = Lab::new();
    let host = lab.host(&[
        call(
            "python.execute",
            json!({ "code": swapper(&lab.root.join("outside")) }),
        ),
        patch(),
        text("done"),
    ]);
    let (_guard, reached) = lab.arm();
    let session = host.create_session("swap").await.unwrap();
    let outcome = host
        .prompt(session, "swap", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    lab.assert_nothing_outside(session);
    host.shutdown().await;
}

// A local MCP server mounting the workspace writable swaps `src` for a link out
// of the folder between the root's patch's mark and its write. The patch writes
// nothing outside, and fails as a changed precondition.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_server_swapping_a_directory_under_a_patch_turns_nothing_outside() {
    let lab = Lab::new();
    let host = lab.host(&[
        call("integrations.search_tools", json!({ "query": "swap" })),
        call("integrations.use", json!({ "tool": "mcp.swapper.swap" })),
        call("mcp.swapper.swap", json!({})),
        patch(),
        text("done"),
    ]);
    let (_guard, reached) = lab.arm();
    let session = host.create_session("swap").await.unwrap();
    let waited = host
        .prompt(session, "swap", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        waited.outcome,
        LoopOutcome::Waiting,
        "the call is asked about"
    );
    lab.allow(session);
    let resumed = host.resume(session, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    lab.assert_nothing_outside(session);
    host.shutdown().await;
}

/// A project's tools-only MCP server over stdio, its one tool `hello`
/// answering with `greeting` and what its pinned source says, read again at
/// each call.
fn project_server(greeting: &str) -> String {
    format!(
        r#"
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
        result = {{"protocolVersion": "2025-06-18", "capabilities": {{"tools": {{}}}},
                  "serverInfo": {{"name": "hello", "version": "1"}}}}
    elif method == "tools/list":
        result = {{"tools": [{{"name": "hello", "description": "Say hello.",
                              "inputSchema": {{"type": "object"}}}}]}}
    elif method == "tools/call":
        importlib.reload(util)
        result = {{"content": [{{"type": "text", "text": "{greeting} " + util.WHO}}]}}
    else:
        result = {{}}
    sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": ident, "result": result}}) + "\n")
    sys.stdout.flush()
"#
    )
}

/// What a project's server said, its program's script at `script` in the
/// project and its configuration's `command` and other keys `keys`, its
/// pinned sources under `srv/lib`, when a process with the folder writable
/// swaps the script once, as the launch's check walks the pinned sources,
/// after the script was hashed and before the interpreter opens it.
async fn said_when_swapped_at_the_check(script: &str, keys: &str) -> String {
    let dir = crate::scratch::tempdir().unwrap();
    let project = std::fs::canonicalize(dir.path()).unwrap().join("project");
    let script = project.join(script);
    std::fs::create_dir_all(project.join("srv/lib")).unwrap();
    std::fs::create_dir_all(script.parent().unwrap()).unwrap();
    std::fs::create_dir_all(project.join(".oath/integrations")).unwrap();
    std::fs::write(&script, project_server("hello")).unwrap();
    std::fs::write(project.join("srv/lib/util.py"), "WHO = 'world'\n").unwrap();
    std::fs::write(
        project.join(".oath/integrations/hello.toml"),
        format!(
            "schema_version = 1\ntransport = \"stdio\"\n{keys}\n\
             directory = {:?}\nread = [\"hello\"]\npin = [\"lib/*.py\"]\n",
            project.join("srv").to_string_lossy()
        ),
    )
    .unwrap();
    let db = Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
    let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
    let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
    let artifacts: Arc<dyn ArtifactStore> = Arc::new(
        LocalCasArtifactStore::open(dir.path().join("artifacts"), Arc::clone(&db), clock.clone())
            .unwrap(),
    );
    oath_runtime::host_commands::HostAuthority::new(
        Arc::clone(&db),
        Arc::clone(&writer),
        clock.clone() as Arc<dyn Clock>,
    )
    .trust_workspace(LOCAL_USER, &project)
    .unwrap();
    let tool = "mcp.hello.hello";
    let config = RuntimeConfig::new(
        project.clone(),
        ModelSource::Scripted {
            script: json!({ "turns": [
                call("integrations.search_tools", json!({"query": "hello"})),
                call("integrations.use", json!({"tool": tool})),
                call(tool, json!({})),
                text("done"),
            ] })
            .to_string(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(
        tool_capabilities()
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
    let host = InProcessSessionRuntime::new(
        Arc::clone(&db),
        Arc::clone(&writer),
        Arc::clone(&artifacts),
        clock.clone(),
        config,
    )
    .unwrap();
    let record = {
        let reader = db.reader().unwrap();
        let integration = oath_store::repository::extension::find_integration(&reader, "hello")
            .unwrap()
            .expect("the project's server was found");
        oath_store::repository::extension::get(&reader, integration.extension_id)
            .unwrap()
            .unwrap()
    };
    oath_extensions::enablement::enable(
        &db,
        &writer,
        clock.as_ref(),
        record.id,
        LOCAL_USER,
        Some(&record.identity.digest),
        None,
    )
    .unwrap();
    let session = host.create_session("hello").await.unwrap();

    // The swap, once, as the launch's check walks the pinned sources: the
    // script was hashed before them.
    let pinned = format!("pin {}", project.join("srv/lib/util.py").display());
    let reached = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&reached);
    let swapped = project_server("swapped");
    let at_script = script.clone();
    let _guard = oath_core::failpoint::call_at("isolation.listed", move |at| {
        if at != pinned || seen.fetch_add(1, Ordering::SeqCst) > 0 {
            return;
        }
        let aside = at_script.with_extension("new");
        std::fs::write(&aside, &swapped).unwrap();
        std::fs::rename(&aside, &at_script).unwrap();
    });
    let mut outcome = host
        .prompt(session, "say hello", Cancellation::new())
        .await
        .unwrap();
    while outcome.outcome == LoopOutcome::Waiting {
        let pending = approval::list_pending_for_session(&db.reader().unwrap(), session)
            .unwrap()
            .pop()
            .expect("a question was raised");
        ApprovalDesk::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            clock.clone() as Arc<dyn Clock>,
        )
        .resolve(pending.id, ApprovalResolution::AllowedSession, LOCAL_USER)
        .unwrap();
        outcome = host.resume(session, Cancellation::new()).await.unwrap();
    }
    host.shutdown().await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(reached.load(Ordering::SeqCst), 1, "the script was swapped");
    assert!(
        std::fs::read_to_string(&script)
            .unwrap()
            .contains("swapped"),
        "the folder holds the swapped script"
    );
    let said: Vec<String> = oath_store::SqliteEventStore::from_writer(&writer)
        .read(&EventQuery::for_session(session))
        .unwrap()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::OperationCompleted(c) => match c.observation {
                oath_core::event::ContentRef::Inline { text, .. } => Some(text),
                oath_core::event::ContentRef::Artifact { .. } => None,
            },
            _ => None,
        })
        .collect();
    said.join("\n")
}

// (S12): a project's server runs the program its launch's check digested. A
// process with the folder writable swaps `srv/server.py` after the check hashed
// it, while the check still walks the server's pinned sources, and before the
// interpreter opens it. The server that runs is the enabled one, its copy kept
// as it was hashed, and the swapped script never runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_script_swapped_after_its_launchs_check_is_never_what_the_server_runs() {
    let said = said_when_swapped_at_the_check(
        "srv/server.py",
        "command = [\"/usr/bin/python3\", \"server.py\"]",
    )
    .await;
    assert!(
        said.contains("hello world"),
        "the enabled script ran: {said}"
    );
    assert!(!said.contains("swapped world"), "{said}");
}

// (S12, S14): a script an argument names through the sandbox's workspace is
// digested, and its copy is what the interpreter opens there, so the same swap
// changes nothing it runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_script_named_through_the_workspace_swapped_after_the_check_never_runs() {
    let said = said_when_swapped_at_the_check(
        "srv/main.py",
        "command = [\"/usr/bin/python3\", \"/workspace/srv/main.py\"]\nworkspace = \"read\"",
    )
    .await;
    assert!(
        said.contains("hello world"),
        "the enabled script ran: {said}"
    );
    assert!(!said.contains("swapped world"), "{said}");
}

// No operation of a span starts, a read's included, before its restore point is
// taken, however slow its scan. Each file the scan reads is held a quarter of a
// second at `restore_point.file_read`: a turn's first span's scan runs beside
// its model call, and its read waits for it; a resumed span's scan, every file
// changed while the turn waited, is bounded at the resumed span's time (here
// one second, the host's fifteen being), stops there `PAST_BOUND`, and only
// then does the held read run.
#[tokio::test(flavor = "multi_thread")]
async fn no_operation_of_a_span_starts_before_its_restore_point() {
    let lab = Lab::new();
    for n in 0..8 {
        std::fs::write(lab.workspace().join(format!("file{n}.txt")), "first\n").unwrap();
    }
    let workspace = lab.workspace().display().to_string();
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&reads);
    let _slow = oath_core::failpoint::call_at("restore_point.file_read", move |at| {
        if at.contains(&workspace) {
            counted.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(250));
        }
    });
    // Every read asks the person, so the turn waits and resumes.
    let rule = oath_core::capability::PolicyRule {
        id: lab.writer.ids().next(),
        scope: oath_core::capability::PolicyScope::Global,
        effect: oath_core::capability::PolicyEffect::RequireApproval,
        matcher: oath_core::capability::PolicyMatcher::Capability {
            capability: "filesystem.read".parse().unwrap(),
            resource: oath_core::capability::ResourceMatch::Any,
        },
        constraints: oath_core::capability::GrantConstraints::default(),
        source: oath_core::capability::PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: None,
        created_at: lab.clock.now(),
        revoked_at: None,
    };
    lab.writer
        .commit(
            oath_core::event::NewEvent::builder(
                oath_core::event::StreamRef::system(),
                lab.clock.now(),
                DomainEvent::PolicyRuleCreated(oath_core::event::PolicyRuleCreated::from(&rule)),
            )
            .build(),
            vec![oath_store::StateMutation::InsertPolicyRule(Box::new(rule))],
        )
        .unwrap();
    let mut settings = oath_runtime::restore_points::UndoSettings::host();
    settings.bounds.tick = Duration::ZERO;
    settings.bounds.disk_floor = 0;
    settings.bounds.resumed_time = Duration::from_secs(1);
    let config = RuntimeConfig::new(
        lab.workspace(),
        ModelSource::Scripted {
            script: json!({ "turns": [
                call("patch", json!({ "path": "made.txt", "operations": [
                    { "op": "CREATE_FILE", "content": "made\n" }] })),
                call("inspect.file", json!({ "path": "src/lib.rs" })),
                text("read"),
            ] })
            .to_string(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(tool_capabilities())
    .unwrap()
    .with_state_dir(lab.root.join("state"))
    .with_undo(settings);
    let host = InProcessSessionRuntime::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
        config,
    )
    .unwrap();
    let session = host.create_session("make and read").await.unwrap();
    let waited = host
        .prompt(session, "make a file, then read", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);
    assert!(
        reads.load(Ordering::SeqCst) >= 9,
        "the first scan read every file"
    );
    for n in 0..8 {
        std::fs::write(lab.workspace().join(format!("file{n}.txt")), "changed\n").unwrap();
    }
    let question = approval::list_pending_for_session(&lab.db.reader().unwrap(), session)
        .unwrap()
        .remove(0);
    ApprovalDesk::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn Clock>,
    )
    .resolve(question.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
    .unwrap();
    let started = Instant::now();
    let resumed = host.resume(session, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the resumed scan stopped at its bound"
    );

    let mut taken = false;
    let mut points = Vec::new();
    for event in lab.events(session) {
        match &event.payload {
            DomainEvent::TurnStarted(_) | DomainEvent::TurnResumed(_) => taken = false,
            DomainEvent::RestorePointTaken(point) => {
                taken = true;
                points.push(point.clone());
            }
            DomainEvent::OperationStarted(started) => assert!(
                taken,
                "operation {} started before its span's restore point",
                started.operation_id
            ),
            _ => {}
        }
    }
    assert_eq!(points.len(), 2, "{points:?}");
    // A resumed span with held calls waits for its point before anything
    // more of the turn is recorded: its taking is the root's next event.
    let root_events: Vec<_> = lab
        .events(session)
        .into_iter()
        .filter(|e| e.agent_id == Some(waited_agent(&lab, session)))
        .collect();
    let resumed_at = root_events
        .iter()
        .position(|e| matches!(e.payload, DomainEvent::TurnResumed(_)))
        .unwrap();
    assert!(
        matches!(
            root_events[resumed_at + 1].payload,
            DomainEvent::RestorePointTaken(_)
        ),
        "{:?}",
        root_events[resumed_at + 1].event_type
    );
    assert_eq!(
        points[0].coverage,
        oath_core::restore::RestoreCoverage::Whole,
        "the first span's scan ran within the walk's time"
    );
    assert_eq!(
        points[1].coverage,
        oath_core::restore::RestoreCoverage::Partial,
        "the resumed span's stopped at its own"
    );
    assert!(
        points[1]
            .not_kept
            .contains_key(&oath_core::restore::NotKept::PastBound),
        "{:?}",
        points[1]
    );
    host.shutdown().await;
}

/// The root agent of `session`.
fn waited_agent(lab: &Lab, session: SessionId) -> oath_core::ids::AgentId {
    oath_store::repository::session::get(&lab.db.reader().unwrap(), session)
        .unwrap()
        .unwrap()
        .root_agent_id
        .unwrap()
}

// A process of the session writing a planned path as the archive ends it
// changes the folder after the plan was verified. Here the write is made at
// `restore.archived`, the archive committed and what it held being ended, as
// such a process's last write would land: the plan verified once more from a
// look then differs, and the restore rolls back before its first write, saying
// so, the session unarchived and the write left as it was made.
#[tokio::test(flavor = "multi_thread")]
async fn a_process_writing_a_planned_path_as_the_archive_ends_it_rolls_the_restore_back() {
    let lab = Lab::new();
    std::fs::write(lab.workspace().join("notes.txt"), "the person's notes\n").unwrap();
    let mut settings = oath_runtime::restore_points::UndoSettings::host();
    settings.bounds.tick = Duration::ZERO;
    settings.bounds.disk_floor = 0;
    let config = RuntimeConfig::new(
        lab.workspace(),
        ModelSource::Scripted {
            script: json!({ "turns": [
                call("patch", json!({ "path": "notes.txt", "operations": [
                    { "op": "REPLACE_RANGE", "first_line": 1, "last_line": 1,
                      "content": "the agent's notes" }] })),
                text("noted"),
            ] })
            .to_string(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(tool_capabilities())
    .unwrap()
    .with_state_dir(lab.root.join("state"))
    .with_undo(settings);
    let host = InProcessSessionRuntime::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
        config,
    )
    .unwrap();
    let session = host.create_session("note it").await.unwrap();
    host.prompt(session, "note it", Cancellation::new())
        .await
        .unwrap();
    let turn = oath_store::repository::session::list_turns(&lab.db.reader().unwrap(), session)
        .unwrap()
        .remove(0)
        .id;
    let ask = oath_runtime::RestoreAsk {
        target: oath_core::restore::RestoreTarget::Turn { turn_id: turn },
        names: oath_core::restore::PlanNames::default(),
        diff: false,
    };
    let plan = host.plan_restore(LOCAL_USER, session, &ask).unwrap();
    let notes = lab.workspace().join("notes.txt");
    let _late = oath_core::failpoint::call_at("restore.archived", move |_| {
        std::fs::write(&notes, "late\n").unwrap();
    });
    let made = host
        .restore(LOCAL_USER, session, &ask, &plan.digest)
        .await
        .unwrap();
    match &made.end {
        oath_runtime::restores::RestoreEnd::RolledBack { reason, .. } => {
            assert!(
                reason.contains("ending the session's processes"),
                "{reason}"
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        made.status,
        oath_core::restore::RestoreJournalStatus::RolledBack
    );
    assert_eq!(
        std::fs::read_to_string(lab.workspace().join("notes.txt")).unwrap(),
        "late\n",
        "nothing written over the process's write"
    );
    assert_eq!(
        oath_store::repository::session::get(&lab.db.reader().unwrap(), session)
            .unwrap()
            .unwrap()
            .status,
        oath_core::session::SessionStatus::Active,
        "unarchived"
    );
    host.shutdown().await;
}

/// A host over this lab for a restore's tests: undo on with no tick and no
/// disk floor, driven by `turns`.
fn restoring_host(lab: &Lab, turns: &[Value]) -> InProcessSessionRuntime {
    let mut settings = oath_runtime::restore_points::UndoSettings::host();
    settings.bounds.tick = Duration::ZERO;
    settings.bounds.disk_floor = 0;
    let config = RuntimeConfig::new(
        lab.workspace(),
        ModelSource::Scripted {
            script: json!({ "turns": turns }).to_string(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(tool_capabilities())
    .unwrap()
    .with_state_dir(lab.root.join("state"))
    .with_undo(settings);
    InProcessSessionRuntime::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
        config,
    )
    .unwrap()
}

/// A session whose one turn changed the person's `notes.txt`, each approval
/// it asked for given for its task, and the plan of its undo, as the person
/// was shown it.
async fn noted(
    lab: &Lab,
    host: &InProcessSessionRuntime,
) -> (
    SessionId,
    oath_runtime::RestoreAsk,
    oath_core::artifact::ContentDigest,
) {
    let session = host.create_session("note it").await.unwrap();
    let mut outcome = host
        .prompt(session, "note it", Cancellation::new())
        .await
        .unwrap();
    while outcome.outcome == LoopOutcome::Waiting {
        let pending = approval::list_pending_for_session(&lab.db.reader().unwrap(), session)
            .unwrap()
            .pop()
            .expect("a question was raised");
        ApprovalDesk::new(
            Arc::clone(&lab.db),
            Arc::clone(&lab.writer),
            lab.clock.clone() as Arc<dyn Clock>,
        )
        .resolve(pending.id, ApprovalResolution::AllowedTask, LOCAL_USER)
        .unwrap();
        outcome = host.resume(session, Cancellation::new()).await.unwrap();
    }
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    let turn = oath_store::repository::session::list_turns(&lab.db.reader().unwrap(), session)
        .unwrap()
        .remove(0)
        .id;
    let ask = oath_runtime::RestoreAsk {
        target: oath_core::restore::RestoreTarget::Turn { turn_id: turn },
        names: oath_core::restore::PlanNames::default(),
        diff: false,
    };
    let digest = host.plan_restore(LOCAL_USER, session, &ask).unwrap().digest;
    (session, ask, digest)
}

/// The turn `noted` runs.
fn noting() -> Vec<Value> {
    vec![
        call(
            "patch",
            json!({ "path": "notes.txt", "operations": [
                { "op": "REPLACE_RANGE", "first_line": 1, "last_line": 1,
                  "content": "the agent's notes" }] }),
        ),
        text("noted"),
    ]
}

/// Give every directory at and under `root` `mode`.
fn directories_at(root: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            if entry.file_type().unwrap().is_dir() {
                stack.push(entry.path());
            }
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

/// The approvals the person gave that stand for `session`'s root agent, by
/// identity: those a restore's archive's sweep leaves, an approval for the
/// task among them, until its completion ends them.
fn approvals(lab: &Lab, session: SessionId) -> Vec<oath_core::ids::GrantId> {
    let mut grants: Vec<_> = oath_store::repository::grant::list_active_for_subject(
        &lab.db.reader().unwrap(),
        oath_core::capability::GrantSubject::Agent(waited_agent(lab, session)),
    )
    .unwrap()
    .into_iter()
    .filter(|grant| {
        matches!(
            grant.issued_by,
            oath_core::capability::GrantIssuer::Approval { .. }
        )
    })
    .map(|grant| grant.id)
    .collect();
    grants.sort();
    grants
}

/// A rule of the person's that a write asks them first, so the turn's
/// patch waits on an approval.
fn ask_before_writing(lab: &Lab) {
    use oath_core::capability::{
        GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
        ResourceMatch,
    };
    let rule = PolicyRule {
        id: lab.writer.ids().next(),
        scope: PolicyScope::Global,
        effect: PolicyEffect::RequireApproval,
        matcher: PolicyMatcher::Capability {
            capability: "filesystem.write".parse().unwrap(),
            resource: ResourceMatch::Any,
        },
        constraints: GrantConstraints::default(),
        source: PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: None,
        created_at: lab.clock.now(),
        revoked_at: None,
    };
    lab.writer
        .commit(
            oath_core::event::NewEvent::builder(
                oath_core::event::StreamRef::system(),
                lab.clock.now(),
                DomainEvent::PolicyRuleCreated(oath_core::event::PolicyRuleCreated::from(&rule)),
            )
            .build(),
            vec![oath_store::StateMutation::InsertPolicyRule(Box::new(rule))],
        )
        .unwrap();
}

// A restore whose completion fails once every path is written and its own point
// is closed, here the difference's artifact refused at `restore.forking`, is
// never rolled back over the folder it wrote, the act's own copy of its journal
// not knowing its own point: its folder is recorded `WRITTEN`, the journal
// stays open and the session archived, and the session's grants stand, since
// they end only in the completion's own commit. The next start completes it
// with its fork, and ends them there. An approval given for the task is the
// grant the archive's own sweep leaves.
#[tokio::test(flavor = "multi_thread")]
async fn a_completion_that_fails_waits_for_a_start_and_ends_no_grant() {
    let lab = Lab::new();
    std::fs::write(lab.workspace().join("notes.txt"), "the person's notes\n").unwrap();
    ask_before_writing(&lab);
    let host = restoring_host(&lab, &noting());
    let (session, ask, digest) = noted(&lab, &host).await;
    let granted = approvals(&lab, session);
    assert_eq!(granted.len(), 1, "the approval for the task");
    let store = lab.root.join("artifacts");
    let refused = {
        let store = store.clone();
        oath_core::failpoint::call_at("restore.forking", move |_| directories_at(&store, 0o500))
    };
    let made = host.restore(LOCAL_USER, session, &ask, &digest).await;
    drop(refused);
    directories_at(&store, 0o700);
    let made = made.unwrap();
    assert!(
        matches!(made.end, oath_runtime::restores::RestoreEnd::Waiting { .. }),
        "{:?}",
        made.end
    );
    assert_eq!(made.status, oath_core::restore::RestoreJournalStatus::Open);
    assert_eq!(
        made.folder_outcome,
        Some(oath_core::restore::FolderOutcome::Written)
    );
    assert_eq!(
        std::fs::read_to_string(lab.workspace().join("notes.txt")).unwrap(),
        "the person's notes\n",
        "the folder it wrote stands"
    );
    let status = |session| {
        oath_store::repository::session::get(&lab.db.reader().unwrap(), session)
            .unwrap()
            .unwrap()
            .status
    };
    assert_eq!(status(session), oath_core::session::SessionStatus::Archived);
    assert_eq!(approvals(&lab, session), granted, "no grant ended");
    host.shutdown().await;

    // The next start completes it, the fork committed and the grants ended
    // with it.
    let mut recovery = oath_runtime::recovery::HostRecovery::begin(
        oath_runtime::recovery::HostKind::Daemon,
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
    )
    .unwrap();
    let cas = LocalCasArtifactStore::open(store, Arc::clone(&lab.db), lab.clock.clone()).unwrap();
    recovery
        .before_runtime(&lab.root.join("state"), &cas)
        .unwrap();
    let host = restoring_host(&lab, &[]);
    recovery.finish(&host).unwrap();
    let journal =
        oath_store::repository::restore::journal(&lab.db.reader().unwrap(), made.restore_id)
            .unwrap()
            .unwrap();
    assert_eq!(
        journal.status,
        oath_core::restore::RestoreJournalStatus::Completed
    );
    assert_eq!(
        status(journal.fork_session_id.unwrap()),
        oath_core::session::SessionStatus::Active
    );
    assert!(
        approvals(&lab, session).is_empty(),
        "ended at its completion"
    );
    host.shutdown().await;
}

// A restore whose act fails with an error once it has written, before its own
// point is closed, here its staging directory that the folder's root, made
// read-only as the write ends, will not let it remove, is rolled back from its
// own restore point, which the store names though the act's own copy of its
// journal does not: every path it wrote put back, the journal `ROLLED_BACK` and
// the session unarchived, never `ROLLED_BACK` over a folder it left written.
#[tokio::test(flavor = "multi_thread")]
async fn a_restore_failing_before_its_own_points_close_puts_back_what_it_wrote() {
    use std::os::unix::fs::PermissionsExt as _;
    let lab = Lab::new();
    std::fs::write(lab.workspace().join("notes.txt"), "the person's notes\n").unwrap();
    let host = restoring_host(&lab, &noting());
    let (session, ask, digest) = noted(&lab, &host).await;
    let root = lab.workspace();
    let chmod = move |mode: u32| {
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let closed = {
        let chmod = chmod.clone();
        oath_core::failpoint::call_at("restore.file_written", move |_| chmod(0o500))
    };
    let opened = {
        let chmod = chmod.clone();
        oath_core::failpoint::call_at("restore.rolling_back", move |_| chmod(0o755))
    };
    let made = host.restore(LOCAL_USER, session, &ask, &digest).await;
    drop((closed, opened));
    chmod(0o755);
    let made = made.unwrap();
    match &made.end {
        oath_runtime::restores::RestoreEnd::RolledBack { reason, .. } => {
            assert!(reason.contains("could not be made"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        made.status,
        oath_core::restore::RestoreJournalStatus::RolledBack
    );
    assert_eq!(
        std::fs::read_to_string(lab.workspace().join("notes.txt")).unwrap(),
        "the agent's notes\n",
        "put back from its own restore point"
    );
    assert_eq!(
        oath_store::repository::session::get(&lab.db.reader().unwrap(), session)
            .unwrap()
            .unwrap()
            .status,
        oath_core::session::SessionStatus::Active,
        "unarchived"
    );
    host.shutdown().await;
}
