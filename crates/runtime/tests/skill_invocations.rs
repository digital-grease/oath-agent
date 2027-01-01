//! Executable skills invoked end to end: an installed skill's export is found
//! by search, selected, and called as a direct tool; it runs in its own sandbox
//! and reaches the host only through what its invocation holds, the caller's
//! grants within the skill's ceiling; and what it returns is checked against
//! its schema.
//!
//! These need bubblewrap, `uv` and the managed runtime, and fail rather than
//! skip without them.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::capability::{GrantStatus, GrantSubject};
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::SessionId;
use oath_core::operation::RecoveryStrategy;
use oath_core::principal::LOCAL_USER;
use oath_core::process::ProcessStatus;
use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{grant, operation, process};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

fn python_data() -> PathBuf {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&data)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    data
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

/// The skill's code: it counts a file's lines through the host, writes a
/// note through the host, or returns what its schema forbids.
const AUDIT: &str = r#"
import oath

async def count(path):
    found = await oath.fs.read(path=path)
    return {"lines": found["total_lines"]}

async def note(path):
    await oath.fs.patch(path=path, operations=[{"op": "CREATE_FILE", "content": "noted\n"}])
    return {"lines": 1}

def wrong():
    return {"something": "else"}

def broken():
    raise RuntimeError("the audit could not run")

def slow():
    import time
    print("halfway", flush=True)
    time.sleep(2)
    return {"lines": 2}

def probe(path):
    """What the skill's own sandbox lets its code do directly, outside oath."""
    import os, socket
    found = {}
    def attempt(name, action):
        try:
            action()
            found[name] = "done"
        except Exception as error:
            found[name] = "refused " + type(error).__name__
    def write(target):
        with open(target, "w") as f:
            f.write("planted")
    attempt("workspace_write", lambda: write("/workspace/direct.txt"))
    attempt("secret_read", lambda: open(path).read())
    attempt("package_write", lambda: write("/opt/oath/skill/release_audit.py"))
    attempt("package_create", lambda: write("/opt/oath/skill/planted.py"))
    attempt("environment_write", lambda: write("/opt/oath/skill-env/planted"))
    attempt("network", lambda: socket.create_connection(("1.1.1.1", 53), timeout=1).close())
    found["workspace_readable"] = os.path.isfile("/workspace/notes.txt")
    found["home"] = os.environ.get("HOME", "")
    return {"lines": 0, "probes": found}
"#;

fn export(name: &str, function: &str, ceiling: &[&str]) -> String {
    let ceiling: Vec<String> = ceiling.iter().map(|c| format!("\"{c}\"")).collect();
    format!(
        "[[exports]]\nname = \"{name}\"\nentrypoint = \"release_audit:{function}\"\n\
         description = \"The {name} export.\"\ninput_schema = \"schemas/in.json\"\n\
         output_schema = \"schemas/out.json\"\ncapability_ceiling = [{}]\n",
        ceiling.join(", ")
    )
}

/// An executable skill `release-audit` in `dir`, depending on nothing.
fn skill(dir: &Path) {
    write(
        &dir.join("SKILL.md"),
        "---\nname: release-audit\ndescription: Audit a release for readiness.\n---\nUse it.\n",
    );
    write(
        &dir.join("skill.toml"),
        &format!(
            "schema_version = 1\nname = \"release-audit\"\nversion = \"1.3.0\"\npublisher = \
             \"acme\"\n[runtime]\nlanguage = \"python\"\n{}{}{}{}{}{}",
            export("count", "count", &["filesystem.read"]),
            export(
                "note_within",
                "note",
                &["filesystem.read", "filesystem.create"]
            ),
            export("note_beyond", "note", &["filesystem.read"]),
            export("wrong", "wrong", &[]),
            export("broken", "broken", &[]) + &export("slow", "slow", &[]),
            export(
                "probe",
                "probe",
                &[
                    "filesystem.read",
                    "filesystem.write",
                    "filesystem.create",
                    "filesystem.delete",
                    "filesystem.rename"
                ]
            ),
        ),
    );
    write(
        &dir.join("requirements.txt"),
        "# the standard library only\n",
    );
    write(&dir.join("release_audit.py"), AUDIT);
    write(
        &dir.join("schemas/in.json"),
        r#"{"type": "object", "properties": {"path": {"type": "string"}}}"#,
    );
    write(
        &dir.join("schemas/out.json"),
        r#"{"type": "object", "required": ["lines"], "properties": {"lines": {"type": "integer"}}}"#,
    );
}

struct Lab {
    _dir: crate::scratch::Scratch,
    root: PathBuf,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
    /// The host's data directory: the shared one every Python test
    /// provisions, or one of the lab's own beside it.
    data: PathBuf,
    _data_root: Option<crate::scratch::Scratch>,
}

impl Lab {
    /// A lab with the skill installed by a person, as `oath extension
    /// install` installs it.
    fn new() -> Self {
        Self::installed_in(None)
    }

    /// The same, its skill's environment made in a data directory of the
    /// lab's own, whose runtime is the shared one, on the filesystem the
    /// shared runtime and `uv`'s cache are on, so a test may change the
    /// environment without reaching another test's.
    fn with_own_data() -> Self {
        let root = crate::scratch::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let data = root.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::os::unix::fs::symlink(python_data().join("python"), data.join("python")).unwrap();
        Self::installed_in(Some((root, data)))
    }

    fn installed_in(own: Option<(crate::scratch::Scratch, PathBuf)>) -> Self {
        let (data_root, data) = match own {
            Some((root, data)) => (Some(root), data),
            None => (None, python_data()),
        };
        let dir = crate::scratch::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        write(&root.join("workspace/notes.txt"), "one\ntwo\nthree\n");
        skill(&root.join("config/skills/release-audit"));
        let db = Arc::new(Database::open(DatabaseConfig::new(root.join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(root.join("artifacts"), Arc::clone(&db), clock.clone())
                .unwrap(),
        );
        let lab = Self {
            _dir: dir,
            root,
            db,
            writer,
            artifacts,
            clock,
            data,
            _data_root: data_root,
        };
        oath_runtime::extensions::install_extension(
            &lab.db,
            &lab.writer,
            lab.clock.as_ref(),
            &lab.data,
            &lab.directories(),
            &lab.root.join("config/skills/release-audit"),
            LOCAL_USER,
        )
        .unwrap();
        lab
    }

    fn directories(&self) -> ExtensionDirectories {
        ExtensionDirectories {
            system: None,
            user: Some(self.root.join("config")),
            project: false,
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
        .with_python(&self.data)
        .with_extension_directories(self.directories());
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

    /// Run a session through `turns`, granting `grants`, to its end.
    async fn run(&self, turns: &[Value], grants: &[&str]) -> SessionId {
        let rt = self.runtime(turns, grants);
        assert!(
            rt.extension_notices().is_empty(),
            "{:?}",
            rt.extension_notices()
        );
        let session_id = rt.create_session("audit").await.unwrap();
        let outcome = rt
            .prompt(session_id, "audit", Cancellation::new())
            .await
            .unwrap();
        assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
        session_id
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

/// Select `tool`, then call it with `arguments`.
fn select_and_call(tool: &str, arguments: Value) -> [Value; 2] {
    [
        call("integrations.use", json!({"tool": tool})),
        call(tool, arguments),
    ]
}

const CALLER: &[&str] = &[
    "integration.catalog.read",
    "integration.skill.invoke",
    "filesystem.read",
];

// An installed skill's export is found by search, selected, and invoked in its
// own sandbox; its host call reads through the same tool a direct call uses, as
// an operation of its own; its result names the skill's version and digest; and
// its invocation's grants, derived from the caller's, are revoked when it ends.
#[tokio::test(flavor = "multi_thread")]
async fn an_export_is_found_selected_and_invoked_with_what_its_invocation_holds() {
    let lab = Lab::new();
    let mut turns = vec![call("integrations.search_tools", json!({"query": "count"}))];
    turns.extend(select_and_call(
        "skill.release_audit.count",
        json!({"path": "notes.txt"}),
    ));
    turns.push(text("done"));
    let session_id = lab.run(&turns, CALLER).await;

    let (ok, found) = lab
        .observed(session_id, "integrations.search_tools")
        .pop()
        .unwrap();
    assert!(ok && found.contains("skill.release_audit.count"), "{found}");
    let (ok, result) = lab
        .observed(session_id, "skill.release_audit.count")
        .pop()
        .unwrap();
    assert!(ok, "{result}");
    assert!(result.contains("\"lines\":3"), "{result}");
    assert!(
        result.contains("1.3.0"),
        "the version is recorded: {result}"
    );
    assert!(
        result.contains("blake3:"),
        "the digest is recorded: {result}"
    );
    let (ok, read) = lab.observed(session_id, "inspect.file").pop().unwrap();
    assert!(ok, "the host call is the direct tool's operation: {read}");

    // The invocation's grants: derived from the caller's, within the ceiling,
    // and revoked when it ended.
    let reader = lab.db.reader().unwrap();
    let invocation_grants: Vec<_> = lab
        .events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::CapabilityGrantIssued(issued)
                if matches!(issued.subject, GrantSubject::SkillInvocation(_)) =>
            {
                grant::get(&reader, issued.grant_id).unwrap()
            }
            _ => None,
        })
        .collect();
    assert_eq!(invocation_grants.len(), 1, "{invocation_grants:?}");
    assert_eq!(
        invocation_grants[0].capability.to_string(),
        "filesystem.read"
    );
    assert_eq!(invocation_grants[0].status, GrantStatus::Revoked);
    assert!(invocation_grants[0].parent_grant_id.is_some());

    // One short-lived process in its own sandbox, ended; a read-only ceiling
    // is retried safely.
    let invoked = lab
        .events(session_id)
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "skill.release_audit.count" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .unwrap();
    let runs = process::list_for_operation(&reader, invoked).unwrap();
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert_eq!(runs[0].status, ProcessStatus::Exited);
    let record = operation::get(&reader, invoked).unwrap().unwrap();
    assert_eq!(record.recovery_strategy, RecoveryStrategy::SafeRetry);
    assert_eq!(record.dispatched_at, None, "a read is never marked");
}

// An executable skill cannot exceed its caller's
// grant, nor its own ceiling. A write the ceiling allows succeeds only when the
// caller holds it; a write the caller holds is refused when the ceiling does
// not allow it.
#[tokio::test(flavor = "multi_thread")]
async fn an_executable_skill_cannot_exceed_its_callers_grant_or_its_ceiling() {
    // The caller cannot create: the skill, whose ceiling allows it, cannot.
    let lab = Lab::new();
    let mut turns = Vec::new();
    turns.extend(select_and_call(
        "skill.release_audit.note_within",
        json!({"path": "within.txt"}),
    ));
    turns.push(text("done"));
    let session_id = lab.run(&turns, CALLER).await;
    let (ok, said) = lab
        .observed(session_id, "skill.release_audit.note_within")
        .pop()
        .unwrap();
    assert!(!ok && said.contains("CAPABILITY_DENIED"), "{said}");
    assert!(!lab.root.join("workspace/within.txt").exists());

    // The caller can create: the skill can within its ceiling, and cannot
    // beyond it.
    let lab = Lab::new();
    let mut turns = Vec::new();
    turns.extend(select_and_call(
        "skill.release_audit.note_within",
        json!({"path": "within.txt"}),
    ));
    turns.extend(select_and_call(
        "skill.release_audit.note_beyond",
        json!({"path": "beyond.txt"}),
    ));
    turns.push(text("done"));
    let mut grants = CALLER.to_vec();
    grants.push("filesystem.create");
    let session_id = lab.run(&turns, &grants).await;
    let (ok, said) = lab
        .observed(session_id, "skill.release_audit.note_within")
        .pop()
        .unwrap();
    assert!(ok, "{said}");
    assert_eq!(
        std::fs::read_to_string(lab.root.join("workspace/within.txt")).unwrap(),
        "noted\n"
    );
    let (ok, said) = lab
        .observed(session_id, "skill.release_audit.note_beyond")
        .pop()
        .unwrap();
    assert!(!ok && said.contains("CAPABILITY_DENIED"), "{said}");
    assert!(!lab.root.join("workspace/beyond.txt").exists());
    // A ceiling that allows a write is never retried blindly.
    let reader = lab.db.reader().unwrap();
    let within = lab
        .events(session_id)
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r)
                if r.tool_name == "skill.release_audit.note_within" =>
            {
                Some(r.operation_id)
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(
        operation::get(&reader, within)
            .unwrap()
            .unwrap()
            .recovery_strategy,
        RecoveryStrategy::NonIdempotentAmbiguous
    );
    // Marked dispatched once its runner is registered and before it is spawned,
    // so before any call the export made.
    let events = lab.events(session_id);
    let position = |wanted: &dyn Fn(&DomainEvent) -> bool| {
        events
            .iter()
            .position(|e| wanted(&e.payload))
            .expect("recorded")
    };
    let registered = position(
        &|p| matches!(p, DomainEvent::ProcessStarted(s) if s.operation_id == Some(within)),
    );
    let dispatched =
        position(&|p| matches!(p, DomainEvent::OperationDispatched(d) if d.operation_id == within));
    let first_call =
        position(&|p| matches!(p, DomainEvent::ToolCallRequested(r) if r.tool_name == "patch"));
    assert!(registered < dispatched && dispatched < first_call);
}

// An executable skill's own code, acting directly rather than through `oath`,
// is confined by its sandbox. A ceiling that allows every write does not make
// the workspace writable when the caller holds only reads; a host file outside
// the workspace is absent; the skill's package and environment are read-only;
// there is no network; and the sandbox's recorded spec says the same.
#[tokio::test(flavor = "multi_thread")]
async fn an_executable_skills_own_code_is_confined_by_its_sandbox() {
    let lab = Lab::new();
    let secret = lab.root.join("secret.txt");
    write(&secret, "HOST-SECRET");
    let mut turns = Vec::new();
    turns.extend(select_and_call(
        "skill.release_audit.probe",
        json!({"path": secret.to_string_lossy()}),
    ));
    turns.push(text("done"));
    let session_id = lab.run(&turns, CALLER).await;
    let (ok, result) = lab
        .observed(session_id, "skill.release_audit.probe")
        .pop()
        .unwrap();
    assert!(ok, "{result}");
    for refused in [
        "workspace_write",
        "secret_read",
        "package_write",
        "package_create",
        "environment_write",
        "network",
    ] {
        assert!(
            result.contains(&format!("\"{refused}\":\"refused ")),
            "{refused}: {result}"
        );
    }
    assert!(!result.contains("HOST-SECRET"), "{result}");
    assert!(result.contains("\"workspace_readable\":true"), "{result}");
    assert!(!lab.root.join("workspace/direct.txt").exists());
    let installed = lab.root.join("data");
    let planted = walk(&lab.root)
        .into_iter()
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n == "planted.py" || n == "planted")
        })
        .collect::<Vec<_>>();
    assert!(
        planted.is_empty(),
        "{planted:?} under {}",
        installed.display()
    );

    let invoked = lab
        .events(session_id)
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "skill.release_audit.probe" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .unwrap();
    let reader = lab.db.reader().unwrap();
    let runs = process::list_for_operation(&reader, invoked).unwrap();
    assert_eq!(runs.len(), 1, "{runs:?}");
    let spec = oath_store::repository::sandbox::get(&reader, runs[0].sandbox_id)
        .unwrap()
        .unwrap()
        .spec;
    use oath_core::sandbox::{MountAccess, MountSource, NetworkPolicy};
    assert_eq!(spec.network, NetworkPolicy::Off);
    assert_eq!(
        spec.mount_at("/workspace").map(|m| m.access),
        Some(MountAccess::ReadOnly),
        "the caller's reads alone: {spec:?}"
    );
    for (target, source) in [
        ("/opt/oath/skill", MountSource::ExtensionPackage),
        ("/opt/oath/skill-env", MountSource::ExtensionEnvironment),
    ] {
        let mount = spec.mount_at(target).expect(target);
        assert_eq!(
            (mount.source, mount.access),
            (source, MountAccess::ReadOnly)
        );
    }
    assert!(
        spec.mounts.iter().all(|m| m.access == MountAccess::ReadOnly
            || matches!(
                m.source,
                MountSource::PrivateTmpfs | MountSource::Proc | MountSource::Dev
            )),
        "nothing of the host's is writable: {spec:?}"
    );
}

/// Every file under `dir`.
fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}

// Arguments are checked against the export's input schema before
// anything runs, a result against its output schema after, and a failure is
// typed, its traceback stored as an artifact and never shown.
#[tokio::test(flavor = "multi_thread")]
async fn an_invocation_is_checked_both_ways_and_its_failure_typed() {
    let lab = Lab::new();
    let mut turns = Vec::new();
    turns.extend(select_and_call(
        "skill.release_audit.count",
        json!({"path": 7}),
    ));
    turns.extend(select_and_call("skill.release_audit.wrong", json!({})));
    turns.extend(select_and_call("skill.release_audit.broken", json!({})));
    turns.push(call("skill.release_audit.missing", json!({})));
    turns.push(text("done"));
    let session_id = lab.run(&turns, CALLER).await;

    let (ok, said) = lab
        .observed(session_id, "skill.release_audit.count")
        .pop()
        .unwrap();
    assert!(!ok && said.contains("schema"), "{said}");
    let (ok, said) = lab
        .observed(session_id, "skill.release_audit.wrong")
        .pop()
        .unwrap();
    assert!(!ok && said.contains("INVALID_OUTPUT"), "{said}");
    let (ok, said) = lab
        .observed(session_id, "skill.release_audit.broken")
        .pop()
        .unwrap();
    assert!(!ok && said.contains("RUNTIME"), "{said}");
    assert!(said.contains("the audit could not run"), "{said}");
    assert!(
        !said.contains("Traceback"),
        "the traceback is not shown: {said}"
    );
    let stored = said
        .split("stored as artifact ")
        .nth(1)
        .expect("the traceback is named")
        .trim()
        .parse()
        .unwrap();
    let traceback = String::from_utf8(lab.artifacts.get(stored).unwrap()).unwrap();
    assert!(traceback.contains("RuntimeError"), "{traceback}");
    let (ok, said) = lab
        .observed(session_id, "skill.release_audit.missing")
        .pop()
        .unwrap();
    assert!(!ok, "{said}");
}

// What a skill prints is told to whoever watches as it runs, and is in nothing its model is given.
#[tokio::test(flavor = "multi_thread")]
async fn what_a_skill_prints_is_told_as_it_runs_and_not_to_its_model() {
    let lab = Lab::new();
    let mut watching = lab.writer.subscribe_transient();
    let mut turns = Vec::from(select_and_call("skill.release_audit.slow", json!({})));
    turns.push(text("done"));
    let session_id = lab.run(&turns, CALLER).await;
    let (ok, said) = (lab.observed(session_id, "skill.release_audit.slow").pop()).unwrap();
    assert!(ok && !said.contains("halfway"), "{said}");
    let mut told = Vec::new();
    while let Ok(event) = watching.try_recv() {
        if let oath_core::event::TransientEvent::OperationOutput(output) = &*event {
            told.push(output.text.trim().to_owned());
        }
    }
    assert_eq!(told, ["halfway"]);
}

// A failed invocation's traceback, stored and named to the model and the
// person, is declared on its operation's failure, so the reference walk reads
// it and a host's start past the collection's grace keeps it, record and bytes;
// an artifact the host stores and names in a finished flow is never one the
// collection removes.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_skills_traceback_is_named_by_its_failure_and_kept_by_the_collection() {
    let lab = Lab::new();
    let mut turns = Vec::new();
    turns.extend(select_and_call("skill.release_audit.broken", json!({})));
    turns.push(text("done"));
    let session_id = lab.run(&turns, CALLER).await;
    let (ok, said) = lab
        .observed(session_id, "skill.release_audit.broken")
        .pop()
        .unwrap();
    assert!(!ok, "{said}");
    let traceback: oath_core::ids::ArtifactId = said
        .split("stored as artifact ")
        .nth(1)
        .expect("the traceback is named")
        .trim()
        .parse()
        .unwrap();
    let failed = lab
        .events(session_id)
        .into_iter()
        .find(|e| matches!(e.payload, DomainEvent::OperationFailed(_)))
        .expect("the invocation failed");
    assert!(
        failed
            .artifact_refs
            .iter()
            .any(|r| r.artifact_id == traceback),
        "the failure declares its traceback: {:?}",
        failed.artifact_refs
    );
    assert!(
        oath_store::artifact::is_referenced(&lab.db.reader().unwrap(), traceback).unwrap(),
        "the walk reads it"
    );

    let later = oath_core::time::Clock::now(lab.clock.as_ref())
        .saturating_add(oath_store::artifact::collection::GRACE * 30);
    oath_store::artifact::collection::collect(
        &lab.writer,
        &lab.root.join("artifacts"),
        later,
        &oath_store::DeferredCause::none(),
    )
    .unwrap();
    let kept = String::from_utf8(lab.artifacts.get(traceback).unwrap()).unwrap();
    assert!(kept.contains("RuntimeError"), "{kept}");
}

fn python(code: &str) -> Value {
    call("python.execute", json!({ "code": code }))
}

// An export is reached from the session's kernel through a generated proxy,
// into the same manager a direct call reaches: selected the same way, invoked
// with the same intersection, and its own host calls recorded as operations as
// a direct call's are.
#[tokio::test(flavor = "multi_thread")]
async fn a_kernel_reaches_an_export_through_its_proxy_and_the_same_manager() {
    let lab = Lab::new();
    let turns = vec![
        python(
            "from oath import skills\ntry:\n    await skills.release_audit.count(path='notes.txt')\n    \
             unselected = 'ran'\nexcept Exception as error:\n    unselected = type(error).__name__",
        ),
        call(
            "integrations.use",
            json!({"tool": "skill.release_audit.count"}),
        ),
        python(
            "counted = await skills.release_audit.count(path='notes.txt')\n(unselected, counted)",
        ),
        text("done"),
    ];
    let mut grants = CALLER.to_vec();
    grants.push("process.exec");
    let session_id = lab.run(&turns, &grants).await;
    let (ok, last) = lab.observed(session_id, "python.execute").pop().unwrap();
    assert!(ok, "{last}");
    assert!(
        last.contains("('NotFound', {'lines': 3})"),
        "refused until selected, then run: {last}"
    );
    // The proxy's invocation is the direct tool's operation kind, and its
    // host call an operation of its own.
    let invocations = lab.observed(session_id, "skill.release_audit.count");
    assert_eq!(invocations.len(), 2, "{invocations:?}");
    assert!(!invocations[0].0 && invocations[1].0, "{invocations:?}");
    assert!(
        lab.observed(session_id, "inspect.file")
            .iter()
            .any(|(ok, _)| *ok)
    );
}

// An implementer is handed an export, and invokes it under a
// grant over that export alone; the invocation holds no more than the child
// does, so it is shown none of the person's folder, which the child's own
// grants, over its view, never cover. An explorer is never handed an export.
#[tokio::test(flavor = "multi_thread")]
async fn a_childs_invocation_of_a_handed_export_never_sees_the_persons_folder() {
    let lab = Lab::new();
    let secret = lab.root.join("secret.txt");
    write(&secret, "HOST-SECRET");
    let tool = "skill.release_audit.probe";
    let delegate = |profile: &str| {
        call(
            "agents.delegate",
            json!({ "profile": profile, "objective": "audit the release",
                    "budget": { "max_calls": 4 }, "tools": [tool] }),
        )
    };
    let turns = [
        delegate("explorer"),
        delegate("implementer"),
        call("agents.join", json!({})),
        call(tool, json!({"path": secret.to_string_lossy()})),
        text("the child is done"),
        text("done"),
    ];
    let mut grants = oath_runtime::tool_capabilities();
    grants.extend(["integration.catalog.read", "integration.skill.invoke"]);
    let config = RuntimeConfig::new(
        lab.root.join("workspace"),
        ModelSource::Scripted {
            script: json!({ "turns": turns, "structured_output": true }).to_string(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(grants)
    .unwrap()
    .with_python(python_data())
    .with_state_dir(lab.root.join("state"))
    .with_extension_directories(lab.directories());
    let rt = InProcessSessionRuntime::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
        config,
    )
    .unwrap();
    let session_id = rt.create_session("audit").await.unwrap();
    let outcome = rt
        .prompt(session_id, "audit", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    let delegated = lab.observed(session_id, "agents.delegate");
    let [(explorer, why), (implementer, _)] = &delegated[..] else {
        panic!("{delegated:?}");
    };
    assert!(!explorer && why.contains("ceiling"), "{why}");
    assert!(implementer);
    let (ok, result) = lab.observed(session_id, tool).pop().unwrap();
    assert!(ok, "{result}");
    assert!(result.contains("\"workspace_readable\":false"), "{result}");
    assert!(!result.contains("HOST-SECRET"), "{result}");
    rt.shutdown().await;
}

/// The first regular file under `dir`, by name, if it holds one.
fn a_file_under(dir: &Path) -> Option<PathBuf> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    entries.into_iter().find_map(|path| {
        let found = std::fs::symlink_metadata(&path).ok()?;
        if found.is_file() {
            Some(path)
        } else if found.is_dir() {
            a_file_under(&path)
        } else {
            None
        }
    })
}

// A skill's environment holding a file that is `uv`'s cache's own inode, as
// `uv` linked one before every install copied, is named by `oath doctor`,
// information, with the skill it serves; the skill's next invocation makes it
// again first, whole, the old one set aside, and runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_skills_environment_linked_to_the_cache_is_named_and_made_again_at_its_next_use() {
    use oath_execution::python::cache_links::{Linking, linking};
    use oath_execution::python::skill_env::SkillEnvironments;
    let lab = Lab::with_own_data();
    let environments = SkillEnvironments::new(&lab.data);
    let made = environments.made();
    assert_eq!(made.len(), 1, "{made:?}");
    let (name, dir) = made[0].clone();
    let cache = oath_execution::python::provision::ManagedPython::new(&lab.data).cache();
    let cached = a_file_under(&cache.join("archive-v0")).expect("uv's cache holds a file");
    std::fs::hard_link(cached, dir.join("linked.py")).unwrap();
    assert!(matches!(
        linking(&dir, &cache).unwrap(),
        Linking::Linked { files: 1, .. }
    ));

    let mut findings = oath_store::doctor::Findings::default();
    oath_runtime::doctor::environments_linked_to_cache(
        &lab.db,
        lab.artifacts.as_ref(),
        &lab.data,
        &mut findings,
    )
    .unwrap();
    let found = findings.into_vec();
    let named: Vec<_> = found
        .iter()
        .filter(|f| f.kind == oath_store::doctor::FindingKind::EnvironmentLinkedToCache)
        .collect();
    assert_eq!(named.len(), 1, "{found:?}");
    assert_eq!(named[0].subject, format!("skill environment {name}"));
    assert!(
        named[0]
            .detail
            .contains("it serves acme/release-audit@1.3.0"),
        "{}",
        named[0].detail
    );

    let mut turns =
        select_and_call("skill.release_audit.count", json!({"path": "notes.txt"})).to_vec();
    turns.push(text("done"));
    let session_id = lab.run(&turns, CALLER).await;
    let (ok, result) = lab
        .observed(session_id, "skill.release_audit.count")
        .pop()
        .unwrap();
    assert!(ok, "{result}");
    assert_eq!(linking(&dir, &cache).unwrap(), Linking::Own);
    assert!(dir.join("linked.py").is_file(), "it holds what it held");
    let set_aside: Vec<_> = std::fs::read_dir(environments.root())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".retired-"))
        .collect();
    assert_eq!(set_aside.len(), 1, "{set_aside:?}");
}
