//! The collection at a host's start of the artifacts nothing references,
//! through real sessions.
//!
//! A session run through the tools, Python with a display, a child, a fork,
//! an MCP tool, a resource and a person's prompt stores artifacts at every
//! path the host has; each is named by something once the flow ends, so a
//! collection however late removes nothing. An artifact the host stored and
//! never named is a defect these find, not an orphan. And a host's start
//! past the grace removes what nothing names, as `oath doctor` foresaw.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use oath_core::artifact::ArtifactKind;
use oath_core::capability::{ApprovalResolution, ApprovalStatus};
use oath_core::event::{DomainEvent, EventEnvelope, StreamRef};
use oath_core::ids::{SeededIds, SessionId};
use oath_core::principal::LOCAL_USER;
use oath_core::secret::{CredentialError, CredentialResolver, Secret};
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_extensions::ExtensionDirectories;
use oath_runtime::integration_prompts::PromptRequest;
use oath_runtime::recovery::{HostKind, HostRecovery};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::collection::{self, GRACE};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore, PutRequest};
use oath_store::doctor::{FindingKind, Findings};
use oath_store::repository::{approval, session};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

use crate::mcp_resources_prompts::{Lab as McpLab, Script, call, server, text};

const SEED: u64 = 0x20_08;

/// A one-pixel PNG, base64.
const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

#[derive(Debug)]
struct NoCredentials;

impl CredentialResolver for NoCredentials {
    fn resolve(
        &self,
        name: &str,
        sources: &[oath_core::inference::CredentialSource],
    ) -> Result<Secret, CredentialError> {
        Err(CredentialError::NotFound {
            binding: name.to_owned(),
            sources: sources.len(),
        })
    }
}

/// Where the managed runtime lives for every test in the workspace.
fn python_data() -> PathBuf {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&data)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    data
}

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    cas: Arc<LocalCasArtifactStore>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    /// A store with a folder holding one source file, and the integration
    /// `tracker` configured as the server on `port`.
    fn new(port: u16) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace/src")).unwrap();
        std::fs::write(
            dir.path().join("workspace/src/lib.rs"),
            "pub fn add(a: u8, b: u8) -> u8 { a + b }\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("config/integrations")).unwrap();
        McpLab::integration(&dir.path().join("config"), "tracker", port, "");
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(
            EventWriter::new(Arc::clone(&db), clock.clone(), 64)
                .with_ids(Arc::new(SeededIds::new(SEED))),
        );
        let cas = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap()
            .with_ids(Arc::new(SeededIds::new(SEED + 1))),
        );
        let artifacts: Arc<dyn ArtifactStore> = cas.clone();
        let lab = Self {
            dir,
            db,
            writer,
            cas,
            artifacts,
            clock,
        };
        lab.failing_skill();
        lab
    }

    /// An executable skill `failing-probe`, installed by a person, whose one
    /// export, `broken`, raises: its traceback is stored.
    fn failing_skill(&self) {
        let dir = self.dir.path().join("config/skills/failing-probe");
        let files = [
            (
                "SKILL.md",
                "---\nname: failing-probe\ndescription: Probe and fail.\n---\nUse it.\n",
            ),
            (
                "skill.toml",
                "schema_version = 1\nname = \"failing-probe\"\nversion = \"1.0.0\"\n\
                 publisher = \"acme\"\n[runtime]\nlanguage = \"python\"\n[[exports]]\n\
                 name = \"broken\"\nentrypoint = \"failing_probe:broken\"\n\
                 description = \"It raises.\"\ninput_schema = \"schemas/in.json\"\n\
                 output_schema = \"schemas/out.json\"\ncapability_ceiling = []\n",
            ),
            ("requirements.txt", "# the standard library only\n"),
            (
                "failing_probe.py",
                "def broken():\n    raise RuntimeError('the probe could not run')\n",
            ),
            ("schemas/in.json", r#"{"type": "object"}"#),
            ("schemas/out.json", r#"{"type": "object"}"#),
        ];
        for (path, content) in files {
            let path = dir.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        oath_runtime::extensions::install_extension(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            &python_data(),
            &ExtensionDirectories {
                system: None,
                user: Some(self.dir.path().join("config")),
                project: false,
            },
            &dir,
            LOCAL_USER,
        )
        .unwrap();
    }

    /// A host driven by `turns`, granted the tools and the catalog, running
    /// Python, its person's integrations those of this lab.
    fn host(&self, turns: &[Value], python: bool) -> InProcessSessionRuntime {
        let mut grants = tool_capabilities();
        grants.push("integration.catalog.read");
        grants.push("integration.skill.invoke");
        let mut config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(grants)
        .unwrap()
        .with_state_dir(self.dir.path().join("state"))
        .with_extension_directories(ExtensionDirectories {
            system: None,
            user: Some(self.dir.path().join("config")),
            project: false,
        });
        if python {
            config = config.with_python(python_data());
        }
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

    /// Answer every question `session_id`'s turn asks, once, until it ends.
    async fn run(&self, host: &InProcessSessionRuntime, session_id: SessionId, words: &str) {
        let mut outcome = host
            .prompt(session_id, words, Cancellation::new())
            .await
            .unwrap()
            .outcome;
        while outcome == LoopOutcome::Waiting {
            self.allow(session_id);
            outcome = host
                .resume(session_id, Cancellation::new())
                .await
                .unwrap()
                .outcome;
        }
    }

    fn allow(&self, session_id: SessionId) {
        let reader = self.db.reader().unwrap();
        let task = session::get(&reader, session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap();
        for pending in approval::list_for_task(&reader, task)
            .unwrap()
            .into_iter()
            .filter(|a| a.status == ApprovalStatus::Pending)
        {
            ApprovalDesk::new(
                Arc::clone(&self.db),
                Arc::clone(&self.writer),
                self.clock.clone() as Arc<dyn Clock>,
            )
            .resolve(pending.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
            .unwrap();
        }
    }

    fn events(&self, query: &EventQuery) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(query)
            .unwrap()
    }

    fn artifact_count(&self) -> i64 {
        self.db
            .reader()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM artifacts", [], |row| row.get(0))
            .unwrap()
    }

    /// Wait for the background process the flow started to have ended and
    /// been recorded, outputs and all; the session's kernel runs on.
    async fn processes_ended(&self) {
        for _ in 0..600 {
            let running: i64 = self
                .db
                .reader()
                .unwrap()
                .query_row(
                    "SELECT COUNT(*) FROM processes
                     WHERE ended_at IS NULL AND command LIKE '%seq 1 40000%'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            if running == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("a process never ended");
    }

    /// Every table and column holding an artifact's identity.
    fn columns_naming_artifacts(&self) -> BTreeSet<(String, String)> {
        let reader = self.db.reader().unwrap();
        let columns: Vec<(String, String)> = {
            let mut statement = reader
                .prepare(
                    "SELECT m.name, p.name FROM sqlite_master m, pragma_table_info(m.name) p
                     WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%'
                       AND m.name NOT LIKE 'memory_fts%' AND p.type IN ('TEXT', '')",
                )
                .unwrap();
            statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let mut found = BTreeSet::new();
        for (table, column) in columns {
            let holds: bool = reader
                .query_row(
                    &format!(
                        "SELECT EXISTS (SELECT 1 FROM \"{table}\" WHERE CAST(\"{column}\" AS TEXT)
                         GLOB '*artifact_[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-*')"
                    ),
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            if holds {
                found.insert((table, column));
            }
        }
        found
    }
}

// "Every store path": a session through the tools, Python with a display, its
// output and its traceback, a child, a fork, an MCP tool's image, a resource
// and a person's prompt stores artifacts at each path, and once the flow ends
// each is named: a collection a month later removes nothing, and every column
// holding an artifact's identity is one the walk reads.
#[tokio::test(flavor = "multi_thread")]
async fn a_finished_flow_through_every_store_path_leaves_nothing_a_collection_removes() {
    let mut script = Script::plain();
    script.tool_result = vec![
        json!({"type": "text", "text": "issue 7 is open"}),
        json!({"type": "image", "data": PNG, "mimeType": "image/png"}),
    ];
    let (port, _) = server(script).await;
    let lab = Lab::new(port);

    // The tools, Python and a child.
    let code = format!(
        "import base64\nfrom IPython.display import Image, display\n\
         display(Image(data=base64.b64decode('{PNG}')))\n\
         print('x' * 200000)\n\
         def deep(n):\n    return deep(n + 1) if n < 200 else 1 / 0\n\
         deep(0)\n"
    );
    let host = lab.host(
        &[
            call("inspect.file", json!({ "path": "src/lib.rs" })),
            call("inspect.search", json!({ "query": "add" })),
            call(
                "patch",
                json!({ "path": "notes.md", "operations": [
                    { "op": "CREATE_FILE", "content": "# notes\n".repeat(400) } ] }),
            ),
            call(
                "exec",
                json!({ "argv": ["/bin/sh", "-c", "seq 1 40000"], "timeout_ms": 20000 }),
            ),
            call(
                "process.start",
                json!({ "argv": ["/bin/sh", "-c", "seq 1 40000"] }),
            ),
            call("python.execute", json!({ "code": code })),
            // An executable skill that fails, its traceback stored.
            call(
                "integrations.use",
                json!({ "tool": "skill.failing_probe.broken" }),
            ),
            call("skill.failing_probe.broken", json!({})),
            call(
                "memory.note",
                json!({ "kind": "PRIVATE_NOTE", "content": "add is in src/lib.rs" }),
            ),
            call(
                "memory.propose",
                json!({ "content": "add lives in src/lib.rs", "type": "DECISION" }),
            ),
            call("history.search", json!({ "query": "add" })),
            call(
                "agents.delegate",
                json!({ "profile": "explorer", "objective": "find where add is defined",
                        "budget": { "max_calls": 4 } }),
            ),
            call("agents.join", json!({})),
            text("I found nothing more"),
            text("done"),
        ],
        true,
    );
    let first = host.create_session("look after add").await.unwrap();
    lab.run(&host, first, "look after add").await;
    lab.processes_ended().await;
    // A fork, and a turn in it.
    let forked = host.fork(LOCAL_USER, first).unwrap();
    drop(host);
    let host = lab.host(&[text("the fork is here")], false);
    lab.run(&host, forked.session_id, "go on").await;

    // An MCP tool's image, a resource and a person's prompt.
    let host = lab.host(
        &[
            call("integrations.search_tools", json!({ "query": "issue" })),
            call(
                "integrations.use",
                json!({ "tool": "mcp.tracker.get_issue" }),
            ),
            call("mcp.tracker.get_issue", json!({ "id": 7 })),
            call(
                "integrations.read_resource",
                json!({ "integration": "tracker", "uri": "tracker://changelog" }),
            ),
            text("read"),
            text("triaged"),
        ],
        false,
    );
    let second = host.create_session("the tracker").await.unwrap();
    lab.run(&host, second, "look at the tracker").await;
    host.prompt_invoking(
        second,
        "",
        PromptRequest {
            integration: "tracker".into(),
            prompt: "triage".into(),
            arguments: [("issue".to_owned(), "42".to_owned())].into(),
        },
        Cancellation::new(),
        Some(LOCAL_USER),
    )
    .await
    .unwrap();
    drop(host);

    // Every part of the flow ran.
    let all = lab.events(&EventQuery::default());
    let completed = |tool: &str| {
        let operations: Vec<_> = all
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .collect();
        all.iter().any(|e| {
            matches!(&e.payload, DomainEvent::OperationCompleted(c)
                if operations.contains(&c.operation_id))
        })
    };
    for tool in [
        "inspect.file",
        "inspect.search",
        "patch",
        "exec",
        "process.start",
        "memory.note",
        "memory.propose",
        "agents.delegate",
        "mcp.tracker.get_issue",
        "integrations.read_resource",
    ] {
        assert!(completed(tool), "{tool} did not complete");
    }
    let has = |matches: &dyn Fn(&DomainEvent) -> bool| all.iter().any(|e| matches(&e.payload));
    let skill_calls: Vec<_> = all
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "skill.failing_probe.broken" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .collect();
    assert!(
        has(&|p| matches!(p, DomainEvent::OperationFailed(f)
            if skill_calls.contains(&f.operation_id) && f.error.contains("traceback"))),
        "a skill's failure and its traceback"
    );
    assert!(
        has(&|p| matches!(p, DomainEvent::AgentResultRecorded(_))),
        "a child's result"
    );
    assert!(
        has(&|p| matches!(p, DomainEvent::KernelDisplayProduced(_))),
        "a display"
    );
    assert!(
        has(&|p| matches!(p, DomainEvent::UserMessageReceived(m)
            if m.integration_prompt_answer.as_ref().is_some_and(|a| !a.media.is_empty()))),
        "a prompt's answer and its media"
    );
    assert!(has(
        &|p| matches!(p, DomainEvent::ProcessEnded(e) if e.stdout_artifact_id.is_some())
    ));

    // Every path stored something.
    let kinds: BTreeSet<String> = {
        let reader = lab.db.reader().unwrap();
        let mut statement = reader
            .prepare("SELECT DISTINCT kind FROM artifacts")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    for kind in ["DISPLAY", "PROCESS_STDOUT", "REPORT", "DIFF"] {
        assert!(kinds.contains(kind), "no {kind} artifact: {kinds:?}");
    }
    let stored = lab.artifact_count();
    assert!(stored > 10, "{stored}");

    let later = lab.clock.now().saturating_add(GRACE * 30);
    let foreseen = collection::foresee(&lab.db.reader().unwrap(), later).unwrap();
    assert_eq!(
        foreseen.to_remove.count, 0,
        "the flow left artifacts nothing names: {foreseen:?}"
    );
    let collected = collection::collect(
        &lab.writer,
        &lab.dir.path().join("artifacts"),
        later,
        &oath_store::DeferredCause::none(),
    )
    .unwrap();
    assert_eq!(collected.removed, 0);
    assert_eq!(collected.blobs_unlinked, 0);
    assert_eq!(lab.artifact_count(), stored);

    let read: BTreeSet<(String, String)> = oath_store::artifact::places()
        .into_iter()
        .map(oath_store::artifact::Place::column)
        .map(|(t, c)| (t.to_owned(), c.to_owned()))
        .chain(
            oath_store::artifact::MENTIONS
                .iter()
                .map(|(t, c, _)| ((*t).to_owned(), (*c).to_owned())),
        )
        .chain([
            ("artifacts".to_owned(), "id".to_owned()),
            // The ledger records what each payload names
            // (`referenced_artifacts`), read as `event_artifact_refs`.
            ("events".to_owned(), "payload".to_owned()),
        ])
        .collect();
    let unknown: Vec<(String, String)> = lab
        .columns_naming_artifacts()
        .into_iter()
        .filter(|column| !read.contains(column))
        .collect();
    assert!(
        unknown.is_empty(),
        "columns holding an artifact's identity the walk does not read: {unknown:?}"
    );
}

// An artifact stored and never named, as a host killed before the event naming
// it leaves one, is reported by doctor within the grace as expected and past it
// as what a start removes; a host's start past the grace removes it, record and
// blob, recording `artifact.collected` caused by `recovery.started`; and doctor
// then reports nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_hosts_start_past_the_grace_removes_what_nothing_names_as_doctor_foresaw() {
    let (port, _) = server(Script::plain()).await;
    let lab = Lab::new(port);
    let host = lab.host(&[text("hello")], false);
    let session_id = host.create_session("a session").await.unwrap();
    lab.run(&host, session_id, "hello").await;
    drop(host);
    let orphan = lab
        .artifacts
        .put(
            b"an execution's output, its outcome never committed",
            PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
        )
        .unwrap();
    let blob = lab
        .dir
        .path()
        .join("artifacts/blobs")
        .join(&orphan.storage_key);

    let doctor = |now: Timestamp| {
        let mut findings = Findings::default();
        oath_runtime::doctor::unreferenced_artifacts(&lab.db, now, &mut findings).unwrap();
        findings
            .into_vec()
            .into_iter()
            .filter(|f| f.kind == FindingKind::ArtifactUnreferenced)
            .collect::<Vec<_>>()
    };
    let within = doctor(lab.clock.now());
    assert_eq!(within.len(), 1, "{within:?}");
    assert_eq!(within[0].subject, "artifacts within the grace");
    assert!(within[0].detail.starts_with("1 record(s)"), "{within:?}");
    assert!(within[0].detail.contains("expected"), "{within:?}");

    lab.clock.advance(GRACE + Duration::from_secs(3600));
    let past = doctor(lab.clock.now());
    assert_eq!(past.len(), 1, "{past:?}");
    assert_eq!(past[0].subject, "artifacts past the grace");
    assert!(past[0].detail.contains("removes them"), "{past:?}");
    assert!(
        lab.artifacts.exists(orphan.id).unwrap(),
        "doctor removes nothing"
    );

    let mut recovery = HostRecovery::begin(
        HostKind::Embedded,
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
    )
    .unwrap();
    recovery.before_runtime(lab.dir.path(), &lab.cas).unwrap();
    let host = lab.host(&[], false);
    let recovered = recovery.finish(&host).unwrap();
    assert!(!lab.artifacts.exists(orphan.id).unwrap());
    assert!(!blob.exists(), "its blob went with it");

    let system = lab.events(&EventQuery::for_stream(StreamRef::system()));
    let started = system
        .iter()
        .find(|e| matches!(e.payload, DomainEvent::RecoveryStarted(_)))
        .expect("an embedded start that removes something records its recovery");
    let collected = system
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ArtifactCollected(body) => Some((e, body.clone())),
            _ => None,
        })
        .expect("the collection is recorded");
    assert_eq!(collected.0.causation_id, Some(started.id));
    assert_eq!(collected.1.count, 1);
    assert_eq!(collected.1.bytes, orphan.size);
    assert!(recovered.completed.is_some());
    assert!(
        doctor(lab.clock.now()).is_empty(),
        "nothing is left to report"
    );

    // A second start finds nothing and records nothing.
    let before = lab.events(&EventQuery::default()).len();
    let mut recovery = HostRecovery::begin(
        HostKind::Embedded,
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
    )
    .unwrap();
    recovery.before_runtime(lab.dir.path(), &lab.cas).unwrap();
    let again = recovery.finish(&host).unwrap();
    assert_eq!(again.completed, None);
    assert_eq!(lab.events(&EventQuery::default()).len(), before);
}

// 's judgment: a collection that fails, here a stored list the walk cannot
// read, removes nothing and leaves its cursor, and the host still starts: it
// settles nothing a later step or a served request reads.
#[tokio::test(flavor = "multi_thread")]
async fn a_collection_that_fails_removes_nothing_and_the_host_starts() {
    let (port, _) = server(Script::plain()).await;
    let lab = Lab::new(port);
    let host = lab.host(&[text("hello")], false);
    let session_id = host.create_session("a session").await.unwrap();
    lab.run(&host, session_id, "hello").await;
    drop(host);
    let orphan = lab
        .artifacts
        .put(
            b"named by nothing",
            PutRequest::new(ArtifactKind::Blob, "text/plain"),
        )
        .unwrap();
    let raw = rusqlite::Connection::open(lab.dir.path().join("state.db")).unwrap();
    raw.busy_timeout(Duration::from_secs(5)).unwrap();
    raw.execute("UPDATE task_state SET active_artifacts = 'not a list'", [])
        .unwrap();
    lab.clock.advance(GRACE + Duration::from_secs(3600));
    let mut recovery = HostRecovery::begin(
        HostKind::Daemon,
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
    )
    .unwrap();
    recovery.before_runtime(lab.dir.path(), &lab.cas).unwrap();
    let host = lab.host(&[], false);
    let recovered = recovery.finish(&host).expect("the host starts");
    assert!(recovered.completed.is_some());
    assert!(
        lab.artifacts.exists(orphan.id).unwrap(),
        "nothing was removed"
    );
    assert_eq!(
        collection::cursor(&lab.db.reader().unwrap()).unwrap(),
        None,
        "and the cursor is where it was"
    );
    assert!(
        !lab.events(&EventQuery::default())
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::ArtifactCollected(_)))
    );
}
