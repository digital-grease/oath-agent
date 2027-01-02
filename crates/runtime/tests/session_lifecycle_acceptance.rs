//! The session lifecycle acceptance: the session lifecycle.
//!
//! One test per criterion, each the story its criterion tells, end to end
//! through the runtime's public surface and across a restart where the
//! criterion says the state survives one: a restart is a second host built
//! over the same store, as a stopped host's successor builds it. The focused
//! tests the detail; each test here names the ones that already tell part of
//! its story. Snapshot half is the daemon's, since a client's snapshot is built
//! there (`apps/daemon/tests/session_lifecycle_acceptance.rs`).
//!
//! Identities are seeded and time is fixed. Every real sandboxed process a
//! test starts, a kernel included, ends before its host stops.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use oath_core::capability::{
    ApprovalResolution, GrantConstraints, GrantIssuer, GrantSubject, PolicyEffect, PolicyLayer,
    PolicyMatcher, PolicyRule, PolicyScope, ResourceMatch,
};
use oath_core::checkpoint::RuntimeCheckpoint;
use oath_core::event::{
    ContentRef, DomainEvent, EventEnvelope, NewEvent, PolicyRuleCreated, ProcessEnded,
    ProcessStarted, StreamRef,
};
use oath_core::ids::{AgentId, PrincipalId, ProcessId, SeededIds, SessionId, TaskId};
use oath_core::mining::{MiningFindingEntry, MiningQuery, MiningRunEntry};
use oath_core::operation::OperationStatus;
use oath_core::process::{CommandLine, Process, ProcessLifecycleClass, ProcessStatus};
use oath_core::session::{LoopOutcome, PersonQuestionStatus, SessionStatus, TurnStatus};
use oath_core::task::TaskState;
use oath_core::time::{Clock as _, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, RuntimeError,
    SessionRuntime, checkpoint_task_state, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::doctor::{ArtifactDepth, FindingKind, Findings, Weight, examine};
use oath_store::repository::process::ProcessEnd;
use oath_store::repository::{
    approval, catalog, grant, kernel, operation, person_question, runtime_checkpoint, session, task,
};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

const SEED: u64 = 0x16_07;

/// Words only the session a test deletes ever holds.
const PHRASE: &str = "heron-basalt-forty-one";

/// Where the managed Python runtime lives for every test in the
/// workspace, as the kernel's own tests provision it.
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
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace/src")).unwrap();
        std::fs::write(
            dir.path().join("workspace/src/lib.rs"),
            "pub fn answer() -> u8 { 42 }\n",
        )
        .unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(
            EventWriter::new(Arc::clone(&db), clock.clone(), 64)
                .with_ids(Arc::new(SeededIds::new(SEED))),
        );
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap()
            .with_ids(Arc::new(SeededIds::new(SEED + 1))),
        );
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    fn workspace(&self) -> PathBuf {
        self.dir.path().join("workspace")
    }

    fn state_dir(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    fn config(&self, turns: &[serde_json::Value]) -> RuntimeConfig {
        RuntimeConfig::new(
            self.workspace(),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns, "structured_output": true })
                    .to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_state_dir(self.state_dir())
    }

    fn build(&self, config: RuntimeConfig) -> InProcessSessionRuntime {
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    /// A host over this lab's store, driven by `turns`. A second one is
    /// what a restarted host builds.
    fn host(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        self.build(self.config(turns))
    }

    /// As [`Lab::host`], running Python.
    fn python_host(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        self.build(self.config(turns).with_python(python_data()))
    }

    fn store(&self) -> oath_store::SqliteEventStore {
        oath_store::SqliteEventStore::from_writer(&self.writer)
    }

    /// The session's own events.
    fn events(&self, session_id: SessionId) -> Vec<EventEnvelope> {
        self.store()
            .read(&EventQuery::for_session(session_id))
            .unwrap()
    }

    /// Every event in the ledger.
    fn ledger(&self) -> Vec<EventEnvelope> {
        self.store().read(&EventQuery::default()).unwrap()
    }

    /// The session's history: its lineage, read as every history reader
    /// reads it.
    fn history(&self, session_id: SessionId) -> Vec<EventEnvelope> {
        self.store().read_history(session_id, None, None).unwrap()
    }

    fn count(&self, session_id: SessionId, event_type: &str) -> usize {
        self.events(session_id)
            .iter()
            .filter(|e| e.event_type.as_str() == event_type)
            .count()
    }

    fn get(&self, session_id: SessionId) -> Option<oath_core::session::Session> {
        session::get(&self.db.reader().unwrap(), session_id).unwrap()
    }

    fn record(&self, session_id: SessionId) -> oath_core::session::Session {
        self.get(session_id).expect("the session is stored")
    }

    fn person(&self, session_id: SessionId) -> PrincipalId {
        self.record(session_id).principal_id
    }

    fn root(&self, session_id: SessionId) -> AgentId {
        self.record(session_id).root_agent_id.unwrap()
    }

    fn task(&self, session_id: SessionId) -> TaskId {
        self.record(session_id).current_task_id.unwrap()
    }

    fn state(&self, session_id: SessionId) -> TaskState {
        task::get_state(&self.db.reader().unwrap(), self.task(session_id))
            .unwrap()
            .unwrap()
    }

    fn checkpoints(&self, session_id: SessionId) -> Vec<RuntimeCheckpoint> {
        runtime_checkpoint::list_for_session(&self.db.reader().unwrap(), session_id).unwrap()
    }

    fn process(&self, process_id: ProcessId) -> Process {
        oath_store::repository::process::get(&self.db.reader().unwrap(), process_id)
            .unwrap()
            .unwrap()
    }

    /// The root's active grants.
    fn grants(&self, session_id: SessionId) -> Vec<oath_core::capability::CapabilityGrant> {
        grant::list_active_for_subject(
            &self.db.reader().unwrap(),
            GrantSubject::Agent(self.root(session_id)),
        )
        .unwrap()
    }

    fn open_leases(&self, session_id: SessionId) -> usize {
        catalog::open_leases(&self.db.reader().unwrap())
            .unwrap()
            .into_iter()
            .filter(|lease| lease.session_id == session_id)
            .count()
    }

    /// The sessions a person's listing shows, archived ones only when asked.
    fn listed(&self, archived: bool) -> Vec<SessionId> {
        session::list_where(&self.db.reader().unwrap(), None, None, false, archived, 50)
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect()
    }

    /// The operations of the session's `tool` calls, in order.
    fn calls(&self, session_id: SessionId, tool: &str) -> Vec<oath_core::operation::Operation> {
        let reader = self.db.reader().unwrap();
        self.events(session_id)
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .map(|id| operation::get(&reader, id).unwrap().unwrap())
            .collect()
    }

    /// What the last call of `tool` in the session returned, as its model
    /// was shown it.
    fn observed(&self, session_id: SessionId, tool: &str) -> String {
        let events = self.events(session_id);
        let operation = events
            .iter()
            .rev()
            .find_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no {tool} call"));
        events
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                    Some(match &c.observation {
                        ContentRef::Inline { text, .. } => text.clone(),
                        ContentRef::Artifact { artifact_id, .. } => {
                            String::from_utf8(self.artifacts.get(*artifact_id).unwrap()).unwrap()
                        }
                    })
                }
                DomainEvent::OperationFailed(f) if f.operation_id == operation => {
                    Some(format!("FAILED: {}", f.error))
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("the {tool} call has no outcome"))
    }

    /// A built-in rule asking the person before every read.
    fn require_approval_to_read(&self) {
        let rule = PolicyRule {
            id: self.writer.ids().next(),
            scope: PolicyScope::Global,
            effect: PolicyEffect::RequireApproval,
            matcher: PolicyMatcher::Capability {
                capability: "filesystem.read".parse().unwrap(),
                resource: ResourceMatch::Any,
            },
            constraints: GrantConstraints::default(),
            source: PolicyLayer::User,
            priority: 0,
            trusted: true,
            approved_by: None,
            provenance: None,
            created_at: self.clock.now(),
            revoked_at: None,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    self.clock.now(),
                    DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&rule)),
                )
                .build(),
                vec![StateMutation::InsertPolicyRule(Box::new(rule))],
            )
            .unwrap();
    }

    /// Answer the session's pending approval with `resolution`, as its
    /// person.
    fn answer(&self, session_id: SessionId, resolution: ApprovalResolution) {
        let question = approval::list_pending_for_session(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .into_iter()
            .next()
            .expect("an approval is pending");
        ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn oath_core::time::Clock>,
        )
        .resolve(question.id, resolution, self.person(session_id))
        .unwrap();
    }

    /// A process of the session's root, recorded as a supervisor registers
    /// one, with nothing behind it: as a host that stopped while it ran
    /// leaves it, until [`Lab::end`] records its exit.
    fn left_running(&self, session_id: SessionId) -> ProcessId {
        use oath_core::artifact::{ContentDigest, DigestAlgorithm};
        use oath_core::sandbox::{
            NetworkPolicy, ResourceLimits, Sandbox, SandboxBackendKind, SandboxSpec, SandboxStatus,
        };
        let task_id = self.task(session_id);
        let agent = self.root(session_id);
        let workspace_id =
            oath_store::repository::workspace::of_session(&self.db.reader().unwrap(), session_id)
                .unwrap()
                .unwrap()
                .id;
        let now = self.clock.now();
        let sandbox = Sandbox {
            id: self.writer.ids().next(),
            backend: SandboxBackendKind::Bubblewrap,
            workspace_id: Some(workspace_id),
            task_id: Some(task_id),
            plugin_instance_id: None,
            spec_digest: ContentDigest::new(DigestAlgorithm::Blake3, vec![7; 32]).unwrap(),
            spec: SandboxSpec {
                given: None,
                shared_loopback: false,
                landlock: None,
                path: Vec::new(),
                secrets: Vec::new(),
                mounts: Vec::new(),
                network: NetworkPolicy::Off,
                limits: ResourceLimits {
                    tasks_max: None,
                    cpu_weight: None,
                    memory_max_bytes: None,
                    memory_swap_max_bytes: None,
                    max_processes: 256,
                    max_open_files: 1024,
                    max_file_size_bytes: 1 << 30,
                    core_dump_bytes: 0,
                },
                environment: vec!["PATH".into()],
                syscall_filter: None,
                browser: None,
            },
            status: SandboxStatus::Active,
            created_at: now,
            ended_at: None,
        };
        let process = Process {
            by_person: false,
            applied_syscall_filter: None,
            limit_reached: None,
            id: self.writer.ids().next(),
            owner_agent_id: Some(agent),
            task_id: Some(task_id),
            workspace_id: Some(workspace_id),
            plugin_instance_id: None,
            sandbox_id: sandbox.id,
            operation_id: None,
            command: CommandLine {
                program: "builder".into(),
                args: vec![format!("--label={PHRASE}")],
            },
            lifecycle_class: ProcessLifecycleClass::Attached,
            supervisor_backend: None,
            supervisor_identity: None,
            status: ProcessStatus::Running,
            started_at: now,
            ended_at: None,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
            exit_code: None,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::task(task_id),
                    now,
                    DomainEvent::ProcessStarted(ProcessStarted {
                        applied_syscall_filter: None,
                        process_id: process.id,
                        sandbox_id: sandbox.id,
                        backend: sandbox.backend,
                        spec_digest: sandbox.spec_digest.clone(),
                        command: process.command.clone(),
                        lifecycle_class: process.lifecycle_class,
                        operation_id: None,
                    }),
                )
                .session(session_id)
                .task(task_id)
                .agent(agent)
                .build(),
                vec![
                    StateMutation::InsertSandbox(Box::new(sandbox)),
                    StateMutation::InsertProcess(Box::new(process.clone())),
                ],
            )
            .unwrap();
        process.id
    }

    /// Record the exit of a process [`Lab::left_running`] recorded, as its
    /// supervisor records one.
    fn end(&self, session_id: SessionId, process_id: ProcessId, exit_code: i32) {
        let process = self.process(process_id);
        let end = ProcessEnd {
            by_person: false,
            limit_reached: None,
            status: ProcessStatus::Exited,
            exit_code: Some(exit_code),
            stdout_artifact_id: None,
            stderr_artifact_id: None,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::task(process.task_id.unwrap()),
                    self.clock.now(),
                    DomainEvent::ProcessEnded(ProcessEnded {
                        by_person: false,
                        limit_reached: None,
                        process_id,
                        status: end.status,
                        exit_code: end.exit_code,
                        stdout_artifact_id: None,
                        stderr_artifact_id: None,
                    }),
                )
                .session(session_id)
                .task(process.task_id.unwrap())
                .agent(process.owner_agent_id.unwrap())
                .build(),
                vec![StateMutation::EndProcess { process_id, end }],
            )
            .unwrap();
    }

    /// Let a [`released_when`] process end.
    fn release(&self) {
        std::fs::write(self.workspace().join("release"), "").unwrap();
    }

    fn doctor(&self) -> Vec<oath_store::doctor::Finding> {
        let mut findings = Findings::default();
        examine(
            &self.db,
            &self.dir.path().join("artifacts"),
            ArtifactDepth::Rehash,
            &mut findings,
        )
        .unwrap();
        findings.into_vec()
    }

    fn defects(&self) -> Vec<oath_store::doctor::Finding> {
        self.doctor()
            .into_iter()
            .filter(|f| f.kind.weight(true) == Weight::Defect)
            .collect()
    }

    /// Each available artifact whose content holds `needle`, with where
    /// its bytes lie on disk.
    fn artifacts_holding(&self, needle: &str) -> Vec<(String, PathBuf)> {
        let reader = self.db.reader().unwrap();
        let mut statement = reader
            .prepare("SELECT id, storage_key FROM artifacts WHERE content_state = 'AVAILABLE'")
            .unwrap();
        let stored: Vec<(String, String)> = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        stored
            .into_iter()
            .filter(|(id, _)| {
                self.artifacts
                    .get(id.parse().unwrap())
                    .is_ok_and(|bytes| String::from_utf8_lossy(&bytes).contains(needle))
            })
            .map(|(id, key)| (id, self.dir.path().join("artifacts/blobs").join(key)))
            .collect()
    }

    /// The evaluation store this lab's hosts keep, made if absent.
    fn eval_store(&self) -> oath_store::eval::EvalStore {
        let dir = self.state_dir().join(oath_runtime::eval::mining::EVAL_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        oath_store::eval::EvalStore::open(&dir).unwrap()
    }

    /// Mining's finding of a repeated read in each of `sessions`, kept as a
    /// mining pass keeps it.
    fn mined(&self, sessions: &[SessionId]) {
        let now = Timestamp::UNIX_EPOCH;
        let threshold = MiningQuery::RepeatedFileRead.threshold();
        let findings: Vec<MiningFindingEntry> = sessions
            .iter()
            .enumerate()
            .map(|(i, session)| MiningFindingEntry {
                finding_id: format!("mining-finding_{:064x}", i + 1),
                mining_run_id: "mining-run_1".to_owned(),
                query: MiningQuery::RepeatedFileRead,
                session_id: session.to_string(),
                count: threshold,
                threshold,
                day: "1970-01-01".to_owned(),
                event_ids: Vec::new(),
                recorded_at: now,
            })
            .collect();
        self.eval_store()
            .record_mining_run(
                &MiningRunEntry {
                    mining_run_id: "mining-run_1".to_owned(),
                    started_at: now,
                    completed_at: now,
                    watermark: 0,
                    sessions: u32::try_from(sessions.len()).unwrap(),
                    findings: 0,
                },
                &findings,
            )
            .unwrap();
    }

    /// The sessions the evaluation store holds findings of.
    fn mined_sessions(&self) -> BTreeSet<String> {
        self.eval_store()
            .findings(None)
            .unwrap()
            .into_iter()
            .map(|f| f.session_id)
            .collect()
    }

    /// Every identity of `session_id`'s: the session, its tasks, agents,
    /// turns and events.
    fn identities(&self, session_id: SessionId) -> BTreeSet<String> {
        let reader = self.db.reader().unwrap();
        let mut out = BTreeSet::from([session_id.to_string()]);
        for sql in [
            "SELECT id FROM tasks WHERE session_id = ?1",
            "SELECT id FROM agents WHERE session_id = ?1",
            "SELECT id FROM turns WHERE session_id = ?1",
        ] {
            let mut statement = reader.prepare(sql).unwrap();
            let found = statement
                .query_map([session_id.to_string()], |row| row.get::<_, String>(0))
                .unwrap();
            out.extend(found.map(Result::unwrap));
        }
        out.extend(self.events(session_id).iter().map(|e| e.id.to_string()));
        out
    }

    /// Every stored row, in every table the schema has, that holds any of
    /// `needles`, as `table: row`, except the tombstone's own and
    /// `session.deleted`, which name the session and nothing it held.
    fn rows_holding(&self, needles: &BTreeSet<String>) -> Vec<String> {
        let reader = self.db.reader().unwrap();
        let tables: Vec<String> = {
            let mut statement = reader
                .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
                .unwrap();
            statement
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let mut out = Vec::new();
        for table in tables {
            if table == "session_deletions" || table == "session_deletion_ranges" {
                continue;
            }
            let mut statement = reader
                .prepare(&format!("SELECT * FROM \"{table}\""))
                .unwrap();
            let columns = statement.column_count();
            let mut rows = statement.query([]).unwrap();
            while let Some(row) = rows.next().unwrap() {
                let text: Vec<String> = (0..columns)
                    .map(|i| match row.get_ref(i).unwrap() {
                        rusqlite::types::ValueRef::Null => String::new(),
                        rusqlite::types::ValueRef::Integer(v) => v.to_string(),
                        rusqlite::types::ValueRef::Real(v) => v.to_string(),
                        rusqlite::types::ValueRef::Text(t) | rusqlite::types::ValueRef::Blob(t) => {
                            String::from_utf8_lossy(t).into_owned()
                        }
                    })
                    .collect();
                let joined = text.join(" | ");
                if table == "events" && joined.contains("session.deleted") {
                    continue;
                }
                if needles.iter().any(|n| joined.contains(n.as_str())) {
                    out.push(format!("{table}: {joined}"));
                }
            }
        }
        out
    }
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

fn read() -> serde_json::Value {
    call("inspect.file", serde_json::json!({ "path": "src/lib.rs" }))
}

fn python(code: &str) -> serde_json::Value {
    call("python.execute", serde_json::json!({ "code": code }))
}

/// A background process that runs until the workspace holds a file named
/// `release`, then exits 3.
fn released_when() -> serde_json::Value {
    call(
        "process.start",
        serde_json::json!({
            "argv": ["sh", "-c", "while [ ! -e release ]; do sleep 0.02; done; exit 3"]
        }),
    )
}

/// A command that runs in the turn until the workspace holds a file named
/// `go`: a tool in flight for exactly as long as the test needs.
fn until_go() -> serde_json::Value {
    call(
        "exec",
        serde_json::json!({
            "argv": ["sh", "-c", "while [ ! -e go ]; do sleep 0.02; done; echo went"],
            "timeout_ms": 60_000
        }),
    )
}

fn wait_on(process_ids: &[ProcessId]) -> serde_json::Value {
    call(
        "process.wait",
        serde_json::json!({ "process_ids": process_ids }),
    )
}

fn ask(question: &str) -> serde_json::Value {
    call(
        "person.ask",
        serde_json::json!({ "question": question, "choices": ["main", "dev"] }),
    )
}

/// Poll until `done` holds, or fail after a while.
async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// The background process the session's root started, which must have
/// ended before its host stops: let go and waited for.
async fn let_end(lab: &Lab, process_id: ProcessId) {
    lab.release();
    eventually("the background process ends", || {
        lab.process(process_id).status != ProcessStatus::Running
    })
    .await;
}

/// The background process the session's `process.start` call started,
/// not its kernel's.
fn the_process(lab: &Lab, session_id: SessionId) -> ProcessId {
    let started = lab.calls(session_id, "process.start").remove(0).id;
    lab.events(session_id)
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ProcessStarted(s) if s.operation_id == Some(started) => Some(s.process_id),
            _ => None,
        })
        .expect("a process was started")
}

// A person pauses a session while its turn runs a command. The command in
// flight finishes, and the turn then waits on the pause where it would start
// its next model call, so no model call starts; the session's background
// process and its kernel keep running. A restart leaves it paused, its host
// resuming nothing of it, and the person's resume continues the same turn where
// it stopped, its kernel holding what it held. `session_pause_archive.rs` tells
// the pause's refusals and its children; this is the whole story, kernel
// included.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paused_session_spends_nothing_keeps_running_what_it_runs_and_resumes_where_it_stopped() {
    let lab = Lab::new();
    let first = lab.python_host(&[
        python("x = 41"),
        released_when(),
        until_go(),
        text("never reached: the pause comes first"),
    ]);
    let session_id = first.create_session("build and check").await.unwrap();
    let person = lab.person(session_id);
    let turn = first.prompt(session_id, "start it", Cancellation::new());
    let pause = async {
        eventually("the command is in flight", || {
            lab.calls(session_id, "exec")
                .iter()
                .any(|op| op.status == OperationStatus::Started)
        })
        .await;
        first.pause(person, session_id).unwrap();
        std::fs::write(lab.workspace().join("go"), "").unwrap();
    };
    let (paused, ()) = tokio::join!(turn, pause);
    let paused = paused.unwrap();

    assert_eq!(paused.outcome, LoopOutcome::Waiting, "{paused:?}");
    assert!(paused.paused, "it waits on the pause");
    assert_eq!(paused.model_calls, 3, "none after the pause");
    assert_eq!(lab.record(session_id).status, SessionStatus::Paused);
    let exec = lab.calls(session_id, "exec").remove(0);
    assert_eq!(
        exec.status,
        OperationStatus::Completed,
        "what was in flight finished"
    );
    let events = lab.events(session_id);
    let paused_at = events
        .iter()
        .find(|e| matches!(e.payload, DomainEvent::SessionPaused(_)))
        .unwrap()
        .global_seq;
    assert!(
        !events.iter().any(|e| e.global_seq > paused_at
            && matches!(e.payload, DomainEvent::InferenceInvocationStarted(_))),
        "no model call started after the pause"
    );
    // What it runs keeps running.
    let background = the_process(&lab, session_id);
    assert_eq!(lab.process(background).status, ProcessStatus::Running);
    assert!(
        kernel::running_for_session(&lab.db.reader().unwrap(), session_id)
            .unwrap()
            .is_some(),
        "its kernel keeps running"
    );
    // Paused, it takes no prompt, and its host does not resume it.
    assert!(matches!(
        first.prompt(session_id, "anything?", Cancellation::new()).await,
        Err(RuntimeError::Refused(why)) if why.contains("paused")
    ));
    assert!(!first.resumable_sessions().unwrap().contains(&session_id));
    let_end(&lab, background).await;
    first.shutdown().await;
    drop(first);

    let restarted = lab.python_host(&[python("x + 1"), text("it is 42")]);
    assert_eq!(
        lab.record(session_id).status,
        SessionStatus::Paused,
        "durably"
    );
    assert!(
        !restarted
            .resumable_sessions()
            .unwrap()
            .contains(&session_id)
    );
    assert!(
        !restarted
            .continuable_sessions()
            .unwrap()
            .contains(&session_id)
    );
    assert!(matches!(
        restarted.resume(session_id, Cancellation::new()).await,
        Err(RuntimeError::Refused(_))
    ));
    let resumed = restarted
        .resume_as(person, session_id, Cancellation::new())
        .await
        .unwrap()
        .expect("the waiting turn goes on");
    assert_eq!(resumed.turn_id, paused.turn_id, "where it stopped");
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete, "{resumed:?}");
    assert_eq!(resumed.assistant_message.as_deref(), Some("it is 42"));
    let observed = lab.observed(session_id, "python.execute");
    assert!(
        observed.contains("result: 42"),
        "its kernel's x: {observed}"
    );
    assert_eq!(lab.record(session_id).status, SessionStatus::Active);
    restarted.shutdown().await;
}

// A person archives a session that holds a kernel, a background process, a
// route lease and its grants. All of them end, it is scheduled no more and
// leaves the listing of open sessions, and it stays inspectable, across a
// restart. Unarchived, it is what it was: active, listed, its kernel's
// namespace restored from the save the archive made, its grants made anew.
// `session_pause_archive.rs` tells the archive's refusals and a closed
// session's archive.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_archived_session_holds_nothing_is_hidden_and_inspectable_and_unarchives_to_what_it_was()
{
    let lab = Lab::new();
    let first = lab.python_host(&[python("x = 7"), released_when(), text("started")]);
    let other = first.create_session("stays open").await.unwrap();
    let session_id = first.create_session("archive me").await.unwrap();
    let person = lab.person(session_id);
    first
        .prompt(session_id, "set up", Cancellation::new())
        .await
        .unwrap();
    let background = the_process(&lab, session_id);
    assert_eq!(lab.process(background).status, ProcessStatus::Running);
    assert!(!lab.grants(session_id).is_empty());
    assert!(lab.open_leases(session_id) > 0);
    let history = lab.events(session_id);

    let archived = first
        .archive(person, session_id, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(archived.archived_from, SessionStatus::Active);
    assert_eq!(lab.record(session_id).status, SessionStatus::Archived);
    assert_ne!(lab.process(background).status, ProcessStatus::Running);
    assert!(
        kernel::running_for_session(&lab.db.reader().unwrap(), session_id)
            .unwrap()
            .is_none(),
        "its kernel ended"
    );
    assert!(lab.grants(session_id).is_empty(), "its grants ended");
    assert_eq!(lab.open_leases(session_id), 0, "no route is held");
    first.shutdown().await;
    drop(first);

    let restarted = lab.python_host(&[python("x"), text("seven")]);
    assert_eq!(lab.record(session_id).status, SessionStatus::Archived);
    assert_eq!(lab.listed(false), vec![other], "hidden from the listing");
    assert!(lab.listed(true).contains(&session_id), "unless asked for");
    assert!(matches!(
        restarted.prompt(session_id, "again", Cancellation::new()).await,
        Err(RuntimeError::Refused(why)) if why.contains("archived")
    ));
    assert!(
        !restarted
            .resumable_sessions()
            .unwrap()
            .contains(&session_id)
    );
    assert!(
        !restarted
            .continuable_sessions()
            .unwrap()
            .contains(&session_id)
    );
    // Inspectable: its records and its history read as they were.
    let records = restarted.snapshot(session_id).await.unwrap();
    assert_eq!(records.session.status, SessionStatus::Archived);
    assert!(records.task.is_some() && records.state.is_some());
    assert_eq!(
        lab.events(session_id)[..history.len()],
        history[..],
        "its history is kept"
    );

    assert_eq!(
        restarted.unarchive(person, session_id).unwrap(),
        SessionStatus::Active
    );
    assert!(lab.listed(false).contains(&session_id));
    let again = restarted
        .prompt(session_id, "what is x?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(again.outcome, LoopOutcome::TurnComplete, "{again:?}");
    let observed = lab.observed(session_id, "python.execute");
    assert!(observed.contains("result: 7"), "{observed}");
    assert!(!lab.grants(session_id).is_empty(), "its grants made anew");
    restarted.shutdown().await;
}

// A root turn's end, a pause and an archive each write one checkpoint at the
// session's last event, naming its task's state and its kernel's save at the
// cut. The latest holds the state the store holds and the latest save; a
// restarted host's next turn starts its kernel from that save. That resuming
// from a checkpoint rebuilds what the whole ledger rebuilds, for a waiting
// turn's state, its context and its ledger, is `session_checkpoints.rs`'s
// `resuming_from_the_latest_checkpoint_rebuilds_what_the_whole_ledger_does`,
// which drives two stores alike, one made to read every event.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpoints_at_quiescent_points_hold_the_cuts_state_and_kernel() {
    let lab = Lab::new();
    let first = lab.python_host(&[python("x = 41"), text("set")]);
    let session_id = first.create_session("count").await.unwrap();
    let person = lab.person(session_id);
    // The session's last event before the checkpoint the point wrote,
    // which is recorded after its cut, the last event of all.
    let last_event = |lab: &Lab| {
        let all = lab.events(session_id);
        let (checkpointed, before) = all.split_last().unwrap();
        assert!(matches!(
            checkpointed.payload,
            DomainEvent::RuntimeCheckpointCreated(_)
        ));
        before.last().unwrap().id
    };

    first
        .prompt(session_id, "set x", Cancellation::new())
        .await
        .unwrap();
    let mut cuts = vec![last_event(&lab)];
    first.pause(person, session_id).unwrap();
    cuts.push(last_event(&lab));
    first
        .archive(person, session_id, Cancellation::new())
        .await
        .unwrap();
    cuts.push(last_event(&lab));
    let checkpoints = lab.checkpoints(session_id);
    assert_eq!(
        checkpoints
            .iter()
            .map(|c| c.at_cursor.event_id)
            .collect::<Vec<_>>(),
        cuts,
        "one at each point, at the session's last event"
    );
    let latest = checkpoints.last().unwrap();
    assert_eq!(
        checkpoint_task_state(lab.artifacts.as_ref(), latest)
            .unwrap()
            .unwrap(),
        lab.state(session_id),
        "the state at the cut is the task's"
    );
    let save = kernel::latest_snapshot_for_session(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .expect("the archive saved the kernel");
    assert_eq!(latest.kernel_snapshot_artifact, Some(save.artifact_id));
    first.shutdown().await;
    drop(first);

    let restarted = lab.python_host(&[python("x + 1"), text("42")]);
    restarted.unarchive(person, session_id).unwrap();
    restarted
        .resume_as(person, session_id, Cancellation::new())
        .await
        .unwrap();
    restarted
        .prompt(session_id, "add one", Cancellation::new())
        .await
        .unwrap();
    let observed = lab.observed(session_id, "python.execute");
    assert!(observed.contains("result: 42"), "{observed}");
    let restored = lab
        .events(session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::KernelRestored(r) => Some(r),
            _ => None,
        })
        .expect("the kernel was restored");
    let from = kernel::get_snapshot(&lab.db.reader().unwrap(), restored.snapshot_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        Some(from.artifact_id),
        latest.kernel_snapshot_artifact,
        "from the checkpoint's save"
    );
    restarted.shutdown().await;
}

// A person forks a session whose task holds an approval for reading. The fork's
// task is new, copied from the cut; its history is its parent's to the cut and
// none of what the parent did after; it holds only grants made anew, so the
// same read asks its person again; and it runs on its own while the parent's
// history is untouched by it. `session_fork.rs` holds the detail of each: the
// context its model is sent, a fork of a fork, the pin, the kernel.
#[tokio::test]
async fn a_fork_starts_from_the_cut_with_fresh_authority_and_runs_on_its_own() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let host = lab.host(&[read(), text("it returns 42"), text("the parent goes on")]);
    let parent = host.create_session("read the answer").await.unwrap();
    let person = lab.person(parent);
    let waiting = host
        .prompt(parent, "what does lib.rs return?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waiting.outcome, LoopOutcome::Waiting);
    lab.answer(parent, ApprovalResolution::AllowedTask);
    let read_it = host.resume(parent, Cancellation::new()).await.unwrap();
    assert_eq!(read_it.status, TurnStatus::Completed);
    assert!(
        lab.grants(parent)
            .iter()
            .any(|g| matches!(g.issued_by, GrantIssuer::Approval { .. })),
        "the parent's task holds its approval"
    );
    let cut = lab.checkpoints(parent).pop().unwrap();
    let state_at_cut = lab.state(parent);

    let forked = host.fork(person, parent).unwrap();
    assert_eq!(
        forked.fork_cursor, cut.at_cursor,
        "from the latest checkpoint"
    );
    assert_ne!(forked.task_id, lab.task(parent), "a new task");
    assert_eq!(forked.forked_from_task_id, lab.task(parent));
    let fork_record = lab.record(forked.session_id);
    assert_eq!(fork_record.parent_session_id, Some(parent));
    assert_eq!(fork_record.fork_cursor, Some(cut.at_cursor));
    let state = lab.state(forked.session_id);
    assert_eq!(state.task_id, forked.task_id);
    assert_eq!(
        (state.status, state.version, &state.completed),
        (
            state_at_cut.status,
            state_at_cut.version,
            &state_at_cut.completed
        ),
        "the state at the cut"
    );
    assert!(
        lab.grants(forked.session_id)
            .iter()
            .all(|g| !matches!(g.issued_by, GrantIssuer::Approval { .. })),
        "nothing an approval issued is carried"
    );

    // The parent goes on past the cut.
    host.prompt(parent, "and then?", Cancellation::new())
        .await
        .unwrap();
    let parent_events = lab.events(parent);
    let after_cut: BTreeSet<_> = parent_events
        .iter()
        .filter(|e| e.global_seq > cut.at_cursor.global_seq)
        .map(|e| e.id)
        .collect();
    assert!(!after_cut.is_empty());
    let history = lab.history(forked.session_id);
    assert!(
        parent_events
            .iter()
            .filter(|e| e.global_seq <= cut.at_cursor.global_seq)
            .all(|e| history.iter().any(|h| h.id == e.id)),
        "the fork sees its parent's history to the cut"
    );
    assert!(
        history.iter().all(|h| !after_cut.contains(&h.id)),
        "and none after"
    );

    // It runs on its own: the same read asks its own person again.
    let fork_host = lab.host(&[read(), text("the fork read it")]);
    let asked = fork_host
        .prompt(forked.session_id, "read it yourself", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        asked.outcome,
        LoopOutcome::Waiting,
        "the parent's approval does not carry"
    );
    lab.answer(forked.session_id, ApprovalResolution::AllowedOnce);
    let done = fork_host
        .resume(forked.session_id, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(done.assistant_message.as_deref(), Some("the fork read it"));
    assert_eq!(lab.events(parent), parent_events, "the parent is untouched");
}

// A person deletes a session whose command printed words of its own, kept as an
// artifact, and which was mined. Gone: its records from every table, its
// artifact and the artifact's bytes on disk, and its findings from the
// evaluation store; doctor reports the deletion and no defect. Kept: a
// surviving session's every event and record and its finding; and the survivor
// works on after a restart. `session_delete.rs` holds the detail: the memories
// forgotten and kept, the refusals, the shared artifact, the standing rule, the
// preview.
#[tokio::test]
async fn a_deleted_session_is_gone_everywhere_and_nothing_a_survivor_needs_is_lost() {
    let lab = Lab::new();
    // A command whose long output, its words, is kept as an artifact.
    let host = lab.host(&[
        call(
            "exec",
            serde_json::json!({
                "argv": ["sh", "-c", format!("for i in $(seq 1 3000); do echo {PHRASE} $i; done")],
                "timeout_ms": 10_000
            }),
        ),
        text("noted"),
        text("the otter is fine"),
    ]);
    let doomed = host.create_session("keep the plan").await.unwrap();
    let read_it = host
        .prompt(
            doomed,
            &format!("{PHRASE} is the plan"),
            Cancellation::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        read_it.status,
        TurnStatus::Completed,
        "{:?}",
        read_it.failure
    );
    let survivor = host.create_session("watch the otter").await.unwrap();
    host.prompt(survivor, "how is the otter", Cancellation::new())
        .await
        .unwrap();
    lab.mined(&[doomed, survivor]);
    let person = lab.person(doomed);
    let read = lab.artifacts_holding(PHRASE);
    assert!(!read.is_empty(), "its output was kept as an artifact");
    assert!(read.iter().all(|(_, blob)| blob.exists()));
    let needles = {
        let mut needles = lab.identities(doomed);
        needles.insert(PHRASE.to_owned());
        needles.extend(read.iter().map(|(id, _)| id.clone()));
        needles
    };
    assert!(!lab.rows_holding(&needles).is_empty());
    let survivor_events = lab.events(survivor);
    let survivor_state = lab.state(survivor);
    let survivor_rows = lab.rows_holding(&BTreeSet::from([survivor.to_string()]));

    let deleted = host
        .delete(person, doomed, true, Cancellation::new())
        .await
        .unwrap();
    assert!(deleted.deleted);
    assert!(deleted.report.removed.artifacts > 0, "{:?}", deleted.report);
    assert_eq!(deleted.evaluation.map(|e| e.findings), Some(1));
    host.shutdown().await;
    drop(host);

    assert!(lab.get(doomed).is_none());
    assert_eq!(lab.rows_holding(&needles), Vec::<String>::new());
    assert!(
        read.iter().all(|(_, blob)| !blob.exists()),
        "its artifact's bytes are gone from the disk"
    );
    assert!(lab.artifacts_holding(PHRASE).is_empty());
    assert_eq!(
        lab.mined_sessions(),
        BTreeSet::from([survivor.to_string()]),
        "its evaluation copies are gone, the other's kept"
    );
    assert_eq!(lab.defects(), Vec::new());
    assert!(
        lab.doctor()
            .iter()
            .any(|f| f.kind == FindingKind::SessionDeleted)
    );
    assert_eq!(
        lab.events(survivor),
        survivor_events,
        "the survivor's history"
    );
    assert_eq!(lab.state(survivor), survivor_state);
    assert_eq!(
        lab.rows_holding(&BTreeSet::from([survivor.to_string()])),
        survivor_rows,
        "and its every record"
    );

    let restarted = lab.host(&[text("still fine")]);
    let again = restarted
        .prompt(survivor, "and now?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(again.assistant_message.as_deref(), Some("still fine"));
}

// A turn waits on a background process, across a restart in which nothing lets
// it go on, and is woken by the process's exit, its call's result saying how it
// ended; the same turn then asks its person, waits across another restart, and
// is woken by the answer, which its model is shown. The process is a record a
// stopped host leaves, so its exit is the test's to give; that the execution
// layer tells the runtime of a real process's end, and a lost one's, is
// `session_waits.rs`'s.
#[tokio::test]
async fn a_turn_waits_durably_on_a_process_and_on_its_person_and_is_woken_by_each() {
    let lab = Lab::new();
    let setup = lab.host(&[text("ready")]);
    let session_id = setup.create_session("build it").await.unwrap();
    setup
        .prompt(session_id, "get ready", Cancellation::new())
        .await
        .unwrap();
    drop(setup);
    let build = lab.left_running(session_id);
    let person = lab.person(session_id);

    let first = lab.host(&[wait_on(&[build]), text("unused")]);
    let waited = first
        .prompt(session_id, "wait for the build", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{waited:?}");
    assert_eq!(waited.waiting_on_processes, vec![build]);
    first.shutdown().await;
    drop(first);

    let second = lab.host(&[ask("Which branch should I push to?"), text("unused")]);
    assert!(
        !second.resumable_sessions().unwrap().contains(&session_id),
        "durably: nothing lets it go on while the process runs"
    );
    assert!(matches!(
        second.resume(session_id, Cancellation::new()).await,
        Err(RuntimeError::Refused(why)) if why.contains("process")
    ));
    lab.end(session_id, build, 3);
    assert!(
        second.resumable_sessions().unwrap().contains(&session_id),
        "its exit wakes it"
    );
    let asked = second
        .resume(session_id, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(asked.turn_id, waited.turn_id, "the same turn");
    let said = lab.observed(session_id, "process.wait");
    assert!(said.contains("Exited with exit code 3"), "{said}");
    assert_eq!(asked.outcome, LoopOutcome::Waiting, "now on its person");
    let question_id = asked.waiting_on_question.expect("a question waits");
    second.shutdown().await;
    drop(second);

    let third = lab.host(&[text("pushing to dev")]);
    assert!(
        !third.resumable_sessions().unwrap().contains(&session_id),
        "durably: nothing lets it go on until the person answers"
    );
    third.answer_question(person, question_id, "dev").unwrap();
    assert_eq!(
        person_question::get(&lab.db.reader().unwrap(), question_id)
            .unwrap()
            .unwrap()
            .status,
        PersonQuestionStatus::Answered
    );
    assert!(third.resumable_sessions().unwrap().contains(&session_id));
    let done = third.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(done.turn_id, waited.turn_id, "the same turn, to its end");
    assert_eq!(done.outcome, LoopOutcome::TurnComplete);
    assert_eq!(done.assistant_message.as_deref(), Some("pushing to dev"));
    assert_eq!(lab.count(session_id, "turn.waiting"), 2);
}

// What a session held while it ran, a process and a question to its person, is
// in no record and no event once it is deleted: no table holds its identities
// or its words, the process's command line and the question's included, and the
// ledger's events say nothing of it but `session.deleted`, which names it
// alone. The snapshot half, a client's snapshot listing the processes and
// questions and never carrying a deleted session's, is the daemon's
// (`apps/daemon/tests/session_lifecycle_acceptance.rs`).
#[tokio::test]
async fn no_record_or_event_carries_what_a_deleted_session_held() {
    let lab = Lab::new();
    let host = lab.host(&[
        text("ready"),
        ask(&format!("Should {PHRASE} go to main?")),
        text("noted"),
    ]);
    let session_id = host.create_session("ask about it").await.unwrap();
    host.prompt(session_id, "get ready", Cancellation::new())
        .await
        .unwrap();
    let process_id = lab.left_running(session_id);
    let asked = host
        .prompt(session_id, "ask me", Cancellation::new())
        .await
        .unwrap();
    let question_id = asked.waiting_on_question.expect("it asks");
    let person = lab.person(session_id);
    host.answer_question(person, question_id, &format!("{PHRASE} goes to dev"))
        .unwrap();
    host.resume(session_id, Cancellation::new()).await.unwrap();
    lab.end(session_id, process_id, 0);
    let mut needles = lab.identities(session_id);
    needles.extend([
        PHRASE.to_owned(),
        process_id.to_string(),
        question_id.to_string(),
    ]);

    host.delete(person, session_id, true, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(lab.rows_holding(&needles), Vec::<String>::new());
    let ledger = lab.ledger();
    let naming: Vec<_> = ledger
        .iter()
        .filter(|e| {
            let payload = serde_json::to_string(&e.payload).unwrap();
            needles.iter().any(|n| payload.contains(n.as_str())) || e.session_id == Some(session_id)
        })
        .collect();
    assert_eq!(naming.len(), 1, "{naming:?}");
    match &naming[0].payload {
        DomainEvent::SessionDeleted(d) => assert_eq!(d.session_id, session_id),
        other => panic!("{other:?}"),
    }
    let said = serde_json::to_string(&naming[0].payload).unwrap();
    assert!(!said.contains(PHRASE) && !said.contains(&process_id.to_string()));
    assert!(matches!(
        host.snapshot(session_id).await,
        Err(RuntimeError::SessionNotFound(_))
    ));
}
