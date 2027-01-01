//! Forking a session from its latest checkpoint.
//!
//! Through real sessions driven by the scripted model. A fork is a new
//! session with a new root and a task copied from the parent's at the cut;
//! its history is a projection over its lineage, the parent's events up to
//! the cut and then its own, read so by its context, its `history.*` tools
//! and the store's history read, and never the parent's later ones; it
//! holds only grants made anew, keeps the person's pin, and starts its
//! kernel from the parent's save at the cut. Nothing of the parent's is
//! copied, and the parent runs on untouched.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oath_core::capability::{
    ApprovalResolution, GrantConstraints, GrantIssuer, GrantSubject, PolicyEffect, PolicyLayer,
    PolicyMatcher, PolicyRule, PolicyScope, ResourceMatch,
};
use oath_core::checkpoint::RuntimeCheckpoint;
use oath_core::context::FragmentKind;
use oath_core::event::{
    ContentRef, DomainEvent, EventEnvelope, NewEvent, PolicyRuleCreated, StreamRef,
};
use oath_core::ids::{AgentId, CredentialBindingId, PrincipalId, SeededIds, SessionId, TaskId};
use oath_core::session::{LoopOutcome, RoutePinKind, SessionStatus, TurnStatus};
use oath_core::task::TaskState;
use oath_core::time::{Clock as _, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_execution::sandbox::{
    HostBindings, PreparedSandbox, ProcessSignal, SandboxBackend, SandboxRefusal,
};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, RuntimeError,
    SessionRuntime, checkpoint_task_state, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{
    agent, approval, grant, inference, kernel, runtime_checkpoint, session, task, working_memory,
};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

const SEED: u64 = 0x16_05;

/// A sandbox backend that holds every launch at `prepare` until it is let
/// go, then refuses it: a turn in flight for exactly as long as a test
/// needs.
#[derive(Debug, Default)]
struct HeldBackend {
    entered: tokio::sync::Notify,
    released: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl SandboxBackend for HeldBackend {
    fn kind(&self) -> oath_core::sandbox::SandboxBackendKind {
        oath_core::sandbox::SandboxBackendKind::Bubblewrap
    }

    async fn probe(&self) -> Result<(), SandboxRefusal> {
        Ok(())
    }

    async fn prepare(
        &self,
        _spec: &oath_core::sandbox::SandboxSpec,
        _bindings: &HostBindings,
    ) -> Result<PreparedSandbox, SandboxRefusal> {
        self.entered.notify_one();
        self.released.notified().await;
        Err(SandboxRefusal {
            reason: oath_core::sandbox::SandboxDenialReason::BackendUnavailable,
            detail: "held for the test, then refused".to_owned(),
        })
    }

    fn spawn(
        &self,
        _prepared: &PreparedSandbox,
        _sandbox: oath_core::ids::SandboxId,
        _cwd: &str,
        _command: &oath_core::process::CommandLine,
        _stdin: bool,
    ) -> std::io::Result<oath_execution::sandbox::Spawned> {
        Err(std::io::Error::other("this backend launches nothing"))
    }

    fn signal(&self, _launcher_pid: u32, _signal: ProcessSignal) -> std::io::Result<()> {
        Ok(())
    }
}

/// Where the managed runtime lives for every test in the workspace, as the
/// kernel's own tests provision it.
fn python_data() -> PathBuf {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&data)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    data
}

/// An artifact store that refuses to keep a checkpoint's task state, as a
/// full disk would, and keeps everything else in `inner`.
#[derive(Debug)]
struct RefusesDurableJson {
    inner: Arc<dyn ArtifactStore>,
}

impl ArtifactStore for RefusesDurableJson {
    fn put(
        &self,
        bytes: &[u8],
        request: oath_store::artifact::PutRequest,
    ) -> oath_store::StoreResult<oath_core::artifact::Artifact> {
        if request.retention_class == oath_core::sensitivity::RetentionClass::Durable
            && request.mime_type == "application/json"
        {
            return Err(oath_store::StoreError::Io {
                path: "artifacts".to_owned(),
                source: std::io::Error::other("no space left on device"),
            });
        }
        self.inner.put(bytes, request)
    }
    fn get(&self, artifact_id: oath_core::ids::ArtifactId) -> oath_store::StoreResult<Vec<u8>> {
        self.inner.get(artifact_id)
    }
    fn range(
        &self,
        artifact_id: oath_core::ids::ArtifactId,
        start: u64,
        len: u64,
    ) -> oath_store::StoreResult<Vec<u8>> {
        self.inner.range(artifact_id, start, len)
    }
    fn lines(
        &self,
        artifact_id: oath_core::ids::ArtifactId,
        first: u64,
        last: u64,
    ) -> oath_store::StoreResult<Vec<oath_store::artifact::SearchHit>> {
        self.inner.lines(artifact_id, first, last)
    }
    fn search(
        &self,
        artifact_id: oath_core::ids::ArtifactId,
        needle: &str,
        limit: usize,
    ) -> oath_store::StoreResult<Vec<oath_store::artifact::SearchHit>> {
        self.inner.search(artifact_id, needle, limit)
    }
    fn exists(&self, artifact_id: oath_core::ids::ArtifactId) -> oath_store::StoreResult<bool> {
        self.inner.exists(artifact_id)
    }
    fn verify(&self, artifact_id: oath_core::ids::ArtifactId) -> oath_store::StoreResult<()> {
        self.inner.verify(artifact_id)
    }
    fn purge_content(
        &self,
        artifact_id: oath_core::ids::ArtifactId,
    ) -> oath_store::StoreResult<oath_core::artifact::Artifact> {
        self.inner.purge_content(artifact_id)
    }
    fn delete(&self, artifact_id: oath_core::ids::ArtifactId) -> oath_store::StoreResult<()> {
        self.inner.delete(artifact_id)
    }
    fn finish_deletions(&self) -> oath_store::StoreResult<usize> {
        self.inner.finish_deletions()
    }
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

    fn config(&self, source: ModelSource) -> RuntimeConfig {
        RuntimeConfig::new(self.dir.path().join("workspace"), source)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_state_dir(self.dir.path().join("state"))
    }

    fn scripted(turns: &[serde_json::Value]) -> ModelSource {
        ModelSource::Scripted {
            script: serde_json::json!({ "turns": turns, "structured_output": true }).to_string(),
        }
    }

    fn build(&self, config: RuntimeConfig) -> InProcessSessionRuntime {
        self.build_over(config, Arc::clone(&self.artifacts))
    }

    /// As [`Lab::build`], over `artifacts` rather than the lab's own store.
    fn build_over(
        &self,
        config: RuntimeConfig,
        artifacts: Arc<dyn ArtifactStore>,
    ) -> InProcessSessionRuntime {
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            artifacts,
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    /// A host over this lab's store, driven by `turns`.
    fn host(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        self.build(self.config(Self::scripted(turns)))
    }

    /// As [`Lab::host`], running Python.
    fn python_host(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        self.build(
            self.config(Self::scripted(turns))
                .with_python(python_data()),
        )
    }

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

    fn record(&self, session_id: SessionId) -> oath_core::session::Session {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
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

    fn desk(&self) -> ApprovalDesk {
        ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn oath_core::time::Clock>,
        )
    }

    /// Answer the session's pending approval with `resolution`.
    fn answer(&self, session_id: SessionId, resolution: ApprovalResolution) {
        let question = approval::list_pending_for_session(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .into_iter()
            .next()
            .expect("an approval is pending");
        self.desk()
            .resolve(question.id, resolution, self.person(session_id))
            .unwrap();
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

    /// The `source_ref`s of every fragment a turn's model calls were shown.
    fn shown(&self, turn: oath_core::ids::TurnId) -> Vec<String> {
        inference::list_manifests_for_turn(&self.db.reader().unwrap(), turn)
            .unwrap()
            .into_iter()
            .flat_map(|m| m.selected_fragments)
            .map(|f| f.source_ref)
            .collect()
    }

    /// The kinds of every fragment a turn's model calls were shown.
    fn shown_kinds(&self, turn: oath_core::ids::TurnId) -> Vec<FragmentKind> {
        inference::list_manifests_for_turn(&self.db.reader().unwrap(), turn)
            .unwrap()
            .into_iter()
            .flat_map(|m| m.selected_fragments)
            .map(|f| f.kind)
            .collect()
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

/// Every message said in `events`, in order: the person's prompts and the
/// assistant's answers, as the transcript projects them.
fn said(events: &[EventEnvelope]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::UserMessageReceived(m) => match &m.content {
                ContentRef::Inline { text, .. } => Some(text.clone()),
                ContentRef::Artifact { .. } => None,
            },
            DomainEvent::AssistantMessageCompleted(m) => match &m.content {
                ContentRef::Inline { text, .. } => Some(text.clone()),
                ContentRef::Artifact { .. } => None,
            },
            _ => None,
        })
        .collect()
}

/// A session of one completed turn, prompted `prompt` and answered
/// `answer`, and so one checkpoint.
async fn one_turn(lab: &Lab, prompt: &str, answer: &str) -> SessionId {
    let host = lab.host(&[text(answer)]);
    let session_id = host.create_session("keep a running record").await.unwrap();
    let outcome = host
        .prompt(session_id, prompt, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.status, TurnStatus::Completed);
    assert_eq!(lab.checkpoints(session_id).len(), 1);
    session_id
}

/// Prompt `session_id` once more, answered `answer`.
async fn prompt(lab: &Lab, session_id: SessionId, prompt: &str, answer: &str) {
    let outcome = lab
        .host(&[text(answer)])
        .prompt(session_id, prompt, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.status,
        TurnStatus::Completed,
        "{:?}",
        outcome.failure
    );
}

fn fork(lab: &Lab, parent: SessionId) -> oath_runtime::Forked {
    lab.host(&[])
        .fork(lab.person(parent), parent)
        .expect("the session forks")
}

// A fork's task is a new task, a copy of the parent root task's contract that
// names the task it was forked from, recorded with `task.created` saying so;
// its state is the state at the cut, which the parent's task moving on
// afterwards does not reach, and a later fork takes the later cut.
#[tokio::test]
async fn a_forks_task_is_new_names_its_parents_and_holds_the_state_at_the_cut() {
    let lab = Lab::new();
    let parent = one_turn(&lab, "start the list", "started").await;
    let parent_task = lab.task(parent);
    let at_cut = lab.state(parent);
    let checkpoint = lab.checkpoints(parent).pop().unwrap();

    let forked = fork(&lab, parent);
    assert_ne!(forked.session_id, parent);
    assert_ne!(forked.task_id, parent_task, "a new task");
    assert_ne!(forked.agent_id, lab.root(parent), "a new root");
    assert_eq!(forked.forked_from, parent);
    assert_eq!(forked.forked_from_task_id, parent_task);
    assert_eq!(forked.fork_cursor, checkpoint.at_cursor);
    assert_eq!(forked.checkpoint_id, checkpoint.id);

    let record = lab.record(forked.session_id);
    assert_eq!(record.parent_session_id, Some(parent));
    assert_eq!(record.fork_cursor, Some(checkpoint.at_cursor));
    assert_eq!(record.status, SessionStatus::Active);
    assert_eq!(record.root_agent_id, Some(forked.agent_id));
    assert_eq!(record.current_task_id, Some(forked.task_id));

    let reader = lab.db.reader().unwrap();
    let copied = task::get(&reader, forked.task_id).unwrap().unwrap();
    let original = task::get(&reader, parent_task).unwrap().unwrap();
    assert_eq!(copied.forked_from_task_id, Some(parent_task));
    assert_eq!(copied.continues_task_id, None, "not a restart's chain");
    assert_eq!(copied.session_id, forked.session_id);
    assert_eq!(copied.assigned_agent_id, Some(forked.agent_id));
    assert_eq!(copied.objective, original.objective);
    assert_eq!(copied.deliverable, original.deliverable);
    assert_eq!(copied.success_criteria, original.success_criteria);
    assert_eq!(copied.initial_constraints, original.initial_constraints);
    assert_eq!(copied.result_schema, original.result_schema);
    drop(reader);

    // `session.created` names the lineage; `task.created` names the copy.
    let own = lab.events(forked.session_id);
    let created = own
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::SessionCreated(c) => Some(c.clone()),
            _ => None,
        })
        .expect("session.created");
    assert_eq!(created.parent_session_id, Some(parent));
    assert_eq!(created.fork_cursor, Some(checkpoint.at_cursor));
    let task_created = own
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::TaskCreated(c) => Some(c.clone()),
            _ => None,
        })
        .expect("task.created");
    assert_eq!(task_created.task_id, forked.task_id);
    assert_eq!(task_created.forked_from_task_id, Some(parent_task));

    // The state at the cut, under its own identity.
    let mut expected = at_cut.clone();
    expected.task_id = forked.task_id;
    assert_eq!(lab.state(forked.session_id), expected);

    // The parent's task moves on; the fork's state does not.
    let update = call(
        "task.update",
        serde_json::json!({
            "task_id": parent_task.to_string(),
            "expected_task_state_version": at_cut.version,
            "completed": ["wrote the list"]
        }),
    );
    lab.host(&[update, text("updated")])
        .prompt(parent, "update it", Cancellation::new())
        .await
        .unwrap();
    let moved = lab.state(parent);
    assert!(moved.version > at_cut.version, "the parent's task moved on");
    assert_eq!(lab.state(forked.session_id), expected, "the fork's did not");

    // A fork taken now starts from the later cut.
    let later = fork(&lab, parent);
    let mut expected_later = moved.clone();
    expected_later.task_id = later.task_id;
    assert_eq!(lab.state(later.session_id), expected_later);
    assert_eq!(
        checkpoint_task_state(
            lab.artifacts.as_ref(),
            &lab.checkpoints(parent).pop().unwrap()
        )
        .unwrap()
        .unwrap(),
        moved
    );
}

// The fork's history is its parent's events up to the cut and then its own, and
// the parent's later events are never in it: as the store's history read gives
// it, as the transcript a compilation is given, and as the fork's `history.*`
// tools find it.
#[tokio::test]
async fn a_fork_sees_its_parents_history_to_the_cut_and_none_after() {
    let lab = Lab::new();
    let parent = one_turn(&lab, "remember alpha", "alpha noted").await;
    let forked = fork(&lab, parent);
    prompt(&lab, parent, "now omega", "omega noted").await;

    let history = lab.history(forked.session_id);
    assert_eq!(
        said(&history),
        vec!["remember alpha".to_owned(), "alpha noted".to_owned()],
        "the parent's messages to the cut and none after"
    );
    let cut = forked.fork_cursor.global_seq;
    assert!(
        history
            .iter()
            .filter(|e| e.session_id == Some(parent))
            .all(|e| e.global_seq <= cut),
        "nothing of the parent's after the cut"
    );
    assert!(
        history
            .windows(2)
            .all(|w| w[0].global_seq < w[1].global_seq),
        "in committed order"
    );
    let own_from = history
        .iter()
        .position(|e| e.session_id == Some(forked.session_id))
        .expect("its own events");
    assert!(
        history[own_from..]
            .iter()
            .all(|e| e.session_id == Some(forked.session_id)),
        "the parent's part, then its own"
    );
    assert_eq!(
        history[..own_from].to_vec(),
        lab.events(parent)
            .into_iter()
            .filter(|e| e.global_seq <= cut)
            .collect::<Vec<_>>(),
        "the parent's whole history to the cut"
    );

    // The transcript a compilation is given (`situation::recent`).
    let recent =
        oath_runtime::situation::recent(&lab.store(), forked.session_id, None, None).unwrap();
    let words: Vec<&str> = recent.tail.iter().map(|e| e.text.as_str()).collect();
    assert!(
        words.iter().any(|w| w.contains("remember alpha")),
        "{words:?}"
    );
    assert!(words.iter().any(|w| w.contains("alpha noted")), "{words:?}");
    assert!(!words.iter().any(|w| w.contains("omega")), "{words:?}");

    // `history.*` in the fork's own turn.
    let host = lab.host(&[
        call("history.search", serde_json::json!({ "query": "alpha" })),
        call("history.search", serde_json::json!({ "query": "omega" })),
        text("searched"),
    ]);
    host.prompt(
        forked.session_id,
        "search your history",
        Cancellation::new(),
    )
    .await
    .unwrap();
    let observations: Vec<String> = lab
        .events(forked.session_id)
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::OperationCompleted(c) => Some(match &c.observation {
                ContentRef::Inline { text, .. } => text.clone(),
                ContentRef::Artifact { artifact_id, .. } => {
                    String::from_utf8(lab.artifacts.get(*artifact_id).unwrap()).unwrap()
                }
            }),
            _ => None,
        })
        .collect();
    assert_eq!(observations.len(), 2, "{observations:?}");
    assert!(
        observations[0].contains("matching event(s)") && observations[0].contains("alpha"),
        "the parent's history before the cut is found: {}",
        observations[0]
    );
    // The search finds its own call naming the word, and nothing of the
    // parent's after the cut.
    assert!(
        !observations[1].contains("omega noted")
            && !observations[1].contains("session.user_message.received"),
        "the parent's history after it is not: {}",
        observations[1]
    );
}

/// A loopback server speaking the Messages API that answers `text` to every
/// request, and records the bodies it was sent.
async fn messages_api(text: &str) -> (String, Arc<Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/messages", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let body = serde_json::json!({
        "id": "msg_fork", "type": "message", "role": "assistant",
        "content": [{ "type": "text", "text": text }],
        "stop_reason": "end_turn",
        "usage": { "input_tokens": 50, "output_tokens": 1 }
    })
    .to_string();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let body = body.clone();
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&raw);
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text[..end]
                            .lines()
                            .find_map(|l| {
                                l.to_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(str::to_owned)
                            })
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if raw.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&raw).into_owned());
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nrequest-id: req_fork\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (url, seen)
}

#[derive(Debug)]
struct FixedKey;

impl oath_inference::credential::CredentialResolver for FixedKey {
    fn resolve(
        &self,
        _: &str,
        _: &[oath_inference::credential::CredentialSource],
    ) -> Result<oath_inference::credential::Secret, oath_inference::credential::CredentialError>
    {
        Ok(oath_inference::credential::Secret::new(
            "sk-ant-fork-test".to_owned(),
        ))
    }
}

// What the fork's model is sent is compiled from its history: the parent's
// conversation to the cut is in the request, and the parent's conversation
// after it is not. Read from the request a live adapter sends, over a loopback
// server.
#[tokio::test]
async fn a_forks_model_is_sent_its_parents_conversation_to_the_cut_and_none_after() {
    let lab = Lab::new();
    let parent = one_turn(&lab, "the password hint is heliotrope", "heliotrope kept").await;
    let forked = fork(&lab, parent);
    prompt(&lab, parent, "and the second is marigold", "marigold kept").await;

    let (url, seen) = messages_api("continuing").await;
    let deployment = oath_inference::anthropic::AnthropicDeployment {
        model: "claude-fork-test".to_owned(),
        endpoint: url,
        constraints: oath_core::inference::ModelConstraints {
            context_limit: 200_000,
            output_limit: 4_096,
            supported_modalities: vec![oath_core::inference::Modality::Text],
            supported_reasoning: vec![oath_core::inference::ReasoningIntensity::Medium],
            supports_tools: true,
            supports_structured_output: true,
            image_long_edge: None,
        },
        binding: oath_inference::credential::CredentialBinding::for_provider(
            CredentialBindingId::generate(),
            "anthropic",
            "anthropic",
            Some("ANTHROPIC_API_KEY".into()),
        ),
        timeout: Duration::from_secs(60),
    };
    let live = InProcessSessionRuntime::with_credential_resolver(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
        lab.config(ModelSource::Anthropic(deployment)),
        Arc::new(FixedKey),
    )
    .unwrap();
    let outcome = live
        .prompt(forked.session_id, "what was the hint?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );

    let requests = seen.lock().unwrap().clone();
    assert!(!requests.is_empty());
    let sent = requests.join("\n");
    assert!(sent.contains("heliotrope"), "the parent's words to the cut");
    assert!(sent.contains("what was the hint?"), "the fork's own prompt");
    assert!(
        !sent.contains("marigold"),
        "and none of the parent's after it"
    );
}

// A fork of a fork sees each ancestor up to its own cut, the nearest cut
// binding every older ancestor, and none of either ancestor's later events.
#[tokio::test]
async fn a_fork_of_a_fork_sees_each_ancestor_to_its_own_cut() {
    let lab = Lab::new();
    let first = one_turn(&lab, "first alpha", "alpha one").await;
    let second = fork(&lab, first);
    prompt(&lab, first, "first omega", "omega one").await;
    prompt(&lab, second.session_id, "second beta", "beta two").await;
    let third = fork(&lab, second.session_id);
    prompt(&lab, second.session_id, "second omega", "omega two").await;
    prompt(&lab, third.session_id, "third gamma", "gamma three").await;

    assert_eq!(
        said(&lab.history(third.session_id)),
        [
            "first alpha",
            "alpha one",
            "second beta",
            "beta two",
            "third gamma",
            "gamma three"
        ]
        .map(str::to_owned)
        .to_vec()
    );
    assert_eq!(
        said(&lab.history(second.session_id)),
        [
            "first alpha",
            "alpha one",
            "second beta",
            "beta two",
            "second omega",
            "omega two"
        ]
        .map(str::to_owned)
        .to_vec(),
        "the middle fork sees its parent to its own cut"
    );

    let lineage = lab.store().lineage(third.session_id).unwrap();
    let segments: Vec<_> = lineage
        .segments()
        .iter()
        .map(|s| (s.session_id, s.through))
        .collect();
    assert_eq!(
        segments,
        vec![
            (first, Some(second.fork_cursor.global_seq)),
            (second.session_id, Some(third.fork_cursor.global_seq)),
            (third.session_id, None),
        ]
    );
}

// The fork's root holds only grants made anew from current configuration, the
// same a new session's root is given, and none an approval issued; a person's
// approval for the parent's task does not authorize the fork, whose same read
// asks again.
#[tokio::test]
async fn a_fork_holds_only_fresh_grants_and_its_parents_task_approval_does_not_authorize_it() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let host = lab.host(&[read(), text("it returns 42")]);
    let parent = host.create_session("read the answer").await.unwrap();
    let waiting = host
        .prompt(parent, "what does lib.rs return?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waiting.outcome, LoopOutcome::Waiting);
    lab.answer(parent, ApprovalResolution::AllowedTask);
    let resumed = host.resume(parent, Cancellation::new()).await.unwrap();
    assert_eq!(
        resumed.status,
        TurnStatus::Completed,
        "{:?}",
        resumed.failure
    );
    let reader = lab.db.reader().unwrap();
    let approved: Vec<_> =
        grant::list_active_for_subject(&reader, GrantSubject::Agent(lab.root(parent)))
            .unwrap()
            .into_iter()
            .filter(|g| matches!(g.issued_by, GrantIssuer::Approval { .. }))
            .collect();
    assert!(!approved.is_empty(), "the parent holds its task's approval");
    drop(reader);

    let forked = fork(&lab, parent);
    let fresh = lab
        .host(&[])
        .create_session("compare the grants")
        .await
        .unwrap();
    let reader = lab.db.reader().unwrap();
    let held =
        grant::list_active_for_subject(&reader, GrantSubject::Agent(forked.agent_id)).unwrap();
    let new_root =
        grant::list_active_for_subject(&reader, GrantSubject::Agent(lab.root(fresh))).unwrap();
    drop(reader);
    assert!(!held.is_empty());
    assert!(
        held.iter()
            .all(|g| !matches!(g.issued_by, GrantIssuer::Approval { .. })),
        "no approval of the parent's is carried: {held:?}"
    );
    assert!(
        held.iter().all(|g| approved.iter().all(|a| a.id != g.id)),
        "none of the parent's grants is the fork's"
    );
    let capabilities = |grants: &[oath_core::capability::CapabilityGrant]| {
        let mut names: Vec<String> = grants.iter().map(|g| g.capability.to_string()).collect();
        names.sort();
        names
    };
    assert_eq!(
        capabilities(&held),
        capabilities(&new_root),
        "the grants any new session's root is given"
    );

    // The same read in the fork asks again.
    let asked = lab
        .host(&[read(), text("it returns 42")])
        .prompt(forked.session_id, "and now?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(asked.outcome, LoopOutcome::Waiting);
    assert_eq!(asked.waiting_on.len(), 1, "an approval of its own is asked");
}

// The person's pin is copied, recorded on the fork's own stream as a pin is.
#[tokio::test]
async fn a_forks_route_pin_is_its_parents() {
    let lab = Lab::new();
    let parent = one_turn(&lab, "hello", "hi").await;
    let acts = oath_runtime::host_commands::HostAuthority::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn oath_core::time::Clock>,
    );
    acts.pin_route(
        lab.person(parent),
        parent,
        RoutePinKind::Provider,
        "scripted",
    )
    .unwrap();
    let pin = lab.record(parent).route_pin.expect("pinned");

    let forked = fork(&lab, parent);
    assert_eq!(lab.record(forked.session_id).route_pin, Some(pin.clone()));
    let recorded: Vec<_> = lab
        .events(forked.session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::SessionRoutePinned(p) => Some(p),
            _ => None,
        })
        .collect();
    assert_eq!(recorded.len(), 1, "recorded on the fork's own stream");
    assert_eq!(recorded[0].session_id, forked.session_id);
    assert_eq!(recorded[0].pin, pin);
}

// The person's reasoning level is copied as the pin is, who set it and when
// kept, recorded on the fork's own stream; a parent with none gives a fork
// none.
#[tokio::test]
async fn a_forks_reasoning_level_is_its_parents() {
    let lab = Lab::new();
    let parent = one_turn(&lab, "hello", "hi").await;
    let plain = fork(&lab, parent);
    assert_eq!(lab.record(plain.session_id).reasoning, None);
    let acts = oath_runtime::host_commands::HostAuthority::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn oath_core::time::Clock>,
    );
    acts.set_reasoning(
        lab.person(parent),
        parent,
        Some(oath_core::inference::ReasoningIntensity::High),
    )
    .unwrap();
    let own = lab.record(parent).reasoning.expect("set");

    let forked = fork(&lab, parent);
    assert_eq!(lab.record(forked.session_id).reasoning, Some(own));
    let recorded: Vec<_> = lab
        .events(forked.session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::SessionReasoningSet(set) => Some(set),
            _ => None,
        })
        .collect();
    assert_eq!(recorded.len(), 1, "recorded on the fork's own stream");
    assert_eq!(recorded[0].session_id, forked.session_id);
    assert_eq!(recorded[0].level, Some(own.level));
    assert_eq!(recorded[0].set_by, own.principal_id);
}

// A fork is called what its parent is, saying that it is the fork, by whoever called the parent so; and what
// either is called after is its own.
#[tokio::test]
async fn a_fork_is_called_what_its_parent_is_and_said_to_be_the_fork() {
    let lab = Lab::new();
    let parent = one_turn(&lab, "## Say hello\nplease", "hi").await;
    let called = |session: SessionId| {
        let title = lab.record(session).title.unwrap_or_default();
        title.called().map(str::to_owned)
    };
    assert_eq!(called(parent).as_deref(), Some("Say hello"));
    let plain = fork(&lab, parent);
    assert_eq!(
        called(plain.session_id).as_deref(),
        Some("Say hello (fork)")
    );

    let acts = oath_runtime::host_commands::HostAuthority::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn oath_core::time::Clock>,
    );
    let person = lab.person(parent);
    let (title, changed) = acts.set_title(person, parent, Some(" Greetings ")).unwrap();
    assert!(changed && title.called() == Some("Greetings"), "{title:?}");
    assert!(!acts.set_title(person, parent, Some("Greetings")).unwrap().1);
    let forked = fork(&lab, parent);
    let own = lab.record(forked.session_id).title.unwrap();
    assert_eq!(own.person.as_deref(), Some("Greetings (fork)"));
    assert_eq!(own.prompt.as_deref(), Some("Say hello"), "kept beneath it");
    let given: Vec<_> = lab
        .events(forked.session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::SessionTitleSet(set) => Some((set.given_by, set.called)),
            _ => None,
        })
        .collect();
    assert_eq!(
        given.last().unwrap().1.as_deref(),
        Some("Greetings (fork)"),
        "its own record says so: {given:?}"
    );

    // Taken back, and the prompt's is its name again; the fork keeps its own.
    acts.set_title(person, parent, None).unwrap();
    assert_eq!(called(parent).as_deref(), Some("Say hello"));
    assert_eq!(
        called(forked.session_id).as_deref(),
        Some("Greetings (fork)")
    );

    // Nobody else's to name, and nothing that cannot be read is a name.
    for refused in [
        acts.set_title(PrincipalId::generate(), parent, Some("mine")),
        acts.set_title(person, parent, Some(" \u{200B}\n")),
        acts.set_title(person, SessionId::generate(), Some("nowhere")),
    ] {
        assert!(refused.is_err());
    }
}

fn refused(result: Result<oath_runtime::Forked, RuntimeError>, words: &str) {
    match result {
        Err(RuntimeError::Refused(why)) => assert!(why.contains(words), "{why}"),
        other => panic!("not refused: {other:?}"),
    }
}

// A session never checkpointed has nothing to fork from.
#[tokio::test]
async fn a_session_with_no_checkpoint_is_not_forked() {
    let lab = Lab::new();
    let host = lab.host(&[]);
    let session_id = host.create_session("never prompted").await.unwrap();
    let before = lab.ledger().len();
    refused(
        host.fork(lab.person(session_id), session_id),
        "no checkpoint",
    );
    assert_eq!(lab.ledger().len(), before, "a refusal records nothing");
}

// A session whose turn waits is refused, since its latest checkpoint is not its
// present.
#[tokio::test]
async fn a_session_with_a_turn_waiting_is_not_forked() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let host = lab.host(&[text("hello"), read(), text("it returns 42")]);
    let session_id = host.create_session("read the answer").await.unwrap();
    host.prompt(session_id, "say hello", Cancellation::new())
        .await
        .unwrap();
    let waiting = host
        .prompt(session_id, "what does lib.rs return?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waiting.outcome, LoopOutcome::Waiting);
    assert!(
        !lab.checkpoints(session_id).is_empty(),
        "it has a checkpoint"
    );
    refused(
        host.fork(lab.person(session_id), session_id),
        "running or waiting",
    );
}

// A session whose turn is running is refused too.
#[tokio::test]
async fn a_session_with_a_turn_running_is_not_forked() {
    let lab = Lab::new();
    let parent = one_turn(&lab, "hello", "hi").await;
    let backend = Arc::new(HeldBackend::default());
    let host = lab
        .host(&[
            call(
                "exec",
                serde_json::json!({ "argv": ["sh", "-c", "true"], "timeout_ms": 10000 }),
            ),
            text("ran"),
        ])
        .with_sandbox_backend(Arc::clone(&backend) as Arc<dyn SandboxBackend>);
    let person = lab.person(parent);
    let turn = host.prompt(parent, "run it", Cancellation::new());
    let mid_turn = async {
        backend.entered.notified().await;
        refused(host.fork(person, parent), "running or waiting");
        backend.released.notify_one();
    };
    let (outcome, ()) = tokio::join!(turn, mid_turn);
    outcome.unwrap();
}

// Forking is the person's act on their own session.
#[tokio::test]
async fn another_principals_session_is_not_forked() {
    let lab = Lab::new();
    let parent = one_turn(&lab, "hello", "hi").await;
    refused(
        lab.host(&[]).fork(PrincipalId::generate(), parent),
        "another principal's",
    );
}

// An archived session stays inspectable, and forking reads it and schedules
// nothing of it, so it may be forked from the checkpoint its archive wrote; it
// stays archived.
#[tokio::test]
async fn an_archived_session_is_forked_and_stays_archived() {
    let lab = Lab::new();
    let parent = one_turn(&lab, "hello", "hi").await;
    let host = lab.host(&[]);
    host.archive(lab.person(parent), parent, Cancellation::new())
        .await
        .unwrap();
    let archived_at = lab.checkpoints(parent).pop().unwrap();

    let forked = fork(&lab, parent);
    assert_eq!(forked.fork_cursor, archived_at.at_cursor);
    assert_eq!(lab.record(parent).status, SessionStatus::Archived);
    assert_eq!(lab.record(forked.session_id).status, SessionStatus::Active);
    prompt(&lab, forked.session_id, "carry on", "carrying on").await;
}

// Forking touches nothing of the parent's, and afterwards each runs on its own:
// neither's later turns are the other's history.
#[tokio::test]
async fn the_parent_is_untouched_by_its_fork_and_both_run_on() {
    let lab = Lab::new();
    let parent = one_turn(&lab, "hello", "hi").await;
    let events = lab.events(parent);
    let record = lab.record(parent);
    let state = lab.state(parent);
    let agents = agent::list_for_session(&lab.db.reader().unwrap(), parent).unwrap();

    let forked = fork(&lab, parent);
    assert_eq!(lab.events(parent), events, "nothing written to the parent");
    assert_eq!(lab.record(parent), record);
    assert_eq!(lab.state(parent), state);
    assert_eq!(
        agent::list_for_session(&lab.db.reader().unwrap(), parent).unwrap(),
        agents
    );

    prompt(&lab, parent, "parent again", "parent goes on").await;
    prompt(&lab, forked.session_id, "fork again", "fork goes on").await;
    assert!(
        !said(&lab.history(parent))
            .iter()
            .any(|s| s.contains("fork"))
    );
    let seen = said(&lab.history(forked.session_id));
    assert!(!seen.iter().any(|s| s.contains("parent")), "{seen:?}");
    assert!(seen.contains(&"fork goes on".to_owned()));
}

// The fork's first turn is told its folder is the parent's as it is now, and a
// later turn is not told again.
#[tokio::test]
async fn a_forks_first_turn_is_told_its_folder_is_as_it_is_now() {
    let lab = Lab::new();
    let parent = one_turn(&lab, "hello", "hi").await;
    let forked = fork(&lab, parent);
    let notice = format!("session:{}/fork", forked.session_id);
    let host = lab.host(&[text("first"), text("second")]);
    let first = host
        .prompt(forked.session_id, "one", Cancellation::new())
        .await
        .unwrap();
    let second = host
        .prompt(forked.session_id, "two", Cancellation::new())
        .await
        .unwrap();
    assert!(
        lab.shown(first.turn_id).contains(&notice),
        "the first is told"
    );
    assert!(!lab.shown(second.turn_id).contains(&notice), "once");
    let parent_turn = session::list_turns(&lab.db.reader().unwrap(), parent)
        .unwrap()
        .remove(0);
    assert!(
        !lab.shown(parent_turn.id)
            .iter()
            .any(|source| source.ends_with("/fork")),
        "a session forked from nothing is told nothing"
    );
}

// (as built): the notice is in every compilation of the fork's first turn,
// those after the turn waited and was resumed included: it was never an event,
// so the resume computes it again rather than rebuilding it from the ledger.
#[tokio::test]
async fn a_forks_first_turn_keeps_its_notice_after_it_waits_and_resumes() {
    let lab = Lab::new();
    let parent = one_turn(&lab, "hello", "hi").await;
    let forked = fork(&lab, parent);
    lab.require_approval_to_read();
    let notice = format!("session:{}/fork", forked.session_id);
    let host = lab.host(&[read(), text("it returns 42")]);
    let waited = host
        .prompt(
            forked.session_id,
            "what does lib.rs return?",
            Cancellation::new(),
        )
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);
    lab.answer(forked.session_id, ApprovalResolution::AllowedOnce);
    let resumed = host
        .resume(forked.session_id, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(resumed.turn_id, waited.turn_id, "the same first turn");
    assert_eq!(
        resumed.status,
        TurnStatus::Completed,
        "{:?}",
        resumed.failure
    );
    let manifests =
        inference::list_manifests_for_turn(&lab.db.reader().unwrap(), resumed.turn_id).unwrap();
    assert!(manifests.len() >= 2, "compiled before the wait and after");
    for manifest in &manifests {
        assert!(
            manifest
                .selected_fragments
                .iter()
                .any(|f| f.source_ref == notice),
            "a compilation without the notice: {:?}",
            manifest.selected_fragments
        );
    }
}

// (as built): a fork starts from its parent's present, never an older cut. A
// parent whose last turn ended without its checkpoint is checkpointed at its
// present first, so the fork's cut follows that turn and its history holds it;
// and when that checkpoint cannot be written, the fork is refused rather than
// made from the older cut.
#[tokio::test]
async fn a_fork_of_a_parent_whose_last_turn_wrote_no_checkpoint_starts_from_its_present() {
    let lab = Lab::new();
    let parent = one_turn(&lab, "start the list", "started").await;
    let older = lab.checkpoints(parent).pop().unwrap();
    // A host whose artifact store refuses a checkpoint's task state ends
    // its turn and writes none, as a host stopped before it would.
    lab.build_over(
        lab.config(Lab::scripted(&[text("carried on")])),
        Arc::new(RefusesDurableJson {
            inner: Arc::clone(&lab.artifacts),
        }),
    )
    .prompt(parent, "carry on", Cancellation::new())
    .await
    .unwrap();
    assert_eq!(lab.checkpoints(parent), vec![older.clone()], "none written");
    let last = lab.events(parent).pop().unwrap();
    assert!(last.global_seq > older.at_cursor.global_seq);

    // Refused while the present cannot be checkpointed, recording nothing.
    let before = lab.ledger().len();
    refused(
        lab.build_over(
            lab.config(Lab::scripted(&[])),
            Arc::new(RefusesDurableJson {
                inner: Arc::clone(&lab.artifacts),
            }),
        )
        .fork(lab.person(parent), parent),
        "could not be checkpointed",
    );
    assert_eq!(lab.ledger().len(), before, "a refusal records nothing");

    let forked = fork(&lab, parent);
    assert_eq!(
        forked.fork_cursor.event_id, last.id,
        "the cut is the parent's present"
    );
    assert!(
        said(&lab.history(forked.session_id)).contains(&"carried on".to_owned()),
        "the fork's history holds the turn the older cut left out"
    );
    assert_eq!(
        lab.checkpoints(parent).len(),
        2,
        "one written at its present"
    );

    // A parent checkpointed at its present already gains nothing.
    let events = lab.events(parent);
    fork(&lab, parent);
    assert_eq!(lab.events(parent), events, "nothing more written to it");
}

// The parent's working memory ends with its task and is not carried, nor its
// children; the fork's only agent is its new root, holding no notes, and its
// first turn is shown none.
#[tokio::test]
async fn working_memory_and_children_are_not_carried() {
    let lab = Lab::new();
    let host = lab.host(&[
        call(
            "memory.note",
            serde_json::json!({ "kind": "TENTATIVE_HYPOTHESIS",
                                "content": "zebra quartz: the parser drops commas",
                                "priority": 0.9 }),
        ),
        call(
            "agents.delegate",
            serde_json::json!({ "profile": "explorer", "objective": "find where answer is",
                                "success_criteria": ["the file is named"],
                                "budget": { "max_calls": 2 } }),
        ),
        text("the child looks"),
        text("delegated"),
    ]);
    let parent = host.create_session("fix the parser").await.unwrap();
    host.prompt(parent, "think and delegate", Cancellation::new())
        .await
        .unwrap();
    let reader = lab.db.reader().unwrap();
    assert_eq!(
        working_memory::active_with_artifacts(&reader, lab.root(parent))
            .unwrap()
            .len(),
        1,
        "the parent's root holds a note"
    );
    let parent_agents = agent::list_for_session(&reader, parent).unwrap();
    assert!(parent_agents.len() > 1, "and has a child");
    drop(reader);

    let forked = fork(&lab, parent);
    let reader = lab.db.reader().unwrap();
    let agents = agent::list_for_session(&reader, forked.session_id).unwrap();
    assert_eq!(agents.len(), 1, "only its root: {agents:?}");
    assert_eq!(agents[0].id, forked.agent_id);
    assert!(
        working_memory::active_with_artifacts(&reader, forked.agent_id)
            .unwrap()
            .is_empty()
    );
    assert!(
        oath_store::repository::process::list_unended_for_session(&reader, forked.session_id)
            .unwrap()
            .is_empty(),
        "no process"
    );
    assert!(
        oath_store::repository::person_question::list_pending_for_session(
            &reader,
            forked.session_id
        )
        .unwrap()
        .is_empty(),
        "no question"
    );
    drop(reader);
    let turn = lab
        .host(&[text("carrying on")])
        .prompt(forked.session_id, "carry on", Cancellation::new())
        .await
        .unwrap();
    assert!(
        !lab.shown_kinds(turn.turn_id)
            .contains(&FragmentKind::WorkingMemory),
        "its first turn is shown no note"
    );
}

// A fork copies no event. Everything the ledger gains is the
// fork's own: its creation, its task's, and its root's grants; none of the
// parent's events is written again.
#[tokio::test]
async fn no_event_is_copied_by_a_fork() {
    let lab = Lab::new();
    let parent = one_turn(&lab, "hello", "hi").await;
    let before = lab.ledger();
    let forked = fork(&lab, parent);
    let after = lab.ledger();
    let added = &after[before.len()..];
    assert_eq!(
        &after[..before.len()],
        before.as_slice(),
        "nothing rewritten"
    );
    assert!(
        added
            .iter()
            .all(|e| e.session_id == Some(forked.session_id)),
        "every event added is the fork's"
    );
    let types: Vec<&str> = added.iter().map(|e| e.event_type.as_str()).collect();
    assert_eq!(types[0], "session.created");
    assert_eq!(types[1], "task.created");
    assert_eq!(
        types[2], "session.title.set",
        "what it is called, as its own"
    );
    assert!(
        types[3..].iter().all(|t| *t == "capability.grant.issued"),
        "then its root's grants, and nothing else: {types:?}"
    );
    assert!(
        !types.contains(&"session.user_message.received")
            && !types.contains(&"session.assistant_message.completed"),
        "no message of the parent's is written again"
    );
    assert_eq!(
        lab.events(forked.session_id).len(),
        added.len(),
        "its own events are only what the fork added"
    );
}

/// Run `scenario` and the host's shutdown on one async runtime, so a
/// kernel's process ends before the host does.
async fn hosted<T>(
    host: &InProcessSessionRuntime,
    scenario: impl std::future::Future<Output = T>,
) -> T {
    let out = scenario.await;
    host.shutdown().await;
    out
}

// The fork's kernel starts from the parent's save at the cut, restored through
// the same checks, and the parent's later save does not reach it; the parent's
// kernel and saves are untouched and the parent's own namespace is its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forks_kernel_starts_from_the_parents_save_at_the_cut() {
    let lab = Lab::new();
    let first = lab.python_host(&[python("x = 41"), text("set")]);
    let parent = hosted(&first, async {
        let parent = first.create_session("count").await.unwrap();
        first
            .prompt(parent, "set x", Cancellation::new())
            .await
            .unwrap();
        parent
    })
    .await;
    let forked = fork(&lab, parent);
    // The cut is the parent's present: its host's stop saved its kernel
    // after the turn's checkpoint, so the fork checkpointed it anew there,
    // naming that save (as built after the sweep).
    let at_cut = lab
        .checkpoints(parent)
        .into_iter()
        .find(|c| c.id == forked.checkpoint_id)
        .unwrap();
    assert_eq!(forked.fork_cursor, at_cut.at_cursor);
    let save = at_cut
        .kernel_snapshot_artifact
        .expect("the checkpoint names the kernel's save");

    let later = lab.python_host(&[python("x = 99"), text("set again")]);
    hosted(&later, async {
        later
            .prompt(parent, "set x again", Cancellation::new())
            .await
            .unwrap();
    })
    .await;
    let parent_saves = kernel::latest_snapshot_for_session(&lab.db.reader().unwrap(), parent)
        .unwrap()
        .unwrap();
    assert_ne!(parent_saves.artifact_id, save, "the parent saved again");
    let parent_events = lab.events(parent);

    let child = lab.python_host(&[python("x + 1"), text("42")]);
    hosted(&child, async {
        child
            .prompt(forked.session_id, "add one", Cancellation::new())
            .await
            .unwrap();
    })
    .await;
    let observed = lab.observed(forked.session_id, "python.execute");
    assert!(observed.contains("result: 42"), "{observed}");
    assert!(observed.contains("1 variable(s) restored"), "{observed}");
    let restored = lab
        .events(forked.session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::KernelRestored(r) => Some(r),
            _ => None,
        })
        .expect("kernel.restored, in the fork's own history");
    let from = kernel::get_snapshot(&lab.db.reader().unwrap(), restored.snapshot_id)
        .unwrap()
        .unwrap();
    assert_eq!(from.artifact_id, save, "from the save at the cut");
    assert_eq!(from.session_id, parent, "the parent's, only read");
    assert_eq!(lab.events(parent), parent_events, "the parent is untouched");

    let again = lab.python_host(&[python("x"), text("99")]);
    hosted(&again, async {
        again
            .prompt(parent, "show x", Cancellation::new())
            .await
            .unwrap();
    })
    .await;
    let observed = lab.observed(parent, "python.execute");
    assert!(
        observed.contains("result: 99"),
        "the parent's own: {observed}"
    );
}

// A save at the cut that cannot be restored starts the fork's kernel clean, and
// says so with its first result, as any restore failure does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_save_at_the_cut_that_cannot_be_restored_starts_the_forks_kernel_clean_and_says_so() {
    let lab = Lab::new();
    let first = lab.python_host(&[python("kept = 5"), text("set")]);
    let parent = hosted(&first, async {
        let parent = first.create_session("unreadable").await.unwrap();
        first
            .prompt(parent, "set", Cancellation::new())
            .await
            .unwrap();
        parent
    })
    .await;

    // The latest save replaced by one whose document is not a document,
    // then a turn that ends, so the checkpoint names it.
    let mut latest = kernel::latest_snapshot_for_session(&lab.db.reader().unwrap(), parent)
        .unwrap()
        .unwrap();
    latest.id = lab.writer.ids().next();
    latest.artifact_id = lab
        .artifacts
        .put(
            b"{\"format\": \"oath.kernel.snapshot/1\", \"variables\": {\"kept\": {\"$bytes\": \"!!not base64\"}}}",
            oath_store::artifact::PutRequest::new(
                oath_core::artifact::ArtifactKind::Blob,
                "application/json",
            ),
        )
        .unwrap()
        .id;
    latest.created_at = lab.clock.now();
    let broken = latest.artifact_id;
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(parent),
                lab.clock.now(),
                DomainEvent::KernelSnapshotCreated(oath_core::event::KernelSnapshotCreated::from(
                    &latest,
                )),
            )
            .session(parent)
            .build(),
            vec![StateMutation::InsertKernelSnapshot(Box::new(latest))],
        )
        .unwrap();
    prompt(&lab, parent, "hello", "hi").await;
    assert_eq!(
        lab.checkpoints(parent)
            .pop()
            .unwrap()
            .kernel_snapshot_artifact,
        Some(broken)
    );

    let forked = fork(&lab, parent);
    let child = lab.python_host(&[python("'kept' in globals()"), text("checked")]);
    hosted(&child, async {
        child
            .prompt(forked.session_id, "check", Cancellation::new())
            .await
            .unwrap();
    })
    .await;
    let observed = lab.observed(forked.session_id, "python.execute");
    assert!(observed.contains("result: False"), "{observed}");
    assert!(
        observed.contains("a new kernel started with an empty namespace"),
        "said with the result: {observed}"
    );
}
