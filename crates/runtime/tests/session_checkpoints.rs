//! Runtime checkpoints.
//!
//! Through real sessions driven by the scripted model. A checkpoint is
//! written at each quiescent point, a root turn's end with nothing of the
//! session running, a pause and an archive, and at no other: a turn held in
//! flight by a sandbox backend that lets go only when the test says writes
//! none until it stops. Each holds its root task's state as it was at the
//! cut, after the task moves on. And a waiting turn resumed from the latest
//! checkpoint before it began does exactly what one resumed from the whole
//! ledger does: two hosts over two identical stores, one of whose
//! checkpoints is damaged so that its resumption reads every event, record
//! the same ledger, the same task state and the same context.

use std::sync::Arc;

use oath_core::artifact::Artifact;
use oath_core::artifact::{ArtifactKind, ContentDigest, DigestAlgorithm};
use oath_core::capability::{
    ApprovalResolution, GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule,
    PolicyScope, ResourceMatch,
};
use oath_core::checkpoint::RuntimeCheckpoint;
use oath_core::event::{DomainEvent, EventEnvelope, NewEvent, PolicyRuleCreated, StreamRef};
use oath_core::ids::{AgentId, IdSource, PrincipalId, SeededIds, SessionId, TaskId};
use oath_core::session::{LoopOutcome, TurnStatus};
use oath_core::task::TaskState;
use oath_core::time::{Clock as _, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_execution::sandbox::{
    HostBindings, PreparedSandbox, ProcessSignal, SandboxBackend, SandboxRefusal,
};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    checkpoint_task_state, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore, PutRequest, SearchHit};
use oath_store::repository::{
    approval, context, inference, kernel, runtime_checkpoint, session, task,
};
use oath_store::{
    Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation, StoreResult,
};

const SEED: u64 = 0x16_04;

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

/// An artifact store that refuses to keep a checkpoint's task state, as a
/// full disk would, and keeps everything else in `inner`.
#[derive(Debug)]
struct RefusesDurableJson {
    inner: Arc<dyn ArtifactStore>,
}

impl ArtifactStore for RefusesDurableJson {
    fn put(&self, bytes: &[u8], request: PutRequest) -> StoreResult<Artifact> {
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
    fn get(&self, artifact_id: oath_core::ids::ArtifactId) -> StoreResult<Vec<u8>> {
        self.inner.get(artifact_id)
    }
    fn range(
        &self,
        artifact_id: oath_core::ids::ArtifactId,
        start: u64,
        len: u64,
    ) -> StoreResult<Vec<u8>> {
        self.inner.range(artifact_id, start, len)
    }
    fn lines(
        &self,
        artifact_id: oath_core::ids::ArtifactId,
        first: u64,
        last: u64,
    ) -> StoreResult<Vec<SearchHit>> {
        self.inner.lines(artifact_id, first, last)
    }
    fn search(
        &self,
        artifact_id: oath_core::ids::ArtifactId,
        needle: &str,
        limit: usize,
    ) -> StoreResult<Vec<SearchHit>> {
        self.inner.search(artifact_id, needle, limit)
    }
    fn exists(&self, artifact_id: oath_core::ids::ArtifactId) -> StoreResult<bool> {
        self.inner.exists(artifact_id)
    }
    fn verify(&self, artifact_id: oath_core::ids::ArtifactId) -> StoreResult<()> {
        self.inner.verify(artifact_id)
    }
    fn purge_content(&self, artifact_id: oath_core::ids::ArtifactId) -> StoreResult<Artifact> {
        self.inner.purge_content(artifact_id)
    }
    fn delete(&self, artifact_id: oath_core::ids::ArtifactId) -> StoreResult<()> {
        self.inner.delete(artifact_id)
    }
    fn finish_deletions(&self) -> StoreResult<usize> {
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
    /// A store whose every identifier and timestamp is seeded, so two labs
    /// driven alike record byte-identical ledgers.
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

    fn config(&self, turns: &[serde_json::Value]) -> RuntimeConfig {
        RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns, "structured_output": true })
                    .to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_state_dir(self.dir.path().join("state"))
    }

    /// A host over this lab's store, driven by `turns`.
    fn host(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        self.host_over(turns, Arc::clone(&self.artifacts))
    }

    fn host_over(
        &self,
        turns: &[serde_json::Value],
        artifacts: Arc<dyn ArtifactStore>,
    ) -> InProcessSessionRuntime {
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            artifacts,
            self.clock.clone(),
            self.config(turns),
        )
        .unwrap()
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

    fn desk(&self) -> ApprovalDesk {
        ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn oath_core::time::Clock>,
        )
    }

    fn events(&self, session_id: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session_id))
            .unwrap()
    }

    fn checkpoints(&self, session_id: SessionId) -> Vec<RuntimeCheckpoint> {
        runtime_checkpoint::list_for_session(&self.db.reader().unwrap(), session_id).unwrap()
    }

    fn person(&self, session_id: SessionId) -> PrincipalId {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .principal_id
    }

    fn root(&self, session_id: SessionId) -> AgentId {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .root_agent_id
            .unwrap()
    }

    fn task(&self, session_id: SessionId) -> TaskId {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap()
    }

    fn state(&self, session_id: SessionId) -> TaskState {
        task::get_state(&self.db.reader().unwrap(), self.task(session_id))
            .unwrap()
            .unwrap()
    }

    /// The task state `checkpoint` holds, read as a fork reads it.
    fn held_state(&self, checkpoint: &RuntimeCheckpoint) -> TaskState {
        checkpoint_task_state(self.artifacts.as_ref(), checkpoint)
            .unwrap()
            .expect("a session with a root task")
    }

    /// Answer the session's pending approval, allowing it once.
    fn allow(&self, session_id: SessionId) {
        let question = approval::list_pending_for_session(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .into_iter()
            .next()
            .expect("an approval is pending");
        self.desk()
            .resolve(
                question.id,
                ApprovalResolution::AllowedOnce,
                self.person(session_id),
            )
            .unwrap();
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

/// Assert `checkpoint` is the one the last two events of `events` record:
/// its cut is the event just before its own `runtime.checkpoint.created`,
/// which names it and the cut.
fn assert_cut_is_the_last_event(checkpoint: &RuntimeCheckpoint, events: &[EventEnvelope]) {
    let [.., cut, created] = events else {
        panic!("a session with a checkpoint has at least two events");
    };
    match &created.payload {
        DomainEvent::RuntimeCheckpointCreated(c) => {
            assert_eq!(c.checkpoint_id, checkpoint.id);
            assert_eq!(c.at_event_id, cut.id);
            assert_eq!(c.task_state_artifact, checkpoint.task_state_artifact);
        }
        other => panic!("the last event is {other:?}, not the checkpoint's"),
    }
    assert_eq!(checkpoint.at_cursor.event_id, cut.id);
    assert_eq!(checkpoint.at_cursor.global_seq, cut.global_seq);
    assert_eq!(created.causation_id, Some(cut.id), "caused by its cut");
    assert_eq!(
        created.stream,
        StreamRef::session(checkpoint.session_id),
        "on the session's stream"
    );
}

// A root turn's end with nothing of the session running is a quiescent point,
// and writes exactly one checkpoint, its cut the session's last event, its task
// state the root task's, by version and whole.
#[tokio::test]
async fn a_root_turns_end_writes_exactly_one_checkpoint_at_the_sessions_last_event() {
    let lab = Lab::new();
    let host = lab.host(&[text("done")]);
    let session_id = host.create_session("say hello").await.unwrap();
    assert!(
        lab.checkpoints(session_id).is_empty(),
        "creating a session is not a quiescent point"
    );
    let outcome = host
        .prompt(session_id, "hello", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.status, TurnStatus::Completed);

    let written = lab.checkpoints(session_id);
    assert_eq!(written.len(), 1, "one per point");
    let checkpoint = &written[0];
    assert_cut_is_the_last_event(checkpoint, &lab.events(session_id));
    let state = lab.state(session_id);
    assert_eq!(checkpoint.task_state_version, Some(state.version));
    assert_eq!(lab.held_state(checkpoint), state);
    assert_eq!(
        checkpoint.context_checkpoint_id,
        context::latest(&lab.db.reader().unwrap(), session_id)
            .unwrap()
            .map(|c| c.id)
    );
    assert_eq!(
        checkpoint.child_registry_watermark,
        Some(checkpoint.at_cursor.global_seq)
    );
    assert_eq!(
        checkpoint.workspace_snapshot_ref, None,
        "no workspace forks yet"
    );
    assert_eq!(checkpoint.kernel_snapshot_artifact, None, "no kernel ran");
    assert_eq!(
        host.latest_checkpoint(session_id).unwrap().as_ref(),
        Some(checkpoint),
        "the latest is the one a fork starts from"
    );
}

// A pause and an archive are quiescent points, and each writes one checkpoint;
// a resume with nothing waiting moves no turn and writes none.
#[tokio::test]
async fn a_pause_and_an_archive_each_write_one_checkpoint() {
    let lab = Lab::new();
    let host = lab.host(&[text("done")]);
    let session_id = host.create_session("say hello").await.unwrap();
    host.prompt(session_id, "hello", Cancellation::new())
        .await
        .unwrap();
    let person = lab.person(session_id);
    assert_eq!(lab.checkpoints(session_id).len(), 1);

    host.pause(person, session_id).unwrap();
    let written = lab.checkpoints(session_id);
    assert_eq!(written.len(), 2, "the pause wrote one");
    let events = lab.events(session_id);
    assert_cut_is_the_last_event(&written[1], &events);
    assert_eq!(
        events[events.len() - 2].event_type.as_str(),
        "session.paused"
    );

    assert!(
        host.resume_as(person, session_id, Cancellation::new())
            .await
            .unwrap()
            .is_none(),
        "nothing waited"
    );
    assert_eq!(lab.checkpoints(session_id).len(), 2, "a resume is not one");

    host.archive(person, session_id, Cancellation::new())
        .await
        .unwrap();
    let written = lab.checkpoints(session_id);
    assert_eq!(written.len(), 3, "the archive wrote one");
    let events = lab.events(session_id);
    assert_cut_is_the_last_event(&written[2], &events);
    let archived = events
        .iter()
        .position(|e| e.event_type.as_str() == "session.archived")
        .expect("archived");
    let cut = events
        .iter()
        .position(|e| e.id == written[2].at_cursor.event_id)
        .expect("the cut is the session's");
    assert!(archived <= cut, "taken after the archive's own events");
    assert_eq!(lab.held_state(&written[2]), lab.state(session_id));
}

// A turn still running is not a quiescent point. Neither the turn's own
// progress nor a pause landing while its tool is in flight writes a checkpoint;
// the turn's stop at the pause, with nothing running, writes the one.
#[tokio::test]
async fn a_turn_still_running_writes_no_checkpoint_until_it_stops() {
    let lab = Lab::new();
    let backend = Arc::new(HeldBackend::default());
    let host = lab
        .host(&[
            call(
                "exec",
                serde_json::json!({ "argv": ["sh", "-c", "true"], "timeout_ms": 10000 }),
            ),
            text("unused"),
        ])
        .with_sandbox_backend(Arc::clone(&backend) as Arc<dyn SandboxBackend>);
    let session_id = host.create_session("run the checks").await.unwrap();
    let person = lab.person(session_id);
    let turn = host.prompt(session_id, "run them", Cancellation::new());
    let mid_turn = async {
        backend.entered.notified().await;
        assert!(
            lab.checkpoints(session_id).is_empty(),
            "none while the turn runs"
        );
        host.pause(person, session_id).unwrap();
        assert!(
            lab.checkpoints(session_id).is_empty(),
            "a pause while a turn runs is not quiescent"
        );
        backend.released.notify_one();
    };
    let (outcome, ()) = tokio::join!(turn, mid_turn);
    let outcome = outcome.unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Waiting);
    assert!(outcome.paused);

    let written = lab.checkpoints(session_id);
    assert_eq!(written.len(), 1, "the turn's stop at the pause wrote one");
    let events = lab.events(session_id);
    assert_cut_is_the_last_event(&written[0], &events);
    let waited = events
        .iter()
        .find(|e| e.event_type.as_str() == "turn.waiting")
        .expect("the turn waited");
    assert!(waited.global_seq <= written[0].at_cursor.global_seq);
}

// The store keeps a task's current state only, so a checkpoint keeps its task's
// state as it was at the cut, which a later turn's change to the task does not
// reach.
#[tokio::test]
async fn a_checkpoint_keeps_its_cuts_task_state_after_the_task_moves_on() {
    let lab = Lab::new();
    let first = lab.host(&[text("started")]);
    let session_id = first.create_session("keep a list").await.unwrap();
    first
        .prompt(session_id, "start", Cancellation::new())
        .await
        .unwrap();
    let at_cut = lab.state(session_id);
    let checkpoint = lab.checkpoints(session_id).remove(0);

    let update = call(
        "task.update",
        serde_json::json!({
            "task_id": lab.task(session_id).to_string(),
            "expected_task_state_version": at_cut.version,
            "completed": ["wrote the list"]
        }),
    );
    let second = lab.host(&[update, text("updated")]);
    second
        .prompt(session_id, "update it", Cancellation::new())
        .await
        .unwrap();
    let now = lab.state(session_id);
    assert!(now.version > at_cut.version, "the task moved on");
    assert_eq!(now.completed, vec!["wrote the list".to_owned()]);

    let held = lab.held_state(&checkpoint);
    assert_eq!(held, at_cut, "the checkpoint keeps the state of its cut");
    assert_ne!(held, now);
    let latest = lab.checkpoints(session_id).pop().unwrap();
    assert_eq!(lab.held_state(&latest), now, "and the next keeps the next");
}

/// Drive `lab` to a turn waiting on its approval, one completed turn and
/// so one checkpoint before it, and answer the approval.
async fn answered_wait(lab: &Lab) -> (InProcessSessionRuntime, SessionId) {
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
    lab.allow(session_id);
    (host, session_id)
}

/// What a session recorded, as comparable across two stores: each event's
/// type, attachment and payload, in order.
fn ledger(lab: &Lab, session_id: SessionId) -> Vec<serde_json::Value> {
    lab.events(session_id)
        .iter()
        .map(|e| {
            serde_json::json!({
                "id": e.id,
                "type": e.event_type.as_str(),
                "turn": e.turn_id,
                "task": e.task_id,
                "caused_by": e.causation_id,
                "payload": serde_json::to_value(&e.payload).unwrap(),
            })
        })
        .collect()
}

// Resuming a waiting turn from the latest checkpoint before it began gives what
// resuming it from the whole ledger gives. Two stores are driven alike; in the
// second, that checkpoint's task state is purged, so its resumption passes it by and
// reads every event of the session. The turns resume to the same outcome, and the two
// record the same ledger, the same task state, and the same context for the resumed
// turn's model. That each read is the one said is observed by
// `a_resumption_reads_after_its_checkpoint_and_the_whole_ledger_without_a_whole_one`,
// beside the read.
#[tokio::test]
async fn resuming_from_the_latest_checkpoint_rebuilds_what_the_whole_ledger_does() {
    let from_checkpoint = Lab::new();
    let from_ledger = Lab::new();
    let (host_a, session_a) = answered_wait(&from_checkpoint).await;
    let (host_b, session_b) = answered_wait(&from_ledger).await;
    assert_eq!(session_a, session_b, "the stores are alike");
    assert_eq!(
        ledger(&from_checkpoint, session_a),
        ledger(&from_ledger, session_b),
        "alike up to the resume"
    );

    // The checkpoint the resumption reads after: the first turn's, the
    // latest at or before the waiting turn's trigger.
    let before = from_ledger.checkpoints(session_b).remove(0);
    from_ledger
        .artifacts
        .purge_content(before.task_state_artifact.unwrap())
        .unwrap();
    assert!(
        checkpoint_task_state(from_ledger.artifacts.as_ref(), &before).is_err(),
        "damaged, so passed by for the whole ledger"
    );
    let kept = from_checkpoint.checkpoints(session_a).remove(0);
    assert!(
        checkpoint_task_state(from_checkpoint.artifacts.as_ref(), &kept).is_ok(),
        "whole, so read after"
    );
    // That the first store's resumption reads only what follows this cut,
    // and the second's every event, is observed at the read itself, by the
    // unit test beside it (`session::checkpoints`): what each rebuilds is
    // the same, and the two stores cannot show which read was made.

    let resumed_a = host_a.resume(session_a, Cancellation::new()).await.unwrap();
    let resumed_b = host_b.resume(session_b, Cancellation::new()).await.unwrap();
    assert_eq!(resumed_a.status, TurnStatus::Completed, "{resumed_a:?}");
    assert_eq!(
        resumed_a.assistant_message.as_deref(),
        Some("it returns 42")
    );
    assert_eq!(resumed_a, resumed_b, "the same outcome");

    // The task state.
    assert_eq!(
        from_checkpoint.state(session_a),
        from_ledger.state(session_b)
    );
    // The context the resumed turn's model was given.
    let manifest = |lab: &Lab, session_id: SessionId| {
        let manifest =
            inference::latest_manifest_for_session(&lab.db.reader().unwrap(), session_id)
                .unwrap()
                .expect("the resumed turn compiled a context");
        assert_eq!(manifest.turn_id, Some(resumed_a.turn_id));
        serde_json::to_value(&manifest.selected_fragments).unwrap()
    };
    assert_eq!(
        manifest(&from_checkpoint, session_a),
        manifest(&from_ledger, session_b)
    );
    // And everything the resumption recorded, its checkpoint included.
    assert_eq!(
        ledger(&from_checkpoint, session_a),
        ledger(&from_ledger, session_b)
    );
    assert_eq!(
        from_checkpoint.checkpoints(session_a).len(),
        3,
        "the resumed turn's end wrote one"
    );
}

/// Record a kernel of `session_id`'s root and a save of its namespace,
/// as a session's kernel records them, and end it. Returns the save's
/// artifact.
fn record_a_kernel_save(lab: &Lab, session_id: SessionId) -> oath_core::ids::ArtifactId {
    use oath_core::kernel::{KernelEndReason, KernelSnapshot, KernelStatus, PythonKernel};
    use oath_core::process::{CommandLine, Process, ProcessLifecycleClass, ProcessStatus};
    use oath_core::sandbox::{
        NetworkPolicy, ResourceLimits, Sandbox, SandboxBackendKind, SandboxSpec, SandboxStatus,
    };
    let ids: &Arc<dyn IdSource> = lab.writer.ids();
    let task_id = lab.task(session_id);
    let agent_id = lab.root(session_id);
    let workspace_id =
        oath_store::repository::agent::get_agent(&lab.db.reader().unwrap(), agent_id)
            .unwrap()
            .unwrap()
            .workspace_id
            .unwrap();
    let commit = |payload: DomainEvent, mutations: Vec<StateMutation>| {
        lab.writer
            .commit(
                NewEvent::builder(StreamRef::session(session_id), lab.clock.now(), payload)
                    .session(session_id)
                    .build(),
                mutations,
            )
            .unwrap()
    };
    let sandbox = Sandbox {
        id: ids.next(),
        backend: SandboxBackendKind::Bubblewrap,
        workspace_id: Some(workspace_id),
        task_id: Some(task_id),
        spec_digest: ContentDigest::new(DigestAlgorithm::Blake3, vec![3; 32]).unwrap(),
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
            environment: Vec::new(),
            syscall_filter: None,
            browser: None,
        },
        status: SandboxStatus::Active,
        created_at: lab.clock.now(),
        ended_at: None,
        plugin_instance_id: None,
    };
    let process = Process {
        by_person: false,
        applied_syscall_filter: None,
        limit_reached: None,
        id: ids.next(),
        owner_agent_id: Some(agent_id),
        task_id: Some(task_id),
        workspace_id: Some(workspace_id),
        plugin_instance_id: None,
        sandbox_id: sandbox.id,
        operation_id: None,
        command: CommandLine {
            program: "/opt/oath/python/bin/python3".into(),
            args: vec!["-m".into(), "oath_kernel".into()],
        },
        lifecycle_class: ProcessLifecycleClass::Attached,
        supervisor_backend: None,
        supervisor_identity: None,
        status: ProcessStatus::Running,
        started_at: lab.clock.now(),
        ended_at: None,
        stdout_artifact_id: None,
        stderr_artifact_id: None,
        exit_code: None,
    };
    commit(
        DomainEvent::ProcessStarted(oath_core::event::ProcessStarted {
            applied_syscall_filter: None,
            process_id: process.id,
            sandbox_id: sandbox.id,
            backend: sandbox.backend,
            spec_digest: sandbox.spec_digest.clone(),
            command: process.command.clone(),
            lifecycle_class: process.lifecycle_class,
            operation_id: None,
        }),
        vec![
            StateMutation::InsertSandbox(Box::new(sandbox)),
            StateMutation::InsertProcess(Box::new(process.clone())),
        ],
    );
    let kernel = PythonKernel {
        id: ids.next(),
        session_id,
        agent_id,
        workspace_id,
        process_id: process.id,
        runtime_id: "blake3:runtime".into(),
        runtime_version: "3.13.7".into(),
        package_fingerprint: "blake3:packages".into(),
        protocol_version: "1.0".into(),
        restored_from_snapshot_id: None,
        status: KernelStatus::Running,
        started_at: lab.clock.now(),
        ended_at: None,
        end_reason: None,
    };
    commit(
        DomainEvent::KernelStarted(oath_core::event::KernelStarted::from(&kernel)),
        vec![StateMutation::InsertKernel(Box::new(kernel.clone()))],
    );
    let save = KernelSnapshot {
        id: ids.next(),
        kernel_id: kernel.id,
        session_id,
        artifact_id: lab
            .artifacts
            .put(
                br#"{"format":"oath.kernel.snapshot/1","variables":{}}"#,
                PutRequest::new(ArtifactKind::Blob, "application/json"),
            )
            .unwrap()
            .id,
        variables: Vec::new(),
        skipped: Vec::new(),
        runtime_version: kernel.runtime_version.clone(),
        package_fingerprint: kernel.package_fingerprint.clone(),
        created_at: lab.clock.now(),
    };
    commit(
        DomainEvent::KernelSnapshotCreated(oath_core::event::KernelSnapshotCreated::from(&save)),
        vec![StateMutation::InsertKernelSnapshot(Box::new(save.clone()))],
    );
    commit(
        DomainEvent::KernelEnded(oath_core::event::KernelEnded::new(
            kernel.id,
            KernelEndReason::Shutdown,
        )),
        vec![StateMutation::EndKernel {
            kernel_id: kernel.id,
            reason: KernelEndReason::Shutdown,
        }],
    );
    save.artifact_id
}

// A checkpoint names its kernel's latest save at or before its cut, which is
// the save a kernel starting at the cut is restored from; a save after the cut
// is newer, and wins.
#[tokio::test]
async fn a_checkpoint_names_the_kernels_save_at_its_cut_and_a_later_save_wins() {
    let lab = Lab::new();
    let host = lab.host(&[text("one"), text("two"), text("three")]);
    let session_id = host.create_session("compute").await.unwrap();
    host.prompt(session_id, "one", Cancellation::new())
        .await
        .unwrap();
    let first = record_a_kernel_save(&lab, session_id);
    host.prompt(session_id, "two", Cancellation::new())
        .await
        .unwrap();
    let at_cut = lab.checkpoints(session_id).pop().unwrap();
    assert_eq!(at_cut.kernel_snapshot_artifact, Some(first));
    let latest = |lab: &Lab| {
        kernel::latest_snapshot_for_session(&lab.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .artifact_id
    };
    assert_eq!(latest(&lab), first, "a kernel starting now starts from it");

    let second = record_a_kernel_save(&lab, session_id);
    assert_eq!(latest(&lab), second, "the later save wins");
    assert_eq!(
        lab.checkpoints(session_id)
            .pop()
            .unwrap()
            .kernel_snapshot_artifact,
        Some(first),
        "and the checkpoint is not rewritten"
    );
    host.prompt(session_id, "three", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        lab.checkpoints(session_id)
            .pop()
            .unwrap()
            .kernel_snapshot_artifact,
        Some(second),
        "the next checkpoint names it"
    );
}

// A checkpoint that cannot be written fails nothing. A host whose artifact
// store refuses the task state ends its turn as it would, writes no checkpoint,
// and a resume without one reads the ledger.
#[tokio::test]
async fn a_checkpoint_that_cannot_be_written_does_not_fail_the_turn() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let refusing: Arc<dyn ArtifactStore> = Arc::new(RefusesDurableJson {
        inner: Arc::clone(&lab.artifacts),
    });
    let host = lab.host_over(&[text("hello"), read(), text("it returns 42")], refusing);
    let session_id = host.create_session("read the answer").await.unwrap();
    let said = host
        .prompt(session_id, "say hello", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(said.status, TurnStatus::Completed);
    let waiting = host
        .prompt(session_id, "what does lib.rs return?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waiting.outcome, LoopOutcome::Waiting);
    assert!(lab.checkpoints(session_id).is_empty(), "none was written");
    assert!(
        !lab.events(session_id)
            .iter()
            .any(|e| e.event_type.as_str() == "runtime.checkpoint.created")
    );

    lab.allow(session_id);
    let resumed = host.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.status, TurnStatus::Completed);
    assert_eq!(resumed.assistant_message.as_deref(), Some("it returns 42"));
}
