//! Pausing, resuming, archiving and unarchiving a session.
//!
//! Through real sessions driven by the scripted model, counting what the
//! model was asked. A pause lands mid-turn through a sandbox backend that
//! holds the tool in flight until the test has paused the session, so the
//! order of a pause and a running tool is fixed rather than raced: the tool
//! finishes, and the turn then waits on the pause instead of starting its
//! next model call. The pause outlives its host, no host resumes it, and
//! only the person's resume continues the turn. An archive ends what the
//! session holds and hides it from the listing, and an unarchive restores
//! what it was.

use std::sync::Arc;

use oath_core::capability::{
    ApprovalResolution, ApprovalStatus, GrantConstraints, GrantSubject, PolicyEffect, PolicyLayer,
    PolicyMatcher, PolicyRule, PolicyScope, ResourceMatch,
};
use oath_core::event::{DomainEvent, EventEnvelope, NewEvent, PolicyRuleCreated, StreamRef};
use oath_core::ids::{AgentId, PrincipalId, SeededIds, SessionId, TaskId};
use oath_core::operation::OperationStatus;
use oath_core::session::{
    LoopOutcome, PersonQuestion, PersonQuestionStatus, SessionStatus, TurnStatus,
};
use oath_core::time::{Clock as _, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_execution::sandbox::{
    HostBindings, PreparedSandbox, ProcessSignal, SandboxBackend, SandboxRefusal,
};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, RuntimeError,
    SessionRuntime, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{
    agent, approval, catalog, grant, operation, person_question, session,
};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

const SEED: u64 = 16;

/// A sandbox backend that holds every launch at `prepare` until it is let
/// go, then refuses it: a tool that is in flight for exactly as long as a
/// test needs, and then finishes, failed, as a tool may.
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
            .unwrap(),
        );
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    /// A host over this lab's store, driven by `turns`. A second one is
    /// what a restarted host builds.
    fn host(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns, "structured_output": true })
                    .to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_state_dir(self.dir.path().join("state"));
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    /// As [`Lab::host`], launching through `backend`.
    fn host_launching(
        &self,
        turns: &[serde_json::Value],
        backend: Arc<HeldBackend>,
    ) -> InProcessSessionRuntime {
        self.host(turns).with_sandbox_backend(backend)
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

    fn count(&self, session_id: SessionId, event_type: &str) -> usize {
        self.events(session_id)
            .iter()
            .filter(|e| e.event_type.as_str() == event_type)
            .count()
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

    /// The first approval the session's task raised.
    fn question(&self, task_id: TaskId) -> oath_core::capability::ApprovalRequest {
        approval::list_for_task(&self.db.reader().unwrap(), task_id)
            .unwrap()
            .into_iter()
            .next()
            .expect("an approval was raised")
    }

    /// Whether the last `turn.waiting` of `turn` named the pause.
    fn waited_on_pause(&self, session_id: SessionId, turn: oath_core::ids::TurnId) -> bool {
        self.events(session_id)
            .iter()
            .rev()
            .find_map(|e| match &e.payload {
                DomainEvent::TurnWaiting(w) if w.turn_id == turn => Some(w.paused),
                _ => None,
            })
            .expect("the turn waited")
    }

    /// A question the session's root put to its person, recorded as its
    /// asking records it, pending.
    fn ask_the_person(&self, session_id: SessionId) -> PersonQuestion {
        let question = PersonQuestion {
            id: self.writer.ids().next(),
            session_id,
            task_id: self.task(session_id),
            agent_id: self.root(session_id),
            question: "Which branch should I base this on?".to_owned(),
            choices: vec!["main".to_owned()],
            status: PersonQuestionStatus::Pending,
            answer: None,
            answered_by: None,
            asked_at: self.clock.now(),
            answered_at: None,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(session_id),
                    self.clock.now(),
                    DomainEvent::PersonQuestionAsked(oath_core::event::PersonQuestionAsked {
                        question_id: question.id,
                        task_id: question.task_id,
                        agent_id: question.agent_id,
                        question: question.question.clone(),
                        choices: question.choices.clone(),
                        place: None,
                    }),
                )
                .session(session_id)
                .build(),
                vec![StateMutation::InsertPersonQuestion(Box::new(
                    question.clone(),
                ))],
            )
            .unwrap();
        question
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

fn exec() -> serde_json::Value {
    call(
        "exec",
        serde_json::json!({ "argv": ["sh", "-c", "true"], "timeout_ms": 10000 }),
    )
}

fn read() -> serde_json::Value {
    call("inspect.file", serde_json::json!({ "path": "src/lib.rs" }))
}

/// A session whose turn ran a tool and was paused while the tool was in
/// flight: the tool finished, and the turn then waited on the pause.
async fn paused_mid_turn(
    lab: &Lab,
    host: &InProcessSessionRuntime,
    backend: &HeldBackend,
) -> (SessionId, oath_runtime::TurnOutcome) {
    let session_id = host.create_session("run the checks").await.unwrap();
    let person = lab.person(session_id);
    let turn = host.prompt(session_id, "run them", Cancellation::new());
    let pause = async {
        // The tool is in flight: its launch is held until the session is
        // paused.
        backend.entered.notified().await;
        host.pause(person, session_id).unwrap();
        backend.released.notify_one();
    };
    let (outcome, ()) = tokio::join!(turn, pause);
    (session_id, outcome.unwrap())
}

// A pause lets the tool in flight finish, and the turn then waits on the pause
// where it would have started its next model call; while paused, no model call
// starts and no prompt is taken.
#[tokio::test]
async fn a_pause_lets_the_tool_in_flight_finish_and_starts_no_model_call() {
    let lab = Lab::new();
    let backend = Arc::new(HeldBackend::default());
    let host = lab.host_launching(&[exec(), text("checked")], Arc::clone(&backend));
    let (session_id, outcome) = paused_mid_turn(&lab, &host, &backend).await;

    assert_eq!(outcome.outcome, LoopOutcome::Waiting);
    assert_eq!(outcome.status, TurnStatus::Waiting);
    assert!(outcome.paused, "it waits on the pause");
    assert_eq!(outcome.model_calls, 1, "no model call after the pause");
    assert!(lab.waited_on_pause(session_id, outcome.turn_id));
    assert_eq!(lab.record(session_id).status, SessionStatus::Paused);
    // The tool finished: its operation has an outcome, and it is recorded.
    let operation_id = lab
        .events(session_id)
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "exec" => Some(r.operation_id),
            _ => None,
        })
        .expect("the tool was called");
    let finished = operation::get(&lab.db.reader().unwrap(), operation_id)
        .unwrap()
        .unwrap()
        .status;
    assert_eq!(finished, OperationStatus::Failed, "it ran to its end");

    // Paused, nothing starts: neither a prompt nor a host's own resume.
    let refused = host
        .prompt(session_id, "anything else?", Cancellation::new())
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, RuntimeError::Refused(why) if why.contains("paused")),
        "{refused}"
    );
    assert!(matches!(
        host.resume(session_id, Cancellation::new()).await,
        Err(RuntimeError::Refused(_))
    ));
    assert_eq!(lab.count(session_id, "inference.invocation.started"), 1);
    assert_eq!(lab.count(session_id, "session.paused"), 1);
}

// The pause is durable. A host started over the same store resumes nothing of
// it by itself; the person's resume writes `session.resumed` and continues the
// same turn to its end.
#[tokio::test]
async fn a_pause_survives_a_restart_and_the_persons_resume_continues_the_turn() {
    let lab = Lab::new();
    let backend = Arc::new(HeldBackend::default());
    let first = lab.host_launching(&[exec(), text("unused")], Arc::clone(&backend));
    let (session_id, paused) = paused_mid_turn(&lab, &first, &backend).await;
    first.shutdown().await;
    drop(first);

    let restarted = lab.host(&[text("checked")]);
    assert_eq!(lab.record(session_id).status, SessionStatus::Paused);
    assert!(
        !restarted
            .resumable_sessions()
            .unwrap()
            .contains(&session_id),
        "a host resumes no paused session"
    );
    assert!(
        !restarted
            .continuable_sessions()
            .unwrap()
            .contains(&session_id)
    );

    let person = lab.person(session_id);
    let resumed = restarted
        .resume_as(person, session_id, Cancellation::new())
        .await
        .unwrap()
        .expect("the waiting turn went on");
    assert_eq!(resumed.turn_id, paused.turn_id, "the same turn, resumed");
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert!(!resumed.paused);
    assert_eq!(resumed.assistant_message.as_deref(), Some("checked"));
    assert_eq!(
        resumed.model_calls, 2,
        "the resumed turn counts what it spent"
    );
    assert_eq!(lab.record(session_id).status, SessionStatus::Active);
    assert_eq!(lab.count(session_id, "session.resumed"), 1);
    assert_eq!(lab.count(session_id, "turn.resumed"), 1);
    // The turn was resumed by the person's resume.
    let events = lab.events(session_id);
    let resumed_event = events
        .iter()
        .find(|e| matches!(e.payload, DomainEvent::SessionResumed(_)))
        .unwrap();
    assert_eq!(resumed_event.principal_id, Some(person));
    let turn_resumed = events
        .iter()
        .find(|e| matches!(e.payload, DomainEvent::TurnResumed(_)))
        .unwrap();
    assert_eq!(turn_resumed.causation_id, Some(resumed_event.id));
}

// Approvals may be answered while a session is paused. The answer is recorded,
// but the turn that waited on it goes on only once the person resumes the
// session: the host resumes nothing of a paused session, as it would after an
// answer.
#[tokio::test]
async fn an_approval_answered_while_paused_is_recorded_and_waits_for_the_resume() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let host = lab.host(&[read(), text("it returns 42")]);
    let session_id = host.create_session("read the answer").await.unwrap();
    let waited = host
        .prompt(session_id, "what does lib.rs return?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);
    assert!(!waited.paused, "it waits on its approval");

    let person = lab.person(session_id);
    host.pause(person, session_id).unwrap();
    let question = lab.question(lab.task(session_id));
    lab.desk()
        .resolve(question.id, ApprovalResolution::AllowedOnce, person)
        .unwrap();
    assert_eq!(
        lab.question(lab.task(session_id)).status,
        ApprovalStatus::Resolved,
        "the answer is recorded"
    );
    assert!(
        host.resumable_sessions().unwrap().is_empty(),
        "an answer does not resume a paused session"
    );
    assert!(matches!(
        host.resume(session_id, Cancellation::new()).await,
        Err(RuntimeError::Refused(_))
    ));
    let operation_id = question.operation_id.unwrap();
    assert_eq!(
        operation::get(&lab.db.reader().unwrap(), operation_id)
            .unwrap()
            .unwrap()
            .status,
        OperationStatus::Requested,
        "the answered call has not run"
    );
    assert_eq!(lab.count(session_id, "inference.invocation.started"), 1);

    let resumed = host
        .resume_as(person, session_id, Cancellation::new())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resumed.turn_id, waited.turn_id);
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(resumed.assistant_message.as_deref(), Some("it returns 42"));
    assert_eq!(
        operation::get(&lab.db.reader().unwrap(), operation_id)
            .unwrap()
            .unwrap()
            .status,
        OperationStatus::Completed
    );
}

// A session is paused only while `ACTIVE`, and only by its own person; a resume
// of a session that is not paused changes nothing of its status.
#[tokio::test]
async fn only_an_active_session_is_paused_and_only_by_its_person() {
    let lab = Lab::new();
    let host = lab.host(&[text("done")]);
    let session_id = host.create_session("a short task").await.unwrap();
    let person = lab.person(session_id);

    assert!(matches!(
        host.pause(PrincipalId::generate(), session_id),
        Err(RuntimeError::Refused(_))
    ));
    host.pause(person, session_id).unwrap();
    let twice = host.pause(person, session_id).unwrap_err();
    assert!(
        matches!(&twice, RuntimeError::Refused(why) if why.contains("PAUSED")),
        "{twice}"
    );
    assert_eq!(lab.count(session_id, "session.paused"), 1);

    // Resumed with nothing waiting: the resume is the whole act.
    assert!(
        host.resume_as(person, session_id, Cancellation::new())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(lab.record(session_id).status, SessionStatus::Active);
    assert!(!host.resume_paused(person, session_id).unwrap());
    assert_eq!(lab.count(session_id, "session.resumed"), 1);

    host.prompt(session_id, "do it", Cancellation::new())
        .await
        .unwrap();
    host.close_session(person, session_id, &Cancellation::new())
        .await
        .unwrap();
    assert!(matches!(
        host.pause(person, session_id),
        Err(RuntimeError::Refused(_))
    ));
    assert_eq!(lab.record(session_id).status, SessionStatus::Completed);
}

// Time paused counts as waiting, not as working time. A task's wall time is the
// time its turns ran, and a pause parks the turn, so an hour paused is none of
// it; the session's pause and resume events say how long it was paused.
#[tokio::test]
async fn time_paused_is_left_out_of_wall_time() {
    let lab = Lab::new();
    let backend = Arc::new(HeldBackend::default());
    let host = lab.host_launching(&[exec(), text("checked")], Arc::clone(&backend));
    let (session_id, paused) = paused_mid_turn(&lab, &host, &backend).await;
    let paused_at = lab.clock.now();

    let hour = std::time::Duration::from_secs(3600);
    lab.clock.advance(hour);
    let person = lab.person(session_id);
    host.resume_as(person, session_id, Cancellation::new())
        .await
        .unwrap()
        .unwrap();

    let spans = session::paused_spans(&lab.db.reader().unwrap(), session_id).unwrap();
    assert_eq!(spans.len(), 1);
    assert!(spans[0].1.is_some(), "resumed");
    let paused_ms = oath_core::session::paused_ms(&spans, paused_at, lab.clock.now());
    assert!(
        paused_ms >= 3_600_000,
        "the hour is paused time: {paused_ms}"
    );
    let events = lab.events(session_id);
    let ran = oath_runtime::agents::running_ms(
        events.iter().filter(|e| e.turn_id == Some(paused.turn_id)),
        lab.clock.now(),
    );
    assert!(
        ran < 60_000,
        "the paused hour is not its working time: {ran}"
    );
}

// An archive is refused while a turn of the session waits, as a close is, and
// changes nothing.
#[tokio::test]
async fn an_archive_is_refused_while_a_turn_waits() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let host = lab.host(&[read(), text("unused")]);
    let session_id = host.create_session("read the answer").await.unwrap();
    let waited = host
        .prompt(session_id, "read it", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);

    let refused = host
        .archive(lab.person(session_id), session_id, Cancellation::new())
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, RuntimeError::Refused(why) if why.contains("waiting")),
        "{refused}"
    );
    assert_eq!(lab.record(session_id).status, SessionStatus::Active);
    assert_eq!(lab.count(session_id, "session.archived"), 0);
}

// Archiving an active session records what it was, ends what it holds as a
// close does (its route leases, its session's grants, the questions it put to
// its person) and consolidates it, since it was never closed; its root agent is
// not ended. Unarchived, it is active again, nothing restarted, and it takes a
// turn, its grants made anew.
#[tokio::test]
async fn an_archive_ends_what_the_session_holds_and_an_unarchive_restores_it() {
    let lab = Lab::new();
    let host = lab.host(&[read(), text("read it"), text("again")]);
    let session_id = host.create_session("read the answer").await.unwrap();
    let person = lab.person(session_id);
    host.prompt(session_id, "read lib.rs", Cancellation::new())
        .await
        .unwrap();
    let open_leases = || {
        catalog::open_leases(&lab.db.reader().unwrap())
            .unwrap()
            .into_iter()
            .filter(|lease| lease.session_id == session_id)
            .count()
    };
    let root = lab.root(session_id);
    let live_grants = || {
        grant::list_active_for_subject(&lab.db.reader().unwrap(), GrantSubject::Agent(root))
            .unwrap()
            .len()
    };
    assert!(open_leases() > 0, "the turn's task holds its route");
    assert!(live_grants() > 0, "the root works under its grants");
    let question = lab.ask_the_person(session_id);

    let archived = host
        .archive(person, session_id, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(archived.archived_from, SessionStatus::Active);
    let record = lab.record(session_id);
    assert_eq!(record.status, SessionStatus::Archived);
    assert_eq!(record.archived_from, Some(SessionStatus::Active));
    assert_eq!(open_leases(), 0, "no route is held past the archive");
    assert_eq!(live_grants(), 0, "the session's grants ended with it");
    assert_eq!(
        person_question::get(&lab.db.reader().unwrap(), question.id)
            .unwrap()
            .unwrap()
            .status,
        PersonQuestionStatus::Withdrawn
    );
    assert_eq!(lab.count(session_id, "session.question.withdrawn"), 1);
    assert_eq!(lab.count(session_id, "session.closed"), 0);
    assert_eq!(
        lab.count(session_id, "memory.consolidation.completed"),
        1,
        "an archive of a session never closed consolidates it"
    );
    assert!(
        !agent::get_agent(&lab.db.reader().unwrap(), root)
            .unwrap()
            .unwrap()
            .status
            .is_terminal(),
        "its root may work again once it is unarchived"
    );
    // Archived, it is scheduled no more.
    assert!(matches!(
        host.prompt(session_id, "again", Cancellation::new()).await,
        Err(RuntimeError::Refused(why)) if why.contains("archived")
    ));
    assert!(matches!(
        host.pause(person, session_id),
        Err(RuntimeError::Refused(_))
    ));

    assert_eq!(
        host.unarchive(person, session_id).unwrap(),
        SessionStatus::Active
    );
    let record = lab.record(session_id);
    assert_eq!(record.status, SessionStatus::Active);
    assert_eq!(record.archived_from, None);
    assert_eq!(lab.count(session_id, "session.unarchived"), 1);
    let again = host
        .prompt(session_id, "say it again", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(again.outcome, LoopOutcome::TurnComplete);
    assert!(live_grants() > 0, "its grants are made anew");
}

// A closed session archived keeps `COMPLETED` as what it was archived from, is
// not consolidated again, and is restored to it.
#[tokio::test]
async fn a_closed_session_unarchives_to_completed_without_a_second_consolidation() {
    let lab = Lab::new();
    let host = lab.host(&[text("done")]);
    let session_id = host.create_session("a short task").await.unwrap();
    let person = lab.person(session_id);
    host.prompt(session_id, "do it", Cancellation::new())
        .await
        .unwrap();
    host.close_session(person, session_id, &Cancellation::new())
        .await
        .unwrap();
    let consolidated = lab.count(session_id, "memory.consolidation.completed");
    assert_eq!(consolidated, 1, "its close consolidated it");

    let archived = host
        .archive(person, session_id, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(archived.archived_from, SessionStatus::Completed);
    assert!(
        archived.consolidation.is_none(),
        "its close consolidated it"
    );
    assert_eq!(
        lab.count(session_id, "memory.consolidation.completed"),
        consolidated
    );
    assert!(matches!(
        host.archive(person, session_id, Cancellation::new()).await,
        Err(RuntimeError::Refused(why)) if why.contains("archived already")
    ));

    assert!(matches!(
        host.unarchive(PrincipalId::generate(), session_id),
        Err(RuntimeError::Refused(_))
    ));
    assert_eq!(
        host.unarchive(person, session_id).unwrap(),
        SessionStatus::Completed
    );
    assert_eq!(lab.record(session_id).status, SessionStatus::Completed);
    assert!(matches!(
        host.unarchive(person, session_id),
        Err(RuntimeError::Refused(_))
    ));
}

// An archived session is hidden from a person's listing unless they ask for
// archived ones, and it stays inspectable: its records and its history read as
// before.
#[tokio::test]
async fn an_archived_session_is_hidden_from_the_listing_and_stays_inspectable() {
    let lab = Lab::new();
    let host = lab.host(&[text("done")]);
    let kept = host.create_session("stays listed").await.unwrap();
    let archived = host.create_session("is archived").await.unwrap();
    host.prompt(archived, "do it", Cancellation::new())
        .await
        .unwrap();
    let history_before = lab.events(archived).len();
    host.archive(lab.person(archived), archived, Cancellation::new())
        .await
        .unwrap();

    let listed = |include: bool| -> Vec<SessionId> {
        session::list_where(&lab.db.reader().unwrap(), None, None, false, include, 50)
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect()
    };
    assert_eq!(listed(false), vec![kept]);
    assert_eq!(listed(true).len(), 2);
    assert!(listed(true).contains(&archived));
    let open = session::list_where(&lab.db.reader().unwrap(), None, None, true, true, 50)
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect::<Vec<_>>();
    assert_eq!(open, vec![kept], "an archived session takes no turn");

    let snapshot = host.snapshot(archived).await.unwrap();
    assert_eq!(snapshot.session.status, SessionStatus::Archived);
    assert!(snapshot.task.is_some() && snapshot.state.is_some());
    assert!(
        lab.events(archived).len() > history_before,
        "its history is kept, and the archive added to it"
    );
}

// A paused session's children wait with it. A child's wait that is over, its
// question answered, goes on only once the person resumes the session, and then
// the child and its parent both go on to the end.
#[tokio::test]
async fn a_paused_sessions_child_goes_on_only_once_the_session_is_resumed() {
    let turns = |child_task: TaskId| {
        vec![
            call(
                "agents.delegate",
                serde_json::json!({ "profile": "explorer",
                                    "objective": "find where answer is defined",
                                    "budget": { "max_calls": 6 } }),
            ),
            call("agents.join", serde_json::json!({})),
            read(),
            serde_json::json!({
                "kind": "RESPOND", "finish_reason": "TOOL_CALL",
                "items": [
                    { "kind": "STRUCTURED_OUTPUT",
                      "value": { "summary": "answer is in src/lib.rs",
                                 "findings": [], "unresolved": [] } },
                    { "kind": "TOOL_CALL", "call_id": "1", "name": "task.update",
                      "arguments": serde_json::json!({
                          "task_id": child_task.to_string(),
                          "expected_task_state_version": 2,
                          "status": "COMPLETED" }).to_string() }
                ]
            }),
            text("done"),
            text("answer is in src/lib.rs"),
        ]
    };
    // A first run finds the child's task, which seeded identities make the
    // same in the second.
    let child_task = {
        let probe = Lab::new();
        probe.require_approval_to_read();
        let placeholder: TaskId = "task_00000000-0000-7000-8000-000000000000".parse().unwrap();
        let host = probe.host(&turns(placeholder));
        let session_id = host.create_session("understand answer").await.unwrap();
        let _ = host
            .prompt(session_id, "find answer", Cancellation::new())
            .await;
        agent::list_children(&probe.db.reader().unwrap(), probe.root(session_id)).unwrap()[0]
            .task_id
    };

    let lab = Lab::new();
    lab.require_approval_to_read();
    let host = lab.host(&turns(child_task));
    let session_id = host.create_session("understand answer").await.unwrap();
    let waited = host
        .prompt(session_id, "find answer", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{waited:?}");
    let child =
        agent::list_children(&lab.db.reader().unwrap(), lab.root(session_id)).unwrap()[0].clone();
    let person = lab.person(session_id);

    host.pause(person, session_id).unwrap();
    let question = lab.question(child.task_id);
    lab.desk()
        .resolve(question.id, ApprovalResolution::AllowedOnce, person)
        .unwrap();
    let invocations = lab.count(session_id, "inference.invocation.started");
    assert!(host.resumable_sessions().unwrap().is_empty());
    assert!(matches!(
        host.resume(session_id, Cancellation::new()).await,
        Err(RuntimeError::Refused(_))
    ));
    assert_eq!(
        lab.count(session_id, "inference.invocation.started"),
        invocations,
        "neither the child nor its parent called a model while paused"
    );

    let resumed = host
        .resume_as(person, session_id, Cancellation::new())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        resumed.assistant_message.as_deref(),
        Some("answer is in src/lib.rs")
    );
    assert!(
        agent::get_agent(&lab.db.reader().unwrap(), child.id)
            .unwrap()
            .unwrap()
            .status
            .is_terminal(),
        "the child went on to its end"
    );
}
