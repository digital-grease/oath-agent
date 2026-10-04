//! A call that needs an approval waits, and the turn resumes it.
//!
//! Roadmap criterion: "a call that needs approval waits without holding a model
//! slot, and runs once approved, without the model asking again". A user rule
//! requires approval to read a file; the scripted model asks once. The tests
//! count what each side spent: one request for the call, and no model call
//! while the turn waited.

use std::sync::Arc;

use oath_core::capability::{
    ApprovalResolution, ApprovalStatus, GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher,
    PolicyRule, PolicyScope, ResourceMatch,
};
use oath_core::event::{DomainEvent, NewEvent, PolicyRuleCreated, StreamRef};
use oath_core::ids::SessionId;
use oath_core::operation::OperationStatus;
use oath_core::principal::LOCAL_USER;
use oath_core::session::{LoopOutcome, TurnStatus};
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, RuntimeError,
    SessionRuntime, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{approval, operation, session};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

struct Lab {
    dir: tempfile::TempDir,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(
            workspace.join("src/lib.rs"),
            "pub fn answer() -> u8 { 42 }\n",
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
        let lab = Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        };
        lab.require_approval_to_read();
        lab
    }

    /// A runtime over this lab's store, driven by `turns`. A second one is
    /// what a restarted host builds.
    fn runtime(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .granting(tool_capabilities())
        .unwrap();
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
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

    fn types(&self, session_id: SessionId) -> Vec<String> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session_id))
            .unwrap()
            .into_iter()
            .map(|e| e.event_type.as_str().to_owned())
            .collect()
    }

    fn count(&self, session_id: SessionId, event_type: &str) -> usize {
        self.types(session_id)
            .iter()
            .filter(|t| *t == event_type)
            .count()
    }

    fn pending(&self, session_id: SessionId) -> oath_core::capability::ApprovalRequest {
        let reader = self.db.reader().unwrap();
        let task = session::get(&reader, session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap();
        approval::list_for_task(&reader, task)
            .unwrap()
            .into_iter()
            .next()
            .expect("an approval was raised")
    }

    fn answer(&self, session_id: SessionId, resolution: ApprovalResolution) {
        let request = self.pending(session_id);
        self.desk()
            .resolve(request.id, resolution, LOCAL_USER)
            .unwrap();
    }

    fn desk(&self) -> ApprovalDesk {
        ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn Clock>,
        )
    }

    /// Every question the session's task raised, oldest first.
    fn questions(&self, session_id: SessionId) -> Vec<oath_core::capability::ApprovalRequest> {
        let reader = self.db.reader().unwrap();
        let task = session::get(&reader, session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap();
        approval::list_for_task(&reader, task).unwrap()
    }

    fn operation(&self, operation_id: oath_core::ids::OperationId) -> OperationStatus {
        operation::get(&self.db.reader().unwrap(), operation_id)
            .unwrap()
            .unwrap()
            .status
    }

    fn task_id(&self, session_id: SessionId) -> oath_core::ids::TaskId {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap()
    }
}

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn read_call() -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                    "arguments": serde_json::json!({ "path": "src/lib.rs" }).to_string() }]
    })
}

/// One response reading two files, each a call that needs an approval.
fn two_reads() -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [
            { "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
              "arguments": serde_json::json!({ "path": "src/lib.rs" }).to_string() },
            { "kind": "TOOL_CALL", "call_id": "2", "name": "inspect.file",
              "arguments": serde_json::json!({ "path": "src/lib.rs" }).to_string() }
        ]
    })
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

#[test]
fn a_held_call_waits_without_a_model_slot_and_runs_once_approved() {
    // Roadmap, the milestone acceptance criterion.
    let lab = Lab::new();
    let runtime = lab.runtime(&[read_call(), text("it returns 42")]);
    let session_id = block_on(runtime.create_session("read the answer")).unwrap();

    let waited =
        block_on(runtime.prompt(session_id, "what does lib.rs return?", Cancellation::new()))
            .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);
    assert_eq!(waited.status, TurnStatus::Waiting);
    assert_eq!(waited.model_calls, 1);
    let held = lab.pending(session_id);
    assert_eq!(held.status, ApprovalStatus::Pending);
    let operation_id = held
        .operation_id
        .expect("the question names the call it holds");
    let op = operation::get(&lab.db.reader().unwrap(), operation_id)
        .unwrap()
        .unwrap();
    assert_eq!(op.status, OperationStatus::Requested, "held, not refused");

    // While it waits, nothing else starts, and it cannot resume unanswered.
    assert!(matches!(
        block_on(runtime.prompt(session_id, "anything else?", Cancellation::new())),
        Err(RuntimeError::Refused(_))
    ));
    assert!(matches!(
        block_on(runtime.resume(session_id, Cancellation::new())),
        Err(RuntimeError::Refused(_))
    ));
    let model_calls_while_waiting = lab.count(session_id, "inference.invocation.started");

    lab.answer(session_id, ApprovalResolution::AllowedOnce);
    let resumed = block_on(runtime.resume(session_id, Cancellation::new())).unwrap();
    assert_eq!(resumed.turn_id, waited.turn_id, "the same turn, resumed");
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(resumed.assistant_message.as_deref(), Some("it returns 42"));
    assert_eq!(
        model_calls_while_waiting, 1,
        "no model call while it waited"
    );
    assert_eq!(
        resumed.model_calls, 2,
        "the resumed turn counts what it spent before"
    );
    assert_eq!(
        lab.count(session_id, "tool.call.requested"),
        1,
        "the model never asked again"
    );
    assert_eq!(lab.count(session_id, "turn.resumed"), 1);
    let op = operation::get(&lab.db.reader().unwrap(), operation_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        op.status,
        OperationStatus::Completed,
        "the held call ran, as itself"
    );
    // Ordinary again: the session takes a new prompt.
    assert!(matches!(
        block_on(runtime.resume(session_id, Cancellation::new())),
        Err(RuntimeError::Refused(_))
    ));
}

#[test]
fn a_denied_call_is_reported_to_the_model_and_the_turn_goes_on() {
    let lab = Lab::new();
    let runtime = lab.runtime(&[read_call(), text("I could not read it")]);
    let session_id = block_on(runtime.create_session("read the answer")).unwrap();
    let waited = block_on(runtime.prompt(session_id, "read lib.rs", Cancellation::new())).unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);

    lab.answer(session_id, ApprovalResolution::Denied);
    let resumed = block_on(runtime.resume(session_id, Cancellation::new())).unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    let operation_id = lab.pending(session_id).operation_id.unwrap();
    let op = operation::get(&lab.db.reader().unwrap(), operation_id)
        .unwrap()
        .unwrap();
    assert_eq!(op.status, OperationStatus::Failed, "refused, not run");

    // What the model was shown is the refusal, recorded as the call's result.
    let refusal = oath_store::SqliteEventStore::from_writer(&lab.writer)
        .read(&EventQuery::for_session(session_id))
        .unwrap()
        .into_iter()
        .find_map(|event| match event.payload {
            DomainEvent::OperationFailed(failed) if failed.operation_id == operation_id => {
                Some(failed.error)
            }
            _ => None,
        })
        .expect("the refusal is the call's recorded result");
    assert!(refusal.contains("denied"), "{refusal}");
}

#[test]
fn a_waiting_turn_resumes_after_the_host_restarts() {
    // The turn's working state is rebuilt from its events, so a host that
    // stopped while it waited resumes it as one that did not would.
    let lab = Lab::new();
    let before = lab.runtime(&[read_call()]);
    let session_id = block_on(before.create_session("read the answer")).unwrap();
    let waited = block_on(before.prompt(session_id, "read lib.rs", Cancellation::new())).unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);
    drop(before);

    lab.answer(session_id, ApprovalResolution::AllowedTask);
    let after = lab.runtime(&[text("42, read after a restart")]);
    let resumed = block_on(after.resume(session_id, Cancellation::new())).unwrap();
    assert_eq!(resumed.turn_id, waited.turn_id);
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(lab.count(session_id, "tool.call.requested"), 1);
}

#[test]
fn a_wait_is_not_an_ending_so_a_turn_completes_once() {
    // (owner, 2026-10-01): a turn that stops to wait writes `turn.waiting`,
    // naming the question, and `turn.completed` is written once, when it ends.
    let lab = Lab::new();
    let runtime = lab.runtime(&[read_call(), text("42")]);
    let session_id = block_on(runtime.create_session("read")).unwrap();
    let waited = block_on(runtime.prompt(session_id, "read lib.rs", Cancellation::new())).unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);
    let held = lab.pending(session_id);
    assert_eq!(
        waited.waiting_on,
        vec![held.id],
        "the outcome names the question"
    );
    assert_eq!(lab.count(session_id, "turn.waiting"), 1);
    assert_eq!(
        lab.count(session_id, "turn.completed"),
        0,
        "it has not ended"
    );

    lab.answer(session_id, ApprovalResolution::AllowedOnce);
    block_on(runtime.resume(session_id, Cancellation::new())).unwrap();
    assert_eq!(lab.count(session_id, "turn.completed"), 1);
}

#[test]
fn a_call_whose_own_answer_was_no_is_refused_even_when_another_answer_allowed() {
    // The denied call ran on its sibling's one-use grant and the allowed one
    // was refused, so each answer landed on the other call.
    let lab = Lab::new();
    let runtime = lab.runtime(&[two_reads(), text("done")]);
    let session_id = block_on(runtime.create_session("read twice")).unwrap();
    let waited =
        block_on(runtime.prompt(session_id, "read it twice", Cancellation::new())).unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);
    let questions = lab.questions(session_id);
    assert_eq!(questions.len(), 2);
    let (denied, allowed) = (&questions[0], &questions[1]);
    lab.desk()
        .resolve(denied.id, ApprovalResolution::Denied, LOCAL_USER)
        .unwrap();
    lab.desk()
        .resolve(allowed.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
        .unwrap();

    let resumed = block_on(runtime.resume(session_id, Cancellation::new())).unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(
        lab.operation(denied.operation_id.unwrap()),
        OperationStatus::Failed,
        "the call the person said no to did not run"
    );
    assert_eq!(
        lab.operation(allowed.operation_id.unwrap()),
        OperationStatus::Completed,
        "the call the person allowed ran, on its own answer"
    );
}

#[test]
fn a_held_call_whose_task_ended_is_refused_rather_than_asked_again() {
    // The model completed its task in the response that held a call; every
    // allow then minted a grant the dead task could not use, and the same
    // question was raised again, round after round.
    let lab = Lab::new();
    let runtime = lab.runtime(&[]);
    let session_id = block_on(runtime.create_session("read and finish")).unwrap();
    let task_id = lab.task_id(session_id);
    let complete_and_read = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [
            { "kind": "TOOL_CALL", "call_id": "1", "name": "task.update",
              "arguments": serde_json::json!({
                  "task_id": task_id.to_string(),
                  "expected_task_state_version": 2,
                  "status": "COMPLETED"
              }).to_string() },
            { "kind": "TOOL_CALL", "call_id": "2", "name": "inspect.file",
              "arguments": serde_json::json!({ "path": "src/lib.rs" }).to_string() }
        ]
    });
    let runtime = lab.runtime(&[complete_and_read, text("finished")]);
    let waited = block_on(runtime.prompt(session_id, "finish", Cancellation::new())).unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);

    lab.answer(session_id, ApprovalResolution::AllowedTask);
    let resumed = block_on(runtime.resume(session_id, Cancellation::new())).unwrap();
    assert_ne!(resumed.outcome, LoopOutcome::Waiting, "not asked again");
    assert_eq!(lab.questions(session_id).len(), 1, "one question, ever");
    assert_eq!(lab.count(session_id, "turn.completed"), 1);
}

#[test]
fn cancelling_a_waiting_session_ends_the_turn_and_withdraws_its_question() {
    // (owner, 2026-10-01), sweep findings R5-5 and R3-3: a cancel reached
    // nothing, and the next answer resumed the cancelled work.
    let lab = Lab::new();
    let runtime = lab.runtime(&[read_call(), text("should never be said")]);
    let session_id = block_on(runtime.create_session("read")).unwrap();
    block_on(runtime.prompt(session_id, "read lib.rs", Cancellation::new())).unwrap();
    let held = lab.pending(session_id);

    let ended = block_on(runtime.cancel_waiting(session_id))
        .unwrap()
        .expect("a turn was waiting");
    assert_eq!(ended.outcome, LoopOutcome::Cancelled);
    assert_eq!(ended.status, TurnStatus::Cancelled);
    let after = lab.pending(session_id);
    assert_eq!(
        after.status,
        ApprovalStatus::Cancelled,
        "withdrawn, not left open"
    );
    assert_eq!(
        lab.operation(held.operation_id.unwrap()),
        OperationStatus::Cancelled
    );
    assert!(
        lab.desk()
            .resolve(held.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
            .is_err(),
        "a withdrawn question cannot be answered"
    );
    assert!(matches!(
        block_on(runtime.resume(session_id, Cancellation::new())),
        Err(RuntimeError::Refused(_))
    ));
    assert_eq!(lab.count(session_id, "turn.completed"), 1);
    let cancelled = oath_store::SqliteEventStore::from_writer(&lab.writer)
        .read(&EventQuery::default())
        .unwrap()
        .into_iter()
        .filter(|e| e.event_type.as_str() == "approval.cancelled")
        .count();
    assert_eq!(cancelled, 1, "the withdrawal is in the ledger");
    assert!(
        block_on(runtime.cancel_waiting(session_id))
            .unwrap()
            .is_none(),
        "nothing is waiting any more"
    );
}

#[test]
fn a_cancelled_turn_never_leaves_a_question_open() {
    // A cancel arriving just after a hold made the turn WAITING with its
    // question open. Whenever the cancel lands, a turn that ends cancelled has
    // withdrawn every question it raised.
    for checks in 0..12 {
        let lab = Lab::new();
        let runtime = lab.runtime(&[two_reads(), text("done")]);
        let session_id = block_on(runtime.create_session("read twice")).unwrap();
        let outcome =
            block_on(runtime.prompt(session_id, "read it twice", Cancellation::after(checks)))
                .unwrap();
        let open = lab
            .questions(session_id)
            .into_iter()
            .filter(|q| q.status == ApprovalStatus::Pending)
            .count();
        match outcome.outcome {
            LoopOutcome::Waiting => assert!(open > 0, "after {checks}: waiting on nothing"),
            _ => assert_eq!(open, 0, "after {checks}: {outcome:?} left a question open"),
        }
    }
}

#[test]
fn a_question_past_its_time_is_expired_and_the_call_refused() {
    // (owner, 2026-10-01): a request is answerable for `APPROVAL_LIFETIME`;
    // after it, an answer is refused, and the turn resumes with the call
    // refused rather than run.
    let lab = Lab::new();
    let runtime = lab.runtime(&[read_call(), text("I could not read it")]);
    let session_id = block_on(runtime.create_session("read")).unwrap();
    block_on(runtime.prompt(session_id, "read lib.rs", Cancellation::new())).unwrap();
    let held = lab.pending(session_id);
    assert!(held.expires_at.is_some(), "raised with a deadline");

    lab.clock
        .advance(oath_execution::APPROVAL_LIFETIME + std::time::Duration::from_secs(1));
    assert!(
        lab.desk()
            .resolve(held.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
            .is_err(),
        "too late to answer"
    );
    assert_eq!(lab.pending(session_id).status, ApprovalStatus::Expired);

    let resumed = block_on(runtime.resume(session_id, Cancellation::new())).unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(
        lab.operation(held.operation_id.unwrap()),
        OperationStatus::Failed,
        "refused, not run"
    );
}

#[test]
fn a_host_finds_the_waiting_turns_it_can_resume() {
    // A turn whose questions were all settled while no host ran is found at
    // start, after the expiry sweep; one still waiting on a person is not.
    let lab = Lab::new();
    let runtime = lab.runtime(&[read_call()]);
    let session_id = block_on(runtime.create_session("read")).unwrap();
    block_on(runtime.prompt(session_id, "read lib.rs", Cancellation::new())).unwrap();
    assert!(runtime.resumable_sessions().unwrap().is_empty());

    lab.clock
        .advance(oath_execution::APPROVAL_LIFETIME + std::time::Duration::from_secs(1));
    assert_eq!(runtime.expire_lapsed_approvals().unwrap().len(), 1);
    assert_eq!(runtime.resumable_sessions().unwrap(), vec![session_id]);
}

#[test]
fn a_prompt_refused_while_waiting_names_the_question() {
    // Nothing told a person which approval to answer.
    let lab = Lab::new();
    let runtime = lab.runtime(&[read_call()]);
    let session_id = block_on(runtime.create_session("read")).unwrap();
    block_on(runtime.prompt(session_id, "read lib.rs", Cancellation::new())).unwrap();
    let held = lab.pending(session_id);
    match block_on(runtime.prompt(session_id, "anything else?", Cancellation::new())) {
        Err(RuntimeError::Refused(why)) => assert!(why.contains(&held.id.to_string()), "{why}"),
        other => panic!("not refused: {other:?}"),
    }
}

#[test]
fn a_resumption_cancelled_before_its_calls_leaves_none_of_them_requested() {
    // Finding C1: a resumption that stopped before reaching its held calls
    // ended the turn with them still REQUESTED.
    let lab = Lab::new();
    let runtime = lab.runtime(&[two_reads(), text("done")]);
    let session_id = block_on(runtime.create_session("read twice")).unwrap();
    block_on(runtime.prompt(session_id, "read it twice", Cancellation::new())).unwrap();
    let questions = lab.questions(session_id);
    for question in &questions {
        lab.desk()
            .resolve(question.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
            .unwrap();
    }

    let cancelled = Cancellation::new();
    cancelled.cancel();
    let resumed = block_on(runtime.resume(session_id, cancelled)).unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::Cancelled);
    for question in &questions {
        assert_eq!(
            lab.operation(question.operation_id.unwrap()),
            OperationStatus::Cancelled
        );
    }
    assert_eq!(lab.count(session_id, "turn.completed"), 1);
}

#[test]
fn a_cancellation_interrupted_after_withdrawing_is_finished_not_resumed() {
    // Finding C2: a crash between withdrawing the question and ending the turn
    // left a waiting turn with nothing pending, which a host then resumed,
    // telling the model the approval had expired.
    let lab = Lab::new();
    let runtime = lab.runtime(&[read_call(), text("should never be said")]);
    let session_id = block_on(runtime.create_session("read")).unwrap();
    block_on(runtime.prompt(session_id, "read lib.rs", Cancellation::new())).unwrap();
    let held = lab.pending(session_id);
    // The cancellation's first commit, and then nothing.
    lab.desk().cancel(held.id).unwrap();

    let finished = block_on(runtime.resume(session_id, Cancellation::new())).unwrap();
    assert_eq!(finished.outcome, LoopOutcome::Cancelled);
    assert_eq!(
        lab.operation(held.operation_id.unwrap()),
        OperationStatus::Cancelled
    );
    assert_eq!(
        lab.count(session_id, "turn.resumed"),
        0,
        "ended, not resumed"
    );
    assert_eq!(lab.count(session_id, "turn.completed"), 1);
}
