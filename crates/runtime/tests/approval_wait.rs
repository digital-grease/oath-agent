//! A call that needs an approval waits, and the turn resumes it.
//!
//! The call waits without holding a model slot, and runs once approved,
//! without the model asking again. A user rule requires approval to read a
//! file; the scripted model asks once. The tests count what each side
//! spent: one request for the call, and no model call while the turn
//! waited.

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
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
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
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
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
        self.require_approval_to("filesystem.read");
    }

    fn require_approval_to(&self, capability: &str) {
        let rule = PolicyRule {
            id: self.writer.ids().next(),
            scope: PolicyScope::Global,
            effect: PolicyEffect::RequireApproval,
            matcher: PolicyMatcher::Capability {
                capability: capability.parse().unwrap(),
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
    // A turn that stops to wait writes `turn.waiting`,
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
    // Before this was fixed, a cancel reached nothing, and the next answer
    // resumed the cancelled work.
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

// A host's stop is not a cancel. Wherever it lands, a turn ends `INTERRUPTED`
// with nothing left open, or one about to wait waits with its question open,
// and none ends `CANCELLED`.
#[test]
fn a_hosts_stop_never_cancels_a_turn_and_one_about_to_wait_waits() {
    let mut waited = false;
    for checks in 0..12 {
        let lab = Lab::new();
        let runtime = lab.runtime(&[two_reads(), text("done")]);
        let session_id = block_on(runtime.create_session("read twice")).unwrap();
        let outcome = block_on(runtime.prompt(
            session_id,
            "read it twice",
            Cancellation::interrupt_after(checks),
        ))
        .unwrap();
        let open = lab
            .questions(session_id)
            .into_iter()
            .filter(|q| q.status == ApprovalStatus::Pending)
            .count();
        assert_ne!(outcome.outcome, LoopOutcome::Cancelled, "after {checks}");
        match outcome.outcome {
            LoopOutcome::Waiting => {
                waited = true;
                assert!(open > 0, "after {checks}: waiting on nothing");
            }
            _ => assert_eq!(open, 0, "after {checks}: {outcome:?} left a question open"),
        }
    }
    assert!(waited, "a stop landing as the turn waits leaves it waiting");
}

#[test]
fn a_question_past_its_time_is_expired_and_the_call_refused() {
    // A request is answerable for `APPROVAL_LIFETIME`;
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

// ── An answer held for its call ───────────────────

impl Lab {
    /// The question the session's task waits on now.
    fn waiting_question(&self, session_id: SessionId) -> oath_core::capability::ApprovalRequest {
        self.questions(session_id)
            .into_iter()
            .find(|question| question.status == ApprovalStatus::Pending)
            .expect("a question waits")
    }

    /// The grant an answer to `question` minted.
    fn minted_for(
        &self,
        question: oath_core::ids::ApprovalRequestId,
    ) -> oath_core::capability::CapabilityGrant {
        let minted = self
            .events()
            .into_iter()
            .find_map(|e| match e.payload {
                DomainEvent::CapabilityGrantIssued(issued)
                    if issued.issued_by
                        == (oath_core::capability::GrantIssuer::Approval {
                            approval_id: question,
                        }) =>
                {
                    Some(issued.grant_id)
                }
                _ => None,
            })
            .expect("the answer minted a grant");
        oath_store::repository::grant::get(&self.db.reader().unwrap(), minted)
            .unwrap()
            .unwrap()
    }

    fn events(&self) -> Vec<oath_core::event::EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
    }

    /// The event that ended `grant`'s use, and the event it names as its cause.
    fn ending_of(
        &self,
        grant: oath_core::ids::GrantId,
    ) -> (
        oath_core::event::EventEnvelope,
        oath_core::event::EventEnvelope,
    ) {
        let events = self.events();
        let ending = events
            .iter()
            .find(|e| {
                matches!(&e.payload,
                    DomainEvent::CapabilityGrantConsumed(c) if c.grant_id == grant)
                    || matches!(&e.payload,
                    DomainEvent::CapabilityGrantInvalidated(i) if i.grant_id == grant)
            })
            .expect("the grant's use ended")
            .clone();
        let cause = events
            .iter()
            .find(|e| Some(e.id) == ending.causation_id)
            .expect("its ending names its cause")
            .clone();
        (ending, cause)
    }

    fn require_approval_to_write(&self) {
        self.require_approval_to("filesystem.write");
    }
}

fn patch_call() -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "2", "name": "patch",
                    "arguments": serde_json::json!({
                        "path": "src/lib.rs",
                        "operations": [{ "op": "REPLACE_RANGE", "first_line": 1,
                                         "last_line": 1,
                                         "content": "pub fn answer() -> u8 { 43 }\n" }]
                    }).to_string() }]
    })
}

// An answer given once is held for its call, and spent in the commit that marks
// that call dispatched, so "spent" and "sent" are one fact.
#[test]
fn an_answer_given_once_is_spent_with_its_calls_dispatch() {
    let lab = Lab::new();
    lab.require_approval_to_write();
    let runtime = lab.runtime(&[read_call(), patch_call(), text("changed it")]);
    let session_id = block_on(runtime.create_session("change the answer")).unwrap();
    block_on(runtime.prompt(session_id, "make it 43", Cancellation::new())).unwrap();
    lab.answer(session_id, ApprovalResolution::AllowedTask);
    let waited = block_on(runtime.resume(session_id, Cancellation::new())).unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "the patch asks");
    let question = lab.waiting_question(session_id);
    lab.desk()
        .resolve(question.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
        .unwrap();
    let grant = lab.minted_for(question.id);
    assert_eq!(grant.held_for_operation_id, question.operation_id);

    let done = block_on(runtime.resume(session_id, Cancellation::new())).unwrap();
    assert_eq!(done.outcome, LoopOutcome::TurnComplete);
    assert_eq!(
        lab.operation(question.operation_id.unwrap()),
        OperationStatus::Completed
    );
    let (ending, cause) = lab.ending_of(grant.id);
    assert!(matches!(
        ending.payload,
        DomainEvent::CapabilityGrantConsumed(_)
    ));
    assert!(
        matches!(&cause.payload, DomainEvent::OperationDispatched(d)
            if Some(d.operation_id) == question.operation_id),
        "spent by its dispatch: {:?}",
        cause.payload
    );
    assert_eq!(
        ending.global_seq.get(),
        cause.global_seq.get() + 1,
        "in the dispatch's own commit"
    );
}

// A read is never marked dispatched, so an answer given once for one is spent
// with the read's outcome.
#[test]
fn an_answer_given_once_for_a_read_is_spent_with_its_outcome() {
    let lab = Lab::new();
    let runtime = lab.runtime(&[read_call(), text("it returns 42")]);
    let session_id = block_on(runtime.create_session("read")).unwrap();
    block_on(runtime.prompt(session_id, "read lib.rs", Cancellation::new())).unwrap();
    let question = lab.waiting_question(session_id);
    lab.answer(session_id, ApprovalResolution::AllowedOnce);
    let grant = lab.minted_for(question.id);
    block_on(runtime.resume(session_id, Cancellation::new())).unwrap();

    let (ending, cause) = lab.ending_of(grant.id);
    assert!(matches!(
        ending.payload,
        DomainEvent::CapabilityGrantConsumed(_)
    ));
    assert!(
        matches!(&cause.payload, DomainEvent::OperationCompleted(c)
            if Some(c.operation_id) == question.operation_id),
        "{:?}",
        cause.payload
    );
}

// An answer given once ends with the call it was given for when that call is
// settled unsent. A person who answers and then cancels the waiting turn leaves
// no answer for the next equivalent call to spend: it asks again.
#[test]
fn an_answer_given_once_ends_with_a_call_cancelled_before_it_ran() {
    let lab = Lab::new();
    let runtime = lab.runtime(&[read_call(), read_call(), text("asked again")]);
    let session_id = block_on(runtime.create_session("read")).unwrap();
    block_on(runtime.prompt(session_id, "read lib.rs", Cancellation::new())).unwrap();
    let question = lab.waiting_question(session_id);
    lab.answer(session_id, ApprovalResolution::AllowedOnce);
    let grant = lab.minted_for(question.id);
    block_on(runtime.cancel_waiting(session_id)).unwrap();

    let ended = oath_store::repository::grant::get(&lab.db.reader().unwrap(), grant.id)
        .unwrap()
        .unwrap();
    assert_eq!(ended.status, oath_core::capability::GrantStatus::Invalid);
    let (ending, cause) = lab.ending_of(grant.id);
    assert!(matches!(
        ending.payload,
        DomainEvent::CapabilityGrantInvalidated(_)
    ));
    assert!(
        matches!(&cause.payload, DomainEvent::OperationCancelled(c)
            if Some(c.operation_id) == question.operation_id),
        "ended with its call: {:?}",
        cause.payload
    );

    let next = block_on(runtime.prompt(session_id, "read it again", Cancellation::new())).unwrap();
    assert_eq!(next.outcome, LoopOutcome::Waiting, "the next read asks");
}

// What a person is shown of a change they are asked about is theirs: it may hold what the agent may not read,
// so the agent is not told of it, in its history or anywhere, and cannot read it knowing its name.
#[test]
fn what_a_person_is_shown_as_they_are_asked_is_not_the_agents_to_read() {
    let lab = Lab::new();
    lab.require_approval_to("filesystem.write");
    let file = lab.dir.path().join("workspace/notes.txt");
    std::fs::write(&file, "the harbour opens at nine\n").unwrap();
    let call = |name: &str, arguments: serde_json::Value| {
        serde_json::json!({
            "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                        "arguments": arguments.to_string() }]
        })
    };
    let empties = serde_json::json!({ "path": "notes.txt", "operations": [
        { "op": "DELETE", "first_line": 1, "last_line": 1 }
    ]});
    let rt = lab.runtime(&[call("patch", empties), text("it said no")]);
    let session_id = block_on(rt.create_session("change it")).unwrap();
    block_on(rt.prompt(session_id, "go", Cancellation::new())).unwrap();
    let asked = lab.questions(session_id).pop().unwrap();
    let shown = asked
        .change
        .and_then(|change| change.diff_artifact_id)
        .unwrap();
    let kept = String::from_utf8(lab.artifacts.get(shown).unwrap()).unwrap();
    assert!(kept.contains("-the harbour opens at nine"), "{kept}");
    lab.answer(session_id, ApprovalResolution::Denied);
    block_on(rt.resume(session_id, Cancellation::new())).unwrap();

    let asking = (lab.events().into_iter())
        .find(|event| matches!(event.payload, DomainEvent::ApprovalRequested(_)))
        .unwrap();
    assert!(
        asking
            .artifact_refs
            .iter()
            .any(|one| one.artifact_id == shown),
        "its record keeps it"
    );
    let rt = lab.runtime(&[
        call("history.event", serde_json::json!({ "id": asking.id })),
        call("artifact.read", serde_json::json!({ "artifact_id": shown })),
        call(
            "artifact.search",
            serde_json::json!({ "artifact_id": shown, "query": "harbour" }),
        ),
        text("nothing"),
    ]);
    block_on(rt.prompt(session_id, "what was in it?", Cancellation::new())).unwrap();
    let results: Vec<String> = (lab.events().iter())
        .filter(|event| event.global_seq > asking.global_seq)
        .filter_map(|event| match &event.payload {
            DomainEvent::OperationCompleted(done) => Some(format!("{:?}", done.observation)),
            DomainEvent::OperationFailed(failed) => Some(format!("{failed:?}")),
            _ => None,
        })
        .collect();
    let all = results.join("\n");
    assert!(
        all.contains("approval.requested"),
        "the event itself is its history: {all}"
    );
    assert!(
        all.contains(&format!("no artifact {shown} in this session")),
        "{all}"
    );
    assert!(!all.contains("harbour"), "{all}");
    assert!(!all.contains("read them with artifact.read"), "{all}");
}

// A yes is to the change as it was asked about: the question keeps it, and a file that is another by then,
// though the patch would fit it, is left as it is, the agent told to look again. One that is as it was is
// changed, a secret's too, whose question says nothing of what is in it.
#[test]
fn a_change_allowed_is_the_change_that_was_asked_about_or_none_is_made() {
    let asks = |path: &str| {
        serde_json::json!({
            "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "patch",
                        "arguments": serde_json::json!({ "path": path, "operations": [
                            { "op": "REPLACE_RANGE", "first_line": 2, "last_line": 2, "content": "B" }
                        ]}).to_string() }]
        })
    };
    // When the file is changed under the question: never, each time it is asked, or as the first of two is.
    #[derive(Clone, Copy, PartialEq)]
    enum Changes {
        Never,
        EachTime,
        AtFirst,
    }
    for (path, changes) in [
        ("notes.txt", Changes::EachTime),
        ("notes.txt", Changes::Never),
        (".env", Changes::EachTime),
        (".env", Changes::AtFirst),
        (".env", Changes::Never),
    ] {
        let lab = Lab::new();
        lab.require_approval_to("filesystem.write");
        let file = lab.dir.path().join("workspace").join(path);
        std::fs::write(&file, "a\nb\nc\n").unwrap();
        let rt = lab.runtime(&[asks(path), text("done")]);
        let session_id = block_on(rt.create_session("change it")).unwrap();
        let mut came = block_on(rt.prompt(session_id, "go", Cancellation::new())).unwrap();
        let mut times = 0;
        while came.outcome == LoopOutcome::Waiting {
            times += 1;
            let asked = lab.questions(session_id).pop().unwrap();
            let change = asked.change.as_deref().expect("it says what it changes");
            assert_eq!(
                (change.path.as_str(), change.secret),
                (path, path == ".env")
            );
            let shown = change
                .diff_artifact_id
                .map(|id| lab.artifacts.get(id).unwrap());
            assert_eq!(shown.is_some(), path != ".env");
            if changes == Changes::EachTime || (changes == Changes::AtFirst && times == 1) {
                // Its person puts a line of their own first meanwhile, and says yes of what they were shown.
                std::fs::write(&file, "mine\na\nb\nc\n").unwrap();
            }
            lab.desk()
                .resolve(asked.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
                .unwrap();
            came = block_on(rt.resume(session_id, Cancellation::new())).unwrap();
        }
        let now = std::fs::read_to_string(&file).unwrap();
        match changes {
            Changes::EachTime => {
                assert_eq!(now, "mine\na\nb\nc\n", "{path}");
                assert_eq!(lab.count(session_id, "operation.failed"), 1, "{path}");
            }
            // They were asked again since, and said yes of the file as it was by then.
            Changes::AtFirst => {
                assert_eq!(times, 2, "{path}");
                assert_eq!(now, "mine\nB\nb\nc\n", "{path}");
            }
            Changes::Never => assert_eq!(now, "a\nB\nc\n", "{path}"),
        }
    }
}
