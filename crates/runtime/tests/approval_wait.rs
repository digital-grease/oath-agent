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
        ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn Clock>,
        )
        .resolve(request.id, resolution, LOCAL_USER)
        .unwrap();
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
