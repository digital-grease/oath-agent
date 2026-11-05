//! What a person sees of a session's agents, and cancelling one.
//!
//! Through real sessions driven by the scripted model: an agent is inspected
//! with its task, budget, spend and result; a child's result no turn has
//! joined is unread; and a person cancels a child, never the root, and only
//! in their own session, after which the parent that waited on it resumes.

#![allow(dead_code)]

use std::sync::Arc;

use oath_core::agent::AgentResultStatus;
use oath_core::capability::{
    ApprovalStatus, GrantConstraints, GrantSubject, PolicyEffect, PolicyLayer, PolicyMatcher,
    PolicyRule, PolicyScope, ResourceMatch,
};
use oath_core::event::{
    ContentRef, DomainEvent, EventEnvelope, NewEvent, PolicyRuleCreated, StreamRef,
};
use oath_core::ids::{AgentId, SeededIds, SessionId, TaskId};
use oath_core::operation::OperationStatus;
use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::task::TaskStatus;
use oath_core::time::{Clock as _, FixedClock, Timestamp};
use oath_core::workspace::WorkspaceStatus;
use oath_execution::ApprovalDesk;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{agent, approval, grant, operation, session, task, workspace};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

const SEED: u64 = 11;

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    /// A store where reading a file needs a person's approval.
    fn new() -> Self {
        let lab = Self::without_rules();
        lab.require_approval_to_read();
        lab
    }

    fn without_rules() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace/src")).unwrap();
        std::fs::write(dir.path().join("workspace/src/lib.rs"), "pub fn add() {}\n").unwrap();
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

    /// A host over this lab's store, driven by `turns`; a second one is what
    /// a restarted host builds.
    fn host(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        self.host_granting(turns, tool_capabilities())
    }

    fn host_granting(
        &self,
        turns: &[serde_json::Value],
        capabilities: Vec<&str>,
    ) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns, "structured_output": true })
                    .to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(capabilities)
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

    fn root(&self, session_id: SessionId) -> AgentId {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .root_agent_id
            .unwrap()
    }

    fn only_child(&self, session_id: SessionId) -> oath_core::agent::AgentInstance {
        let children =
            agent::list_children(&self.db.reader().unwrap(), self.root(session_id)).unwrap();
        assert_eq!(children.len(), 1, "one child");
        children.into_iter().next().unwrap()
    }

    /// The question the child raised.
    fn childs_question(&self, child: AgentId) -> oath_core::capability::ApprovalRequest {
        let reader = self.db.reader().unwrap();
        let task_id = agent::get_agent(&reader, child).unwrap().unwrap().task_id;
        let mut questions = approval::list_for_task(&reader, task_id).unwrap();
        assert_eq!(questions.len(), 1, "one question");
        questions.remove(0)
    }

    /// `agent`'s turns, oldest first.
    fn turns_of(&self, session_id: SessionId, agent: AgentId) -> Vec<oath_core::session::Turn> {
        session::list_turns(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .into_iter()
            .filter(|turn| turn.agent_id == Some(agent))
            .collect()
    }

    /// Each operation `agent` requested of `tool`, with its status.
    fn operations(
        &self,
        session_id: SessionId,
        agent: AgentId,
        tool: &str,
    ) -> Vec<OperationStatus> {
        let reader = self.db.reader().unwrap();
        self.events(session_id)
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r)
                    if r.tool_name == tool && e.agent_id == Some(agent) =>
                {
                    Some(
                        operation::get(&reader, r.operation_id)
                            .unwrap()
                            .unwrap()
                            .status,
                    )
                }
                _ => None,
            })
            .collect()
    }

    /// What `agent`'s last call of `tool` was told, or why it failed.
    fn observation(&self, session_id: SessionId, agent: AgentId, tool: &str) -> String {
        let events = self.events(session_id);
        let operation = events
            .iter()
            .rev()
            .find_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r)
                    if r.tool_name == tool && e.agent_id == Some(agent) =>
                {
                    Some(r.operation_id)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("{tool} was called"));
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
            .unwrap_or_else(|| panic!("{tool} finished"))
    }

    /// The child has ended as `status`: its result recorded, its task's
    /// state final, its grants revoked and its view discarded.
    fn assert_ended(&self, child: AgentId, status: AgentResultStatus, task_status: TaskStatus) {
        let reader = self.db.reader().unwrap();
        let instance = agent::get_agent(&reader, child).unwrap().unwrap();
        assert_eq!(instance.status, status.agent_status());
        let result = agent::result_for_agent(&reader, child)
            .unwrap()
            .expect("a result");
        assert_eq!(result.status, status);
        assert_eq!(
            task::get_state(&reader, instance.task_id)
                .unwrap()
                .unwrap()
                .status,
            task_status
        );
        assert!(
            grant::list_active_for_subject(&reader, GrantSubject::Agent(child))
                .unwrap()
                .is_empty(),
            "its grants are revoked"
        );
        assert_eq!(
            workspace::get(&reader, instance.workspace_id.unwrap())
                .unwrap()
                .unwrap()
                .status,
            WorkspaceStatus::Discarded
        );
    }
}

fn answer(text: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }]
    })
}

fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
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

fn explore() -> serde_json::Value {
    call(
        "agents.delegate",
        serde_json::json!({ "profile": "explorer", "objective": "find where add is defined",
                            "budget": { "max_calls": 6 } }),
    )
}

fn join() -> serde_json::Value {
    call("agents.join", serde_json::json!({}))
}

fn read() -> serde_json::Value {
    call("inspect.file", serde_json::json!({ "path": "src/lib.rs" }))
}

/// A child's two closing answers: delivering its result and, in the same
/// answer, completing its task at the version it saw, then a closing word.
fn complete(task_id: TaskId) -> [serde_json::Value; 2] {
    let result = serde_json::json!({
        "summary": "add is defined in src/lib.rs",
        "findings": [],
        "unresolved": []
    });
    [
        serde_json::json!({
            "kind": "RESPOND",
            "finish_reason": "TOOL_CALL",
            "items": [
                { "kind": "STRUCTURED_OUTPUT", "value": result },
                { "kind": "TOOL_CALL", "call_id": "1", "name": "task.update",
                  "arguments": serde_json::json!({ "task_id": task_id.to_string(),
                                                   "expected_task_state_version": 2,
                                                   "status": "COMPLETED" }).to_string() }
            ]
        }),
        serde_json::json!({
            "kind": "RESPOND",
            "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": "done" }]
        }),
    ]
}

/// The child the script admits, found by a first run of `turns` with
/// placeholders for its task and its own identity.
async fn child_ids(
    fresh: impl Fn() -> Lab,
    turns: impl Fn(TaskId, AgentId) -> Vec<serde_json::Value>,
) -> (TaskId, AgentId) {
    let task: TaskId = "task_00000000-0000-7000-8000-000000000000".parse().unwrap();
    let agent: AgentId = "agent_00000000-0000-7000-8000-000000000000"
        .parse()
        .unwrap();
    let probe = fresh();
    let host = probe.host(&turns(task, agent));
    let session_id = host.create_session("understand add").await.unwrap();
    let _ = host
        .prompt(session_id, "find add", Cancellation::new())
        .await;
    let child = probe.only_child(session_id);
    (child.task_id, child.id)
}

// A child's result that no turn joined is unread, and an agent is inspected
// with its budget, what it spent and its result; an agent of another session is
// not disclosed.
#[tokio::test]
async fn an_unjoined_childs_result_is_unread_and_an_agent_is_inspected_with_its_budget() {
    let turns = |_, child: AgentId| {
        vec![
            explore(),
            call(
                "agents.cancel",
                serde_json::json!({ "agent_id": child.to_string() }),
            ),
            answer("cancelled it"),
        ]
    };
    let (_, child) = child_ids(Lab::without_rules, turns).await;
    let lab = Lab::without_rules();
    let host = lab.host(&turns(TaskId::generate(), child));
    let session_id = host.create_session("understand add").await.unwrap();
    host.prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    let events = oath_store::SqliteEventStore::from_writer(&lab.writer);

    let unread = oath_runtime::inspect::unread_results(&lab.db, &events, session_id).unwrap();
    assert_eq!(unread.len(), 1, "no turn joined it");
    assert_eq!(unread[0].agent_id, Some(child));
    assert_eq!(unread[0].status, AgentResultStatus::Cancelled);

    let inspected = oath_runtime::inspect::agent(&lab.db, &events, session_id, child)
        .unwrap()
        .expect("the session's child");
    assert_eq!(inspected.instance.lineage.depth, 1);
    assert_eq!(inspected.profile, "explorer@2");
    assert_eq!(inspected.task.objective, "find where add is defined");
    assert_eq!(
        inspected.budget.expect("its own budget").limits.max_calls,
        Some(6)
    );
    assert_eq!(inspected.spent.model_calls, 0, "it never ran");
    assert_eq!(
        inspected.result.expect("its result").status,
        AgentResultStatus::Cancelled
    );

    let root = oath_runtime::inspect::agent(&lab.db, &events, session_id, lab.root(session_id))
        .unwrap()
        .unwrap();
    assert!(root.instance.lineage.parent_agent_id.is_none());
    assert!(root.result.is_none());
    assert!(root.spent.model_calls >= 3, "the root's own calls");

    let other = host.create_session("something else").await.unwrap();
    assert!(
        oath_runtime::inspect::agent(&lab.db, &events, other, child)
            .unwrap()
            .is_none(),
        "another session's agent is not disclosed"
    );
}

// A result a join showed is read.
#[tokio::test]
async fn a_joined_childs_result_is_not_unread() {
    let lab = Lab::without_rules();
    let host = lab.host(&[
        explore(),
        join(),
        answer("I could not finish"),
        answer("the child failed"),
    ]);
    let session_id = host.create_session("understand add").await.unwrap();
    host.prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    let events = oath_store::SqliteEventStore::from_writer(&lab.writer);
    let child = lab.only_child(session_id).id;
    assert!(
        oath_runtime::inspect::unread_results(&lab.db, &events, session_id)
            .unwrap()
            .is_empty()
    );
    let inspected = oath_runtime::inspect::agent(&lab.db, &events, session_id, child)
        .unwrap()
        .unwrap();
    assert_eq!(
        inspected.spent.model_calls, 1,
        "its one call, counted from the ledger"
    );
    assert_eq!(inspected.result.unwrap().status, AgentResultStatus::Failed);
}

// A person cancels a child waiting on a question: it ends `CANCELLED` now, its
// question withdrawn, and the parent waiting on it can resume, reading that
// result. Cancelling it again finds it ended; the root is refused, and so is
// another person.
#[tokio::test]
async fn a_person_cancels_a_waiting_child_and_its_parent_resumes_with_that() {
    let lab = Lab::new();
    let host = lab.host(&[explore(), join(), read(), answer("the child was cancelled")]);
    let session_id = host.create_session("understand add").await.unwrap();
    let waiting = host
        .prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waiting.outcome, LoopOutcome::Waiting);
    let child = lab.only_child(session_id).id;
    let root = lab.root(session_id);

    match host
        .cancel_agent(oath_core::ids::PrincipalId::generate(), session_id, child)
        .await
    {
        Err(oath_runtime::RuntimeError::Refused(why)) => assert!(why.contains("another"), "{why}"),
        other => panic!("another person's cancel was not refused: {other:?}"),
    }
    match host.cancel_agent(LOCAL_USER, session_id, root).await {
        Err(oath_runtime::RuntimeError::Refused(why)) => {
            assert!(why.contains("ends with its session"), "{why}");
        }
        other => panic!("the root was not refused: {other:?}"),
    }

    assert_eq!(
        host.cancel_agent(LOCAL_USER, session_id, child)
            .await
            .unwrap(),
        oath_runtime::AgentCancellation::Cancelled(AgentResultStatus::Cancelled)
    );
    lab.assert_ended(child, AgentResultStatus::Cancelled, TaskStatus::Cancelled);
    assert_eq!(
        lab.childs_question(child).status,
        ApprovalStatus::Cancelled,
        "its question is withdrawn"
    );
    assert_eq!(
        host.cancel_agent(LOCAL_USER, session_id, child)
            .await
            .unwrap(),
        oath_runtime::AgentCancellation::AlreadyEnded(AgentResultStatus::Cancelled)
    );

    assert_eq!(host.resumable_sessions().unwrap(), vec![session_id]);
    let resumed = host.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(
        resumed.assistant_message.as_deref(),
        Some("the child was cancelled")
    );
    let seen = lab.observation(session_id, root, "agents.join");
    assert!(seen.contains("CANCELLED"), "{seen}");
}
