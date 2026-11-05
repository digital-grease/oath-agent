//! A child's waits, cancellation and loss.
//!
//! Through real sessions driven by the scripted model, with reading a file
//! made to need a person's approval so a child has something to wait on: a
//! child's approval goes to the person and its turn waits durably, then
//! resumes and resumes its parent; cancelling the session, or the turn that
//! waits, ends the child `CANCELLED` with its question withdrawn; a child a
//! stopped host had in flight is `LOST` at the next start, and its parent
//! resumes with that; and `agents.cancel` ends a child not yet run.
//!
//! Where a child names its own task or a parent names its child, identifiers
//! are seeded, so a first run finds them and a second, identical up to the
//! child's admission, uses them.

use std::sync::Arc;

use oath_core::agent::{AgentResultStatus, AgentStatus};
use oath_core::capability::{
    ApprovalResolution, ApprovalStatus, GrantConstraints, GrantSubject, PolicyEffect, PolicyLayer,
    PolicyMatcher, PolicyRule, PolicyScope, ResourceMatch,
};
use oath_core::event::{
    ContentRef, DomainEvent, EventEnvelope, NewEvent, PolicyRuleCreated, StreamRef,
};
use oath_core::ids::{AgentId, SeededIds, SessionId, TaskId};
use oath_core::operation::OperationStatus;
use oath_core::principal::LOCAL_USER;
use oath_core::session::{LoopOutcome, TurnStatus};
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

const SEED: u64 = 9;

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

/// A session whose root waits on its child, and whose child waits on the
/// person's answer to its read.
async fn waiting_on_a_question(
    lab: &Lab,
    turns: &[serde_json::Value],
) -> (InProcessSessionRuntime, SessionId, AgentId) {
    let host = lab.host(turns);
    let session_id = host.create_session("understand add").await.unwrap();
    let outcome = host
        .prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Waiting, "{outcome:?}");
    let child = lab.only_child(session_id).id;
    assert_eq!(
        outcome.waiting_on_agents,
        vec![child],
        "the root waits on its child"
    );
    (host, session_id, child)
}

// A child's call that needs an approval raises an ordinary question naming the
// child, and the child's turn waits for it as a root turn does, its parent
// still joined on it. Answered, the session resumes: the child first, then the
// parent with the child's result.
#[tokio::test]
async fn a_childs_question_goes_to_the_person_and_its_answer_resumes_child_then_parent() {
    let turns = |child_task: TaskId, _| {
        let mut turns = vec![explore(), join(), read()];
        turns.extend(complete(child_task));
        turns.push(answer("add is in src/lib.rs"));
        turns
    };
    let (child_task, _) = child_ids(Lab::new, turns).await;
    let lab = Lab::new();
    let (host, session_id, child) =
        waiting_on_a_question(&lab, &turns(child_task, AgentId::generate())).await;

    let question = lab.childs_question(child);
    assert_eq!(question.requesting_agent_id, child, "it names the child");
    assert_eq!(question.status, ApprovalStatus::Pending);
    assert!(
        host.resumable_sessions().unwrap().is_empty(),
        "nothing moves while the question is open"
    );
    assert_eq!(
        lab.turns_of(session_id, child)[0].status,
        TurnStatus::Waiting
    );

    lab.desk()
        .resolve(question.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
        .unwrap();
    assert_eq!(host.resumable_sessions().unwrap(), vec![session_id]);
    let resumed = host.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(
        resumed.assistant_message.as_deref(),
        Some("add is in src/lib.rs")
    );
    assert_eq!(
        lab.operations(session_id, child, "inspect.file"),
        vec![OperationStatus::Completed],
        "the child's read ran once answered"
    );
    lab.assert_ended(child, AgentResultStatus::Completed, TaskStatus::Completed);
    let seen = lab.observation(session_id, lab.root(session_id), "agents.join");
    assert!(seen.contains("add is defined in src/lib.rs"), "{seen}");
}

// Cancelling a session whose root waits on a child that waits on a question
// ends the child `CANCELLED`, its question withdrawn and its call cancelled,
// then the root's turn and the join it held; nothing is left running or
// waiting, so the session closes, and its root ends with it.
#[tokio::test]
async fn cancelling_a_waiting_session_cancels_its_child_and_withdraws_the_childs_question() {
    let lab = Lab::new();
    let (host, session_id, child) = waiting_on_a_question(&lab, &[explore(), join(), read()]).await;
    let root = lab.root(session_id);

    let ended = host
        .cancel_waiting(session_id)
        .await
        .unwrap()
        .expect("the root's turn was waiting");
    assert_eq!(ended.outcome, LoopOutcome::Cancelled);

    lab.assert_ended(child, AgentResultStatus::Cancelled, TaskStatus::Cancelled);
    assert_eq!(
        lab.childs_question(child).status,
        ApprovalStatus::Cancelled,
        "withdrawn"
    );
    assert_eq!(
        lab.operations(session_id, child, "inspect.file"),
        vec![OperationStatus::Cancelled]
    );
    assert_eq!(
        lab.turns_of(session_id, child)[0].status,
        TurnStatus::Cancelled
    );
    assert_eq!(
        lab.operations(session_id, root, "agents.join"),
        vec![OperationStatus::Cancelled],
        "the join the root held ends with its turn"
    );
    assert!(host.resumable_sessions().unwrap().is_empty());

    host.close(LOCAL_USER, session_id, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        agent::get_agent(&lab.db.reader().unwrap(), root)
            .unwrap()
            .unwrap()
            .status,
        AgentStatus::Completed,
        "the root ends with its session"
    );
}

// A child's cancellation is linked to its parent's, so a resumption cancelled
// as it starts reaches the child resuming under it: the child ends `CANCELLED`
// before running its answered call, and the parent's turn ends cancelled with
// it.
#[tokio::test]
async fn a_parents_cancellation_reaches_the_child_resuming_under_it() {
    let lab = Lab::new();
    let (host, session_id, child) = waiting_on_a_question(&lab, &[explore(), join(), read()]).await;
    lab.desk()
        .resolve(
            lab.childs_question(child).id,
            ApprovalResolution::AllowedOnce,
            LOCAL_USER,
        )
        .unwrap();

    let cancelled = Cancellation::new();
    cancelled.cancel();
    let outcome = host.resume(session_id, cancelled).await.unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Cancelled);
    lab.assert_ended(child, AgentResultStatus::Cancelled, TaskStatus::Cancelled);
    assert_eq!(
        lab.operations(session_id, child, "inspect.file"),
        vec![OperationStatus::Cancelled],
        "the answered call never ran"
    );
    assert_eq!(
        lab.operations(session_id, lab.root(session_id), "agents.join"),
        vec![OperationStatus::Cancelled]
    );
}

// Fault injection: a host that stops while a child's turn is in flight takes
// the child with it. The next host to start marks it `LOST`, ends its turn and
// records its result, so the parent that waits on it resumes with a structured
// failure; a child waiting durably on a question is not lost, and is left to
// resume.
#[tokio::test]
async fn a_child_its_host_stopped_mid_turn_is_lost_and_its_parent_resumes_with_that() {
    let lab = Lab::new();
    let (_, session_id, child) = waiting_on_a_question(&lab, &[explore(), join(), read()]).await;

    // A host starting while the child waits on its question loses nothing.
    let restarted = lab.host(&[]);
    assert!(
        restarted
            .recover_children(&oath_store::DeferredCause::none())
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        lab.turns_of(session_id, child)[0].status,
        TurnStatus::Waiting
    );

    // Answered, and resumed by a host that stops part way: the child's turn
    // is running when the process dies.
    lab.desk()
        .resolve(
            lab.childs_question(child).id,
            ApprovalResolution::AllowedOnce,
            LOCAL_USER,
        )
        .unwrap();
    let turn_id = lab.turns_of(session_id, child)[0].id;
    let child_task = lab.only_child(session_id).task_id;
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::turn(turn_id),
                lab.clock.now(),
                DomainEvent::TurnResumed(oath_core::event::TurnResumed { turn_id }),
            )
            .session(session_id)
            .task(child_task)
            .agent(child)
            .build(),
            vec![StateMutation::ResumeTurn { turn_id }],
        )
        .unwrap();

    let next = lab.host(&[answer("the child was lost")]);
    assert_eq!(
        next.recover_children(&oath_store::DeferredCause::none())
            .unwrap(),
        vec![child]
    );
    lab.assert_ended(child, AgentResultStatus::Lost, TaskStatus::Failed);
    assert_eq!(
        lab.turns_of(session_id, child)[0].status,
        TurnStatus::Failed
    );
    // Item 17: beside `FAILED`, the outcome says its host stopped, where wrote
    // a plain `FAILED`.
    let ended = oath_store::SqliteEventStore::from_writer(&lab.writer)
        .read(&oath_store::EventQuery::for_stream(StreamRef::turn(
            turn_id,
        )))
        .unwrap()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::TurnCompleted(done) => Some(done.outcome),
            _ => None,
        });
    assert_eq!(ended, Some(oath_core::session::LoopOutcome::Interrupted));
    assert!(
        next.recover_children(&oath_store::DeferredCause::none())
            .unwrap()
            .is_empty(),
        "and a second start finds nothing more"
    );

    assert_eq!(next.resumable_sessions().unwrap(), vec![session_id]);
    let resumed = next.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(
        resumed.assistant_message.as_deref(),
        Some("the child was lost")
    );
    let seen = lab.observation(session_id, lab.root(session_id), "agents.join");
    assert!(seen.contains("LOST"), "{seen}");
}

// Fault injection: an implementer's task completes in the same commit as its
// change set, and its turn then closes. A host that stops between the two
// leaves a completed task and a turn in flight; the next host ends the child by
// what its task says, `COMPLETED`, not `LOST`, since its work is done and
// recorded.
#[tokio::test]
async fn a_child_whose_task_completed_before_its_host_stopped_is_ended_by_its_task() {
    let lab = Lab::new();
    let (_, session_id, child) = waiting_on_a_question(&lab, &[explore(), join(), read()]).await;
    lab.desk()
        .resolve(
            lab.childs_question(child).id,
            ApprovalResolution::AllowedOnce,
            LOCAL_USER,
        )
        .unwrap();
    let turn_id = lab.turns_of(session_id, child)[0].id;
    let child_task = lab.only_child(session_id).task_id;
    let reader = lab.db.reader().unwrap();
    let state = task::get_state(&reader, child_task).unwrap().unwrap();
    drop(reader);
    let mut completed = state.clone();
    completed.status = TaskStatus::Completed;
    completed.version = state.version + 1;
    let attributed = |payload| {
        NewEvent::builder(StreamRef::turn(turn_id), lab.clock.now(), payload)
            .session(session_id)
            .task(child_task)
            .agent(child)
            .build()
    };
    // Resumed, and its task completed, by a host that then stops.
    lab.writer
        .commit_all(vec![
            (
                attributed(DomainEvent::TurnResumed(oath_core::event::TurnResumed {
                    turn_id,
                })),
                vec![StateMutation::ResumeTurn { turn_id }],
            ),
            (
                attributed(DomainEvent::TaskStateUpdated(
                    oath_core::event::TaskStateUpdated {
                        task_id: child_task,
                        status: TaskStatus::Completed,
                        version: completed.version,
                        changed: state.changed_fields(&completed),
                    },
                )),
                vec![StateMutation::ReplaceTaskState {
                    state: Box::new(completed),
                    expected_version: state.version,
                }],
            ),
        ])
        .unwrap();

    let next = lab.host(&[answer("the child finished")]);
    assert!(
        next.recover_children(&oath_store::DeferredCause::none())
            .unwrap()
            .is_empty(),
        "a child whose task completed is not lost"
    );
    lab.assert_ended(child, AgentResultStatus::Completed, TaskStatus::Completed);
    assert_eq!(
        lab.turns_of(session_id, child)[0].status,
        TurnStatus::Failed,
        "the turn that was in flight is closed"
    );
}

// `agents.cancel` ends one of the caller's children that has not run yet,
// `CANCELLED` with its result and never started; it refuses an agent that is
// not the caller's child.
#[tokio::test]
async fn agents_cancel_ends_a_child_not_yet_run_and_refuses_one_not_the_callers() {
    let stranger = AgentId::generate();
    let turns = |_, child: AgentId| {
        vec![
            explore(),
            call(
                "agents.cancel",
                serde_json::json!({ "agent_id": child.to_string() }),
            ),
            call(
                "agents.cancel",
                serde_json::json!({ "agent_id": stranger.to_string() }),
            ),
            answer("cancelled it"),
        ]
    };
    let (_, child) = child_ids(Lab::without_rules, turns).await;
    let lab = Lab::without_rules();
    let host = lab.host(&turns(TaskId::generate(), child));
    let session_id = host.create_session("understand add").await.unwrap();
    let outcome = host
        .prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.assistant_message.as_deref(), Some("cancelled it"));
    assert_eq!(lab.only_child(session_id).id, child);

    lab.assert_ended(child, AgentResultStatus::Cancelled, TaskStatus::Cancelled);
    assert!(
        !lab.events(session_id)
            .iter()
            .any(|e| e.event_type.as_str() == "agent.started"),
        "it never ran"
    );
    let root = lab.root(session_id);
    let events = lab.events(session_id);
    let said: Vec<String> = events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "agents.cancel" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .map(|operation| {
            events
                .iter()
                .find_map(|e| match &e.payload {
                    DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                        Some(format!("{:?}", c.observation))
                    }
                    DomainEvent::OperationFailed(f) if f.operation_id == operation => {
                        Some(format!("FAILED: {}", f.error))
                    }
                    _ => None,
                })
                .unwrap()
        })
        .collect();
    assert_eq!(said.len(), 2);
    assert!(said[0].contains("cancelled child agent"), "{}", said[0]);
    assert!(said[1].contains("not a child of this agent"), "{}", said[1]);
    assert!(lab.operations(session_id, root, "agents.join").is_empty());
}

// `agents.cancel` is its own capability; an agent the host did not grant it to
// is refused by the broker, and the child is untouched until its parent's turn
// joins it.
#[tokio::test]
async fn agents_cancel_needs_the_cancel_capability() {
    let without: Vec<&str> = tool_capabilities()
        .into_iter()
        .filter(|c| *c != "agents.cancel")
        .collect();
    let lab = Lab::without_rules();
    let host = lab.host_granting(
        &[
            explore(),
            call(
                "agents.cancel",
                serde_json::json!({ "agent_id": AgentId::generate().to_string() }),
            ),
            answer("could not"),
            answer("I give up"),
            answer("it gave up"),
        ],
        without,
    );
    let session_id = host.create_session("understand add").await.unwrap();
    host.prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    let said = lab.observation(session_id, lab.root(session_id), "agents.cancel");
    assert!(said.contains("agents.cancel"), "{said}");
    assert!(said.starts_with("FAILED"), "{said}");
    // The child it named ran when its parent's turn joined it, and ended as
    // its own turn did: the refused cancel touched nothing.
    let child = lab.only_child(session_id).id;
    lab.assert_ended(child, AgentResultStatus::Failed, TaskStatus::Failed);
}

// (fault injection): children admitted and never started when their host stops
// are lost at the next start, each with its result, so a parent waiting on them
// is never left waiting.
#[tokio::test]
async fn children_admitted_and_never_started_when_their_host_stopped_are_lost() {
    let lab = Lab::new();
    // The root delegates twice and then waits on its own question, so its
    // children are admitted and never run before the host stops.
    let host = lab.host(&[explore(), explore(), read()]);
    let session_id = host.create_session("understand add").await.unwrap();
    let outcome = host
        .prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Waiting, "{outcome:?}");
    let reader = lab.db.reader().unwrap();
    let mut children = agent::list_children(&reader, lab.root(session_id)).unwrap();
    drop(reader);
    assert_eq!(children.len(), 2);
    assert!(children.iter().all(|c| c.status == AgentStatus::Admitted));
    children.sort_by_key(|c| c.id);

    let next = lab.host(&[]);
    let mut lost = next
        .recover_children(&oath_store::DeferredCause::none())
        .unwrap();
    lost.sort();
    assert_eq!(lost, children.iter().map(|c| c.id).collect::<Vec<_>>());
    for child in &children {
        let result = agent::result_for_agent(&lab.db.reader().unwrap(), child.id)
            .unwrap()
            .expect("a result");
        assert_eq!(result.status, AgentResultStatus::Lost);
    }
}

// (fault injection): two children whose turns are in flight together when their
// host stops are both lost at the next start, and their parent resumes with
// both results.
#[tokio::test]
async fn children_running_together_when_their_host_stopped_are_all_lost() {
    let lab = Lab::new();
    // Each child asks to read, and waits on the person; answered, each is
    // resumed by a host that stops part way.
    let host = lab.host(&[explore(), explore(), join(), read(), read()]);
    let session_id = host.create_session("understand add").await.unwrap();
    let outcome = host
        .prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Waiting, "{outcome:?}");
    let children = agent::list_children(&lab.db.reader().unwrap(), lab.root(session_id)).unwrap();
    assert_eq!(children.len(), 2);
    for child in &children {
        lab.desk()
            .resolve(
                lab.childs_question(child.id).id,
                ApprovalResolution::AllowedOnce,
                LOCAL_USER,
            )
            .unwrap();
        let turn_id = lab.turns_of(session_id, child.id)[0].id;
        lab.writer
            .commit(
                NewEvent::builder(
                    StreamRef::turn(turn_id),
                    lab.clock.now(),
                    DomainEvent::TurnResumed(oath_core::event::TurnResumed { turn_id }),
                )
                .session(session_id)
                .task(child.task_id)
                .agent(child.id)
                .build(),
                vec![StateMutation::ResumeTurn { turn_id }],
            )
            .unwrap();
    }

    let next = lab.host(&[answer("both were lost")]);
    let mut lost = next
        .recover_children(&oath_store::DeferredCause::none())
        .unwrap();
    lost.sort();
    let mut expected: Vec<AgentId> = children.iter().map(|c| c.id).collect();
    expected.sort();
    assert_eq!(lost, expected);
    for child in &children {
        lab.assert_ended(child.id, AgentResultStatus::Lost, TaskStatus::Failed);
    }
    let resumed = next.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.assistant_message.as_deref(), Some("both were lost"));
    let seen = lab.observation(session_id, lab.root(session_id), "agents.join");
    assert_eq!(seen.matches("ended LOST").count(), 2, "{seen}");
}

// (fault injection): a child waiting durably for its parent's answer is not
// lost when its host stops; the next host leaves it waiting, and once its
// parent, resumed there, answers and joins again, it resumes with the answer
// and finishes.
#[tokio::test]
async fn a_child_waiting_for_an_answer_survives_its_host_and_resumes_when_answered() {
    let ask = |root: AgentId| {
        call(
            "agents.message",
            serde_json::json!({ "to": root.to_string(), "type": "QUESTION",
                                "body": "which file should I read?", "await_answer": true }),
        )
    };
    let reply = |child: AgentId, question: oath_core::ids::AgentMessageId| {
        call(
            "agents.message",
            serde_json::json!({ "to": child.to_string(), "type": "ANSWER",
                                "body": "src/lib.rs", "in_reply_to": question.to_string() }),
        )
    };
    // The root, woken by its child's question, asks to read and waits on the
    // person; its host stops there.
    let first = |root: AgentId| vec![explore(), join(), ask(root), read()];
    // What the next host answers with once the person has.
    let then = |child: AgentId, task: TaskId, question| {
        let mut turns = vec![reply(child, question), join()];
        turns.extend(complete(task));
        turns.push(answer("it read src/lib.rs"));
        turns
    };
    let mut root: AgentId = AgentId::generate();
    let mut found = None;
    for _ in 0..4 {
        let lab = Lab::new();
        let host = lab.host(&first(root));
        let session_id = host.create_session("understand add").await.unwrap();
        let _ = host
            .prompt(session_id, "find add", Cancellation::new())
            .await;
        let learned = lab.root(session_id);
        if learned == root {
            found = Some((lab, session_id));
            break;
        }
        root = learned;
    }
    let (lab, session_id) = found.expect("the root's identity settled");
    let child = lab.only_child(session_id);
    let waiting = lab.turns_of(session_id, child.id);
    assert_eq!(
        waiting[0].status,
        TurnStatus::Waiting,
        "it waits for its answer"
    );
    let question = lab
        .events(session_id)
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::TurnWaiting(w) if e.agent_id == Some(child.id) => w.message_id,
            _ => None,
        })
        .expect("its wait names its question");

    // A host starting now loses nothing.
    let next = lab.host(&then(child.id, child.task_id, question));
    assert!(
        next.recover_children(&oath_store::DeferredCause::none())
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        lab.turns_of(session_id, child.id)[0].status,
        TurnStatus::Waiting
    );

    // The person answers the root; the root answers its child and joins; the
    // child resumes with the answer and finishes.
    let reader = lab.db.reader().unwrap();
    let root_task = session::get(&reader, session_id)
        .unwrap()
        .unwrap()
        .current_task_id
        .unwrap();
    let asked = approval::list_for_task(&reader, root_task).unwrap();
    drop(reader);
    lab.desk()
        .resolve(asked[0].id, ApprovalResolution::AllowedOnce, LOCAL_USER)
        .unwrap();
    let resumed = next.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(
        resumed.assistant_message.as_deref(),
        Some("it read src/lib.rs")
    );
    lab.assert_ended(
        child.id,
        AgentResultStatus::Completed,
        TaskStatus::Completed,
    );
}

/// A session whose root delegated and then waited on its own question, its
/// child admitted and never run, and a host started over it, which lost the
/// child. Returns the session and the lost child.
async fn a_lost_child(lab: &Lab) -> (SessionId, oath_core::agent::AgentInstance) {
    a_lost_child_under(lab, oath_runtime::InitialTask::new("understand add")).await
}

/// As [`a_lost_child`], its session's task `task`.
async fn a_lost_child_under(
    lab: &Lab,
    task: oath_runtime::InitialTask,
) -> (SessionId, oath_core::agent::AgentInstance) {
    let host = lab.host(&[explore(), read()]);
    let session_id = host.create_session_with(None, task).await.unwrap();
    let outcome = host
        .prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Waiting, "{outcome:?}");
    let child = lab.only_child(session_id);
    lab.host(&[])
        .recover_children(&oath_store::DeferredCause::none())
        .unwrap();
    let lost = agent::get_agent(&lab.db.reader().unwrap(), child.id)
        .unwrap()
        .unwrap();
    assert_eq!(lost.status, AgentStatus::Lost);
    (session_id, lost)
}

/// Answer the root's own question, as the person would.
fn answer_the_roots_question(lab: &Lab, session_id: SessionId) {
    let question = approval::list_pending_for_session(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .into_iter()
        .find(|q| q.requesting_agent_id == lab.root(session_id))
        .expect("the root's question");
    lab.desk()
        .resolve(question.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
        .unwrap();
}

// A restarted child's contract is the lost task's terms as they were, the
// person's term carried with its origin, so it stands at the restarted child's
// `USER_CONSTRAINT` as it stood at the lost one's.
#[tokio::test]
async fn a_restarted_childs_terms_keep_the_origins_the_lost_task_held() {
    use oath_core::task::{ConstraintOrigin, ContractConstraint};
    let lab = Lab::new();
    let (session_id, lost) = a_lost_child_under(
        &lab,
        oath_runtime::InitialTask::new("understand add")
            .with_constraints(vec!["never push on a Friday".to_owned()]),
    )
    .await;
    answer_the_roots_question(&lab, session_id);
    let restart = call(
        "agents.restart",
        serde_json::json!({ "agent_id": lost.id.to_string() }),
    );
    let host = lab.host(&[
        restart,
        answer("restarted it"),
        answer("the restarted child gives up"),
        answer("done"),
        answer("done"),
    ]);
    host.resume(session_id, Cancellation::new()).await.unwrap();

    let reader = lab.db.reader().unwrap();
    let children = agent::list_children(&reader, lab.root(session_id)).unwrap();
    let new = children.iter().find(|c| c.id != lost.id).unwrap();
    let old_task = task::get(&reader, lost.task_id).unwrap().unwrap();
    let new_task = task::get(&reader, new.task_id).unwrap().unwrap();
    assert_eq!(
        old_task.initial_constraints,
        [ContractConstraint::new(
            "never push on a Friday",
            ConstraintOrigin::Person
        )]
    );
    assert_eq!(new_task.initial_constraints, old_task.initial_constraints);
    assert!(
        oath_runtime::situation::user_constraints_fragment(&new_task, &[]).is_some(),
        "the restarted child compiles the person's term at their standing"
    );
}

// The design items 11 and 12: a parent restarts a child its host's death lost,
// as a new instance with a new task that continues the lost one, the lost
// task's delegation copied whole, a fresh view, and a budget no larger than the
// lost one's; the lost task stays FAILED; and the same lost child is restarted
// once.
#[tokio::test]
async fn a_parent_restarts_a_lost_child_as_a_new_task_that_continues_the_old() {
    let lab = Lab::new();
    let (session_id, lost) = a_lost_child(&lab).await;
    answer_the_roots_question(&lab, session_id);
    let restart = call(
        "agents.restart",
        serde_json::json!({ "agent_id": lost.id.to_string() }),
    );
    let host = lab.host(&[
        restart.clone(),
        answer("restarted it"),
        answer("the restarted child gives up"),
        answer("done"),
        answer("done"),
    ]);
    host.resume(session_id, Cancellation::new()).await.unwrap();

    let reader = lab.db.reader().unwrap();
    let children = agent::list_children(&reader, lab.root(session_id)).unwrap();
    assert_eq!(children.len(), 2, "{children:?}");
    let new = children.iter().find(|c| c.id != lost.id).unwrap();
    assert_eq!(new.restart_of, Some(lost.id));
    assert_eq!(
        agent::restart_of(&reader, lost.id).unwrap().map(|a| a.id),
        Some(new.id)
    );
    assert_eq!(new.profile_id, lost.profile_id, "the same profile version");
    assert_ne!(new.workspace_id, lost.workspace_id, "a fresh view");
    let old_task = task::get(&reader, lost.task_id).unwrap().unwrap();
    let new_task = task::get(&reader, new.task_id).unwrap().unwrap();
    assert_eq!(new_task.continues_task_id, Some(old_task.id));
    assert_eq!(new_task.objective, old_task.objective);
    assert_eq!(new_task.deliverable, old_task.deliverable);
    assert_eq!(new_task.success_criteria, old_task.success_criteria);
    assert_eq!(new_task.initial_constraints, old_task.initial_constraints);
    assert_eq!(new_task.context_spec, old_task.context_spec);
    assert_eq!(new_task.capability_request, old_task.capability_request);
    assert_eq!(new_task.workspace_spec, old_task.workspace_spec);
    assert_eq!(new_task.result_schema, old_task.result_schema);
    assert_eq!(
        task::get_state(&reader, old_task.id)
            .unwrap()
            .unwrap()
            .status,
        TaskStatus::Failed,
        "the lost task stays FAILED"
    );
    let budget = |id| {
        oath_store::repository::budget::get(&reader, id)
            .unwrap()
            .unwrap()
            .limits
    };
    let (old_limits, new_limits) = (
        budget(lost.budget_id.unwrap()),
        budget(new.budget_id.unwrap()),
    );
    assert!(
        old_limits.permits_at_least(new_limits),
        "{old_limits:?} vs {new_limits:?}"
    );
    drop(reader);

    let events = lab.events(session_id);
    let admitted = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::AgentAdmitted(a) if a.agent_id == new.id => Some(a.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(admitted.restart_of, Some(lost.id));
    let created = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::TaskCreated(t) if t.task_id == new.task_id => Some(t.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(created.continues_task_id, Some(lost.task_id));
    assert_eq!(
        lab.operations(session_id, lab.root(session_id), "agents.restart"),
        vec![OperationStatus::Completed]
    );

    // Once restarted, it is not restarted again; a child not lost is not
    // restarted at all.
    let again = lab.host(&[
        restart,
        call(
            "agents.restart",
            serde_json::json!({ "agent_id": new.id.to_string() }),
        ),
        answer("refused twice"),
        answer("done"),
    ]);
    again
        .prompt(session_id, "restart them", Cancellation::new())
        .await
        .unwrap();
    let refusals = lab.operations(session_id, lab.root(session_id), "agents.restart");
    assert_eq!(
        refusals,
        vec![
            OperationStatus::Completed,
            OperationStatus::Failed,
            OperationStatus::Failed
        ]
    );
    let said = lab.observation(session_id, lab.root(session_id), "agents.restart");
    assert!(
        said.contains("not LOST") || said.contains("already restarted"),
        "{said}"
    );
}

/// Answer every question of the session's still pending, as the person
/// would.
fn answer_every_question(lab: &Lab, session_id: SessionId) {
    for question in
        approval::list_pending_for_session(&lab.db.reader().unwrap(), session_id).unwrap()
    {
        lab.desk()
            .resolve(question.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
            .unwrap();
    }
}

/// Lose `child` as a host's death in its turn loses it: its question
/// answered, its turn resumed and running when the host stops, and a host
/// started over it.
fn lose_mid_turn(lab: &Lab, session_id: SessionId, child: AgentId) {
    answer_every_question(lab, session_id);
    let turn = lab
        .turns_of(session_id, child)
        .into_iter()
        .find(|t| t.status == TurnStatus::Waiting)
        .expect("the child waits on its question");
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::turn(turn.id),
                lab.clock.now(),
                DomainEvent::TurnResumed(oath_core::event::TurnResumed { turn_id: turn.id }),
            )
            .session(session_id)
            .agent(child)
            .build(),
            vec![StateMutation::ResumeTurn { turn_id: turn.id }],
        )
        .unwrap();
    lab.host(&[])
        .recover_children(&oath_store::DeferredCause::none())
        .unwrap();
}

// Item 12: a chain of losses is restarted at most twice, counted along the
// links each restart's task keeps: a loss that recurs twice is not transient.
#[tokio::test]
async fn a_chain_of_lost_children_is_restarted_at_most_twice() {
    let lab = Lab::new();
    let (session_id, first) = a_lost_child(&lab).await;
    let mut lost = first;
    for restarts in 1..=oath_runtime::agents::RESTART_LIMIT {
        answer_every_question(&lab, session_id);
        // Restarted; whichever agent is asked next reads, and waits on the
        // person, the restarted child among them.
        let host = lab.host(&[
            call(
                "agents.restart",
                serde_json::json!({ "agent_id": lost.id.to_string() }),
            ),
            read(),
            read(),
            read(),
        ]);
        let _ = host.resume(session_id, Cancellation::new()).await;
        let restarted = agent::restart_of(&lab.db.reader().unwrap(), lost.id)
            .unwrap()
            .unwrap_or_else(|| panic!("restart {restarts} was admitted"));
        lose_mid_turn(&lab, session_id, restarted.id);
        lost = agent::get_agent(&lab.db.reader().unwrap(), restarted.id)
            .unwrap()
            .unwrap();
        assert_eq!(lost.status, AgentStatus::Lost, "restart {restarts}");
    }

    answer_every_question(&lab, session_id);
    let host = lab.host(&[
        call(
            "agents.restart",
            serde_json::json!({ "agent_id": lost.id.to_string() }),
        ),
        answer("it is not restarted again"),
        answer("done"),
    ]);
    let _ = host.resume(session_id, Cancellation::new()).await;
    assert!(
        agent::restart_of(&lab.db.reader().unwrap(), lost.id)
            .unwrap()
            .is_none()
    );
    let said = lab.observation(session_id, lab.root(session_id), "agents.restart");
    assert!(said.contains("restarted 2 times"), "{said}");
}
