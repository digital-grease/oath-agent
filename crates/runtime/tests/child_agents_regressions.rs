//! Regressions for what found, each named after what it protects (conformance
//! record lists them by finding).

#![allow(dead_code)]

use std::sync::Arc;

use oath_core::agent::AgentResultStatus;
use oath_core::capability::{
    ApprovalResolution, GrantConstraints, GrantSubject, PolicyEffect, PolicyLayer, PolicyMatcher,
    PolicyRule, PolicyScope, ResourceMatch,
};
use oath_core::context::SemanticRole;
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
use oath_store::repository::{
    agent, approval, budget, grant, inference, memory, operation, session, task, workspace,
};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

const SEED: u64 = 13;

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

    /// A host whose turns run under the limits `limit` sets.
    fn host_limited(
        &self,
        turns: &[serde_json::Value],
        limit: impl FnOnce(&mut oath_runtime::budget::TurnLimits),
    ) -> InProcessSessionRuntime {
        let mut config = RuntimeConfig::new(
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
        limit(&mut config.limits);
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    /// A rule about `capability`, with `effect`, trusted, from the person.
    fn rule(&self, capability: &str, effect: PolicyEffect) {
        let rule = PolicyRule {
            id: self.writer.ids().next(),
            scope: PolicyScope::Global,
            effect,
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

/// A delegation that asks for no budget: the child takes what is left.
fn explore_unbounded() -> serde_json::Value {
    call(
        "agents.delegate",
        serde_json::json!({ "profile": "explorer", "objective": "find where add is defined" }),
    )
}

/// A delegation that asks for `calls` model calls by name. A delegation that
/// names no budget is given a share of the parent's remainder, divided by its
/// running slots, so a test of what a child is charged or capped names what it
/// is given.
fn explore_with(calls: u64) -> serde_json::Value {
    call(
        "agents.delegate",
        serde_json::json!({ "profile": "explorer", "objective": "find where add is defined",
                            "budget": { "max_calls": calls } }),
    )
}

fn denials_of(
    lab: &Lab,
    session_id: SessionId,
    agent: AgentId,
) -> Vec<oath_core::capability::DenialReason> {
    lab.events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::CapabilityDenied(d) if d.agent_id == agent => Some(d.reason),
            _ => None,
        })
        .collect()
}

// A child is held to its profile's ceiling at use. A trusted rule that allows
// running processes, or one that would ask a person, gives the read-only
// explorer nothing: the broker refuses before minting a grant or asking, and
// the child is not even offered the tool.
#[tokio::test]
async fn a_child_is_held_to_its_profile_ceiling_whatever_policy_allows() {
    for effect in [PolicyEffect::Allow, PolicyEffect::RequireApproval] {
        let lab = Lab::without_rules();
        lab.rule("process.exec", effect);
        let host = lab.host(&[
            explore(),
            join(),
            call(
                "exec",
                serde_json::json!({ "argv": ["/bin/sh", "-c", "touch escaped"], "timeout_ms": 5000 }),
            ),
            answer("I may not"),
            answer("the child could not"),
        ]);
        let session_id = host.create_session("understand add").await.unwrap();
        host.prompt(session_id, "find add", Cancellation::new())
            .await
            .unwrap();
        let child = lab.only_child(session_id);

        assert_eq!(
            denials_of(&lab, session_id, child.id),
            vec![oath_core::capability::DenialReason::AboveProfileCeiling],
            "{effect:?}"
        );
        assert!(
            approval::list_for_task(&lab.db.reader().unwrap(), child.task_id)
                .unwrap()
                .is_empty(),
            "no person is asked to give it what its profile may not hold"
        );
        assert!(
            !lab.events(session_id).iter().any(|e| matches!(&e.payload,
                DomainEvent::CapabilityGrantIssued(g)
                    if g.subject == GrantSubject::Agent(child.id)
                        && g.capability.to_string() == "process.exec")),
            "nothing minted it a grant"
        );
        assert!(!lab.dir.path().join("workspace/escaped").exists());
        assert!(!lab.dir.path().join("state").join("escaped").exists());
    }
}

// A refusal is keyed by the root task of the task tree. After the person
// refuses the parent a read, the child's same read is refused without asking
// again.
#[tokio::test]
async fn a_refusal_suppresses_the_same_request_across_the_task_tree() {
    let lab = Lab::new();
    let host = lab.host(&[
        read(),
        explore(),
        join(),
        read(),
        answer("I may not read it"),
        answer("neither of us may"),
    ]);
    let session_id = host.create_session("understand add").await.unwrap();
    host.prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    let reader = lab.db.reader().unwrap();
    let root_task = session::get(&reader, session_id)
        .unwrap()
        .unwrap()
        .current_task_id
        .unwrap();
    let asked = approval::list_for_task(&reader, root_task).unwrap();
    assert_eq!(asked.len(), 1);
    drop(reader);
    lab.desk()
        .resolve(asked[0].id, ApprovalResolution::Denied, LOCAL_USER)
        .unwrap();
    host.resume(session_id, Cancellation::new()).await.unwrap();

    let child = lab.only_child(session_id);
    assert!(
        approval::list_for_task(&lab.db.reader().unwrap(), child.task_id)
            .unwrap()
            .is_empty(),
        "the child is not asked again"
    );
    assert!(denials_of(&lab, session_id, child.id).iter().any(|r| matches!(r,
        oath_core::capability::DenialReason::ApprovalDenied { approval_id } if *approval_id == asked[0].id)));
}

// A turn that ends without joining a child it delegated, here out of tool
// calls, takes the child with it: one admitted and never run ends `CANCELLED`
// rather than outliving the turn.
#[tokio::test]
async fn a_turn_that_ends_without_joining_cancels_the_child_it_never_ran() {
    let lab = Lab::without_rules();
    let host = lab.host_limited(&[explore(), answer("done")], |limits| {
        limits.max_tool_calls = Some(1);
    });
    let session_id = host.create_session("understand add").await.unwrap();
    let outcome = host
        .prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted, "{outcome:?}");
    let child = lab.only_child(session_id).id;
    lab.assert_ended(child, AgentResultStatus::Cancelled, TaskStatus::Cancelled);
    assert!(
        !lab.events(session_id)
            .iter()
            .any(|e| e.event_type.as_str() == "agent.started"),
        "it never ran"
    );
}

// A turn that waited on a question and a child, and is asked the question again
// on resuming, keeps waiting for the child too, and its join still shows the
// child's result once it runs.
#[tokio::test]
async fn a_held_join_keeps_its_children_when_its_turn_waits_again() {
    let both = |_: TaskId| {
        serde_json::json!({
            "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [
                { "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                  "arguments": serde_json::json!({ "path": "src/lib.rs" }).to_string() },
                { "kind": "TOOL_CALL", "call_id": "2", "name": "agents.join",
                  "arguments": "{}" }
            ]
        })
    };
    let turns = |child_task: TaskId, _| {
        let mut turns = vec![explore(), both(child_task)];
        turns.extend(complete(child_task));
        turns.push(answer("read it, and the child found add"));
        turns
    };
    let (child_task, _) = child_ids(Lab::new, turns).await;
    let lab = Lab::new();
    let host = lab.host(&turns(child_task, AgentId::generate()));
    let session_id = host.create_session("understand add").await.unwrap();
    host.prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    let child = lab.only_child(session_id).id;
    lab.assert_ended(child, AgentResultStatus::Completed, TaskStatus::Completed);

    // Answered, but the grant the answer gave is gone before the turn
    // resumes, so its read is asked again.
    let root = lab.root(session_id);
    let reader = lab.db.reader().unwrap();
    let root_task = session::get(&reader, session_id)
        .unwrap()
        .unwrap()
        .current_task_id
        .unwrap();
    let first = approval::list_for_task(&reader, root_task)
        .unwrap()
        .remove(0);
    drop(reader);
    lab.desk()
        .resolve(first.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
        .unwrap();
    let granted = oath_store::SqliteEventStore::from_writer(&lab.writer)
        .read(&EventQuery::default())
        .unwrap()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::CapabilityGrantIssued(g)
                if g.issued_by
                    == oath_core::capability::GrantIssuer::Approval {
                        approval_id: first.id,
                    } =>
            {
                Some(g.grant_id)
            }
            _ => None,
        })
        .expect("the answer granted the read");
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(granted),
                lab.clock.now(),
                DomainEvent::CapabilityGrantRevoked(oath_core::event::CapabilityGrantRevoked {
                    grant_id: granted,
                    reason: "a test takes it back".into(),
                }),
            )
            .build(),
            vec![StateMutation::RevokeCapabilityGrant { grant_id: granted }],
        )
        .unwrap();
    let again = host.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(again.outcome, LoopOutcome::Waiting);
    assert_eq!(
        again.waiting_on_agents,
        vec![child],
        "it still waits for its child"
    );

    let second = approval::list_for_task(&lab.db.reader().unwrap(), root_task)
        .unwrap()
        .into_iter()
        .find(|a| a.id != first.id)
        .expect("asked again");
    lab.desk()
        .resolve(second.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
        .unwrap();
    host.resume(session_id, Cancellation::new()).await.unwrap();
    let seen = lab.observation(session_id, root, "agents.join");
    assert!(seen.contains("add is defined in src/lib.rs"), "{seen}");
}

// A child whose turn had ended when its host stopped, before its result was
// recorded, was not in flight; the next start records the result its task
// earned, not `LOST`.
#[tokio::test]
async fn a_child_whose_turn_ended_before_its_host_stopped_is_not_lost() {
    let lab = Lab::new();
    let host = lab.host(&[explore(), join(), read()]);
    let session_id = host.create_session("understand add").await.unwrap();
    host.prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    let child = lab.only_child(session_id);
    let turn_id = lab.turns_of(session_id, child.id)[0].id;
    // Its turn ends, and its host stops before ending it.
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::turn(turn_id),
                lab.clock.now(),
                DomainEvent::TurnCompleted(oath_core::event::TurnCompleted {
                    turn_id,
                    status: TurnStatus::Completed,
                    outcome: LoopOutcome::TurnComplete,
                    ending: None,
                    usage: None,
                }),
            )
            .session(session_id)
            .task(child.task_id)
            .agent(child.id)
            .build(),
            vec![StateMutation::CompleteTurn {
                turn_id,
                status: TurnStatus::Completed,
            }],
        )
        .unwrap();
    assert!(
        lab.host(&[])
            .recover_children(&oath_store::DeferredCause::none())
            .unwrap()
            .is_empty(),
        "none lost"
    );
    lab.assert_ended(child.id, AgentResultStatus::Failed, TaskStatus::Failed);
}

// What a child spends comes out of the turn that delegated it. A root allowed
// four model calls makes two, its child two, and the root has none left.
#[tokio::test]
async fn a_turn_is_charged_what_its_children_spent() {
    let turns = |child_task: TaskId, _| {
        let mut turns = vec![explore_with(3), join()];
        turns.extend(complete(child_task));
        turns.push(answer("one call too many"));
        turns
    };
    let limited = |limits: &mut oath_runtime::budget::TurnLimits| {
        limits.resources.max_calls = Some(4);
    };
    let task: TaskId = "task_00000000-0000-7000-8000-000000000000".parse().unwrap();
    let probe = Lab::without_rules();
    let host = probe.host_limited(&turns(task, AgentId::generate()), limited);
    let session_id = host.create_session("understand add").await.unwrap();
    let _ = host
        .prompt(session_id, "find add", Cancellation::new())
        .await;
    let child_task = probe.only_child(session_id).task_id;

    let lab = Lab::without_rules();
    let host = lab.host_limited(&turns(child_task, AgentId::generate()), limited);
    let session_id = host.create_session("understand add").await.unwrap();
    let outcome = host
        .prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    let child = lab.only_child(session_id).id;
    lab.assert_ended(child, AgentResultStatus::Completed, TaskStatus::Completed);
    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted, "{outcome:?}");
    assert_eq!(outcome.model_calls, 2, "its own two, and its child's two");
}

// A child's limits are capped when it starts at what its parent's turn has left
// then. A parent of five calls that delegated after one and went on to make
// another leaves its child three, though four were given it at admission.
#[tokio::test]
async fn a_child_is_capped_at_start_by_what_its_parents_turn_has_left() {
    let search = || call("history.search", serde_json::json!({ "query": "add" }));
    let lab = Lab::without_rules();
    let task: TaskId = "task_00000000-0000-7000-8000-000000000000".parse().unwrap();
    let mut turns = vec![
        explore_with(4),
        answer("a child is looking"),
        search(),
        search(),
        search(),
    ];
    turns.extend(complete(task));
    turns.push(answer("over"));
    let host = lab.host_limited(&turns, |limits| limits.resources.max_calls = Some(5));
    let session_id = host.create_session("understand add").await.unwrap();
    host.prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    let child = lab.only_child(session_id);
    let given = budget::get(&lab.db.reader().unwrap(), child.budget_id.unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(given.limits.max_calls, Some(4), "given four at admission");
    lab.assert_ended(child.id, AgentResultStatus::Failed, TaskStatus::Failed);
    let calls = lab
        .events(session_id)
        .iter()
        .filter(|e| {
            e.agent_id == Some(child.id) && e.event_type.as_str() == "inference.invocation.started"
        })
        .count();
    assert_eq!(calls, 3, "and allowed three when it started");
}

// The root's history tools read its own past, not its children's: what a child
// did reaches its parent only as its result.
#[tokio::test]
async fn the_roots_history_does_not_hold_its_childrens_events() {
    let lab = Lab::without_rules();
    let host = lab.host(&[
        explore(),
        join(),
        answer("xylophone7"),
        call(
            "history.search",
            serde_json::json!({ "query": "xylophone7" }),
        ),
        answer("done"),
    ]);
    let session_id = host.create_session("understand add").await.unwrap();
    host.prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    let seen = lab.observation(session_id, lab.root(session_id), "history.search");
    assert!(
        seen.starts_with("1 matching"),
        "only its own search: {seen}"
    );
}

// A join that failed showed no child's result, and is compiled as the tool
// failure it is, not as a subagent's inference.
#[tokio::test]
async fn a_failed_join_is_not_compiled_as_a_childs_result() {
    let lab = Lab::without_rules();
    let host = lab.host(&[
        call(
            "agents.join",
            serde_json::json!({ "agent_ids": ["agent_00000000-0000-7000-8000-000000000001"] }),
        ),
        answer("no such child"),
    ]);
    let session_id = host.create_session("understand add").await.unwrap();
    host.prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    let root = lab.root(session_id);
    let reader = lab.db.reader().unwrap();
    let last = session::list_turns(&reader, session_id)
        .unwrap()
        .into_iter()
        .filter(|t| t.agent_id == Some(root))
        .flat_map(|t| inference::list_manifests_for_turn(&reader, t.id).unwrap())
        .last()
        .unwrap();
    let shown = last
        .selected_fragments
        .iter()
        .find(|f| f.source_ref.ends_with("(agents.join)"))
        .expect("the failed join was shown");
    assert_eq!(shown.semantic_role, SemanticRole::ToolObservation);
}

// The files a delegation offers its child are compiled into the child's
// context, read through its own authority from its view.
#[tokio::test]
async fn a_childs_offered_files_are_compiled_from_its_view() {
    let lab = Lab::without_rules();
    let host = lab.host(&[
        call(
            "agents.delegate",
            serde_json::json!({ "profile": "explorer", "objective": "explain add",
                                "files": ["src/lib.rs"], "budget": { "max_calls": 3 } }),
        ),
        join(),
        answer("I read it"),
        answer("done"),
    ]);
    let session_id = host.create_session("understand add").await.unwrap();
    host.prompt(session_id, "explain add", Cancellation::new())
        .await
        .unwrap();
    let child = lab.only_child(session_id).id;
    let reader = lab.db.reader().unwrap();
    let manifest = session::list_turns(&reader, session_id)
        .unwrap()
        .into_iter()
        .filter(|t| t.agent_id == Some(child))
        .flat_map(|t| inference::list_manifests_for_turn(&reader, t.id).unwrap())
        .next()
        .expect("the child was compiled for");
    let offered = manifest
        .selected_fragments
        .iter()
        .find(|f| f.source_ref == "offered:src/lib.rs")
        .expect("the offered file is in its context");
    assert_eq!(offered.kind, oath_core::context::FragmentKind::Code);
    assert_eq!(
        offered.priority,
        Some(oath_core::context::ContextPriority::WorkingSet)
    );
}

// A child's memory proposal goes through the pipeline as a subagent's
// inference, and its result names it.
#[tokio::test]
async fn a_childs_proposal_is_a_subagents_inference_named_in_its_result() {
    let lab = Lab::without_rules();
    let host = lab.host(&[
        explore(),
        join(),
        call(
            "memory.propose",
            serde_json::json!({ "content": "add lives in src/lib.rs", "type": "FACT" }),
        ),
        answer("proposed it"),
        answer("done"),
    ]);
    let session_id = host.create_session("understand add").await.unwrap();
    host.prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    let child = lab.only_child(session_id).id;
    let reader = lab.db.reader().unwrap();
    let proposals = memory::proposals_for_session(&reader, session_id, None).unwrap();
    assert_eq!(proposals.len(), 1);
    assert_eq!(
        proposals[0].authority,
        oath_core::authority::EvidenceAuthority::SubagentInference
    );
    let result = agent::result_for_agent(&reader, child).unwrap().unwrap();
    assert_eq!(result.memory_proposals, vec![proposals[0].id]);
}

// A finding's evidence resolves against the session's ledger. A citation of the
// child's own read is kept; one of the call that wrote its working-memory note
// is not evidence, and is counted unresolved.
#[tokio::test]
async fn a_findings_evidence_keeps_what_the_child_read_and_drops_its_notes() {
    let placeholder = "event_00000000-0000-7000-8000-000000000000".to_owned();
    let turns = |child_task: TaskId, cited_read: String, noted: String| {
        vec![
            explore(),
            join(),
            call(
                "memory.note",
                serde_json::json!({ "kind": "PRIVATE_NOTE", "content": "look in src" }),
            ),
            read(),
            serde_json::json!({
                "kind": "RESPOND", "finish_reason": "TOOL_CALL",
                "items": [
                    { "kind": "STRUCTURED_OUTPUT", "value": {
                        "summary": "add is defined in src/lib.rs",
                        "findings": [{
                            "claim": "src/lib.rs defines add",
                            "epistemic_type": "OBSERVATION",
                            "evidence": [
                                { "kind": "EVENT", "id": cited_read },
                                { "kind": "EVENT", "id": noted }
                            ]
                        }],
                        "unresolved": []
                    } },
                    { "kind": "TOOL_CALL", "call_id": "1", "name": "task.update",
                      "arguments": serde_json::json!({ "task_id": child_task.to_string(),
                                                       "expected_task_state_version": 2,
                                                       "status": "COMPLETED" }).to_string() }
                ]
            }),
            answer("done"),
            answer("found it"),
        ]
    };
    // A first run finds the child's task, then the events it will cite.
    let task: TaskId = "task_00000000-0000-7000-8000-000000000000".parse().unwrap();
    let find = |lab: &Lab, session_id: SessionId| {
        let child = lab.only_child(session_id);
        let events = lab.events(session_id);
        let read_op = events
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r)
                    if r.tool_name == "inspect.file" && e.agent_id == Some(child.id) =>
                {
                    Some(r.operation_id)
                }
                _ => None,
            })
            .unwrap();
        let read = events
            .iter()
            .find(|e| {
                matches!(&e.payload,
                DomainEvent::OperationCompleted(c) if c.operation_id == read_op)
            })
            .unwrap()
            .id;
        let noted = events
            .iter()
            .find(|e| {
                matches!(&e.payload,
                DomainEvent::ToolCallRequested(r) if r.tool_name == "memory.note")
            })
            .unwrap()
            .id;
        (child.task_id, read.to_string(), noted.to_string())
    };
    let probe = Lab::without_rules();
    let host = probe.host(&turns(task, placeholder.clone(), placeholder));
    let session_id = host.create_session("understand add").await.unwrap();
    let _ = host
        .prompt(session_id, "find add", Cancellation::new())
        .await;
    let (child_task, read, noted) = find(&probe, session_id);

    let lab = Lab::without_rules();
    let host = lab.host(&turns(child_task, read.clone(), noted));
    let session_id = host.create_session("understand add").await.unwrap();
    host.prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    let child = lab.only_child(session_id).id;
    let result = agent::result_for_agent(&lab.db.reader().unwrap(), child)
        .unwrap()
        .unwrap();
    assert_eq!(result.status, AgentResultStatus::Completed);
    let finding = &result.findings[0];
    assert_eq!(
        finding.evidence_refs,
        vec![oath_core::memory::EvidenceRef::Event(read.parse().unwrap())],
        "its read is evidence"
    );
    assert_eq!(finding.unresolved_evidence, 1, "its note is not");
}
