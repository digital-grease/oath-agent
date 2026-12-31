//! Admitting a child.
//!
//! Through real sessions driven by the scripted model, read back from the
//! records: an admitted child has its own task, instance, budget carved from
//! its parent's, grants derived from its parent's and a read-only snapshot
//! view, all committed together; and each admission check refuses with its
//! own reason, recording nothing but the operation's failure.

use std::sync::Arc;

use oath_core::agent::AgentStatus;
use oath_core::capability::{GrantIssuer, GrantLifetime, GrantStatus, GrantSubject};
use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::SessionId;
use oath_core::time::{FixedClock, Timestamp};
use oath_core::workspace::{WorkspaceMode, WorkspaceStatus};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{agent, budget, grant, session, task, workspace};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

fn answer(text: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }]
    })
}

fn delegate(arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{
            "kind": "TOOL_CALL",
            "call_id": "1",
            "name": "agents.delegate",
            "arguments": arguments.to_string()
        }]
    })
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace/src")).unwrap();
        std::fs::write(dir.path().join("workspace/src/lib.rs"), "pub fn add() {}\n").unwrap();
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
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    fn host(
        &self,
        turns: &[serde_json::Value],
        views: bool,
        native: bool,
    ) -> InProcessSessionRuntime {
        self.host_granting(turns, views, native, tool_capabilities())
    }

    fn host_granting(
        &self,
        turns: &[serde_json::Value],
        views: bool,
        native: bool,
        capabilities: Vec<&str>,
    ) -> InProcessSessionRuntime {
        let mut config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns, "structured_output": native })
                    .to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(capabilities)
        .unwrap()
        // A turn bounded on its calls, as a person's `[turn]` or an
        // evaluation bounds one, so a child can ask for more than remains;
        // a watched turn has no call limit by default.
        .with_limits(oath_runtime::budget::TurnLimits::unattended());
        if views {
            config = config.with_state_dir(self.dir.path().join("state"));
        }
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn events(&self, session_id: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session_id))
            .unwrap()
    }

    /// What the last `agents.delegate` returned, or why it failed.
    fn delegated(&self, session_id: SessionId) -> (bool, String) {
        let events = self.events(session_id);
        let operation = events
            .iter()
            .rev()
            .find_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == "agents.delegate" => {
                    Some(r.operation_id)
                }
                _ => None,
            })
            .expect("agents.delegate was called");
        events
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                    Some((true, format!("{:?}", c.observation)))
                }
                // Failed, cancelled or unknown.
                payload => payload
                    .operation_ending()
                    .filter(|(id, _, _)| *id == operation)
                    .map(|(_, _, error)| (false, error.to_owned())),
            })
            .expect("it finished")
    }
}

fn explore() -> serde_json::Value {
    serde_json::json!({ "profile": "explorer", "objective": "find where add is defined",
                        "success_criteria": ["the file is named"],
                        "budget": { "max_calls": 4 } })
}

// An admitted child is its task, its instance at `ADMITTED`, its budget, its
// grants and its view, committed together, all under its parent. The child then
// runs, when the host joins it for its parent, and gives up; what admission
// made is read back from the records that outlive it.
#[tokio::test]
async fn an_admitted_child_has_its_own_task_budget_grants_and_read_only_view() {
    let lab = Lab::new();
    let host = lab.host(
        &[
            delegate(explore()),
            answer("delegated"),
            answer("I give up"),
            answer("it gave up"),
        ],
        true,
        true,
    );
    let session_id = host.create_session("understand add").await.unwrap();
    host.prompt(session_id, "delegate the search", Cancellation::new())
        .await
        .unwrap();
    let (ok, said) = lab.delegated(session_id);
    assert!(ok, "{said}");

    let reader = lab.db.reader().unwrap();
    let stored = session::get(&reader, session_id).unwrap().unwrap();
    let root = stored.root_agent_id.unwrap();
    let children = agent::list_children(&reader, root).unwrap();
    assert_eq!(children.len(), 1);
    let child = &children[0];
    let admitted = lab
        .events(session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::AgentAdmitted(a) if a.agent_id == child.id => Some(a),
            _ => None,
        })
        .expect("admitted");
    assert_eq!(admitted.parent_agent_id, Some(root));
    assert_eq!(admitted.depth, 1);
    assert_eq!(child.status, AgentStatus::Failed, "and later gave up");
    assert_eq!(child.lineage.depth, 1);
    assert_eq!(child.lineage.root_agent_id, root);
    assert!(said.contains(&child.id.to_string()), "{said}");

    let contract = task::get(&reader, child.task_id).unwrap().unwrap();
    assert_eq!(contract.parent_task_id, stored.current_task_id);
    assert_eq!(contract.assigned_agent_id, Some(child.id));
    assert_eq!(contract.objective, "find where add is defined");
    assert_eq!(contract.workspace_spec.mode, WorkspaceMode::SnapshotRo);
    assert!(contract.result_schema.is_some(), "the base result schema");

    // Its budget, carved from its parent's.
    let carved = budget::get(&reader, child.budget_id.unwrap())
        .unwrap()
        .unwrap();
    let parent_budget = agent::get_agent(&reader, root).unwrap().unwrap().budget_id;
    assert_eq!(carved.parent_budget_id, parent_budget);
    assert_eq!(carved.limits.max_calls, Some(4));
    assert_eq!(
        carved.limits.max_children,
        Some(0),
        "a child delegates nothing"
    );
    assert!(
        carved.limits.max_wall_time_ms.is_some(),
        "a child's wall time is bounded"
    );
    assert_eq!(contract.budget_id, child.budget_id);

    // Its grants: derived from its parent's, its own, for its task, and only
    // what the explorer's ceiling and its parent's delegable grants allow.
    let grants: Vec<_> = lab
        .events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::CapabilityGrantIssued(issued)
                if issued.subject == GrantSubject::Agent(child.id) =>
            {
                grant::get(&reader, issued.grant_id).unwrap()
            }
            _ => None,
        })
        .collect();
    let mut names: Vec<String> = grants.iter().map(|g| g.capability.to_string()).collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "agents.message",
            "artifact.read",
            "browser.read",
            "filesystem.read",
            "history.read",
            "memory.note",
            "memory.propose",
            "memory.read"
        ]
    );
    for g in &grants {
        assert_eq!(g.lifetime, GrantLifetime::Task);
        assert!(matches!(g.issued_by, GrantIssuer::Delegation { .. }));
        assert!(g.parent_grant_id.is_some());
        assert!(!g.delegation_policy.allowed, "a child passes nothing on");
        assert_eq!(g.status, GrantStatus::Revoked, "revoked when it ended");
    }

    // Its view: a read-only snapshot, recorded, and discarded when it ended.
    let view = workspace::get(&reader, child.workspace_id.unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(view.mode, WorkspaceMode::SnapshotRo);
    assert_eq!(view.status, WorkspaceStatus::Discarded);
    assert_eq!(view.owner_agent_id, Some(child.id));

    // And the admission's events, committed together.
    let recorded = lab.events(session_id);
    let names: Vec<&str> = recorded
        .iter()
        .map(|e| e.event_type.as_str())
        .filter(|n| matches!(*n, "task.created" | "agent.admitted" | "budget.allocated"))
        .collect();
    assert_eq!(
        names,
        vec!["task.created", "budget.allocated", "agent.admitted"]
    );
}

// Each check refuses in its own words and records no child.
#[tokio::test]
async fn admission_refuses_with_its_own_reason_and_records_no_child() {
    for (case, arguments, views, native, expected) in [
        (
            "an unknown profile",
            serde_json::json!({ "profile": "wizard", "objective": "x" }),
            true,
            true,
            "no profile",
        ),
        (
            "more than remains",
            serde_json::json!({ "profile": "explorer", "objective": "x",
                                "budget": { "max_calls": 10_000 } }),
            true,
            true,
            "remain",
        ),
        (
            "a constraint the task does not hold",
            serde_json::json!({ "profile": "explorer", "objective": "x",
                                "constraints": ["constraint_00000000-0000-7000-8000-000000000001"] }),
            true,
            true,
            "not one of this task's active constraints",
        ),
        (
            // The root's own profile is stored, and is not one a child is made
            // from.
            "the root's profile",
            serde_json::json!({ "profile": "root", "objective": "x" }),
            true,
            true,
            "no profile",
        ),
        (
            "a name that is no capability",
            serde_json::json!({ "profile": "explorer", "objective": "x",
                                "capabilities": ["nonsense"] }),
            true,
            true,
            "is not a capability",
        ),
        (
            // What the parent may not delegate, refused by name.
            "a capability its parent may not delegate",
            serde_json::json!({ "profile": "explorer", "objective": "x",
                                "capabilities": ["process.exec"] }),
            true,
            true,
            "cannot be delegated",
        ),
        (
            "no route producing structured output natively",
            serde_json::json!({ "profile": "explorer", "objective": "x" }),
            true,
            false,
            "natively",
        ),
    ] {
        let lab = Lab::new();
        let host = lab.host(&[delegate(arguments), answer("refused")], views, native);
        let session_id = host.create_session("refuse").await.unwrap();
        host.prompt(session_id, "delegate", Cancellation::new())
            .await
            .unwrap();
        let (ok, said) = lab.delegated(session_id);
        assert!(!ok, "{case}: {said}");
        assert!(said.contains(expected), "{case}: {said}");
        let reader = lab.db.reader().unwrap();
        let root = session::get(&reader, session_id)
            .unwrap()
            .unwrap()
            .root_agent_id
            .unwrap();
        assert!(
            agent::list_children(&reader, root).unwrap().is_empty(),
            "{case}: no child recorded"
        );
    }
}

// A child delegated while another has not ended is admitted, not refused; the
// running slots decide when it runs, not whether it is admitted. (refused it:
// one child ran at a time.)
#[tokio::test]
async fn a_second_child_is_admitted_while_the_first_has_not_ended() {
    let lab = Lab::new();
    let host = lab.host(
        &[
            delegate(explore()),
            delegate(explore()),
            answer("two at once"),
        ],
        true,
        true,
    );
    let session_id = host.create_session("twice").await.unwrap();
    host.prompt(session_id, "delegate twice", Cancellation::new())
        .await
        .unwrap();
    let (ok, said) = lab.delegated(session_id);
    assert!(ok, "{said}");
    let reader = lab.db.reader().unwrap();
    let root = session::get(&reader, session_id)
        .unwrap()
        .unwrap()
        .root_agent_id
        .unwrap();
    assert_eq!(agent::list_children(&reader, root).unwrap().len(), 2);
}

// A host that makes no views offers no delegation, and an agent without
// `agents.spawn` is refused by the broker.
#[tokio::test]
async fn delegation_needs_a_host_that_makes_views_and_the_spawn_capability() {
    let lab = Lab::new();
    let host = lab.host(&[delegate(explore()), answer("cannot")], false, true);
    let session_id = host.create_session("no views").await.unwrap();
    host.prompt(session_id, "delegate", Cancellation::new())
        .await
        .unwrap();
    assert!(
        !lab.events(session_id)
            .iter()
            .any(|e| e.event_type.as_str() == "agent.admitted")
    );

    let lab = Lab::new();
    let without: Vec<&str> = tool_capabilities()
        .into_iter()
        .filter(|c| *c != "agents.spawn")
        .collect();
    let host = lab.host_granting(
        &[delegate(explore()), answer("refused")],
        true,
        true,
        without,
    );
    let session_id = host.create_session("no spawn").await.unwrap();
    host.prompt(session_id, "delegate", Cancellation::new())
        .await
        .unwrap();
    let (ok, said) = lab.delegated(session_id);
    assert!(!ok);
    assert!(said.contains("agents.spawn"), "{said}");
}

// A child is never given what its parent does not hold. A root without
// `memory.read` cannot hand it on, and asking for it by name is refused saying
// so.
#[tokio::test]
async fn a_capability_the_parent_does_not_hold_is_refused_by_name() {
    let lab = Lab::new();
    let without: Vec<&str> = tool_capabilities()
        .into_iter()
        .filter(|c| *c != "memory.read")
        .collect();
    let host = lab.host_granting(
        &[
            delegate(serde_json::json!({ "profile": "explorer", "objective": "x",
                                         "capabilities": ["memory.read"] })),
            answer("refused"),
        ],
        true,
        true,
        without,
    );
    let session_id = host.create_session("refuse").await.unwrap();
    host.prompt(session_id, "delegate", Cancellation::new())
        .await
        .unwrap();
    let (ok, said) = lab.delegated(session_id);
    assert!(!ok);
    assert!(said.contains("is not held"), "{said}");
}
