//! The child agents acceptance criteria, each proved through real sessions driven
//! by the scripted model:
//!
//! 1. a child uses an independent context;
//! 2. a child cannot exceed its parent's grant;
//! 3. the parent consumes a structured result;
//! 4. cancelling the root cancels the child.
//!
//! Each is read back from what the host recorded: each model call's
//! manifest, the grants, the operations and their outcomes, the result and
//! its artifact, and the agents' and tasks' states.

#![allow(dead_code)]

use std::sync::Arc;

use oath_core::agent::AgentResultStatus;
use oath_core::capability::{
    ApprovalResolution, ApprovalStatus, GrantConstraints, GrantSubject, PolicyEffect, PolicyLayer,
    PolicyMatcher, PolicyRule, PolicyScope, ResourceMatch,
};
use oath_core::context::SemanticRole;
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

const SEED: u64 = 12;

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

fn fail(reason: &str) -> serde_json::Value {
    answer(reason)
}

fn structured(value: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "STRUCTURED_OUTPUT", "value": value }]
    })
}

/// The operation ids `agent` requested.
fn operations_of(lab: &Lab, session_id: SessionId, agent: AgentId) -> Vec<String> {
    lab.events(session_id)
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if e.agent_id == Some(agent) => {
                Some(r.operation_id.to_string())
            }
            _ => None,
        })
        .collect()
}

fn manifests_of(
    lab: &Lab,
    session_id: SessionId,
    agent: AgentId,
) -> Vec<oath_core::context::ContextManifest> {
    let reader = lab.db.reader().unwrap();
    session::list_turns(&reader, session_id)
        .unwrap()
        .into_iter()
        .filter(|turn| turn.agent_id == Some(agent))
        .flat_map(|turn| {
            oath_store::repository::inference::list_manifests_for_turn(&reader, turn.id).unwrap()
        })
        .collect()
}

// A child's context is its contract, as its current intent, and its own past.
// Nothing its parent said, did or noted reaches it: not the parent's
// transcript, not the results of the parent's calls, not the parent's working
// memory, and not the parent's events through the history tools.
#[tokio::test]
async fn a_child_uses_an_independent_context() {
    let turns = |child_task: TaskId, _| {
        let mut turns = vec![
            answer("noted"),
            call("inspect.file", serde_json::json!({ "path": "src/lib.rs" })),
            call(
                "memory.note",
                serde_json::json!({ "kind": "TENTATIVE_HYPOTHESIS",
                                    "content": "the parent suspects the zebra module" }),
            ),
            explore(),
            join(),
            call("history.search", serde_json::json!({ "query": "zebra" })),
        ];
        turns.extend(complete(child_task));
        turns.push(answer("done"));
        turns
    };
    let fresh = Lab::without_rules;
    let (child_task, _) = child_ids_after(fresh, &["the zebra is purple", "find add"], turns).await;
    let lab = Lab::without_rules();
    let host = lab.host(&turns(child_task, AgentId::generate()));
    let session_id = host.create_session("understand add").await.unwrap();
    for said in ["the zebra is purple", "find add"] {
        host.prompt(session_id, said, Cancellation::new())
            .await
            .unwrap();
    }
    let root = lab.root(session_id);
    let child = lab.only_child(session_id).id;
    assert_eq!(lab.only_child(session_id).task_id, child_task);

    let parents_calls = operations_of(&lab, session_id, root);
    assert!(!parents_calls.is_empty());
    let manifests = manifests_of(&lab, session_id, child);
    assert!(!manifests.is_empty(), "the child was compiled for");
    for manifest in &manifests {
        let fragments = &manifest.selected_fragments;
        assert!(
            fragments
                .iter()
                .any(|f| f.semantic_role == SemanticRole::AgentContract),
            "its contract is its intent"
        );
        assert!(
            !fragments
                .iter()
                .any(|f| f.semantic_role == SemanticRole::CurrentUser
                    || f.source_ref == "session:transcript"),
            "no word of its parent's conversation"
        );
        assert!(
            !fragments
                .iter()
                .any(|f| f.semantic_role == SemanticRole::WorkingMemory),
            "and none of its parent's working memory: it noted nothing of its own"
        );
        for fragment in fragments {
            assert!(
                !parents_calls
                    .iter()
                    .any(|op| fragment.source_ref.contains(op)),
                "no result of its parent's calls: {}",
                fragment.source_ref
            );
        }
    }
    let child_notes = oath_runtime::working_memory::fragment(&lab.db, child, child_task).unwrap();
    assert!(
        child_notes.is_none(),
        "its parent's working memory is not its own"
    );
    let searched = lab.observation(session_id, child, "history.search");
    assert!(!searched.contains("purple"), "{searched}");
    lab.assert_ended(child, AgentResultStatus::Completed, TaskStatus::Completed);
}

// A child's authority is derived from its parent's and never more. Its grants
// are each derived from a grant of its parent's that delegates, at the same
// scope or narrower, ending with its task. It is never given what its parent
// holds but may not delegate, nor what its parent does not hold, and the broker
// refuses what it was not given: a child cannot run a process, though its
// parent can. `process.exec` is delegable over a child's own view, so what is
// asked for here is a background process, which is never delegable.
#[tokio::test]
async fn a_child_cannot_exceed_its_parents_grant() {
    let lab = Lab::without_rules();
    let host = lab.host(&[
        call(
            "agents.delegate",
            serde_json::json!({ "profile": "explorer", "objective": "x",
                                "capabilities": ["process.spawn_background"] }),
        ),
        explore(),
        join(),
        call(
            "exec",
            serde_json::json!({ "argv": ["/bin/sh", "-c", "touch escaped"], "timeout_ms": 5000 }),
        ),
        fail("I cannot run that"),
        answer("the child could not run it"),
    ]);
    let session_id = host.create_session("understand add").await.unwrap();
    host.prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    let root = lab.root(session_id);
    let child = lab.only_child(session_id).id;
    let reader = lab.db.reader().unwrap();

    // Asking for what the parent may not delegate admits no child.
    let first_delegation = lab
        .events(session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "agents.delegate" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(
        operation::get(&reader, first_delegation)
            .unwrap()
            .unwrap()
            .status,
        OperationStatus::Failed
    );
    // Refused by its parent's grant, which does not delegate, before the
    // profile's ceiling is even asked.
    let refusal = lab
        .events(session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::OperationFailed(f) if f.operation_id == first_delegation => Some(f.error),
            _ => None,
        })
        .unwrap();
    assert!(
        refusal.contains("the grant it would come from cannot be delegated"),
        "{refusal}"
    );

    // Every grant the child held came from one of its parent's that
    // delegates, no wider, ending with its task.
    let parents: Vec<_> = lab
        .events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::CapabilityGrantIssued(issued) => {
                grant::get(&reader, issued.grant_id).unwrap()
            }
            _ => None,
        })
        .collect();
    let of = |subject: AgentId| -> Vec<_> {
        parents
            .iter()
            .filter(|g| g.subject == GrantSubject::Agent(subject))
            .cloned()
            .collect()
    };
    let held = of(child);
    assert!(!held.is_empty());
    for grant in &held {
        let parent = of(root)
            .into_iter()
            .find(|p| Some(p.id) == grant.parent_grant_id)
            .expect("derived from one of its parent's grants");
        assert_eq!(parent.capability, grant.capability);
        assert!(
            parent.delegation_policy.allowed,
            "one its parent may delegate"
        );
        // The same scope, or the child's own view of it for what acts on its
        // files: narrower, never wider.
        if parent.resource_scope != grant.resource_scope {
            let oath_core::capability::ResourceScope::Workspace { workspace_id } =
                grant.resource_scope
            else {
                panic!("a child's grant over no workspace: {grant:?}");
            };
            let view = oath_store::repository::workspace::get(&reader, workspace_id)
                .unwrap()
                .expect("the child's view is recorded");
            assert_eq!(
                parent.resource_scope,
                oath_core::capability::ResourceScope::Workspace {
                    workspace_id: view.parent_workspace_id.expect("a view")
                }
            );
            assert_eq!(view.owner_agent_id, Some(child));
            assert!(grant.capability.to_string().starts_with("filesystem."));
        }
        assert_eq!(grant.lifetime, oath_core::capability::GrantLifetime::Task);
        assert!(!grant.delegation_policy.allowed, "and passes nothing on");
    }
    let names: Vec<String> = held.iter().map(|g| g.capability.to_string()).collect();
    assert!(
        of(root)
            .iter()
            .any(|g| g.capability.to_string() == "process.exec")
    );
    assert!(!names.contains(&"process.exec".to_owned()), "{names:?}");

    // And the broker refuses what it was not given.
    let exec = lab
        .events(session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::ToolCallRequested(r)
                if r.tool_name == "exec" && e.agent_id == Some(child) =>
            {
                Some(r.operation_id)
            }
            _ => None,
        })
        .expect("the child tried");
    assert_ne!(
        operation::get(&reader, exec).unwrap().unwrap().status,
        OperationStatus::Completed
    );
    assert!(lab.events(session_id).iter().any(|e| matches!(&e.payload,
        DomainEvent::CapabilityDenied(d) if d.operation_id == Some(exec))));
    assert!(!lab.dir.path().join("workspace/escaped").exists());
    lab.assert_ended(child, AgentResultStatus::Failed, TaskStatus::Failed);
}

// The child delivers its result as structured output, validated against the
// base schema and the delegation's own `details` schema, and completes its
// task; the host composes and stores the result; the parent's join reads it,
// and its next call is compiled with it as a subagent's result, below the
// parent's own task. A value that fails the delegation's schema is never a
// deliverable, and that child fails.
#[tokio::test]
async fn the_parent_consumes_a_structured_result() {
    let delegate = call(
        "agents.delegate",
        serde_json::json!({ "profile": "explorer", "objective": "find where add is defined",
                            "success_criteria": ["the file is named"],
                            "result_schema": { "type": "object", "required": ["file"],
                                               "additionalProperties": false,
                                               "properties": { "file": { "type": "string" } } },
                            "budget": { "max_calls": 6 } }),
    );
    let deliver = |child_task: TaskId, details: serde_json::Value| {
        vec![
            serde_json::json!({
                "kind": "RESPOND",
                "finish_reason": "TOOL_CALL",
                "items": [
                    { "kind": "STRUCTURED_OUTPUT", "value": {
                        "summary": "add is defined in src/lib.rs",
                        "findings": [{ "claim": "src/lib.rs defines add",
                                       "epistemic_type": "OBSERVATION", "evidence": [] }],
                        "unresolved": [],
                        "details": details
                    } },
                    { "kind": "TOOL_CALL", "call_id": "1", "name": "task.update",
                      "arguments": serde_json::json!({ "task_id": child_task.to_string(),
                                                       "expected_task_state_version": 2,
                                                       "status": "COMPLETED" }).to_string() }
                ]
            }),
            answer("done"),
        ]
    };
    let turns = |child_task: TaskId, _| {
        let mut turns = vec![delegate.clone(), join()];
        turns.extend(deliver(
            child_task,
            serde_json::json!({ "file": "src/lib.rs" }),
        ));
        turns.push(answer("add is in src/lib.rs"));
        turns
    };
    let (child_task, _) = child_ids_after(Lab::without_rules, &["find add"], turns).await;
    let lab = Lab::without_rules();
    let host = lab.host(&turns(child_task, AgentId::generate()));
    let session_id = host.create_session("understand add").await.unwrap();
    let outcome = host
        .prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("add is in src/lib.rs")
    );
    let root = lab.root(session_id);
    let child = lab.only_child(session_id).id;

    // The host's result: what the child delivered, composed and stored.
    let result = agent::result_for_agent(&lab.db.reader().unwrap(), child)
        .unwrap()
        .unwrap();
    assert_eq!(result.status, AgentResultStatus::Completed);
    assert_eq!(result.findings[0].claim, "src/lib.rs defines add");
    let whole: serde_json::Value =
        serde_json::from_slice(&lab.artifacts.get(result.artifact_id).unwrap()).unwrap();
    assert_eq!(
        whole["details"]["file"], "src/lib.rs",
        "its task-specific part"
    );
    assert_eq!(whole["usage"]["model_calls"], 2);

    // Read by the join, and compiled into the parent's next call as a
    // subagent's result, below its own task's standing.
    let seen = lab.observation(session_id, root, "agents.join");
    assert!(seen.contains("add is defined in src/lib.rs"), "{seen}");
    assert!(seen.contains(&result.artifact_id.to_string()), "{seen}");
    let last = manifests_of(&lab, session_id, root).pop().unwrap();
    let shown = last
        .selected_fragments
        .iter()
        .find(|f| f.semantic_role == SemanticRole::AgentResult)
        .expect("the parent's call was compiled with the result");
    assert_eq!(
        shown.context_authority,
        oath_core::context::ContextAuthority::ExternalEvidence
    );
    assert_eq!(
        shown.evidence_authority,
        Some(oath_core::authority::EvidenceAuthority::SubagentInference)
    );
    assert_eq!(
        shown.priority,
        Some(oath_core::context::ContextPriority::WorkingSet),
        "P3 in the turn that joined it, below its own task's anchors"
    );
    // And the turn that waited on it resumed because its result was recorded.
    let recorded = lab
        .events(session_id)
        .into_iter()
        .find(|e| e.event_type.as_str() == "agent.result.recorded")
        .unwrap();
    assert!(lab.events(session_id).iter().any(|e| {
        e.event_type.as_str() == "turn.resumed" && e.causation_id == Some(recorded.id)
    }));

    // A value that breaks the delegation's schema is no deliverable.
    let bad = |child_task: TaskId, _| {
        let mut turns = vec![delegate.clone(), join()];
        turns.extend(deliver(child_task, serde_json::json!({ "line": 1 })));
        turns.push(answer("the child failed"));
        turns
    };
    let (bad_task, _) = child_ids_after(Lab::without_rules, &["find add"], bad).await;
    let lab = Lab::without_rules();
    let host = lab.host(&bad(bad_task, AgentId::generate()));
    let session_id = host.create_session("understand add").await.unwrap();
    host.prompt(session_id, "find add", Cancellation::new())
        .await
        .unwrap();
    let child = lab.only_child(session_id).id;
    lab.assert_ended(child, AgentResultStatus::Failed, TaskStatus::Failed);
}

// Cancelling the root cancels its child. Whether the root's turn waits on a
// child that waits on a person, or the root's own continuation is cancelled as
// the child resumes, the child ends `CANCELLED`, its question withdrawn and its
// call never run, its grants revoked and its view discarded, before the root's
// turn ends.
#[tokio::test]
async fn cancelling_the_root_cancels_the_child() {
    for continuation in [false, true] {
        let lab = Lab::new();
        let host = lab.host(&[explore(), join(), read()]);
        let session_id = host.create_session("understand add").await.unwrap();
        let waiting = host
            .prompt(session_id, "find add", Cancellation::new())
            .await
            .unwrap();
        assert_eq!(waiting.outcome, LoopOutcome::Waiting);
        let child = lab.only_child(session_id).id;

        let ended = if continuation {
            lab.desk()
                .resolve(
                    lab.childs_question(child).id,
                    ApprovalResolution::AllowedOnce,
                    LOCAL_USER,
                )
                .unwrap();
            let cancelled = Cancellation::new();
            cancelled.cancel();
            host.resume(session_id, cancelled).await.unwrap()
        } else {
            host.cancel_waiting(session_id).await.unwrap().unwrap()
        };
        assert_eq!(ended.outcome, LoopOutcome::Cancelled);
        lab.assert_ended(child, AgentResultStatus::Cancelled, TaskStatus::Cancelled);
        assert_eq!(
            lab.operations(session_id, child, "inspect.file"),
            vec![OperationStatus::Cancelled],
            "its call never ran"
        );
        if !continuation {
            assert_eq!(lab.childs_question(child).status, ApprovalStatus::Cancelled);
        }
        let recorded = lab.events(session_id);
        let order: Vec<&str> = recorded
            .iter()
            .map(|e| e.event_type.as_str())
            .filter(|t| matches!(*t, "agent.ended" | "turn.completed"))
            .collect();
        assert_eq!(
            order.last(),
            Some(&"turn.completed"),
            "the root's turn ends after its child: {order:?}"
        );
    }
}

/// The child the script admits, found by a first run of `prompts`.
async fn child_ids_after(
    fresh: impl Fn() -> Lab,
    prompts: &[&str],
    turns: impl Fn(TaskId, AgentId) -> Vec<serde_json::Value>,
) -> (TaskId, AgentId) {
    let task: TaskId = "task_00000000-0000-7000-8000-000000000000".parse().unwrap();
    let agent: AgentId = "agent_00000000-0000-7000-8000-000000000000"
        .parse()
        .unwrap();
    let probe = fresh();
    let host = probe.host(&turns(task, agent));
    let session_id = host.create_session("understand add").await.unwrap();
    for said in prompts {
        let _ = host.prompt(session_id, said, Cancellation::new()).await;
    }
    let child = probe.only_child(session_id);
    (child.task_id, child.id)
}
