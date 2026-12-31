//! The records adds: budgets, agent results with their findings, working
//! memory, a delegated task's contract fields, and the agent a turn belongs to.
//! Each is written through the event writer and read back whole.

use crate::common;

use common::{Bootstrap, Harness};

use oath_core::agent::{
    AgentInstance, AgentLineage, AgentResult, AgentResultStatus, AgentStatus, AgentUsage,
    EpistemicType, Finding,
};
use oath_core::artifact::ArtifactKind;
use oath_core::budget::{Budget, BudgetOwner, ResourceLimits};
use oath_core::ids::{ArtifactId, TaskConstraintId};
use oath_core::memory::{
    EvidenceRef, UnitInterval, WorkingMemoryItem, WorkingMemoryKind, WorkingMemoryStatus,
};
use oath_core::session::{Turn, TurnStatus};
use oath_core::task::{ContextSpec, RequestedCapability, Task, WorkspaceSpec};
use oath_core::workspace::WorkspaceMode;
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::{agent, budget, session, task, working_memory};
use oath_store::{EventStore as _, StateMutation, StoreError};

fn commit(h: &Harness, b: Bootstrap, mutations: Vec<StateMutation>) -> Result<(), StoreError> {
    h.writer
        .commit(h.user_message(b.session_id, "records"), mutations)
        .map(|_| ())
}

fn artifact(h: &Harness, bytes: &[u8]) -> ArtifactId {
    h.artifacts
        .put(
            bytes,
            PutRequest::new(ArtifactKind::Blob, "application/json"),
        )
        .expect("store an artifact")
        .id
}

fn child(h: &Harness, b: Bootstrap) -> AgentInstance {
    let reader = h.db.reader().unwrap();
    let root = agent::get_agent(&reader, b.agent_id).unwrap().unwrap();
    AgentInstance {
        restart_of: None,
        id: h.world.next_id(),
        profile_id: b.profile_id,
        principal_id: b.principal_id,
        session_id: b.session_id,
        task_id: b.task_id,
        lineage: AgentLineage::root(root.id).child_of(root.id),
        status: AgentStatus::Admitted,
        budget_id: None,
        workspace_id: None,
        created_at: h.now(),
        completed_at: None,
    }
}

// A budget holds limits only, every dimension and its owner survive storage,
// and a child's names the budget it was carved from.
#[test]
fn a_budget_keeps_every_limit_its_owner_and_its_parent() {
    let h = Harness::new();
    let b = h.bootstrap();
    let parent = Budget {
        id: h.world.next_id(),
        owner: BudgetOwner::Agent(b.agent_id),
        parent_budget_id: None,
        limits: ResourceLimits {
            max_cost_micros: Some(9),
            max_input_tokens: Some(8),
            max_output_tokens: Some(7),
            max_calls: Some(6),
            max_tool_calls: Some(5),
            max_wall_time_ms: Some(4),
            max_children: Some(3),
            max_concurrency: Some(2),
            max_external_calls: Some(1),
        },
        max_no_progress_iterations: None,
        created_at: h.now(),
    };
    let child_budget = Budget {
        id: h.world.next_id(),
        owner: BudgetOwner::Task(b.task_id),
        parent_budget_id: Some(parent.id),
        limits: ResourceLimits {
            max_calls: Some(2),
            ..ResourceLimits::default()
        },
        max_no_progress_iterations: None,
        created_at: h.now(),
    };
    commit(
        &h,
        b,
        vec![
            StateMutation::InsertBudget(Box::new(parent.clone())),
            StateMutation::InsertBudget(Box::new(child_budget.clone())),
        ],
    )
    .unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(
        budget::get(&reader, parent.id).unwrap(),
        Some(parent.clone())
    );
    assert_eq!(
        budget::children(&reader, parent.id).unwrap(),
        vec![child_budget]
    );
}

// A result keeps its base and its findings, in order, with what each cites and
// how many of its references did not resolve.
#[test]
fn a_result_keeps_its_findings_in_order_with_their_evidence() {
    let h = Harness::new();
    let b = h.bootstrap();
    let instance = child(&h, b);
    let stored = artifact(&h, b"{\"summary\":\"done\"}");
    let cited = artifact(&h, b"evidence");
    let result = AgentResult {
        id: h.world.next_id(),
        agent_id: Some(instance.id),
        remote_task_id: None,
        program_task_id: None,
        authority: AgentResult::CHILD_AUTHORITY,
        task_id: b.task_id,
        status: AgentResultStatus::Completed,
        summary: "the parser drops trailing commas".into(),
        findings: vec![
            Finding {
                id: h.world.next_id(),
                claim: "trailing commas are dropped".into(),
                epistemic_type: EpistemicType::Observation,
                severity: Some("high".into()),
                evidence_refs: vec![EvidenceRef::Artifact(cited)],
                unresolved_evidence: 0,
                scope: Some("src/parse.rs".into()),
            },
            Finding {
                id: h.world.next_id(),
                claim: "it began with the 2.0 rewrite".into(),
                epistemic_type: EpistemicType::Hypothesis,
                severity: None,
                evidence_refs: Vec::new(),
                unresolved_evidence: 2,
                scope: None,
            },
        ],
        evidence: vec![EvidenceRef::Artifact(cited)],
        artifacts: vec![cited],
        changesets: Vec::new(),
        unresolved: vec!["is the lexer involved?".into()],
        memory_proposals: Vec::new(),
        usage: AgentUsage {
            model_calls: 3,
            tool_calls: 5,
            input_tokens: 900,
            output_tokens: 120,
            cost_micros: 0,
            wall_time_ms: 4_000,
        },
        artifact_id: stored,
        created_at: h.now(),
    };
    commit(
        &h,
        b,
        vec![
            StateMutation::InsertAgent(Box::new(instance.clone())),
            StateMutation::InsertAgentResult(Box::new(result.clone())),
        ],
    )
    .unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(
        agent::result_for_agent(&reader, instance.id).unwrap(),
        Some(result.clone())
    );

    // One result per agent.
    let mut again = result;
    again.id = h.world.next_id();
    again.findings.clear();
    assert!(matches!(
        commit(
            &h,
            b,
            vec![StateMutation::InsertAgentResult(Box::new(again))]
        ),
        Err(StoreError::AlreadyExists { .. })
    ));
}

fn note(
    h: &Harness,
    b: Bootstrap,
    agent_id: oath_core::ids::AgentId,
    priority: f64,
) -> WorkingMemoryItem {
    WorkingMemoryItem {
        id: h.world.next_id(),
        task_id: b.task_id,
        agent_id,
        kind: WorkingMemoryKind::TentativeHypothesis,
        content: format!("maybe the cache, at {priority}"),
        source_ref: None,
        priority: UnitInterval::new(priority).unwrap(),
        status: WorkingMemoryStatus::Active,
        created_at: h.now(),
        expires_at: None,
    }
}

// An agent reads its own active items, most important first, and no other
// agent's; expiry removes an item's words and keeps its identity; and the table
// refuses an expired item that still holds words.
#[test]
fn working_memory_is_its_agents_own_and_expiry_removes_the_words() {
    let h = Harness::new();
    let b = h.bootstrap();
    let other = child(&h, b);
    let words = artifact(&h, b"{\"content\":\"note\"}");
    let low = note(&h, b, b.agent_id, 0.2);
    let high = note(&h, b, b.agent_id, 0.9);
    let theirs = note(&h, b, other.id, 1.0);
    commit(
        &h,
        b,
        vec![
            StateMutation::InsertAgent(Box::new(other.clone())),
            StateMutation::InsertWorkingMemoryItem {
                item: Box::new(low.clone()),
                content_artifact_id: words,
            },
            StateMutation::InsertWorkingMemoryItem {
                item: Box::new(high.clone()),
                content_artifact_id: words,
            },
            StateMutation::InsertWorkingMemoryItem {
                item: Box::new(theirs.clone()),
                content_artifact_id: words,
            },
        ],
    )
    .unwrap();
    let reader = h.db.reader().unwrap();
    let mine = working_memory::active_for_agent(&reader, b.agent_id, b.task_id).unwrap();
    assert_eq!(
        mine.iter().map(|i| i.id).collect::<Vec<_>>(),
        vec![high.id, low.id],
        "its own, most important first"
    );

    commit(&h, b, vec![StateMutation::ExpireWorkingMemoryItem(high.id)]).unwrap();
    let expired = working_memory::get(&reader, high.id).unwrap().unwrap();
    assert_eq!(expired.status, WorkingMemoryStatus::Expired);
    assert!(expired.content.is_empty(), "its words are gone");
    assert_eq!(
        working_memory::active_for_agent(&reader, b.agent_id, b.task_id)
            .unwrap()
            .len(),
        1
    );

    let mut forged = note(&h, b, b.agent_id, 0.5);
    forged.status = WorkingMemoryStatus::Expired;
    assert!(
        commit(
            &h,
            b,
            vec![StateMutation::InsertWorkingMemoryItem {
                item: Box::new(forged),
                content_artifact_id: words,
            }],
        )
        .is_err(),
        "an expired item cannot keep its words"
    );
}

// A delegated task's contract fields survive storage whole; a root task's read
// back empty and live.
#[test]
fn a_delegated_tasks_contract_fields_survive_storage() {
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();
    let root = task::get(&reader, b.task_id).unwrap().unwrap();
    assert!(root.context_spec.is_empty());
    assert!(root.capability_request.is_empty());
    assert_eq!(root.workspace_spec.mode, WorkspaceMode::LiveRw);

    let constraint: TaskConstraintId = h.world.next_id();
    let delegated = Task {
        forked_from_task_id: None,
        continues_task_id: None,
        id: h.world.next_id(),
        session_id: b.session_id,
        parent_task_id: Some(b.task_id),
        assigned_agent_id: None,
        objective: "find why the parser drops commas".into(),
        deliverable: None,
        success_criteria: vec!["the cause is named".into()],
        initial_constraints: vec!["never push on a Friday".into()],
        context_spec: ContextSpec {
            skills: Vec::new(),
            tools: Vec::new(),
            files: vec!["src/parse.rs".into()],
            artifacts: vec![artifact(&h, b"log")],
            inherited_constraint_ids: vec![constraint],
            // What a delegation hands on travels with the contract, read and
            // written whole.
            inputs: vec![oath_core::task::ContextInput::Changeset(
                oath_core::ids::ChangeSetId::generate(),
            )],
            sibling_reasoning: oath_core::task::SiblingReasoning::Hidden,
        },
        capability_request: vec![RequestedCapability {
            capability: "filesystem.read".parse().unwrap(),
            resource_scope: None,
        }],
        workspace_spec: WorkspaceSpec {
            mode: WorkspaceMode::SnapshotRo,
        },
        budget_id: None,
        result_schema: None,
        contract_version: 1,
        created_at: h.now(),
        amended_at: None,
    };
    commit(
        &h,
        b,
        vec![StateMutation::InsertTask(Box::new(delegated.clone()))],
    )
    .unwrap();
    assert_eq!(task::get(&reader, delegated.id).unwrap(), Some(delegated));
}

// A turn names the agent whose loop it is.
#[test]
fn a_turn_names_its_agent() {
    let h = Harness::new();
    let b = h.bootstrap();
    let turn = Turn {
        id: h.world.next_id(),
        session_id: b.session_id,
        task_id: Some(b.task_id),
        root_agent_id: b.agent_id,
        agent_id: Some(b.agent_id),
        status: TurnStatus::Running,
        started_at: h.now(),
        completed_at: None,
        trigger_event_id: h.world.next_id(),
        intent: None,
        budget_id: None,
    };
    commit(
        &h,
        b,
        vec![StateMutation::InsertTurn(Box::new(turn.clone()))],
    )
    .unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(session::get_turn(&reader, turn.id).unwrap(), Some(turn));
}

// Events that tell one fact commit together. When the last of a batch fails,
// the first is not in the ledger and its state change is not applied.
#[test]
fn a_batch_commits_all_of_its_events_or_none() {
    let h = Harness::new();
    let b = h.bootstrap();
    let budget = Budget {
        id: h.world.next_id(),
        owner: BudgetOwner::Agent(b.agent_id),
        parent_budget_id: None,
        limits: ResourceLimits::default(),
        max_no_progress_iterations: None,
        created_at: h.now(),
    };
    let before = oath_store::SqliteEventStore::from_writer(&h.writer)
        .read(&oath_store::EventQuery::default())
        .unwrap()
        .len();
    // The second inserts the same budget again, which the store refuses.
    let refused = h.writer.commit_all(vec![
        (
            h.user_message(b.session_id, "first"),
            vec![StateMutation::InsertBudget(Box::new(budget.clone()))],
        ),
        (
            h.user_message(b.session_id, "second"),
            vec![StateMutation::InsertBudget(Box::new(budget.clone()))],
        ),
    ]);
    assert!(matches!(refused, Err(StoreError::AlreadyExists { .. })));
    let reader = h.db.reader().unwrap();
    assert_eq!(
        budget::get(&reader, budget.id).unwrap(),
        None,
        "nothing applied"
    );
    assert_eq!(
        oath_store::SqliteEventStore::from_writer(&h.writer)
            .read(&oath_store::EventQuery::default())
            .unwrap()
            .len(),
        before,
        "nothing appended"
    );

    let committed = h
        .writer
        .commit_all(vec![
            (
                h.user_message(b.session_id, "one"),
                vec![StateMutation::InsertBudget(Box::new(budget.clone()))],
            ),
            (h.user_message(b.session_id, "two"), Vec::new()),
        ])
        .unwrap();
    assert_eq!(committed.len(), 2);
    assert!(
        committed[0].global_seq < committed[1].global_seq,
        "in order"
    );
    assert_eq!(budget::get(&reader, budget.id).unwrap(), Some(budget));
}

// What a child shown less than its siblings' whole reasoning may be offered is
// closed. The output of work is offered, a process's output, a diff, a
// workspace snapshot, a display, and so is what a person's message brought,
// though it is stored as any bytes are; every other artifact may hold an
// agent's words, a long message, a tool call's arguments or a note among them,
// and is not; and an artifact that does not exist is said to be unknown.
#[test]
fn below_full_a_child_is_offered_the_output_of_work_and_what_a_person_brought() {
    use oath_core::artifact::{ArtifactRef, ArtifactRole};
    use oath_core::event::{ContentRef, DomainEvent, EditorAttachment, UserMessageReceived};
    use oath_store::repository::agent::OfferedArtifact;
    let h = Harness::new();
    let b = h.bootstrap();
    let put = |kind: ArtifactKind| {
        h.artifacts
            .put(b"words or work", PutRequest::new(kind, "text/plain"))
            .unwrap()
            .id
    };
    let offered =
        |artifact: ArtifactId| agent::offered_artifact(&h.db.reader().unwrap(), artifact).unwrap();
    for kind in [
        ArtifactKind::ProcessStdout,
        ArtifactKind::ProcessStderr,
        ArtifactKind::Diff,
        ArtifactKind::WorkspaceSnapshot,
        ArtifactKind::Display,
    ] {
        let label = format!("{kind:?}");
        assert_eq!(offered(put(kind)), OfferedArtifact::Evidence, "{label}");
    }
    for kind in [
        ArtifactKind::Report,
        ArtifactKind::Trace,
        ArtifactKind::ModelIoTrace,
        ArtifactKind::ContextTrace,
        ArtifactKind::AgentReport,
        ArtifactKind::ResultSet,
        ArtifactKind::Blob,
    ] {
        let label = format!("{kind:?}");
        assert_eq!(
            offered(put(kind)),
            OfferedArtifact::MayHoldReasoning,
            "{label}"
        );
    }

    let attached = put(ArtifactKind::Blob);
    let said = put(ArtifactKind::Blob);
    let mut message = h.user_message(b.session_id, "check it against my spec");
    message.payload = DomainEvent::UserMessageReceived(UserMessageReceived {
        files: Vec::new(),
        content: ContentRef::artifact(said, "a long instruction").unwrap(),
        attachments: vec![EditorAttachment {
            artifact_id: attached,
            uri: "file:///home/person/spec.md".into(),
            media_type: "text/markdown".into(),
        }],
        integration_prompt: None,
        integration_prompt_answer: None,
    });
    message.artifact_refs = vec![
        ArtifactRef::new(said, ArtifactRole::Input),
        ArtifactRef::new(attached, ArtifactRole::Input),
    ];
    h.writer.commit(message, Vec::new()).unwrap();
    assert_eq!(offered(attached), OfferedArtifact::Evidence, "the person's");
    assert_eq!(
        offered(said),
        OfferedArtifact::Evidence,
        "the person's words"
    );
    assert_eq!(
        offered(put(ArtifactKind::Blob)),
        OfferedArtifact::MayHoldReasoning,
        "bytes no message brought"
    );
    assert_eq!(offered(ArtifactId::generate()), OfferedArtifact::Unknown);
}
