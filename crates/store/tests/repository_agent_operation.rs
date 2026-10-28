//! Integration tests for the agent and operation current-state repositories.
//!
//! Two things are being guarded here. The agent side is the identity structure
//! insist on: profile versions are their own rows, an instance references its
//! dimensions instead of absorbing them, and lineage survives being flattened
//! into three indexable columns. The operation side is the recovery contract:
//! (a request is not proof of an effect), (`UNKNOWN` is neither success nor
//! failure), (startup scans what was left unsettled).
//!
//! One of the agent's dimensions is the task, which split into a durable
//! contract and a separate execution-state record. An instance references the
//! contract, so moving the work forward has to leave both the contract and the
//! instance exactly as they were.

use crate::common;

use common::{Bootstrap, Harness};

use oath_core::agent::{
    AgentInstance, AgentLineage, AgentProfile, AgentStatus, CapabilityCeiling, EpistemicRole,
    ProfileStatus,
};
use oath_core::capability::{Capability, CapabilityNamespace, DelegationPolicy};
use oath_core::event::{
    DomainEvent, NewEvent, OperationDispatched, OperationFailed, OperationResolved,
    OperationStarted, OperationUnknown, StreamRef,
};
use oath_core::ids::OperationId;
use oath_core::inference::{InferenceRequirements, Modality, ReasoningIntensity};
use oath_core::operation::{
    Evidence, IdempotencyKey, Operation, OperationResolution, OperationStatus, RecoveryStrategy,
    Settlement, settle_at_start,
};
use oath_core::task::TaskStatus;
use oath_store::repository::{agent, operation, task};
use oath_store::{EventStore, SqliteEventStore, StateMutation, StoreError};

// --------------------------------------------------------------------------------
// Fixtures
// --------------------------------------------------------------------------------

/// Commit `mutations` behind a carrier event on the session stream.
///
/// A state change never lands without an event, so every insert below goes
/// through the one authoritative writer rather than a transaction of its own.
fn commit(
    h: &Harness,
    b: Bootstrap,
    note: &str,
    mutations: Vec<StateMutation>,
) -> Result<(), StoreError> {
    h.writer
        .commit(h.user_message(b.session_id, note), mutations)
        .map(|_| ())
}

/// Commit `mutations` behind `payload` on the operation's own stream, which is
/// where the runtime would put an operation lifecycle event.
fn commit_on_operation_stream(
    h: &Harness,
    b: Bootstrap,
    operation_id: OperationId,
    payload: DomainEvent,
    mutations: Vec<StateMutation>,
) -> Result<(), StoreError> {
    let event = NewEvent::builder(StreamRef::operation(operation_id), h.now(), payload)
        .id(h.world.next_id())
        .principal(b.principal_id)
        .session(b.session_id)
        .task(b.task_id)
        .agent(b.agent_id)
        .build();
    h.writer.commit(event, mutations).map(|_| ())
}

fn capability(namespace: CapabilityNamespace, action: &str) -> Capability {
    Capability::new(namespace, action).expect("a dot-separated lowercase action is valid")
}

/// Whether `err` is an [`StoreError::AlreadyExists`] naming `entity`.
///
/// A predicate rather than an inline `matches!` so the assertion below reads as
/// one line and still pins the entity label the repository reports.
fn is_already_exists(err: &StoreError, entity: &str) -> bool {
    matches!(err, StoreError::AlreadyExists { entity: e, .. } if *e == entity)
}

/// Whether `err` is a [`StoreError::NotFound`] naming `entity`.
fn is_not_found(err: &StoreError, entity: &str) -> bool {
    matches!(err, StoreError::NotFound { entity: e, .. } if *e == entity)
}

/// A profile version with defaults everywhere the test does not care.
fn profile(h: &Harness, name: &str, version: u32) -> AgentProfile {
    AgentProfile {
        id: h.world.next_id(),
        name: name.to_owned(),
        version,
        role: format!("{name}, version {version}"),
        epistemic_role: EpistemicRole::Implementer,
        inference_requirements: InferenceRequirements::default(),
        capability_ceiling: CapabilityCeiling::default(),
        status: ProfileStatus::Active,
        created_at: h.now(),
        instruction_refs: Vec::new(),
    }
}

/// The bootstrap's root agent, read back from storage.
fn root_agent(h: &Harness, b: Bootstrap) -> AgentInstance {
    let reader = h.db.reader().expect("open a reader");
    agent::get_agent(&reader, b.agent_id)
        .expect("read the root agent")
        .expect("bootstrap committed a root agent")
}

/// A direct child of `parent`, sharing the bootstrap's other dimensions.
///
/// Lineage is derived from the parent's own reassembled lineage, so a child
/// built this way inherits the root it should and nothing else.
fn child_agent(h: &Harness, b: Bootstrap, parent: &AgentInstance) -> AgentInstance {
    AgentInstance {
        restart_of: None,
        id: h.world.next_id(),
        profile_id: b.profile_id,
        principal_id: b.principal_id,
        session_id: b.session_id,
        task_id: b.task_id,
        lineage: parent.lineage.child_of(parent.id),
        status: AgentStatus::Created,
        budget_id: None,
        workspace_id: None,
        created_at: h.now(),
        completed_at: None,
    }
}

/// A requested operation with no key, no artifacts, and no outcome yet.
fn operation(h: &Harness, b: Bootstrap, kind: &str, status: OperationStatus) -> Operation {
    Operation {
        id: h.world.next_id(),
        kind: kind.to_owned(),
        principal_id: b.principal_id,
        agent_id: Some(b.agent_id),
        task_id: Some(b.task_id),
        status,
        idempotency_key: None,
        recovery_strategy: RecoveryStrategy::SafeRetry,
        input_ref: None,
        output_ref: None,
        requested_at: h.now(),
        started_at: None,
        finished_at: None,
        error: None,
        dispatched_at: None,
        resolution: None,
        resolved_by: None,
        resolved_at: None,
    }
}

/// Record `op` behind the `operation.started` event that announced it.
fn insert_operation(h: &Harness, b: Bootstrap, op: &Operation) -> Result<(), StoreError> {
    commit_on_operation_stream(
        h,
        b,
        op.id,
        DomainEvent::OperationStarted(OperationStarted {
            operation_id: op.id,
            kind: op.kind.clone(),
            recovery_strategy: op.recovery_strategy,
        }),
        vec![StateMutation::InsertOperation(Box::new(op.clone()))],
    )
}

/// Move `operation_id` to `status`, announcing it on the operation's stream.
fn set_operation_status(
    h: &Harness,
    b: Bootstrap,
    operation_id: OperationId,
    status: OperationStatus,
    error: Option<&str>,
) -> Result<(), StoreError> {
    commit_on_operation_stream(
        h,
        b,
        operation_id,
        DomainEvent::OperationFailed(OperationFailed {
            operation_id,
            status,
            error: error.unwrap_or("no detail").to_owned(),
        }),
        vec![StateMutation::SetOperationStatus {
            operation_id,
            status,
            error: error.map(str::to_owned),
        }],
    )
}

// --------------------------------------------------------------------------------
// Agent profiles
// --------------------------------------------------------------------------------

#[test]
fn an_agent_profile_round_trips_with_its_requirements_and_ceiling_intact() {
    // A profile requests inference *capabilities* and never names a model, so
    // `inference_requirements` is the whole contract between a profile and the
    // router. Both it and the capability ceiling are JSON columns, where a
    // dropped field is silent rather than a type error — hence a field-by-field
    // read-back rather than a smoke test.
    let h = Harness::new();
    let b = h.bootstrap();

    let written = AgentProfile {
        id: h.world.next_id(),
        name: "security-reviewer".to_owned(),
        version: 3,
        role: "Reviews authentication changes".to_owned(),
        epistemic_role: EpistemicRole::Reviewer,
        inference_requirements: InferenceRequirements {
            min_context_tokens: Some(200_000),
            min_output_tokens: Some(8_192),
            required_modalities: vec![Modality::Text, Modality::Image],
            requires_tools: true,
            requires_structured_output: true,
            desired_reasoning: Some(ReasoningIntensity::High),
            prefer_different_model_family: true,
        },
        capability_ceiling: CapabilityCeiling {
            allowed: vec![
                capability(CapabilityNamespace::Filesystem, "read"),
                capability(CapabilityNamespace::Network, "http.get"),
            ],
            delegation: DelegationPolicy {
                allowed: true,
                max_depth: 2,
            },
        },
        status: ProfileStatus::Deprecated,
        created_at: h.now(),
        instruction_refs: Vec::new(),
    };

    commit(
        &h,
        b,
        "publish a profile version",
        vec![StateMutation::InsertAgentProfile(Box::new(written.clone()))],
    )
    .expect("insert the profile");

    let reader = h.db.reader().expect("open a reader");
    let read_back = agent::get_profile(&reader, written.id)
        .expect("read the profile")
        .expect("the profile was just inserted");
    assert_eq!(read_back, written, "every column survives the round trip");

    // Spelled out too: whole-struct equality would still hold if both sides had
    // lost the same JSON field.
    assert_eq!(
        read_back.inference_requirements.min_context_tokens,
        Some(200_000)
    );
    assert_eq!(
        read_back.inference_requirements.min_output_tokens,
        Some(8_192)
    );
    assert_eq!(
        read_back.inference_requirements.required_modalities,
        vec![Modality::Text, Modality::Image],
        "modality order is part of the request"
    );
    assert!(read_back.inference_requirements.requires_tools);
    assert!(read_back.inference_requirements.requires_structured_output);
    assert_eq!(
        read_back.inference_requirements.desired_reasoning,
        Some(ReasoningIntensity::High)
    );
    assert_eq!(
        read_back.capability_ceiling.allowed,
        vec![
            capability(CapabilityNamespace::Filesystem, "read"),
            capability(CapabilityNamespace::Network, "http.get"),
        ]
    );
    assert_eq!(
        read_back.capability_ceiling.delegation,
        DelegationPolicy {
            allowed: true,
            max_depth: 2
        },
        "how far delegation may go is stored, not defaulted on read"
    );
    assert_eq!(
        read_back.status,
        ProfileStatus::Deprecated,
        "a superseded version stays readable"
    );
    assert_eq!(read_back.qualified_name(), "security-reviewer@3");
}

#[test]
fn get_profile_by_name_resolves_the_exact_version_asked_for() {
    // `(name, version)` is an identity dimension of its own, separate from the
    // profile id. Two versions of one profile are two rows, and asking for one
    // must never hand back the other.
    let h = Harness::new();
    let b = h.bootstrap();

    let mut v1 = profile(&h, "planner", 1);
    v1.epistemic_role = EpistemicRole::Explorer;
    let mut v2 = profile(&h, "planner", 2);
    v2.epistemic_role = EpistemicRole::Orchestrator;
    v2.status = ProfileStatus::Deprecated;

    commit(
        &h,
        b,
        "publish two versions",
        vec![
            StateMutation::InsertAgentProfile(Box::new(v1.clone())),
            StateMutation::InsertAgentProfile(Box::new(v2.clone())),
        ],
    )
    .expect("insert both versions");

    let reader = h.db.reader().expect("open a reader");
    let found_v1 = agent::get_profile_by_name(&reader, "planner", 1)
        .expect("read planner@1")
        .expect("planner@1 exists");
    assert_eq!(found_v1.id, v1.id);
    assert_eq!(found_v1.epistemic_role, EpistemicRole::Explorer);
    assert_eq!(found_v1.status, ProfileStatus::Active);

    let found_v2 = agent::get_profile_by_name(&reader, "planner", 2)
        .expect("read planner@2")
        .expect("planner@2 exists");
    assert_eq!(found_v2.id, v2.id);
    assert_eq!(found_v2.epistemic_role, EpistemicRole::Orchestrator);
    assert_eq!(found_v2.status, ProfileStatus::Deprecated);

    assert!(
        agent::get_profile_by_name(&reader, "planner", 3)
            .expect("read planner@3")
            .is_none(),
        "an unpublished version resolves to nothing rather than the nearest one"
    );

    // The bootstrap profile is also at version 1, so a match on version alone
    // would return the wrong row here.
    let root_profile = agent::get_profile_by_name(&reader, "root", 1)
        .expect("read root@1")
        .expect("bootstrap published root@1");
    assert_eq!(root_profile.id, b.profile_id, "the name is half the key");

    assert_eq!(
        agent::list_profiles(&reader)
            .expect("list profiles")
            .iter()
            .map(AgentProfile::qualified_name)
            .collect::<Vec<_>>(),
        vec!["planner@1", "planner@2", "root@1"],
        "profiles list by name then version, superseded ones included"
    );
}

#[test]
fn a_profile_cannot_reuse_a_name_and_version_that_is_already_published() {
    // `agent_profiles` carries UNIQUE (name, version) because a published
    // version is immutable: a change makes a new version rather than editing a
    // row out from under the instances created from it.
    let h = Harness::new();
    let b = h.bootstrap();
    let store = SqliteEventStore::from_writer(&h.writer);
    let head_before = store
        .head()
        .expect("read head")
        .expect("bootstrap committed an event");

    // A brand new profile id, but the bootstrap's `(name, version)` pair.
    let clash = profile(&h, "root", 1);
    assert_ne!(
        clash.id, b.profile_id,
        "the ids differ; only the name and version collide"
    );

    let err = commit(
        &h,
        b,
        "republish root@1",
        vec![StateMutation::InsertAgentProfile(Box::new(clash.clone()))],
    )
    .expect_err("the unique key must reject the second root@1");
    assert!(
        is_already_exists(&err, "agent profile"),
        "expected an AlreadyExists, got {err:?}"
    );

    let reader = h.db.reader().expect("open a reader");
    assert!(
        agent::get_profile(&reader, clash.id)
            .expect("read the rejected profile")
            .is_none(),
        "the losing row did not land"
    );
    assert_eq!(
        agent::get_profile_by_name(&reader, "root", 1)
            .expect("read root@1")
            .expect("root@1 is still there")
            .id,
        b.profile_id,
        "the published version is untouched"
    );
    assert_eq!(
        store.head().expect("read head"),
        Some(head_before),
        "the carrier event rolled back with the rejected insert"
    );

    // The primary key is the other half of the same guarantee: the same id may
    // not be republished under a different name either.
    let mut id_clash = profile(&h, "a-different-name", 9);
    id_clash.id = b.profile_id;
    let err = commit(
        &h,
        b,
        "reuse a profile id",
        vec![StateMutation::InsertAgentProfile(Box::new(id_clash))],
    )
    .expect_err("the primary key must reject a reused profile id");
    assert!(
        is_already_exists(&err, "agent profile"),
        "expected an AlreadyExists, got {err:?}"
    );
}

// --------------------------------------------------------------------------------
// Agent instances
// --------------------------------------------------------------------------------

#[test]
fn agent_lineage_is_reassembled_from_its_three_stored_columns() {
    // There is no root table and no root flag. A root is an ordinary row whose
    // parent is null, whose root is its own id, and whose depth is zero.
    // Storage flattens `AgentLineage` into three columns so
    // `agents_lineage_idx` can serve tree walks, so the read path has to put
    // them back together — a caller must never see three loose fields it could
    // set inconsistently.
    let h = Harness::new();
    let b = h.bootstrap();

    let root = root_agent(&h, b);
    assert!(
        root.lineage.is_root(),
        "the bootstrap agent is a root like any other row"
    );
    assert_eq!(
        root.lineage.root_agent_id, b.agent_id,
        "a root is its own root"
    );
    assert_eq!(root.lineage.parent_agent_id, None, "a root has no parent");
    assert_eq!(root.lineage.depth, 0);

    let child = child_agent(&h, b, &root);
    commit(
        &h,
        b,
        "spawn a child",
        vec![StateMutation::InsertAgent(Box::new(child.clone()))],
    )
    .expect("insert the child");

    let reader = h.db.reader().expect("open a reader");
    let stored = agent::get_agent(&reader, child.id)
        .expect("read the child")
        .expect("the child was just inserted");
    assert_eq!(
        stored.lineage,
        AgentLineage {
            root_agent_id: b.agent_id,
            parent_agent_id: Some(b.agent_id),
            depth: 1,
        },
        "the child's three columns come back as one lineage"
    );
    assert!(!stored.lineage.is_root(), "a child is not a root");
    assert_eq!(
        stored.lineage.root_agent_id, root.lineage.root_agent_id,
        "a child keeps its parent's root; no agent may claim unrelated lineage"
    );
}

#[test]
fn an_agent_instance_round_trips_every_field() {
    // Principal, profile, session, task, grant, budget, workspace, and lineage
    // are separate dimensions the row *references*. If any of them were dropped
    // or transposed on the way through storage, the instance would come back
    // describing a different agent.
    let h = Harness::new();
    let b = h.bootstrap();
    let root = root_agent(&h, b);

    let mut written = child_agent(&h, b, &root);
    written.status = AgentStatus::Completed;
    written.budget_id = Some(h.world.next_id());
    written.workspace_id = Some(h.world.next_id());
    written.completed_at = Some(h.now());

    commit(
        &h,
        b,
        "record a finished child",
        vec![StateMutation::InsertAgent(Box::new(written.clone()))],
    )
    .expect("insert the agent");

    let reader = h.db.reader().expect("open a reader");
    let read_back = agent::get_agent(&reader, written.id)
        .expect("read the agent")
        .expect("the agent was just inserted");
    assert_eq!(read_back, written, "every column survives the round trip");

    // Spelled out, so a transposition between two same-shaped id columns fails
    // here rather than showing up as a confusing equality mismatch.
    assert_eq!(read_back.profile_id, b.profile_id);
    assert_eq!(read_back.principal_id, b.principal_id);
    assert_eq!(read_back.session_id, b.session_id);
    assert_eq!(read_back.task_id, b.task_id);
    assert_eq!(read_back.budget_id, written.budget_id);
    assert_eq!(read_back.workspace_id, written.workspace_id);
    assert_eq!(read_back.created_at, written.created_at);
    assert_eq!(read_back.completed_at, written.completed_at);
}

#[test]
fn moving_a_task_forward_leaves_the_contract_and_its_agents_untouched() {
    // Split the task in two: `tasks` is the durable responsibility contract and
    // `task_state` is execution progress, each versioned on its own. The design
    // makes the task one of an agent instance's identity dimensions, and
    // `agents.task_id REFERENCES tasks(id)` — the contract, not the progress.
    // So reporting progress is a write to `task_state` alone. Were it to reach
    // the contract, an agent could move the goalposts by claiming to have
    // advanced towards them, and "was the work judged against what was
    // assigned?" would stop being answerable from the record. Before the split
    // both lived in one row, so none of this was separable.
    let h = Harness::new();
    let b = h.bootstrap();
    let root = root_agent(&h, b);

    let worker = child_agent(&h, b, &root);
    commit(
        &h,
        b,
        "spawn a worker on the task",
        vec![StateMutation::InsertAgent(Box::new(worker.clone()))],
    )
    .expect("insert the worker");

    // An effect performed under the same contract. This row is the record of
    // how far the effect got, which nothing about the task's progress may
    // rewrite either.
    let effect = operation(&h, b, "workspace.publish", OperationStatus::Started);
    insert_operation(&h, b, &effect).expect("insert the operation");

    let reader = h.db.reader().expect("open a reader");
    let contract_before = task::get(&reader, b.task_id)
        .expect("read the task contract")
        .expect("bootstrap committed a contract");
    let agents_before = agent::list_for_session(&reader, b.session_id).expect("list the session");
    let operation_before = operation::get(&reader, effect.id)
        .expect("read the operation")
        .expect("the operation was just inserted");

    commit(
        &h,
        b,
        "the worker reports progress",
        vec![StateMutation::SetTaskStatus {
            task_id: b.task_id,
            status: TaskStatus::Running,
            expected_version: 1,
        }],
    )
    .expect("move the task's execution state");

    let state = task::get_state(&reader, b.task_id)
        .expect("read the task state")
        .expect("bootstrap committed an initial state");
    assert_eq!(state.status, TaskStatus::Running, "the work did move");
    assert_eq!(
        state.version, 2,
        "and it is the progress record's own version that advanced"
    );

    let contract_after = task::get(&reader, b.task_id)
        .expect("read the task contract")
        .expect("the contract is still there");
    assert_eq!(
        contract_after, contract_before,
        "a status move rewrites nothing about what was assigned"
    );
    assert_eq!(
        contract_after.contract_version, 1,
        "the contract version answers to amendments, never to progress"
    );
    assert_eq!(
        contract_after.amended_at, None,
        "and an unamended contract carries no amendment instant"
    );

    assert_eq!(
        agent::list_for_session(&reader, b.session_id).expect("list the session"),
        agents_before,
        "every agent bound to the contract is unchanged, dimensions and all"
    );
    assert_eq!(
        agent::get_agent(&reader, worker.id)
            .expect("read the worker")
            .expect("the worker is still there")
            .task_id,
        b.task_id,
        "the worker still names the contract it was spawned against"
    );
    assert_eq!(
        operation::get(&reader, effect.id)
            .expect("read the operation")
            .expect("the operation is still there"),
        operation_before,
        "and the claim about how far the effect got is untouched"
    );
}

#[test]
fn list_children_returns_direct_children_only_oldest_first() {
    // Domain model: lineage drives capability attenuation, budget inheritance,
    // and cancellation, so parentage is read from the stored relation and never
    // inferred from timing or transcript. A grandchild inherits the root but is
    // not a child.
    let h = Harness::new();
    let b = h.bootstrap();
    let root = root_agent(&h, b);

    let first = child_agent(&h, b, &root);
    let second = child_agent(&h, b, &root);
    let grandchild = child_agent(&h, b, &first);

    commit(
        &h,
        b,
        "spawn a subtree",
        vec![
            StateMutation::InsertAgent(Box::new(first.clone())),
            StateMutation::InsertAgent(Box::new(second.clone())),
            StateMutation::InsertAgent(Box::new(grandchild.clone())),
        ],
    )
    .expect("insert the subtree");

    let reader = h.db.reader().expect("open a reader");
    let ids = |agents: Vec<AgentInstance>| agents.iter().map(|a| a.id).collect::<Vec<_>>();

    assert_eq!(
        ids(agent::list_children(&reader, b.agent_id).expect("list the root's children")),
        vec![first.id, second.id],
        "direct children only, oldest first; the grandchild is not one"
    );
    assert_eq!(
        ids(agent::list_children(&reader, first.id).expect("list the first child's children")),
        vec![grandchild.id]
    );
    assert!(
        agent::list_children(&reader, second.id)
            .expect("list the second child's children")
            .is_empty(),
        "a leaf has no children"
    );

    // The grandchild still belongs to the same tree, two levels down.
    let stored = agent::get_agent(&reader, grandchild.id)
        .expect("read the grandchild")
        .expect("the grandchild was just inserted");
    assert_eq!(stored.lineage.root_agent_id, b.agent_id);
    assert_eq!(stored.lineage.parent_agent_id, Some(first.id));
    assert_eq!(stored.lineage.depth, 2);

    assert_eq!(
        agent::list_for_session(&reader, b.session_id)
            .expect("list the session")
            .len(),
        4,
        "the root is in the session listing like any other agent"
    );
}

#[test]
fn every_agent_status_survives_storage() {
    // The status label is written by `serde` and read back by `serde`, so a
    // renamed variant would round trip against itself and only break against a
    // database written by an older build. Naming every variant here is what
    // makes such a rename fail loudly.
    const STATUSES: [AgentStatus; 10] = [
        AgentStatus::Created,
        AgentStatus::Admitted,
        AgentStatus::Starting,
        AgentStatus::Running,
        AgentStatus::Waiting,
        AgentStatus::Blocked,
        AgentStatus::Completed,
        AgentStatus::Failed,
        AgentStatus::Cancelled,
        AgentStatus::Lost,
    ];

    let h = Harness::new();
    let b = h.bootstrap();
    let root = root_agent(&h, b);

    let mut recorded = Vec::new();
    for status in STATUSES {
        let instance = child_agent(&h, b, &root);
        commit(
            &h,
            b,
            "spawn and move a child",
            vec![
                StateMutation::InsertAgent(Box::new(instance.clone())),
                StateMutation::SetAgentStatus {
                    agent_id: instance.id,
                    status,
                },
            ],
        )
        .expect("insert the agent and move it");
        recorded.push((instance.id, status));
    }

    let reader = h.db.reader().expect("open a reader");
    for (agent_id, status) in recorded {
        let stored = agent::get_agent(&reader, agent_id)
            .expect("read the agent")
            .expect("the agent was just inserted");
        assert_eq!(stored.status, status, "{status:?} did not survive storage");
        assert_eq!(
            stored.completed_at.is_some(),
            status.is_terminal(),
            "{status:?} must be stamped with a completion instant only if it is terminal"
        );
    }
}

#[test]
fn a_lost_agent_is_terminal_and_records_when_it_was_found_lost() {
    // Domain model: `Lost` means the runtime can no longer confirm the worker's
    // state after a crash. It is terminal: nothing moves a lost agent again,
    // and a restart is a new instance. Its completion instant is when the host
    // found it lost, not when it finished, and it stays distinct from `Failed`.
    let h = Harness::new();
    let b = h.bootstrap();
    let root = root_agent(&h, b);

    let lost = child_agent(&h, b, &root);
    let failed = child_agent(&h, b, &root);
    commit(
        &h,
        b,
        "two children, two fates",
        vec![
            StateMutation::InsertAgent(Box::new(lost.clone())),
            StateMutation::InsertAgent(Box::new(failed.clone())),
            StateMutation::SetAgentStatus {
                agent_id: lost.id,
                status: AgentStatus::Lost,
            },
            StateMutation::SetAgentStatus {
                agent_id: failed.id,
                status: AgentStatus::Failed,
            },
        ],
    )
    .expect("insert both children and move them");

    let reader = h.db.reader().expect("open a reader");
    let stored_lost = agent::get_agent(&reader, lost.id)
        .expect("read the lost agent")
        .expect("the agent was just inserted");
    assert_eq!(stored_lost.status, AgentStatus::Lost);
    assert!(
        stored_lost.status.is_terminal(),
        "nothing moves a lost agent"
    );
    assert!(
        stored_lost.completed_at.is_some(),
        "the instant the host found it lost is recorded"
    );
    assert_ne!(
        stored_lost.status,
        AgentStatus::Failed,
        "lost is not failed"
    );

    // The contrast is the point: a genuinely finished agent does get one.
    let stored_failed = agent::get_agent(&reader, failed.id)
        .expect("read the failed agent")
        .expect("the agent was just inserted");
    assert_eq!(stored_failed.status, AgentStatus::Failed);
    assert!(
        stored_failed.completed_at.is_some(),
        "a terminal status stamps completion"
    );
}

#[test]
fn an_ended_agent_keeps_its_status_and_completion_instant() {
    // Domain model: an agent that has ended stays ended. A later status change,
    // a child starting as a person cancels it, is refused, and the instant
    // already observed is kept: losing either would make the agent's own
    // history unexplainable.
    let h = Harness::new();
    let b = h.bootstrap();
    let root = root_agent(&h, b);

    let instance = child_agent(&h, b, &root);
    commit(
        &h,
        b,
        "spawn and complete",
        vec![
            StateMutation::InsertAgent(Box::new(instance.clone())),
            StateMutation::SetAgentStatus {
                agent_id: instance.id,
                status: AgentStatus::Completed,
            },
        ],
    )
    .expect("insert the agent and complete it");

    let reader = h.db.reader().expect("open a reader");
    let completed_at = agent::get_agent(&reader, instance.id)
        .expect("read the agent")
        .expect("the agent was just inserted")
        .completed_at
        .expect("Completed is terminal, so it was stamped");

    let moved = commit(
        &h,
        b,
        "and then try to run it again",
        vec![StateMutation::SetAgentStatus {
            agent_id: instance.id,
            status: AgentStatus::Running,
        }],
    );
    assert!(
        matches!(moved, Err(StoreError::InvalidTransition { .. })),
        "{moved:?}"
    );

    let stored = agent::get_agent(&reader, instance.id)
        .expect("read the agent")
        .expect("the agent is still there");
    assert_eq!(stored.status, AgentStatus::Completed, "it stays ended");
    assert_eq!(
        stored.completed_at,
        Some(completed_at),
        "but the instant already observed is kept, not re-stamped or cleared"
    );
}

#[test]
fn an_agent_cannot_reference_a_profile_that_was_never_recorded() {
    // Foreign keys are on: `agents.profile_id REFERENCES agent_profiles(id)`.
    // The design keeps profile and instance apart as identity dimensions, which
    // only means something if an instance cannot name a profile version that
    // does not exist.
    let h = Harness::new();
    let b = h.bootstrap();
    let root = root_agent(&h, b);
    let store = SqliteEventStore::from_writer(&h.writer);
    let head_before = store
        .head()
        .expect("read head")
        .expect("bootstrap committed an event");

    let mut orphan = child_agent(&h, b, &root);
    orphan.profile_id = h.world.next_id();

    // The assertion here is on the outcome rather than the error label: what
    // this test protects is that nothing lands and nothing is journalled.
    // Which error a dangling reference carries is pinned by the next test.
    commit(
        &h,
        b,
        "spawn from a phantom profile",
        vec![StateMutation::InsertAgent(Box::new(orphan.clone()))],
    )
    .expect_err("the foreign key must reject the insert");

    let reader = h.db.reader().expect("open a reader");
    assert!(
        agent::get_agent(&reader, orphan.id)
            .expect("read the rejected agent")
            .is_none(),
        "the orphan row did not land"
    );
    assert_eq!(
        store.head().expect("read head"),
        Some(head_before),
        "the carrier event rolled back with the rejected insert"
    );
    assert_eq!(
        agent::list_children(&reader, b.agent_id).expect("list the root's children"),
        Vec::new(),
        "and the rejected agent is not visible as a child either"
    );
}

#[test]
fn a_missing_foreign_key_is_not_reported_as_a_duplicate_agent() {
    // SQLite gives a foreign-key failure and a duplicate primary key the same
    // primary error code, `SQLITE_CONSTRAINT`. Only the extended code separates
    // them. Reporting the first as the second tells a caller "this already
    // exists" when the truth is "the profile you named does not", and a caller
    // that responds by reusing the supposedly existing row goes looking for
    // something nothing ever wrote.
    let h = Harness::new();
    let b = h.bootstrap();
    let root = root_agent(&h, b);

    let mut orphan = child_agent(&h, b, &root);
    orphan.profile_id = h.world.next_id();

    let err = commit(
        &h,
        b,
        "spawn from a phantom profile",
        vec![StateMutation::InsertAgent(Box::new(orphan))],
    )
    .expect_err("the foreign key must reject the insert");
    assert!(
        matches!(
            err,
            StoreError::MissingReference {
                entity: "agent",
                ..
            }
        ),
        "a dangling profile reference is a missing reference, not a duplicate agent: got {err:?}"
    );
}

// --------------------------------------------------------------------------------
// Operations
// --------------------------------------------------------------------------------

#[test]
fn an_operation_round_trips_with_its_idempotency_key_and_recovery_strategy() {
    // The row is a claim about how far an effect got, never proof that it
    // happened. Every lifecycle column therefore has to come back exactly as
    // written — above all the key and the strategy, which together decide
    // whether an interrupted effect may be retried at all.
    let h = Harness::new();
    let b = h.bootstrap();

    let written = Operation {
        id: h.world.next_id(),
        kind: "integration.send_email".to_owned(),
        principal_id: b.principal_id,
        agent_id: Some(b.agent_id),
        task_id: Some(b.task_id),
        status: OperationStatus::Completed,
        idempotency_key: Some(
            IdempotencyKey::new("send-email-7c1f").expect("a non-empty key is valid"),
        ),
        recovery_strategy: RecoveryStrategy::IdempotentRetry,
        input_ref: Some(h.world.next_id()),
        output_ref: Some(h.world.next_id()),
        requested_at: h.now(),
        started_at: Some(h.now()),
        finished_at: Some(h.now()),
        error: Some("first attempt timed out; the retry carried the same key".to_owned()),
        dispatched_at: None,
        resolution: None,
        resolved_by: None,
        resolved_at: None,
    };

    insert_operation(&h, b, &written).expect("insert the operation");

    let reader = h.db.reader().expect("open a reader");
    let read_back = operation::get(&reader, written.id)
        .expect("read the operation")
        .expect("the operation was just inserted");
    assert_eq!(read_back, written, "every column survives the round trip");

    assert_eq!(
        read_back
            .idempotency_key
            .as_ref()
            .map(IdempotencyKey::as_str),
        Some("send-email-7c1f"),
        "the key is what makes the retry safe; it must not come back as None"
    );
    assert_eq!(
        read_back.recovery_strategy,
        RecoveryStrategy::IdempotentRetry
    );
    assert_eq!(read_back.input_ref, written.input_ref);
    assert_eq!(read_back.output_ref, written.output_ref);
    assert_eq!(read_back.requested_at, written.requested_at);
    assert_eq!(read_back.started_at, written.started_at);
    assert_eq!(read_back.finished_at, written.finished_at);
    assert_eq!(read_back.error, written.error);
    assert_eq!(
        settle_at_start(
            read_back.status,
            read_back.dispatched_at.is_some(),
            read_back.recovery_strategy,
            false,
            Evidence::Nothing,
        ),
        Settlement::Leave,
        "a settled outcome read back from storage needs no recovery"
    );
}

#[test]
fn find_by_idempotency_key_returns_the_first_request_made_under_it() {
    // The *earlier* request may already have taken effect even though nothing
    // recorded that it did, so a retry has to be told about that one rather than
    // the most recent attempt. The column is deliberately not unique, so
    // ordering — not a constraint — is what makes the answer stable.
    let h = Harness::new();
    let b = h.bootstrap();
    let key = IdempotencyKey::new("charge-4f2a").expect("a non-empty key is valid");

    let mut first = operation(&h, b, "integration.charge_card", OperationStatus::Unknown);
    first.idempotency_key = Some(key.clone());
    first.recovery_strategy = RecoveryStrategy::IdempotentRetry;
    insert_operation(&h, b, &first).expect("insert the first request");

    let mut retry = operation(&h, b, "integration.charge_card", OperationStatus::Requested);
    retry.idempotency_key = Some(key.clone());
    retry.recovery_strategy = RecoveryStrategy::IdempotentRetry;
    insert_operation(&h, b, &retry).expect("insert the retry");
    assert!(
        first.requested_at < retry.requested_at,
        "the fixture ordered them as intended"
    );

    // An unrelated operation carrying a different key must not be picked up.
    let mut other = operation(&h, b, "integration.charge_card", OperationStatus::Requested);
    other.idempotency_key =
        Some(IdempotencyKey::new("charge-9999").expect("a non-empty key is valid"));
    insert_operation(&h, b, &other).expect("insert the unrelated operation");

    let reader = h.db.reader().expect("open a reader");
    let found = operation::find_by_idempotency_key(&reader, &key)
        .expect("look the key up")
        .expect("two operations carry it");
    assert_eq!(
        found.id, first.id,
        "the first request under the key, not the latest"
    );
    assert_eq!(
        found.status,
        OperationStatus::Unknown,
        "and its ambiguous outcome is what the caller has to reconcile against"
    );

    let never_issued = IdempotencyKey::new("charge-never").expect("a non-empty key is valid");
    assert!(
        operation::find_by_idempotency_key(&reader, &never_issued)
            .expect("look an unused key up")
            .is_none(),
        "an unused key resolves to nothing rather than to some nearby operation"
    );
}

#[test]
fn list_unsettled_returns_every_open_outcome_and_excludes_the_settled_ones() {
    // Daemon startup inspects incomplete operations before accepting normal
    // work, and this is that scan. UNKNOWN belongs in it — it is neither
    // success nor failure, so omitting it would silently resolve it to "done"
    // and let the effect be forgotten.
    const STATUSES: [OperationStatus; 7] = [
        OperationStatus::Requested,
        OperationStatus::Authorized,
        OperationStatus::Started,
        OperationStatus::Completed,
        OperationStatus::Failed,
        OperationStatus::Cancelled,
        OperationStatus::Unknown,
    ];

    let h = Harness::new();
    let b = h.bootstrap();

    let mut recorded = Vec::new();
    for status in STATUSES {
        let op = operation(&h, b, "workspace.publish", status);
        insert_operation(&h, b, &op).expect("insert the operation");
        recorded.push(op);
    }

    let reader = h.db.reader().expect("open a reader");
    let unsettled = operation::list_unsettled(&reader).expect("run the startup scan");

    assert_eq!(
        unsettled.iter().map(|op| op.status).collect::<Vec<_>>(),
        vec![
            OperationStatus::Requested,
            OperationStatus::Authorized,
            OperationStatus::Started,
            OperationStatus::Unknown,
        ],
        "the four open states, oldest request first"
    );
    assert_eq!(
        unsettled.iter().map(|op| op.id).collect::<Vec<_>>(),
        vec![
            recorded[0].id,
            recorded[1].id,
            recorded[2].id,
            recorded[6].id
        ],
        "the longest-outstanding ambiguity is surfaced first"
    );

    for index in [3usize, 4, 5] {
        let settled = &recorded[index];
        assert!(
            !unsettled.iter().any(|op| op.id == settled.id),
            "{:?} is settled and must not be rescanned",
            settled.status
        );
        assert!(
            operation::get(&reader, settled.id)
                .expect("read the settled operation")
                .is_some(),
            "{:?} is excluded from the scan but still on record",
            settled.status
        );
    }
}

#[test]
fn an_operation_left_unknown_is_not_stamped_with_a_finish_time() {
    // UNKNOWN is an externally ambiguous outcome and must not be blindly
    // retried. A `finished_at` on such a row would read as "this is over" to
    // everything downstream, which is the collapse into success or failure the
    // status exists to refuse. So only a settled status is stamped.
    let h = Harness::new();
    let b = h.bootstrap();

    let mut ambiguous = operation(&h, b, "integration.post_webhook", OperationStatus::Started);
    ambiguous.recovery_strategy = RecoveryStrategy::NonIdempotentAmbiguous;
    ambiguous.started_at = Some(h.now());
    insert_operation(&h, b, &ambiguous).expect("insert the operation");

    set_operation_status(
        &h,
        b,
        ambiguous.id,
        OperationStatus::Unknown,
        Some("connection reset before the response was read"),
    )
    .expect("move the operation to UNKNOWN");

    let reader = h.db.reader().expect("open a reader");
    let stored = operation::get(&reader, ambiguous.id)
        .expect("read the operation")
        .expect("the operation was just inserted");
    assert_eq!(stored.status, OperationStatus::Unknown);
    assert!(
        !stored.status.is_settled(),
        "UNKNOWN is neither success nor failure"
    );
    assert_eq!(
        stored.finished_at, None,
        "an unresolved outcome must not carry a finish time that makes it look resolved"
    );
    assert_eq!(
        stored.started_at, ambiguous.started_at,
        "the attempt is still on record; only the outcome is open"
    );
    assert_eq!(
        stored.error.as_deref(),
        Some("connection reset before the response was read"),
        "the reason the outcome is unknown is what the reconciler has to work from"
    );
    assert_eq!(
        settle_at_start(
            stored.status,
            stored.dispatched_at.is_some(),
            stored.recovery_strategy,
            false,
            Evidence::Nothing,
        ),
        Settlement::Leave,
        "an ambiguous non-idempotent effect is never retried; only a person settles it"
    );
    assert!(
        operation::list_unsettled(&reader)
            .expect("run the startup scan")
            .iter()
            .any(|op| op.id == ambiguous.id),
        "and it is waiting for the next startup scan"
    );

    // The contrast is the point: a settled outcome does get a finish time.
    let settled = operation(&h, b, "integration.post_webhook", OperationStatus::Started);
    insert_operation(&h, b, &settled).expect("insert the second operation");
    set_operation_status(
        &h,
        b,
        settled.id,
        OperationStatus::Failed,
        Some("refused by the peer"),
    )
    .expect("move the operation to FAILED");
    let stored = operation::get(&reader, settled.id)
        .expect("read the operation")
        .expect("the operation was just inserted");
    assert_eq!(stored.status, OperationStatus::Failed);
    assert!(
        stored.finished_at.is_some(),
        "FAILED is settled, so it is stamped"
    );
}

#[test]
fn moving_an_operation_that_was_never_recorded_is_a_not_found() {
    // The table carries no version column — one component performs the effect,
    // so there is no second writer to arbitrate — which makes the rows-affected
    // check the only thing standing between a typo and a silent no-op.
    let h = Harness::new();
    let b = h.bootstrap();
    let store = SqliteEventStore::from_writer(&h.writer);
    let head_before = store
        .head()
        .expect("read head")
        .expect("bootstrap committed an event");

    let ghost: OperationId = h.world.next_id();
    let err = set_operation_status(&h, b, ghost, OperationStatus::Completed, None)
        .expect_err("there is no such operation to move");
    assert!(
        is_not_found(&err, "operation"),
        "expected a NotFound, got {err:?}"
    );
    assert_eq!(
        store.head().expect("read head"),
        Some(head_before),
        "the carrier event rolled back with the failed update"
    );
}

#[test]
fn an_operation_id_cannot_be_recorded_twice() {
    // A duplicate insert would mean one effect journalled as two, which is
    // exactly what `find_by_idempotency_key` and the recovery scan would then
    // reason wrongly about.
    let h = Harness::new();
    let b = h.bootstrap();

    let op = operation(&h, b, "workspace.publish", OperationStatus::Requested);
    insert_operation(&h, b, &op).expect("insert the operation");

    let mut duplicate = operation(&h, b, "workspace.publish", OperationStatus::Requested);
    duplicate.id = op.id;
    let err = insert_operation(&h, b, &duplicate).expect_err("the primary key must reject it");
    assert!(
        is_already_exists(&err, "operation"),
        "expected an AlreadyExists, got {err:?}"
    );

    let reader = h.db.reader().expect("open a reader");
    let stored = operation::get(&reader, op.id)
        .expect("read the operation")
        .expect("the first insert is still there");
    assert_eq!(
        stored.requested_at, op.requested_at,
        "the original row was not overwritten"
    );
}

#[test]
fn an_operations_status_moves_only_forward() {
    // A writer that read stale state could set a completed operation back and
    // run it again. A settled operation never moves, and nothing returns to an
    // earlier step.
    let h = Harness::new();
    let b = h.bootstrap();
    let op = operation(&h, b, "filesystem.read", OperationStatus::Requested);
    insert_operation(&h, b, &op).unwrap();

    set_operation_status(&h, b, op.id, OperationStatus::Authorized, None).unwrap();
    assert!(
        matches!(
            set_operation_status(&h, b, op.id, OperationStatus::Authorized, None),
            Err(StoreError::InvalidTransition { .. })
        ),
        "not twice"
    );
    set_operation_status(&h, b, op.id, OperationStatus::Completed, None).unwrap();
    for status in [
        OperationStatus::Requested,
        OperationStatus::Authorized,
        OperationStatus::Started,
        OperationStatus::Failed,
        OperationStatus::Cancelled,
        OperationStatus::Unknown,
    ] {
        assert!(
            matches!(
                set_operation_status(&h, b, op.id, status, None),
                Err(StoreError::InvalidTransition { .. })
            ),
            "a completed operation moved to {status:?}"
        );
    }
    let stored = oath_store::repository::operation::get(&h.db.reader().unwrap(), op.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, OperationStatus::Completed);

    // An outcome nobody could determine is not settled by a later status:
    // only a person's resolution moves it, which
    // `only_a_persons_resolution_moves_an_operation_out_of_unknown` covers.
    let unknown = operation(&h, b, "process.exec", OperationStatus::Requested);
    insert_operation(&h, b, &unknown).unwrap();
    set_operation_status(&h, b, unknown.id, OperationStatus::Unknown, None).unwrap();
    assert!(
        matches!(
            set_operation_status(&h, b, unknown.id, OperationStatus::Failed, Some("checked")),
            Err(StoreError::InvalidTransition { .. })
        ),
        "UNKNOWN is left only by a resolution"
    );
    assert!(is_not_found(
        &set_operation_status(
            &h,
            b,
            OperationId::generate(),
            OperationStatus::Failed,
            None
        )
        .unwrap_err(),
        "operation"
    ));
}

// --------------------------------------------------------------------------------:
// the dispatch mark and a person's resolution
// --------------------------------------------------------------------------------

/// Mark `operation_id` dispatched behind `operation.dispatched`.
fn dispatch(h: &Harness, b: Bootstrap, operation_id: OperationId) -> Result<(), StoreError> {
    commit_on_operation_stream(
        h,
        b,
        operation_id,
        DomainEvent::OperationDispatched(OperationDispatched {
            operation_id,
            files: Vec::new(),
        }),
        vec![StateMutation::DispatchOperation { operation_id }],
    )
}

/// Leave `operation_id` `UNKNOWN` behind `operation.unknown`.
fn leave_unknown(h: &Harness, b: Bootstrap, operation_id: OperationId) -> Result<(), StoreError> {
    commit_on_operation_stream(
        h,
        b,
        operation_id,
        DomainEvent::OperationUnknown(OperationUnknown {
            operation_id,
            reason: "the call was cut off after it was sent".to_owned(),
        }),
        vec![StateMutation::SetOperationStatus {
            operation_id,
            status: OperationStatus::Unknown,
            error: Some("the call was cut off after it was sent".to_owned()),
        }],
    )
}

/// A person's answer behind `operation.resolved`.
fn resolve(
    h: &Harness,
    b: Bootstrap,
    operation_id: OperationId,
    resolution: OperationResolution,
) -> Result<(), StoreError> {
    commit_on_operation_stream(
        h,
        b,
        operation_id,
        DomainEvent::OperationResolved(OperationResolved {
            operation_id,
            resolution,
        }),
        vec![StateMutation::ResolveOperation {
            operation_id,
            resolution,
            resolved_by: b.principal_id,
        }],
    )
}

fn read(h: &Harness, operation_id: OperationId) -> Operation {
    let reader = h.db.reader().expect("open a reader");
    operation::get(&reader, operation_id)
        .expect("read the operation")
        .expect("the operation exists")
}

#[test]
fn a_dispatch_mark_lands_once_and_only_on_a_started_operation() {
    // The mark is what tells an effect never sent from one that may have been.
    // It must never move, and never land on an operation that has not started
    // or has an outcome, or recovery would read the wrong one of the two.
    let h = Harness::new();
    let b = h.bootstrap();

    let requested = operation(&h, b, "exec", OperationStatus::Requested);
    insert_operation(&h, b, &requested).unwrap();
    let err = dispatch(&h, b, requested.id).unwrap_err();
    assert!(
        matches!(err, StoreError::InvalidTransition { .. }),
        "{err:?}"
    );

    let started = operation(&h, b, "exec", OperationStatus::Requested);
    insert_operation(&h, b, &started).unwrap();
    commit_on_operation_stream(
        &h,
        b,
        started.id,
        DomainEvent::OperationStarted(OperationStarted {
            operation_id: started.id,
            kind: started.kind.clone(),
            recovery_strategy: started.recovery_strategy,
        }),
        vec![StateMutation::SetOperationStatus {
            operation_id: started.id,
            status: OperationStatus::Started,
            error: None,
        }],
    )
    .unwrap();
    assert_eq!(read(&h, started.id).dispatched_at, None);

    dispatch(&h, b, started.id).expect("a started operation is marked");
    let marked = read(&h, started.id);
    assert!(marked.dispatched_at.is_some());
    assert_eq!(
        marked.status,
        OperationStatus::Started,
        "the mark moves no status"
    );

    let err = dispatch(&h, b, started.id).unwrap_err();
    assert!(
        matches!(err, StoreError::InvalidTransition { .. }),
        "a mark is never moved: {err:?}"
    );

    let err = dispatch(&h, b, h.world.next_id()).unwrap_err();
    assert!(is_not_found(&err, "operation"), "{err:?}");
}

#[test]
fn only_a_persons_resolution_moves_an_operation_out_of_unknown() {
    // Nothing the host observes later settles an effect it could not see, so an
    // ordinary status change out of `UNKNOWN` is refused, and a person's answer
    // is the one move there is. It keeps that the operation was `UNKNOWN` by
    // the resolution's presence.
    let h = Harness::new();
    let b = h.bootstrap();

    let op = operation(&h, b, "mcp.github.create_issue", OperationStatus::Requested);
    insert_operation(&h, b, &op).unwrap();
    leave_unknown(&h, b, op.id).unwrap();
    assert_eq!(read(&h, op.id).status, OperationStatus::Unknown);
    assert_eq!(read(&h, op.id).finished_at, None, "UNKNOWN is not settled");

    for status in [
        OperationStatus::Completed,
        OperationStatus::Failed,
        OperationStatus::Cancelled,
        OperationStatus::Unknown,
    ] {
        let err = set_operation_status(&h, b, op.id, status, None).unwrap_err();
        assert!(
            matches!(err, StoreError::InvalidTransition { .. }),
            "{status:?} out of UNKNOWN is refused: {err:?}"
        );
    }

    resolve(&h, b, op.id, OperationResolution::Happened).expect("a person settles it");
    let settled = read(&h, op.id);
    assert_eq!(settled.status, OperationStatus::Completed);
    assert_eq!(settled.resolution, Some(OperationResolution::Happened));
    assert_eq!(settled.resolved_by, Some(b.principal_id));
    assert!(settled.resolved_at.is_some());
    assert_eq!(
        settled.finished_at, settled.resolved_at,
        "settled when the person answered"
    );

    let err = resolve(&h, b, op.id, OperationResolution::DidNotHappen).unwrap_err();
    assert!(
        matches!(err, StoreError::InvalidTransition { .. }),
        "a settled operation is never resolved again: {err:?}"
    );
}

#[test]
fn a_resolution_that_it_did_not_happen_settles_failed() {
    let h = Harness::new();
    let b = h.bootstrap();
    let op = operation(&h, b, "exec", OperationStatus::Requested);
    insert_operation(&h, b, &op).unwrap();

    let err = resolve(&h, b, op.id, OperationResolution::DidNotHappen).unwrap_err();
    assert!(
        matches!(err, StoreError::InvalidTransition { .. }),
        "only an UNKNOWN operation is resolved: {err:?}"
    );

    leave_unknown(&h, b, op.id).unwrap();
    resolve(&h, b, op.id, OperationResolution::DidNotHappen).unwrap();
    let settled = read(&h, op.id);
    assert_eq!(settled.status, OperationStatus::Failed);
    assert_eq!(settled.resolution, Some(OperationResolution::DidNotHappen));
}
