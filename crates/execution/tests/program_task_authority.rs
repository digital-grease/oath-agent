//! What a task given to an agent program may have this host do.
//!
//! The program is no agent of this host's, so what it asks is asked in the name
//! of the agent that delegated its task, and answered by what the task holds
//! alone. Neither is given the other's: not a grant, not a person's answer. Its
//! role bounds it whatever a rule or a person says, and it holds nothing once
//! its task has ended.

use crate::common;

use common::{World, authorized};
use oath_core::agent::EpistemicRole;
use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::capability::{
    ApprovalResolution, ApprovalRisk, CapabilityGrant, DelegationPolicy, DenialReason,
    GrantConstraints, GrantIssuer, GrantLifetime, GrantSubject, PolicyEffect, PolicyLayer,
    ResourceScope,
};
use oath_core::event::{
    DomainEvent, ExtensionInstalled, InstallCause, NewEvent, OperationStarted, ProgramTaskCreated,
    StreamRef, WorkspaceCreated,
};
use oath_core::extension::{
    Extension, ExtensionClass, ExtensionIdentity, ExtensionSource, ExtensionStatus,
};
use oath_core::program_agent::{
    ProgramAgent, ProgramAgentConfig, ProgramKind, ProgramTask, TaskInput,
};
use oath_core::workspace::{Workspace, WorkspaceBackendKind, WorkspaceMode, WorkspaceStatus};
use oath_execution::delegation::Delegate;
use oath_execution::program_agent::ceiling::ceiling;
use oath_execution::{
    ApprovalDesk, ApprovalOutcome, AuthorizationDecision, CapabilityBroker, CapabilityRequest,
    ChildGrantRequest, derive_child_grant,
};
use oath_store::StateMutation;
use oath_store::repository::grant as grant_repo;

/// A task of `role` given to a program by the world's agent, with the view it
/// works in.
fn given(w: &World, role: EpistemicRole) -> (ProgramTask, Workspace) {
    given_to(w, role, None)
}

/// The same, given to a program whose person says `data` of it.
fn given_to(
    w: &World,
    role: EpistemicRole,
    data: Option<oath_core::extension::DataClass>,
) -> (ProgramTask, Workspace) {
    use oath_store::artifact::{ArtifactStore as _, LocalCasArtifactStore, PutRequest};
    let now = w.now();
    let manifest = LocalCasArtifactStore::open(
        w.dir.path().join("artifacts"),
        w.db.clone(),
        w.clock.clone(),
    )
    .unwrap()
    .put(
        b"{\"files\":{}}",
        PutRequest::new(oath_core::artifact::ArtifactKind::Blob, "application/json"),
    )
    .unwrap();
    let view = Workspace {
        id: w.ids.next_id(),
        backend: WorkspaceBackendKind::Copy,
        host_path: None,
        base_ref: None,
        base_manifest_artifact_id: Some(manifest.id),
        parent_workspace_id: Some(w.workspace_id),
        mode: WorkspaceMode::SnapshotRo,
        owner_agent_id: Some(w.agent_id),
        status: WorkspaceStatus::Ready,
        created_at: now,
        ended_at: None,
    };
    let program = Extension {
        id: w.ids.next_id(),
        identity: ExtensionIdentity {
            class: ExtensionClass::ExternalIntegration,
            publisher: "user".into(),
            name: format!("program-{}", view.id),
            version: "0.0.0".into(),
            digest: ContentDigest::new(DigestAlgorithm::Blake3, vec![1; 32]).unwrap(),
        },
        source: ExtensionSource::User,
        location: format!("/config/{}", view.id),
        workspace_id: None,
        status: ExtensionStatus::Available,
        session_id: None,
        enabled_digest: None,
        installed_identity: None,
        created_at: now,
        updated_at: now,
    };
    let operation = oath_core::operation::Operation {
        id: w.ids.next_id(),
        kind: "agents.delegate_program".into(),
        principal_id: w.principal_id,
        agent_id: Some(w.agent_id),
        task_id: Some(w.task_id),
        status: oath_core::operation::OperationStatus::Requested,
        idempotency_key: None,
        recovery_strategy: oath_core::operation::RecoveryStrategy::NonIdempotentAmbiguous,
        input_ref: None,
        output_ref: None,
        requested_at: now,
        started_at: None,
        finished_at: None,
        error: None,
        dispatched_at: None,
        resolution: None,
        resolved_by: None,
        resolved_at: None,
    };
    let task = oath_core::task::Task {
        forked_from_task_id: None,
        id: w.ids.next_id(),
        session_id: w.session_id,
        parent_task_id: Some(w.task_id),
        assigned_agent_id: None,
        objective: "fix the parser".into(),
        deliverable: None,
        success_criteria: Vec::new(),
        initial_constraints: Vec::new(),
        context_spec: oath_core::task::ContextSpec::default(),
        capability_request: Vec::new(),
        workspace_spec: oath_core::task::WorkspaceSpec::default(),
        budget_id: None,
        result_schema: None,
        contract_version: 1,
        created_at: now,
        amended_at: None,
        continues_task_id: None,
    };
    let program_task = ProgramTask {
        id: w.ids.next_id(),
        integration_id: program.id,
        task_id: task.id,
        operation_id: operation.id,
        requested_by_agent_id: w.agent_id,
        session_id: w.session_id,
        role,
        continues: None,
        model: None,
        effort: None,
        workspace_id: None,
        process_id: None,
        runs: 0,
        worked_ms: 0,
        limits: oath_core::program_agent::ProgramLimits::default(),
        program_version: None,
        conversation_id: None,
        pause: None,
        report: None,
        ending: None,
        created_at: now,
        started_at: None,
        ended_at: None,
    };
    let config = ProgramAgentConfig {
        program: ProgramKind::Antigravity,
        command: Vec::new(),
        directory: None,
        executable: None,
        task_input: TaskInput::Stdin,
        model: None,
        network: Vec::new(),
        commands: true,
        max_running: 2,
        keep_days: 30,
        wall_time_minutes: 30,
        pay_past_plan: false,
        past_plan_tokens: None,
        plan_share: None,
        task_tokens: None,
        task_cost: None,
        own_rules: false,
        sign_in: None,
        env: std::collections::BTreeMap::new(),
        conversations: None,
        own_files: Vec::new(),
        project_files: Vec::new(),
        description: None,
        data,
        local_network: Vec::new(),
    };
    let commit = |stream, event, mutations| {
        w.writer
            .commit(NewEvent::builder(stream, now, event).build(), mutations)
            .expect("record the fixture");
    };
    // The folder the session is in, recorded once.
    let recorded =
        oath_store::repository::workspace::get(&w.db.reader().unwrap(), w.workspace_id).unwrap();
    if recorded.is_none() {
        let folder = Workspace {
            id: w.workspace_id,
            backend: WorkspaceBackendKind::HostDirectory,
            host_path: Some("/repo".into()),
            base_manifest_artifact_id: None,
            parent_workspace_id: None,
            mode: WorkspaceMode::LiveRw,
            owner_agent_id: None,
            ..view.clone()
        };
        commit(
            StreamRef::workspace(folder.id),
            DomainEvent::WorkspaceCreated(WorkspaceCreated::from(&folder)),
            vec![StateMutation::InsertWorkspace(Box::new(folder))],
        );
    }
    commit(
        StreamRef::workspace(view.id),
        DomainEvent::WorkspaceCreated(WorkspaceCreated::from(&view)),
        vec![StateMutation::InsertWorkspace(Box::new(view.clone()))],
    );
    commit(
        StreamRef::extension(program.id),
        DomainEvent::ExtensionInstalled(ExtensionInstalled {
            extension_id: program.id,
            identity: program.identity.clone(),
            source: program.source,
            cause: InstallCause::Discovered,
        }),
        vec![
            StateMutation::RecordExtension(Box::new(program.clone())),
            StateMutation::RecordProgramAgent(Box::new(ProgramAgent {
                extension_id: program.id,
                name: program.identity.name.clone(),
                config,
            })),
        ],
    );
    commit(
        StreamRef::operation(operation.id),
        DomainEvent::OperationStarted(OperationStarted {
            operation_id: operation.id,
            kind: operation.kind.clone(),
            recovery_strategy: operation.recovery_strategy,
        }),
        vec![StateMutation::InsertOperation(Box::new(operation))],
    );
    let state = oath_core::task::TaskState::initial(task.id, now);
    commit(
        StreamRef::task(task.id),
        DomainEvent::ProgramTaskCreated(ProgramTaskCreated {
            program_task: program_task.clone(),
            not_run: Vec::new(),
        }),
        vec![
            StateMutation::InsertTask(Box::new(task)),
            StateMutation::InsertTaskState(Box::new(state)),
            StateMutation::InsertProgramTask(Box::new(program_task.clone())),
        ],
    );
    (program_task, view)
}

/// What the world's agent asks for on the program's behalf: its request, for
/// the program's task and over its view.
fn on_behalf(
    w: &World,
    task: &ProgramTask,
    view: &Workspace,
    capability: &str,
) -> CapabilityRequest {
    CapabilityRequest {
        task_id: task.task_id,
        workspace_id: Some(view.id),
        resource_scope: ResourceScope::Workspace {
            workspace_id: view.id,
        },
        ..w.request(capability)
    }
}

/// What the world's agent holds and may pass on.
fn held(w: &World, capability: &str) -> CapabilityGrant {
    let mut grant = w.grant(
        capability,
        GrantLifetime::Session,
        GrantIssuer::Policy {
            rule_id: w.ids.next_id(),
        },
    );
    grant.delegation_policy = DelegationPolicy::one_level();
    grant
}

/// `capability` as `task` is given it at its delegation, from `parent`.
fn passed_on(
    w: &World,
    parent: &CapabilityGrant,
    task: &ProgramTask,
    view: &Workspace,
) -> Result<CapabilityGrant, DenialReason> {
    derive_child_grant(
        parent,
        &ChildGrantRequest {
            delegate: Delegate::Program {
                program_task_id: task.id,
                delegated_by: w.agent_id,
            },
            capability: parent.capability.clone(),
            resource_scope: ResourceScope::Workspace {
                workspace_id: view.id,
            },
            view: Some(view.clone()),
            lifetime: GrantLifetime::Task,
            constraints: GrantConstraints::default(),
            expires_at: None,
            delegation: DelegationPolicy::default(),
            reason: "given to a program".into(),
        },
        &ceiling(task.role),
        w.ids.next_id(),
        w.now(),
    )
}

// The agent that delegated it holds the right to run commands in its session's
// folder, and the program's task the same over its own view. Each is answered
// by its own and refused the other's folder.
#[test]
fn a_programs_task_is_answered_by_what_it_holds_and_never_by_its_delegators() {
    let w = World::new();
    let (task, view) = given(&w, EpistemicRole::Implementer);
    let parent = held(&w, "process.exec");
    w.store_grant(&parent);
    let broker = w.broker(Vec::new());
    let asked = on_behalf(&w, &task, &view, "process.exec");

    // Nothing given yet: the agent's own answers nothing of the program's,
    // in the view or in the folder the view was made from.
    assert!(!matches!(
        broker.authorize(&asked),
        AuthorizationDecision::Authorized { .. }
    ));
    let mut in_the_folder = asked.clone();
    in_the_folder.workspace_id = Some(w.workspace_id);
    in_the_folder.resource_scope = parent.resource_scope.clone();
    assert!(!broker.holds(&in_the_folder));

    let given_it = passed_on(&w, &parent, &task, &view).unwrap();
    assert_eq!(given_it.subject, GrantSubject::ProgramTask(task.id));
    w.store_grant(&given_it);
    assert_eq!(authorized(&broker.authorize(&asked)), given_it.id);
    assert!(broker.holds(&asked));
    assert!(!broker.holds(&in_the_folder), "still not the folder itself");

    // And the program's is not the agent's: asked for its own task, it reaches
    // no view of the program's.
    let mut agents_own = asked.clone();
    agents_own.task_id = w.task_id;
    assert!(!broker.holds(&agents_own));
}

// Whatever a rule allows, a role may hold no more than its own work needs, and
// nothing not made for it is passed to it at all.
#[test]
fn a_programs_role_bounds_it_whatever_a_rule_says() {
    let w = World::new();
    let (reader, view) = given(&w, EpistemicRole::Explorer);
    w.rule("process.exec", PolicyLayer::User, PolicyEffect::Allow, true);
    let broker = w.broker(Vec::new());
    assert!(matches!(
        broker.authorize(&on_behalf(&w, &reader, &view, "process.exec")),
        AuthorizationDecision::Denied {
            reason: DenialReason::AboveProfileCeiling
        }
    ));
    assert_eq!(
        passed_on(&w, &held(&w, "process.exec"), &reader, &view).unwrap_err(),
        DenialReason::AboveProfileCeiling
    );
    // Work of this host's own is no program's to start, whatever its role.
    let (writer, its_view) = given(&w, EpistemicRole::Implementer);
    assert!(matches!(
        broker.authorize(&on_behalf(
            &w,
            &writer,
            &its_view,
            "integration.program.delegate"
        )),
        AuthorizationDecision::Denied {
            reason: DenialReason::AboveProfileCeiling
        }
    ));
}

// A person's answer to a question the program's work raised is the program's
// task's: "for this session" lets that task do it again and its delegator
// not once, and the same the other way.
#[test]
fn a_persons_answer_to_a_programs_question_is_that_tasks_alone() {
    let w = World::new();
    let (task, view) = given(&w, EpistemicRole::Implementer);
    let (another, anothers_view) = given(&w, EpistemicRole::Implementer);
    let desk = ApprovalDesk::new(w.db.clone(), w.writer.clone(), w.clock.clone());
    let broker = w.broker(Vec::new());
    let asked = on_behalf(&w, &task, &view, "filesystem.read");
    let raised = desk
        .raise(
            &asked,
            None,
            "the program would read",
            ApprovalRisk::Unknown,
        )
        .unwrap();
    let ApprovalOutcome::Granted { grant } = desk
        .resolve(
            raised.id,
            ApprovalResolution::AllowedSession,
            w.principal_id,
        )
        .unwrap()
    else {
        panic!("an answer for the session mints a grant");
    };
    assert_eq!(grant.subject, GrantSubject::ProgramTask(task.id));
    assert!(broker.holds(&asked));
    // The same thing, asked by the agent for its own task, and by another task
    // given to a program, each over the very view the answer was about.
    let mut agents_own = asked.clone();
    agents_own.task_id = w.task_id;
    assert!(!broker.holds(&agents_own));
    let mut anothers = asked.clone();
    anothers.task_id = another.task_id;
    assert!(!broker.holds(&anothers));
    assert!(!broker.holds(&on_behalf(&w, &another, &anothers_view, "filesystem.read")));

    // And an answer given to the agent is not the program's.
    let its_own = w.request("filesystem.read");
    let raised = desk
        .raise(
            &its_own,
            None,
            "the agent would read",
            ApprovalRisk::Unknown,
        )
        .unwrap();
    desk.resolve(
        raised.id,
        ApprovalResolution::AllowedSession,
        w.principal_id,
    )
    .unwrap();
    assert!(broker.holds(&its_own));
    let mut programs = its_own.clone();
    programs.task_id = task.task_id;
    assert!(!broker.holds(&programs));
}

// Its view is a view of the folder its delegator holds, and what it was given
// goes with its delegator's own: revoked there, it answers nothing.
#[test]
fn what_a_program_was_given_goes_with_what_it_was_given_from() {
    let w = World::new();
    let (task, view) = given(&w, EpistemicRole::Implementer);
    let parent = held(&w, "process.exec");
    w.store_grant(&parent);
    let mut elsewhere = view.clone();
    elsewhere.parent_workspace_id = Some(w.ids.next_id());
    assert_eq!(
        passed_on(&w, &parent, &task, &elsewhere).unwrap_err(),
        DenialReason::NoMatchingGrant
    );
    let given_it = passed_on(&w, &parent, &task, &view).unwrap();
    w.store_grant(&given_it);
    let broker = w.broker(Vec::new());
    let asked = on_behalf(&w, &task, &view, "process.exec");
    assert!(broker.holds(&asked));
    w.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(parent.id),
                w.now(),
                DomainEvent::CapabilityGrantRevoked(oath_core::event::CapabilityGrantRevoked {
                    grant_id: parent.id,
                    reason: "a person took it back".into(),
                }),
            )
            .build(),
            vec![StateMutation::RevokeCapabilityGrant {
                grant_id: parent.id,
            }],
        )
        .unwrap();
    assert!(!broker.holds(&asked));
    assert_eq!(
        grant_repo::list_active_for_subject(
            &w.db.reader().unwrap(),
            GrantSubject::ProgramTask(task.id)
        )
        .unwrap()
        .len(),
        1,
        "found by its holder, for the sweep to end"
    );
}

// A tool of an integration its person marked private, handed to a program:
// what it answers goes on to that program's vendor, so each call is asked about
// though a standing answer covers the tool, by a question that says why, and an
// answer for the task covers the rest of it. Neither a program its person says
// keeps what it is told nor one of this host's own agents is asked twice.
#[test]
fn what_a_private_integration_answers_is_asked_about_before_a_program_is_told() {
    use oath_core::extension::DataClass;
    let w = World::new();
    let notes = crate::private_data_taint::integration(
        &w,
        "notes",
        ExtensionSource::User,
        Some(DataClass::Private),
    );
    let tracker =
        crate::private_data_taint::integration(&w, "tracker", ExtensionSource::User, None);
    for integration in [notes, tracker] {
        crate::private_data_taint::standing(
            &w,
            "integration.mcp.read",
            crate::private_data_taint::item(integration, "get_issue"),
        );
    }
    let broker = w.broker(Vec::new());
    let read = |task: &ProgramTask, integration_id| CapabilityRequest {
        task_id: task.task_id,
        resource_scope: ResourceScope::Integration {
            integration_id,
            item: Some(oath_core::capability::IntegrationItem::Tool(
                "get_issue".into(),
            )),
        },
        ..w.request("integration.mcp.read")
    };
    // Handed both, as its delegation would.
    let hand = |task: &ProgramTask, view: &Workspace| {
        let parent = held(&w, "integration.mcp.read");
        w.store_grant(&parent);
        for integration_id in [notes, tracker] {
            let handed = derive_child_grant(
                &parent,
                &ChildGrantRequest {
                    delegate: Delegate::Program {
                        program_task_id: task.id,
                        delegated_by: w.agent_id,
                    },
                    capability: parent.capability.clone(),
                    resource_scope: read(task, integration_id).resource_scope,
                    view: None,
                    lifetime: GrantLifetime::Task,
                    constraints: GrantConstraints::default(),
                    expires_at: None,
                    delegation: DelegationPolicy::default(),
                    reason: format!("handed for work in {}", view.id),
                },
                &ceiling(task.role),
                w.ids.next_id(),
                w.now(),
            )
            .unwrap();
            w.store_grant(&handed);
        }
    };
    let (task, view) = given(&w, EpistemicRole::Explorer);
    // Not handed, it is nothing the program may ask for, whatever is allowed.
    assert!(matches!(
        broker.authorize(&read(&task, tracker)),
        AuthorizationDecision::Denied { .. }
    ));
    hand(&task, &view);
    authorized(&broker.authorize(&read(&task, tracker)));
    let asked = read(&task, notes);
    assert!(matches!(
        broker.authorize(&asked),
        AuthorizationDecision::ApprovalRequired
    ));
    let desk = ApprovalDesk::new(w.db.clone(), w.writer.clone(), w.clock.clone());
    let raised = desk
        .raise(&asked, None, "`mcp.notes.get_issue`", ApprovalRisk::Unknown)
        .unwrap();
    assert!(
        raised.reason.contains("notes is marked private")
            && raised.reason.contains("the program's vendor"),
        "{}",
        raised.reason
    );
    assert!(
        desk.resolve(raised.id, ApprovalResolution::AllowedPolicy, w.principal_id)
            .is_err(),
        "never always"
    );
    desk.resolve(raised.id, ApprovalResolution::AllowedTask, w.principal_id)
        .unwrap();
    authorized(&broker.authorize(&asked));

    // One whose person says it keeps what it is told, and the agent itself.
    let (trusted, its_view) = given_to(&w, EpistemicRole::Explorer, Some(DataClass::Private));
    hand(&trusted, &its_view);
    authorized(&broker.authorize(&read(&trusted, notes)));
    let mut agents_own = read(&task, notes);
    agents_own.task_id = w.task_id;
    authorized(&broker.authorize(&agents_own));
}
