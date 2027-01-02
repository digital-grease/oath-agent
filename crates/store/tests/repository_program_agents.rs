//! Program agents and the tasks they are given: recorded before anything
//! starts, started in a view of their own, paused and taken up there, corrected
//! by a task that goes on from them, ended once, and removed with their session.

use crate::common;

use common::{Bootstrap, Harness};
use oath_core::agent::{
    AgentMessage, AgentResult, AgentResultStatus, AgentUsage, EpistemicRole, MessagePriority,
    MessageType,
};
use oath_core::artifact::{ArtifactKind, ContentDigest, DigestAlgorithm};
use oath_core::capability::{
    CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime, GrantStatus,
    GrantSubject, ResourceScope,
};
use oath_core::event::{
    AgentResultRecorded, CapabilityGrantIssued, DomainEvent, ExtensionEnabled, ExtensionInstalled,
    InstallCause, NewEvent, OperationStarted, ProcessStarted, ProgramConversationOpened,
    ProgramMessageReceived, ProgramMessageSent, ProgramTaskCreated, ProgramTaskEnded,
    ProgramTaskExtended, ProgramTaskPaused, ProgramTaskStarted, StreamRef, WorkspaceCreated,
};
use oath_core::extension::{
    Extension, ExtensionClass, ExtensionIdentity, ExtensionSource, ExtensionStatus,
};
use oath_core::ids::{AgentId, ProcessId, ProgramTaskId, WorkspaceId};
use oath_core::memory::UnitInterval;
use oath_core::process::{CommandLine, Process, ProcessLifecycleClass, ProcessStatus};
use oath_core::program_agent::{
    ProgramAgent, ProgramAgentConfig, ProgramGoesOn, ProgramKind, ProgramLimits, ProgramPause,
    ProgramPauseReason, ProgramReport, ProgramTask, ProgramTaskEnding, TaskInput,
};
use oath_core::sandbox::{
    NetworkPolicy, ResourceLimits, Sandbox, SandboxBackendKind, SandboxSpec, SandboxStatus,
};
use oath_core::workspace::{Workspace, WorkspaceBackendKind, WorkspaceMode, WorkspaceStatus};
use oath_store::artifact::{ArtifactStore as _, PutRequest};
use oath_store::repository::{agent, agent_message, extension, grant, program_task};
use oath_store::{StateMutation, StoreError};

fn digest(byte: u8) -> ContentDigest {
    ContentDigest::new(DigestAlgorithm::Blake3, vec![byte; 32]).unwrap()
}

fn commit(
    h: &Harness,
    stream: StreamRef,
    payload: DomainEvent,
    mutations: Vec<StateMutation>,
) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(stream, h.now(), payload)
                .id(h.world.next_id())
                .build(),
            mutations,
        )
        .map(|_| ())
}

fn config() -> ProgramAgentConfig {
    ProgramAgentConfig {
        program: ProgramKind::Antigravity,
        command: Vec::new(),
        directory: None,
        executable: None,
        task_input: TaskInput::Stdin,
        model: Some("a-model".into()),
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
        own_rules: true,
        sign_in: None,
        env: std::collections::BTreeMap::new(),
        conversations: None,
        own_files: Vec::new(),
        project_files: Vec::new(),
        description: None,
        data: None,
        local_network: Vec::new(),
    }
}

/// A program agent as found in the person's configuration, not yet enabled.
fn installed(h: &Harness, name: &str) -> Extension {
    let extension = Extension {
        id: h.world.next_id(),
        identity: ExtensionIdentity {
            class: ExtensionClass::ExternalIntegration,
            publisher: "user".into(),
            name: name.into(),
            version: "0.0.0".into(),
            digest: digest(1),
        },
        source: ExtensionSource::User,
        location: format!("/config/{name}"),
        workspace_id: None,
        status: ExtensionStatus::Available,
        session_id: None,
        enabled_digest: None,
        installed_identity: None,
        created_at: h.now(),
        updated_at: h.now(),
    };
    commit(
        h,
        StreamRef::extension(extension.id),
        DomainEvent::ExtensionInstalled(ExtensionInstalled {
            extension_id: extension.id,
            identity: extension.identity.clone(),
            source: extension.source,
            cause: InstallCause::Discovered,
        }),
        vec![
            StateMutation::RecordExtension(Box::new(extension.clone())),
            StateMutation::RecordProgramAgent(Box::new(ProgramAgent {
                extension_id: extension.id,
                name: name.into(),
                config: config(),
            })),
        ],
    )
    .unwrap();
    extension
}

/// A task given to `program` by the bootstrap's root agent, recorded and not
/// started.
fn given_as(
    h: &Harness,
    b: Bootstrap,
    program: &Extension,
    role: EpistemicRole,
    continues: Option<ProgramTaskId>,
) -> Result<ProgramTask, StoreError> {
    let task = oath_core::task::Task {
        forked_from_task_id: None,
        id: h.world.next_id(),
        session_id: b.session_id,
        parent_task_id: Some(b.task_id),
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
        created_at: h.now(),
        amended_at: None,
        continues_task_id: None,
    };
    let operation = oath_core::operation::Operation {
        id: h.world.next_id(),
        kind: "agents.delegate_program".into(),
        principal_id: b.principal_id,
        agent_id: Some(b.agent_id),
        task_id: Some(b.task_id),
        status: oath_core::operation::OperationStatus::Requested,
        idempotency_key: None,
        recovery_strategy: oath_core::operation::RecoveryStrategy::NonIdempotentAmbiguous,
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
    };
    commit(
        h,
        StreamRef::operation(operation.id),
        DomainEvent::OperationStarted(OperationStarted {
            operation_id: operation.id,
            kind: operation.kind.clone(),
            recovery_strategy: operation.recovery_strategy,
        }),
        vec![StateMutation::InsertOperation(Box::new(operation.clone()))],
    )
    .unwrap();
    let given = ProgramTask {
        id: h.world.next_id(),
        integration_id: program.id,
        task_id: task.id,
        operation_id: operation.id,
        requested_by_agent_id: b.agent_id,
        session_id: b.session_id,
        role,
        continues,
        model: Some("a-model".into()),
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
        created_at: h.now(),
        started_at: None,
        ended_at: None,
    };
    commit(
        h,
        StreamRef::task(task.id),
        DomainEvent::ProgramTaskCreated(ProgramTaskCreated {
            program_task: given.clone(),
            not_run: Vec::new(),
        }),
        vec![
            StateMutation::InsertTask(Box::new(task)),
            StateMutation::InsertProgramTask(Box::new(given.clone())),
        ],
    )?;
    Ok(given)
}

/// A task to change files, given to `program`.
fn given(h: &Harness, b: Bootstrap, program: &Extension) -> ProgramTask {
    given_as(h, b, program, EpistemicRole::Implementer, None).unwrap()
}

/// The view a program works in, a copy of a person's folder made for no
/// agent.
fn view(h: &Harness) -> WorkspaceId {
    let folder = Workspace {
        id: h.world.next_id(),
        backend: WorkspaceBackendKind::HostDirectory,
        host_path: Some(format!("/repo/{}", h.world.next_id::<WorkspaceId>())),
        base_ref: None,
        base_manifest_artifact_id: None,
        parent_workspace_id: None,
        mode: WorkspaceMode::LiveRw,
        owner_agent_id: None,
        status: WorkspaceStatus::Ready,
        created_at: h.now(),
        ended_at: None,
    };
    let manifest = h
        .artifacts
        .put(
            b"{}",
            PutRequest::new(ArtifactKind::Report, "application/json"),
        )
        .unwrap();
    let view = Workspace {
        id: h.world.next_id(),
        backend: WorkspaceBackendKind::Copy,
        host_path: None,
        base_manifest_artifact_id: Some(manifest.id),
        parent_workspace_id: Some(folder.id),
        mode: WorkspaceMode::OverlayRw,
        ..folder.clone()
    };
    let id = view.id;
    for workspace in [folder, view] {
        commit(
            h,
            StreamRef::workspace(workspace.id),
            DomainEvent::WorkspaceCreated(WorkspaceCreated::from(&workspace)),
            vec![StateMutation::InsertWorkspace(Box::new(workspace))],
        )
        .unwrap();
    }
    id
}

/// Start `given` in `workspace_id`: its sandbox, its process and its own
/// start, in one commit as the host makes them.
fn start(
    h: &Harness,
    b: Bootstrap,
    given: &ProgramTask,
    workspace_id: WorkspaceId,
) -> Result<ProcessId, StoreError> {
    let sandbox = Sandbox {
        id: h.world.next_id(),
        backend: SandboxBackendKind::Bubblewrap,
        workspace_id: Some(workspace_id),
        task_id: Some(given.task_id),
        spec_digest: digest(3),
        spec: SandboxSpec {
            given: None,
            shared_loopback: false,
            landlock: None,
            secrets: Vec::new(),
            mounts: Vec::new(),
            network: NetworkPolicy::Off,
            limits: ResourceLimits {
                tasks_max: None,
                cpu_weight: None,
                memory_max_bytes: None,
                memory_swap_max_bytes: None,
                max_processes: 256,
                max_open_files: 1024,
                max_file_size_bytes: 1 << 30,
                core_dump_bytes: 0,
            },
            environment: Vec::new(),
            syscall_filter: None,
            path: Vec::new(),
            browser: None,
        },
        status: SandboxStatus::Active,
        created_at: h.now(),
        ended_at: None,
        plugin_instance_id: None,
    };
    let process = Process {
        by_person: false,
        applied_syscall_filter: None,
        limit_reached: None,
        id: h.world.next_id(),
        owner_agent_id: Some(b.agent_id),
        task_id: Some(given.task_id),
        workspace_id: Some(workspace_id),
        sandbox_id: sandbox.id,
        operation_id: Some(given.operation_id),
        command: CommandLine {
            program: "agy".into(),
            args: Vec::new(),
        },
        lifecycle_class: ProcessLifecycleClass::Attached,
        supervisor_backend: None,
        supervisor_identity: None,
        status: ProcessStatus::Running,
        started_at: h.now(),
        ended_at: None,
        stdout_artifact_id: None,
        stderr_artifact_id: None,
        exit_code: None,
        plugin_instance_id: None,
    };
    let process_id = process.id;
    commit(
        h,
        StreamRef::task(given.task_id),
        DomainEvent::ProcessStarted(ProcessStarted {
            applied_syscall_filter: None,
            process_id,
            sandbox_id: sandbox.id,
            backend: sandbox.backend,
            spec_digest: sandbox.spec_digest.clone(),
            command: process.command.clone(),
            lifecycle_class: process.lifecycle_class,
            operation_id: process.operation_id,
        }),
        vec![
            StateMutation::InsertSandbox(Box::new(sandbox)),
            StateMutation::InsertProcess(Box::new(process)),
        ],
    )?;
    commit(
        h,
        StreamRef::task(given.task_id),
        DomainEvent::ProgramTaskStarted(ProgramTaskStarted {
            program_task_id: given.id,
            workspace_id,
            process_id,
            run: 1,
            worked_ms: 0,
        }),
        vec![StateMutation::StartProgramTask {
            program_task_id: given.id,
            workspace_id,
            process_id,
        }],
    )?;
    Ok(process_id)
}

fn end(
    h: &Harness,
    given: &ProgramTask,
    ending: ProgramTaskEnding,
    report: Option<ProgramReport>,
) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::task(given.task_id),
        DomainEvent::ProgramTaskEnded(ProgramTaskEnded {
            program_task_id: given.id,
            ending,
            worked_ms: WORKED_MS,
            report: report.clone(),
        }),
        vec![StateMutation::EndProgramTask {
            program_task_id: given.id,
            ending,
            worked_ms: WORKED_MS,
            report,
        }],
    )
}

/// How long every task here is said to have worked when it ends.
const WORKED_MS: u64 = 61_000;

fn open(h: &Harness, given: &ProgramTask, conversation: &str) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::task(given.task_id),
        DomainEvent::ProgramConversationOpened(ProgramConversationOpened {
            program_task_id: given.id,
            conversation_id: conversation.into(),
            model: None,
            effort: Some("high".into()),
            program_version: Some("1.6.4".into()),
        }),
        vec![StateMutation::OpenProgramConversation {
            program_task_id: given.id,
            conversation_id: conversation.into(),
            model: None,
            effort: Some("high".into()),
            program_version: Some("1.6.4".into()),
        }],
    )
}

fn pause(
    h: &Harness,
    given: &ProgramTask,
    reason: ProgramPauseReason,
    worked_ms: u64,
) -> Result<ProgramPause, StoreError> {
    pause_until(h, given, reason, worked_ms, None)
}

fn pause_until(
    h: &Harness,
    given: &ProgramTask,
    reason: ProgramPauseReason,
    worked_ms: u64,
    until: Option<oath_core::Timestamp>,
) -> Result<ProgramPause, StoreError> {
    let pause = ProgramPause {
        reason,
        at: h.now(),
        until,
        goes_on: None,
    };
    commit(
        h,
        StreamRef::task(given.task_id),
        DomainEvent::ProgramTaskPaused(ProgramTaskPaused {
            program_task_id: given.id,
            pause,
            worked_ms,
            report: Some(report()),
        }),
        vec![StateMutation::PauseProgramTask {
            program_task_id: given.id,
            pause,
            worked_ms,
            report: Some(report()),
        }],
    )
    .map(|()| pause)
}

fn report() -> ProgramReport {
    ProgramReport {
        input_tokens: Some(11_354),
        cached_tokens: Some(4_096),
        output_tokens: Some(51),
        plan_permille: Some(4),
        past_plan_tokens: None,
        cost: None,
        refused_actions: 1,
    }
}

// A program's task is recorded before anything starts, starts once, in the view
// made for it, and changes no more once it has ended.
#[test]
fn a_programs_task_starts_once_and_changes_no_more_once_ended() {
    let h = Harness::new();
    let b = h.bootstrap();
    let program = installed(&h, "antigravity");
    let task = given(&h, b, &program);
    let reader = h.db.reader().unwrap();
    for found in [
        program_task::get(&reader, task.id).unwrap(),
        program_task::for_task(&reader, task.task_id).unwrap(),
        program_task::for_operation(&reader, task.operation_id).unwrap(),
    ] {
        assert_eq!(found, Some(task.clone()));
    }
    assert_eq!(program_task::unended(&reader).unwrap(), vec![task.clone()]);
    assert_eq!(program_task::running_of(&reader, program.id).unwrap(), 1);
    assert!(!task.is_running(), "recorded, and nothing started");
    drop(reader);

    assert!(
        matches!(
            end(&h, &task, ProgramTaskEnding::Finished, None),
            Err(StoreError::Domain(_))
        ),
        "a program that never started finished nothing"
    );
    let workspace_id = view(&h);
    let process_id = start(&h, b, &task, workspace_id).unwrap();
    assert!(
        matches!(
            start(&h, b, &task, view(&h)),
            Err(StoreError::InvalidTransition { .. })
        ),
        "started once"
    );
    let reader = h.db.reader().unwrap();
    let running = program_task::for_process(&reader, process_id)
        .unwrap()
        .unwrap();
    assert!(running.is_running());
    assert_eq!(running.workspace_id, Some(workspace_id));
    assert_eq!(running.program_version, None, "it has not said one yet");
    drop(reader);
    open(&h, &task, "conversation-1").unwrap();
    let reader = h.db.reader().unwrap();
    let opened = program_task::get(&reader, task.id).unwrap().unwrap();
    assert_eq!(opened.program_version.as_deref(), Some("1.6.4"));
    drop(reader);

    end(&h, &task, ProgramTaskEnding::Finished, Some(report())).unwrap();
    assert!(matches!(
        end(&h, &task, ProgramTaskEnding::Cancelled, None),
        Err(StoreError::InvalidTransition { .. })
    ));
    let reader = h.db.reader().unwrap();
    let ended = program_task::for_session(&reader, b.session_id)
        .unwrap()
        .remove(0);
    assert_eq!(ended.ending, Some(ProgramTaskEnding::Finished));
    assert_eq!(ended.report, Some(report()));
    assert_eq!(ended.worked_ms, WORKED_MS);
    assert!(program_task::unended(&reader).unwrap().is_empty());
    assert_eq!(program_task::running_of(&reader, program.id).unwrap(), 0);
}

// A task whose program stopped with a conversation to take up is paused, keeps
// what it had, and is taken up in the same view by another process, as often as
// it must be. Paused, it is not one of those running at once.
#[test]
fn a_paused_task_is_taken_up_in_its_own_view_and_keeps_what_it_did() {
    let h = Harness::new();
    let b = h.bootstrap();
    let program = installed(&h, "antigravity");
    let task = given(&h, b, &program);
    let own = view(&h);
    let first = start(&h, b, &task, own).unwrap();
    assert!(
        matches!(
            pause(&h, &task, ProgramPauseReason::HostStopped, 1_000),
            Err(StoreError::Domain(_))
        ),
        "with no conversation there is nothing to take up"
    );
    open(&h, &task, "c1").unwrap();
    assert!(
        matches!(
            open(&h, &task, "c2"),
            Err(StoreError::InvalidTransition { .. })
        ),
        "one task, one conversation"
    );
    let held = pause(&h, &task, ProgramPauseReason::HostStopped, 40_000).unwrap();
    let reader = h.db.reader().unwrap();
    let paused = program_task::get(&reader, task.id).unwrap().unwrap();
    assert_eq!(paused.pause, Some(held));
    assert!(!paused.is_running());
    assert_eq!(paused.effort.as_deref(), Some("high"));
    assert_eq!(paused.model.as_deref(), Some("a-model"), "as asked for");
    assert_eq!(program_task::running_of(&reader, program.id).unwrap(), 0);
    assert_eq!(program_task::unended(&reader).unwrap().len(), 1);
    drop(reader);

    assert!(
        matches!(
            start(&h, b, &task, view(&h)),
            Err(StoreError::InvalidTransition { .. })
        ),
        "never in another view"
    );
    let second = start(&h, b, &task, own).unwrap();
    assert_ne!(first, second);
    let reader = h.db.reader().unwrap();
    let again = program_task::get(&reader, task.id).unwrap().unwrap();
    assert!(again.is_running());
    assert_eq!((again.runs, again.process_id), (2, Some(second)));
    assert_eq!(again.started_at, paused.started_at, "when it first started");
    assert_eq!(again.worked_ms, 40_000);
    drop(reader);
    assert!(
        matches!(
            pause(&h, &task, ProgramPauseReason::PlanSpent, 39_999),
            Err(StoreError::InvalidTransition { .. })
        ),
        "what it worked never goes down"
    );
    pause(&h, &task, ProgramPauseReason::PlanSpent, 50_000).unwrap();
    end(&h, &task, ProgramTaskEnding::Cancelled, None).unwrap();
    let reader = h.db.reader().unwrap();
    let ended = program_task::get(&reader, task.id).unwrap().unwrap();
    assert_eq!(ended.pause, None, "an ended task waits for nothing");
    assert_eq!(ended.report, Some(report()), "what it had said is kept");
}

// Putting right what an ended task did is a task of its own, in the same view
// and the same conversation, and one task is gone on from once. A verifier
// goes on from none.
#[test]
fn a_correction_continues_one_ended_task_in_its_view() {
    let h = Harness::new();
    let b = h.bootstrap();
    let program = installed(&h, "antigravity");
    let first = given(&h, b, &program);
    let own = view(&h);
    let go_on = |role, from: &ProgramTask| given_as(&h, b, &program, role, Some(from.id));
    start(&h, b, &first, own).unwrap();
    open(&h, &first, "c1").unwrap();
    assert!(
        matches!(
            go_on(EpistemicRole::Implementer, &first),
            Err(StoreError::InvalidTransition { .. })
        ),
        "still at work"
    );
    end(&h, &first, ProgramTaskEnding::Finished, None).unwrap();
    assert!(
        matches!(
            go_on(EpistemicRole::Verifier, &first),
            Err(StoreError::Domain(_))
        ),
        "nothing checks its own work"
    );
    let other = installed(&h, "another");
    assert!(
        matches!(
            given_as(&h, b, &other, EpistemicRole::Implementer, Some(first.id)),
            Err(StoreError::InvalidTransition { .. })
        ),
        "another program's conversation"
    );
    let second = go_on(EpistemicRole::Implementer, &first).unwrap();
    assert!(
        go_on(EpistemicRole::Implementer, &first).is_err(),
        "gone on from once"
    );
    assert!(
        matches!(
            start(&h, b, &second, view(&h)),
            Err(StoreError::InvalidTransition { .. })
        ),
        "in the view it goes on in"
    );
    start(&h, b, &second, own).unwrap();
    let reader = h.db.reader().unwrap();
    let ids = |tasks: Vec<ProgramTask>| tasks.iter().map(|t| t.id).collect::<Vec<_>>();
    assert_eq!(
        ids(program_task::in_view(&reader, own).unwrap()),
        vec![first.id, second.id]
    );
    assert_eq!(
        program_task::continued_by(&reader, first.id)
            .unwrap()
            .map(|t| t.id),
        Some(second.id)
    );
    drop(reader);

    let silent = given(&h, b, &program);
    start(&h, b, &silent, view(&h)).unwrap();
    end(&h, &silent, ProgramTaskEnding::Failed, None).unwrap();
    assert!(
        matches!(
            go_on(EpistemicRole::Implementer, &silent),
            Err(StoreError::InvalidTransition { .. })
        ),
        "it never opened a conversation to go on in"
    );
}

// A program asks the agent that delegated its task, and is answered, in the
// same table as any agent: at one end of a message, and at one end only.
#[test]
fn a_program_asks_and_is_answered_as_a_message_between_it_and_its_delegator() {
    let h = Harness::new();
    let b = h.bootstrap();
    let program = installed(&h, "antigravity");
    let task = given(&h, b, &program);
    let question = AgentMessage {
        id: h.world.next_id(),
        from_agent_id: None,
        to_agent_id: Some(b.agent_id),
        remote_task_id: None,
        program_task_id: Some(task.id),
        task_id: task.task_id,
        r#type: MessageType::Question,
        body: "Which colour? red, green or blue".into(),
        references: Vec::new(),
        in_reply_to: None,
        priority: MessagePriority::High,
        read_at: None,
        created_at: h.now(),
    };
    let answer = AgentMessage {
        id: h.world.next_id(),
        from_agent_id: Some(b.agent_id),
        to_agent_id: None,
        task_id: b.task_id,
        r#type: MessageType::Answer,
        body: "green".into(),
        in_reply_to: Some(question.id),
        created_at: h.now(),
        ..question.clone()
    };
    commit(
        &h,
        StreamRef::agent(b.agent_id),
        DomainEvent::ProgramMessageReceived(ProgramMessageReceived {
            message_id: question.id,
            program_task_id: task.id,
            to_agent_id: b.agent_id,
            task_id: task.task_id,
            r#type: question.r#type,
            body: question.body.clone(),
            in_reply_to: question.in_reply_to,
            from_host: false,
        }),
        vec![StateMutation::InsertAgentMessage(Box::new(
            question.clone(),
        ))],
    )
    .unwrap();
    commit(
        &h,
        StreamRef::agent(b.agent_id),
        DomainEvent::ProgramMessageSent(ProgramMessageSent {
            message_id: answer.id,
            from_agent_id: b.agent_id,
            program_task_id: task.id,
            task_id: b.task_id,
            r#type: answer.r#type,
            body: answer.body.clone(),
            in_reply_to: answer.in_reply_to,
        }),
        vec![StateMutation::InsertAgentMessage(Box::new(answer.clone()))],
    )
    .unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(
        agent_message::with_program_task(&reader, task.id).unwrap(),
        vec![question.clone(), answer.clone()]
    );
    assert_eq!(
        agent_message::unread_for(&reader, b.agent_id).unwrap(),
        vec![question.clone()]
    );
    drop(reader);
    let writer = rusqlite::Connection::open(h.dir.path().join("state.db")).unwrap();
    for set in [
        "program_task_id = NULL".to_owned(),
        format!("to_agent_id = '{}'", h.world.next_id::<AgentId>()),
        "to_agent_id = NULL".to_owned(),
    ] {
        assert!(
            writer
                .execute(
                    &format!("UPDATE agent_messages SET {set} WHERE id = ?1"),
                    [question.id.to_string()]
                )
                .is_err(),
            "{set}"
        );
    }
}

// The table holds the domain's rules whoever writes it.
#[test]
fn the_table_refuses_a_programs_task_that_contradicts_itself() {
    let h = Harness::new();
    let b = h.bootstrap();
    let program = installed(&h, "antigravity");
    let waiting = given(&h, b, &program);
    let running = given(&h, b, &program);
    start(&h, b, &running, view(&h)).unwrap();
    let writer = rusqlite::Connection::open(h.dir.path().join("state.db")).unwrap();
    let now = "'2026-01-01T00:00:00Z'";
    for (id, set) in [
        (waiting.id, format!("started_at = {now}")),
        (waiting.id, "ending = 'LOST'".to_owned()),
        (waiting.id, format!("ending = 'FINISHED', ended_at = {now}")),
        (
            waiting.id,
            format!("ending = 'OUT_OF_TIME', ended_at = {now}"),
        ),
        (
            waiting.id,
            format!("ending = 'ELSEWHERE', ended_at = {now}"),
        ),
        (running.id, "workspace_id = NULL".to_owned()),
        (
            running.id,
            format!("ending = 'NOT_STARTED', ended_at = {now}"),
        ),
        (waiting.id, "report = '{}'".to_owned()),
        (waiting.id, "runs = 1".to_owned()),
        (running.id, "runs = 0".to_owned()),
        (waiting.id, "role = 'ORCHESTRATOR'".to_owned()),
        (waiting.id, "continues = id".to_owned()),
        (
            waiting.id,
            format!("role = 'VERIFIER', continues = '{}'", running.id),
        ),
        (running.id, format!("pause = 'QUESTION', paused_at = {now}")),
        (
            running.id,
            "conversation_id = 'c1', pause = 'QUESTION'".to_owned(),
        ),
        (
            running.id,
            format!("conversation_id = 'c1', pause = 'ELSEWHERE', paused_at = {now}"),
        ),
        (
            running.id,
            format!(
                "conversation_id = 'c1', pause = 'QUESTION', paused_at = {now}, \
                 ending = 'LOST', ended_at = {now}"
            ),
        ),
        (running.id, format!("paused_until = {now}")),
        (running.id, "program_version = ''".to_owned()),
    ] {
        assert!(
            writer
                .execute(
                    &format!("UPDATE program_tasks SET {set} WHERE id = ?1"),
                    [id.to_string()]
                )
                .is_err(),
            "{set}"
        );
    }
}

// A program's result names its task in place of a child, carries an assertion
// and nothing above it, and may name the change set the host read from its view.
#[test]
fn a_programs_result_is_an_assertion_that_names_its_task_alone() {
    let h = Harness::new();
    let b = h.bootstrap();
    let program = installed(&h, "antigravity");
    let task = given(&h, b, &program);
    start(&h, b, &task, view(&h)).unwrap();
    end(&h, &task, ProgramTaskEnding::Finished, Some(report())).unwrap();
    let stored = h
        .artifacts
        .put(
            b"{\"summary\":\"fixed\"}",
            PutRequest::new(ArtifactKind::Report, "application/json"),
        )
        .unwrap()
        .id;
    let mut result = AgentResult {
        id: h.world.next_id(),
        agent_id: None,
        remote_task_id: None,
        program_task_id: Some(task.id),
        authority: AgentResult::CHILD_AUTHORITY,
        task_id: task.task_id,
        status: AgentResultStatus::Completed,
        summary: "fixed".into(),
        findings: Vec::new(),
        evidence: Vec::new(),
        artifacts: Vec::new(),
        changesets: vec![h.world.next_id()],
        unresolved: vec!["it was refused a command".into()],
        memory_proposals: Vec::new(),
        usage: AgentUsage::default(),
        artifact_id: stored,
        created_at: h.now(),
    };
    let record = |result: &AgentResult| {
        commit(
            &h,
            StreamRef::task(task.task_id),
            DomainEvent::AgentResultRecorded(AgentResultRecorded {
                result_id: result.id,
                agent_id: result.agent_id,
                remote_task_id: None,
                program_task_id: result.program_task_id,
                task_id: task.task_id,
                status: result.status,
                artifact_id: stored,
            }),
            vec![StateMutation::InsertAgentResult(Box::new(result.clone()))],
        )
    };
    assert!(
        matches!(record(&result), Err(StoreError::Domain(_))),
        "a program's result is never a child's inference"
    );
    result.authority = AgentResult::REMOTE_AUTHORITY;
    result.agent_id = Some(b.agent_id);
    assert!(
        matches!(record(&result), Err(StoreError::Domain(_))),
        "nor a child's as well"
    );
    result.agent_id = None;
    record(&result).unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(
        agent::result_for_program_task(&reader, task.id).unwrap(),
        Some(result.clone())
    );
    assert_eq!(agent::get_result(&reader, result.id).unwrap(), Some(result));
    drop(reader);
    let writer = rusqlite::Connection::open(h.dir.path().join("state.db")).unwrap();
    for sql in [
        format!("UPDATE agent_results SET agent_id = '{}'", b.agent_id),
        "UPDATE agent_results SET authority = 'SUBAGENT_INFERENCE'".to_owned(),
        "UPDATE agent_results SET program_task_id = NULL".to_owned(),
    ] {
        assert!(writer.execute(&sql, []).is_err(), "{sql}");
    }
}

// A program agent takes part only enabled at the digest of the configuration it
// now has: found is not enabled, and a configuration that changed since is not
// the one a person enabled.
#[test]
fn a_program_agent_takes_part_only_as_a_person_enabled_it() {
    let h = Harness::new();
    let mut program = installed(&h, "antigravity");
    let reader = h.db.reader().unwrap();
    let agent = extension::find_program_agent(&reader, "antigravity")
        .unwrap()
        .unwrap();
    assert_eq!(agent.config, config());
    assert_eq!(
        extension::get_program_agent(&reader, program.id).unwrap(),
        Some(agent.clone())
    );
    assert_eq!(extension::program_agents(&reader).unwrap().len(), 1);
    assert_eq!(
        extension::get_remote_agent(&reader, program.id).unwrap(),
        None
    );
    assert_eq!(
        extension::get_integration(&reader, program.id).unwrap(),
        None,
        "nor is it an MCP server"
    );
    drop(reader);
    assert!(!agent.takes_part(&program), "found, and not yet enabled");

    let enable = |program: &Extension| {
        commit(
            &h,
            StreamRef::extension(program.id),
            DomainEvent::ExtensionEnabled(ExtensionEnabled {
                extension_id: program.id,
                identity: program.identity.clone(),
                enabled_by: h.world.next_id(),
                reach: None,
            }),
            vec![StateMutation::RecordExtension(Box::new(program.clone()))],
        )
    };
    program.status = ExtensionStatus::Enabled;
    assert!(
        enable(&program).is_err(),
        "enabled at no digest, whatever its source"
    );
    program.enabled_digest = Some(program.identity.digest.clone());
    enable(&program).unwrap();
    assert!(agent.takes_part(&program));
    program.identity.digest = digest(2);
    assert!(!agent.takes_part(&program), "its configuration changed");
}

// A program has no tools, resources or prompts, and no card, catalog or
// protocol version: the table refuses each whoever writes it.
#[test]
fn a_program_agent_has_nothing_of_a_servers_or_a_remote_agents() {
    let h = Harness::new();
    let program = installed(&h, "antigravity");
    let writer = rusqlite::Connection::open(h.dir.path().join("state.db")).unwrap();
    for sql in [
        "INSERT INTO integration_resources (extension_id, uri, template, name, catalog_version)
         VALUES (?1, 'file:///a', 0, 'a', 1)",
        "INSERT INTO integration_prompts (extension_id, name, catalog_version)
         VALUES (?1, 'a', 1)",
        "UPDATE integrations SET catalog_version = 1 WHERE extension_id = ?1",
        "UPDATE integrations SET protocol_version = '1.0' WHERE extension_id = ?1",
        "UPDATE integrations SET server_description = 'x' WHERE extension_id = ?1",
        "UPDATE integrations SET program = '[]' WHERE extension_id = ?1",
    ] {
        assert!(
            writer.execute(sql, [program.id.to_string()]).is_err(),
            "{sql}"
        );
    }
}

// Deleting a session removes the tasks it gave programs, whatever they had
// come to, and what each held, and says how many had started, since what those were sent their
// vendors keep. The program agent itself is the person's and stays.
#[test]
fn deleting_a_session_removes_its_programs_tasks_and_says_which_had_started() {
    let h = Harness::new();
    let b = h.bootstrap();
    let program = installed(&h, "antigravity");
    let finished = given(&h, b, &program);
    let process_id = start(&h, b, &finished, view(&h)).unwrap();
    end(&h, &finished, ProgramTaskEnding::Finished, Some(report())).unwrap();
    commit(
        &h,
        StreamRef::task(finished.task_id),
        DomainEvent::ProcessEnded(oath_core::event::ProcessEnded {
            by_person: false,
            limit_reached: None,
            process_id,
            status: ProcessStatus::Exited,
            exit_code: Some(0),
            stdout_artifact_id: None,
            stderr_artifact_id: None,
        }),
        vec![StateMutation::EndProcess {
            process_id,
            end: oath_store::repository::process::ProcessEnd {
                by_person: false,
                status: ProcessStatus::Exited,
                exit_code: Some(0),
                stdout_artifact_id: None,
                stderr_artifact_id: None,
                limit_reached: None,
            },
        }],
    )
    .unwrap();
    let unstarted = given(&h, b, &program);
    end(&h, &unstarted, ProgramTaskEnding::NotStarted, None).unwrap();
    // What its task held is found by the task and goes with it.
    let holder = GrantSubject::ProgramTask(finished.id);
    let held = CapabilityGrant {
        id: h.world.next_id(),
        principal_id: b.principal_id,
        subject: holder,
        capability: "history.read".parse().unwrap(),
        resource_scope: ResourceScope::Workspace {
            workspace_id: h.world.next_id(),
        },
        constraints: GrantConstraints::default(),
        issued_by: GrantIssuer::Policy {
            rule_id: h.world.next_id(),
        },
        reason: "a fixture".into(),
        parent_grant_id: None,
        lifetime: GrantLifetime::Task,
        delegation_policy: DelegationPolicy::default(),
        created_at: h.now(),
        expires_at: None,
        consumed_at: None,
        held_for_operation_id: None,
        status: GrantStatus::Active,
    };
    commit(
        &h,
        StreamRef::capability(held.id),
        DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&held)),
        vec![StateMutation::InsertCapabilityGrant(Box::new(held.clone()))],
    )
    .unwrap();
    assert_eq!(
        grant::list_active_for_subject(&h.db.reader().unwrap(), holder).unwrap(),
        std::slice::from_ref(&held),
        "as it was recorded"
    );
    // A delegation in flight refuses the deletion, whatever became of its
    // task.
    let delete = || {
        h.writer
            .delete_session(b.session_id, b.principal_id, &|_, _, _| {
                UnitInterval::new(0.5).unwrap()
            })
    };
    assert!(matches!(
        delete(),
        Err(StoreError::InvalidTransition { .. })
    ));
    for task in [&finished, &unstarted] {
        commit(
            &h,
            StreamRef::operation(task.operation_id),
            DomainEvent::OperationCancelled(oath_core::event::OperationCancelled {
                operation_id: task.operation_id,
                reason: "a fixture".into(),
            }),
            vec![StateMutation::SetOperationStatus {
                operation_id: task.operation_id,
                status: oath_core::operation::OperationStatus::Cancelled,
                error: None,
            }],
        )
        .unwrap();
    }
    let deleted = delete().unwrap();
    assert_eq!(deleted.report.removed.program_tasks, 2);
    assert_eq!(deleted.report.beyond_recall.program_tasks_started, 1);
    let reader = h.db.reader().unwrap();
    for task in [finished, unstarted] {
        assert_eq!(program_task::get(&reader, task.id).unwrap(), None);
    }
    assert_eq!(grant::get(&reader, held.id).unwrap(), None);
    assert!(
        extension::get_program_agent(&reader, program.id)
            .unwrap()
            .is_some()
    );
}

fn extend(
    h: &Harness,
    given: &ProgramTask,
    limits: ProgramLimits,
    model: Option<&str>,
    goes_on: Option<ProgramGoesOn>,
) -> Result<(), StoreError> {
    let model = model.map(str::to_owned);
    commit(
        h,
        StreamRef::task(given.task_id),
        DomainEvent::ProgramTaskExtended(ProgramTaskExtended {
            program_task_id: given.id,
            limits,
            model: model.clone(),
            effort: None,
            goes_on,
        }),
        vec![StateMutation::ExtendProgramTask {
            program_task_id: given.id,
            limits,
            model,
            effort: None,
            goes_on,
        }],
    )
}

// What a paused task goes on with is recorded before it is taken up, and it is
// left to go on by itself only where its pause says when it ends.
#[test]
fn a_task_goes_on_by_itself_only_from_a_pause_that_says_when() {
    let h = Harness::new();
    let b = h.bootstrap();
    let program = installed(&h, "antigravity");
    let task = given(&h, b, &program);
    let more = ProgramLimits {
        wall_time_ms: 7_200_000,
        ..task.limits
    };
    assert!(
        extend(&h, &task, more, None, Some(ProgramGoesOn::WhenItReturns)).is_err(),
        "it is not paused"
    );
    start(&h, b, &task, view(&h)).unwrap();
    open(&h, &task, "c1").unwrap();
    pause(&h, &task, ProgramPauseReason::OutOfTime, 1_000).unwrap();
    assert!(
        extend(&h, &task, more, None, Some(ProgramGoesOn::WhenItReturns)).is_err(),
        "its pause says no end"
    );
    extend(&h, &task, more, Some("another"), Some(ProgramGoesOn::Now)).unwrap();
    let until = h.now();
    pause_until(&h, &task, ProgramPauseReason::PlanSpent, 1_000, Some(until)).unwrap();
    extend(&h, &task, more, None, Some(ProgramGoesOn::WhenItReturns)).unwrap();
    let now = program_task::get(&h.db.reader().unwrap(), task.id)
        .unwrap()
        .unwrap();
    assert_eq!(now.limits, more);
    assert_eq!(now.model.as_deref(), Some("another"));
    assert_eq!(
        now.pause.map(|p| (p.until, p.goes_on)),
        Some((Some(until), Some(ProgramGoesOn::WhenItReturns)))
    );
    end(&h, &task, ProgramTaskEnding::Cancelled, None).unwrap();
    assert!(extend(&h, &task, more, None, None).is_err(), "it ended");
}
