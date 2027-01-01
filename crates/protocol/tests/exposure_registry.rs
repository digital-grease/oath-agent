//! The exposure registry drives its own completeness.
//!
//! The design makes the exposed set a reviewed, versioned contract. An
//! integration scenario can show that *some* events reach a client; it cannot
//! show that *every* exposed one does, because a scenario only exercises the
//! events it happens to provoke. Five of the eleven exposed events appear in no
//! end-to-end wire test for exactly that reason.
//!
//! So the registry is the oracle here. Every name in
//! [`PublicEvent::ALL`](oath_protocol::event_name::PublicEvent::ALL) must be
//! accounted for: a durable one needs a sample, a projection, a schema entry and
//! a round trip, and a transient one has to say so. Adding an exposed event
//! without a sample fails this file, which is the point: the test cannot be
//! satisfied by remembering.

use oath_core::event::{
    AssistantMessageCompleted, ContentRef, DomainEvent, InferenceInvocationCompleted,
    OperationCompleted, OperationFailed, OperationStarted, SessionCreated, TaskStateUpdated,
    ToolCallRequested, TurnCompleted, TurnStarted, TurnWaiting, UserMessageReceived,
};
use oath_core::ids::{EventId, InvocationId, OperationId, PrincipalId, SessionId, TaskId, TurnId};
use oath_core::inference::{FinishReason, Usage};
use oath_core::operation::{OperationStatus, RecoveryStrategy};
use oath_core::session::{LoopOutcome, TurnStatus};
use oath_core::task::{TaskStateField, TaskStatus};
use oath_protocol::cursor::EventCursor;
use oath_protocol::envelope::EventFrame;
use oath_protocol::event_name::{PublicEvent, WITHHELD, public_name};

/// The event names this build sends without a durable event behind them.
///
/// Transient by construction: they carry no cursor and are never replayed, so
/// they have no `DomainEvent` and no ledger row. Listed so that the
/// completeness check below can tell "transient" from "someone forgot", which
/// is the distinction that makes the check worth having.
const TRANSIENT: &[PublicEvent] = &[
    PublicEvent::AgentOutputDelta,
    PublicEvent::AgentThinkingDelta,
    PublicEvent::OperationOutput,
    PublicEvent::DaemonStopping,
    PublicEvent::SessionCaughtUp,
    PublicEvent::EvalDraftsWaiting,
    PublicEvent::DaemonConfigurationChanged,
    PublicEvent::ExtensionListChanged,
];

/// One durable event per exposed name.
///
/// Written out rather than generated: a sample is the thing that proves an event
/// can actually be projected, and a generated one would prove only that the
/// generator runs.
fn extension_identity() -> oath_core::extension::ExtensionIdentity {
    oath_core::extension::ExtensionIdentity {
        class: oath_core::extension::ExtensionClass::ExternalIntegration,
        publisher: "user".into(),
        name: "github".into(),
        version: "0.0.0".into(),
        digest: oath_core::artifact::ContentDigest::new(
            oath_core::artifact::DigestAlgorithm::Blake3,
            vec![1; 32],
        )
        .unwrap(),
    }
}

fn samples() -> Vec<DomainEvent> {
    let mut all = program_samples();
    all.extend([
        DomainEvent::SessionCreated(SessionCreated {
            session_id: SessionId::generate(),
            principal_id: PrincipalId::generate(),
            parent_session_id: None,
            fork_cursor: None,
        }),
        DomainEvent::UserMessageReceived(UserMessageReceived {
            files: Vec::new(),
            integration_prompt: None,
            integration_prompt_answer: None,
            content: ContentRef::inline("a question").expect("short enough to inline"),
            attachments: Vec::new(),
        }),
        DomainEvent::TurnMessageReceived(oath_core::event::TurnMessageReceived {
            turn_id: TurnId::generate(),
            message: UserMessageReceived {
                files: Vec::new(),
                integration_prompt: None,
                integration_prompt_answer: None,
                content: ContentRef::inline("and its docs").expect("short enough to inline"),
                attachments: Vec::new(),
            },
            now: false,
        }),
        DomainEvent::TurnMessageHeard(oath_core::event::TurnMessageHeard {
            turn_id: TurnId::generate(),
            messages: vec![oath_core::ids::EventId::generate()],
            after: Some(1),
        }),
        DomainEvent::TurnMessageWithdrawn(oath_core::event::TurnMessageWithdrawn {
            turn_id: TurnId::generate(),
            message: oath_core::ids::EventId::generate(),
        }),
        DomainEvent::AssistantMessageCompleted(AssistantMessageCompleted {
            cut_off: false,
            cut_by: None,
            citations: Vec::new(),
            content: ContentRef::inline("an answer").expect("short enough to inline"),
            progress_of: None,
        }),
        DomainEvent::TurnStarted(TurnStarted {
            turn_id: TurnId::generate(),
            trigger_event_id: EventId::generate(),
            intent: None,
            budget_id: None,
        }),
        DomainEvent::TurnCompleted(TurnCompleted {
            turn_id: TurnId::generate(),
            status: TurnStatus::Completed,
            outcome: LoopOutcome::TurnComplete,
            ending: None,
            usage: None,
        }),
        DomainEvent::TurnWaiting(TurnWaiting {
            integration_id: None,
            paused: false,
            process_ids: Vec::new(),
            question_id: None,
            message_id: None,
            agent_ids: Vec::new(),
            remote_task_ids: Vec::new(),
            program_task_ids: Vec::new(),
            turn_id: TurnId::generate(),
            approval_ids: vec![oath_core::ids::ApprovalRequestId::generate()],
        }),
        DomainEvent::SessionClosed(oath_core::event::SessionClosed {
            session_id: SessionId::generate(),
        }),
        DomainEvent::ContextCheckpointCreated(oath_core::event::ContextCheckpointCreated {
            checkpoint_id: oath_core::ids::ContextCheckpointId::generate(),
            sequence: 1,
            covered_through_event_id: oath_core::ids::EventId::generate(),
            body_artifact_id: oath_core::ids::ArtifactId::generate(),
        }),
        DomainEvent::AgentAdmitted(oath_core::event::AgentAdmitted {
            restart_of: None,
            agent_id: oath_core::ids::AgentId::generate(),
            profile_id: oath_core::ids::AgentProfileId::generate(),
            task_id: oath_core::ids::TaskId::generate(),
            parent_agent_id: Some(oath_core::ids::AgentId::generate()),
            root_agent_id: oath_core::ids::AgentId::generate(),
            depth: 1,
            budget_id: Some(oath_core::ids::BudgetId::generate()),
            workspace_id: None,
        }),
        DomainEvent::AgentEnded(oath_core::event::AgentEnded {
            agent_id: oath_core::ids::AgentId::generate(),
            status: oath_core::agent::AgentResultStatus::Lost,
        }),
        DomainEvent::ChangeSetVerified(oath_core::event::ChangeSetVerified {
            verification_id: oath_core::ids::ChangeSetVerificationId::generate(),
            changeset_id: oath_core::ids::ChangeSetId::generate(),
            verifier_agent_id: oath_core::ids::AgentId::generate(),
            program_task_id: None,
            result_id: oath_core::ids::AgentResultId::generate(),
            verdict: oath_core::workspace::Verdict::Fail,
            target_revision: "blake3:00".into(),
            evidence: Vec::new(),
        }),
        DomainEvent::AgentMessageSent(oath_core::event::AgentMessageSent {
            message_id: oath_core::ids::AgentMessageId::generate(),
            from_agent_id: oath_core::ids::AgentId::generate(),
            to_agent_id: oath_core::ids::AgentId::generate(),
            task_id: oath_core::ids::TaskId::generate(),
            r#type: oath_core::agent::MessageType::Blocked,
            body: "the fixture needs network access".into(),
            references: vec![oath_core::agent::MessageReference::Changeset(
                oath_core::ids::ChangeSetId::generate(),
            )],
            in_reply_to: None,
            priority: oath_core::agent::MessagePriority::High,
        }),
        DomainEvent::ExtensionInstalled(oath_core::event::ExtensionInstalled {
            extension_id: oath_core::ids::ExtensionId::generate(),
            identity: extension_identity(),
            source: oath_core::extension::ExtensionSource::User,
            cause: oath_core::event::InstallCause::Discovered,
        }),
        DomainEvent::ExtensionEnabled(oath_core::event::ExtensionEnabled {
            extension_id: oath_core::ids::ExtensionId::generate(),
            identity: extension_identity(),
            enabled_by: PrincipalId::generate(),
            reach: None,
        }),
        DomainEvent::ExtensionDisabled(oath_core::event::ExtensionDisabled {
            extension_id: oath_core::ids::ExtensionId::generate(),
            identity: extension_identity(),
            cause: oath_core::event::DisableCause::Person,
            disabled_by: Some(PrincipalId::generate()),
        }),
        DomainEvent::SkillActivated(oath_core::event::SkillActivated {
            extension_id: oath_core::ids::ExtensionId::generate(),
            identity: oath_core::extension::ExtensionIdentity {
                class: oath_core::extension::ExtensionClass::DeclarativeSkill,
                ..extension_identity()
            },
            agent_id: oath_core::ids::AgentId::generate(),
            task_id: TaskId::generate(),
        }),
        DomainEvent::MemoryScopeQuestionRaised(oath_core::event::MemoryScopeQuestionRaised {
            question_id: oath_core::ids::MemoryScopeQuestionId::generate(),
            proposal_id: oath_core::ids::MemoryProposalId::generate(),
            session_id: SessionId::generate(),
        }),
        DomainEvent::MemoryScopeQuestionAnswered(oath_core::event::MemoryScopeQuestionAnswered {
            question_id: oath_core::ids::MemoryScopeQuestionId::generate(),
            answer: oath_core::memory::ScopeAnswer::Everywhere,
        }),
        DomainEvent::MemoryScopeQuestionWithdrawn(oath_core::event::MemoryScopeQuestionWithdrawn {
            question_id: oath_core::ids::MemoryScopeQuestionId::generate(),
        }),
        DomainEvent::ToolCallRequested(ToolCallRequested {
            operation_id: OperationId::generate(),
            tool_name: "workspace.patch".to_owned(),
            arguments: ContentRef::inline("{}").expect("short enough to inline"),
            place: None,
        }),
        DomainEvent::OperationStarted(OperationStarted {
            operation_id: OperationId::generate(),
            kind: "filesystem.read".to_owned(),
            recovery_strategy: RecoveryStrategy::SafeRetry,
        }),
        DomainEvent::OperationCompleted(OperationCompleted {
            operation_id: OperationId::generate(),
            observation: ContentRef::inline("done").expect("short enough to inline"),
            sources: Vec::new(),
            evidence_authority: None,
        }),
        DomainEvent::OperationFailed(OperationFailed {
            operation_id: OperationId::generate(),
            status: OperationStatus::Unknown,
            error: "the effect may or may not have happened".to_owned(),
        }),
        // The design endings.
        DomainEvent::OperationCancelled(oath_core::event::OperationCancelled {
            operation_id: OperationId::generate(),
            reason: "its host stopped before it was dispatched".to_owned(),
        }),
        DomainEvent::OperationUnknown(oath_core::event::OperationUnknown {
            operation_id: OperationId::generate(),
            reason: "its host stopped after it was dispatched".to_owned(),
        }),
        DomainEvent::OperationResolved(oath_core::event::OperationResolved {
            operation_id: OperationId::generate(),
            resolution: oath_core::operation::OperationResolution::DidNotHappen,
        }),
        DomainEvent::TaskStateUpdated(TaskStateUpdated {
            task_id: TaskId::generate(),
            status: TaskStatus::Running,
            version: 3,
            changed: vec![TaskStateField::Status],
        }),
        DomainEvent::InferenceWaiting(oath_core::event::InferenceWaiting {
            deployment_id: oath_core::ids::DeploymentId::generate(),
            deployment: "sonnet".to_owned(),
            error_class: oath_core::inference::RetryReason::RateLimit,
            until: oath_core::time::Timestamp::UNIX_EPOCH,
        }),
        DomainEvent::InferenceRefused(oath_core::event::InferenceRefused {
            invocation_id: InvocationId::generate(),
            model: "opus".to_owned(),
            blocked: false,
            category: Some("bio".to_owned()),
            message: "I can't help with that".to_owned(),
            answered_by: Some("sonnet".to_owned()),
        }),
        DomainEvent::AssistantProgressRecorded(oath_core::event::AssistantProgressRecorded {
            invocation_id: InvocationId::generate(),
            content: ContentRef::inline("looking in the parser first").expect("short"),
        }),
        DomainEvent::SandboxCoverChanged(oath_core::event::SandboxCoverChanged {
            process_id: oath_core::ids::ProcessId::generate(),
            operation_id: None,
            command: "npm run dev".to_owned(),
            outcome: oath_core::sandbox::CoverOutcome::LaidAgain,
            covers: vec![oath_core::event::CoverChange {
                path: ".env".to_owned(),
                kind: oath_core::sandbox::CoverKind::Secret,
            }],
            count: 1,
            exposed_micros: 100,
            paused_micros: 5_000,
            reason: None,
            kept_in: None,
        }),
        DomainEvent::SettingProposed(oath_core::event::SettingProposed {
            proposal_id: oath_core::ids::SettingProposalId::generate(),
            number: 3,
            agent_id: oath_core::ids::AgentId::generate(),
            keys: vec!["shell.theme".to_owned()],
            reach: oath_core::setting::SettingReach::FromNowOn,
            needs: oath_core::setting::SettingNeeds::Yes,
            change_ref: oath_core::ids::ArtifactId::generate(),
            shown: oath_core::artifact::ContentDigest::new(
                oath_core::artifact::DigestAlgorithm::Blake3,
                vec![0; 32],
            )
            .unwrap(),
        }),
        DomainEvent::SettingApplied(oath_core::event::SettingApplied {
            proposal_id: oath_core::ids::SettingProposalId::generate(),
            number: 3,
            keys: vec!["shell.theme".to_owned()],
            by: oath_core::setting::SettingAct::Yes,
            via: Some("oath shell".to_owned()),
            files: Vec::new(),
            undo_ref: oath_core::ids::ArtifactId::generate(),
            taken_up: true,
        }),
        DomainEvent::SettingUndone(oath_core::event::SettingUndone {
            proposal_id: oath_core::ids::SettingProposalId::generate(),
            number: 3,
            keys: vec!["shell.theme".to_owned()],
            via: None,
            files: Vec::new(),
            taken_up: true,
        }),
        DomainEvent::SettingDismissed(oath_core::event::SettingDismissed {
            proposal_id: oath_core::ids::SettingProposalId::generate(),
            number: 3,
            why: oath_core::setting::SettingDismissal::SaidNo,
        }),
        DomainEvent::InferenceNoted(oath_core::event::InferenceNoted {
            deployment: "sonnet".to_owned(),
            note: oath_core::inference::ServingNote::LongPrompt {
                over_input_tokens: 100_000,
            },
        }),
        DomainEvent::InferenceInvocationCompleted(InferenceInvocationCompleted {
            invocation_id: InvocationId::generate(),
            finish_reason: FinishReason::Stop,
            usage: Usage {
                input_tokens: 10,
                output_tokens: 2,
                reasoning_tokens: None,
                thinking_tokens: None,
                cached_input_tokens: None,
                cache_write_tokens: None,
                lasting_cache_write_tokens: None,
                sound_millis: None,
                price_percent: None,
                cost_micros: None,
                provider_reported: true,
                cost_source: None,
                searches: None,
            },
            structured_output_mechanism: None,
            error_class: None,
            reasoning_carried: None,
            billing: None,
            goes_on: false,
        }),
        // The design approvals.
        DomainEvent::ApprovalRequested(oath_core::event::ApprovalRequested {
            approval_id: oath_core::ids::ApprovalRequestId::generate(),
            principal_id: oath_core::ids::PrincipalId::generate(),
            requesting_agent_id: oath_core::ids::AgentId::generate(),
            task_id: TaskId::generate(),
            operation_id: Some(OperationId::generate()),
            capability: "filesystem.read".parse().unwrap(),
            resource_scope: oath_core::capability::ResourceScope::Task {
                task_id: TaskId::generate(),
            },
            reason: "read notes.txt".into(),
            risk: oath_core::capability::ApprovalRisk::Low,
            expires_at: None,
            extension_id: None,
            taint: None,
            change: None,
        }),
        DomainEvent::ApprovalGranted(oath_core::event::ApprovalGranted {
            approval_id: oath_core::ids::ApprovalRequestId::generate(),
            resolution: oath_core::capability::ApprovalResolution::AllowedTask,
            resolved_by: Some(oath_core::ids::PrincipalId::generate()),
            resolved_via: Some("oath acp".into()),
        }),
        DomainEvent::ApprovalDenied(oath_core::event::ApprovalDenied {
            approval_id: oath_core::ids::ApprovalRequestId::generate(),
            resolved_by: Some(oath_core::ids::PrincipalId::generate()),
            resolved_via: None,
        }),
        DomainEvent::ApprovalExpired(oath_core::event::ApprovalExpired {
            approval_id: oath_core::ids::ApprovalRequestId::generate(),
        }),
        DomainEvent::ApprovalCancelled(oath_core::event::ApprovalCancelled {
            approval_id: oath_core::ids::ApprovalRequestId::generate(),
        }),
        DomainEvent::SessionTitleSet(oath_core::event::SessionTitleSet {
            session_id: SessionId::generate(),
            given_by: oath_core::session::TitleGiver::Agent,
            title: Some("The sign-in waits".to_owned()),
            called: Some("The sign-in waits".to_owned()),
        }),
        DomainEvent::SessionRoutePinned(oath_core::event::SessionRoutePinned {
            session_id: SessionId::generate(),
            pin: oath_core::session::RoutePin {
                kind: oath_core::session::RoutePinKind::Model,
                target: "a-model".to_owned(),
                principal_id: PrincipalId::generate(),
                set_at: oath_core::time::Timestamp::UNIX_EPOCH,
            },
        }),
        DomainEvent::SessionRouteUnpinned(oath_core::event::SessionRouteUnpinned {
            session_id: SessionId::generate(),
            unpinned_by: PrincipalId::generate(),
        }),
        DomainEvent::SessionReasoningSet(oath_core::event::SessionReasoningSet {
            session_id: SessionId::generate(),
            level: Some(oath_core::inference::ReasoningIntensity::High),
            set_by: PrincipalId::generate(),
        }),
        DomainEvent::SessionSpeedSet(oath_core::event::SessionSpeedSet {
            session_id: SessionId::generate(),
            speed: Some(oath_core::inference::Speed::Fast),
            set_by: PrincipalId::generate(),
        }),
        DomainEvent::SessionPaused(oath_core::event::SessionPaused {
            session_id: SessionId::generate(),
            paused_by: PrincipalId::generate(),
        }),
        DomainEvent::SessionResumed(oath_core::event::SessionResumed {
            session_id: SessionId::generate(),
            resumed_by: PrincipalId::generate(),
        }),
        DomainEvent::SessionArchived(oath_core::event::SessionArchived {
            session_id: SessionId::generate(),
            archived_from: oath_core::session::SessionStatus::Paused,
            archived_by: PrincipalId::generate(),
            restore_id: None,
        }),
        DomainEvent::SessionUnarchived(oath_core::event::SessionUnarchived {
            session_id: SessionId::generate(),
            restored: oath_core::session::SessionStatus::Paused,
            unarchived_by: PrincipalId::generate(),
        }),
        DomainEvent::SessionDeleted(oath_core::event::SessionDeleted::new(
            SessionId::generate(),
            PrincipalId::generate(),
            &oath_core::checkpoint::GlobalSeqRange::covering([oath_core::event::GlobalSeq::new(4)]),
        )),
        DomainEvent::PersonQuestionAsked(oath_core::event::PersonQuestionAsked {
            question_id: oath_core::ids::PersonQuestionId::generate(),
            task_id: TaskId::generate(),
            agent_id: oath_core::ids::AgentId::generate(),
            question: "Which branch?".into(),
            choices: vec!["main".into()],
            place: None,
        }),
        DomainEvent::PersonQuestionAnswered(oath_core::event::PersonQuestionAnswered {
            question_id: oath_core::ids::PersonQuestionId::generate(),
            answer: "main".into(),
            answered_by: PrincipalId::generate(),
            declined: false,
            files: Vec::new(),
        }),
        DomainEvent::PersonQuestionWithdrawn(oath_core::event::PersonQuestionWithdrawn {
            question_id: oath_core::ids::PersonQuestionId::generate(),
        }),
        DomainEvent::KernelDisplayProduced(display()),
        DomainEvent::TaskTainted(tainted()),
        DomainEvent::IntegrationSignInRequested(sign_in_requested()),
        DomainEvent::IntegrationSignInDeclined(sign_in_declined()),
        DomainEvent::RestorePointTaken(restore_point_taken()),
        DomainEvent::RestorePointClosed(restore_point_closed()),
        DomainEvent::RestoreStarted(restore_started()),
        DomainEvent::WorkspaceRestored(workspace_restored()),
        DomainEvent::RestoreRolledBack(oath_core::event::RestoreRolledBack::new(
            oath_core::ids::RestoreId::generate(),
            Some("src/lib.rs"),
            "src/lib.rs changed since the plan; look again",
            PrincipalId::generate(),
        )),
        DomainEvent::TaskContinuationHeld(held()),
    ]);
    all
}

/// A task its daemon held, its host down three hours.
fn held() -> oath_core::event::TaskContinuationHeld {
    oath_core::event::TaskContinuationHeld {
        task_id: TaskId::generate(),
        turn_id: TurnId::generate(),
        reason: oath_core::session::ContinuationHeldReason::DownTooLong,
        down_seconds: Some(11_520),
        in_a_row: 1,
        backup_taken_at: None,
    }
}

/// A turn's first span's restore point, partial, a large ignored
/// directory left out.
fn restore_point_taken() -> oath_core::event::RestorePointTaken {
    oath_core::event::RestorePointTaken {
        restore_point_id: oath_core::ids::RestorePointId::generate(),
        workspace_id: oath_core::ids::WorkspaceId::generate(),
        turn_id: Some(TurnId::generate()),
        restore_id: None,
        reason: oath_core::restore::RestorePointReason::TurnStarted,
        scan_id: oath_core::ids::WorkspaceScanId::generate(),
        coverage: oath_core::restore::RestoreCoverage::Partial,
        kept: 809,
        not_kept: [
            (oath_core::restore::NotKept::Ignored, 2),
            (oath_core::restore::NotKept::Secret, 1),
        ]
        .into(),
        left_out: 1,
    }
}

/// Its close: three files changed, two by the agent's patch and one by no
/// one of the host.
fn restore_point_closed() -> oath_core::event::RestorePointClosed {
    oath_core::event::RestorePointClosed {
        restore_point_id: oath_core::ids::RestorePointId::generate(),
        scan_id: oath_core::ids::WorkspaceScanId::generate(),
        closed_by: oath_core::restore::RestorePointClosedBy::Ended,
        changes: oath_core::restore::ChangeCounts {
            by_kind: [(oath_core::restore::EntryKind::File, 3)].into(),
            by_writer: [
                (oath_core::restore::ChangeWriter::FileTool, 2),
                (oath_core::restore::ChangeWriter::None, 1),
            ]
            .into(),
        },
    }
}

/// An undo of a turn beginning.
fn restore_started() -> oath_core::event::RestoreStarted {
    oath_core::event::RestoreStarted::new(
        oath_core::ids::RestoreId::generate(),
        oath_core::restore::RestoreTarget::Turn {
            turn_id: TurnId::generate(),
        },
        oath_core::artifact::ContentDigest::new(
            oath_core::artifact::DigestAlgorithm::Blake3,
            vec![9; 32],
        )
        .unwrap(),
        oath_core::ids::ArtifactId::generate(),
        &[oath_core::ids::RestorePointId::generate()],
        Some(oath_core::ids::CheckpointId::generate()),
        Some(SessionId::generate()),
        (4, 1),
        PrincipalId::generate(),
    )
}

/// And completing, an instruction file among what it wrote.
fn workspace_restored() -> oath_core::event::WorkspaceRestored {
    oath_core::event::WorkspaceRestored::new(
        oath_core::ids::RestoreId::generate(),
        [
            (oath_core::restore::RestoreDisposition::Restore, 4),
            (oath_core::restore::RestoreDisposition::ChangedSince, 1),
        ]
        .into(),
        &["AGENTS.md".to_owned()],
        Some(oath_core::ids::ArtifactId::generate()),
        SessionId::generate(),
        PrincipalId::generate(),
    )
}

/// A call from code held for its person's sign-in.
fn sign_in_requested() -> oath_core::event::IntegrationSignInRequested {
    oath_core::event::IntegrationSignInRequested {
        integration_id: oath_core::ids::ExtensionId::generate(),
        operation_id: OperationId::generate(),
        turn_id: TurnId::generate(),
        agent_id: oath_core::ids::AgentId::generate(),
        tool: "mcp.github.create_issue".into(),
        from_code: true,
    }
}

/// One of each of an agent program's task's.
fn program_samples() -> Vec<DomainEvent> {
    use oath_core::event as e;
    use oath_core::program_agent as p;
    let id = oath_core::ids::ProgramTaskId::generate();
    let task_id = TaskId::generate();
    let agent = oath_core::ids::AgentId::generate();
    let report = p::ProgramReport::default();
    vec![
        DomainEvent::ProgramTaskCreated(e::ProgramTaskCreated {
            program_task: p::ProgramTask {
                id,
                integration_id: oath_core::ids::ExtensionId::generate(),
                task_id,
                operation_id: OperationId::generate(),
                requested_by_agent_id: agent,
                session_id: SessionId::generate(),
                role: oath_core::agent::EpistemicRole::Implementer,
                continues: None,
                model: Some("neon".into()),
                effort: None,
                workspace_id: None,
                process_id: None,
                runs: 0,
                worked_ms: 0,
                limits: p::ProgramLimits::default(),
                program_version: None,
                conversation_id: None,
                pause: None,
                report: None,
                ending: None,
                created_at: oath_core::Timestamp::UNIX_EPOCH,
                started_at: None,
                ended_at: None,
            },
            not_run: Vec::new(),
        }),
        DomainEvent::ProgramTaskStarted(e::ProgramTaskStarted {
            program_task_id: id,
            workspace_id: oath_core::ids::WorkspaceId::generate(),
            process_id: oath_core::ids::ProcessId::generate(),
            run: 1,
            worked_ms: 0,
        }),
        DomainEvent::ProgramConversationOpened(e::ProgramConversationOpened {
            program_task_id: id,
            conversation_id: "c1".into(),
            model: Some("neon".into()),
            effort: Some("high".into()),
            program_version: Some("1.6.4".into()),
        }),
        DomainEvent::ProgramTaskPaused(e::ProgramTaskPaused {
            program_task_id: id,
            pause: p::ProgramPause {
                reason: p::ProgramPauseReason::PlanSpent,
                at: oath_core::Timestamp::UNIX_EPOCH,
                until: Some(oath_core::Timestamp::UNIX_EPOCH),
                goes_on: None,
            },
            worked_ms: 5,
            report: Some(report.clone()),
        }),
        DomainEvent::ProgramTaskExtended(e::ProgramTaskExtended {
            program_task_id: id,
            limits: p::ProgramLimits::default(),
            model: None,
            effort: None,
            goes_on: Some(p::ProgramGoesOn::Now),
        }),
        DomainEvent::ProgramMessageReceived(e::ProgramMessageReceived {
            message_id: oath_core::ids::AgentMessageId::generate(),
            program_task_id: id,
            to_agent_id: agent,
            task_id,
            r#type: oath_core::agent::MessageType::Question,
            body: "which one?".into(),
            in_reply_to: None,
            from_host: false,
        }),
        DomainEvent::ProgramMessageSent(e::ProgramMessageSent {
            message_id: oath_core::ids::AgentMessageId::generate(),
            from_agent_id: agent,
            program_task_id: id,
            task_id,
            r#type: oath_core::agent::MessageType::Answer,
            body: "the first".into(),
            in_reply_to: None,
        }),
        DomainEvent::ProgramPersonMessageSent(e::ProgramPersonMessageSent {
            program_task_id: id,
            principal_id: PrincipalId::generate(),
            content: ContentRef::inline("leave the tests").unwrap(),
        }),
        DomainEvent::ProgramSaid(e::ProgramSaid {
            program_task_id: id,
            content: ContentRef::inline("looking").unwrap(),
            so_far: None,
        }),
        DomainEvent::ProgramStepBegan(e::ProgramStepBegan {
            program_task_id: id,
            kind: p::ProgramStepKind::Edit,
            title: "src/lib.rs".into(),
        }),
        DomainEvent::ProgramQuestionSettled(e::ProgramQuestionSettled {
            program_task_id: id,
            message_id: oath_core::ids::AgentMessageId::generate(),
            answered: false,
        }),
        DomainEvent::ProgramStepEnded(e::ProgramStepEnded {
            program_task_id: id,
            step: p::ProgramStep {
                kind: p::ProgramStepKind::Edit,
                title: "src/lib.rs".into(),
                failed: false,
            },
            began: true,
            so_far: None,
        }),
        DomainEvent::ProgramPlanned(e::ProgramPlanned {
            program_task_id: id,
            entries: vec![e::ProgramPlanEntry {
                title: "look".into(),
                status: e::ProgramPlanStatus::Completed,
            }],
        }),
        DomainEvent::ProgramTaskEnded(e::ProgramTaskEnded {
            program_task_id: id,
            ending: p::ProgramTaskEnding::Finished,
            worked_ms: 9,
            report: Some(report),
        }),
    ]
}

/// A person's decline, ending two held calls.
fn sign_in_declined() -> oath_core::event::IntegrationSignInDeclined {
    oath_core::event::IntegrationSignInDeclined {
        integration_id: oath_core::ids::ExtensionId::generate(),
        operation_ids: vec![OperationId::generate(), OperationId::generate()],
        declined_by: PrincipalId::generate(),
    }
}

/// A child's taint, passed from its parent.
fn tainted() -> oath_core::event::TaskTainted {
    oath_core::event::TaskTainted {
        task_id: TaskId::generate(),
        kind: oath_core::task::TaintKind::PrivateData,
        source: oath_core::task::TaintSource::Integration(oath_core::ids::ExtensionId::generate()),
        operation_id: Some(OperationId::generate()),
        from_task_id: Some(TaskId::generate()),
    }
}

/// A display of an image and its text form.
fn display() -> oath_core::event::KernelDisplayProduced {
    oath_core::event::KernelDisplayProduced::new(
        oath_core::ids::KernelId::generate(),
        OperationId::generate(),
        1,
        vec![
            oath_core::kernel::DisplayRepresentation {
                media_type: oath_core::kernel::DisplayMediaType::ImagePng,
                size: 4_096,
                artifact_id: oath_core::ids::ArtifactId::generate(),
            },
            oath_core::kernel::DisplayRepresentation {
                media_type: oath_core::kernel::DisplayMediaType::TextPlain,
                size: 34,
                artifact_id: oath_core::ids::ArtifactId::generate(),
            },
        ],
        Some("<Figure size 640x480 with 1 Axes>"),
    )
}

/// The known names the generated event-frame schema publishes for a frame's name.
///
/// Read from `x-known-event-names`, not from `enum`. The vocabulary is open: a
/// newer server may emit a name this build has never heard of, so the schema
/// types the field as a string and lists the known values as metadata. A test
/// that demanded an `enum` here would be demanding the closed form back.
fn published_names() -> Vec<String> {
    let schemas = oath_protocol::schema::all();
    let frame = schemas
        .get("event-frame.schema.json")
        .expect("the event frame is a published root");
    let document: serde_json::Value =
        serde_json::from_str(&frame.contents).expect("a generated schema is valid JSON");
    let published = &document["$defs"]["PublicEvent"];
    assert_eq!(
        published["type"], "string",
        "the event name is an open vocabulary, so the schema types it as a string"
    );
    assert!(
        published.get("enum").is_none(),
        "and does not close it with an `enum`, which would make an additive server \
         change breaking for every client generated from this schema"
    );
    published["x-known-event-names"]
        .as_array()
        .expect("the known names are published as generated metadata")
        .iter()
        .map(|name| {
            name.as_str()
                .expect("every published name is a string")
                .to_owned()
        })
        .collect()
}

#[test]
fn every_exposed_name_is_accounted_for() {
    // The completeness driver. A name in the registry is either transient or has
    // a sample below; nothing is allowed to be neither.
    let sampled: Vec<PublicEvent> = samples()
        .iter()
        .map(|event| public_name(event).expect("a sample is an exposed event"))
        .collect();
    for name in PublicEvent::ALL {
        if TRANSIENT.contains(name) {
            continue;
        }
        assert!(
            sampled.contains(name),
            "{name} is exposed but this file has no sample for it, so nothing checks that it \
             projects, serializes, or appears in the schema"
        );
    }
    assert_eq!(
        sampled.len(),
        PublicEvent::ALL.len() - TRANSIENT.len(),
        "one sample per durable exposed name, no duplicates: {sampled:?}"
    );
}

#[test]
fn every_exposed_event_has_an_explicit_wire_projection() {
    // `body` returns `None` for anything with no arm of its own. An exposed
    // event that fell through would otherwise ship as `{}`, which tells a client
    // the event happened and carried nothing.
    for event in samples() {
        let name = public_name(&event).expect("exposed");
        let body = oath_protocol::event_body(&event);
        assert!(
            body.is_some(),
            "{name} is exposed but has no body projection, so it would fall through"
        );
        assert!(
            body.expect("checked").is_object(),
            "{name} projects to an object, which is what a frame's `data` is"
        );
    }
}

#[test]
fn every_exposed_name_is_in_the_generated_schema() {
    // Calls the exposed set a versioned contract. A contract carried only in
    // Rust is one a client cannot generate from, and one `just schema-check`
    // cannot see change.
    let published = published_names();
    for name in PublicEvent::ALL {
        assert!(
            published.iter().any(|entry| entry == name.as_str()),
            "{name} is a name this build sends but the published metadata does not list it: \
             {published:?}"
        );
    }
    assert_eq!(
        published.len(),
        PublicEvent::ALL.len(),
        "and the metadata lists exactly what this build can send, no more: {published:?}"
    );
}

#[test]
fn every_exposed_event_round_trips_as_a_frame() {
    for event in samples() {
        let name = public_name(&event).expect("exposed");
        let frame = EventFrame {
            protocol: 1,
            cursor: Some(EventCursor::from_global_seq(
                oath_core::event::GlobalSeq::FIRST,
            )),
            event: name.clone(),
            session_id: None,
            turn_id: None,
            agent_id: None,

            recorded_at: None,
            data: oath_protocol::event_body(&event).expect("projected"),
        };
        let wire = serde_json::to_value(&frame).expect("a frame serializes");
        assert_eq!(
            wire["event"],
            name.as_str(),
            "the name reaches the wire as itself"
        );
        let back: EventFrame = serde_json::from_value(wire).expect("and reads back");
        assert_eq!(back, frame, "{name} round-trips unchanged");
    }
}

#[test]
fn a_withheld_event_is_not_in_the_published_vocabulary() {
    // The other direction. `WITHHELD` is a decision to keep an event off the
    // wire, and a name in the published metadata says this build may send it; an
    // identifier in both would be the registry contradicting itself where a
    // client can see it.
    let published = published_names();
    for withheld in WITHHELD {
        assert!(
            !published.iter().any(|entry| entry == withheld),
            "{withheld} is withheld but the published metadata offers it to clients"
        );
    }
}

#[test]
fn an_unknown_name_is_kept_rather_than_dropped() {
    // The tolerance the schema deliberately does not describe. A client that
    // failed to parse a frame naming an event it had not been taught would drop
    // it, turning every additive server change into a breaking one.
    let wire = serde_json::json!({
        "protocol": 1,
        "event": "memory.promoted",
        "data": {}
    });
    let frame: EventFrame = serde_json::from_value(wire).expect("an unknown name still parses");
    assert_eq!(frame.event.as_str(), "memory.promoted");
    assert!(
        !frame.is_durable(),
        "and carries no cursor, so it is not replayable"
    );
}

#[test]
fn a_deleted_session_s_frame_names_the_session_and_no_ledger_position() {
    // The ranges a deletion removed are `global_seq`, which is not a public
    // value, so the exposed body is the session's identity alone.
    let session_id = SessionId::generate();
    let event = DomainEvent::SessionDeleted(oath_core::event::SessionDeleted::new(
        session_id,
        PrincipalId::generate(),
        &oath_core::checkpoint::GlobalSeqRange::covering([
            oath_core::event::GlobalSeq::new(4),
            oath_core::event::GlobalSeq::new(5),
        ]),
    ));
    assert_eq!(
        oath_protocol::event_body(&event),
        Some(serde_json::json!({ "session_id": session_id }))
    );
}

#[test]
fn a_runtime_checkpoint_is_withheld() {
    // A checkpoint accelerates the host's own resume and says nothing a client
    // renders.
    let event = DomainEvent::RuntimeCheckpointCreated(oath_core::event::RuntimeCheckpointCreated {
        checkpoint_id: oath_core::ids::CheckpointId::generate(),
        session_id: SessionId::generate(),
        at_event_id: EventId::generate(),
        task_state_artifact: None,
    });
    assert_eq!(public_name(&event), None);
    assert!(WITHHELD.contains(&event.type_name()));
}

#[test]
fn a_display_s_frame_names_its_artifacts_and_not_its_kernel() {
    // A client is told which execution displayed what, each representation's
    // media type, size and artifact to fetch, and the text form; the kernel's
    // identity is the host's, its other events withheld.
    let display = display();
    let body = oath_protocol::event_body(&DomainEvent::KernelDisplayProduced(display.clone()))
        .expect("exposed");
    assert_eq!(
        body,
        serde_json::json!({
            "operation_id": display.operation_id,
            "index": 1,
            "representations": [
                {
                    "media_type": "image/png",
                    "size": 4_096,
                    "artifact_id": display.representations[0].artifact_id,
                },
                {
                    "media_type": "text/plain",
                    "size": 34,
                    "artifact_id": display.representations[1].artifact_id,
                },
            ],
            "text": "<Figure size 640x480 with 1 Axes>",
        })
    );
    assert!(body.get("kernel_id").is_none());
}

#[test]
fn a_folders_kernel_environment_is_withheld_as_the_kernel_s_life_is() {
    // B: a person's packages for a folder are recorded on the folder's stream
    // and withheld, as every kernel event but a display is; no client method
    // adds or reads them either.
    let event =
        DomainEvent::KernelEnvironmentRecorded(oath_core::event::KernelEnvironmentRecorded {
            environment_id: oath_core::ids::KernelEnvironmentId::generate(),
            workspace_id: oath_core::ids::WorkspaceId::generate(),
            requirements: vec!["numpy".into()],
            lock_artifact_id: Some(oath_core::ids::ArtifactId::generate()),
            digest: Some(
                oath_core::artifact::ContentDigest::new(
                    oath_core::artifact::DigestAlgorithm::Blake3,
                    vec![1; 32],
                )
                .unwrap(),
            ),
            runtime_version: "3.13.15".into(),
            replaces: None,
            recorded_by: PrincipalId::generate(),
        });
    assert_eq!(public_name(&event), None);
    assert!(WITHHELD.contains(&event.type_name()));
    // No method of the client protocol names a folder's packages: every
    // published schema is searched for one.
    for schema in oath_protocol::schema::all().values() {
        for forbidden in [
            "kernel.environment",
            "python.add",
            "python.remove",
            "python.packages",
        ] {
            assert!(
                !schema.contents.contains(forbidden),
                "{}: a client method or event names {forbidden}",
                schema.file_name
            );
        }
        assert!(
            !schema.contents.contains("KernelEnvironment"),
            "{}: no client type carries a folder's packages",
            schema.file_name
        );
    }
}

#[test]
fn a_namespace_discard_is_withheld_as_the_kernel_s_life_is() {
    // Of the kernel's events only a display is exposed; a discard is the host's
    // account of a restart, which a client sees in the method's answer.
    let event = DomainEvent::KernelNamespaceDiscarded(oath_core::event::KernelNamespaceDiscarded {
        session_id: SessionId::generate(),
        snapshot_id: oath_core::ids::KernelSnapshotId::generate(),
        discarded_by: PrincipalId::generate(),
    });
    assert_eq!(public_name(&event), None);
    assert!(WITHHELD.contains(&event.type_name()));
    let ended = DomainEvent::KernelEnded(oath_core::event::KernelEnded::requested(
        oath_core::ids::KernelId::generate(),
        PrincipalId::generate(),
    ));
    assert_eq!(
        public_name(&ended),
        None,
        "a restart's ending stays withheld"
    );
}

// That a change of settings is about to be written, or was not after all, is a step of its person's
// answer, and what came of that is what a client is sent.
#[test]
fn the_steps_of_an_answer_to_a_proposal_are_withheld() {
    for event in [
        DomainEvent::SettingBegun(oath_core::event::SettingBegun {
            proposal_id: oath_core::ids::SettingProposalId::generate(),
            number: 3,
            doing: oath_core::setting::SettingDoing::Applying,
            plan_ref: oath_core::ids::ArtifactId::generate(),
        }),
        DomainEvent::SettingStopped(oath_core::event::SettingStopped {
            proposal_id: oath_core::ids::SettingProposalId::generate(),
            number: 3,
            doing: oath_core::setting::SettingDoing::Undoing,
        }),
        DomainEvent::SettingChecked(oath_core::event::SettingChecked {
            proposal_id: oath_core::ids::SettingProposalId::generate(),
            number: 3,
            deployment: "ollama".to_owned(),
            answered: false,
        }),
    ] {
        assert_eq!(public_name(&event), None, "{}", event.type_name());
        assert!(WITHHELD.contains(&event.type_name()));
    }
}

#[test]
fn sandbox_completions_events_are_withheld_as_a_sandbox_refusal_is() {
    // A protected path a process created, the gateway's refusals and use, and a
    // reveal's request name workspace paths, destinations, addresses and
    // bindings, which are how the host confines code; none reaches a client and
    // none has a frame body.
    let process = oath_core::ids::ProcessId::generate();
    let events = [
        DomainEvent::ProtectedPathAttempt(oath_core::event::ProtectedPathAttempt::new(
            process,
            oath_core::ids::WorkspaceId::generate(),
            None,
            &[oath_core::event::ProtectedPathFound {
                path: "sub/.git".into(),
                kind: oath_core::sandbox::ProtectedPathKind::Git,
                outcome: oath_core::sandbox::QuarantineOutcome::Moved,
            }],
        )),
        DomainEvent::EgressDenied(oath_core::event::EgressDenied {
            process_id: process,
            operation_id: None,
            host: "169.254.169.254".into(),
            port: 80,
            address: Some("169.254.169.254".parse().unwrap()),
            reason: oath_core::egress::EgressDenialReason::AddressRefused,
            refusals: 1,
        }),
        DomainEvent::EgressUsed(oath_core::event::EgressUsed {
            process_id: process,
            operation_id: None,
            host: "crates.io".into(),
            port: 443,
            connections: 1,
            bytes_sent: 1,
            bytes_received: 1,
            first_at: oath_core::Timestamp::UNIX_EPOCH,
            last_at: oath_core::Timestamp::UNIX_EPOCH,
            binding_id: None,
        }),
        DomainEvent::SecretRevealRequested(oath_core::event::SecretRevealRequested {
            operation_id: OperationId::generate(),
            binding_id: oath_core::ids::CredentialBindingId::generate(),
            variable: "SIGNING_KEY".into(),
        }),
    ];
    for event in events {
        assert_eq!(public_name(&event), None, "{}", event.type_name());
        assert!(
            WITHHELD.contains(&event.type_name()),
            "{}",
            event.type_name()
        );
        assert_eq!(oath_protocol::event_body(&event), None);
    }
}

#[test]
fn a_taints_frame_names_its_source_and_never_what_was_read() {
    // A taint is exposed, so a client can say why its person is asked about
    // each write; its body names the task, the kind spells it, the private
    // integration, the read it descends from and the task it passed from, and
    // nothing the read returned.
    let tainted = tainted();
    let body =
        oath_protocol::event_body(&DomainEvent::TaskTainted(tainted.clone())).expect("exposed");
    assert_eq!(
        body,
        serde_json::json!({
            "task_id": tainted.task_id,
            "kind": "PRIVATE_DATA",
            "integration_id": tainted.source.integration(),
            "operation_id": tainted.operation_id,
            "from_task_id": tainted.from_task_id,
        })
    );
    let own = oath_core::event::TaskTainted {
        from_task_id: None,
        ..tainted
    };
    let body = oath_protocol::event_body(&DomainEvent::TaskTainted(own.clone())).expect("exposed");
    assert!(body.get("from_task_id").is_none(), "{body}");
    // A prompt its person invoked names no operation, and its frame none.
    let prompted = oath_core::event::TaskTainted {
        operation_id: None,
        ..own
    };
    let body = oath_protocol::event_body(&DomainEvent::TaskTainted(prompted)).expect("exposed");
    assert!(body.get("operation_id").is_none(), "{body}");
}

#[test]
fn a_held_sign_in_and_its_decline_are_exposed_naming_calls_and_never_a_secret() {
    // Both are on the session's stream and exposed, so a client presents a held
    // call as it is held and takes it down however it ends; each body names the
    // integration and the calls, and nothing of a token, an address, a scope or
    // who declined.
    let requested = sign_in_requested();
    let event = DomainEvent::IntegrationSignInRequested(requested.clone());
    assert_eq!(
        public_name(&event).map(|name| name.as_str().to_owned()),
        Some("integration.sign_in.requested".to_owned())
    );
    assert_eq!(
        oath_protocol::event_body(&event).expect("exposed"),
        serde_json::json!({
            "integration_id": requested.integration_id,
            "operation_id": requested.operation_id,
            "turn_id": requested.turn_id,
            "agent_id": requested.agent_id,
            "tool": "mcp.github.create_issue",
            "from_code": true,
        })
    );
    let declined = sign_in_declined();
    let event = DomainEvent::IntegrationSignInDeclined(declined.clone());
    assert_eq!(
        public_name(&event).map(|name| name.as_str().to_owned()),
        Some("integration.sign_in.declined".to_owned())
    );
    assert_eq!(
        oath_protocol::event_body(&event).expect("exposed"),
        serde_json::json!({
            "integration_id": declined.integration_id,
            "operation_ids": declined.operation_ids,
        })
    );
}

#[test]
fn an_answer_cut_off_says_so_on_its_frame_and_one_that_was_not_is_as_before() {
    // `cut_off` crosses on the message's exposed frame, so every client shows
    // the message as cut off; a message that was not is sent as before, without
    // the field.
    let mut completed = AssistantMessageCompleted {
        cut_off: false,
        cut_by: None,
        citations: Vec::new(),
        content: ContentRef::inline("an answer").expect("short enough to inline"),
        progress_of: None,
    };
    let event = DomainEvent::AssistantMessageCompleted(completed.clone());
    assert_eq!(
        oath_protocol::event_body(&event).expect("exposed"),
        serde_json::json!({ "content": { "text": "an answer" } })
    );
    completed.cut_off = true;
    let event = DomainEvent::AssistantMessageCompleted(completed.clone());
    assert_eq!(
        oath_protocol::event_body(&event).expect("exposed"),
        serde_json::json!({ "content": { "text": "an answer" }, "cut_off": true })
    );
    completed.cut_by = Some(oath_core::event::CutBy::CallFailed);
    let event = DomainEvent::AssistantMessageCompleted(completed);
    assert_eq!(
        oath_protocol::event_body(&event).expect("exposed"),
        serde_json::json!({
            "content": { "text": "an answer" }, "cut_off": true, "cut_by": "CALL_FAILED"
        })
    );
}

#[test]
fn what_an_answer_took_from_files_crosses_with_its_places() {
    use oath_core::citation::{Citation, CitationStanding, Place};
    let cited = |place, standing| Citation {
        name: "a [b].pdf".into(),
        path: Some("docs/a [b].pdf".into()),
        place,
        words: Some(format!("the {} lamp", "very ".repeat(60))),
        standing,
        address: None,
    };
    let event = DomainEvent::AssistantMessageCompleted(AssistantMessageCompleted {
        cut_off: false,
        cut_by: None,
        citations: vec![
            cited(Some(Place::Page { number: 5 }), CitationStanding::Found),
            cited(Some(Place::Page { number: 5 }), CitationStanding::Found),
            cited(
                Some(Place::Time { millis: 61_000 }),
                CitationStanding::NotFound,
            ),
            cited(None, CitationStanding::Unchecked),
        ],
        content: ContentRef::inline("an answer").expect("short enough to inline"),
        progress_of: None,
    });
    let body = oath_protocol::event_body(&event).expect("exposed");
    assert_eq!(body["citations"][0]["page"], 5);
    assert_eq!(body["citations"][0]["place"], "p. 5");
    assert_eq!(body["citations"][0]["found"], true);
    assert_eq!(body["citations"][2]["place"], "1:01");
    assert_eq!(body["citations"][2]["found"], false);
    assert!(body["citations"][3].get("found").is_none());
}

#[test]
fn tools_accepted_and_an_account_changed_are_withheld_as_signing_in_is() {
    // Both are on the integration's stream, as `integration.signed_in` is, and
    // no client is sent either; a listing's `changed` stays on the withheld
    // `integration.catalog.updated`.
    let integration = oath_core::ids::ExtensionId::generate();
    for event in [
        DomainEvent::IntegrationToolsAccepted(oath_core::event::IntegrationToolsAccepted {
            extension_id: integration,
            tools: vec![oath_core::event::AcceptedTool {
                tool: "create_issue".into(),
                digest: oath_core::artifact::ContentDigest::new(
                    oath_core::artifact::DigestAlgorithm::Blake3,
                    vec![7; 32],
                )
                .unwrap(),
            }],
            accepted_by: PrincipalId::generate(),
        }),
        DomainEvent::IntegrationAccountChanged(oath_core::event::IntegrationAccountChanged {
            extension_id: integration,
            rules_revoked: 2,
            grants_revoked: 1,
        }),
    ] {
        assert_eq!(public_name(&event), None, "{}", event.type_name());
        assert!(WITHHELD.contains(&event.type_name()));
        assert!(oath_protocol::event_body(&event).is_none());
    }
    assert!(WITHHELD.contains(&"integration.catalog.updated"));
}

#[test]
fn an_artifact_collection_is_withheld_as_recoverys_events_are() {
    // On the `SYSTEM` stream, describing the host; no client is sent it.
    let event = DomainEvent::ArtifactCollected(oath_core::event::ArtifactCollected {
        count: 2,
        bytes: 1_024,
        cutoff: oath_core::time::Timestamp::UNIX_EPOCH,
    });
    assert_eq!(public_name(&event), None);
    assert!(WITHHELD.contains(&"artifact.collected"));
    assert!(oath_protocol::event_body(&event).is_none());
}

#[test]
fn a_question_asked_for_a_taint_says_so_and_no_other_does() {
    // `approval.requested`'s body carries the taint the built-in taint rule
    // asked it for, as the wire's `TaintKind`, so a client offers the answers
    // the host takes for it; a question asked for none says nothing.
    let mut requested = oath_core::event::ApprovalRequested {
        approval_id: oath_core::ids::ApprovalRequestId::generate(),
        principal_id: oath_core::ids::PrincipalId::generate(),
        requesting_agent_id: oath_core::ids::AgentId::generate(),
        task_id: TaskId::generate(),
        operation_id: None,
        capability: "integration.mcp.write".parse().unwrap(),
        resource_scope: oath_core::capability::ResourceScope::Nothing,
        reason: "close an issue; this task read private data from integration notes".into(),
        risk: oath_core::capability::ApprovalRisk::Unknown,
        expires_at: None,
        extension_id: None,
        taint: Some(oath_core::task::TaintKind::PrivateData),
        change: None,
    };
    let body = oath_protocol::event_body(&DomainEvent::ApprovalRequested(requested.clone()))
        .expect("exposed");
    assert_eq!(body["taint"], "PRIVATE_DATA");
    requested.taint = None;
    let body =
        oath_protocol::event_body(&DomainEvent::ApprovalRequested(requested)).expect("exposed");
    assert!(body.get("taint").is_none(), "{body}");
}

#[test]
fn a_sign_in_a_sign_out_and_an_instruction_files_acceptance_and_change_are_withheld() {
    // None is on a session's stream, and which events of other streams
    // a client receives is left open, so each is withheld and its state reaches
    // a client through the snapshot.
    let extension_id = oath_core::ids::ExtensionId::generate();
    for event in [
        DomainEvent::IntegrationSignedIn(oath_core::event::IntegrationSignedIn {
            extension_id,
            issuer: "https://auth.example.com".into(),
            scopes: vec!["repo".into()],
            expires_at: None,
            signed_in_by: PrincipalId::generate(),
        }),
        DomainEvent::IntegrationSignedOut(oath_core::event::IntegrationSignedOut {
            extension_id,
            revoked: false,
            signed_out_by: PrincipalId::generate(),
        }),
        DomainEvent::WorkspaceInstructionAccepted(oath_core::event::WorkspaceInstructionAccepted {
            workspace_id: oath_core::ids::WorkspaceId::generate(),
            path: "AGENTS.md".into(),
            digest: oath_core::artifact::ContentDigest::new(
                oath_core::artifact::DigestAlgorithm::Blake3,
                vec![1; 32],
            )
            .unwrap(),
            accepted_by: None,
        }),
        // A read found it changed while an agent could have written it.
        DomainEvent::WorkspaceInstructionChanged(oath_core::event::WorkspaceInstructionChanged {
            workspace_id: oath_core::ids::WorkspaceId::generate(),
            path: "AGENTS.md".into(),
            digest: oath_core::artifact::ContentDigest::new(
                oath_core::artifact::DigestAlgorithm::Blake3,
                vec![2; 32],
            )
            .unwrap(),
            could_have_written: Some(oath_core::workspace::InstructionWriter::FileTool),
        }),
    ] {
        assert_eq!(public_name(&event), None, "{}", event.type_name());
        assert!(WITHHELD.contains(&event.type_name()));
        assert!(oath_protocol::event_body(&event).is_none());
    }
}

#[test]
fn a_wait_for_a_sign_in_names_its_integration_and_no_other_wait_does() {
    // `turn.waiting` gains `integration_id`, read with the snapshot's pending
    // sign-ins; a wait for anything else has none.
    let integration = oath_core::ids::ExtensionId::generate();
    let waiting = TurnWaiting {
        turn_id: TurnId::generate(),
        approval_ids: Vec::new(),
        agent_ids: Vec::new(),
        message_id: None,
        remote_task_ids: Vec::new(),
        program_task_ids: Vec::new(),
        process_ids: Vec::new(),
        question_id: None,
        paused: false,
        integration_id: Some(integration),
    };
    let body =
        oath_protocol::event_body(&DomainEvent::TurnWaiting(waiting.clone())).expect("exposed");
    assert_eq!(body["integration_id"], serde_json::json!(integration));
    let other = TurnWaiting {
        integration_id: None,
        paused: true,
        ..waiting
    };
    let body = oath_protocol::event_body(&DomainEvent::TurnWaiting(other)).expect("exposed");
    assert!(body["integration_id"].is_null(), "{body}");
}

// A restore point's and a restore's five events are exposed, each body naming
// identities and counts in the wire's vocabularies, never a plan's digest, a
// content's digest or the plan's artifact, and an artifact only in a
// completion's difference; an expiry is withheld, as a collection is.
#[test]
fn a_restores_frames_name_identities_and_counts_and_never_a_digest() {
    let taken = restore_point_taken();
    let body =
        oath_protocol::event_body(&DomainEvent::RestorePointTaken(taken.clone())).expect("exposed");
    assert_eq!(body["coverage"], "PARTIAL");
    assert_eq!(body["kept"], 809);
    assert_eq!(body["not_kept"], 3, "counted, never named");
    assert_eq!(
        body["not_kept_by"],
        serde_json::json!({ "IGNORED": 2, "SECRET": 1 }),
        "by why, in the wire's spelling"
    );
    assert_eq!(body["left_out"], 1);
    assert_eq!(body["turn_id"], taken.turn_id.unwrap().to_string());
    assert!(body.get("restore_id").is_none() && body.get("scan_id").is_none());

    let body = oath_protocol::event_body(&DomainEvent::RestorePointClosed(restore_point_closed()))
        .expect("exposed");
    assert_eq!(body["changed"], 3);
    assert_eq!(body["by_kind"], serde_json::json!({ "FILE": 3 }));
    assert_eq!(
        body["by_writer"],
        serde_json::json!({ "FILE_TOOL": 2, "NONE": 1 })
    );

    let started = restore_started();
    let body =
        oath_protocol::event_body(&DomainEvent::RestoreStarted(started.clone())).expect("exposed");
    let text = body.to_string();
    assert!(!text.contains("blake3"), "no digest: {text}");
    assert!(
        !text.contains(&started.plan_artifact_id.to_string()),
        "no plan: {text}"
    );
    assert!(body["target"].get("turn").is_some(), "{text}");
    assert_eq!(body["points"], 1);
    assert_eq!(body["restores"], 4);

    let restored = workspace_restored();
    let body = oath_protocol::event_body(&DomainEvent::WorkspaceRestored(restored.clone()))
        .expect("exposed");
    assert_eq!(
        body["dispositions"],
        serde_json::json!({ "RESTORE": 4, "CHANGED_SINCE": 1 })
    );
    assert_eq!(body["instruction_files"], 1, "counted, never named");
    assert_eq!(
        body["diff_artifact_id"],
        restored.diff_artifact_id.unwrap().to_string()
    );
    assert_eq!(body["continued_in"], restored.continued_in.to_string());
    assert!(body.get("requested_by").is_none());

    let expired = DomainEvent::RestorePointsExpired(oath_core::event::RestorePointsExpired {
        restore_points: 1,
        scans: 2,
        blobs: 3,
        bytes: 4,
    });
    assert_eq!(public_name(&expired), None);
    assert!(WITHHELD.contains(&"workspace.restore_point.expired"));
    assert!(oath_protocol::event_body(&expired).is_none());
}

// A turn's ending and usage cross on `turn.completed`, already exposed, each
// absent when the turn has none, its attempts naming a deployment by its
// configured name and never its identity, every vocabulary the wire's own; and
// a task held for its person is exposed, naming why and how long, and nothing
// of the host.
#[test]
fn a_turns_ending_and_usage_and_a_held_task_cross_naming_no_deployment_identity() {
    let deployment = oath_core::ids::DeploymentId::generate();
    let mut ending = oath_core::session::TurnEnding::new(
        "the provider failed on box (127.0.0.1): connection refused",
    );
    ending.attempts = vec![oath_core::session::TurnAttempt::new(
        deployment,
        "box",
        Some("127.0.0.1"),
        oath_core::inference::RetryReason::NotFound,
        Some("model not found"),
    )];
    let completed = TurnCompleted {
        ending: Some(ending),
        usage: Some(oath_core::session::TurnUsage {
            input_tokens: 12_300,
            output_tokens: 1_100,
            reasoning_tokens: None,
            thinking_tokens: None,
            cached_input_tokens: Some(8_000),
            cache_write_tokens: None,
            cost_micros: None,
            priced: oath_core::session::Priced::Unpriced,
            invocations: 2,
            context: Some(oath_core::session::ContextFill {
                input_tokens: 68_000,
                context_limit: 200_000,
            }),
        }),
        ..TurnCompleted::plain(TurnId::generate(), LoopOutcome::Failed)
    };
    let body = oath_protocol::event_body(&DomainEvent::TurnCompleted(completed)).expect("exposed");
    let text = body.to_string();
    assert!(
        !text.contains(&deployment.to_string()),
        "no deployment identity: {text}"
    );
    assert!(!text.contains("deployment_id"), "{text}");
    let attempt = &body["ending"]["attempts"][0];
    assert_eq!(attempt["deployment"], "box");
    assert_eq!(attempt["endpoint_host"], "127.0.0.1");
    assert_eq!(attempt["error_class"], "NOT_FOUND");
    assert_eq!(attempt["message"], "model not found");
    assert!(body["ending"].get("host_last_alive_at").is_none(), "{text}");
    assert_eq!(body["usage"]["priced"], "UNPRICED");
    assert!(
        body["usage"].get("cost_micros").is_none(),
        "not priced is no cost: {text}"
    );
    assert_eq!(body["usage"]["context"]["context_limit"], 200_000);
    assert!(body["usage"].get("reasoning_tokens").is_none(), "{text}");

    let plain = TurnCompleted::plain(TurnId::generate(), LoopOutcome::TurnComplete);
    let body = oath_protocol::event_body(&DomainEvent::TurnCompleted(plain)).expect("exposed");
    assert!(
        body.get("ending").is_none() && body.get("usage").is_none(),
        "{body}"
    );

    let held = held();
    let event = DomainEvent::TaskContinuationHeld(held.clone());
    assert_eq!(public_name(&event), Some(PublicEvent::TaskContinuationHeld));
    assert_eq!(
        PublicEvent::TaskContinuationHeld.as_str(),
        "task.continuation.held"
    );
    assert!(!WITHHELD.contains(&"task.continuation.held"));
    let body = oath_protocol::event_body(&event).expect("exposed");
    assert_eq!(
        body,
        serde_json::json!({
            "task_id": held.task_id,
            "turn_id": held.turn_id,
            "reason": "DOWN_TOO_LONG",
            "down_seconds": 11_520,
            "in_a_row": 1,
        })
    );
    let repeated = oath_core::event::TaskContinuationHeld {
        reason: oath_core::session::ContinuationHeldReason::InterruptedRepeatedly,
        down_seconds: None,
        in_a_row: 3,
        ..held
    };
    let body =
        oath_protocol::event_body(&DomainEvent::TaskContinuationHeld(repeated)).expect("exposed");
    assert_eq!(body["reason"], "INTERRUPTED_REPEATEDLY");
    assert!(body.get("down_seconds").is_none(), "{body}");
}

// A restore's `store.restored` describes the host and is withheld; the hold it
// decides is exposed as every hold is, its reason `RESTORED` and the backup
// named by when it was taken, nothing more of it.
#[test]
fn a_restores_record_is_withheld_and_the_hold_it_decides_names_the_backups_time() {
    let taken = oath_core::time::Timestamp::parse_rfc3339("2026-11-01T09:30:00Z").unwrap();
    let restored = DomainEvent::StoreRestored(oath_core::event::StoreRestored::new(
        taken, "0.4.10", 45, true,
    ));
    assert_eq!(public_name(&restored), None);
    assert!(WITHHELD.contains(&"store.restored"));
    assert!(oath_protocol::event_body(&restored).is_none());

    let held = oath_core::event::TaskContinuationHeld {
        reason: oath_core::session::ContinuationHeldReason::Restored,
        down_seconds: None,
        backup_taken_at: Some(taken),
        ..held()
    };
    let body = oath_protocol::event_body(&DomainEvent::TaskContinuationHeld(held.clone()))
        .expect("exposed");
    assert_eq!(body["reason"], "RESTORED");
    assert_eq!(body["backup_taken_at"], serde_json::json!(taken));
    let shown: oath_protocol::dto::HeldTask = serde_json::from_value(body).unwrap();
    assert_eq!(shown, oath_protocol::dto::HeldTask::from_domain(&held));
    assert_eq!(shown.backup_taken_at, Some(taken));
}
