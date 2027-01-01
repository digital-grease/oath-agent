//! The event ledger and the single authoritative writer.
//!
//! # Why there is exactly one writer
//!
//! The host funnels authoritative writes through one writer. That is not only a
//! SQLite constraint — it is what makes `global_seq` a meaningful total order
//! and what lets an event and its current-state update share a transaction.
//!
//! # Why callers cannot pass SQL
//!
//! [`EventWriter::commit`] takes typed [`StateMutation`] values rather than a
//! transaction or a closure. The design says session workers should submit
//! mutations through host persistence APIs rather than opening unrestricted
//! write connections; a typed mutation list is how that is enforced here rather
//! than merely recommended.
//!
//! # Ordering is not causality
//!
//! `global_seq` records committed storage order and nothing more. Why one event
//! led to another is carried separately by `causation_id`, which the writer
//! copies through untouched.

use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use tokio::sync::broadcast;

use oath_core::Timestamp;
use oath_core::artifact::ArtifactRef;
use oath_core::event::{
    DomainEvent, EventEnvelope, EventType, GlobalSeq, NewEvent, SchemaVersion, StreamKind,
    StreamRef, StreamSeq, UpcasterRegistry,
};
use oath_core::ids::{
    AgentId, ArtifactId, CorrelationId, EventId, PrincipalId, SessionId, TaskId, TurnId,
    WorkspaceId,
};
use oath_core::ids::{IdSource, SystemIds};
use oath_core::sensitivity::Sensitivity;
use oath_core::time::Clock;

use crate::db::Database;
use crate::error::{StoreError, StoreResult};
use crate::repository::{
    self, column, enum_from_sql, enum_to_sql, id_from_sql, opt_id_from_sql, opt_text,
    timestamp_from_sql, u64_from_sql, u64_to_sql,
};

/// The largest serialized event payload the ledger accepts.
///
/// Large logs, diffs, reports, traces, snapshots and screenshots MUST NOT be
/// stored inline in event payloads. The writer refuses an oversized payload
/// rather than accepting it and hoping callers behave, so the invariant holds
/// even for code that has not read the baseline.
///
/// **Provisional.** The design fixes the rule, not the number. 64 KiB leaves
/// room for a payload carrying several bounded observations while staying far
/// below anything that would be a captured log.
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 64 * 1024;

/// A durable current-state change, applied in the same transaction as its event.
///
/// This is deliberately a closed set. A caller cannot express "run this SQL";
/// it can only express changes the store knows how to make and audit.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum StateMutation {
    /// Record a principal.
    InsertPrincipal(Box<oath_core::principal::Principal>),
    /// Record a session.
    InsertSession(Box<oath_core::session::Session>),
    /// Move a session to a new status, checking the expected version.
    SetSessionStatus {
        /// Which session.
        session_id: SessionId,
        /// The new status.
        status: oath_core::session::SessionStatus,
        /// The version the caller believes the row is at.
        expected_version: u64,
    },
    /// Point a session at the task currently in focus.
    SetSessionCurrentTask {
        /// Which session.
        session_id: SessionId,
        /// The task now in focus, or `None` to clear it.
        task_id: Option<TaskId>,
        /// The version the caller believes the row is at.
        expected_version: u64,
    },
    /// Point a session at its root agent.
    SetSessionRootAgent {
        /// Which session.
        session_id: SessionId,
        /// The root agent.
        root_agent_id: AgentId,
        /// The version the caller believes the row is at.
        expected_version: u64,
    },
    /// Record a turn.
    InsertTurn(Box<oath_core::session::Turn>),
    /// Close a turn.
    CompleteTurn {
        /// Which turn.
        turn_id: TurnId,
        /// How it ended.
        status: oath_core::session::TurnStatus,
    },
    /// Count what a person said to a turn, with its `turn.message.received`: refused of a turn
    /// that is over.
    SayToTurn {
        /// Which turn.
        turn_id: TurnId,
    },
    /// Count what a turn's model is given of that, with its `turn.message.heard`.
    HearInTurn {
        /// Which turn.
        turn_id: TurnId,
        /// The events of what was said: refused where one of them was taken back since they were
        /// read.
        messages: Vec<oath_core::ids::EventId>,
    },
    /// Take back what was said to a turn, with its `turn.message.withdrawn`: it is counted no more
    /// where its turn was not given it, and none is begun to answer it after.
    TakeBackFromTurn {
        /// Which turn.
        turn_id: TurnId,
        /// The event of what was said.
        message: oath_core::ids::EventId,
    },
    /// Refuse the commit while anything said to a turn is unheard: with the end of one that
    /// answered.
    RequireHeard {
        /// Which turn.
        turn_id: TurnId,
    },
    /// Record a task contract.
    InsertTask(Box<oath_core::task::Task>),
    /// Record a task's initial execution state.
    ///
    /// Separate from [`StateMutation::InsertTask`] because the two records have
    /// separate lifetimes and separate versions.
    InsertTaskState(Box<oath_core::task::TaskState>),
    /// Amend a task's contract.
    ///
    /// Deliberately a distinct mutation from
    /// [`StateMutation::SetTaskStatus`]: a model-produced task-state proposal
    /// reaches the status path and cannot reach this one, so it cannot rewrite
    /// what the work is being judged against.
    AmendTaskContract {
        /// Which task.
        task_id: TaskId,
        /// The new objective.
        objective: String,
        /// The new deliverable.
        deliverable: Option<String>,
        /// The new success criteria.
        success_criteria: Vec<String>,
        /// The contract version the caller believes is current.
        expected_contract_version: u64,
    },
    /// Assign or reassign a task's agent.
    ///
    /// Not a contract amendment: who does the work does not change what was
    /// asked, so this touches the contract row without moving
    /// `contract_version`.
    SetTaskAssignedAgent {
        /// Which task.
        task_id: TaskId,
        /// The agent now responsible, or `None` to unassign.
        agent_id: Option<AgentId>,
    },
    /// Point a task's execution state at a plan version.
    SetTaskPlanRef {
        /// Which task.
        task_id: TaskId,
        /// The plan version now in force.
        plan: oath_core::task::TaskPlanRef,
        /// The state version the caller believes is current.
        expected_version: u64,
    },
    /// Replace a task's execution state with a validated successor.
    ///
    /// The whole record, because [`oath_core::task::TaskState`] has no contract
    /// field: a caller on this path cannot rewrite the objective, deliverable,
    /// or success criteria however it builds its argument. That is the type
    /// system carrying the invariant rather than a validation step that could
    /// be forgotten.
    ReplaceTaskState {
        /// The validated successor. Its `version` must be `expected_version + 1`.
        state: Box<oath_core::task::TaskState>,
        /// The version the caller believes the row is at.
        expected_version: u64,
    },
    /// Move a task to a new status, checking the expected version.
    SetTaskStatus {
        /// Which task.
        task_id: TaskId,
        /// The new status.
        status: oath_core::task::TaskStatus,
        /// The version the caller believes the row is at.
        expected_version: u64,
    },
    /// Record an agent profile version.
    InsertAgentProfile(Box<oath_core::agent::AgentProfile>),
    /// Record an agent instance.
    InsertAgent(Box<oath_core::agent::AgentInstance>),
    /// Move an agent to a new status.
    SetAgentStatus {
        /// Which agent.
        agent_id: AgentId,
        /// The new status.
        status: oath_core::agent::AgentStatus,
    },
    /// Record an operation.
    InsertOperation(Box<oath_core::operation::Operation>),
    /// Move an operation to a new status.
    SetOperationStatus {
        /// Which operation.
        operation_id: oath_core::ids::OperationId,
        /// The new status. May be [`oath_core::operation::OperationStatus::Unknown`].
        status: oath_core::operation::OperationStatus,
        /// A bounded description of what went wrong, if anything.
        error: Option<String>,
    },
    /// Mark a started operation dispatched, stamped with the commit's time.
    ///
    /// Commits with `operation.dispatched`, immediately before the effect
    /// leaves the host's hands. Refused unless the operation is `STARTED` and
    /// not yet marked.
    DispatchOperation {
        /// Which operation.
        operation_id: oath_core::ids::OperationId,
    },
    /// Settle an `UNKNOWN` operation by a person's answer, stamped with the
    /// commit's time.
    ///
    /// Commits with `operation.resolved`. Refused unless the operation is
    /// `UNKNOWN`.
    ResolveOperation {
        /// Which operation.
        operation_id: oath_core::ids::OperationId,
        /// The person's answer.
        resolution: oath_core::operation::OperationResolution,
        /// The person.
        resolved_by: oath_core::ids::PrincipalId,
    },
    /// Record a pre-route context demand.
    InsertContextDemand(Box<oath_core::context::ContextDemand>),
    /// Record a route decision.
    InsertRouteDecision(Box<oath_core::inference::RouteDecision>),
    /// Record a compiled context manifest.
    InsertContextManifest(Box<oath_core::context::ContextManifest>),
    /// Record a context checkpoint. Commits with `context.checkpoint.created`.
    InsertContextCheckpoint(Box<oath_core::checkpoint::ContextCheckpoint>),
    /// Record a budget. Commits with `budget.allocated`, or with the session
    /// or agent it belongs.
    InsertBudget(Box<oath_core::budget::Budget>),
    /// Record a child's result, or a remote task's, and its findings.
    /// Commits with `agent.result.recorded`.
    InsertAgentResult(Box<oath_core::agent::AgentResult>),
    /// Record a working-memory item and the artifact holding its words.
    /// Commits with `working_memory.item.created`.
    InsertWorkingMemoryItem {
        /// The item.
        item: Box<oath_core::memory::WorkingMemoryItem>,
        /// The artifact holding its words.
        content_artifact_id: oath_core::ids::ArtifactId,
    },
    /// Expire a working-memory item, removing its words. Commits with
    /// `working_memory.item.expired`.
    ExpireWorkingMemoryItem(oath_core::ids::WorkingMemoryItemId),
    /// Record a verifier's verdict, and on a pass move its change set to
    /// `REVIEWED` with the revision pinned. Commits with `changeset.verified`.
    RecordVerification(Box<oath_core::workspace::ChangeSetVerification>),
    /// Record a message. Commits with `agent.message.sent`, or for one with a
    /// remote task at an end with `remote_task.message.received` or
    /// `remote_task.message.sent`.
    InsertAgentMessage(Box<oath_core::agent::AgentMessage>),
    /// Mark a message read. Commits with `agent.message.read`.
    MarkAgentMessageRead(oath_core::ids::AgentMessageId),
    /// Record an extension, or what was found again at its place. Commits
    /// with `extension.installed`, `extension.enabled` or
    /// `extension.disabled`.
    RecordExtension(Box<oath_core::extension::Extension>),
    /// Record what a person lets a server their editor passed do in its session's folder. Commits with
    /// `extension.enabled`.
    EnableEditorServer(Box<crate::repository::editor_server::EnabledServer>),
    /// Forget that it is enabled there, as it ever was. Commits with `extension.disabled`, or with
    /// `extension.editor_server.forgotten`.
    ForgetEditorServer {
        /// The folder.
        folder: String,
        /// The server, by its name as its editor has it.
        name: String,
    },
    /// Record an integration's configuration as read. Commits with its
    /// extension's `extension.installed`.
    RecordIntegration(Box<oath_core::extension::Integration>),
    /// Record a remote agent: its configuration as read and its card. Commits
    /// with its extension's `extension.installed`, or with
    /// `integration.card.recorded`.
    RecordRemoteAgent(Box<oath_core::remote_agent::RemoteAgent>),
    /// Record a task delegated to a remote agent, before its send. Commits
    /// with `remote_task.created`.
    InsertRemoteTask(Box<oath_core::remote_agent::RemoteTask>),
    /// Record the state a remote agent reported for a remote task, and its
    /// identities for it with the answer to its send. Commits with
    /// `remote_task.updated`.
    UpdateRemoteTask {
        /// The remote task.
        remote_task_id: oath_core::ids::RemoteTaskId,
        /// The state reported.
        state: oath_core::remote_agent::RemoteTaskState,
        /// The remote agent's identity for it, with the answer to its send.
        remote_id: Option<String>,
        /// The context it was placed in, with the answer to its send.
        context_id: Option<String>,
    },
    /// Record that a remote task ended. Commits with `remote_task.ended`.
    EndRemoteTask {
        /// The remote task.
        remote_task_id: oath_core::ids::RemoteTaskId,
        /// How it ended.
        ending: oath_core::remote_agent::RemoteTaskEnding,
        /// The state the remote agent reported with its end, if any.
        state: Option<oath_core::remote_agent::RemoteTaskState>,
        /// The remote agent's identity for it and its context, when its
        /// answer to the send already ended it.
        named: Option<(String, Option<String>)>,
    },
    /// Record a program agent: its configuration as read. Commits with its
    /// extension's `extension.installed`.
    RecordProgramAgent(Box<oath_core::program_agent::ProgramAgent>),
    /// Record a task given to a program agent, before anything starts.
    /// Commits with `program_task.created`.
    InsertProgramTask(Box<oath_core::program_agent::ProgramTask>),
    /// Record that a program agent started on its task, or took it up again.
    /// Commits with `program_task.started`.
    StartProgramTask {
        /// The program's task.
        program_task_id: oath_core::ids::ProgramTaskId,
        /// The view it works in.
        workspace_id: oath_core::ids::WorkspaceId,
        /// Its process.
        process_id: oath_core::ids::ProcessId,
    },
    /// Record that a program's conversation opened. Commits with
    /// `program_task.conversation.opened`.
    OpenProgramConversation {
        /// The program's task.
        program_task_id: oath_core::ids::ProgramTaskId,
        /// The program's identity for the conversation.
        conversation_id: String,
        /// The model it says it uses, if it says one.
        model: Option<String>,
        /// The effort it says it uses, if it says one.
        effort: Option<String>,
        /// The version it said it was, if it said one.
        program_version: Option<String>,
    },
    /// Set what a program's task goes on with. Commits with
    /// `program_task.extended`.
    ExtendProgramTask {
        /// The program's task.
        program_task_id: oath_core::ids::ProgramTaskId,
        /// What it may use, in all.
        limits: oath_core::program_agent::ProgramLimits,
        /// The model it goes on with, where another was named.
        model: Option<String>,
        /// The effort, likewise.
        effort: Option<String>,
        /// How it goes on, where it is paused.
        goes_on: Option<oath_core::program_agent::ProgramGoesOn>,
    },
    /// Record that a program's task was paused. Commits with
    /// `program_task.paused`.
    PauseProgramTask {
        /// The program's task.
        program_task_id: oath_core::ids::ProgramTaskId,
        /// Why, since when, and until when if that is known.
        pause: oath_core::program_agent::ProgramPause,
        /// How long it has worked in all, in milliseconds.
        worked_ms: u64,
        /// What the program said it has used in all, if it said.
        report: Option<oath_core::program_agent::ProgramReport>,
    },
    /// Record how far a program's task has come. Commits with what it did:
    /// `program_task.step.ended` or `program_task.said`.
    ProgramTaskSoFar {
        /// The program's task.
        program_task_id: oath_core::ids::ProgramTaskId,
        /// How long it has worked in all, in milliseconds.
        worked_ms: u64,
        /// What the program said it has used in all.
        report: oath_core::program_agent::ProgramReport,
    },
    /// Record that a program's task ended. Commits with
    /// `program_task.ended`.
    EndProgramTask {
        /// The program's task.
        program_task_id: oath_core::ids::ProgramTaskId,
        /// How it ended.
        ending: oath_core::program_agent::ProgramTaskEnding,
        /// How long it worked in all, in milliseconds.
        worked_ms: u64,
        /// What the program said it used in all, if it said.
        report: Option<oath_core::program_agent::ProgramReport>,
    },
    /// Replace an integration's catalog with what its server listed. Commits
    /// with `integration.catalog.updated`.
    ReplaceIntegrationCatalog {
        /// The integration.
        extension_id: oath_core::ids::ExtensionId,
        /// The catalog's new version, above the stored one.
        catalog_version: u64,
        /// The protocol revision its server agreed to.
        protocol_version: Option<String>,
        /// The description its server gave, cut.
        server_description: Option<String>,
        /// Every tool it listed and offers.
        tools: Vec<oath_core::extension::IntegrationTool>,
        /// Every resource and template it listed, replacing those before.
        resources: Vec<oath_core::extension::IntegrationResource>,
        /// Every prompt it listed, replacing those before.
        prompts: Vec<oath_core::extension::IntegrationPrompt>,
    },
    /// Record a task's taint, once per task and kind. Commits with
    /// `task.tainted`.
    InsertTaskTaint(oath_core::task::TaskTaint),
    /// Record a folder's instruction file as last read, or what changed in
    /// it. Commits with `workspace.instruction.accepted` when its content is
    /// accepted, and with `workspace.instruction.changed` when a read found
    /// it changed while an agent of this host could have written it.
    RecordInstructionFile(oath_core::workspace::InstructionFile),
    /// Record a tool's selection, or its use again. Commits with the
    /// operation that selected or called it.
    RecordIntegrationSelection(Box<oath_core::extension::IntegrationSelection>),
    /// Drop a selection, the least recently used past the bound.
    DropIntegrationSelection {
        /// The agent.
        agent_id: oath_core::ids::AgentId,
        /// Its task.
        task_id: oath_core::ids::TaskId,
        /// The tool's local name.
        local_name: String,
    },
    /// Accept an integration's tools at the digests of the definitions a
    /// person was shown, each still the one listed, its definition kept as
    /// accepted. Commits with `integration.tools.accepted`.
    AcceptIntegrationTools {
        /// The integration.
        extension_id: oath_core::ids::ExtensionId,
        /// Each tool, by remote name, with the digest accepted.
        tools: Vec<oath_core::event::AcceptedTool>,
    },
    /// Record a skill's activation, or one of its files loaded. Commits with
    /// `skill.activated` or `skill.reference.loaded`.
    InsertSkillActivation(Box<oath_core::extension::SkillActivation>),
    /// Record a credential binding as declared. Commits with
    /// `credential.binding.recorded`.
    RecordCredentialBinding(Box<oath_core::inference::CredentialBinding>),
    /// Mark a binding no longer declared `REVOKED`. Commits with
    /// `credential.binding.revoked`.
    RevokeCredentialBinding(oath_core::ids::CredentialBindingId),
    /// Record a model invocation.
    InsertInferenceInvocation(Box<oath_core::inference::InferenceInvocation>),
    /// Close a model invocation.
    CompleteInferenceInvocation {
        /// Which invocation.
        invocation_id: oath_core::ids::InvocationId,
        /// How it ended.
        status: oath_core::inference::InvocationStatus,
        /// Token and cost accounting.
        usage: oath_core::inference::Usage,
        /// Why it stopped.
        finish_reason: Option<oath_core::inference::FinishReason>,
        /// How it produced a structured value, when it produced one. Known only
        /// once the answer is in.
        structured_output_mechanism: Option<oath_core::inference::StructuredOutputMechanism>,
        /// The class a `FAILED` attempt ended.
        error_class: Option<oath_core::inference::RetryReason>,
        /// How much of its turn's reasoning state it carried, and how much
        /// of that its provider set aside. Known only once the answer is in.
        reasoning_carried: Option<oath_core::inference::ReasoningCarriedCounts>,
        /// What is known of what it was billed.
        billing: Option<oath_core::inference::Billing>,
    },
    /// Record a model as declared, its `DECLARED` claims replacing those of
    /// an earlier declaration. Commits with `inference.model.recorded`.
    RecordModel(Box<oath_core::inference::ModelDescriptor>),
    /// Record a deployment as declared, with what its declaration claims of
    /// it replacing what an earlier one claimed. Commits with
    /// `inference.deployment.recorded`.
    RecordDeployment {
        /// The deployment.
        deployment: Box<oath_core::inference::DeploymentDescriptor>,
        /// Its declaration's claims, each `DECLARED` and of this deployment.
        declared_claims: Vec<oath_core::inference::CapabilityClaim>,
    },
    /// Mark a deployment no longer declared `UNAVAILABLE`. Commits with
    /// `inference.deployment.unavailable`.
    MarkDeploymentUnavailable(oath_core::ids::DeploymentId),
    /// Record a capability claim. Commits with
    /// `inference.capability.recorded`.
    RecordCapabilityClaim(Box<oath_core::inference::CapabilityClaim>),
    /// Withdraw a subject's verified claim of a capability, if it has one.
    /// Commits with `inference.capability.withdrawn`.
    WithdrawVerifiedClaim {
        /// Whose.
        subject: oath_core::inference::ClaimSubject,
        /// Which capability.
        capability: String,
    },
    /// Record a lease as it begins. Commits with
    /// `inference.route.lease.started`.
    StartRouteLease(Box<oath_core::inference::RouteLease>),
    /// End an open lease. Commits with `inference.route.lease.ended`.
    EndRouteLease {
        /// The lease.
        lease_id: oath_core::ids::RouteLeaseId,
        /// Why.
        reason: oath_core::inference::LeaseEndReason,
    },
    /// Set or clear a session's pin. Commits with `session.route.pinned` or
    /// `session.route.unpinned`.
    SetSessionRoutePin {
        /// The session.
        session_id: oath_core::ids::SessionId,
        /// The pin, or none.
        pin: Option<Box<oath_core::session::RoutePin>>,
    },
    /// Set or clear the reasoning level a person set for a session's turns.
    /// Commits with `session.reasoning.set`.
    SetSessionReasoning {
        /// The session.
        session_id: oath_core::ids::SessionId,
        /// The level, who set it and when, or none for the host's default.
        reasoning: Option<oath_core::session::SessionReasoning>,
    },
    /// Set or clear the speed a person set for a session's calls. Commits with
    /// `session.speed.set`.
    SetSessionSpeed {
        /// The session.
        session_id: oath_core::ids::SessionId,
        /// The speed, who set it and when, or none for each deployment's own.
        speed: Option<oath_core::session::SessionSpeed>,
    },
    /// Set what a session is called, by each who calls it something. Commits with
    /// `session.title.set`, as decided upon what it was called within the same commit
    /// ([`EventWriter::commit_deciding`]), so that nobody's word is lost.
    SetSessionTitle {
        /// The session.
        session_id: oath_core::ids::SessionId,
        /// What it is called now.
        title: Box<oath_core::session::SessionTitle>,
    },
    /// Record a grant the host minted.
    ///
    /// Commits with `capability.grant.issued`. Build both from one
    /// [`oath_core::capability::CapabilityGrant`] (the event payload has a
    /// `From` conversion for it) so the row and the event cannot disagree.
    InsertCapabilityGrant(Box<oath_core::capability::CapabilityGrant>),
    /// Spend a one-use grant, stamped with the commit's time.
    ///
    /// Refused with [`StoreError::InvalidTransition`] unless the grant is an
    /// active one-use grant, so two commits cannot spend it twice.
    ConsumeCapabilityGrant {
        /// Which grant.
        grant_id: oath_core::ids::GrantId,
    },
    /// Withdraw an active grant.
    RevokeCapabilityGrant {
        /// Which grant.
        grant_id: oath_core::ids::GrantId,
    },
    /// Mark an active grant past its time `EXPIRED`. Commits with
    /// `capability.grant.expired`.
    ExpireCapabilityGrant {
        /// Which grant.
        grant_id: oath_core::ids::GrantId,
    },
    /// Mark an active grant whose bound has ended `INVALID`. Commits with
    /// `capability.grant.invalidated`.
    InvalidateCapabilityGrant {
        /// Which grant.
        grant_id: oath_core::ids::GrantId,
    },
    /// Hold an active one-use grant held for none for an operation. Commits
    /// with `capability.grant.held`, and refused with
    /// [`StoreError::InvalidTransition`] unless it is held for none, so two
    /// requests cannot both hold one answer.
    HoldCapabilityGrant {
        /// Which grant.
        grant_id: oath_core::ids::GrantId,
        /// The operation it is held for.
        operation_id: oath_core::ids::OperationId,
    },
    /// Record a runtime plugin's run, or what changed of one. Commits with
    /// `extension.plugin.started`, `extension.plugin.health_changed` or
    /// `extension.plugin.stopped`.
    RecordPluginInstance(Box<oath_core::plugin::PluginInstance>),
    /// Release an active one-use grant from the operation holding it.
    /// Commits with `capability.grant.released`.
    ReleaseCapabilityGrant {
        /// Which grant.
        grant_id: oath_core::ids::GrantId,
        /// The operation that held it.
        operation_id: oath_core::ids::OperationId,
    },
    /// Record a policy rule. Commits with `policy.rule.created`.
    InsertPolicyRule(Box<oath_core::capability::PolicyRule>),
    /// Record a request raised to a principal. Commits with `approval.requested`.
    InsertApprovalRequest(Box<oath_core::capability::ApprovalRequest>),
    /// Record a decider's answer, stamped with the commit's time.
    ///
    /// Refused with [`StoreError::InvalidTransition`] unless the request is
    /// still pending, so a second answer cannot overwrite a first that may
    /// already have minted authority.
    ResolveApprovalRequest {
        /// Which request.
        approval_id: oath_core::ids::ApprovalRequestId,
        /// What was decided.
        resolution: oath_core::capability::ApprovalResolution,
        /// Who decided it.
        resolved_by: Option<oath_core::ids::PrincipalId>,
        /// The client that gave the answer, if one did.
        resolved_via: Option<String>,
    },
    /// Record that nobody answered a request in time. Commits with
    /// `approval.expired`.
    ///
    /// Refused unless the request is still pending: an answered request
    /// cannot expire afterwards.
    ExpireApprovalRequest {
        /// Which request.
        approval_id: oath_core::ids::ApprovalRequestId,
    },
    /// Record that a request was withdrawn before an answer. Commits with
    /// `approval.cancelled`.
    CancelApprovalRequest {
        /// Which request.
        approval_id: oath_core::ids::ApprovalRequestId,
    },
    /// Record trust in a repository. Commits with `workspace.trust.granted`.
    ///
    /// Refused with [`StoreError::AlreadyExists`] if the repository already
    /// has a record in force.
    InsertWorkspaceTrust(Box<oath_core::workspace::WorkspaceTrust>),
    /// Withdraw trust, stamped with the commit's time. Commits with
    /// `workspace.trust.revoked`.
    RevokeWorkspaceTrust {
        /// Which record.
        trust_id: oath_core::ids::WorkspaceTrustId,
    },
    /// Record a runtime task constraint.
    ///
    /// Recording one does not make it bind: that is
    /// `TaskState.active_constraint_ids`, changed through
    /// [`StateMutation::ReplaceTaskState`] with `task.state.updated`, because
    /// every execution-state change goes through that one event.
    InsertTaskConstraint(Box<oath_core::task::TaskConstraint>),
    /// Record the sandbox a process is about to be registered in. Commits
    /// with `process.started`, beside [`StateMutation::InsertProcess`].
    InsertSandbox(Box<oath_core::sandbox::Sandbox>),
    /// Register a process. Commits with `process.started`.
    InsertProcess(Box<oath_core::process::Process>),
    /// Move a live process to its terminal status and end its sandbox, both
    /// stamped with the commit's time. Commits with `process.ended`.
    ///
    /// Refused with [`StoreError::InvalidTransition`] if the process has
    /// already ended, so a second end cannot overwrite the first.
    EndProcess {
        /// Which process.
        process_id: oath_core::ids::ProcessId,
        /// How it ended.
        end: crate::repository::process::ProcessEnd,
    },
    /// Record a workspace, root or view. Commits with `workspace.created`.
    InsertWorkspace(Box<oath_core::workspace::Workspace>),
    /// End a view. Commits with `workspace.ended`.
    ///
    /// Refused for a root, a view already ended, or a status that ends
    /// nothing.
    EndWorkspace {
        /// Which view.
        workspace_id: oath_core::ids::WorkspaceId,
        /// `DISCARDED`, `FAILED`, `LOST` or `CORRUPT`.
        status: oath_core::workspace::WorkspaceStatus,
    },
    /// Record a finalized change set with its files. Commits with
    /// `changeset.created`.
    InsertChangeSet(Box<oath_core::workspace::WorkspaceChangeSet>),
    /// Record a publish journal and move its change set to `PUBLISHING`, from
    /// `CREATED` or `REVIEWED`. Commits with `changeset.publish.started`.
    StartPublish(Box<oath_core::workspace::PublishJournal>),
    /// Close a journal `COMPLETED` and its change set `PUBLISHED`. Commits
    /// with `changeset.published`.
    CompletePublish {
        /// Which change set.
        changeset_id: oath_core::ids::ChangeSetId,
        /// Its open journal.
        journal_id: oath_core::ids::PublishJournalId,
    },
    /// Move a change set to `CONFLICTED`, and close its open journal
    /// `ROLLED_BACK` when there is one. Commits with `changeset.conflicted`.
    ConflictChangeSet {
        /// Which change set.
        changeset_id: oath_core::ids::ChangeSetId,
        /// Its open journal, when the conflict was found mid-publish.
        journal_id: Option<oath_core::ids::PublishJournalId>,
    },
    /// Move a change set to `REJECTED`, from `CREATED` or `REVIEWED`. Commits
    /// with `changeset.rejected`.
    RejectChangeSet {
        /// Which change set.
        changeset_id: oath_core::ids::ChangeSetId,
    },
    /// Withdraw a stored rule, stamping `revoked_at`. Commits with
    /// `policy.rule.revoked`.
    RevokePolicyRule {
        /// Which rule.
        rule_id: oath_core::ids::PolicyRuleId,
    },
    /// Return a waiting turn to `RUNNING`. Commits with `turn.resumed`.
    ///
    /// Refused unless the turn is `WAITING`, so a turn that finished cannot be
    /// reopened and a running one cannot be resumed twice.
    ResumeTurn {
        /// Which turn.
        turn_id: oath_core::ids::TurnId,
    },
    /// Record a browser that was started. Commits with `browser.started`.
    InsertBrowserRun(Box<oath_core::browser::BrowserRun>),
    /// End one. Commits with `browser.ended`.
    EndBrowserRun {
        /// Which.
        browser_id: oath_core::ids::BrowserId,
        /// Why.
        reason: oath_core::browser::BrowserEndReason,
    },
    /// Record what was found of a page's checks. Commits with the outcome of the list of steps
    /// that made them.
    InsertPageChecks(Box<oath_core::browser::PageChecks>),
    /// Record a kernel that announced itself. Commits with `kernel.started`.
    InsertKernel(Box<oath_core::kernel::PythonKernel>),
    /// End a running kernel. Commits with `kernel.ended`.
    EndKernel {
        /// Which kernel.
        kernel_id: oath_core::ids::KernelId,
        /// Why.
        reason: oath_core::kernel::KernelEndReason,
    },
    /// Record a saved namespace. Commits with `kernel.snapshot.created`.
    InsertKernelSnapshot(Box<oath_core::kernel::KernelSnapshot>),
    /// Record that a running kernel was restored from a save of its session.
    /// Commits with `kernel.restored`.
    RestoreKernel {
        /// Which kernel.
        kernel_id: oath_core::ids::KernelId,
        /// The save it was restored from.
        snapshot_id: oath_core::ids::KernelSnapshotId,
    },
    /// Set a session's saved namespace aside at its latest save, so the
    /// next kernel restores nothing saved at or before it. Commits with
    /// `kernel.namespace.discarded`.
    DiscardKernelNamespace {
        /// Whose namespace.
        session_id: oath_core::ids::SessionId,
        /// The latest save, which is set aside with every one before it.
        snapshot_id: oath_core::ids::KernelSnapshotId,
        /// Who asked.
        discarded_by: oath_core::ids::PrincipalId,
    },
    /// Record a folder's kernel environment as a person's add or remove
    /// leaves it, marking the folder's last one replaced. Commits with
    /// `kernel.environment.recorded`.
    ///
    /// Refused unless the folder's current record is the one it replaces.
    RecordKernelEnvironment(Box<oath_core::kernel_environment::KernelEnvironment>),
    /// Stop a running turn to wait. Commits with `turn.waiting`.
    ///
    /// Refused unless the turn is `RUNNING`. Not an ending: the turn keeps no
    /// completion time, and `CompleteTurn` refuses `WAITING`.
    WaitTurn {
        /// Which turn.
        turn_id: oath_core::ids::TurnId,
    },
    /// Close a session. Commits with `session.closed`.
    CloseSession {
        /// Which session.
        session_id: oath_core::ids::SessionId,
    },
    /// Pause an active session. Commits with `session.paused`; refused unless
    /// it is `ACTIVE`.
    PauseSession {
        /// Which session.
        session_id: oath_core::ids::SessionId,
    },
    /// Resume a paused session. Commits with `session.resumed`; refused unless
    /// it is `PAUSED`.
    ResumeSession {
        /// Which session.
        session_id: oath_core::ids::SessionId,
    },
    /// Archive a session, keeping the status it was archived from in the
    /// same write. Commits with `session.archived`; refused unless it is still
    /// `archived_from` and no turn of it runs or waits.
    ArchiveSession {
        /// Which session.
        session_id: oath_core::ids::SessionId,
        /// The status `ARCHIVED` overwrites.
        archived_from: oath_core::session::SessionStatus,
    },
    /// Restore an archived session to the status it was archived from,
    /// clearing `archived_from` in the same write. Commits with
    /// `session.unarchived`.
    UnarchiveSession {
        /// Which session.
        session_id: oath_core::ids::SessionId,
        /// The status restored, which must be the one it was archived from.
        restored: oath_core::session::SessionStatus,
    },
    /// Record a root agent's question to its person. Commits with
    /// `session.question.asked`.
    InsertPersonQuestion(Box<oath_core::session::PersonQuestion>),
    /// Record the person's answer to a pending question. Commits with
    /// `session.question.answered`.
    AnswerPersonQuestion {
        /// Which question.
        question_id: oath_core::ids::PersonQuestionId,
        /// The person's words.
        answer: String,
        /// Who answered.
        answered_by: PrincipalId,
    },
    /// End a pending question unanswered. Commits with
    /// `session.question.withdrawn`.
    WithdrawPersonQuestion {
        /// Which question.
        question_id: oath_core::ids::PersonQuestionId,
    },
    /// Record a change of its person's settings that an agent proposed.
    /// Commits with `setting.proposed`.
    InsertSettingProposal(Box<oath_core::setting::SettingProposal>),
    /// Keep what is about to be written of one, or that nothing is any more.
    /// Commits with `setting.begun` and `setting.stopped`.
    BeginSettingProposal {
        /// Which.
        proposal_id: oath_core::ids::SettingProposalId,
        /// What is to be written; none where nothing is.
        begun_ref: Option<oath_core::ids::ArtifactId>,
    },
    /// Settle one. Commits with `setting.applied`, `setting.undone` or
    /// `setting.dismissed`.
    SettleSettingProposal {
        /// Which.
        proposal_id: oath_core::ids::SettingProposalId,
        /// What it becomes.
        status: oath_core::setting::SettingProposalStatus,
        /// What undoes it, of one applied.
        undo_ref: Option<oath_core::ids::ArtifactId>,
    },
    /// Record a runtime checkpoint at a session's quiescent point. Commits
    /// with `runtime.checkpoint.created`.
    InsertRuntimeCheckpoint(Box<oath_core::checkpoint::RuntimeCheckpoint>),
    /// Record one scan of a folder's sequence, with the restore point it takes
    /// or closes. The runtime commits one as it takes or closes a restore
    /// point.
    InsertWorkspaceScan(Box<oath_core::restore::WorkspaceScan>),
    /// Record a restore point. Commits with `workspace.restore_point.taken`.
    InsertRestorePoint(Box<oath_core::restore::RestorePoint>),
    /// Record a restore's journal with the restore points it undoes and the
    /// paths it may write, each once. Commits with
    /// `workspace.restore.started`.
    InsertRestoreJournal {
        /// The journal.
        journal: Box<oath_core::restore::RestoreJournal>,
        /// The paths it may write, in the order its temporaries count them.
        paths: Vec<String>,
    },
    /// Change a restore's journal before it settles: its staging
    /// directories, its own restore point, its rollback and the restore
    /// point around it, or its folder's outcome. Its own point and the one
    /// around a rollback commit with that point's
    /// `workspace.restore_point.taken`; the rest commit alone
    /// (`crate::repository::restore::change_journal_alone`).
    ChangeRestoreJournal {
        /// The restore.
        restore_id: oath_core::ids::RestoreId,
        /// What changes.
        change: crate::repository::restore::JournalChange,
    },
    /// Move what a folder's latest state holds of each content by a scan's
    /// difference, each digest by how many paths came to hold it or let it
    /// go, released at the scan `seq` once none does. Commits with the scan.
    HoldRestoreContents {
        /// The folder, by its root workspace.
        workspace_id: WorkspaceId,
        /// The scan's place in the folder's sequence.
        seq: u64,
        /// Each content and how many more paths hold it, or fewer.
        changes: Vec<(oath_core::artifact::ContentDigest, i64)>,
    },
    /// Close an open restore point with its counts, its change list and
    /// the contents that list needs. Commits with
    /// `workspace.restore_point.closed`.
    CloseRestorePoint(Box<crate::repository::restore::RestorePointClose>),
    /// Record a deleted session's tombstone. Commits with `session.deleted`,
    /// after the deletion's own mutations have removed the session's row;
    /// refused while the row is stored.
    RecordSessionDeletion(Box<oath_core::session::SessionDeletion>),
    /// Record a memory proposal. Commits with `memory.proposal.created`.
    InsertMemoryProposal(Box<oath_core::memory::MemoryProposal>),
    /// Record a curator's decision and set the proposal's status. Commits with
    /// `memory.curated`.
    CurateMemoryProposal {
        /// The decision.
        curation: Box<oath_core::memory::MemoryCuration>,
        /// The status the proposal takes.
        status: oath_core::memory::ProposalStatus,
    },
    /// Record a memory with its evidence. Commits with `memory.created`.
    InsertMemory {
        /// The memory.
        memory: Box<oath_core::memory::Memory>,
        /// Its evidence.
        evidence: Vec<oath_core::memory::MemoryEvidence>,
    },
    /// Add evidence to a memory. Commits with `memory.evidence.added`.
    AddMemoryEvidence {
        /// Which memory.
        memory_id: oath_core::ids::MemoryId,
        /// The evidence.
        evidence: Vec<oath_core::memory::MemoryEvidence>,
        /// The confidence it now has, if changed.
        confidence: Option<oath_core::memory::UnitInterval>,
    },
    /// Relate two memories. Commits with `memory.relation.added`.
    InsertMemoryRelation(Box<oath_core::memory::MemoryRelation>),
    /// Set a memory's veracity and confidence. Commits with `memory.verified`
    /// or `memory.retracted`.
    SetMemoryVeracity {
        /// Which memory.
        memory_id: oath_core::ids::MemoryId,
        /// The veracity it takes.
        veracity: oath_core::memory::Veracity,
        /// The confidence it takes with it.
        confidence: oath_core::memory::UnitInterval,
    },
    /// Supersede an active memory. Commits with `memory.superseded`.
    SupersedeMemory {
        /// Which memory.
        memory_id: oath_core::ids::MemoryId,
        /// When it stopped being current.
        valid_until: Timestamp,
    },
    /// Expire an active memory. Commits with `memory.expired`.
    ExpireMemory {
        /// Which memory.
        memory_id: oath_core::ids::MemoryId,
    },
    /// Set a memory's retention. Commits with `memory.retention.changed`.
    SetMemoryRetention {
        /// Which memory.
        memory_id: oath_core::ids::MemoryId,
        /// The tier it takes.
        retention_tier: oath_core::memory::RetentionTier,
        /// The importance it takes.
        importance: oath_core::memory::UnitInterval,
    },
    /// Clear the words of a memory and of proposals. Commits with
    /// `memory.forgotten`.
    ForgetMemory {
        /// The memory, if one.
        memory_id: Option<oath_core::ids::MemoryId>,
        /// The proposals.
        proposal_ids: Vec<oath_core::ids::MemoryProposalId>,
    },
    /// Ask the person a proposal's scope. Commits with
    /// `memory.scope_question.raised`.
    InsertMemoryScopeQuestion(Box<oath_core::memory::MemoryScopeQuestion>),
    /// Record the person's answer and the scope it gives. Commits with
    /// `memory.scope_question.answered`.
    AnswerMemoryScopeQuestion {
        /// Which question.
        question_id: oath_core::ids::MemoryScopeQuestionId,
        /// The answer.
        answer: oath_core::memory::ScopeAnswer,
        /// The scope it names.
        scope: oath_core::memory::MemoryScope,
    },
    /// End a pending question unanswered. Commits with
    /// `memory.scope_question.withdrawn`.
    WithdrawMemoryScopeQuestion {
        /// Which question.
        question_id: oath_core::ids::MemoryScopeQuestionId,
    },
    /// Record what an episode summarizes. Commits with the episode's
    /// `memory.created`.
    InsertEpisodeDetail(Box<oath_core::memory::EpisodeDetail>),
    /// Record an embedding space. Commits with `embedding.space.created`.
    InsertEmbeddingSpace(Box<oath_core::memory::EmbeddingSpace>),
    /// Count a recall against the memories it selected. Commits with
    /// `memory.recalled`.
    RecordMemoryAccess {
        /// The memories selected.
        memory_ids: Vec<oath_core::ids::MemoryId>,
    },
    /// Advance a projection's watermark.
    SetProjectionOffset {
        /// Which projector.
        projector: String,
        /// How far it has consumed.
        last_global_seq: GlobalSeq,
    },
}

/// A committed event as delivered to live subscribers.
pub type CommittedEvent = Arc<EventEnvelope>;

/// What [`EventWriter::delete_session`] committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedSession {
    /// The tombstone left for the session.
    pub tombstone: oath_core::session::SessionDeletion,
    /// `session.deleted`.
    pub event_id: EventId,
    /// What was removed and kept, and why.
    pub report: oath_core::session::SessionDeletionReport,
    /// The proposals forgotten with the memories the session was the whole
    /// evidence of, made in other sessions: their bodies' content is purged
    /// once the commit is made, as a forget's is.
    pub forgotten_proposals: Vec<oath_core::ids::MemoryProposalId>,
    /// The restore store's blobs whose rows the deletion removed, its
    /// restore points' change lists and the contents no remaining row
    /// names: their files are unlinked once it commits, under the writer
    /// ([`crate::restore::RestoreStore::unlink_unnamed`]), and a host that
    /// stops first leaves files no row names, which the restore store's
    /// orphans' removal takes.
    pub restore_blobs: Vec<oath_core::artifact::ContentDigest>,
    /// The store's copies taken before migrations, each of which held the
    /// session, removed once the deletion committed
    /// (as built).
    pub migration_copies_removed: Vec<std::path::PathBuf>,
}

/// Publish committed events to the live bus, in the order given: the
/// caller holds the writer, so no other commit's events come between them
/// or before them.
fn publish(bus: &broadcast::Sender<CommittedEvent>, envelopes: &[EventEnvelope]) {
    for envelope in envelopes {
        let _ = bus.send(Arc::new(envelope.clone()));
    }
}

/// The single authoritative writer.
#[derive(Debug)]
pub struct EventWriter {
    db: Arc<Database>,
    clock: Arc<dyn Clock>,
    ids: Arc<dyn IdSource>,
    upcasters: Arc<UpcasterRegistry>,
    bus: broadcast::Sender<CommittedEvent>,
    /// The live bus's transient half: published as it happens, written nowhere.
    transient: broadcast::Sender<Arc<oath_core::event::TransientEvent>>,
}

impl EventWriter {
    /// Build a writer over `db`.
    ///
    /// `live_buffer` bounds how far a slow subscriber may lag before it starts
    /// missing events. And client protocol: a slow client must not block the
    /// runtime, and durable replay is how it catches up — so dropping live
    /// frames for a lagging subscriber is correct, not a defect.
    #[must_use]
    pub fn new(db: Arc<Database>, clock: Arc<dyn Clock>, live_buffer: usize) -> Self {
        let (bus, _) = broadcast::channel(live_buffer);
        let (transient, _) = broadcast::channel(live_buffer);
        Self {
            db,
            clock,
            ids: Arc::new(SystemIds),
            upcasters: Arc::new(UpcasterRegistry::builtin()),
            bus,
            transient,
        }
    }

    /// The same writer, minting identities from `ids`.
    ///
    /// The writer assigns every event identity its caller left unassigned, and
    /// components that write through it mint their own identifiers from
    /// [`EventWriter::ids`], so one injection makes a whole run reproducible.
    #[must_use]
    pub fn with_ids(mut self, ids: Arc<dyn IdSource>) -> Self {
        self.ids = ids;
        self
    }

    /// Where this writer, and whatever writes through it, gets identifiers.
    #[must_use]
    pub fn ids(&self) -> &Arc<dyn IdSource> {
        &self.ids
    }

    /// Subscribe to events as they commit.
    ///
    /// A subscriber only ever sees committed events: publication happens after
    /// the transaction commits, so a rolled-back write is invisible
    /// (event model). It sees them in ledger order, `global_seq` rising: each
    /// commit publishes before it lets the writer go.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<CommittedEvent> {
        self.bus.subscribe()
    }

    /// Publish a transient event to whoever is listening now, and record it
    /// nowhere. A reader that lags past the live buffer misses some, which is
    /// what transient means: what one says is said again durably when its work
    /// completes.
    pub fn publish_transient(&self, event: oath_core::event::TransientEvent) {
        let _ = self.transient.send(Arc::new(event));
    }

    /// Subscribe to transient events as they are published.
    #[must_use]
    pub fn subscribe_transient(
        &self,
    ) -> broadcast::Receiver<Arc<oath_core::event::TransientEvent>> {
        self.transient.subscribe()
    }

    /// The database this writer owns.
    #[must_use]
    pub fn database(&self) -> &Arc<Database> {
        &self.db
    }

    /// The upcaster registry used when reading events back.
    #[must_use]
    pub fn upcasters(&self) -> &Arc<UpcasterRegistry> {
        &self.upcasters
    }

    /// Drop one projector's watermark so it rebuilds from the beginning.
    ///
    /// Not a [`StateMutation`], because a projection is derived data rather than
    /// canonical state: makes projections rebuildable by design, so resetting
    /// one is an operator action and not a domain event.
    ///
    /// It lives on the writer regardless, because the writer owns the single
    /// write connection. Without this, a caller wanting to rebuild a projection
    /// would have to open its own connection to the database file — which is
    /// exactly the bypass that keeping the repository write functions
    /// crate-private exists to prevent.
    ///
    /// Returns whether a watermark was actually removed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if the delete fails.
    pub fn reset_projection(&self, projector: &str) -> StoreResult<bool> {
        let mut connection = self.db.writer();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let removed = repository::projection::reset_offset(&tx, projector)?;
        tx.commit()?;
        Ok(removed)
    }

    /// Move one projector's watermark to `last_global_seq`.
    ///
    /// Not a [`StateMutation`], for the reason [`Self::reset_projection`]
    /// gives: a watermark is bookkeeping about a projection, so it moves
    /// without an event. A telemetry exporter's delivery is recorded only by
    /// its watermark, never by a row in the ledger for every batch.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] if the position exceeds SQLite's
    /// integer range, and [`StoreError::Sqlite`] if the write fails.
    pub fn advance_projection(
        &self,
        projector: &str,
        last_global_seq: GlobalSeq,
    ) -> StoreResult<()> {
        let now = self.clock.now();
        let mut connection = self.db.writer();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        repository::projection::set_offset(
            &tx,
            &repository::projection::ProjectionOffset {
                projector: projector.to_owned(),
                last_global_seq,
                updated_at: now,
            },
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Append one event and apply its current-state changes atomically.
    ///
    /// # Errors
    ///
    /// * [`StoreError::PayloadTooLarge`] if the payload exceeds
    ///   [`MAX_EVENT_PAYLOAD_BYTES`] — put the content in the artifact store.
    /// * [`StoreError::StreamSeqConflict`] if another writer advanced the stream
    ///   past the caller's `expected_stream_seq`.
    /// * [`StoreError::VersionConflict`] if a versioned state row moved first.
    /// * [`StoreError::NotFound`] if a mutation targets a row that is not there,
    ///   or if the event references an artifact the catalog does not hold.
    ///
    /// On any error the transaction is rolled back, so neither the event nor any
    /// part of the state change is applied and nothing is published.
    pub fn commit(
        &self,
        event: NewEvent,
        mutations: Vec<StateMutation>,
    ) -> StoreResult<EventEnvelope> {
        let mut envelopes = self.commit_all(vec![(event, mutations)])?;
        Ok(envelopes.remove(0))
    }

    /// Append several events, each with its current-state changes, in one
    /// transaction: all of them or none.
    ///
    /// For records that are one fact told by several events, as a child's
    /// admission is: its task, its instance, its budget and its grants commit
    /// together or not at all. Its view is made first, in a commit of its own,
    /// and discarded if the admission fails. Events are appended in the order
    /// given, and published, in that order, only after the commit.
    ///
    /// # Errors
    ///
    /// As [`Self::commit`], for whichever event first fails; then nothing is
    /// applied.
    pub fn commit_all(
        &self,
        batch: Vec<(NewEvent, Vec<StateMutation>)>,
    ) -> StoreResult<Vec<EventEnvelope>> {
        let recorded_at = self.clock.now();
        let mut connection = self.db.writer();
        // IMMEDIATE, not the DEFERRED default. `commit` reads the stream's
        // position before it writes, and a DEFERRED transaction that upgrades
        // from a read to a write against a snapshot another connection has since
        // moved is refused with `SQLITE_BUSY_SNAPSHOT` — which SQLite does *not*
        // route through the busy handler, so `busy_timeout` never sees it.
        // Taking the write lock up front means a second writer waits for the
        // configured timeout instead of failing instantly.
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut envelopes = Vec::with_capacity(batch.len());
        for (event, mutations) in batch {
            envelopes.push(self.append(&tx, event, &mutations, recorded_at)?);
        }
        // Where a full disk or a read-only file system meets a commit: the
        // transaction rolls back when it is dropped, and nothing of it stays.
        // Only the ledger's commits pass here; the artifact catalog's, a
        // projection's reset, a migration and doctor's rebuild commit on
        // their own and are not injected.
        oath_core::failpoint!(
            "store.commit",
            |injected: oath_core::failpoint::Injected| {
                StoreError::Sqlite(injected_sqlite(injected))
            }
        );
        tx.commit()?;

        // Publication is deliberately after the commit, so a rolled-back write
        // is never seen, and inside the writer lock, so events are published
        // in the order the ledger holds them: a writer that took the lock
        // next could otherwise publish a later event first, and a live
        // client that has seen it passes the earlier one by as already sent.
        // `send` never waits, and fails only when nobody is listening, which is
        // not an error.
        publish(&self.bus, &envelopes);
        drop(connection);

        Ok(envelopes)
    }

    /// Decide what to commit inside the write transaction, and commit it
    /// there: `decide` reads through the transaction's connection, and may
    /// look outside the store too, and returns its answer with the events
    /// to append, none for a decision that changes nothing. Nothing else is
    /// committed between what `decide` reads and what it commits, so a
    /// record that says "nothing had happened when this was read" is true
    /// at its own position in the ledger, and whatever happens next comes
    /// after it.
    ///
    /// For a decision about something outside the store that the ledger's
    /// own records can change, as whether an agent could have written an
    /// instruction file the host reads and then accepts. It holds the writer
    /// for as long as `decide` runs, so `decide` does little: never a network
    /// call, never a wait on another commit, and never a commit of its own,
    /// which would wait on itself.
    ///
    /// # Errors
    ///
    /// Whatever `decide` returns, and then nothing is committed; otherwise
    /// as [`Self::commit_all`].
    pub fn commit_deciding<T, E>(
        &self,
        decide: impl FnOnce(&Connection) -> Result<(T, Vec<(NewEvent, Vec<StateMutation>)>), E>,
    ) -> Result<(T, Vec<EventEnvelope>), E>
    where
        E: From<StoreError>,
    {
        let mut connection = self.db.writer();
        // IMMEDIATE, as `commit_all`'s: the write lock is taken before
        // `decide` reads, so what it reads is what the commit follows.
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StoreError::from)?;
        let (answer, batch) = decide(&tx)?;
        if batch.is_empty() {
            drop(tx);
            return Ok((answer, Vec::new()));
        }
        let recorded_at = self.clock.now();
        let mut envelopes = Vec::with_capacity(batch.len());
        for (event, mutations) in batch {
            envelopes.push(self.append(&tx, event, &mutations, recorded_at)?);
        }
        oath_core::failpoint!(
            "store.commit",
            |injected: oath_core::failpoint::Injected| {
                E::from(StoreError::Sqlite(injected_sqlite(injected)))
            }
        );
        tx.commit().map_err(StoreError::from)?;
        // In ledger order, under the writer, as `commit_all`'s.
        publish(&self.bus, &envelopes);
        drop(connection);
        Ok((answer, envelopes))
    }

    /// Run `work` inside one write transaction, the writer held, append the
    /// events it returns, and commit, whether it returns any or not: for a
    /// removal of rows no [`StateMutation`] describes, made inside this
    /// crate, as the collection of the artifacts nothing references is
    /// ([`crate::artifact::collection`]). Its events are published after the
    /// commit. Only a commit that appends an event passes the `store.commit`
    /// failpoint, which counts the ledger's commits.
    ///
    /// # Errors
    ///
    /// Whatever `work` returns, and then nothing is committed; otherwise as
    /// [`Self::commit_all`].
    pub(crate) fn commit_within<T>(
        &self,
        work: impl FnOnce(&rusqlite::Transaction<'_>) -> StoreResult<(T, Vec<NewEvent>)>,
    ) -> StoreResult<(T, Vec<EventEnvelope>)> {
        let mut connection = self.db.writer();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (answer, events) = work(&tx)?;
        let recorded_at = self.clock.now();
        let mut envelopes = Vec::with_capacity(events.len());
        for event in events {
            envelopes.push(self.append(&tx, event, &[], recorded_at)?);
        }
        // A ledger commit passes the point; a commit of current state alone,
        // as a collection that removes nothing and only moves its cursor,
        // does not, as the catalog's and a projection's do not.
        if !envelopes.is_empty() {
            oath_core::failpoint!(
                "store.commit",
                |injected: oath_core::failpoint::Injected| {
                    StoreError::Sqlite(injected_sqlite(injected))
                }
            );
        }
        tx.commit()?;
        // In ledger order, under the writer, as `commit_all`'s.
        publish(&self.bus, &envelopes);
        drop(connection);
        Ok((answer, envelopes))
    }

    /// Delete a session and everything it holds, as `by`: the one removal
    /// of history this writer makes. See [`crate::deletion`] for what goes and
    /// what is kept.
    ///
    /// One transaction removes the session's history and records, then
    /// records its tombstone with `session.deleted` on the system stream,
    /// which names the session, who deleted it and the ledger positions
    /// removed, and nothing it held; then `memory.forgotten` on each
    /// forgotten memory's own stream, caused by the deletion and recorded
    /// for no session, since the session's are gone. What it removes is
    /// overwritten in the file: the transaction runs with `secure_delete`,
    /// and once it commits the file is rewritten from what it still holds
    /// and the write-ahead log cut, so neither a page of the file nor an
    /// older frame of the log keeps what was removed. What is left to finish
    /// after the commit, the removed artifacts' blobs, the evaluation
    /// store's copies, and the rewrite where another connection held the
    /// file, is queued in the same commit, so a host that stops before
    /// finishing it finishes it at its next start.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidTransition`] for a session that may not
    /// be deleted now ([`crate::deletion::refusal`]), with any process still
    /// running among the refusals, its kernel's and its servers' included,
    /// since the host ends those first, [`StoreError::NotFound`] for one not
    /// stored, and [`StoreError::MissingReference`] for a deleter not stored.
    /// However many ranges it removes, a deletion is never refused for its
    /// event's size: the tombstone holds them all, and `session.deleted` names
    /// them only while they fit
    /// ([`SessionDeleted::new`](oath_core::event::SessionDeleted::new)).
    pub fn delete_session(
        &self,
        session_id: SessionId,
        by: PrincipalId,
        confidence: crate::deletion::Confidence<'_>,
    ) -> StoreResult<DeletedSession> {
        let now = self.clock.now();
        let mut connection = self.db.writer();
        // What is deleted is overwritten where it stood, not only unlinked
        // from the tree, for this transaction alone: the pages it changes are
        // written zeroed, as the log's new frames.
        connection.pragma_update(None, "secure_delete", "ON")?;
        let result = self.delete_session_in(&mut connection, session_id, by, confidence, now);
        connection.pragma_update(None, "secure_delete", "OFF")?;
        let (envelopes, mut outcome) = result?;
        // Until a checkpoint copies those frames in, the file keeps the pages
        // as they were, and the log's older frames keep the session's pages
        // as they were written; and a page rebuilt before now keeps stale
        // bytes of cells it no longer holds, which no `secure_delete`
        // reaches. The file is rewritten and the log cut now, while the
        // writer is held, so none of them does. Best effort: another connection
        // holding either leaves the work queued, which finishing the deletions
        // does later, and the deletion stands.
        crate::deletion::scrub_on(&self.db, &connection);
        // Each copy taken before a migration holds the session too.
        outcome.migration_copies_removed = self.db.remove_migration_copies();
        // In ledger order, under the writer, as `commit_all`'s.
        publish(&self.bus, &envelopes);
        drop(connection);
        Ok(outcome)
    }

    fn delete_session_in(
        &self,
        connection: &mut Connection,
        session_id: SessionId,
        by: PrincipalId,
        confidence: crate::deletion::Confidence<'_>,
        now: Timestamp,
    ) -> StoreResult<(Vec<EventEnvelope>, DeletedSession)> {
        use oath_core::event::{MemoryForgotten, SessionDeleted};
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        crate::deletion::deleter_is_stored(&tx, by)?;
        let removal = crate::deletion::remove(
            &tx,
            session_id,
            confidence,
            now,
            crate::deletion::Running::AfterEnding,
        )?;
        let tombstone = oath_core::session::SessionDeletion {
            session_id,
            deleted_by: by,
            deleted_at: now,
            removed: removal.ranges.clone(),
        };
        let deleted = self.append(
            &tx,
            NewEvent::builder(
                StreamRef::system(),
                now,
                // The ranges themselves only while they fit in one event;
                // the tombstone holds them all (as built).
                DomainEvent::SessionDeleted(SessionDeleted::new(session_id, by, &removal.ranges)),
            )
            .principal(by)
            .build(),
            &[StateMutation::RecordSessionDeletion(Box::new(
                tombstone.clone(),
            ))],
            now,
        )?;
        let mut envelopes = vec![deleted];
        for (memory_id, proposal_ids) in &removal.forget {
            envelopes.push(
                self.append(
                    &tx,
                    NewEvent::builder(
                        StreamRef::memory(*memory_id),
                        now,
                        DomainEvent::MemoryForgotten(MemoryForgotten {
                            memory_id: Some(*memory_id),
                            proposal_ids: proposal_ids.clone(),
                        }),
                    )
                    .principal(by)
                    .caused_by(envelopes[0].id)
                    .build(),
                    &[StateMutation::ForgetMemory {
                        memory_id: Some(*memory_id),
                        proposal_ids: proposal_ids.clone(),
                    }],
                    now,
                )?,
            );
        }
        crate::deletion::queue_work(&tx, session_id, &removal.blobs)?;
        // The text index's segments still hold the words of what was
        // unindexed until they are merged: merged now, so none survives.
        tx.execute("INSERT INTO memory_fts(memory_fts) VALUES ('optimize')", [])?;
        oath_core::failpoint!(
            "store.commit",
            |injected: oath_core::failpoint::Injected| {
                StoreError::Sqlite(injected_sqlite(injected))
            }
        );
        tx.commit()?;
        let outcome = DeletedSession {
            tombstone,
            event_id: envelopes[0].id,
            report: removal.report,
            forgotten_proposals: removal
                .forget
                .into_iter()
                .flat_map(|(_, proposals)| proposals)
                .collect(),
            restore_blobs: removal.restore_blobs,
            migration_copies_removed: Vec::new(),
        };
        Ok((envelopes, outcome))
    }

    /// Append one event and apply its changes inside `tx`.
    fn append(
        &self,
        tx: &rusqlite::Transaction<'_>,
        event: NewEvent,
        mutations: &[StateMutation],
        recorded_at: Timestamp,
    ) -> StoreResult<EventEnvelope> {
        let mut event = event;
        if event.id == NewEvent::UNASSIGNED {
            event.id = self.ids.next();
        }
        let event_type = event.event_type();
        let schema_version = event.schema_version();

        let payload = UpcasterRegistry::encode(&event.payload)?;
        let payload_text = serde_json::to_string(&payload)
            .map_err(|e| StoreError::corrupt("events", "payload", e))?;
        if payload_text.len() > MAX_EVENT_PAYLOAD_BYTES {
            return Err(StoreError::PayloadTooLarge {
                event_type,
                actual: payload_text.len(),
                limit: MAX_EVENT_PAYLOAD_BYTES,
            });
        }

        let stream_seq = next_stream_seq(tx, &event.stream)?;
        if let Some(expected) = event.expected_stream_seq
            && expected != stream_seq
        {
            return Err(StoreError::StreamSeqConflict {
                expected,
                actual: stream_seq,
            });
        }

        let inserted = tx.execute(
            "INSERT INTO events (id, stream_kind, stream_id, stream_seq, type, schema_version,
                                 occurred_at, recorded_at, principal_id, session_id, turn_id,
                                 task_id, agent_id, workspace_id, causation_id, correlation_id,
                                 payload, sensitivity)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                     ?18)",
            params![
                event.id.to_string(),
                event.stream.kind().label(),
                event.stream.id().as_str(),
                u64_to_sql("events", "stream_seq", stream_seq.get())?,
                event_type.as_str(),
                i64::from(schema_version.get()),
                event.occurred_at.to_rfc3339(),
                recorded_at.to_rfc3339(),
                event.principal_id.map(|id| id.to_string()),
                event.session_id.map(|id| id.to_string()),
                event.turn_id.map(|id| id.to_string()),
                event.task_id.map(|id| id.to_string()),
                event.agent_id.map(|id| id.to_string()),
                event.workspace_id.map(|id| id.to_string()),
                event.causation_id.map(|id| id.to_string()),
                event.correlation_id.map(|id| id.to_string()),
                payload_text,
                enum_to_sql(&event.sensitivity)?,
            ],
        );
        // The in-process mutex serializes writers sharing one `Database`, but a
        // second process holding its own handle is not covered by it. The
        // `UNIQUE (stream_kind, stream_id, stream_seq)` constraint is what
        // actually makes the append safe there, so its failure is translated
        // into the same conflict a caller already knows how to retry.
        if let Err(rusqlite::Error::SqliteFailure(failure, _)) = &inserted
            && failure.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
        {
            let duplicate_id: i64 = tx.query_row(
                "SELECT COUNT(*) FROM events WHERE id = ?1",
                [event.id.to_string()],
                |row| row.get(0),
            )?;
            return if duplicate_id > 0 {
                Err(StoreError::AlreadyExists {
                    entity: "event",
                    id: event.id.to_string(),
                })
            } else {
                Err(StoreError::StreamSeqConflict {
                    expected: stream_seq,
                    actual: next_stream_seq(tx, &event.stream)?,
                })
            };
        }
        inserted?;
        let global_seq = GlobalSeq::new(u64_from_sql(
            "events",
            "global_seq",
            tx.last_insert_rowid(),
        )?);

        // The payload may name artifacts the caller forgot to declare. Recording
        // the union means garbage collection cannot reclaim a blob an event
        // still points at (artifact store).
        let mut refs = event.artifact_refs.clone();
        for artifact_id in event.payload.referenced_artifacts() {
            if !refs.iter().any(|r| r.artifact_id == artifact_id) {
                refs.push(ArtifactRef::new(
                    artifact_id,
                    event.payload.role_of_its_artifacts(),
                ));
            }
        }
        for reference in &refs {
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO event_artifact_refs (event_global_seq, artifact_id, role)
                 VALUES (?1, ?2, ?3)",
                params![
                    u64_to_sql("event_artifact_refs", "event_global_seq", global_seq.get())?,
                    reference.artifact_id.to_string(),
                    enum_to_sql(&reference.role)?,
                ],
            );
            match inserted {
                Ok(_) => {}
                Err(rusqlite::Error::SqliteFailure(e, _))
                    if e.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY =>
                {
                    // `INSERT OR IGNORE` already absorbs a duplicate reference, so
                    // the only constraint that can fire here is the foreign key to
                    // `artifacts`. Matching the extended code rather than the
                    // primary one keeps that reasoning true if the table gains
                    // another constraint later.
                    return Err(StoreError::NotFound {
                        entity: "artifact",
                        id: reference.artifact_id.to_string(),
                    });
                }
                Err(e) => return Err(e.into()),
            }
        }

        for mutation in mutations {
            apply_mutation(tx, mutation, recorded_at)?;
        }

        let envelope = EventEnvelope {
            id: event.id,
            global_seq,
            stream: event.stream,
            stream_seq,
            event_type,
            schema_version,
            occurred_at: event.occurred_at,
            recorded_at,
            principal_id: event.principal_id,
            session_id: event.session_id,
            turn_id: event.turn_id,
            task_id: event.task_id,
            agent_id: event.agent_id,
            workspace_id: event.workspace_id,
            causation_id: event.causation_id,
            correlation_id: event.correlation_id,
            payload: event.payload,
            artifact_refs: refs,
            sensitivity: event.sensitivity,
        };

        Ok(envelope)
    }
}

/// The error SQLite gives a commit for what a failpoint injects: `SQLITE_FULL`
/// for a full disk, `SQLITE_READONLY` for a read-only file system, and
/// `SQLITE_IOERR` otherwise.
#[cfg(feature = "fault-injection")]
fn injected_sqlite(injected: oath_core::failpoint::Injected) -> rusqlite::Error {
    use oath_core::failpoint::Injected;
    // In SQLite's own words for each, so the host says what it would.
    let (code, says) = match injected {
        Injected::Full => (rusqlite::ffi::SQLITE_FULL, "database or disk is full"),
        Injected::ReadOnly => (
            rusqlite::ffi::SQLITE_READONLY,
            "attempt to write a readonly database",
        ),
        Injected::Error => (rusqlite::ffi::SQLITE_IOERR, "disk I/O error"),
    };
    rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(code),
        Some(format!("{says} (injected at failpoint store.commit)")),
    )
}

fn next_stream_seq(tx: &rusqlite::Transaction<'_>, stream: &StreamRef) -> StoreResult<StreamSeq> {
    let highest: Option<i64> = tx.query_row(
        "SELECT MAX(stream_seq) FROM events WHERE stream_kind = ?1 AND stream_id = ?2",
        params![stream.kind().label(), stream.id().as_str()],
        |row| row.get(0),
    )?;
    Ok(StreamSeq::new(highest.map_or(0, |h| h.max(0) as u64) + 1))
}

fn apply_mutation(
    tx: &rusqlite::Transaction<'_>,
    mutation: &StateMutation,
    now: Timestamp,
) -> StoreResult<()> {
    use repository::{
        agent, agent_message, approval, budget, catalog, changeset, constraint, context,
        credential, editor_server, extension, grant, inference, instruction, kernel,
        kernel_environment, memory, operation, person_question, plugin, policy, principal, process,
        program_task, projection, remote_task, restore, runtime_checkpoint, sandbox, session,
        session_deletion, setting_proposal, taint, task, trust, working_memory, workspace,
    };

    match mutation {
        StateMutation::InsertPrincipal(p) => principal::insert(tx, p)?,
        StateMutation::InsertSession(s) => session::insert(tx, s)?,
        StateMutation::SetSessionStatus {
            session_id,
            status,
            expected_version,
        } => {
            session::set_status(tx, *session_id, *status, *expected_version, now)?;
        }
        StateMutation::SetSessionCurrentTask {
            session_id,
            task_id,
            expected_version,
        } => {
            session::set_current_task(tx, *session_id, *task_id, *expected_version, now)?;
        }
        StateMutation::SetSessionRootAgent {
            session_id,
            root_agent_id,
            expected_version,
        } => {
            session::set_root_agent(tx, *session_id, *root_agent_id, *expected_version, now)?;
        }
        StateMutation::InsertTurn(t) => session::insert_turn(tx, t)?,
        StateMutation::CompleteTurn { turn_id, status } => {
            session::complete_turn(tx, *turn_id, *status, now)?;
        }
        StateMutation::SayToTurn { turn_id } => session::say_to_turn(tx, *turn_id)?,
        StateMutation::HearInTurn { turn_id, messages } => {
            session::hear_in_turn(tx, *turn_id, messages)?;
        }
        StateMutation::TakeBackFromTurn { turn_id, message } => {
            session::take_back(tx, *turn_id, *message)?;
        }
        StateMutation::RequireHeard { turn_id } => session::require_heard(tx, *turn_id)?,
        StateMutation::InsertTask(t) => task::insert(tx, t)?,
        StateMutation::InsertTaskState(st) => task::insert_state(tx, st)?,
        StateMutation::AmendTaskContract {
            task_id,
            objective,
            deliverable,
            success_criteria,
            expected_contract_version,
        } => {
            task::amend(
                tx,
                *task_id,
                objective,
                deliverable.as_deref(),
                success_criteria,
                *expected_contract_version,
                now,
            )?;
        }
        StateMutation::SetTaskAssignedAgent { task_id, agent_id } => {
            task::set_assigned_agent(tx, *task_id, *agent_id)?;
        }
        StateMutation::SetTaskPlanRef {
            task_id,
            plan,
            expected_version,
        } => {
            task::set_plan_ref(tx, *task_id, *plan, *expected_version, now)?;
        }
        StateMutation::ReplaceTaskState {
            state,
            expected_version,
        } => {
            task::replace_state(tx, state, *expected_version, now)?;
        }
        StateMutation::SetTaskStatus {
            task_id,
            status,
            expected_version,
        } => {
            // Status is execution progress, so this writes `task_state` and never
            // the contract.
            task::set_status(tx, *task_id, *status, *expected_version, now)?;
        }
        StateMutation::InsertAgentProfile(p) => agent::insert_profile(tx, p)?,
        StateMutation::InsertAgent(a) => agent::insert_agent(tx, a)?,
        StateMutation::SetAgentStatus { agent_id, status } => {
            let completed_at = status.is_terminal().then_some(now);
            agent::set_agent_status(tx, *agent_id, *status, now, completed_at)?;
        }
        StateMutation::InsertOperation(o) => operation::insert(tx, o)?,
        StateMutation::SetOperationStatus {
            operation_id,
            status,
            error,
        } => {
            if *status == oath_core::operation::OperationStatus::Started {
                // Moving to STARTED stamps `started_at` in the same commit.
                // Operation journal: without that stamp, an operation
                // interrupted mid-effect is indistinguishable from one that was
                // never attempted, and recovery cannot tell them apart.
                operation::set_started(tx, *operation_id, now)?;
            } else {
                // `UNKNOWN` is not settled, so it must not be stamped with a
                // finish time that would make it look resolved.
                let finished_at = status.is_settled().then_some(now);
                operation::set_status(tx, *operation_id, *status, error.as_deref(), finished_at)?;
            }
        }
        StateMutation::DispatchOperation { operation_id } => {
            operation::set_dispatched(tx, *operation_id, now)?;
        }
        StateMutation::ResolveOperation {
            operation_id,
            resolution,
            resolved_by,
        } => operation::resolve(tx, *operation_id, *resolution, *resolved_by, now)?,
        StateMutation::InsertCapabilityGrant(g) => grant::insert(tx, g)?,
        StateMutation::ConsumeCapabilityGrant { grant_id } => grant::consume(tx, *grant_id, now)?,
        StateMutation::RevokeCapabilityGrant { grant_id } => grant::revoke(tx, *grant_id)?,
        StateMutation::ExpireCapabilityGrant { grant_id } => grant::expire(tx, *grant_id)?,
        StateMutation::InvalidateCapabilityGrant { grant_id } => {
            grant::invalidate(tx, *grant_id)?;
        }
        StateMutation::HoldCapabilityGrant {
            grant_id,
            operation_id,
        } => grant::hold(tx, *grant_id, *operation_id)?,
        StateMutation::ReleaseCapabilityGrant {
            grant_id,
            operation_id,
        } => grant::release(tx, *grant_id, *operation_id)?,
        StateMutation::RecordPluginInstance(instance) => plugin::record(tx, instance)?,
        StateMutation::InsertPolicyRule(r) => policy::insert(tx, r)?,
        StateMutation::InsertApprovalRequest(a) => approval::insert(tx, a)?,
        StateMutation::ResolveApprovalRequest {
            approval_id,
            resolution,
            resolved_by,
            resolved_via,
        } => approval::resolve(
            tx,
            *approval_id,
            *resolution,
            *resolved_by,
            resolved_via.as_deref(),
            now,
        )?,
        StateMutation::ExpireApprovalRequest { approval_id } => approval::end_unanswered(
            tx,
            *approval_id,
            oath_core::capability::ApprovalStatus::Expired,
        )?,
        StateMutation::CancelApprovalRequest { approval_id } => approval::end_unanswered(
            tx,
            *approval_id,
            oath_core::capability::ApprovalStatus::Cancelled,
        )?,
        StateMutation::InsertWorkspaceTrust(t) => trust::insert(tx, t)?,
        StateMutation::InsertSandbox(b) => sandbox::insert(tx, b)?,
        StateMutation::InsertProcess(p) => process::insert(tx, p)?,
        StateMutation::EndProcess { process_id, end } => {
            // One sandbox confines one process in this build, so the process
            // ending ends the sandbox, in the same commit.
            let sandbox_id = process::end(tx, *process_id, end, now)?;
            sandbox::end(tx, sandbox_id, now)?;
        }
        StateMutation::InsertTaskConstraint(c) => constraint::insert(tx, c)?,
        StateMutation::RevokeWorkspaceTrust { trust_id } => trust::revoke(tx, *trust_id, now)?,
        StateMutation::InsertWorkspace(w) => workspace::insert(tx, w)?,
        StateMutation::EndWorkspace {
            workspace_id,
            status,
        } => workspace::end(tx, *workspace_id, *status, now)?,
        StateMutation::InsertChangeSet(c) => changeset::insert(tx, c)?,
        StateMutation::StartPublish(journal) => {
            use oath_core::workspace::ChangeSetStatus as S;
            changeset::transition(
                tx,
                journal.changeset_id,
                &[S::Created, S::Reviewed],
                S::Publishing,
                "PUBLISHING",
            )?;
            changeset::insert_journal(tx, journal)?;
        }
        StateMutation::CompletePublish {
            changeset_id,
            journal_id,
        } => {
            use oath_core::workspace::ChangeSetStatus as S;
            changeset::transition(
                tx,
                *changeset_id,
                &[S::Publishing],
                S::Published,
                "PUBLISHED",
            )?;
            changeset::close_journal(
                tx,
                *journal_id,
                *changeset_id,
                oath_core::workspace::PublishJournalStatus::Completed,
                now,
            )?;
        }
        StateMutation::ConflictChangeSet {
            changeset_id,
            journal_id,
        } => {
            use oath_core::workspace::ChangeSetStatus as S;
            // Mid-publish only with a journal to roll back, and before a
            // publish only without one: a conflict can never leave a journal
            // open, or close one it was not told about.
            let from: &[S] = if journal_id.is_some() {
                &[S::Publishing]
            } else {
                &[S::Created, S::Reviewed]
            };
            changeset::transition(tx, *changeset_id, from, S::Conflicted, "CONFLICTED")?;
            if let Some(journal_id) = journal_id {
                changeset::close_journal(
                    tx,
                    *journal_id,
                    *changeset_id,
                    oath_core::workspace::PublishJournalStatus::RolledBack,
                    now,
                )?;
            }
        }
        StateMutation::RejectChangeSet { changeset_id } => {
            use oath_core::workspace::ChangeSetStatus as S;
            changeset::transition(
                tx,
                *changeset_id,
                &[S::Created, S::Reviewed],
                S::Rejected,
                "REJECTED",
            )?;
        }
        StateMutation::RevokePolicyRule { rule_id } => policy::revoke(tx, *rule_id, now)?,
        StateMutation::ResumeTurn { turn_id } => session::resume_turn(tx, *turn_id)?,
        StateMutation::WaitTurn { turn_id } => session::wait_turn(tx, *turn_id)?,
        StateMutation::CloseSession { session_id } => session::close(tx, *session_id, now)?,
        StateMutation::PauseSession { session_id } => session::pause(tx, *session_id, now)?,
        StateMutation::ResumeSession { session_id } => session::resume(tx, *session_id, now)?,
        StateMutation::ArchiveSession {
            session_id,
            archived_from,
        } => session::archive(tx, *session_id, *archived_from, now)?,
        StateMutation::UnarchiveSession {
            session_id,
            restored,
        } => session::unarchive(tx, *session_id, *restored, now)?,
        StateMutation::InsertPersonQuestion(q) => person_question::insert(tx, q)?,
        StateMutation::AnswerPersonQuestion {
            question_id,
            answer,
            answered_by,
        } => person_question::answer(tx, *question_id, answer, *answered_by, now)?,
        StateMutation::WithdrawPersonQuestion { question_id } => {
            person_question::withdraw(tx, *question_id)?
        }
        StateMutation::InsertSettingProposal(p) => setting_proposal::insert(tx, p)?,
        StateMutation::BeginSettingProposal {
            proposal_id,
            begun_ref,
        } => setting_proposal::begin(tx, *proposal_id, *begun_ref)?,
        StateMutation::SettleSettingProposal {
            proposal_id,
            status,
            undo_ref,
        } => setting_proposal::settle(tx, *proposal_id, *status, *undo_ref, now)?,
        StateMutation::InsertRuntimeCheckpoint(c) => runtime_checkpoint::insert(tx, c)?,
        StateMutation::InsertWorkspaceScan(scan) => restore::insert_scan(tx, scan)?,
        StateMutation::InsertRestorePoint(point) => restore::insert_point(tx, point)?,
        StateMutation::InsertRestoreJournal { journal, paths } => {
            restore::insert_journal(tx, journal, paths)?
        }
        StateMutation::HoldRestoreContents {
            workspace_id,
            seq,
            changes,
        } => restore::hold(tx, *workspace_id, *seq, changes)?,
        StateMutation::CloseRestorePoint(close) => restore::close_point(tx, close)?,
        StateMutation::ChangeRestoreJournal { restore_id, change } => {
            restore::change_journal(tx, *restore_id, change)?
        }
        StateMutation::RecordSessionDeletion(d) => session_deletion::insert(tx, d)?,
        StateMutation::InsertMemoryProposal(p) => memory::insert_proposal(tx, p)?,
        StateMutation::CurateMemoryProposal { curation, status } => {
            memory::curate(tx, curation, *status)?
        }
        StateMutation::InsertMemory {
            memory: m,
            evidence,
        } => memory::insert_memory(tx, m, evidence)?,
        StateMutation::AddMemoryEvidence {
            memory_id,
            evidence,
            confidence,
        } => memory::add_evidence(tx, *memory_id, evidence, *confidence)?,
        StateMutation::InsertMemoryRelation(r) => memory::insert_relation(tx, r)?,
        StateMutation::SetMemoryVeracity {
            memory_id,
            veracity,
            confidence,
        } => memory::set_veracity(tx, *memory_id, *veracity, *confidence, now)?,
        StateMutation::SupersedeMemory {
            memory_id,
            valid_until,
        } => memory::supersede(tx, *memory_id, *valid_until, now)?,
        StateMutation::ExpireMemory { memory_id } => memory::expire(tx, *memory_id, now)?,
        StateMutation::SetMemoryRetention {
            memory_id,
            retention_tier,
            importance,
        } => memory::set_retention(tx, *memory_id, *retention_tier, *importance, now)?,
        StateMutation::ForgetMemory {
            memory_id,
            proposal_ids,
        } => memory::forget(tx, *memory_id, proposal_ids, now)?,
        StateMutation::InsertMemoryScopeQuestion(q) => memory::insert_question(tx, q)?,
        StateMutation::AnswerMemoryScopeQuestion {
            question_id,
            answer,
            scope,
        } => memory::answer_question(tx, *question_id, *answer, scope, now)?,
        StateMutation::WithdrawMemoryScopeQuestion { question_id } => {
            memory::withdraw_question(tx, *question_id)?
        }
        StateMutation::InsertEpisodeDetail(e) => memory::insert_episode(tx, e)?,
        StateMutation::InsertEmbeddingSpace(e) => memory::insert_space(tx, e)?,
        StateMutation::RecordMemoryAccess { memory_ids } => {
            memory::record_access(tx, memory_ids, now)?
        }
        StateMutation::InsertBrowserRun(run) => repository::browser::insert(tx, run)?,
        StateMutation::EndBrowserRun { browser_id, reason } => {
            repository::browser::end(tx, *browser_id, *reason, now)?
        }
        StateMutation::InsertPageChecks(checks) => repository::browser::insert_checks(tx, checks)?,
        StateMutation::InsertKernel(k) => kernel::insert(tx, k)?,
        StateMutation::EndKernel { kernel_id, reason } => {
            kernel::end(tx, *kernel_id, *reason, now)?
        }
        StateMutation::InsertKernelSnapshot(s) => kernel::insert_snapshot(tx, s)?,
        StateMutation::RestoreKernel {
            kernel_id,
            snapshot_id,
        } => kernel::restore(tx, *kernel_id, *snapshot_id)?,
        StateMutation::DiscardKernelNamespace {
            session_id,
            snapshot_id,
            discarded_by,
        } => kernel::discard(tx, *session_id, *snapshot_id, *discarded_by, now)?,
        StateMutation::RecordKernelEnvironment(e) => kernel_environment::insert(tx, e)?,
        StateMutation::InsertContextDemand(d) => inference::insert_demand(tx, d)?,
        StateMutation::InsertRouteDecision(r) => inference::insert_route(tx, r)?,
        StateMutation::InsertContextManifest(m) => inference::insert_manifest(tx, m)?,
        StateMutation::InsertContextCheckpoint(c) => context::insert(tx, c)?,
        StateMutation::InsertBudget(b) => budget::insert(tx, b)?,
        StateMutation::InsertAgentResult(r) => agent::insert_result(tx, r)?,
        StateMutation::InsertWorkingMemoryItem {
            item,
            content_artifact_id,
        } => working_memory::insert(tx, item, *content_artifact_id)?,
        StateMutation::ExpireWorkingMemoryItem(id) => working_memory::expire(tx, *id)?,
        StateMutation::RecordVerification(v) => changeset::record_verification(tx, v)?,
        StateMutation::InsertAgentMessage(m) => agent_message::insert(tx, m)?,
        StateMutation::MarkAgentMessageRead(id) => agent_message::mark_read(tx, *id, now)?,
        StateMutation::RecordExtension(e) => extension::record(tx, e)?,
        StateMutation::EnableEditorServer(server) => editor_server::enable(tx, server, now)?,
        StateMutation::ForgetEditorServer { folder, name } => {
            editor_server::forget(tx, folder, name)?
        }
        StateMutation::RecordIntegration(i) => extension::record_integration(tx, i)?,
        StateMutation::RecordRemoteAgent(a) => extension::record_remote_agent(tx, a)?,
        StateMutation::InsertRemoteTask(t) => remote_task::insert(tx, t)?,
        StateMutation::UpdateRemoteTask {
            remote_task_id,
            state,
            remote_id,
            context_id,
        } => remote_task::update(
            tx,
            *remote_task_id,
            *state,
            remote_id.as_deref(),
            context_id.as_deref(),
            now,
        )?,
        StateMutation::EndRemoteTask {
            remote_task_id,
            ending,
            state,
            named,
        } => remote_task::end(tx, *remote_task_id, *ending, *state, named.as_ref(), now)?,
        StateMutation::RecordProgramAgent(a) => extension::record_program_agent(tx, a)?,
        StateMutation::InsertProgramTask(t) => program_task::insert(tx, t)?,
        StateMutation::StartProgramTask {
            program_task_id,
            workspace_id,
            process_id,
        } => program_task::start(tx, *program_task_id, *workspace_id, *process_id, now)?,
        StateMutation::OpenProgramConversation {
            program_task_id,
            conversation_id,
            model,
            effort,
            program_version,
        } => program_task::open_conversation(
            tx,
            *program_task_id,
            conversation_id,
            model.as_deref(),
            effort.as_deref(),
            program_version.as_deref(),
        )?,
        StateMutation::ExtendProgramTask {
            program_task_id,
            limits,
            model,
            effort,
            goes_on,
        } => program_task::extend(
            tx,
            *program_task_id,
            *limits,
            model.as_deref(),
            effort.as_deref(),
            *goes_on,
        )?,
        StateMutation::PauseProgramTask {
            program_task_id,
            pause,
            worked_ms,
            report,
        } => program_task::pause(tx, *program_task_id, *pause, *worked_ms, report.as_ref())?,
        StateMutation::ProgramTaskSoFar {
            program_task_id,
            worked_ms,
            report,
        } => program_task::so_far(tx, *program_task_id, *worked_ms, report)?,
        StateMutation::EndProgramTask {
            program_task_id,
            ending,
            worked_ms,
            report,
        } => program_task::end(
            tx,
            *program_task_id,
            *ending,
            *worked_ms,
            report.as_ref(),
            now,
        )?,
        StateMutation::ReplaceIntegrationCatalog {
            extension_id,
            catalog_version,
            protocol_version,
            server_description,
            tools,
            resources,
            prompts,
        } => extension::replace_catalog(
            tx,
            *extension_id,
            *catalog_version,
            protocol_version.as_deref(),
            server_description.as_deref(),
            tools,
            resources,
            prompts,
        )?,
        StateMutation::InsertTaskTaint(t) => taint::insert(tx, t)?,
        StateMutation::RecordInstructionFile(f) => instruction::record(tx, f)?,
        StateMutation::RecordIntegrationSelection(s) => extension::record_selection(tx, s)?,
        StateMutation::DropIntegrationSelection {
            agent_id,
            task_id,
            local_name,
        } => extension::drop_selection(tx, *agent_id, *task_id, local_name)?,
        StateMutation::AcceptIntegrationTools {
            extension_id,
            tools,
        } => extension::accept_tools(tx, *extension_id, tools)?,
        StateMutation::InsertSkillActivation(a) => extension::insert_activation(tx, a)?,
        StateMutation::RecordCredentialBinding(b) => credential::record(tx, b)?,
        StateMutation::RevokeCredentialBinding(id) => credential::revoke(tx, *id)?,
        StateMutation::InsertInferenceInvocation(i) => inference::insert_invocation(tx, i)?,
        StateMutation::CompleteInferenceInvocation {
            invocation_id,
            status,
            usage,
            finish_reason,
            structured_output_mechanism,
            error_class,
            reasoning_carried,
            billing,
        } => {
            inference::complete_invocation(
                tx,
                *invocation_id,
                *status,
                now,
                *usage,
                *finish_reason,
                *structured_output_mechanism,
                *error_class,
                *reasoning_carried,
                *billing,
            )?;
        }
        StateMutation::RecordModel(m) => catalog::record_model(tx, m)?,
        StateMutation::RecordDeployment {
            deployment,
            declared_claims,
        } => catalog::record_deployment(tx, deployment, declared_claims)?,
        StateMutation::MarkDeploymentUnavailable(id) => catalog::mark_unavailable(tx, *id)?,
        StateMutation::RecordCapabilityClaim(c) => catalog::record_claim(tx, c)?,
        StateMutation::WithdrawVerifiedClaim {
            subject,
            capability,
        } => catalog::withdraw_verified_claim(tx, *subject, capability)?,
        StateMutation::StartRouteLease(l) => catalog::start_lease(tx, l)?,
        StateMutation::EndRouteLease { lease_id, reason } => {
            catalog::end_lease(tx, *lease_id, now, *reason)?;
        }
        StateMutation::SetSessionRoutePin { session_id, pin } => {
            session::set_route_pin(tx, *session_id, pin.as_deref(), now)?;
        }
        StateMutation::SetSessionReasoning {
            session_id,
            reasoning,
        } => {
            session::set_reasoning(tx, *session_id, reasoning.as_ref(), now)?;
        }
        StateMutation::SetSessionSpeed { session_id, speed } => {
            session::set_speed(tx, *session_id, speed.as_ref(), now)?;
        }
        StateMutation::SetSessionTitle { session_id, title } => {
            session::set_title(tx, *session_id, title, now)?;
        }
        StateMutation::SetProjectionOffset {
            projector,
            last_global_seq,
        } => {
            projection::set_offset(
                tx,
                &projection::ProjectionOffset {
                    projector: projector.clone(),
                    last_global_seq: *last_global_seq,
                    updated_at: now,
                },
            )?;
        }
    }
    Ok(())
}

/// An event committed only when the first change it causes is about to be.
///
/// What a host's recovery at start is: every change recovery makes is caused by
/// `recovery.started`, and an embedded command writes that only when its
/// recovery finds something to change, so a start that changes nothing adds no
/// row. A daemon writes it at every start, which [`DeferredCause::committed`]
/// does at once.
///
/// A step asks for [`DeferredCause::id`] immediately before it commits its
/// own change, so the cause always precedes what it caused in the ledger.
pub struct DeferredCause {
    writer: Option<Arc<EventWriter>>,
    event: Box<dyn Fn() -> NewEvent + Send + Sync>,
    id: std::sync::Mutex<Option<EventId>>,
}

impl std::fmt::Debug for DeferredCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeferredCause")
            .field("committed", &self.committed_id())
            .finish_non_exhaustive()
    }
}

impl DeferredCause {
    /// A cause `event` builds, committed by `writer` when it is first asked
    /// for.
    pub fn new(
        writer: Arc<EventWriter>,
        event: impl Fn() -> NewEvent + Send + Sync + 'static,
    ) -> Self {
        Self {
            writer: Some(writer),
            event: Box::new(event),
            id: std::sync::Mutex::new(None),
        }
    }

    /// A cause committed now.
    ///
    /// # Errors
    ///
    /// As [`EventWriter::commit`].
    pub fn committed(
        writer: Arc<EventWriter>,
        event: impl Fn() -> NewEvent + Send + Sync + 'static,
    ) -> StoreResult<Self> {
        let cause = Self::new(writer, event);
        cause.id()?;
        Ok(cause)
    }

    /// No cause: what a step run on its own, outside a host's recovery,
    /// records its changes with.
    #[must_use]
    pub fn none() -> Self {
        Self {
            writer: None,
            event: Box::new(|| unreachable!("a cause that is none is never built")),
            id: std::sync::Mutex::new(None),
        }
    }

    /// The cause's identity, committing it first if it has not been.
    /// `None` for [`DeferredCause::none`].
    ///
    /// # Errors
    ///
    /// As [`EventWriter::commit`], when it is committed now.
    pub fn id(&self) -> StoreResult<Option<EventId>> {
        let Some(writer) = &self.writer else {
            return Ok(None);
        };
        let mut id = self
            .id
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(id) = *id {
            return Ok(Some(id));
        }
        let committed = writer.commit((self.event)(), Vec::new())?.id;
        *id = Some(committed);
        Ok(Some(committed))
    }

    /// The cause's identity if it has been committed, without committing it.
    #[must_use]
    pub fn committed_id(&self) -> Option<EventId> {
        *self
            .id
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// What slice of the ledger to read.
#[derive(Debug, Clone, Default)]
pub struct EventQuery {
    /// Only events after this position. Replay uses the client's last cursor
    /// (client protocol).
    pub after_global_seq: Option<GlobalSeq>,
    /// Only events at or before this position: the query bounded above that a
    /// fork's lineage reads each ancestor with, up to the cut its descendant
    /// was forked at.
    pub through_global_seq: Option<GlobalSeq>,
    /// Only events on this stream.
    pub stream: Option<StreamRef>,
    /// Only events attached to this session.
    pub session_id: Option<SessionId>,
    /// Only events attached to this task.
    pub task_id: Option<TaskId>,
    /// Only events of this type.
    pub event_type: Option<EventType>,
    /// Only events caused by this one: what an operation's call recorded,
    /// for a host settling it at start.
    pub caused_by: Option<EventId>,
    /// At most this many events.
    pub limit: Option<u32>,
}

impl EventQuery {
    /// Everything after `cursor`, in committed order.
    #[must_use]
    pub fn after(cursor: GlobalSeq) -> Self {
        Self {
            after_global_seq: Some(cursor),
            ..Self::default()
        }
    }

    /// Everything on one stream.
    #[must_use]
    pub fn for_stream(stream: StreamRef) -> Self {
        Self {
            stream: Some(stream),
            ..Self::default()
        }
    }

    /// Everything attached to one session.
    #[must_use]
    pub fn for_session(session_id: SessionId) -> Self {
        Self {
            session_id: Some(session_id),
            ..Self::default()
        }
    }

    /// Cap the number of events returned.
    #[must_use]
    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Only the events at or before `seq`.
    #[must_use]
    pub fn through(mut self, seq: GlobalSeq) -> Self {
        self.through_global_seq = Some(seq);
        self
    }
}

/// Reading the ledger back.
///
/// Kept as a trait so that a later backend — Postgres, a remote event service —
/// can be substituted without the rest of the runtime noticing.
pub trait EventStore: std::fmt::Debug + Send + Sync {
    /// Read events matching `query`, in committed order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::EventDecode`] if a stored payload cannot be read
    /// forward into the current representation.
    fn read(&self, query: &EventQuery) -> StoreResult<Vec<EventEnvelope>>;

    /// Read one event by identity.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::EventDecode`] as above.
    fn read_one(&self, id: EventId) -> StoreResult<Option<EventEnvelope>>;

    /// The highest committed position, or `None` for an empty ledger.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if the query fails.
    fn head(&self) -> StoreResult<Option<GlobalSeq>>;

    /// `session_id`'s lineage: each ancestor up to the cut it was forked
    /// at, then the session itself.
    ///
    /// # Errors
    ///
    /// Returns the store's error, and [`StoreError::CorruptRow`] for a
    /// lineage that returns to a session it has passed.
    fn lineage(&self, session_id: SessionId) -> StoreResult<crate::lineage::Lineage>;

    /// `session_id`'s history after `after`, at most `limit` events, in
    /// committed order: its lineage read as a projection, every ancestor up
    /// to its cut and then the session's own events, none copied. For a session
    /// forked from nothing, its own events.
    ///
    /// # Errors
    ///
    /// As [`EventStore::lineage`] and [`EventStore::read`].
    fn read_history(
        &self,
        session_id: SessionId,
        after: Option<GlobalSeq>,
        limit: Option<u32>,
    ) -> StoreResult<Vec<EventEnvelope>> {
        self.lineage(session_id)?.read(self, after, limit)
    }
}

/// The SQLite-backed [`EventStore`].
///
/// # Known costs
///
/// Each read opens a fresh connection and fetches artifact references with one
/// query per event. Both are fine while a read is a handful of rows for a
/// diagnostic or a client attach, and both are the obvious things to fix when
/// starts measuring replay: a pooled reader and a single joined query. Recorded
/// here so neither is mistaken for an oversight.
///
/// Added a caller outside that envelope: the agent loop rebuilds its transcript
/// tail from the ledger on every iteration
/// (`oath_runtime::situation::transcript_tail`), so the cost is the whole
/// session's events per iteration and grows with the session. That is deliberate
/// — makes the transcript a projection, and reading it back is what lets a
/// restarted process reproduce it — but it is the read this note's "handful of
/// rows" no longer describes. Bounding it needs a tail-ordered query this API
/// cannot express today: `EventQuery::limit` orders by ascending `global_seq`,
/// so it returns the first N rather than the last.
#[derive(Debug, Clone)]
pub struct SqliteEventStore {
    db: Arc<Database>,
    upcasters: Arc<UpcasterRegistry>,
}

impl SqliteEventStore {
    /// Build a reader over `db`.
    #[must_use]
    pub fn new(db: Arc<Database>, upcasters: Arc<UpcasterRegistry>) -> Self {
        Self { db, upcasters }
    }

    /// Build a reader sharing a writer's database and upcasters.
    #[must_use]
    pub fn from_writer(writer: &EventWriter) -> Self {
        Self::new(
            Arc::clone(writer.database()),
            Arc::clone(writer.upcasters()),
        )
    }
}

const EVENT_COLUMNS: &str = "global_seq, id, stream_kind, stream_id, stream_seq, type, \
                             schema_version, occurred_at, recorded_at, principal_id, session_id, \
                             turn_id, task_id, agent_id, workspace_id, causation_id, \
                             correlation_id, payload, sensitivity";

impl EventStore for SqliteEventStore {
    fn read(&self, query: &EventQuery) -> StoreResult<Vec<EventEnvelope>> {
        let connection = self.db.reader()?;
        let mut sql = format!("SELECT {EVENT_COLUMNS} FROM events WHERE 1 = 1");
        let mut binds: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

        if let Some(after) = query.after_global_seq {
            sql.push_str(" AND global_seq > ?");
            binds.push(Box::new(u64_to_sql("events", "global_seq", after.get())?));
        }
        if let Some(through) = query.through_global_seq {
            sql.push_str(" AND global_seq <= ?");
            binds.push(Box::new(u64_to_sql("events", "global_seq", through.get())?));
        }
        if let Some(stream) = &query.stream {
            sql.push_str(" AND stream_kind = ? AND stream_id = ?");
            binds.push(Box::new(stream.kind().label().to_owned()));
            binds.push(Box::new(stream.id().as_str().to_owned()));
        }
        if let Some(session_id) = query.session_id {
            sql.push_str(" AND session_id = ?");
            binds.push(Box::new(session_id.to_string()));
        }
        if let Some(task_id) = query.task_id {
            sql.push_str(" AND task_id = ?");
            binds.push(Box::new(task_id.to_string()));
        }
        if let Some(event_type) = &query.event_type {
            sql.push_str(" AND type = ?");
            binds.push(Box::new(event_type.as_str().to_owned()));
        }
        if let Some(cause) = query.caused_by {
            sql.push_str(" AND causation_id = ?");
            binds.push(Box::new(cause.to_string()));
        }
        sql.push_str(" ORDER BY global_seq");
        if let Some(limit) = query.limit {
            sql.push_str(" LIMIT ?");
            binds.push(Box::new(i64::from(limit)));
        }

        let mut statement = connection.prepare(&sql)?;
        let params: Vec<&dyn rusqlite::ToSql> =
            binds.iter().map(std::convert::AsRef::as_ref).collect();
        let mut rows = statement.query(params.as_slice())?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(envelope_from_row(row, &self.upcasters, &connection)?);
        }
        Ok(out)
    }

    fn read_one(&self, id: EventId) -> StoreResult<Option<EventEnvelope>> {
        let connection = self.db.reader()?;
        let mut statement =
            connection.prepare(&format!("SELECT {EVENT_COLUMNS} FROM events WHERE id = ?1"))?;
        let mut rows = statement.query([id.to_string()])?;
        match rows.next()? {
            Some(row) => Ok(Some(envelope_from_row(row, &self.upcasters, &connection)?)),
            None => Ok(None),
        }
    }

    fn lineage(&self, session_id: SessionId) -> StoreResult<crate::lineage::Lineage> {
        crate::lineage::Lineage::resolve(&self.db.reader()?, session_id)
    }

    fn head(&self) -> StoreResult<Option<GlobalSeq>> {
        let connection = self.db.reader()?;
        let highest: Option<i64> = connection
            .query_row("SELECT MAX(global_seq) FROM events", [], |row| row.get(0))
            .optional()?
            .flatten();
        highest
            .map(|h| Ok(GlobalSeq::new(u64_from_sql("events", "global_seq", h)?)))
            .transpose()
    }
}

fn envelope_from_row(
    row: &rusqlite::Row<'_>,
    upcasters: &UpcasterRegistry,
    connection: &Connection,
) -> StoreResult<EventEnvelope> {
    const TABLE: &str = "events";

    let global_seq = GlobalSeq::new(u64_from_sql(TABLE, "global_seq", column::<i64>(row, 0)?)?);
    let stream_kind: StreamKind = enum_from_sql(TABLE, "stream_kind", &column::<String>(row, 2)?)?;
    let stream = StreamRef::from_parts(stream_kind, &column::<String>(row, 3)?)?;
    let event_type = EventType::new(column::<String>(row, 5)?)
        .map_err(|e| StoreError::corrupt(TABLE, "type", e))?;
    let schema_version = SchemaVersion::new(
        u32::try_from(column::<i64>(row, 6)?)
            .map_err(|e| StoreError::corrupt(TABLE, "schema_version", e))?,
    );
    let payload_raw: String = column(row, 17)?;
    let payload_json: serde_json::Value =
        serde_json::from_str(&payload_raw).map_err(|e| StoreError::corrupt(TABLE, "payload", e))?;
    let payload: DomainEvent = upcasters.decode(&event_type, schema_version, payload_json)?;
    let sensitivity: Sensitivity =
        enum_from_sql(TABLE, "sensitivity", &column::<String>(row, 18)?)?;

    Ok(EventEnvelope {
        id: id_from_sql::<EventId>(TABLE, "id", &column::<String>(row, 1)?)?,
        global_seq,
        stream,
        stream_seq: StreamSeq::new(u64_from_sql(TABLE, "stream_seq", column::<i64>(row, 4)?)?),
        event_type,
        schema_version,
        occurred_at: timestamp_from_sql(TABLE, "occurred_at", &column::<String>(row, 7)?)?,
        recorded_at: timestamp_from_sql(TABLE, "recorded_at", &column::<String>(row, 8)?)?,
        principal_id: opt_id_from_sql::<PrincipalId>(TABLE, "principal_id", opt_text(row, 9)?)?,
        session_id: opt_id_from_sql::<SessionId>(TABLE, "session_id", opt_text(row, 10)?)?,
        turn_id: opt_id_from_sql::<TurnId>(TABLE, "turn_id", opt_text(row, 11)?)?,
        task_id: opt_id_from_sql::<TaskId>(TABLE, "task_id", opt_text(row, 12)?)?,
        agent_id: opt_id_from_sql::<AgentId>(TABLE, "agent_id", opt_text(row, 13)?)?,
        workspace_id: opt_id_from_sql::<WorkspaceId>(TABLE, "workspace_id", opt_text(row, 14)?)?,
        causation_id: opt_id_from_sql::<EventId>(TABLE, "causation_id", opt_text(row, 15)?)?,
        correlation_id: opt_id_from_sql::<CorrelationId>(
            TABLE,
            "correlation_id",
            opt_text(row, 16)?,
        )?,
        payload,
        artifact_refs: read_artifact_refs(connection, global_seq)?,
        sensitivity,
    })
}

fn read_artifact_refs(
    connection: &Connection,
    global_seq: GlobalSeq,
) -> StoreResult<Vec<ArtifactRef>> {
    const TABLE: &str = "event_artifact_refs";
    let mut statement = connection.prepare(
        "SELECT artifact_id, role FROM event_artifact_refs
         WHERE event_global_seq = ?1 ORDER BY artifact_id, role",
    )?;
    let mut rows = statement.query([u64_to_sql(TABLE, "event_global_seq", global_seq.get())?])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(ArtifactRef {
            artifact_id: id_from_sql::<ArtifactId>(
                TABLE,
                "artifact_id",
                &column::<String>(row, 0)?,
            )?,
            role: enum_from_sql(TABLE, "role", &column::<String>(row, 1)?)?,
        });
    }
    Ok(out)
}
