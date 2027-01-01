//! The immutable causal event ledger's domain types.
//!
//! The architecture is **not** pure event sourcing. It pairs an immutable
//! ledger for causality and audit with materialized current-state tables. This
//! module owns the ledger half; the current-state half is a set of ordinary
//! domain records elsewhere in this crate, and the transactional pairing of the
//! two lives in `oath-store`.
//!
//! Core rule:
//!
//! > Events record what happened. Commands request what should happen.
//! > Current-state tables represent what is true now.

mod envelope;
mod memory;
mod payload;
mod stream;
mod transient;
mod upcast;

pub use envelope::{
    EventEnvelope, EventType, EventTypeParseError, GlobalSeq, NewEvent, NewEventBuilder,
    SchemaVersion, StreamSeq,
};
pub use payload::{AcceptedTool, IntegrationAccountChanged, IntegrationToolsAccepted};
pub use payload::{
    AgentAdmitted, AgentEnded, AgentMessageRead, AgentMessageSent, AgentResultRecorded,
    AgentStarted, ApprovalCancelled, ApprovalDenied, ApprovalExpired, ApprovalGranted,
    ApprovalRequested, AssistantMessageCompleted, AssistantProgressRecorded, BrowserEnded,
    BrowserLoaded, BrowserNavigated, BrowserStarted, BrowserTakenOver, BudgetAllocated,
    BudgetReleased, CapabilityApprovalRequired, CapabilityDenied, CapabilityGrantConsumed,
    CapabilityGrantIssued, CapabilityGrantRevoked, ChangeSetConflicted, ChangeSetCreated,
    ChangeSetPublishStarted, ChangeSetPublished, ChangeSetRejected, ChangeSetVerified, ContentRef,
    ContextCheckpointCreated, ContextCompilationStarted, ContextCompiled, ContextDemandPlanned,
    CutBy, DomainEvent, InferenceInvocationCompleted, InferenceInvocationStarted, InferenceNoted,
    InferenceOutputRejected, InferenceRefused, InferenceWaiting, KernelEnded, KernelRestored,
    KernelSnapshotCreated, KernelStarted, MAX_INLINE_CONTENT_BYTES, OperationAuthorized,
    OperationCompleted, OperationFailed, OperationStarted, PolicyRuleCreated, PolicyRuleRevoked,
    ProcessEnded, ProcessStarted, RouteSelected, SandboxDenied, SessionCreated, TaskCreated,
    TaskDeliverableProduced, TaskStateUpdated, ToolCallRequested, TurnCompleted, TurnMessageHeard,
    TurnMessageReceived, TurnMessageWithdrawn, TurnResumed, TurnStarted, TurnWaiting,
    UserMessageReceived, WorkingMemoryItemCreated, WorkingMemoryItemExpired, WorkspaceCreated,
    WorkspaceEnded, WorkspaceTrustGranted, WorkspaceTrustRevoked,
};
pub use payload::{ApprovalPresented, EditorAttachment, GivenFile, IntegrationPromptAnswer};
pub use payload::{ArtifactCollected, IntegrationSignInDeclined, IntegrationSignInRequested};
pub use payload::{
    CapabilityGrantExpired, CapabilityGrantHeld, CapabilityGrantInvalidated,
    CapabilityGrantReleased, DispatchedFile, OperationCancelled, OperationDispatched,
    OperationResolved, OperationUnknown, RecoveryCompleted, RecoveryCounts, RecoveryStarted,
    names_may_coincide,
};
pub use payload::{
    CoverChange, EgressDenied, EgressUsed, ProtectedPathAttempt, ProtectedPathFound,
    SandboxCoverChanged, SecretRevealRequested, SettingApplied, SettingBegun, SettingChecked,
    SettingDismissed, SettingFileWritten, SettingProposed, SettingStopped, SettingUndone,
};
pub use payload::{
    CredentialBindingRecorded, CredentialBindingRevoked, DeploymentHealthChanged, DisableCause,
    EditorServerForgotten, ExtensionDisabled, ExtensionEnabled, ExtensionInstalled,
    ExtensionPluginHealthChanged, ExtensionPluginStarted, ExtensionPluginStopped,
    InferenceCapabilityRecorded, InferenceCapabilityWithdrawn, InferenceDeploymentRecorded,
    InferenceDeploymentUnavailable, InferenceModelRecorded, InstallCause, IntegrationCardRecorded,
    IntegrationCatalogUpdated, RouteLeaseEnded, RouteLeaseStarted, SessionReasoningSet,
    SessionRoutePinned, SessionRouteUnpinned, SessionSpeedSet, SessionTitleSet, SkillActivated,
    SkillReferenceLoaded,
};
pub use payload::{
    EmbeddingSpaceCreated, MemoryConsolidationCompleted, MemoryConsolidationStarted, MemoryCreated,
    MemoryCurated, MemoryEvidenceAdded, MemoryExpired, MemoryForgotten, MemoryIndexRebuilt,
    MemoryProposalCreated, MemoryProposalRefused, MemoryRecalled, MemoryRelationAdded,
    MemoryRetentionChanged, MemoryRetracted, MemoryScopeQuestionAnswered,
    MemoryScopeQuestionRaised, MemoryScopeQuestionWithdrawn, MemorySuperseded, MemoryVerified,
    RecallChannel, RecallPath, SessionClosed,
};
pub use payload::{
    IntegrationSignedIn, IntegrationSignedOut, TaskTainted, WorkspaceInstructionAccepted,
    WorkspaceInstructionChanged,
};
pub use payload::{KernelDisplayProduced, KernelEnvironmentRecorded, KernelNamespaceDiscarded};
pub use payload::{
    PersonQuestionAnswered, PersonQuestionAsked, PersonQuestionWithdrawn, RuntimeCheckpointCreated,
    SessionArchived, SessionDeleted, SessionPaused, SessionResumed, SessionUnarchived,
};
pub use payload::{
    ProgramConversationOpened, ProgramMessageReceived, ProgramMessageSent,
    ProgramPersonMessageRead, ProgramPersonMessageSent, ProgramPlanEntry, ProgramPlanStatus,
    ProgramPlanned, ProgramQuestionSettled, ProgramReported, ProgramSaid, ProgramSoFar,
    ProgramStepBegan, ProgramStepEnded, ProgramTaskCreated, ProgramTaskEnded, ProgramTaskExtended,
    ProgramTaskPaused, ProgramTaskStarted,
};
pub use payload::{
    RemoteTaskCreated, RemoteTaskEnded, RemoteTaskMessageReceived, RemoteTaskMessageSent,
    RemoteTaskUpdated,
};
pub use payload::{
    RestorePointClosed, RestorePointTaken, RestorePointsExpired, RestoreRolledBack, RestoreStarted,
    WorkspaceRestored,
};
pub use payload::{StoreRestored, TaskContinuationHeld};
pub use stream::{StreamId, StreamKind, StreamRef};
pub use transient::{
    ModelTextDelta, ModelThinkingDelta, OperationOutput, Thinking, TransientEvent,
};
pub use upcast::{EventDecodeError, Upcaster, UpcasterRegistry};
