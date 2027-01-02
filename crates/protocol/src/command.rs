//! The command vocabulary and its typed shapes.
//!
//! The design lists the initial command families, and every variant below
//! reproduces that list, with one exception, noted on
//! [`Method::ConnectionHello`]. The whole list is declared here so the wire
//! names are settled once: renaming a method later is a breaking protocol
//! change, whereas adding an implementation behind an already-declared name is
//! not.
//!
//! Only the commands whose semantics the design settles get typed parameter and
//! result shapes. The rest answer
//! [`crate::error::ProtocolErrorCode::NotImplemented`] until they have one,
//! which is honest about what exists rather than shipping a guessed schema that
//! clients would then depend on.

use serde::{Deserialize, Serialize};

use oath_core::ids::{
    AgentId, ApprovalRequestId, ArtifactId, ContextCheckpointId, ContextManifestId, EventId,
    ExtensionId, GrantId, MemoryCurationId, MemoryId, MemoryProposalId, MemoryScopeQuestionId,
    OperationId, PersonQuestionId, PolicyRuleId, PrincipalId, SessionId, TaskId, TurnId,
    WorkspaceId, WorkspaceTrustId,
};

use oath_core::time::Timestamp;

use crate::cursor::EventCursor;
use crate::dto::{
    AgentCancelOutcome, AgentResultState, AgentResultSummary, AgentSummary, ApprovalAnswer,
    ArtifactSummary, BudgetSummary, ConsideredRule, ContextClass, ContextFidelity,
    ContextFragmentKind, ContextRole, ContextStanding, CurationDecision, EvidenceRelationKind,
    EvidenceStanding, ExclusionCoverage, MemoryCurator, MemoryCurrency, MemoryKind, MemoryLink,
    MemoryOutcome, MemoryScopeKind, MemoryVeracity, PolicyVerdictSummary, RecallChannelKind,
    RecallPathKind, ScopeAnswer, SessionSnapshot, SessionSummary, SpendSummary, TaskSummary,
};
use crate::dto::{ExtensionKind, ExtensionOrigin, ExtensionState, IntegrationLink, ToolEffect};
use crate::dto::{GrantSummary, StandingRuleSummary};
use crate::dto::{OperationResolution, OperationState, RoutePinSummary, RouteTarget, SessionState};
use crate::envelope::{Hello, HelloResult};

/// Every command name the protocol defines.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[non_exhaustive]
pub enum Method {
    /// Negotiate versions and capabilities. Always first on a connection.
    ///
    /// **Provisional name.** The design requires that "every connection
    /// negotiates protocol major, protocol minor, client capabilities, server
    /// capabilities", but names no method for it; list begins at
    /// `session.create`. `connection.hello` was chosen to match `family.verb`
    /// shape. Because a rename is a breaking protocol change, this should be
    /// settled by amending rather than left to drift.
    #[serde(rename = "connection.hello")]
    ConnectionHello,

    /// Create a session.
    #[serde(rename = "session.create")]
    SessionCreate,
    /// List sessions.
    #[serde(rename = "session.list")]
    SessionList,
    /// Attach to a session, receiving a snapshot and a replay position.
    #[serde(rename = "session.attach")]
    SessionAttach,
    /// Stop receiving a session's events without affecting the session.
    #[serde(rename = "session.detach")]
    SessionDetach,
    /// Send a user message and schedule a continuation.
    #[serde(rename = "session.prompt")]
    SessionPrompt,
    /// Say something to a session's turn as it works: the person's act.
    #[serde(rename = "session.say")]
    SessionSay,
    /// Stop new continuations without losing state.
    #[serde(rename = "session.pause")]
    SessionPause,
    /// Resume a paused session.
    #[serde(rename = "session.resume")]
    SessionResume,
    /// Cancel a session's in-flight work.
    #[serde(rename = "session.cancel")]
    SessionCancel,
    /// Branch a session from its latest checkpoint: a new session whose
    /// history is the parent's up to the cut and then its own.
    #[serde(rename = "session.fork")]
    SessionFork,
    /// Retain a session but stop scheduling it.
    #[serde(rename = "session.archive")]
    SessionArchive,
    /// Restore an archived session to the status it was archived.
    #[serde(rename = "session.unarchive")]
    SessionUnarchive,
    /// Delete a session and everything it held, leaving a tombstone: the
    /// person's act, irreversible. Without `confirm` it is a preview, which
    /// removes nothing.
    #[serde(rename = "session.delete")]
    SessionDelete,
    /// A session's history as undo sees it: its turns, its own and those it
    /// inherited, what each changed and whether undo still reaches it, its
    /// restores, and the session that continues it when a restore archived
    /// it. A read, of an identified connection's.
    #[serde(rename = "session.restore_points")]
    SessionRestorePoints,
    /// Undo a turn of a session, every turn since a chosen one, or an undo:
    /// without a plan's digest a preview that changes nothing, with one the
    /// restore of that plan, the folder put back and the conversation
    /// continued in a fork. The person's act on authority.
    #[serde(rename = "session.undo")]
    SessionUndo,
    /// Take a file the person gives with their next message: read as they read it, wherever
    /// it is, and told apart at once. Their act alone.
    #[serde(rename = "session.give_file")]
    SessionGiveFile,
    /// End a session `COMPLETED` and consolidate it.
    #[serde(rename = "session.close")]
    SessionClose,
    /// Pin a session's routing to a model or a provider: the person's act.
    #[serde(rename = "session.pin_route")]
    SessionPinRoute,
    /// Remove a session's pin: the person's act.
    #[serde(rename = "session.unpin_route")]
    SessionUnpinRoute,
    /// Set the reasoning level a session's turns prefer, or return it to
    /// the host's default: the person's act.
    #[serde(rename = "session.set_reasoning")]
    SessionSetReasoning,
    /// Set how fast a session's calls are served, or return them to each
    /// deployment's own speed.
    #[serde(rename = "session.set_speed")]
    SessionSetSpeed,
    /// Call a session something, or take back what its person called it: the
    /// person's act.
    #[serde(rename = "session.set_title")]
    SessionSetTitle,

    /// Answer a pending approval.
    #[serde(rename = "approval.resolve")]
    ApprovalResolve,

    /// Answer a question a session's root agent put to its person: the
    /// session's own principal's act, which grants nothing.
    #[serde(rename = "question.answer")]
    QuestionAnswer,
    /// Say that a person would rather not answer their agent's question.
    #[serde(rename = "question.decline")]
    QuestionDecline,

    /// Read a task's state.
    #[serde(rename = "task.inspect")]
    TaskInspect,
    /// Read an agent's state.
    #[serde(rename = "agent.inspect")]
    AgentInspect,
    /// Cancel one agent.
    #[serde(rename = "agent.cancel")]
    AgentCancel,

    /// Tell an agent program at work on a task something: the person's act.
    #[serde(rename = "program_task.tell")]
    ProgramTaskTell,
    /// Have a program's task go on, with whatever more it needs: the person's
    /// act.
    #[serde(rename = "program_task.resume")]
    ProgramTaskResume,
    /// End a program's task, what it changed so far kept: the person's act.
    #[serde(rename = "program_task.cancel")]
    ProgramTaskCancel,

    /// List the programs a session's agents keep running in the background, for its person.
    #[serde(rename = "process.list")]
    ProcessList,
    /// See what one prints, waiting a while for more of it.
    #[serde(rename = "process.look")]
    ProcessLook,
    /// Stop one, or send it a signal: the person's act.
    #[serde(rename = "process.act")]
    ProcessAct,
    /// Type to one: the person's act.
    #[serde(rename = "process.type")]
    ProcessType,

    /// List the browsers agents have at work, for a person who would watch one.
    #[serde(rename = "browser.list")]
    BrowserList,
    /// See a browser as it is, waiting a while for a new picture of it.
    #[serde(rename = "browser.look")]
    BrowserLook,
    /// Take a browser over by hand, its agent waiting: the person's act.
    #[serde(rename = "browser.take_over")]
    BrowserTakeOver,
    /// Give it back to its agent: the person's act.
    #[serde(rename = "browser.give_back")]
    BrowserGiveBack,
    /// Do something by hand in a browser taken over: the person's act.
    #[serde(rename = "browser.input")]
    BrowserInput,
    /// End a browser, its pages with it: the person's act.
    #[serde(rename = "browser.end")]
    BrowserEnd,

    /// Read a change set, its files and its verdicts.
    #[serde(rename = "changeset.inspect")]
    ChangesetInspect,
    /// Publish a reviewed change set: the person's act.
    #[serde(rename = "changeset.publish")]
    ChangesetPublish,
    /// Reject a change set not yet published: the person's act.
    #[serde(rename = "changeset.reject")]
    ChangesetReject,

    /// The host's extensions, and an integration's tools.
    #[serde(rename = "extension.list")]
    ExtensionList,
    /// Enable an extension at the digest it has: the person's act.
    #[serde(rename = "extension.enable")]
    ExtensionEnable,
    /// Disable an extension: the person's act.
    #[serde(rename = "extension.disable")]
    ExtensionDisable,
    /// Read a remote agent's card again and record it: the person's act, so
    /// they see the card before enabling it.
    #[serde(rename = "extension.fetch_card")]
    ExtensionFetchCard,

    /// Fetch an artifact's metadata and a bounded view of its content: one a
    /// session the connection has attached names, any other answered as one
    /// the host does not hold.
    #[serde(rename = "artifact.get")]
    ArtifactGet,
    /// Search within an artifact.
    #[serde(rename = "artifact.search")]
    ArtifactSearch,

    /// Explain what a model invocation was given.
    #[serde(rename = "context.inspect")]
    ContextInspect,
    /// Explain why a memory was recalled.
    #[serde(rename = "memory.inspect")]
    MemoryInspect,
    /// Remember something as the person's.
    #[serde(rename = "memory.remember")]
    MemoryRemember,
    /// Forget a memory, or a proposal that became none.
    #[serde(rename = "memory.forget")]
    MemoryForget,
    /// Pin a memory.
    #[serde(rename = "memory.pin")]
    MemoryPin,
    /// Correct a memory: a new one that supersedes it.
    #[serde(rename = "memory.correct")]
    MemoryCorrect,
    /// Answer a scope question.
    #[serde(rename = "memory.answer_scope")]
    MemoryAnswerScope,
    /// Consolidate a session left open.
    #[serde(rename = "memory.consolidate")]
    MemoryConsolidate,
    /// Read a trace.
    #[serde(rename = "trace.inspect")]
    TraceInspect,

    /// Read effective configuration with provenance.
    #[serde(rename = "config.inspect")]
    ConfigInspect,
    /// What the configuration files say that the host does not hold, and, at a
    /// person's yes to exactly these, take it up without a restart.
    #[serde(rename = "config.reload")]
    ConfigReload,
    /// The changes of their settings that a person's agents proposed, and, of
    /// one, what it or its undoing would do over their files as they are.
    #[serde(rename = "setting.proposals")]
    SettingProposals,
    /// A person's answer to one: applied, let go of, or undone.
    #[serde(rename = "setting.answer")]
    SettingAnswer,
    /// Ask each deployment an applied proposal is of something, to see that it
    /// answers.
    #[serde(rename = "setting.check")]
    SettingCheck,
    /// Explain why a policy decision came out the way it did.
    #[serde(rename = "policy.explain")]
    PolicyExplain,
    /// The person's standing rules, each with where it came from and
    /// whether it is withdrawn. A read, of an identified connection's, a person
    /// seeing their own.
    #[serde(rename = "policy.rules")]
    PolicyRules,
    /// Withdraw a standing rule, so the next identical call asks again: the
    /// person's act on authority, recorded by `policy.rule.revoked`.
    #[serde(rename = "policy.rule.revoke")]
    PolicyRuleRevoke,

    /// Trust a workspace's directory.
    #[serde(rename = "workspace.trust")]
    WorkspaceTrust,
    /// Withdraw trust in a workspace's directory.
    #[serde(rename = "workspace.untrust")]
    WorkspaceUntrust,
    /// Revoke a grant.
    #[serde(rename = "grant.revoke")]
    GrantRevoke,
    /// The live grants, each with where it came from: an answer, a file or
    /// the default set. A read, of an identified connection's.
    #[serde(rename = "grant.list")]
    GrantList,

    /// Settle an operation whose outcome is `UNKNOWN` as having happened or
    /// not: the person's act.
    #[serde(rename = "operation.resolve")]
    OperationResolve,

    /// Say that this client put a pending approval in front of its person,
    /// which records `approval.presented` and changes nothing about the
    /// question.
    #[serde(rename = "approval.present")]
    ApprovalPresent,

    /// Offer the MCP servers a person's editor configured for a session, in
    /// place of any it offered before.
    #[serde(rename = "session.offer_servers")]
    SessionOfferServers,

    /// The models the host has recorded and routes to, by the names a pin
    /// names them.
    #[serde(rename = "model.list")]
    ModelList,
    /// Say who is signed in to what answers this host's agents.
    #[serde(rename = "model.status")]
    ModelStatus,

    /// Restart a session's Python kernel, saving its namespace first, or
    /// setting it aside when the person asks for a clean one: the session's
    /// person's act.
    #[serde(rename = "kernel.restart")]
    KernelRestart,

    /// Start the person's sign-in to a remote MCP server for a call that
    /// waits on it, or join the one in flight: the host listens on
    /// `127.0.0.1` for the one callback and answers with the address the
    /// person opens and what consent shows; it opens nothing itself. The
    /// person's act.
    #[serde(rename = "integration.sign_in")]
    IntegrationSignIn,
    /// Decline to sign in to a remote MCP server: each call waiting on it
    /// fails definitely, and its turn goes on. The person's act.
    #[serde(rename = "integration.sign_in.decline")]
    IntegrationSignInDecline,
    /// Accept a project instruction file an agent of this host may have
    /// changed, at the digest of the content the person was shown, so it is
    /// followed again. One file, its path and digest both required: a digest
    /// that is not the content shown, or not the file's content now, is
    /// refused. The person's act on authority.
    #[serde(rename = "instructions.accept")]
    InstructionsAccept,
    /// Read one of a folder's instruction files as the host read it, before
    /// a person accepts it: its content as read, the characters it holds no
    /// person can see, and the content last accepted, to show the difference. A
    /// read, of an identified connection's.
    #[serde(rename = "instructions.show")]
    InstructionsShow,
    /// Read one of the person's approvals whole: the question as the
    /// snapshot shows it, and everything its call sends, which a question
    /// bounds. A read.
    #[serde(rename = "approval.inspect")]
    ApprovalInspect,
    /// Accept an MCP integration's held-back tools, changed or listed since
    /// a person accepted its tools, at the digest the person was shown: one
    /// tool's definition's, or the digest of every one held back. Refused when
    /// what was shown changed since. The person's act on authority.
    #[serde(rename = "integration.tools.accept")]
    IntegrationToolsAccept,

    /// Stop the daemon: its running root turns interrupted at their next
    /// safe boundary, never cancelled, its kernels saved, no sandbox left;
    /// answered once the wind-down has begun. An act on the host by the local
    /// user, sent only by an identified connection whose peer is the daemon's
    /// own user.
    #[serde(rename = "daemon.stop")]
    DaemonStop,
}

impl Method {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConnectionHello => "connection.hello",
            Self::SessionCreate => "session.create",
            Self::SessionList => "session.list",
            Self::SessionAttach => "session.attach",
            Self::SessionDetach => "session.detach",
            Self::SessionPrompt => "session.prompt",
            Self::SessionSay => "session.say",
            Self::SessionPause => "session.pause",
            Self::SessionResume => "session.resume",
            Self::SessionCancel => "session.cancel",
            Self::SessionFork => "session.fork",
            Self::SessionArchive => "session.archive",
            Self::SessionUnarchive => "session.unarchive",
            Self::SessionDelete => "session.delete",
            Self::SessionRestorePoints => "session.restore_points",
            Self::SessionUndo => "session.undo",
            Self::SessionGiveFile => "session.give_file",
            Self::SessionClose => "session.close",
            Self::SessionPinRoute => "session.pin_route",
            Self::SessionUnpinRoute => "session.unpin_route",
            Self::SessionSetReasoning => "session.set_reasoning",
            Self::SessionSetSpeed => "session.set_speed",
            Self::SessionSetTitle => "session.set_title",
            Self::ApprovalResolve => "approval.resolve",
            Self::QuestionAnswer => "question.answer",
            Self::QuestionDecline => "question.decline",
            Self::TaskInspect => "task.inspect",
            Self::AgentInspect => "agent.inspect",
            Self::AgentCancel => "agent.cancel",
            Self::ProgramTaskTell => "program_task.tell",
            Self::ProgramTaskResume => "program_task.resume",
            Self::ProgramTaskCancel => "program_task.cancel",
            Self::ProcessList => "process.list",
            Self::ProcessLook => "process.look",
            Self::ProcessAct => "process.act",
            Self::ProcessType => "process.type",
            Self::BrowserList => "browser.list",
            Self::BrowserLook => "browser.look",
            Self::BrowserTakeOver => "browser.take_over",
            Self::BrowserGiveBack => "browser.give_back",
            Self::BrowserInput => "browser.input",
            Self::BrowserEnd => "browser.end",
            Self::ChangesetInspect => "changeset.inspect",
            Self::ChangesetPublish => "changeset.publish",
            Self::ChangesetReject => "changeset.reject",
            Self::ExtensionList => "extension.list",
            Self::ExtensionEnable => "extension.enable",
            Self::ExtensionDisable => "extension.disable",
            Self::ExtensionFetchCard => "extension.fetch_card",
            Self::ArtifactGet => "artifact.get",
            Self::ArtifactSearch => "artifact.search",
            Self::ContextInspect => "context.inspect",
            Self::MemoryInspect => "memory.inspect",
            Self::MemoryRemember => "memory.remember",
            Self::MemoryForget => "memory.forget",
            Self::MemoryPin => "memory.pin",
            Self::MemoryCorrect => "memory.correct",
            Self::MemoryAnswerScope => "memory.answer_scope",
            Self::MemoryConsolidate => "memory.consolidate",
            Self::TraceInspect => "trace.inspect",
            Self::ConfigInspect => "config.inspect",
            Self::ConfigReload => "config.reload",
            Self::SettingProposals => "setting.proposals",
            Self::SettingAnswer => "setting.answer",
            Self::SettingCheck => "setting.check",
            Self::PolicyExplain => "policy.explain",
            Self::PolicyRules => "policy.rules",
            Self::PolicyRuleRevoke => "policy.rule.revoke",
            Self::WorkspaceTrust => "workspace.trust",
            Self::WorkspaceUntrust => "workspace.untrust",
            Self::GrantRevoke => "grant.revoke",
            Self::GrantList => "grant.list",
            Self::OperationResolve => "operation.resolve",
            Self::ApprovalPresent => "approval.present",
            Self::SessionOfferServers => "session.offer_servers",
            Self::ModelList => "model.list",
            Self::ModelStatus => "model.status",
            Self::KernelRestart => "kernel.restart",
            Self::IntegrationSignIn => "integration.sign_in",
            Self::IntegrationSignInDecline => "integration.sign_in.decline",
            Self::InstructionsAccept => "instructions.accept",
            Self::InstructionsShow => "instructions.show",
            Self::ApprovalInspect => "approval.inspect",
            Self::IntegrationToolsAccept => "integration.tools.accept",
            Self::DaemonStop => "daemon.stop",
        }
    }

    /// Every declared method.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::ConnectionHello,
            Self::SessionCreate,
            Self::SessionList,
            Self::SessionAttach,
            Self::SessionDetach,
            Self::SessionPrompt,
            Self::SessionSay,
            Self::SessionPause,
            Self::SessionResume,
            Self::SessionCancel,
            Self::SessionFork,
            Self::SessionArchive,
            Self::SessionUnarchive,
            Self::SessionDelete,
            Self::SessionRestorePoints,
            Self::SessionUndo,
            Self::SessionGiveFile,
            Self::SessionClose,
            Self::SessionPinRoute,
            Self::SessionUnpinRoute,
            Self::SessionSetReasoning,
            Self::SessionSetSpeed,
            Self::SessionSetTitle,
            Self::ApprovalResolve,
            Self::QuestionAnswer,
            Self::QuestionDecline,
            Self::TaskInspect,
            Self::AgentInspect,
            Self::AgentCancel,
            Self::ProgramTaskTell,
            Self::ProgramTaskResume,
            Self::ProgramTaskCancel,
            Self::ProcessList,
            Self::ProcessLook,
            Self::ProcessAct,
            Self::ProcessType,
            Self::BrowserList,
            Self::BrowserLook,
            Self::BrowserTakeOver,
            Self::BrowserGiveBack,
            Self::BrowserInput,
            Self::BrowserEnd,
            Self::ChangesetInspect,
            Self::ChangesetPublish,
            Self::ChangesetReject,
            Self::ExtensionList,
            Self::ExtensionEnable,
            Self::ExtensionDisable,
            Self::ExtensionFetchCard,
            Self::ArtifactGet,
            Self::ArtifactSearch,
            Self::ContextInspect,
            Self::MemoryInspect,
            Self::MemoryRemember,
            Self::MemoryForget,
            Self::MemoryPin,
            Self::MemoryCorrect,
            Self::MemoryAnswerScope,
            Self::MemoryConsolidate,
            Self::TraceInspect,
            Self::ConfigInspect,
            Self::ConfigReload,
            Self::SettingProposals,
            Self::SettingAnswer,
            Self::SettingCheck,
            Self::PolicyExplain,
            Self::PolicyRules,
            Self::PolicyRuleRevoke,
            Self::WorkspaceTrust,
            Self::WorkspaceUntrust,
            Self::GrantRevoke,
            Self::GrantList,
            Self::OperationResolve,
            Self::ApprovalPresent,
            Self::SessionOfferServers,
            Self::ModelList,
            Self::ModelStatus,
            Self::KernelRestart,
            Self::IntegrationSignIn,
            Self::IntegrationSignInDecline,
            Self::InstructionsAccept,
            Self::InstructionsShow,
            Self::ApprovalInspect,
            Self::IntegrationToolsAccept,
            Self::DaemonStop,
        ]
    }

    /// Whether this build has a typed shape for the method.
    ///
    /// A declared-but-unshaped method is answered with
    /// [`crate::error::ProtocolErrorCode::NotImplemented`]. Declaring the name
    /// now and the shape later is safe; the reverse is not.
    #[must_use]
    pub const fn has_typed_shape(self) -> bool {
        matches!(
            self,
            Self::ConnectionHello
                | Self::SessionCreate
                | Self::SessionList
                | Self::SessionAttach
                | Self::SessionDetach
                | Self::SessionPrompt
                | Self::SessionSay
                | Self::SessionCancel
                | Self::SessionResume
                | Self::SessionPause
                | Self::SessionArchive
                | Self::SessionUnarchive
                | Self::SessionFork
                | Self::SessionDelete
                | Self::SessionRestorePoints
                | Self::SessionUndo
                | Self::SessionGiveFile
                | Self::TaskInspect
                | Self::AgentInspect
                | Self::AgentCancel
                | Self::ProgramTaskTell
                | Self::ProgramTaskResume
                | Self::ProgramTaskCancel
                | Self::ProcessList
                | Self::ProcessLook
                | Self::ProcessAct
                | Self::ProcessType
                | Self::BrowserList
                | Self::BrowserLook
                | Self::BrowserTakeOver
                | Self::BrowserGiveBack
                | Self::BrowserInput
                | Self::BrowserEnd
                | Self::ChangesetInspect
                | Self::ChangesetPublish
                | Self::ChangesetReject
                | Self::ArtifactGet
                | Self::ApprovalResolve
                | Self::QuestionAnswer
                | Self::QuestionDecline
                | Self::PolicyExplain
                | Self::WorkspaceTrust
                | Self::WorkspaceUntrust
                | Self::GrantRevoke
                | Self::OperationResolve
                | Self::ApprovalPresent
                | Self::SessionOfferServers
                | Self::ModelList
                | Self::ModelStatus
                | Self::ConfigInspect
                | Self::ConfigReload
                | Self::SettingProposals
                | Self::SettingAnswer
                | Self::SettingCheck
                | Self::SessionClose
                | Self::SessionPinRoute
                | Self::SessionUnpinRoute
                | Self::SessionSetReasoning
                | Self::SessionSetSpeed
                | Self::SessionSetTitle
                | Self::MemoryRemember
                | Self::MemoryForget
                | Self::MemoryPin
                | Self::MemoryCorrect
                | Self::MemoryAnswerScope
                | Self::MemoryConsolidate
                | Self::ContextInspect
                | Self::MemoryInspect
                | Self::ExtensionList
                | Self::ExtensionEnable
                | Self::ExtensionDisable
                | Self::ExtensionFetchCard
                | Self::KernelRestart
                | Self::IntegrationSignIn
                | Self::IntegrationSignInDecline
                | Self::InstructionsAccept
                | Self::InstructionsShow
                | Self::ApprovalInspect
                | Self::IntegrationToolsAccept
                | Self::DaemonStop
                | Self::PolicyRules
                | Self::PolicyRuleRevoke
                | Self::GrantList
        )
    }
}

/// Parameters for [`Method::SessionCreate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionCreateParams {
    /// Whose authority the session exercises.
    ///
    /// Optional because a client connecting over a local socket has no
    /// principal id before it has one, makes local identity an OS question
    /// rather than something a client asserts. Omitting it asks the host to
    /// mint one; naming one asks for a principal that must already exist. A
    /// named principal is never created on demand: a caller able to name a
    /// principal into existence could pick the subject its work runs under,
    /// which is authority arriving from a request rather than from a grant.
    pub principal_id: Option<PrincipalId>,
    /// What the session is for.
    pub objective: String,
    /// The folder the session works in, an absolute path; the host's own
    /// when absent. Naming one is an act of the connection's identified
    /// principal, since the session's agent is granted its files; a folder that
    /// holds the host's data or configuration is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
}

/// Result of [`Method::SessionCreate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionCreateResult {
    /// The new session.
    pub session: SessionSummary,
    /// Its root task.
    pub root_task: TaskSummary,
}

/// Parameters for [`Method::SessionList`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionListParams {
    /// Restrict to one principal's sessions.
    pub principal_id: Option<PrincipalId>,
    /// At most this many, newest first.
    pub limit: Option<u32>,
    /// Restrict to the sessions working in this folder, an absolute path. A
    /// folder no session has worked in lists none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    /// Only the sessions that can still take a turn, chosen before the limit
    /// applies, as an editor lists them. Absent or false: every session, ended
    /// ones included.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub open: bool,
    /// Archived sessions as well. Absent or false: a person's listing hides
    /// them. Never with `open`, since an archived session takes no turn.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub archived: bool,
    /// Go on after an earlier answer: its `next_cursor`, as it came, with the
    /// same filters. One this host did not give is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// Result of [`Method::SessionList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionListResult {
    /// The sessions.
    pub sessions: Vec<SessionSummary>,
    /// Where the next of them are, for `cursor`; absent where these were the
    /// last. A word of the host's own, which a client reads nothing in and
    /// does not keep.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Parameters for [`Method::SessionAttach`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionAttachParams {
    /// Which session.
    pub session_id: SessionId,
    /// Where the client left off, if it has been here before.
    pub cursor: Option<EventCursor>,
}

/// Result of [`Method::SessionAttach`].
///
/// A snapshot is always present, with replay layered on top where the client's
/// cursor allows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionAttachResult {
    /// The coherent snapshot to start from.
    pub snapshot: SessionSnapshot,
    /// Whether the server could satisfy the client's cursor.
    ///
    /// When `false`, the client discards its local view and starts from the
    /// snapshot; the server to say so rather than leave a gap.
    pub replay_available: bool,
}

/// Parameters for [`Method::SessionDetach`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionDetachParams {
    /// Which session.
    pub session_id: SessionId,
}

/// Parameters for [`Method::SessionPrompt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionPromptParams {
    /// Which session.
    pub session_id: SessionId,
    /// What the user said.
    pub text: String,
    /// What the person's editor attached, each stored and named by the
    /// message's event.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<PromptAttachment>,
    /// The MCP prompt the person invokes with it, their words in `text`
    /// being none or a few of their own: the person's act, refused for a
    /// connection that is not the session's person. The host gets the prompt
    /// before it records the message, and a refused one records nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration_prompt: Option<IntegrationPromptRequest>,
    /// Whether a person watches the turn it starts: the full-screen client, the
    /// line shell and the editor adapter say `INTERACTIVE`, `oath session
    /// prompt` `UNATTENDED`. Absent, the turn is unattended. Not read for a
    /// prompt that answers a waiting question, which starts no turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<crate::dto::TurnIntent>,
}

/// Parameters for [`Method::SessionSay`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionSayParams {
    /// Which session.
    pub session_id: SessionId,
    /// What the person says.
    pub text: String,
    /// What their editor attached, as on [`SessionPromptParams`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<PromptAttachment>,
    /// The MCP prompt they invoke with it, as on [`SessionPromptParams`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration_prompt: Option<IntegrationPromptRequest>,
    /// Whether the turn is to hear it at once: the answer it is writing ends
    /// where it is, and so does what it is running. Omitted, it hears it once
    /// the answer it is making is carried out, and a command that runs on is
    /// let go on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub now: bool,
}

/// An MCP prompt a person invokes: the integration by its configured name, the
/// prompt by its server's name for it, and the arguments the person gave, each a
/// string, at most sixteen of 4,000 characters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct IntegrationPromptRequest {
    /// The integration's configured name.
    pub integration: String,
    /// The prompt.
    pub prompt: String,
    /// Each argument's value, by its name.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub arguments: std::collections::BTreeMap<String, String>,
}

/// A file's contents as a person's editor showed them, attached to a prompt.
///
/// Only a `file:` URI inside the session's folder is taken, checked as a read
/// under the session's agent's grants and screened for credentials; anything
/// else refuses the prompt, and nothing of it is recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PromptAttachment {
    /// The URI the editor gave it, an absolute `file:` URI.
    pub uri: String,
    /// Its media type, as the editor gave it; `text/plain` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    /// Its contents, as the editor showed them, perhaps unsaved.
    pub text: String,
}

/// Parameters for [`Method::SessionGiveFile`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionGiveFileParams {
    /// Which session. Absent before there is one, its person's first message not sent yet:
    /// the file is looked at, so what it is and what it needs are said at once, and held for
    /// nobody.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Where the file is, an absolute path on the host's computer.
    pub path: String,
    /// What it is called, where that is not its file's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The password it opens with, kept nowhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Whether to take it though it looks like it holds a secret: only after the person,
    /// told why, says so.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub anyway: bool,
}

/// Written by hand: a password is in no log.
impl std::fmt::Debug for SessionGiveFileParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionGiveFileParams")
            .field("session_id", &self.session_id)
            .field("path", &self.path)
            .field("name", &self.name)
            .field("locked", &self.password.is_some())
            .field("anyway", &self.anyway)
            .finish()
    }
}

/// Result of [`Method::SessionGiveFile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "status")]
pub enum SessionGiveFileResult {
    /// It is held for the person's next message, which names it by `uri` among its
    /// attachments, with no text.
    Held {
        /// What names it.
        uri: String,
        /// What it is called.
        name: String,
        /// What it is, in a few words.
        described: String,
        /// Its size, in bytes.
        bytes: u64,
    },
    /// It may be given to the session once there is one.
    Seen {
        /// What it is called.
        name: String,
        /// What it is, in a few words.
        described: String,
        /// Its size, in bytes.
        bytes: u64,
    },
    /// It has a password: asked again with one, or with another.
    Locked,
    /// It looks like it holds a secret: taken only where the person says so.
    Secret {
        /// Why, in a few words.
        why: String,
    },
}

/// Result of [`Method::SessionPrompt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionPromptResult {
    /// The position at which the message was recorded, so a client can
    /// correlate its own submission with the event stream.
    pub cursor: EventCursor,
}

/// Result of [`Method::SessionSay`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionSayResult {
    /// Who has it. Where that is nobody, nothing was recorded, and it is
    /// [`Method::SessionPrompt`] that says it.
    pub said_to: crate::dto::SaidTo,
    /// Where it was recorded as said to the turn, where it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<EventCursor>,
}

/// Parameters for [`Method::SessionCancel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionCancelParams {
    /// Which session.
    pub session_id: SessionId,
    /// Why, for the audit record.
    pub reason: Option<String>,
    /// The turn meant, where the client knows it: one that has ended meanwhile is left
    /// so, and no turn begun since is stopped for it. Absent, whatever works. Additive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<TurnId>,
    /// What was said to a turn and is taken back, by the cursor [`Method::SessionSay`] answered with:
    /// its model is not given it where it was not yet, and no turn answers it; one begun to answer
    /// it alone is stopped, and what was said beside it is answered as it would be. Nothing else is
    /// stopped. Additive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<EventCursor>,
}

/// Parameters for [`Method::SessionResume`].
///
/// Resumes the session's turn that waited for approvals, once none of them is
/// still pending. Refused, naming them, while any is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionResumeParams {
    /// Which session.
    pub session_id: SessionId,
    /// Whether a person watches a turn it starts, continuing a task its
    /// host's death interrupted, as on [`SessionPromptParams`]; absent,
    /// unattended. Not read for a turn that waited, which keeps its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<crate::dto::TurnIntent>,
}

/// Parameters for [`Method::SessionPause`].
///
/// The person's act: an active session of theirs starts no model call from then
/// on. What is in flight finishes, a turn then waits on the pause, and its
/// processes and kernel keep running. `session.resume` continues it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionPauseParams {
    /// Which session.
    pub session_id: SessionId,
}

/// Result of [`Method::SessionPause`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionPauseResult {
    /// The session's status afterwards, `PAUSED`.
    pub status: SessionState,
}

/// Parameters for [`Method::SessionArchive`].
///
/// The person's act: refused while a turn of the session runs or waits, as
/// `session.close` is. What the session holds ends as a close ends it, and a
/// person's `session.list` hides it unless asked; it stays inspectable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionArchiveParams {
    /// Which session.
    pub session_id: SessionId,
}

/// Result of [`Method::SessionArchive`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionArchiveResult {
    /// The status it was archived from, which `session.unarchive` restores.
    pub archived_from: SessionState,
    /// The episode its consolidation made, for a session archived without
    /// being closed, if it made one.
    pub episode_id: Option<MemoryId>,
}

/// Parameters for [`Method::SessionUnarchive`].
///
/// The person's act: the session returns to the status it was archived
/// from, and nothing the archive ended is restarted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionUnarchiveParams {
    /// Which session.
    pub session_id: SessionId,
}

/// Result of [`Method::SessionUnarchive`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionUnarchiveResult {
    /// The status restored.
    pub status: SessionState,
}

/// Parameters for [`Method::SessionFork`].
///
/// The person's act: forks the session from its latest runtime checkpoint.
/// Refused for a session with no checkpoint or with a turn running or waiting.
/// The fork is a new session with a new root agent and a task copied from the
/// parent's at the cut, its grants made anew from the host's configuration and
/// none of the parent's approvals carried, the person's pin copied, in the same
/// folder as it is now. Its history, as an attach replays it, is the parent's
/// up to the cut and then its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionForkParams {
    /// The session to fork.
    pub session_id: SessionId,
}

/// Result of [`Method::SessionFork`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionForkResult {
    /// The new session, naming the one it was forked from and the cut.
    pub session: SessionSummary,
    /// Its root task, copied from the parent's.
    pub root_task: TaskSummary,
    /// The parent's root task it was copied from.
    pub forked_from_task_id: TaskId,
    /// The cut: the position of the parent's last event the fork's history
    /// holds.
    pub fork_cursor: EventCursor,
}

/// Parameters for [`Method::SessionRestorePoints`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionRestorePointsParams {
    /// Which session.
    pub session_id: SessionId,
}

/// Parameters for [`Method::SessionUndo`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionUndoParams {
    /// Which session.
    pub session_id: SessionId,
    /// What to undo.
    pub target: crate::dto::UndoTarget,
    /// Paths changed since the turn left them, to be put back all the same.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overwrite: Vec<String>,
    /// Paths someone other than the session's agent changed, or protected
    /// ones, to be put back all the same.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Paths to be left as they are, whatever the plan would do.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leave: Vec<String>,
    /// Whether the plan carries the difference of the text files it writes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub diff: bool,
    /// The digest of the plan to make; absent for a preview, which changes
    /// nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
}

/// Result of [`Method::SessionUndo`]: a preview's plan, or the restore made
/// at its digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionUndoResult {
    /// What a restore would do, leave and ask.
    Plan(Box<crate::dto::RestorePlan>),
    /// The restore made, and the session the conversation continues in.
    Restored(crate::dto::RestoreOutcome),
}

/// Parameters for [`Method::SessionDelete`].
///
/// The person's act, irreversible: deletes the session's events, records,
/// kernel saves, checkpoints, working memory and evaluation copies; an
/// artifact only it references is removed, and a memory it was all the
/// evidence of is forgotten, its identity kept, while any other memory loses
/// its evidence. What is left is a tombstone naming the session, who deleted it
/// and when. Its folder and any change it published are never touched. Refused
/// while a turn of it runs or waits, a process of it runs, an effect of it is
/// in flight, or a session forked from it exists. Without `confirm`, nothing is
/// removed and the result says what would be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionDeleteParams {
    /// Which session.
    pub session_id: SessionId,
    /// Delete it: absent or `false` asks only what deleting it would remove,
    /// so a request must say it means it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub confirm: bool,
}

/// Result of [`Method::SessionDelete`]: what was removed and kept, and why,
/// and nothing the session held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionDeleteResult {
    /// The session.
    pub session_id: SessionId,
    /// Whether it was deleted: `false` when the request did not confirm, and
    /// nothing was removed.
    pub deleted: bool,
    /// What was removed, or would be, by kind.
    pub removed: DeletionRemoved,
    /// What was kept, and why.
    pub kept: DeletionKept,
    /// What left the host and cannot be recalled by it.
    pub beyond_recall: DeletionBeyondRecall,
    /// What the evaluation store removed, or would; absent when the host
    /// keeps none, or it is left for the host's next start.
    pub evaluation: Option<DeletionEvaluation>,
}

/// What a deletion removed, counted by kind.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
pub struct DeletionRemoved {
    /// Events of its history.
    pub events: u64,
    /// Turns.
    pub turns: u64,
    /// Tasks, with their states, constraints and taints.
    pub tasks: u64,
    /// Agents, the root and its children.
    pub agents: u64,
    /// Operations its agents journaled.
    pub operations: u64,
    /// Processes its agents started.
    pub processes: u64,
    /// Approvals asked of its person.
    pub approvals: u64,
    /// Capability grants its agents held.
    pub grants: u64,
    /// Budgets of the session, its tasks and agents.
    pub budgets: u64,
    /// Its children's workspace views.
    pub workspace_views: u64,
    /// Change sets of those views; a change published stays where it was published.
    pub change_sets: u64,
    /// Messages between its agents.
    pub messages: u64,
    /// Results its children and remote agents returned.
    pub agent_results: u64,
    /// Route leases.
    pub route_leases: u64,
    /// Model calls, with their context and routes.
    pub model_calls: u64,
    /// Context checkpoints.
    pub context_checkpoints: u64,
    /// Runtime checkpoints.
    pub runtime_checkpoints: u64,
    /// Python kernels.
    pub kernels: u64,
    /// Kernel saves.
    pub kernel_saves: u64,
    /// Working-memory notes.
    pub working_memory: u64,
    /// Questions its root put to its person.
    pub person_questions: u64,
    /// Changes of its person's settings that its agent proposed. Additive: absent from an older
    /// host.
    #[serde(default)]
    pub setting_proposals: u64,
    /// Memory proposals drawn from it.
    pub memory_proposals: u64,
    /// Memories forgotten, their identities kept, since it was all their evidence.
    pub memories_forgotten: u64,
    /// Evidence it gave memories that other evidence keeps.
    pub memory_evidence: u64,
    /// Tasks it sent remote agents.
    pub remote_tasks: u64,
    /// Tasks it gave program agents. Additive: absent from an older host.
    #[serde(default)]
    pub program_tasks: u64,
    /// Extensions recorded for it alone, with their tools, resources and
    /// prompts.
    pub extensions: u64,
    /// Policy rules scoped to it or one of its tasks.
    pub policy_rules: u64,
    /// Artifacts nothing surviving references, content included.
    pub artifacts: u64,
}

impl From<oath_core::session::DeletedRecords> for DeletionRemoved {
    fn from(r: oath_core::session::DeletedRecords) -> Self {
        Self {
            events: r.events,
            turns: r.turns,
            tasks: r.tasks,
            agents: r.agents,
            operations: r.operations,
            processes: r.processes,
            approvals: r.approvals,
            grants: r.grants,
            budgets: r.budgets,
            workspace_views: r.workspace_views,
            change_sets: r.change_sets,
            messages: r.messages,
            agent_results: r.agent_results,
            route_leases: r.route_leases,
            model_calls: r.model_calls,
            context_checkpoints: r.context_checkpoints,
            runtime_checkpoints: r.runtime_checkpoints,
            kernels: r.kernels,
            kernel_saves: r.kernel_saves,
            working_memory: r.working_memory,
            person_questions: r.person_questions,
            setting_proposals: r.setting_proposals,
            memory_proposals: r.memory_proposals,
            memories_forgotten: r.memories_forgotten,
            memory_evidence: r.memory_evidence,
            remote_tasks: r.remote_tasks,
            program_tasks: r.program_tasks,
            extensions: r.extensions,
            policy_rules: r.policy_rules,
            artifacts: r.artifacts,
        }
    }
}

/// What a deletion kept, and why.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
pub struct DeletionKept {
    /// Artifacts surviving history also references, kept with their content.
    pub artifacts_still_referenced: u64,
    /// Memories that keep other evidence, having lost the session's.
    pub memories_with_other_evidence: u64,
    /// Standing policy rules the person made by answering one of its
    /// approvals, kept as the person's policy.
    pub policy_rules_from_its_approvals: u64,
}

impl From<oath_core::session::KeptRecords> for DeletionKept {
    fn from(k: oath_core::session::KeptRecords) -> Self {
        Self {
            artifacts_still_referenced: k.artifacts_still_referenced,
            memories_with_other_evidence: k.memories_with_other_evidence,
            policy_rules_from_its_approvals: k.policy_rules_from_its_approvals,
        }
    }
}

/// What left the host, which it cannot recall.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
pub struct DeletionBeyondRecall {
    /// Tasks it sent remote agents, which keep their own copy.
    pub remote_tasks_sent: u64,
    /// Tasks it gave program agents that started, whose vendors keep what
    /// they were sent. Additive: absent from an older host.
    #[serde(default)]
    pub program_tasks_started: u64,
    /// Telemetry deliveries whose destinations keep what was exported.
    pub telemetry_deliveries: u64,
}

impl From<oath_core::session::BeyondRecall> for DeletionBeyondRecall {
    fn from(b: oath_core::session::BeyondRecall) -> Self {
        Self {
            remote_tasks_sent: b.remote_tasks_sent,
            program_tasks_started: b.program_tasks_started,
            telemetry_deliveries: b.telemetry_deliveries,
        }
    }
}

/// What the evaluation store removed of the session.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
pub struct DeletionEvaluation {
    /// Mining findings removed.
    pub findings: u64,
    /// Drafts made from its findings alone, removed.
    pub drafts_removed: u64,
    /// Drafts whose other findings remain, kept without its.
    pub drafts_kept: u64,
    /// Cases the person accepted from a removed draft, kept.
    pub cases_kept: u64,
    /// Mining labs that read its findings, removed.
    pub labs_removed: u64,
}

impl From<oath_core::mining::EvaluationForgotten> for DeletionEvaluation {
    fn from(e: oath_core::mining::EvaluationForgotten) -> Self {
        Self {
            findings: e.findings,
            drafts_removed: e.drafts_removed,
            drafts_kept: e.drafts_kept,
            cases_kept: e.cases_kept,
            labs_removed: e.labs_removed,
        }
    }
}

/// Parameters for [`Method::TaskInspect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TaskInspectParams {
    /// Which task.
    pub task_id: TaskId,
}

/// Result of [`Method::TaskInspect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TaskInspectResult {
    /// The task.
    pub task: TaskSummary,
    /// Its children.
    pub children: Vec<TaskSummary>,
    /// The agent working it, if any.
    pub assigned_agent_id: Option<AgentId>,
}

/// Parameters for [`Method::AgentInspect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentInspectParams {
    /// The session the agent works in.
    pub session_id: SessionId,
    /// Which agent.
    pub agent_id: AgentId,
}

/// Result of [`Method::AgentInspect`]: the agent's instance and lineage, its
/// task's contract and state, its budget and spend, and its result once it
/// has one. Its working memory is never part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentInspectResult {
    /// The agent.
    pub agent: AgentSummary,
    /// The profile it was made from, by name and version.
    pub profile: String,
    /// Its task: the contract and its state.
    pub task: TaskSummary,
    /// What the task must deliver, when it says.
    pub deliverable: Option<String>,
    /// What counts as done.
    pub success_criteria: Vec<String>,
    /// The terms it is bound by: inherited and initial constraints.
    pub constraints: Vec<String>,
    /// The workspace paths its contract offered it.
    pub files_offered: Vec<String>,
    /// The declarative skills its delegation handed it, by name, active in
    /// it from its first call. Absent when none, as for every root.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skills_handed: Vec<String>,
    /// The MCP tools and executable skill exports its delegation handed it,
    /// by local name, offered to it as if selected. Absent when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools_handed: Vec<String>,
    /// Whether it must return a structured result.
    pub structured_result: bool,
    /// Its execution state: what it is doing, has done, is blocked on, and
    /// has left open.
    pub current: Vec<String>,
    /// What it has finished.
    pub completed: Vec<String>,
    /// What stops it.
    pub blocked: Vec<String>,
    /// What it has left open.
    pub unresolved: Vec<String>,
    /// Its budget's bounds, where it has a budget of its own.
    pub budget: Option<BudgetSummary>,
    /// What it has spent.
    pub spent: SpendSummary,
    /// Its result, once it has one.
    pub result: Option<AgentResultSummary>,
}

/// Parameters for [`Method::AgentCancel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentCancelParams {
    /// The session the child works in.
    pub session_id: SessionId,
    /// Which child. The root is refused: it ends with its session.
    pub agent_id: AgentId,
}

/// Result of [`Method::AgentCancel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentCancelResult {
    /// What became of it.
    pub outcome: AgentCancelOutcome,
    /// How it ended, when it has.
    pub status: Option<AgentResultState>,
}

/// Parameters for [`Method::ProgramTaskTell`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProgramTaskTellParams {
    /// The program's task.
    pub program_task_id: oath_core::ids::ProgramTaskId,
    /// What to tell it: the answer to what it asked, where it asked something,
    /// or anything else to work from.
    pub words: String,
}

/// What a program's task goes on with ([`Method::ProgramTaskResume`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProgramGoingOn {
    /// How much longer it may work, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub more_time_ms: Option<u64>,
    /// How many more tokens it may use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub more_tokens: Option<u64>,
    /// How much more of its plan's window, in percent of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub more_plan_percent: Option<u32>,
    /// How many more tokens past its plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub more_past_plan_tokens: Option<u64>,
    /// How much more it may cost, an amount and its currency, `1.00 USD`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub more_cost: Option<String>,
    /// Another model, by its own name for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Another effort, likewise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    /// Whether it goes on by itself when its plan returns, rather than now.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub when_plan_returns: bool,
    /// What it is told as it goes on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub say: Option<String>,
}

/// Parameters for [`Method::ProgramTaskResume`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProgramTaskResumeParams {
    /// The program's task.
    pub program_task_id: oath_core::ids::ProgramTaskId,
    /// What it goes on with.
    #[serde(default)]
    pub with: ProgramGoingOn,
}

/// Result of [`Method::ProgramTaskTell`] and [`Method::ProgramTaskResume`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProgramTaskReachedResult {
    /// Whether it has it.
    pub reached: crate::dto::ProgramReached,
}

/// Parameters for [`Method::ProgramTaskCancel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProgramTaskCancelParams {
    /// The program's task.
    pub program_task_id: oath_core::ids::ProgramTaskId,
}

/// Result of [`Method::ProgramTaskCancel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProgramTaskCancelResult {
    /// How it ended: cancelled, or, where it had ended by then, so.
    pub status: AgentResultState,
}

/// Parameters for [`Method::ChangesetInspect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ChangesetInspectParams {
    /// The session one of whose agents made it.
    pub session_id: SessionId,
    /// Which change set.
    pub changeset_id: oath_core::ids::ChangeSetId,
}

/// Result of [`Method::ChangesetInspect`]: a change set, what it does to
/// each file, what Git left out of it, every verdict a verifier gave it and
/// the revision its last pass pinned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ChangesetInspectResult {
    /// The change set.
    pub changeset_id: oath_core::ids::ChangeSetId,
    /// Where it is.
    pub status: crate::dto::ChangesetState,
    /// The child that made it, or, for an agent program's, the agent that gave
    /// it the task.
    pub made_by: Option<AgentId>,
    /// The program's task it was made for, where a program made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_task_id: Option<oath_core::ids::ProgramTaskId>,
    /// The view it was made in.
    pub source_workspace_id: oath_core::ids::WorkspaceId,
    /// The workspace it would be published into.
    pub target_workspace_id: oath_core::ids::WorkspaceId,
    /// Its files.
    pub files: Vec<crate::dto::FileChangeSummary>,
    /// The paths Git ignores that were left out of it.
    pub excluded_paths: Vec<String>,
    /// Its whole diff, read with `artifact.get`.
    pub diff_artifact_id: ArtifactId,
    /// Every verdict given on it, oldest first.
    pub verdicts: Vec<crate::dto::VerdictSummary>,
    /// The revision its last pass pinned, if one has.
    pub reviewed_revision: Option<String>,
}

/// Parameters for [`Method::ChangesetPublish`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ChangesetPublishParams {
    /// The session one of whose agents made it.
    pub session_id: SessionId,
    /// Which change set: one a verifier passed for the workspace as it is
    /// now.
    pub changeset_id: oath_core::ids::ChangeSetId,
}

/// Result of [`Method::ChangesetPublish`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ChangesetPublishResult {
    /// `PUBLISHED`, or `CONFLICTED` when the workspace moved under it.
    pub status: crate::dto::ChangesetState,
    /// The paths that conflicted, when it did.
    pub conflicts: Vec<String>,
    /// Whether it waited for its folder: a scan of a turn's span, a
    /// restore or another publish held the folder's publish lock when it
    /// was asked. Additive, absent when it did not.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub waited: bool,
}

/// Parameters for [`Method::ChangesetReject`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ChangesetRejectParams {
    /// The session one of whose agents made it.
    pub session_id: SessionId,
    /// Which change set: one `CREATED` or `REVIEWED`.
    pub changeset_id: oath_core::ids::ChangeSetId,
    /// Why, in the person's words, kept with the rejection. Bounded.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Parameters for [`Method::ArtifactGet`].
///
/// Named by its identity alone, and answered only while a session the
/// connection has attached names it: an event of the session's, through
/// its lineage to each ancestor's cut, or a change set its agents made.
/// Any other, and a working-memory note's words, are `NOT_FOUND`, as an
/// artifact the host does not hold is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ArtifactGetParams {
    /// Which artifact.
    pub artifact_id: ArtifactId,
    /// A one-based inclusive line range, for text artifacts.
    ///
    /// Bulk content is never returned whole by default; a client asks for the
    /// part it will show.
    pub line_range: Option<(u64, u64)>,
    /// A slice of the artifact's bytes, for any artifact, an image a
    /// display holds among them. Answered in [`ArtifactGetResult::bytes`],
    /// base64, at most [`ArtifactBytes::MAX_LENGTH`] bytes a call however long
    /// a slice is asked for. Absent from what an older client sends, and asked
    /// for alone: a request naming a line range too is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_range: Option<ByteRange>,
}

/// A slice of an artifact's decompressed bytes, from zero (`artifact.get`'s
/// `byte_range`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ByteRange {
    /// Where the slice starts.
    pub offset: u64,
    /// How many bytes are asked for; the host answers at most
    /// [`ArtifactBytes::MAX_LENGTH`], and none past the artifact's end.
    pub length: u64,
}

/// Result of [`Method::ArtifactGet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ArtifactGetResult {
    /// The artifact's metadata and preview.
    pub artifact: ArtifactSummary,
    /// The requested lines, when a range was asked for.
    pub lines: Vec<String>,
    /// The requested bytes, when a byte range was asked for; absent
    /// otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<ArtifactBytes>,
}

/// A slice of an artifact's bytes, as `artifact.get` answers a
/// `byte_range`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ArtifactBytes {
    /// Where the slice starts, as asked.
    pub offset: u64,
    /// How many bytes it holds: what was asked for, cut at
    /// [`Self::MAX_LENGTH`] and at the artifact's end, and zero for an offset
    /// at or past the end.
    pub length: u64,
    /// The bytes, standard base64, padded.
    pub data: String,
}

impl ArtifactBytes {
    /// The most bytes one `artifact.get` answers.
    ///
    /// **Provisional.** The design asks for at most 1 MiB a call inside one
    /// frame; base64 makes a slice a third larger, and a frame is 1 MiB with
    /// its envelope ([`crate::transport::MAX_FRAME_BYTES`]), so the bound is on
    /// the slice's bytes and is half that: 512 KiB, about 683 KiB of base64,
    /// with room for the artifact's summary beside it. A client reads a larger
    /// artifact in several calls.
    pub const MAX_LENGTH: u64 = 512 * 1024;
}

/// Parameters for [`Method::ApprovalResolve`].
///
/// Who answers is the connection's identified principal, never a field here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ApprovalResolveParams {
    /// Which request.
    pub approval_id: ApprovalRequestId,
    /// The answer.
    pub answer: ApprovalAnswer,
}

/// Result of [`Method::ApprovalResolve`]: what the answer minted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ApprovalResolveResult {
    /// The grant an allowing answer minted, if it minted one.
    pub grant_id: Option<GrantId>,
    /// The standing rule "allow from now on" created, if it did.
    pub policy_rule_id: Option<PolicyRuleId>,
}

/// Parameters for [`Method::QuestionAnswer`].
///
/// The session's own principal's act: who answers is the connection's
/// identified principal, never a field here. The answer is the person's words,
/// bounded, and grants nothing: an effect it agrees to still needs its grant
/// and, where policy says so, an approval. A choice the question offered
/// constrains nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct QuestionAnswerParams {
    /// Which question.
    pub question_id: PersonQuestionId,
    /// The person's words.
    pub answer: String,
    /// The files that go with them, each as [`Method::SessionGiveFile`] named it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<PromptAttachment>,
}

/// Parameters for [`Method::QuestionDecline`]: the turn that asked goes on, told that its person would
/// rather not say.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct QuestionDeclineParams {
    /// Which question.
    pub question_id: PersonQuestionId,
}

/// Result of [`Method::QuestionAnswer`]: the session whose turn goes on with
/// the answer, which the host resumes as it does after an answered approval,
/// and a paused session's only once its person resumes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct QuestionAnswerResult {
    /// The session.
    pub session_id: SessionId,
}

/// Parameters for [`Method::PolicyExplain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PolicyExplainParams {
    /// The session whose root agent and workspace the question is about.
    pub session_id: SessionId,
    /// The capability, as `namespace.action`.
    pub capability: String,
}

/// Result of [`Method::PolicyExplain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PolicyExplainResult {
    /// What policy says.
    pub verdict: PolicyVerdictSummary,
    /// The rule that decided it, if one did.
    pub decisive_rule_id: Option<PolicyRuleId>,
    /// Every rule that matched, strongest first, and what became of each.
    pub considered: Vec<ConsideredRule>,
}

/// Parameters for [`Method::WorkspaceTrust`] and [`Method::WorkspaceUntrust`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceTrustParams {
    /// The directory, as an absolute path on the host. The host trusts its
    /// canonical form, the one subject it matches.
    pub path: String,
}

/// Result of [`Method::WorkspaceTrust`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceTrustResult {
    /// The trust record in force, new or already there.
    pub trust_id: WorkspaceTrustId,
}

/// Result of [`Method::WorkspaceUntrust`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WorkspaceUntrustResult {
    /// The record withdrawn, or `None` when nothing trusted the directory.
    pub withdrawn: Option<WorkspaceTrustId>,
}

/// Parameters for [`Method::GrantRevoke`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GrantRevokeParams {
    /// Which grant.
    pub grant_id: GrantId,
    /// Why, for the audit record.
    pub reason: String,
}

/// Parameters for [`Method::GrantList`]. Whose grants is the connection's
/// identified principal, never a field.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GrantListParams {
    /// Only the grants serving this session. Absent: every live grant held
    /// with the person's authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

/// Result of [`Method::GrantList`]: the person's live grants, oldest first.
/// A grant is live while it is `ACTIVE`, unexpired, and every grant it
/// derives from is too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GrantListResult {
    /// The grants, at most [`LISTED_AUTHORITY`].
    pub grants: Vec<GrantSummary>,
    /// How many more there were, left out: the newest past the bound, and
    /// any this build cannot describe.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub left_out: u32,
}

/// Parameters for [`Method::PolicyRules`]. Whose rules is the connection's
/// identified principal, never a field.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PolicyRulesParams {
    /// Withdrawn rules as well. Absent or false: only those in force.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all: bool,
}

/// Result of [`Method::PolicyRules`]: the rules that speak for the person,
/// oldest first. Their own standing answers, the system's and their own
/// policy files' rules, and the project files' rules of the folders their
/// sessions work in; never another principal's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PolicyRulesResult {
    /// The rules, at most [`LISTED_AUTHORITY`].
    pub rules: Vec<StandingRuleSummary>,
    /// How many more there were, left out past the bound.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub left_out: u32,
}

/// Parameters for [`Method::PolicyRuleRevoke`]. Who withdraws is the
/// connection's identified principal, and only a standing rule their own answer
/// made: a rule from a file is withdrawn by editing the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PolicyRuleRevokeParams {
    /// Which rule.
    pub rule_id: PolicyRuleId,
    /// Why, for the audit record. Absent: the host records that its person
    /// withdrew it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Result of [`Method::PolicyRuleRevoke`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PolicyRuleRevokeResult {
    /// The rule withdrawn.
    pub rule_id: PolicyRuleId,
    /// When.
    pub withdrawn_at: Timestamp,
    /// The grants minted under it on use, revoked with it, so no listing
    /// shows authority the rule no longer stands behind.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants_revoked: Vec<GrantId>,
}

/// The most rules or grants one listing holds, so an answer fits a frame
/// (`crate::transport::MAX_FRAME_BYTES`).
///
/// **Provisional.** A summary is a few hundred bytes, so a thousand stays
/// well inside a frame of a mebibyte, and a person reads no more at once;
/// the count left out is said beside it.
pub const LISTED_AUTHORITY: usize = 1_000;

/// Parameters for [`Method::OperationResolve`].
///
/// Who settles is the connection's identified principal, and only an operation
/// of a session of theirs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OperationResolveParams {
    /// Which operation.
    pub operation_id: OperationId,
    /// Whether its effect happened, in the person's judgement.
    pub resolution: OperationResolution,
}

/// Result of [`Method::OperationResolve`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OperationResolveResult {
    /// The operation.
    pub operation_id: OperationId,
    /// Its status now: `COMPLETED` for an effect that happened, `FAILED` for
    /// one that did not.
    pub status: OperationState,
}

/// Parameters for [`Method::ApprovalPresent`].
///
/// Who presented it is the connection's identified principal, and only a
/// question raised for them; the client is the one that named itself at
/// connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ApprovalPresentParams {
    /// Which request.
    pub approval_id: ApprovalRequestId,
}

/// Parameters for [`Method::SessionOfferServers`].
///
/// The session's person's act, on an identified connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionOfferServersParams {
    /// Which session.
    pub session_id: SessionId,
    /// Every server the editor configured for it; one offered before and
    /// absent here is no longer met.
    pub servers: Vec<EditorServer>,
}

/// An MCP server a person's editor configured, as ACP's `session/new`
/// passes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "transport", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EditorServer {
    /// A local server, by its program.
    Stdio {
        /// Its name, for people to read.
        name: String,
        /// Its program: a whole path, or a name that is looked for where a person's programs are.
        command: String,
        /// Its arguments.
        #[serde(default)]
        args: Vec<String>,
        /// Its variables; what each holds is held for the session and never recorded.
        #[serde(default)]
        env: Vec<NamedValue>,
    },
    /// A remote server, over streamable HTTP.
    Http {
        /// Its name, for people to read.
        name: String,
        /// Its endpoint: `https`, or `http` to loopback.
        url: String,
        /// Headers sent with every request; their values are held for the
        /// session and never recorded.
        #[serde(default)]
        headers: Vec<NamedValue>,
    },
}

impl EditorServer {
    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Stdio { name, .. } | Self::Http { name, .. } => name,
        }
    }
}

/// A header or an environment variable, whose value may be a credential:
/// it never appears in a debug rendering.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NamedValue {
    /// Its name.
    pub name: String,
    /// Its value.
    pub value: String,
}

impl std::fmt::Debug for NamedValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NamedValue")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Result of [`Method::SessionOfferServers`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionOfferServersResult {
    /// What became of each server, in the order offered.
    pub servers: Vec<OfferedServerEntry>,
}

/// What became of one server an editor offered, and what its person is told of it before they let it run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OfferedServerEntry {
    /// Its name, as offered.
    pub name: String,
    /// Its record, when it was taken: what `extension.enable` names.
    pub extension_id: Option<ExtensionId>,
    /// The digest a person enables it at, algorithm-tagged, when taken.
    pub digest: Option<String>,
    /// Whether it takes part now: enabled at this digest before.
    pub takes_part: bool,
    /// Why it was not taken, when it was not.
    pub refused: Option<String>,
    /// What it is called here, by an agent and in a command.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub called: String,
    /// Its command, as its editor gave it; empty for a remote one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    /// Its address, for a remote one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Its program on this computer, for a local one that was found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    /// The folders it is run from, which it is shown whatever it is let do.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sees: Vec<String>,
    /// The folders its person's settings show every command of theirs, which it sees too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub toolchains: Vec<String>,
    /// The files of the session's folder it runs, by their paths there: it runs them as they are now, and
    /// one that changes is asked about again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runs_of_folder: Vec<String>,
    /// The folders of the session's folder its variables have it load code from, by their paths there, or
    /// `all`: what is in them is run as it is whenever it starts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub loads_from_folder: Vec<String>,
    /// The name of its program, where that is one that runs what the folder it is started in says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by_the_folder: Option<String>,
    /// What its command and its variables name besides, which it sees once it may read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    /// Which of those look like a secret's, those of the session's folder by their paths there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret: Vec<String>,
    /// What they name and it is never shown, and why.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hidden: Vec<NotGiven>,
    /// The variables it is given. What each holds is told to nobody.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variables: Vec<GivenVariable>,
    /// Those it is not given, and why.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<NotGiven>,
    /// What its person lets it do, where it is a local one that takes part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reach: Option<crate::dto::EditorServerReach>,
    /// Whether its process runs now, for a local one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub runs: bool,
    /// Why it did not start when it was last to, for a local one that has not since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<String>,
}

/// Something of a server's that it is not given or shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NotGiven {
    /// What.
    pub what: String,
    /// Why, in words that follow it.
    pub why: String,
}

/// A variable a server is given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GivenVariable {
    /// Its name.
    pub name: String,
    /// Whether it says what code the server loads.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub chooses_code: bool,
}

/// Parameters for [`Method::ConfigInspect`]: none, so every client asks
/// alike.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigInspectParams {}

/// Result of [`Method::ConfigInspect`]: the host's effective configuration
/// and its provenance. No value is a credential, since none is configuration; a
/// security value, a policy file's rule or path, is a file of its own here,
/// never merged into a value, since security values intersect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigInspectResult {
    /// Every file the host looked for, found, absent or set aside, and why.
    pub files: Vec<crate::dto::ConfigFileEntry>,
    /// Every ordinary value, with each layer that set it.
    pub values: Vec<crate::dto::ConfigValueEntry>,
    /// The directories the host uses.
    pub directories: crate::dto::ConfigDirectories,
}

/// Parameters for [`Method::SettingProposals`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SettingProposalsParams {
    /// Those of one session alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// One alone, by what its person calls it: with what it, or undoing it, would do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal: Option<u32>,
    /// Those that wait for an answer alone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub waiting: bool,
}

/// Result of [`Method::SettingProposals`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SettingProposalsResult {
    /// The proposals, the latest first.
    pub proposals: Vec<crate::dto::SettingProposalEntry>,
    /// Of one asked for by its number: what a person is to be shown before they
    /// answer. A client shows every line and the agent's reason apart from them, and names
    /// `digest` in the answer. Absent for one that neither waits nor is applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shown: Option<crate::dto::SettingProposalShown>,
}

/// A person's answer to a proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SettingAnswer {
    /// Yes, to one that a yes applies.
    Yes,
    /// No: it is let go.
    No,
    /// Applied by their own hand: a command they typed at a terminal, never a button a client
    /// offers.
    ByHand,
    /// Undone.
    Undo,
}

/// Parameters for [`Method::SettingAnswer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SettingAnswerParams {
    /// Which.
    pub proposal: u32,
    /// What they said.
    pub answer: SettingAnswer,
    /// The digest of what they were shown, which every answer but a no names: one that is another
    /// by now changes nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shown: Option<oath_core::artifact::ContentDigest>,
}

/// Result of [`Method::SettingAnswer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SettingAnswerResult {
    /// The proposal as it now stands.
    pub proposal: crate::dto::SettingProposalEntry,
    /// Whether the host goes by the change from the next turn on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub taken_up: bool,
    /// What taking it up warned about, and why it was not where it was not.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<String>,
    /// The settings an undoing left as their person has made them since.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left: Vec<String>,
    /// The deployments it made, or whose address or sign-in it changed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<crate::dto::SettingServer>,
    /// Where the host reads the person's configuration and keeps its state, beside `servers`: a
    /// client that would keep a key for one keeps it only where the host looks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directories: Option<crate::dto::ConfigDirectories>,
}

/// Parameters for [`Method::SettingCheck`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SettingCheckParams {
    /// Which proposal, one that is applied.
    pub proposal: u32,
}

/// Result of [`Method::SettingCheck`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SettingCheckResult {
    /// Each deployment that was asked, and what came of it.
    pub checks: Vec<SettingCheckEntry>,
}

/// What came of asking one deployment something.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SettingCheckEntry {
    /// The deployment.
    pub deployment: String,
    /// Whether it answered.
    pub answered: bool,
    /// What it answered, or why it did not, in a person's words.
    pub said: String,
}

/// Parameters for [`Method::ConfigReload`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigReloadParams {
    /// The digest of the changes the person was shown and says yes to; without
    /// it, nothing is taken up and what would be is answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changes: Option<oath_core::artifact::ContentDigest>,
}

/// Result of [`Method::ConfigReload`]: what the files say that the host did
/// not hold as it was asked, and whether it holds it now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigReloadResult {
    /// Each value that differs, by file and key, the files in the order the
    /// host reads them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub differs: Vec<crate::dto::ConfigDifference>,
    /// Why the files would not be taken up as they are, each file's own words;
    /// none where they would.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused: Vec<String>,
    /// What reading the changed files warns of, in each file's own words: what
    /// would be left out of what is taken up.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warned: Vec<String>,
    /// The digest of all of it, which taking it up names.
    pub changes: oath_core::artifact::ContentDigest,
    /// Whether the host holds it from now on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub taken: bool,
    /// What reading the files warned about as they were taken up.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<String>,
}

/// Parameters for [`Method::ModelStatus`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ModelStatusParams {
    /// Somebody has signed in, or given a key, just now: what a provider refused before is tried again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub again: bool,
}

/// Result of [`Method::ModelStatus`]: whether an agent of this host's can be answered, and by what of its person's. Never a
/// key, a token or whose account it is: each by the name its person gave it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ModelStatusResult {
    /// Whether one can.
    pub state: crate::dto::SignedIn,
    /// What they are answered by, in the order the deployments are configured in.
    pub credentials: Vec<crate::dto::CredentialSummary>,
}

/// Parameters for [`Method::ModelList`]: none, so every client asks alike.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ModelListParams {}

/// Result of [`Method::ModelList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ModelListResult {
    /// Every model the host routes to normally, by name: those whose
    /// lifecycle is active, since a pin to one kept only for replay would
    /// route nowhere new.
    pub models: Vec<ModelEntry>,
    /// The reasoning level a session's turns prefer where neither it nor its
    /// person says another; absent where the host has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_reasoning: Option<crate::dto::ReasoningEffort>,
}

/// A model, as a person picks one to pin a session to: what its
/// configuration calls it and what it is, never where it is deployed or
/// with which credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ModelEntry {
    /// The name `session.pin_route` names it by.
    pub name: String,
    /// Its family, as configured.
    pub family: String,
    /// Its version, as configured.
    pub version: String,
    /// The reasoning levels it can be asked for, lowest first, by any of its
    /// deployments; absent where it takes none, and from a host of a build
    /// before this.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasoning: Vec<crate::dto::ReasoningEffort>,
    /// How fast its calls can be served, slowest first, by any of its
    /// deployments; absent where each has the one speed, and from a host of a
    /// build before this.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub speeds: Vec<crate::dto::CallSpeed>,
    /// Whose servers it is deployed with, which a session may be held to in
    /// place of a model; absent from a host of a build before this.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<crate::dto::RouteProvider>,
}

/// Parameters for [`Method::ExtensionList`]: none, so every client asks
/// alike; a field may be added later without breaking one.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ExtensionListParams {}

/// Result of [`Method::ExtensionList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ExtensionListResult {
    /// Every extension the host has recorded.
    pub extensions: Vec<ExtensionEntry>,
}

/// One extension, as a person is shown it.
///
/// Never a host path: a project's is shown by its path within its root and
/// the root by its workspace, and a system or user extension by its
/// configured name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ExtensionEntry {
    /// The extension.
    pub extension_id: ExtensionId,
    /// What it is.
    pub class: ExtensionKind,
    /// Its publisher, a label.
    pub publisher: String,
    /// Its name.
    pub name: String,
    /// The version found.
    pub version: String,
    /// The digest found, algorithm-tagged.
    pub digest: String,
    /// Where it was read from.
    pub source: ExtensionOrigin,
    /// Whether a person enabled or disabled it.
    pub status: ExtensionState,
    /// How it is shown.
    pub shown_as: String,
    /// A project's root.
    pub workspace_id: Option<WorkspaceId>,
    /// The digest a person enabled, when one did.
    pub enabled_digest: Option<String>,
    /// An executable skill's installed version, which is what runs.
    pub installed_version: Option<String>,
    /// Whether the host found it where it was recorded, last it looked.
    pub found: bool,
    /// Whether it takes part now.
    pub takes_part: bool,
    /// An integration's transport.
    pub transport: Option<IntegrationLink>,
    /// A project's local server's directory and command, as resolved, for a
    /// person to read before enabling it: within the project, or under
    /// `/usr`.
    pub launch: Option<ExtensionLaunch>,
    /// An integration's tools.
    pub tools: Vec<IntegrationToolEntry>,
    /// The digest of the set of its tools held back, which a person accepts
    /// every one of at once (`integration.tools.accept` with no tool).
    /// Additive, and absent when none is held back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_back_digest: Option<String>,
    /// The session an editor's server is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// An editor's remote server's endpoint, for a person to read before
    /// enabling it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// A remote agent's card, where it is and what was last read of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_agent: Option<RemoteAgentEntry>,
    /// An agent program this host runs, for one. Additive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_agent: Option<ProgramAgentEntry>,
    /// A remote MCP server whose credential is an `OAUTH` binding: its
    /// sign-in, never a token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<IntegrationSignInEntry>,
    /// An MCP integration's prompts as its server last listed them, each a
    /// person may invoke with a prompt's `integration_prompt`; none while
    /// its configuration hides them. A server's words, shown to the person.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prompts: Vec<IntegrationPromptEntry>,
    /// How many resources and resource templates its server last listed,
    /// which an agent may read; absent when none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub resources: u32,
    /// What a local server's configuration or an executable skill's
    /// manifest declares its launched process may reach and hold, with the
    /// destinations it resolves to, for a person to read before enabling or
    /// installing it; absent when it declares nothing. Each launch still asks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared: Option<ExtensionDeclaredEntry>,
    /// The characters a project's integration file, or a skill's
    /// `SKILL.md`, holds that no person can see or that reorder what they
    /// see, each once, as code points (`U+202E`), for a person to be told
    /// before enabling it; absent when it holds none. They never reach a model.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invisible: Vec<String>,
}

/// What an extension declares its launched process may reach and hold, as
/// a person is shown it. Never a credential: a binding by its name, and how it
/// would reach the process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ExtensionDeclaredEntry {
    /// The destinations it names itself, in their text form.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network: Vec<String>,
    /// Those it names of its person's own network, by `local_network`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_network: Vec<String>,
    /// Each variable it names, with the binding put in it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<DeclaredSecretEntry>,
    /// Every destination its process would reach through its egress
    /// gateway: those it names and those of each stand-in's binding, which
    /// join its network as an `exec`'s do.
    pub destinations: Vec<String>,
}

/// One variable an extension's declaration names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DeclaredSecretEntry {
    /// The variable.
    pub variable: String,
    /// The binding for processes it names, by the binding's name.
    pub binding: String,
    /// How the binding would reach the process, as it is declared now.
    pub delivery: SecretDelivery,
    /// The destinations a stand-in is swapped at, for one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<String>,
    /// Why it would reach nothing, for one that would not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

/// How a declared binding would reach an extension's process. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SecretDelivery {
    /// A stand-in, which its egress gateway swaps for the credential at the
    /// binding's own destinations alone, under `secrets.use`.
    StandIn,
    /// Its value, revealed to that process alone under `secrets.reveal`,
    /// asked of the person at each launch and never waived.
    Value,
    /// Nothing: no binding for processes has that name, or it is revoked,
    /// or declares neither destinations nor reveal; a launch naming it is
    /// refused.
    Unavailable,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's `skip_serializing_if` passes a reference.
const fn is_zero(count: &u32) -> bool {
    *count == 0
}

/// One MCP prompt, as a person is shown it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct IntegrationPromptEntry {
    /// The server's name for it, which the person invokes it by.
    pub name: String,
    /// A title for a person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// What the server says it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The arguments it takes, in the server's order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<IntegrationPromptArgumentEntry>,
}

/// One argument a prompt takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct IntegrationPromptArgumentEntry {
    /// Its name.
    pub name: String,
    /// What the server says it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether the prompt needs it.
    pub required: bool,
}

/// A remote MCP server's sign-in, as a person is shown it: whether it is
/// signed in, at which authorization server, with which scopes, until when,
/// and never a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct IntegrationSignInEntry {
    /// Whether a session is kept and its tokens with it.
    pub signed_in: bool,
    /// Whether what is kept is for the integration's URL, issuer and client
    /// as configured now; one that is not is not used, and the person signs
    /// in again.
    pub current: bool,
    /// The authorization server it was signed in at, if it ever was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// The scopes granted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// When its access expires, RFC 3339; renewal is the host's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_expires_at: Option<String>,
}

/// A remote agent, as a person is shown it before enabling it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RemoteAgentEntry {
    /// Where its card is.
    pub card_url: String,
    /// The card last read, if one has been.
    pub card: Option<RemoteAgentCardEntry>,
}

/// An agent program this host runs, as a person is shown it before enabling
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProgramAgentEntry {
    /// What the program is called, or the command its person gives for one
    /// this host does not know.
    pub program: String,
    /// The model it is asked to use; its own choice when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Whether it may have commands run.
    pub commands: bool,
    /// Whether those are run by the host in a sandbox apart from it, rather
    /// than by the program in its own.
    pub commands_apart: bool,
    /// Whether its own sign-in is inside its sandbox with it.
    pub holds_sign_in: bool,
    /// Whether the host holds a conversation with it, so that it may ask, be
    /// told more, be corrected and be taken up again; otherwise it is given one
    /// task for one answer.
    pub converses: bool,
    /// Whether a task of its can be taken up again after a stop, and gone on
    /// with after its end.
    pub goes_on: bool,
    /// Whether it is shown its person's own rules and skills for it.
    pub own_rules: bool,
    /// The files of its person's home it is shown, each by its path below it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub own_files: Vec<String>,
    /// The files and folders of a project its person names as the program's
    /// own, hidden from it in one they do not trust.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub project_files: Vec<String>,
    /// What it said it cannot do that a program may, each in words for its
    /// person; empty before it was ever asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lacks: Vec<String>,
    /// Every host its sandbox may reach, `host:port`.
    pub reaches: Vec<String>,
    /// How many of its tasks may run at once.
    pub max_running: u32,
    /// How long one may take, in minutes.
    pub wall_time_minutes: u32,
    /// Whether it may go on past its plan's quota at a further price.
    pub pay_past_plan: bool,
    /// The most tokens one task may use past the plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub past_plan_tokens: Option<u64>,
    /// The most of a quota window one task may use, in percent; no limit when
    /// absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_share: Option<u32>,
    /// The most tokens one task may use; no limit when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_tokens: Option<u64>,
    /// The most one task may cost, an amount and its currency.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_cost: Option<String>,
    /// How many days an ended task's files and conversation are kept to be gone
    /// on from.
    pub keep_days: u32,
}

/// What a remote agent's card declared, as the host read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RemoteAgentCardEntry {
    /// Its name.
    pub name: String,
    /// Its own version.
    pub version: String,
    /// Its description.
    pub description: String,
    /// The endpoint everything a delegation names is sent to.
    pub endpoint: String,
    /// The protocol version that endpoint speaks.
    pub protocol_version: String,
    /// Whether it says it streams a task's updates.
    pub streaming: bool,
    /// The card's digest: what a person enables.
    pub digest: String,
    /// When the host read it, RFC 3339.
    pub fetched_at: String,
}

/// A skill a remote agent's card lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RemoteAgentSkillEntry {
    /// Its identity.
    pub id: String,
    /// Its name.
    pub name: String,
    /// What it says it does.
    pub description: String,
}

/// Parameters for [`Method::ExtensionFetchCard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ExtensionFetchCardParams {
    /// Which remote agent.
    pub extension_id: ExtensionId,
}

/// Result of [`Method::ExtensionFetchCard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ExtensionFetchCardResult {
    /// The remote agent afterwards.
    pub extension: ExtensionEntry,
    /// Whether the card differed from the one recorded, or was the first.
    pub changed: bool,
    /// Whether a person's enable at another card was undone by it.
    pub disabled: bool,
    /// The skills it lists, at most 64.
    pub skills: Vec<RemoteAgentSkillEntry>,
    /// How many skills it lists.
    pub skill_count: u32,
    /// The security schemes it declares, by name, each with its kind: the
    /// credential it expects, which a person binds.
    pub security: Vec<(String, String)>,
}

/// What a project's local server runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ExtensionLaunch {
    /// Its install directory, within the project, if it names one that
    /// resolves.
    pub directory: Option<String>,
    /// Its argv, the program shown within the project or under `/usr`.
    pub command: Vec<String>,
}

/// One of an integration's tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct IntegrationToolEntry {
    /// The name an agent selects it by.
    pub local_name: String,
    /// The server's name for it.
    pub remote_name: String,
    /// What the server says it does.
    pub description: String,
    /// How a person classified it.
    pub classification: ToolEffect,
    /// Whether the server still lists it.
    pub available: bool,
    /// The digest of its definition as its server last listed it, which a
    /// person accepts it at. Additive, and absent for a tool last listed
    /// before the host recorded the digest of a tool's definition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition_digest: Option<String>,
    /// Held back: its server changed it since a person accepted it, or
    /// listed it after its integration's tools were accepted; offered to no
    /// model and called by none until a person accepts it, with what it was
    /// and what it is now. Additive, and absent for a tool not held back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_back: Option<HeldBackDefinition>,
}

/// A held-back tool's definition as it is now and as it was accepted, for a
/// person deciding whether to accept it. Its text is its server's, shown
/// revealed: a client escapes each character no person can.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct HeldBackDefinition {
    /// Its input schema as stored for a model now; its description now is
    /// the entry's.
    pub input_schema: serde_json::Value,
    /// The definition a person accepted, absent for a tool listed after its
    /// integration's tools were first accepted, which none has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<AcceptedDefinition>,
    /// The characters its description or schema holds now that no person
    /// can see or that reorder what they see, each once, as code points;
    /// absent when it holds none. They never reach a model.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invisible: Vec<String>,
}

/// A tool's definition as a person accepted it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AcceptedDefinition {
    /// Its description.
    pub description: String,
    /// Its input schema.
    pub input_schema: serde_json::Value,
}

/// Parameters for [`Method::ExtensionEnable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ExtensionEnableParams {
    /// Which extension.
    pub extension_id: ExtensionId,
    /// The digest the person was shown, when the client showed one: the
    /// enable is refused if the extension has changed since. A runtime
    /// plugin's is the digest of the version installed.
    pub digest: Option<String>,
    /// A runtime plugin's visibility of the trace, `METADATA` when absent;
    /// refused for any other extension.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<crate::dto::TraceExport>,
    /// What a local server the person's editor passed may do, nothing beyond what it is run from
    /// where it is absent; refused for any other extension.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reach: Option<crate::dto::EditorServerReach>,
}

/// Parameters for [`Method::ExtensionDisable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ExtensionDisableParams {
    /// Which extension.
    pub extension_id: ExtensionId,
}

/// Result of [`Method::ExtensionEnable`] and [`Method::ExtensionDisable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ExtensionEnablementResult {
    /// The extension afterwards.
    pub extension: ExtensionEntry,
    /// Why its project's lock could not be written, when it could not. The
    /// enable or disable stands: the lock is never authority.
    pub lock_failure: Option<String>,
}

/// Parameters for [`Method::SessionClose`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionCloseParams {
    /// Which session.
    pub session_id: SessionId,
}

/// Result of [`Method::SessionClose`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionCloseResult {
    /// The episode its consolidation made, if it made one.
    pub episode_id: Option<MemoryId>,
}

/// Parameters for [`Method::SessionPinRoute`].
///
/// Who pins is the connection's identified principal, and only a session of
/// theirs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionPinRouteParams {
    /// Which session.
    pub session_id: SessionId,
    /// What to hold its routing to. A model is named as the host's
    /// configuration names it, and must be one the host has recorded.
    pub target: RouteTarget,
}

/// Result of [`Method::SessionPinRoute`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionPinRouteResult {
    /// The session's pin now.
    pub pin: RoutePinSummary,
    /// Whether this changed it: false when the session was already pinned
    /// to the same target, which records nothing.
    pub changed: bool,
}

/// Parameters for [`Method::SessionUnpinRoute`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionUnpinRouteParams {
    /// Which session.
    pub session_id: SessionId,
}

/// Result of [`Method::SessionUnpinRoute`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionUnpinRouteResult {
    /// The pin removed; none when the session had none, which records
    /// nothing.
    pub unpinned: Option<RoutePinSummary>,
}

/// Parameters for [`Method::SessionSetReasoning`].
///
/// Who sets it is the connection's identified principal, and only for a session
/// of theirs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionSetReasoningParams {
    /// Which session.
    pub session_id: SessionId,
    /// The level its turns prefer from the next route decision; none to
    /// return to the host's default.
    #[serde(default)]
    pub level: Option<crate::dto::ReasoningEffort>,
}

/// Result of [`Method::SessionSetReasoning`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionSetReasoningResult {
    /// The level the session's turns now prefer and where it comes from;
    /// none where the host has no default and the session no level.
    pub reasoning: Option<crate::dto::ReasoningSummary>,
    /// Whether this changed it: false when the session already had it,
    /// which records nothing.
    pub changed: bool,
}

/// Parameters for [`Method::SessionSetSpeed`].
///
/// Who sets it is the connection's identified principal, and only for a session
/// of theirs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionSetSpeedParams {
    /// Which session.
    pub session_id: SessionId,
    /// The speed its calls are served at from the next; none to return them to
    /// each deployment's own.
    #[serde(default)]
    pub speed: Option<crate::dto::CallSpeed>,
}

/// Result of [`Method::SessionSetSpeed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionSetSpeedResult {
    /// The speed the session now has; none for each deployment's own.
    pub speed: Option<crate::dto::CallSpeed>,
    /// Whether this changed it: false when the session already had it,
    /// which records nothing.
    pub changed: bool,
}

/// Parameters for [`Method::SessionSetTitle`].
///
/// Who calls it so is the connection's identified principal, and only for a
/// session of theirs, one that has ended or is archived among them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionSetTitleParams {
    /// Which session.
    pub session_id: SessionId,
    /// What it is called from now on, whatever its agent calls it; none to
    /// take back what its person called it, so that its agent's title is its
    /// own again.
    #[serde(default)]
    pub title: Option<String>,
}

/// Result of [`Method::SessionSetTitle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionSetTitleResult {
    /// What the session is called now, as it was stored: on one line, with
    /// nothing in it that cannot be seen, and cut where it was long. None
    /// where nobody calls it anything.
    pub title: Option<String>,
    /// Whether this changed it: false when it was called so already, which
    /// records nothing.
    pub changed: bool,
}

/// Parameters for [`Method::MemoryRemember`].
///
/// Who remembers is the connection's identified principal. The project a
/// `PROJECT` answer means is the session's, when one is named, or else the
/// workspace root of `path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemoryRememberParams {
    /// What to remember, in the person's words.
    pub content: String,
    /// What kind of knowledge it is.
    pub kind: MemoryKind,
    /// Where it applies: this project, or everywhere for this person.
    pub scope: ScopeAnswer,
    /// The session it is remembered in, if any.
    pub session_id: Option<SessionId>,
    /// The directory whose project is meant, when no session is named.
    pub path: Option<String>,
}

/// What became of a person's act on memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemoryActResult {
    /// What happened.
    pub outcome: MemoryOutcome,
    /// The memory it became, merged into, or now is.
    pub memory_id: Option<MemoryId>,
    /// The proposal it was recorded as, if it was.
    pub proposal_id: Option<MemoryProposalId>,
    /// The question asked, when the person must choose a scope.
    pub question_id: Option<MemoryScopeQuestionId>,
    /// Why, when it was rejected or refused; never quoting what was refused.
    pub reason: Option<String>,
}

/// Parameters for [`Method::MemoryForget`]: one of the two.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemoryForgetParams {
    /// A memory, and every proposal that became or merged into it.
    pub memory_id: Option<MemoryId>,
    /// A proposal that became no memory.
    pub proposal_id: Option<MemoryProposalId>,
}

/// Parameters for [`Method::MemoryPin`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemoryPinParams {
    /// Which memory.
    pub memory_id: MemoryId,
}

/// Parameters for [`Method::MemoryCorrect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemoryCorrectParams {
    /// The memory corrected.
    pub memory_id: MemoryId,
    /// What is true instead, in the person's words.
    pub content: String,
}

/// Parameters for [`Method::MemoryAnswerScope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemoryAnswerScopeParams {
    /// Which question.
    pub question_id: MemoryScopeQuestionId,
    /// The answer.
    pub answer: ScopeAnswer,
}

/// Parameters for [`Method::MemoryConsolidate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemoryConsolidateParams {
    /// Which session.
    pub session_id: SessionId,
}

/// Result of [`Method::MemoryConsolidate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemoryConsolidateResult {
    /// Whether anything was consolidated: `false` when the session's work was
    /// consolidated already, or it has done none.
    pub consolidated: bool,
    /// The episode made, if one was.
    pub episode_id: Option<MemoryId>,
    /// Proposals decided.
    pub proposals_decided: u32,
    /// Proposals merged into a memory that already said the same.
    pub duplicates_merged: u32,
    /// Memories expired.
    pub memories_expired: u32,
}

/// Parameters for [`Method::ContextInspect`]: a session, and at most one of a
/// turn or a manifest. Neither means the session's latest manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContextInspectParams {
    /// Which session.
    pub session_id: SessionId,
    /// Its last manifest in this turn.
    pub turn_id: Option<TurnId>,
    /// This manifest.
    pub manifest_id: Option<ContextManifestId>,
}

/// Result of [`Method::ContextInspect`]: one manifest, explained.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContextInspectResult {
    /// The manifest.
    pub manifest_id: ContextManifestId,
    /// Its turn, absent for a host workload's.
    pub turn_id: Option<TurnId>,
    /// When it was compiled.
    pub created_at: Timestamp,
    /// The budget it was compiled under.
    pub budget: ContextBudget,
    /// What it kept, and why.
    pub selected: Vec<ContextFragmentView>,
    /// What it left out, and why.
    pub excluded: Vec<ContextExclusionView>,
    /// Whether the excluded list is all of what was left out.
    pub excluded_coverage: ExclusionCoverage,
    /// The checkpoint it showed, if any.
    pub checkpoint: Option<ContextCheckpointView>,
}

/// How a manifest's window was divided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContextBudget {
    /// The route's whole window.
    pub context_limit: u64,
    /// What was left for context.
    pub input_budget: u64,
    /// What was held back for the answer.
    pub output_reserve: u64,
    /// What the kept fragments cost together.
    pub spent: u64,
    /// The cap on optional fragments it was compiled under, absent for a
    /// manifest written before manifests recorded that cap.
    pub optional_budget: Option<u64>,
}

/// One kept fragment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContextFragmentView {
    /// Where it came from.
    pub source_ref: String,
    /// What it is.
    pub kind: ContextFragmentKind,
    /// Its semantic role when rendered (`semantic_role`).
    pub role: ContextRole,
    /// Its standing among fragments (`context_authority`).
    pub standing: ContextStanding,
    /// Its class (`priority`), absent for a manifest written before manifests
    /// recorded each fragment's class.
    pub class: Option<ContextClass>,
    /// How much of it was rendered.
    pub fidelity: ContextFidelity,
    /// What it cost.
    pub token_cost: u64,
    /// Why it was kept, in the compiler's words.
    pub reason: String,
    /// Why recall chose it, for a memory or a shadow item.
    pub recall: Option<RecallExplanation>,
    /// The content hash it was compiled from, for a fragment that carries
    /// one: a file's, a skill's, or a project instruction file's, which
    /// `context.inspect` shows beside its path. Additive, and absent for one
    /// that cannot go stale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

/// One left-out candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContextExclusionView {
    /// Where it came from.
    pub source_ref: Option<String>,
    /// Why it was left out.
    pub reason: String,
}

/// The checkpoint a manifest showed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContextCheckpointView {
    /// Which.
    pub checkpoint_id: ContextCheckpointId,
    /// Its place among the session's checkpoints, from 1.
    pub sequence: u32,
    /// The last event it covers.
    pub covered_through_event_id: EventId,
}

/// Why recall chose a memory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RecallExplanation {
    /// How it was recalled.
    pub path: RecallPathKind,
    /// The channels the recall ran.
    pub channels: Vec<RecallChannelKind>,
    /// Its rank among the recall's candidates, from 1.
    pub rank: u32,
    /// How many candidates there were.
    pub of: u32,
    /// Its score.
    pub total: f64,
    /// What the score was made of.
    pub components: RecallComponents,
    /// What it lost.
    pub penalties: RecallPenalties,
}

/// A recall score's components (provisional).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[allow(missing_docs)]
pub struct RecallComponents {
    pub exact: f64,
    pub lexical: f64,
    pub semantic: f64,
    pub scope_proximity: f64,
    pub entity_overlap: f64,
    pub task_applicability: f64,
    pub authority: f64,
    pub confidence: f64,
    pub importance: f64,
    pub recency: f64,
}

/// A recall score's penalties.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[allow(missing_docs)]
pub struct RecallPenalties {
    pub contradiction: f64,
    pub stale: f64,
    pub shadow: f64,
    pub not_current: f64,
}

/// Parameters for [`Method::MemoryInspect`]: a memory to show, or a listing's
/// filters.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemoryInspectParams {
    /// Show this memory in full; every other field is then ignored.
    pub memory_id: Option<MemoryId>,
    /// Only memories with a binding of this kind.
    pub scope: Option<MemoryScopeKind>,
    /// Only memories of this kind.
    pub kind: Option<MemoryKind>,
    /// Only memories of this veracity.
    pub veracity: Option<MemoryVeracity>,
    /// Only memories of this currency.
    pub currency: Option<MemoryCurrency>,
    /// Only pinned memories, or only unpinned ones.
    pub pinned: Option<bool>,
    /// At most this many.
    pub limit: Option<u32>,
    /// The page after this memory.
    pub after: Option<MemoryId>,
}

/// Result of [`Method::MemoryInspect`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemoryInspectResult {
    /// The listing, newest first; one memory when one was asked for.
    pub memories: Vec<MemoryView>,
    /// The memory asked for, in full.
    pub detail: Option<MemoryDetailView>,
}

/// One memory, as a person sees it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemoryView {
    /// Which.
    pub memory_id: MemoryId,
    /// What kind of knowledge it is.
    pub kind: MemoryKind,
    /// What it says; absent once forgotten.
    pub content: Option<String>,
    /// Where it applies.
    pub scope: Vec<MemoryScopeBinding>,
    /// Whether it is established.
    pub veracity: MemoryVeracity,
    /// Whether it is current.
    pub currency: MemoryCurrency,
    /// Whether it is pinned.
    pub pinned: bool,
    /// The standing of the step that established it.
    pub authority: EvidenceStanding,
    /// How sure the host is of it (provisional).
    pub confidence: f64,
    /// How much it matters.
    pub importance: f64,
    /// When it was made.
    pub created_at: Timestamp,
    /// When it last changed.
    pub updated_at: Timestamp,
    /// When it was last recalled.
    pub last_accessed_at: Option<Timestamp>,
    /// How often it has been recalled.
    pub access_count: u64,
    /// Whether the person had it forgotten.
    pub forgotten: bool,
}

/// One binding of a memory's scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemoryScopeBinding {
    /// Its kind.
    pub kind: MemoryScopeKind,
    /// What it binds to, absent for `GLOBAL`.
    pub id: Option<String>,
}

/// A memory with what made it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemoryDetailView {
    /// The memory.
    pub memory: MemoryView,
    /// Its evidence.
    pub evidence: Vec<MemoryEvidenceView>,
    /// Its relations, either way.
    pub relations: Vec<MemoryRelationView>,
    /// The curations that made it.
    pub curations: Vec<MemoryCurationView>,
}

/// One evidence edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemoryEvidenceView {
    /// What it is: an event, an artifact or another memory, by identity.
    pub evidence: String,
    /// How it bears on the memory.
    pub relation: EvidenceRelationKind,
    /// Where its support comes from.
    pub authority: EvidenceStanding,
    /// Its independent family.
    pub family: String,
}

/// One relation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemoryRelationView {
    /// From.
    pub source_memory_id: MemoryId,
    /// How.
    pub link: MemoryLink,
    /// To.
    pub target_memory_id: MemoryId,
}

/// One curation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MemoryCurationView {
    /// Which.
    pub curation_id: MemoryCurationId,
    /// The proposal it decided.
    pub proposal_id: MemoryProposalId,
    /// What it decided.
    pub action: CurationDecision,
    /// Who decided.
    pub curator: MemoryCurator,
    /// Why, naming memories and evidence, never quoting content.
    pub reason: String,
    /// When.
    pub decided_at: Timestamp,
}

/// Parameters for [`Method::KernelRestart`].
///
/// The session's person's act, answered at once rather than behind the
/// session's work: an execution running is interrupted, ending `UNKNOWN`, the
/// namespace is saved unless `clean`, and the kernel ends `REQUESTED`, naming
/// who asked; the next kernel starts at the session's next execution, restored
/// from the latest save. With `clean` the saved namespace is set aside,
/// `kernel.namespace.discarded`, and the next kernel restores none of it;
/// nothing is deleted, and it needs no running kernel. The processes the
/// kernel's code started go on. Refused for an archived or deleted session,
/// which has no kernel, and for a second clean restart with no kernel running
/// and nothing saved since the first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct KernelRestartParams {
    /// Which session.
    pub session_id: SessionId,
    /// Set the saved namespace aside, so the next kernel starts empty:
    /// absent or `false` saves it and restores it into the next.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub clean: bool,
}

/// Parameters for [`Method::IntegrationSignIn`].
///
/// The person's act, refused on a connection with no peer identity.
/// The host runs the sign-in a person runs at their terminal with `oath
/// extension login`, listening on `127.0.0.1` for the one callback, and answers
/// once the address is known; the browser's return, the session kept and
/// `integration.signed_in` follow, and wake every call waiting on the
/// integration. **The host opens nothing itself**: the client shows its person
/// the consent and the address. One sign-in at a time per integration: a second
/// request while one is in flight is given the same address. Refused for an
/// integration that does not sign in: a local or an editor's server, a
/// project's not enabled, or one whose credential is not an `OAUTH` binding of
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct IntegrationSignInParams {
    /// The integration, by its extension.
    pub integration_id: oath_core::ids::ExtensionId,
}

/// Result of [`Method::IntegrationSignIn`]: what the person opens and is
/// shown before they do. Never a token: the address carries the attempt's
/// `state` and PKCE challenge, never its verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct IntegrationSignInResult {
    /// The integration, by its extension.
    pub integration_id: oath_core::ids::ExtensionId,
    /// Its configured name.
    pub integration: String,
    /// Its URL: where the host acts as the person once signed in.
    pub url: String,
    /// The authorization server they sign in at.
    pub issuer: String,
    /// The scopes asked for; none asks for the server's default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// What the person is shown, in the host's words, before they open the
    /// address.
    pub consent: Vec<String>,
    /// The authorization address the person opens in their browser.
    pub address: String,
    /// Until when the host's listener waits for the browser to come back.
    pub waits_until: Timestamp,
    /// Whether the sign-in was already in flight, and this is its address.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub already_started: bool,
}

/// Parameters for [`Method::IntegrationSignInDecline`].
///
/// The person's act: each call of theirs that waits on the integration's
/// sign-in, in the session named or every session of theirs, fails definitely,
/// since nothing of it was sent, and its turn goes on, the agent told by the
/// call's result. Refused when no call waits on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct IntegrationSignInDeclineParams {
    /// The integration, by its extension.
    pub integration_id: oath_core::ids::ExtensionId,
    /// The session whose calls are declined; every session of the person's
    /// when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

/// Result of [`Method::IntegrationSignInDecline`]: what the decline ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct IntegrationSignInDeclineResult {
    /// The calls that failed, by operation.
    pub operations: Vec<oath_core::ids::OperationId>,
    /// The sessions whose turns go on.
    pub sessions: Vec<SessionId>,
}

/// Parameters for [`Method::InstructionsAccept`].
///
/// The person's act on authority: the instruction file at `path` in the folder
/// `root`, at `digest`, the digest of the content `instructions.show` gave. Read
/// again through no-follow handles, and refused when `digest` is not the content the
/// host recorded, which is what was shown, or not the file's content now.
/// `path` and `digest` are both required, so a client cannot accept every
/// held-back file of a folder at once, nor one at a digest it never showed: a
/// breaking change for a client written when both were optional, and the
/// host's own clients alone call it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InstructionsAcceptParams {
    /// The folder, an absolute path, as `workspace.trust` names one.
    pub root: String,
    /// The file, relative to the folder.
    pub path: String,
    /// The digest accepted, as `instructions.show` and the snapshot give it.
    pub digest: String,
}

/// Parameters for [`Method::InstructionsShow`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InstructionsShowParams {
    /// The folder, an absolute path, as `workspace.trust` names one.
    pub root: String,
    /// The file, relative to the folder.
    pub path: String,
}

/// Result of [`Method::InstructionsShow`]: an instruction file as the host
/// last read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InstructionsShowResult {
    /// The file, relative to the folder.
    pub path: String,
    /// The digest of the content as last read: what `instructions.accept`
    /// names.
    pub digest: String,
    /// Whether that content is accepted, and so followed.
    pub accepted: bool,
    /// The content as last read; absent when the host kept none, as for a
    /// record written before the host kept what it read, and the file no
    /// longer holds it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// The characters the content holds that no person can see or that
    /// reorder what they see, each once, as code points; absent when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invisible: Vec<String>,
    /// The content last accepted, for a file not accepted, when the host
    /// kept it: what the difference is shown against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_content: Option<String>,
}

/// Parameters for [`Method::DaemonStop`]: none. Who asks is the
/// connection's identified principal, never a field.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DaemonStopParams {}

/// Result of [`Method::DaemonStop`], answered once the wind-down has begun:
/// what the stop is ending. The host then stops accepting work, interrupts each
/// running root turn at its next safe boundary, saves and ends its kernels and
/// ends every sandbox; a client waits for the socket to close to know it has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DaemonStopResult {
    /// The daemon's process.
    pub pid: u32,
    /// The sessions whose running turn the stop interrupts, each continued
    /// at a later start as an interrupted task is; empty when none ran.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interrupting: Vec<SessionId>,
}

/// One instruction file an acceptance names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AcceptedInstruction {
    /// The file, relative to the folder.
    pub path: String,
    /// The digest accepted.
    pub digest: String,
    /// Whether this acceptance recorded it; false when it was accepted at
    /// that digest already.
    pub recorded: bool,
    /// The characters the content accepted holds that no person can see or
    /// that reorder what they see, each once, as code points, so the person
    /// is told what they accepted holds; absent when it holds none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invisible: Vec<String>,
}

/// Result of [`Method::InstructionsAccept`]: each file accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InstructionsAcceptResult {
    /// The files, by path.
    pub accepted: Vec<AcceptedInstruction>,
}

/// Parameters for [`Method::IntegrationToolsAccept`].
///
/// The person's act on authority: the held-back tool `tool` of the MCP
/// integration `integration_id`, at `digest`, its definition's digest as shown;
/// or, with no `tool`, every tool of the integration held back, at `digest`,
/// the digest of that set as `extension.list` shows it
/// (`ExtensionEntry::held_back_digest`). Refused when what was shown changed
/// since, nothing accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct IntegrationToolsAcceptParams {
    /// The integration, by its extension.
    pub integration_id: ExtensionId,
    /// The tool, by its server's name; every one held back when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// The digest the person was shown.
    pub digest: String,
}

/// One tool an acceptance names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AcceptedToolEntry {
    /// The tool, by its server's name.
    pub tool: String,
    /// The digest of the definition accepted.
    pub digest: String,
    /// Whether this acceptance recorded it; false when it was accepted at
    /// that digest already.
    pub recorded: bool,
}

/// Result of [`Method::IntegrationToolsAccept`]: each tool accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct IntegrationToolsAcceptResult {
    /// The integration, by its configured name.
    pub integration: String,
    /// The tools, by name; none when nothing was held back.
    pub accepted: Vec<AcceptedToolEntry>,
}

/// Parameters for [`Method::ApprovalInspect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ApprovalInspectParams {
    /// The approval, as a question names it.
    pub approval_id: oath_core::ids::ApprovalRequestId,
}

/// Result of [`Method::ApprovalInspect`]: the question, and what its call
/// sends whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ApprovalInspectResult {
    /// The question, as the snapshot's pending approval shows it, with
    /// `arguments` joined.
    pub approval: crate::dto::PendingApproval,
    /// Whether it still waits for an answer.
    pub pending: bool,
    /// Everything its call sends, read from the artifact it is stored in
    /// when it was not recorded inline; absent for a question that stalls
    /// no call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sends: Option<ApprovalSends>,
    /// What its call would change of a file, worked out as it was asked about and nothing of it done; absent
    /// for a call that is no patch, and for a change that could not be kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<ApprovalChange>,
}

/// What a question's call would change of a file, worked out as the question was raised and nothing of it
/// done. The call is held to it: a file that is another once it is allowed is left as it is, and the agent is
/// told so.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ApprovalChange {
    /// The file, by its path in its folder, where it is.
    pub path: String,
    /// The path the call names, where a link leads from that to the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub named: Option<String>,
    /// The folder the file is in, where that is the asking agent's own copy and not the session's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy: Option<String>,
    /// Where the file is moved to, where it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moved_to: Option<String>,
    /// Whether it is a file that is not there yet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub creates: bool,
    /// Whether it is taken away.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deletes: bool,
    /// Whether the file holds what looks like a secret, of which nothing is shown here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secret: bool,
    /// Whether the difference could not be kept to be shown here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unkept: bool,
    /// Why the change would not be made, the folder being as it was, in words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// The difference, unified, up to [`ApprovalSends::MAX_BYTES`]; empty where the content stays as it is,
    /// where it is a secret's, and where the change would not be made.
    pub diff: String,
    /// How many of its bytes are left out: zero when it is whole.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub omitted: u64,
}

/// What a question's call sends, whole up to [`ApprovalSends::MAX_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ApprovalSends {
    /// The tool it is a call of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// The arguments, as recorded.
    pub text: String,
    /// How many bytes they are.
    pub size: u64,
    /// How many of those bytes `text` leaves out: zero when it is whole.
    /// Never silently cut.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub omitted: u64,
    /// The artifact they are stored in, when they were not inline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<oath_core::ids::ArtifactId>,
}

impl ApprovalSends {
    /// The most of a call's arguments one answer carries.
    ///
    /// **Provisional.** A model's call is far smaller, and an answer is one
    /// frame of [`crate::transport::MAX_FRAME_BYTES`], which escaping can
    /// multiply text by six: a quarter of a frame is what is sure to fit.
    /// What is past it is counted in `omitted`, with the artifact named.
    pub const MAX_BYTES: usize = 256 * 1024;
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
const fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

/// Result of [`Method::KernelRestart`]: what the restart did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct KernelRestartResult {
    /// The kernel it ended, absent when none was running for the session,
    /// which a plain restart then has nothing to do about.
    pub kernel_id: Option<oath_core::ids::KernelId>,
    /// Whether the namespace was saved before the kernel ended.
    pub saved: bool,
    /// How many names that save kept; zero when nothing was saved.
    pub kept: u64,
    /// How many names it skipped; zero when nothing was saved.
    pub skipped: u64,
    /// Whether the kernel was stopped without a save: it did not finish the
    /// execution it was interrupted in in time, or its turn's save broke it.
    /// For a plain restart the latest save then stands; a clean one sets it
    /// aside, as `discarded_snapshot_id` says.
    pub stopped: bool,
    /// Whether the saved namespace was set aside. `false` for a plain
    /// restart, for a session that has saved nothing, and for a clean
    /// restart of a running kernel whose namespace was set aside already
    /// with nothing saved since.
    pub discarded: bool,
    /// The save set aside, with every save before it, when one was.
    pub discarded_snapshot_id: Option<oath_core::ids::KernelSnapshotId>,
    /// The execution the restart interrupted, by its operation, if its code
    /// was still running when the restart reached it; it ends `UNKNOWN`.
    /// Absent for an execution whose code had finished, its turn saving the
    /// namespace, whose outcome stands.
    pub interrupted_operation_id: Option<OperationId>,
}

/// A typed request, for the methods that have a shape at this milestone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "method", content = "params")]
#[non_exhaustive]
pub enum Request {
    /// See [`Hello`].
    #[serde(rename = "connection.hello")]
    ConnectionHello(Hello),
    /// See [`SessionCreateParams`].
    #[serde(rename = "session.create")]
    SessionCreate(SessionCreateParams),
    /// See [`SessionListParams`].
    #[serde(rename = "session.list")]
    SessionList(SessionListParams),
    /// See [`SessionAttachParams`].
    #[serde(rename = "session.attach")]
    SessionAttach(SessionAttachParams),
    /// See [`SessionDetachParams`].
    #[serde(rename = "session.detach")]
    SessionDetach(SessionDetachParams),
    /// See [`SessionPromptParams`].
    #[serde(rename = "session.prompt")]
    SessionPrompt(SessionPromptParams),
    /// See [`SessionSayParams`].
    #[serde(rename = "session.say")]
    SessionSay(SessionSayParams),
    /// See [`SessionCancelParams`].
    #[serde(rename = "session.cancel")]
    SessionCancel(SessionCancelParams),
    /// See [`SessionResumeParams`].
    #[serde(rename = "session.resume")]
    SessionResume(SessionResumeParams),
    /// See [`SessionPauseParams`].
    #[serde(rename = "session.pause")]
    SessionPause(SessionPauseParams),
    /// See [`SessionArchiveParams`].
    #[serde(rename = "session.archive")]
    SessionArchive(SessionArchiveParams),
    /// See [`SessionUnarchiveParams`].
    #[serde(rename = "session.unarchive")]
    SessionUnarchive(SessionUnarchiveParams),
    /// See [`SessionForkParams`].
    #[serde(rename = "session.fork")]
    SessionFork(SessionForkParams),
    /// See [`SessionDeleteParams`].
    #[serde(rename = "session.delete")]
    SessionDelete(SessionDeleteParams),
    /// See [`SessionRestorePointsParams`].
    #[serde(rename = "session.restore_points")]
    SessionRestorePoints(SessionRestorePointsParams),
    /// See [`SessionUndoParams`].
    #[serde(rename = "session.undo")]
    SessionUndo(SessionUndoParams),
    /// See [`SessionGiveFileParams`].
    #[serde(rename = "session.give_file")]
    SessionGiveFile(SessionGiveFileParams),
    /// See [`TaskInspectParams`].
    #[serde(rename = "task.inspect")]
    TaskInspect(TaskInspectParams),
    /// See [`ArtifactGetParams`].
    #[serde(rename = "artifact.get")]
    ArtifactGet(ArtifactGetParams),
    /// See [`AgentInspectParams`].
    #[serde(rename = "agent.inspect")]
    AgentInspect(AgentInspectParams),
    /// See [`AgentCancelParams`].
    #[serde(rename = "agent.cancel")]
    AgentCancel(AgentCancelParams),
    /// See [`ProgramTaskTellParams`].
    #[serde(rename = "program_task.tell")]
    ProgramTaskTell(ProgramTaskTellParams),
    /// See [`ProgramTaskResumeParams`].
    #[serde(rename = "program_task.resume")]
    ProgramTaskResume(ProgramTaskResumeParams),
    /// See [`ProgramTaskCancelParams`].
    #[serde(rename = "program_task.cancel")]
    ProgramTaskCancel(ProgramTaskCancelParams),
    /// See [`crate::processes::ProcessListParams`].
    #[serde(rename = "process.list")]
    ProcessList(crate::processes::ProcessListParams),
    /// See [`crate::processes::ProcessLookParams`].
    #[serde(rename = "process.look")]
    ProcessLook(crate::processes::ProcessLookParams),
    /// See [`crate::processes::ProcessActParams`].
    #[serde(rename = "process.act")]
    ProcessAct(crate::processes::ProcessActParams),
    /// See [`crate::processes::ProcessTypeParams`].
    #[serde(rename = "process.type")]
    ProcessType(crate::processes::ProcessTypeParams),
    /// See [`crate::watching::BrowserListParams`].
    #[serde(rename = "browser.list")]
    BrowserList(crate::watching::BrowserListParams),
    /// See [`crate::watching::BrowserLookParams`].
    #[serde(rename = "browser.look")]
    BrowserLook(crate::watching::BrowserLookParams),
    /// See [`crate::watching::BrowserNamedParams`].
    #[serde(rename = "browser.take_over")]
    BrowserTakeOver(crate::watching::BrowserNamedParams),
    /// See [`crate::watching::BrowserNamedParams`].
    #[serde(rename = "browser.give_back")]
    BrowserGiveBack(crate::watching::BrowserGiveBackParams),
    /// See [`crate::watching::BrowserInputParams`].
    #[serde(rename = "browser.input")]
    BrowserInput(crate::watching::BrowserInputParams),
    /// See [`crate::watching::BrowserNamedParams`].
    #[serde(rename = "browser.end")]
    BrowserEnd(crate::watching::BrowserNamedParams),
    /// See [`ChangesetInspectParams`].
    #[serde(rename = "changeset.inspect")]
    ChangesetInspect(ChangesetInspectParams),
    /// See [`ChangesetPublishParams`].
    #[serde(rename = "changeset.publish")]
    ChangesetPublish(ChangesetPublishParams),
    /// See [`ChangesetRejectParams`].
    #[serde(rename = "changeset.reject")]
    ChangesetReject(ChangesetRejectParams),
    /// See [`ApprovalResolveParams`].
    #[serde(rename = "approval.resolve")]
    ApprovalResolve(ApprovalResolveParams),
    /// See [`QuestionAnswerParams`].
    #[serde(rename = "question.answer")]
    QuestionAnswer(QuestionAnswerParams),
    /// See [`QuestionDeclineParams`].
    #[serde(rename = "question.decline")]
    QuestionDecline(QuestionDeclineParams),
    /// See [`PolicyExplainParams`].
    #[serde(rename = "policy.explain")]
    PolicyExplain(PolicyExplainParams),
    /// See [`WorkspaceTrustParams`].
    #[serde(rename = "workspace.trust")]
    WorkspaceTrust(WorkspaceTrustParams),
    /// See [`WorkspaceTrustParams`].
    #[serde(rename = "workspace.untrust")]
    WorkspaceUntrust(WorkspaceTrustParams),
    /// See [`GrantRevokeParams`].
    #[serde(rename = "grant.revoke")]
    GrantRevoke(GrantRevokeParams),
    /// See [`GrantListParams`].
    #[serde(rename = "grant.list")]
    GrantList(GrantListParams),
    /// See [`PolicyRulesParams`].
    #[serde(rename = "policy.rules")]
    PolicyRules(PolicyRulesParams),
    /// See [`PolicyRuleRevokeParams`].
    #[serde(rename = "policy.rule.revoke")]
    PolicyRuleRevoke(PolicyRuleRevokeParams),
    /// See [`OperationResolveParams`].
    #[serde(rename = "operation.resolve")]
    OperationResolve(OperationResolveParams),
    /// See [`ApprovalPresentParams`].
    #[serde(rename = "approval.present")]
    ApprovalPresent(ApprovalPresentParams),
    /// See [`SessionOfferServersParams`].
    #[serde(rename = "session.offer_servers")]
    SessionOfferServers(SessionOfferServersParams),
    /// See [`ModelListParams`].
    #[serde(rename = "model.list")]
    ModelList(ModelListParams),
    /// See [`ModelStatusParams`].
    #[serde(rename = "model.status")]
    ModelStatus(ModelStatusParams),
    /// See [`ConfigInspectParams`].
    #[serde(rename = "config.inspect")]
    ConfigInspect(ConfigInspectParams),
    /// See [`ConfigReloadParams`].
    #[serde(rename = "config.reload")]
    ConfigReload(ConfigReloadParams),
    /// See [`SettingProposalsParams`].
    #[serde(rename = "setting.proposals")]
    SettingProposals(SettingProposalsParams),
    /// See [`SettingAnswerParams`].
    #[serde(rename = "setting.answer")]
    SettingAnswer(SettingAnswerParams),
    /// See [`SettingCheckParams`].
    #[serde(rename = "setting.check")]
    SettingCheck(SettingCheckParams),
    /// See [`SessionCloseParams`].
    #[serde(rename = "session.close")]
    SessionClose(SessionCloseParams),
    /// See [`SessionPinRouteParams`].
    #[serde(rename = "session.pin_route")]
    SessionPinRoute(SessionPinRouteParams),
    /// See [`SessionUnpinRouteParams`].
    #[serde(rename = "session.unpin_route")]
    SessionUnpinRoute(SessionUnpinRouteParams),
    /// See [`SessionSetReasoningParams`].
    #[serde(rename = "session.set_reasoning")]
    SessionSetReasoning(SessionSetReasoningParams),
    /// See [`SessionSetSpeedParams`].
    #[serde(rename = "session.set_speed")]
    SessionSetSpeed(SessionSetSpeedParams),
    /// See [`SessionSetTitleParams`].
    #[serde(rename = "session.set_title")]
    SessionSetTitle(SessionSetTitleParams),
    /// See [`MemoryRememberParams`].
    #[serde(rename = "memory.remember")]
    MemoryRemember(MemoryRememberParams),
    /// See [`MemoryForgetParams`].
    #[serde(rename = "memory.forget")]
    MemoryForget(MemoryForgetParams),
    /// See [`MemoryPinParams`].
    #[serde(rename = "memory.pin")]
    MemoryPin(MemoryPinParams),
    /// See [`MemoryCorrectParams`].
    #[serde(rename = "memory.correct")]
    MemoryCorrect(MemoryCorrectParams),
    /// See [`MemoryAnswerScopeParams`].
    #[serde(rename = "memory.answer_scope")]
    MemoryAnswerScope(MemoryAnswerScopeParams),
    /// See [`MemoryConsolidateParams`].
    #[serde(rename = "memory.consolidate")]
    MemoryConsolidate(MemoryConsolidateParams),
    /// See [`ContextInspectParams`].
    #[serde(rename = "context.inspect")]
    ContextInspect(ContextInspectParams),
    /// See [`MemoryInspectParams`].
    #[serde(rename = "memory.inspect")]
    MemoryInspect(MemoryInspectParams),
    /// See [`ExtensionListParams`].
    #[serde(rename = "extension.list")]
    ExtensionList(ExtensionListParams),
    /// See [`ExtensionEnableParams`].
    #[serde(rename = "extension.enable")]
    ExtensionEnable(ExtensionEnableParams),
    /// See [`ExtensionDisableParams`].
    #[serde(rename = "extension.disable")]
    ExtensionDisable(ExtensionDisableParams),
    /// See [`ExtensionFetchCardParams`].
    #[serde(rename = "extension.fetch_card")]
    ExtensionFetchCard(ExtensionFetchCardParams),
    /// See [`KernelRestartParams`].
    #[serde(rename = "kernel.restart")]
    KernelRestart(KernelRestartParams),
    /// See [`IntegrationSignInParams`].
    #[serde(rename = "integration.sign_in")]
    IntegrationSignIn(IntegrationSignInParams),
    /// See [`IntegrationSignInDeclineParams`].
    #[serde(rename = "integration.sign_in.decline")]
    IntegrationSignInDecline(IntegrationSignInDeclineParams),
    /// See [`InstructionsAcceptParams`].
    #[serde(rename = "instructions.accept")]
    InstructionsAccept(InstructionsAcceptParams),
    /// See [`InstructionsShowParams`].
    #[serde(rename = "instructions.show")]
    InstructionsShow(InstructionsShowParams),
    /// See [`ApprovalInspectParams`].
    #[serde(rename = "approval.inspect")]
    ApprovalInspect(ApprovalInspectParams),
    /// See [`IntegrationToolsAcceptParams`].
    #[serde(rename = "integration.tools.accept")]
    IntegrationToolsAccept(IntegrationToolsAcceptParams),
    /// See [`DaemonStopParams`].
    #[serde(rename = "daemon.stop")]
    DaemonStop(DaemonStopParams),
}

impl Request {
    /// Which method this request is.
    #[must_use]
    pub const fn method(&self) -> Method {
        match self {
            Self::ConnectionHello(_) => Method::ConnectionHello,
            Self::SessionCreate(_) => Method::SessionCreate,
            Self::SessionList(_) => Method::SessionList,
            Self::SessionAttach(_) => Method::SessionAttach,
            Self::SessionDetach(_) => Method::SessionDetach,
            Self::SessionPrompt(_) => Method::SessionPrompt,
            Self::SessionSay(_) => Method::SessionSay,
            Self::SessionCancel(_) => Method::SessionCancel,
            Self::SessionResume(_) => Method::SessionResume,
            Self::SessionPause(_) => Method::SessionPause,
            Self::SessionArchive(_) => Method::SessionArchive,
            Self::SessionUnarchive(_) => Method::SessionUnarchive,
            Self::SessionFork(_) => Method::SessionFork,
            Self::SessionDelete(_) => Method::SessionDelete,
            Self::SessionRestorePoints(_) => Method::SessionRestorePoints,
            Self::SessionUndo(_) => Method::SessionUndo,
            Self::SessionGiveFile(_) => Method::SessionGiveFile,
            Self::TaskInspect(_) => Method::TaskInspect,
            Self::ArtifactGet(_) => Method::ArtifactGet,
            Self::AgentInspect(_) => Method::AgentInspect,
            Self::AgentCancel(_) => Method::AgentCancel,
            Self::ProgramTaskTell(_) => Method::ProgramTaskTell,
            Self::ProgramTaskResume(_) => Method::ProgramTaskResume,
            Self::ProgramTaskCancel(_) => Method::ProgramTaskCancel,
            Self::ProcessList(_) => Method::ProcessList,
            Self::ProcessLook(_) => Method::ProcessLook,
            Self::ProcessAct(_) => Method::ProcessAct,
            Self::ProcessType(_) => Method::ProcessType,
            Self::BrowserList(_) => Method::BrowserList,
            Self::BrowserLook(_) => Method::BrowserLook,
            Self::BrowserTakeOver(_) => Method::BrowserTakeOver,
            Self::BrowserGiveBack(_) => Method::BrowserGiveBack,
            Self::BrowserInput(_) => Method::BrowserInput,
            Self::BrowserEnd(_) => Method::BrowserEnd,
            Self::ChangesetInspect(_) => Method::ChangesetInspect,
            Self::ChangesetPublish(_) => Method::ChangesetPublish,
            Self::ChangesetReject(_) => Method::ChangesetReject,
            Self::ApprovalResolve(_) => Method::ApprovalResolve,
            Self::QuestionAnswer(_) => Method::QuestionAnswer,
            Self::QuestionDecline(_) => Method::QuestionDecline,
            Self::PolicyExplain(_) => Method::PolicyExplain,
            Self::WorkspaceTrust(_) => Method::WorkspaceTrust,
            Self::WorkspaceUntrust(_) => Method::WorkspaceUntrust,
            Self::GrantRevoke(_) => Method::GrantRevoke,
            Self::GrantList(_) => Method::GrantList,
            Self::PolicyRules(_) => Method::PolicyRules,
            Self::PolicyRuleRevoke(_) => Method::PolicyRuleRevoke,
            Self::OperationResolve(_) => Method::OperationResolve,
            Self::ApprovalPresent(_) => Method::ApprovalPresent,
            Self::SessionOfferServers(_) => Method::SessionOfferServers,
            Self::ModelList(_) => Method::ModelList,
            Self::ModelStatus(_) => Method::ModelStatus,
            Self::ConfigInspect(_) => Method::ConfigInspect,
            Self::ConfigReload(_) => Method::ConfigReload,
            Self::SettingProposals(_) => Method::SettingProposals,
            Self::SettingAnswer(_) => Method::SettingAnswer,
            Self::SettingCheck(_) => Method::SettingCheck,
            Self::SessionClose(_) => Method::SessionClose,
            Self::SessionPinRoute(_) => Method::SessionPinRoute,
            Self::SessionUnpinRoute(_) => Method::SessionUnpinRoute,
            Self::SessionSetReasoning(_) => Method::SessionSetReasoning,
            Self::SessionSetSpeed(_) => Method::SessionSetSpeed,
            Self::SessionSetTitle(_) => Method::SessionSetTitle,
            Self::MemoryRemember(_) => Method::MemoryRemember,
            Self::MemoryForget(_) => Method::MemoryForget,
            Self::MemoryPin(_) => Method::MemoryPin,
            Self::MemoryCorrect(_) => Method::MemoryCorrect,
            Self::MemoryAnswerScope(_) => Method::MemoryAnswerScope,
            Self::MemoryConsolidate(_) => Method::MemoryConsolidate,
            Self::ContextInspect(_) => Method::ContextInspect,
            Self::MemoryInspect(_) => Method::MemoryInspect,
            Self::ExtensionList(_) => Method::ExtensionList,
            Self::ExtensionEnable(_) => Method::ExtensionEnable,
            Self::ExtensionDisable(_) => Method::ExtensionDisable,
            Self::ExtensionFetchCard(_) => Method::ExtensionFetchCard,
            Self::KernelRestart(_) => Method::KernelRestart,
            Self::IntegrationSignIn(_) => Method::IntegrationSignIn,
            Self::IntegrationSignInDecline(_) => Method::IntegrationSignInDecline,
            Self::InstructionsAccept(_) => Method::InstructionsAccept,
            Self::InstructionsShow(_) => Method::InstructionsShow,
            Self::ApprovalInspect(_) => Method::ApprovalInspect,
            Self::IntegrationToolsAccept(_) => Method::IntegrationToolsAccept,
            Self::DaemonStop(_) => Method::DaemonStop,
        }
    }

    /// Whether the request acts on authority, and so needs a connection whose
    /// principal the host identified. Answering an approval, trusting or
    /// untrusting a workspace and revoking a grant are acts a person takes; a
    /// connection with no peer identity takes none of them. So are closing a
    /// session and every act on memory, which are the person's own, and
    /// enabling or disabling an extension.
    #[must_use]
    pub const fn acts_on_authority(&self) -> bool {
        matches!(
            self,
            Self::ApprovalResolve(_)
                // Answering a question is the session's person's act, which
                // grants nothing.
                | Self::QuestionAnswer(_)
                | Self::WorkspaceTrust(_)
                | Self::WorkspaceUntrust(_)
                | Self::GrantRevoke(_)
                // Withdrawing a standing rule is the person's act on their
                // own authority.
                | Self::PolicyRuleRevoke(_)
                | Self::OperationResolve(_)
                // Not an act on authority, but the person's: presenting
                // their question is their client's account of them.
                | Self::ApprovalPresent(_)
                // Offering servers is the session's person's act, whose
                // headers they hold.
                | Self::SessionOfferServers(_)
                | Self::SessionClose(_)
                // Pausing, archiving and unarchiving are the person's acts
                // on their own session.
                | Self::SessionPause(_)
                | Self::SessionArchive(_)
                | Self::SessionUnarchive(_)
                // Forking reads the whole of a session's history into a new
                // one, so it is the session's person's act too.
                | Self::SessionFork(_)
                // Deleting is the most final act on a session, and its
                // person's alone.
                | Self::SessionDelete(_)
                // Undoing puts back the person's folder and takes their
                // conversation back, and a preview reads what any of it
                // would touch: the session's person's act alone.
                | Self::SessionUndo(_)
                // What it gives is read as the person reads it.
                | Self::SessionGiveFile(_)
                | Self::SessionPinRoute(_)
                | Self::SessionUnpinRoute(_)
                // The level a session's turns prefer and how fast its calls are
                // served are its person's to set, as its pin is.
                | Self::SessionSetReasoning(_)
                | Self::SessionSetSpeed(_)
                // And so is what it is called.
                | Self::SessionSetTitle(_)
                | Self::MemoryRemember(_)
                | Self::MemoryForget(_)
                | Self::MemoryPin(_)
                | Self::MemoryCorrect(_)
                | Self::MemoryAnswerScope(_)
                | Self::MemoryConsolidate(_)
                | Self::ExtensionEnable(_)
                | Self::ExtensionDisable(_)
                // Reading a remote agent's card again can undo a person's
                // enable of the last.
                | Self::ExtensionFetchCard(_)
                // What an agent keeps running, what it prints and its end are its session's
                // person's.
                | Self::ProcessList(_)
                | Self::ProcessLook(_)
                | Self::ProcessAct(_)
                | Self::ProcessType(_)
                // What an agent's browser shows is its person's to see, as it may be theirs, and
                // their hands in one are.
                | Self::BrowserList(_)
                | Self::BrowserLook(_)
                | Self::BrowserTakeOver(_)
                | Self::BrowserGiveBack(_)
                | Self::BrowserInput(_)
                | Self::BrowserEnd(_)
                // Restarting a kernel is the session's person's act, recorded
                // with who asked.
                | Self::KernelRestart(_)
                // Signing in is the person's consent, and declining ends
                // their waiting calls.
                | Self::IntegrationSignIn(_)
                | Self::IntegrationSignInDecline(_)
                // Accepting an instruction file makes its words direct the
                // agents of its folder.
                | Self::InstructionsAccept(_)
                // Accepting a tool's definition offers it to the models of
                // every session again, and lets a person's standing answers
                // for it cover it.
                | Self::IntegrationToolsAccept(_)
                // Stopping the daemon is an act on the host by its user.
                | Self::DaemonStop(_)
        )
    }
}

/// A typed response, matching [`Request`].
///
/// `PartialEq` only: an inspection's scores are numbers with fractions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "method", content = "result")]
#[non_exhaustive]
pub enum Response {
    /// See [`HelloResult`].
    #[serde(rename = "connection.hello")]
    ConnectionHello(HelloResult),
    /// See [`SessionCreateResult`].
    #[serde(rename = "session.create")]
    SessionCreate(SessionCreateResult),
    /// See [`SessionListResult`].
    #[serde(rename = "session.list")]
    SessionList(SessionListResult),
    /// See [`SessionAttachResult`].
    #[serde(rename = "session.attach")]
    SessionAttach(Box<SessionAttachResult>),
    /// Detaching returns nothing; the session is unaffected.
    #[serde(rename = "session.detach")]
    SessionDetach,
    /// See [`SessionPromptResult`].
    #[serde(rename = "session.prompt")]
    SessionPrompt(SessionPromptResult),
    /// See [`SessionSayResult`].
    #[serde(rename = "session.say")]
    SessionSay(SessionSayResult),
    /// Cancelling returns nothing; the outcome arrives as events.
    #[serde(rename = "session.cancel")]
    SessionCancel,
    /// Resuming returns nothing; the resumed turn's events say what happened.
    #[serde(rename = "session.resume")]
    SessionResume,
    /// See [`SessionPauseResult`].
    #[serde(rename = "session.pause")]
    SessionPause(SessionPauseResult),
    /// See [`SessionArchiveResult`].
    #[serde(rename = "session.archive")]
    SessionArchive(SessionArchiveResult),
    /// See [`SessionUnarchiveResult`].
    #[serde(rename = "session.unarchive")]
    SessionUnarchive(SessionUnarchiveResult),
    /// See [`SessionForkResult`].
    #[serde(rename = "session.fork")]
    SessionFork(Box<SessionForkResult>),
    /// See [`SessionDeleteResult`].
    #[serde(rename = "session.delete")]
    SessionDelete(Box<SessionDeleteResult>),
    /// See [`crate::dto::RestorePointListing`].
    #[serde(rename = "session.restore_points")]
    SessionRestorePoints(Box<crate::dto::RestorePointListing>),
    /// See [`SessionUndoResult`].
    #[serde(rename = "session.undo")]
    SessionUndo(SessionUndoResult),
    /// See [`SessionGiveFileResult`].
    #[serde(rename = "session.give_file")]
    SessionGiveFile(SessionGiveFileResult),
    /// See [`TaskInspectResult`].
    #[serde(rename = "task.inspect")]
    TaskInspect(TaskInspectResult),
    /// See [`ArtifactGetResult`].
    #[serde(rename = "artifact.get")]
    ArtifactGet(ArtifactGetResult),
    /// See [`AgentInspectResult`].
    #[serde(rename = "agent.inspect")]
    AgentInspect(Box<AgentInspectResult>),
    /// See [`AgentCancelResult`].
    #[serde(rename = "agent.cancel")]
    AgentCancel(AgentCancelResult),
    /// See [`ProgramTaskReachedResult`].
    #[serde(rename = "program_task.tell")]
    ProgramTaskTell(ProgramTaskReachedResult),
    /// See [`ProgramTaskReachedResult`].
    #[serde(rename = "program_task.resume")]
    ProgramTaskResume(ProgramTaskReachedResult),
    /// See [`ProgramTaskCancelResult`].
    #[serde(rename = "program_task.cancel")]
    ProgramTaskCancel(ProgramTaskCancelResult),
    /// See [`crate::processes::ProcessListResult`].
    #[serde(rename = "process.list")]
    ProcessList(crate::processes::ProcessListResult),
    /// See [`crate::processes::ProcessLookResult`].
    #[serde(rename = "process.look")]
    ProcessLook(crate::processes::ProcessLookResult),
    /// See [`crate::processes::ProcessActResult`].
    #[serde(rename = "process.act")]
    ProcessAct(crate::processes::ProcessActResult),
    /// See [`crate::processes::ProcessTypeResult`].
    #[serde(rename = "process.type")]
    ProcessType(crate::processes::ProcessTypeResult),
    /// See [`crate::watching::BrowserListResult`].
    #[serde(rename = "browser.list")]
    BrowserList(crate::watching::BrowserListResult),
    /// See [`crate::watching::BrowserLookResult`].
    #[serde(rename = "browser.look")]
    BrowserLook(crate::watching::BrowserLookResult),
    /// See [`crate::watching::BrowserTakeOverResult`].
    #[serde(rename = "browser.take_over")]
    BrowserTakeOver(crate::watching::BrowserTakeOverResult),
    /// See [`crate::watching::BrowserGiveBackResult`].
    #[serde(rename = "browser.give_back")]
    BrowserGiveBack(crate::watching::BrowserGiveBackResult),
    /// See [`crate::watching::BrowserInputResult`].
    #[serde(rename = "browser.input")]
    BrowserInput(crate::watching::BrowserInputResult),
    /// See [`crate::watching::BrowserEndResult`].
    #[serde(rename = "browser.end")]
    BrowserEnd(crate::watching::BrowserEndResult),
    /// See [`ChangesetInspectResult`].
    #[serde(rename = "changeset.inspect")]
    ChangesetInspect(Box<ChangesetInspectResult>),
    /// See [`ChangesetPublishResult`].
    #[serde(rename = "changeset.publish")]
    ChangesetPublish(ChangesetPublishResult),
    /// Rejecting returns nothing; `changeset.rejected` records it.
    #[serde(rename = "changeset.reject")]
    ChangesetReject,
    /// See [`ApprovalResolveResult`].
    #[serde(rename = "approval.resolve")]
    ApprovalResolve(ApprovalResolveResult),
    /// See [`QuestionAnswerResult`].
    #[serde(rename = "question.answer")]
    QuestionAnswer(QuestionAnswerResult),
    /// See [`QuestionAnswerResult`]: declining is an answer, and is answered as one.
    #[serde(rename = "question.decline")]
    QuestionDecline(QuestionAnswerResult),
    /// See [`PolicyExplainResult`].
    #[serde(rename = "policy.explain")]
    PolicyExplain(PolicyExplainResult),
    /// See [`WorkspaceTrustResult`].
    #[serde(rename = "workspace.trust")]
    WorkspaceTrust(WorkspaceTrustResult),
    /// See [`WorkspaceUntrustResult`].
    #[serde(rename = "workspace.untrust")]
    WorkspaceUntrust(WorkspaceUntrustResult),
    /// Revoking returns nothing; the record says what happened.
    #[serde(rename = "grant.revoke")]
    GrantRevoke,
    /// See [`GrantListResult`].
    #[serde(rename = "grant.list")]
    GrantList(GrantListResult),
    /// See [`PolicyRulesResult`].
    #[serde(rename = "policy.rules")]
    PolicyRules(PolicyRulesResult),
    /// See [`PolicyRuleRevokeResult`].
    #[serde(rename = "policy.rule.revoke")]
    PolicyRuleRevoke(PolicyRuleRevokeResult),
    /// See [`OperationResolveResult`].
    #[serde(rename = "operation.resolve")]
    OperationResolve(OperationResolveResult),
    /// Presenting returns nothing; the record says what happened.
    #[serde(rename = "approval.present")]
    ApprovalPresent,
    /// See [`SessionOfferServersResult`].
    #[serde(rename = "session.offer_servers")]
    SessionOfferServers(SessionOfferServersResult),
    /// See [`ModelListResult`].
    #[serde(rename = "model.list")]
    ModelList(ModelListResult),
    /// See [`ModelStatusResult`].
    #[serde(rename = "model.status")]
    ModelStatus(ModelStatusResult),
    /// See [`ConfigInspectResult`].
    #[serde(rename = "config.inspect")]
    ConfigInspect(ConfigInspectResult),
    /// See [`ConfigReloadResult`].
    #[serde(rename = "config.reload")]
    ConfigReload(ConfigReloadResult),
    /// See [`SettingProposalsResult`].
    #[serde(rename = "setting.proposals")]
    SettingProposals(SettingProposalsResult),
    /// See [`SettingAnswerResult`].
    #[serde(rename = "setting.answer")]
    SettingAnswer(SettingAnswerResult),
    /// See [`SettingCheckResult`].
    #[serde(rename = "setting.check")]
    SettingCheck(SettingCheckResult),
    /// See [`SessionCloseResult`].
    #[serde(rename = "session.close")]
    SessionClose(SessionCloseResult),
    /// See [`SessionPinRouteResult`].
    #[serde(rename = "session.pin_route")]
    SessionPinRoute(SessionPinRouteResult),
    /// See [`SessionUnpinRouteResult`].
    #[serde(rename = "session.unpin_route")]
    SessionUnpinRoute(SessionUnpinRouteResult),
    /// See [`SessionSetReasoningResult`].
    #[serde(rename = "session.set_reasoning")]
    SessionSetReasoning(SessionSetReasoningResult),
    /// See [`SessionSetSpeedResult`].
    #[serde(rename = "session.set_speed")]
    SessionSetSpeed(SessionSetSpeedResult),
    /// See [`SessionSetTitleResult`].
    #[serde(rename = "session.set_title")]
    SessionSetTitle(SessionSetTitleResult),
    /// See [`MemoryActResult`].
    #[serde(rename = "memory.remember")]
    MemoryRemember(MemoryActResult),
    /// Forgetting returns nothing; `memory.forgotten` records it.
    #[serde(rename = "memory.forget")]
    MemoryForget,
    /// Pinning returns nothing; the memory's record says what happened.
    #[serde(rename = "memory.pin")]
    MemoryPin,
    /// See [`MemoryActResult`].
    #[serde(rename = "memory.correct")]
    MemoryCorrect(MemoryActResult),
    /// See [`MemoryActResult`].
    #[serde(rename = "memory.answer_scope")]
    MemoryAnswerScope(MemoryActResult),
    /// See [`MemoryConsolidateResult`].
    #[serde(rename = "memory.consolidate")]
    MemoryConsolidate(MemoryConsolidateResult),
    /// See [`ContextInspectResult`].
    #[serde(rename = "context.inspect")]
    ContextInspect(Box<ContextInspectResult>),
    /// See [`MemoryInspectResult`].
    #[serde(rename = "memory.inspect")]
    MemoryInspect(MemoryInspectResult),
    /// See [`ExtensionListResult`].
    #[serde(rename = "extension.list")]
    ExtensionList(ExtensionListResult),
    /// See [`ExtensionEnablementResult`].
    #[serde(rename = "extension.enable")]
    ExtensionEnable(Box<ExtensionEnablementResult>),
    /// See [`ExtensionEnablementResult`].
    #[serde(rename = "extension.disable")]
    ExtensionDisable(Box<ExtensionEnablementResult>),
    /// See [`ExtensionFetchCardResult`].
    #[serde(rename = "extension.fetch_card")]
    ExtensionFetchCard(Box<ExtensionFetchCardResult>),
    /// See [`KernelRestartResult`].
    #[serde(rename = "kernel.restart")]
    KernelRestart(KernelRestartResult),
    /// See [`IntegrationSignInResult`].
    #[serde(rename = "integration.sign_in")]
    IntegrationSignIn(IntegrationSignInResult),
    /// See [`IntegrationSignInDeclineResult`].
    #[serde(rename = "integration.sign_in.decline")]
    IntegrationSignInDecline(IntegrationSignInDeclineResult),
    /// See [`InstructionsAcceptResult`].
    #[serde(rename = "instructions.accept")]
    InstructionsAccept(InstructionsAcceptResult),
    /// See [`InstructionsShowResult`].
    #[serde(rename = "instructions.show")]
    InstructionsShow(Box<InstructionsShowResult>),
    /// See [`ApprovalInspectResult`].
    #[serde(rename = "approval.inspect")]
    ApprovalInspect(Box<ApprovalInspectResult>),
    /// See [`IntegrationToolsAcceptResult`].
    #[serde(rename = "integration.tools.accept")]
    IntegrationToolsAccept(IntegrationToolsAcceptResult),
    /// See [`DaemonStopResult`].
    #[serde(rename = "daemon.stop")]
    DaemonStop(DaemonStopResult),
}

impl Response {
    /// Which method this answers.
    #[must_use]
    pub const fn method(&self) -> Method {
        match self {
            Self::ConnectionHello(_) => Method::ConnectionHello,
            Self::SessionCreate(_) => Method::SessionCreate,
            Self::SessionList(_) => Method::SessionList,
            Self::SessionAttach(_) => Method::SessionAttach,
            Self::SessionDetach => Method::SessionDetach,
            Self::SessionPrompt(_) => Method::SessionPrompt,
            Self::SessionSay(_) => Method::SessionSay,
            Self::SessionCancel => Method::SessionCancel,
            Self::SessionResume => Method::SessionResume,
            Self::SessionPause(_) => Method::SessionPause,
            Self::SessionArchive(_) => Method::SessionArchive,
            Self::SessionUnarchive(_) => Method::SessionUnarchive,
            Self::SessionFork(_) => Method::SessionFork,
            Self::SessionDelete(_) => Method::SessionDelete,
            Self::SessionRestorePoints(_) => Method::SessionRestorePoints,
            Self::SessionUndo(_) => Method::SessionUndo,
            Self::SessionGiveFile(_) => Method::SessionGiveFile,
            Self::TaskInspect(_) => Method::TaskInspect,
            Self::ArtifactGet(_) => Method::ArtifactGet,
            Self::AgentInspect(_) => Method::AgentInspect,
            Self::AgentCancel(_) => Method::AgentCancel,
            Self::ProgramTaskTell(_) => Method::ProgramTaskTell,
            Self::ProgramTaskResume(_) => Method::ProgramTaskResume,
            Self::ProgramTaskCancel(_) => Method::ProgramTaskCancel,
            Self::ProcessList(_) => Method::ProcessList,
            Self::ProcessLook(_) => Method::ProcessLook,
            Self::ProcessAct(_) => Method::ProcessAct,
            Self::ProcessType(_) => Method::ProcessType,
            Self::BrowserList(_) => Method::BrowserList,
            Self::BrowserLook(_) => Method::BrowserLook,
            Self::BrowserTakeOver(_) => Method::BrowserTakeOver,
            Self::BrowserGiveBack(_) => Method::BrowserGiveBack,
            Self::BrowserInput(_) => Method::BrowserInput,
            Self::BrowserEnd(_) => Method::BrowserEnd,
            Self::ChangesetInspect(_) => Method::ChangesetInspect,
            Self::ChangesetPublish(_) => Method::ChangesetPublish,
            Self::ChangesetReject => Method::ChangesetReject,
            Self::ApprovalResolve(_) => Method::ApprovalResolve,
            Self::QuestionAnswer(_) => Method::QuestionAnswer,
            Self::QuestionDecline(_) => Method::QuestionDecline,
            Self::PolicyExplain(_) => Method::PolicyExplain,
            Self::WorkspaceTrust(_) => Method::WorkspaceTrust,
            Self::WorkspaceUntrust(_) => Method::WorkspaceUntrust,
            Self::GrantRevoke => Method::GrantRevoke,
            Self::GrantList(_) => Method::GrantList,
            Self::PolicyRules(_) => Method::PolicyRules,
            Self::PolicyRuleRevoke(_) => Method::PolicyRuleRevoke,
            Self::SessionOfferServers(_) => Method::SessionOfferServers,
            Self::ModelList(_) => Method::ModelList,
            Self::ModelStatus(_) => Method::ModelStatus,
            Self::ConfigInspect(_) => Method::ConfigInspect,
            Self::ConfigReload(_) => Method::ConfigReload,
            Self::SettingProposals(_) => Method::SettingProposals,
            Self::SettingAnswer(_) => Method::SettingAnswer,
            Self::SettingCheck(_) => Method::SettingCheck,
            Self::ApprovalPresent => Method::ApprovalPresent,
            Self::OperationResolve(_) => Method::OperationResolve,
            Self::SessionClose(_) => Method::SessionClose,
            Self::SessionPinRoute(_) => Method::SessionPinRoute,
            Self::SessionUnpinRoute(_) => Method::SessionUnpinRoute,
            Self::SessionSetReasoning(_) => Method::SessionSetReasoning,
            Self::SessionSetSpeed(_) => Method::SessionSetSpeed,
            Self::SessionSetTitle(_) => Method::SessionSetTitle,
            Self::MemoryRemember(_) => Method::MemoryRemember,
            Self::MemoryForget => Method::MemoryForget,
            Self::MemoryPin => Method::MemoryPin,
            Self::MemoryCorrect(_) => Method::MemoryCorrect,
            Self::MemoryAnswerScope(_) => Method::MemoryAnswerScope,
            Self::MemoryConsolidate(_) => Method::MemoryConsolidate,
            Self::ContextInspect(_) => Method::ContextInspect,
            Self::MemoryInspect(_) => Method::MemoryInspect,
            Self::ExtensionList(_) => Method::ExtensionList,
            Self::ExtensionEnable(_) => Method::ExtensionEnable,
            Self::ExtensionDisable(_) => Method::ExtensionDisable,
            Self::ExtensionFetchCard(_) => Method::ExtensionFetchCard,
            Self::KernelRestart(_) => Method::KernelRestart,
            Self::IntegrationSignIn(_) => Method::IntegrationSignIn,
            Self::IntegrationSignInDecline(_) => Method::IntegrationSignInDecline,
            Self::InstructionsAccept(_) => Method::InstructionsAccept,
            Self::InstructionsShow(_) => Method::InstructionsShow,
            Self::ApprovalInspect(_) => Method::ApprovalInspect,
            Self::IntegrationToolsAccept(_) => Method::IntegrationToolsAccept,
            Self::DaemonStop(_) => Method::DaemonStop,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_method_name_round_trips_and_is_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for method in Method::all() {
            let name = method.as_str();
            assert!(seen.insert(name), "duplicate method name {name}");
            let json = serde_json::to_string(method).unwrap();
            assert_eq!(json, format!("\"{name}\""));
            assert_eq!(serde_json::from_str::<Method>(&json).unwrap(), *method);
        }
    }

    #[test]
    fn the_declared_vocabulary_covers_the_specification() {
        // 71 lists the initial command families. Declaring them all now means
        // implementing one later is additive rather than a wire change.
        for expected in [
            "session.create",
            "session.list",
            "session.attach",
            "session.detach",
            "session.prompt",
            "session.pause",
            "session.resume",
            "session.cancel",
            "session.fork",
            "session.archive",
            "session.unarchive",
            "session.delete",
            "session.close",
            "approval.resolve",
            "question.answer",
            "task.inspect",
            "agent.inspect",
            "agent.cancel",
            "changeset.inspect",
            "changeset.publish",
            "changeset.reject",
            "extension.list",
            "extension.enable",
            "extension.disable",
            "artifact.get",
            "artifact.search",
            "context.inspect",
            "memory.inspect",
            "memory.remember",
            "memory.forget",
            "memory.pin",
            "memory.correct",
            "memory.answer_scope",
            "memory.consolidate",
            "trace.inspect",
            "config.inspect",
            "config.reload",
            "policy.explain",
            "workspace.trust",
            "workspace.untrust",
            "grant.revoke",
        ] {
            assert!(
                Method::all().iter().any(|m| m.as_str() == expected),
                "the protocol does not declare {expected}"
            );
        }
    }

    #[test]
    fn a_method_declared_ahead_of_its_shape_is_answered_not_implemented() {
        // The module's rule (`has_typed_shape`): a method declared with no
        // typed shape yet, `trace.inspect` among them, is answered
        // `NOT_IMPLEMENTED`, never guessed at.
        let method = Method::TraceInspect;
        assert!(Method::all().contains(&method));
        assert!(!method.has_typed_shape(), "{method:?}");
    }

    #[test]
    fn a_typed_request_agrees_with_its_method_name() {
        let request = Request::SessionAttach(SessionAttachParams {
            session_id: SessionId::generate(),
            cursor: Some(EventCursor::BEGINNING),
        });
        assert_eq!(request.method(), Method::SessionAttach);
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "session.attach");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);
    }

    #[test]
    fn every_typed_shape_is_declared_as_having_one() {
        for request in [
            Request::SessionCreate(SessionCreateParams {
                principal_id: Some(PrincipalId::generate()),
                objective: "x".into(),
                workspace: Some("/srv/project".into()),
            }),
            Request::SessionList(SessionListParams::default()),
            Request::SessionDetach(SessionDetachParams {
                session_id: SessionId::generate(),
            }),
            Request::SessionCancel(SessionCancelParams {
                session_id: SessionId::generate(),
                reason: None,
                turn_id: None,
                message: None,
            }),
            Request::SessionResume(SessionResumeParams {
                session_id: SessionId::generate(),
                intent: None,
            }),
            Request::SessionSay(SessionSayParams {
                session_id: SessionId::generate(),
                text: "and its docs".into(),
                attachments: Vec::new(),
                integration_prompt: None,
                now: true,
            }),
            Request::SessionPause(SessionPauseParams {
                session_id: SessionId::generate(),
            }),
            Request::SessionArchive(SessionArchiveParams {
                session_id: SessionId::generate(),
            }),
            Request::SessionUnarchive(SessionUnarchiveParams {
                session_id: SessionId::generate(),
            }),
            Request::SessionFork(SessionForkParams {
                session_id: SessionId::generate(),
            }),
            Request::SessionDelete(SessionDeleteParams {
                session_id: SessionId::generate(),
                confirm: true,
            }),
            Request::SessionRestorePoints(SessionRestorePointsParams {
                session_id: SessionId::generate(),
            }),
            Request::SessionGiveFile(SessionGiveFileParams {
                session_id: Some(SessionId::generate()),
                path: "/home/me/a report.pdf".to_owned(),
                name: None,
                password: Some("open".to_owned()),
                anyway: false,
            }),
            Request::SessionUndo(SessionUndoParams {
                session_id: SessionId::generate(),
                target: crate::dto::UndoTarget::Turn(TurnId::generate()),
                overwrite: Vec::new(),
                include: Vec::new(),
                leave: Vec::new(),
                diff: false,
                plan: None,
            }),
            Request::QuestionAnswer(QuestionAnswerParams {
                question_id: PersonQuestionId::generate(),
                answer: "yes".into(),
                attachments: Vec::new(),
            }),
            Request::TaskInspect(TaskInspectParams {
                task_id: TaskId::generate(),
            }),
            Request::AgentInspect(AgentInspectParams {
                session_id: SessionId::generate(),
                agent_id: AgentId::generate(),
            }),
            Request::AgentCancel(AgentCancelParams {
                session_id: SessionId::generate(),
                agent_id: AgentId::generate(),
            }),
            Request::ProgramTaskTell(ProgramTaskTellParams {
                program_task_id: oath_core::ids::ProgramTaskId::generate(),
                words: "green".into(),
            }),
            Request::ProgramTaskResume(ProgramTaskResumeParams {
                program_task_id: oath_core::ids::ProgramTaskId::generate(),
                with: ProgramGoingOn {
                    more_time_ms: Some(600_000),
                    ..ProgramGoingOn::default()
                },
            }),
            Request::ProgramTaskCancel(ProgramTaskCancelParams {
                program_task_id: oath_core::ids::ProgramTaskId::generate(),
            }),
            Request::ProcessList(crate::processes::ProcessListParams {
                session_id: SessionId::generate(),
            }),
            Request::ProcessLook(crate::processes::ProcessLookParams {
                process_id: oath_core::ids::ProcessId::generate(),
                from: Some(40),
                most: None,
                wait_ms: 1_000,
            }),
            Request::ProcessAct(crate::processes::ProcessActParams {
                process_id: oath_core::ids::ProcessId::generate(),
                act: crate::processes::ProcessAct::Stop,
            }),
            Request::ProcessType(crate::processes::ProcessTypeParams {
                process_id: oath_core::ids::ProcessId::generate(),
                text: "y".into(),
                line: true,
                secret: false,
                close: false,
            }),
            Request::BrowserList(crate::watching::BrowserListParams::default()),
            Request::BrowserLook(crate::watching::BrowserLookParams {
                browser_id: oath_core::ids::BrowserId::generate(),
                after: 3,
                wait_ms: 1_000,
            }),
            Request::BrowserInput(crate::watching::BrowserInputParams {
                browser_id: oath_core::ids::BrowserId::generate(),
                inputs: vec![crate::watching::BrowserInput::Back],
            }),
            Request::ArtifactGet(ArtifactGetParams {
                artifact_id: ArtifactId::generate(),
                line_range: Some((1, 20)),
                byte_range: None,
            }),
            Request::KernelRestart(KernelRestartParams {
                session_id: SessionId::generate(),
                clean: true,
            }),
            Request::IntegrationSignIn(IntegrationSignInParams {
                integration_id: oath_core::ids::ExtensionId::generate(),
            }),
            Request::IntegrationSignInDecline(IntegrationSignInDeclineParams {
                integration_id: oath_core::ids::ExtensionId::generate(),
                session_id: None,
            }),
            Request::InstructionsAccept(InstructionsAcceptParams {
                root: "/home/user/project".into(),
                path: "AGENTS.md".into(),
                digest: "blake3:00".into(),
            }),
            Request::InstructionsShow(InstructionsShowParams {
                root: "/home/user/project".into(),
                path: "AGENTS.md".into(),
            }),
        ] {
            assert!(
                request.method().has_typed_shape(),
                "{:?} has a shape but is not declared as having one",
                request.method()
            );
        }
    }

    // The two undo methods under their wire names, the listing a read and the
    // undo the person's act on authority; an undo names one target by one key,
    // its lists and flags absent when empty, and with no plan it is a preview;
    // its answer is a plan or a restore, each by its own key. The three methods
    // about standing answers and `daemon.stop` are declared under their wire
    // names, each with its typed shape. The two listings are reads naming no
    // principal, the rules or grants being the connection's identified
    // principal's; a withdrawal is an act on authority, so only an identified
    // connection sends it. Each list's count left out, a revocation's grants
    // and its reason, and a listing's session are absent when empty.
    #[test]
    fn usage_readinesss_methods_are_declared_and_shaped_by_their_units() {
        for (method, name) in [
            (Method::PolicyRules, "policy.rules"),
            (Method::PolicyRuleRevoke, "policy.rule.revoke"),
            (Method::GrantList, "grant.list"),
            (Method::DaemonStop, "daemon.stop"),
        ] {
            assert_eq!(method.as_str(), name);
            assert!(Method::all().contains(&method), "{name} is declared");
            assert!(method.has_typed_shape(), "{name} has its shape");
            assert_eq!(
                serde_json::to_value(method).unwrap(),
                serde_json::json!(name)
            );
        }
        let rules: Request = serde_json::from_value(serde_json::json!({
            "method": "policy.rules", "params": {}
        }))
        .unwrap();
        assert_eq!(
            rules,
            Request::PolicyRules(PolicyRulesParams { all: false })
        );
        assert!(!rules.acts_on_authority(), "a read");
        let grants: Request = serde_json::from_value(serde_json::json!({
            "method": "grant.list", "params": {}
        }))
        .unwrap();
        assert_eq!(
            grants,
            Request::GrantList(GrantListParams { session_id: None })
        );
        assert!(!grants.acts_on_authority(), "a read");
        let rule_id = PolicyRuleId::generate();
        let withdraw: Request = serde_json::from_value(serde_json::json!({
            "method": "policy.rule.revoke", "params": { "rule_id": rule_id.to_string() }
        }))
        .unwrap();
        assert_eq!(withdraw.method(), Method::PolicyRuleRevoke);
        assert!(
            withdraw.acts_on_authority(),
            "only an identified connection"
        );
        assert!(
            serde_json::from_value::<Request>(serde_json::json!({
                "method": "policy.rule.revoke", "params": {}
            }))
            .is_err(),
            "a withdrawal names its rule"
        );
        let at = Timestamp::UNIX_EPOCH;
        assert_eq!(
            serde_json::to_value(Response::PolicyRuleRevoke(PolicyRuleRevokeResult {
                rule_id,
                withdrawn_at: at,
                grants_revoked: Vec::new(),
            }))
            .unwrap()["result"],
            serde_json::json!({ "rule_id": rule_id.to_string(), "withdrawn_at": at })
        );
        assert_eq!(
            serde_json::to_value(GrantListResult {
                grants: Vec::new(),
                left_out: 0,
            })
            .unwrap(),
            serde_json::json!({ "grants": [] })
        );
        assert_eq!(
            serde_json::to_value(PolicyRulesResult {
                rules: Vec::new(),
                left_out: 2,
            })
            .unwrap(),
            serde_json::json!({ "rules": [], "left_out": 2 })
        );
    }

    // `daemon.stop` takes nothing, is an act on the host that only an
    // identified connection sends, and answers with the daemon's process and
    // the sessions whose running turn it interrupts, the list left out when
    // empty.
    #[test]
    fn a_daemon_stop_is_an_act_of_its_user_and_names_what_it_interrupts() {
        let request: Request = serde_json::from_value(serde_json::json!({
            "method": "daemon.stop",
            "params": {}
        }))
        .unwrap();
        assert_eq!(request.method(), Method::DaemonStop);
        assert!(Method::DaemonStop.has_typed_shape());
        assert!(request.acts_on_authority(), "only an identified connection");
        let session = SessionId::generate();
        let answered = Response::DaemonStop(DaemonStopResult {
            pid: 7,
            interrupting: vec![session],
        });
        assert_eq!(answered.method(), Method::DaemonStop);
        assert_eq!(
            serde_json::to_value(&answered).unwrap(),
            serde_json::json!({
                "method": "daemon.stop",
                "result": { "pid": 7, "interrupting": [session.to_string()] }
            })
        );
        let idle = serde_json::to_value(DaemonStopResult {
            pid: 7,
            interrupting: Vec::new(),
        })
        .unwrap();
        assert_eq!(idle, serde_json::json!({ "pid": 7 }));
    }

    #[test]
    fn undo_and_its_listing_are_declared_under_their_wire_names() {
        let session_id = SessionId::generate();
        let listing = Request::SessionRestorePoints(SessionRestorePointsParams { session_id });
        assert_eq!(listing.method().as_str(), "session.restore_points");
        assert!(!listing.acts_on_authority());
        let turn = TurnId::generate();
        let undo = Request::SessionUndo(SessionUndoParams {
            session_id,
            target: crate::dto::UndoTarget::Before(turn),
            overwrite: Vec::new(),
            include: Vec::new(),
            leave: vec!["notes.md".into()],
            diff: false,
            plan: None,
        });
        assert_eq!(undo.method().as_str(), "session.undo");
        assert!(undo.acts_on_authority(), "the person's act on authority");
        let json = serde_json::to_value(&undo).unwrap();
        assert_eq!(
            json["params"]["target"],
            serde_json::json!({ "before": turn })
        );
        for absent in ["overwrite", "include", "diff", "plan"] {
            assert!(json["params"].get(absent).is_none(), "{absent}");
        }
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), undo);
        for refused in [
            serde_json::json!({ "latest": turn }),
            serde_json::json!({ "turn": turn, "before": turn }),
            serde_json::json!("turn"),
        ] {
            let request = serde_json::json!({
                "method": "session.undo",
                "params": { "session_id": session_id, "target": refused },
            });
            assert!(
                serde_json::from_value::<Request>(request).is_err(),
                "{refused}"
            );
        }
        assert!(
            serde_json::from_value::<Request>(serde_json::json!({
                "method": "session.undo",
                "params": { "session_id": session_id },
            }))
            .is_err(),
            "an undo names what it undoes"
        );
        for method in [Method::SessionRestorePoints, Method::SessionUndo] {
            assert!(Method::all().contains(&method) && method.has_typed_shape());
        }
        let restored = SessionUndoResult::Restored(crate::dto::RestoreOutcome {
            restore_id: oath_core::ids::RestoreId::generate(),
            status: crate::dto::RestoreState::Completed,
            counts: [(crate::dto::RestoreDisposition::Restore, 2)].into(),
            continued_in: Some(SessionId::generate()),
            path: None,
            reason: None,
        });
        let json = serde_json::to_value(&restored).unwrap();
        assert!(json["restored"].get("reason").is_none(), "absent when none");
        assert_eq!(json["restored"]["status"], "COMPLETED");
        assert_eq!(json["restored"]["counts"]["RESTORE"], 2);
        assert_eq!(
            serde_json::from_value::<SessionUndoResult>(json).unwrap(),
            restored
        );
    }

    #[test]
    fn a_listing_written_before_archives_existed_hides_them() {
        // The flag is additive, absent from what an older client sends, and
        // absent means archived sessions are hidden.
        let params: SessionListParams = serde_json::from_value(serde_json::json!({
            "principal_id": null,
            "limit": 10
        }))
        .unwrap();
        assert!(!params.archived);
        let asked = SessionListParams {
            archived: true,
            ..SessionListParams::default()
        };
        assert_eq!(serde_json::to_value(&asked).unwrap()["archived"], true);
        assert!(
            serde_json::to_value(SessionListParams::default())
                .unwrap()
                .get("archived")
                .is_none()
        );
    }

    #[test]
    fn signing_in_from_a_client_and_declining_are_the_persons_acts_with_their_wire_names() {
        // Two methods, each the identified person's act; a decline names a
        // session or, absent, every session of theirs.
        let integration_id = oath_core::ids::ExtensionId::generate();
        let sign_in = Request::IntegrationSignIn(IntegrationSignInParams { integration_id });
        assert_eq!(sign_in.method().as_str(), "integration.sign_in");
        assert!(sign_in.acts_on_authority());
        let json = serde_json::to_value(&sign_in).unwrap();
        assert_eq!(json["method"], "integration.sign_in");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), sign_in);
        let decline = Request::IntegrationSignInDecline(IntegrationSignInDeclineParams {
            integration_id,
            session_id: None,
        });
        assert_eq!(decline.method().as_str(), "integration.sign_in.decline");
        assert!(decline.acts_on_authority());
        let json = serde_json::to_value(&decline).unwrap();
        assert!(json["params"].get("session_id").is_none());
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), decline);
        assert!(Method::all().contains(&Method::IntegrationSignIn));
        assert!(Method::all().contains(&Method::IntegrationSignInDecline));
    }

    // Accepting an instruction file is the person's act on authority, under its
    // wire name, naming a folder, one file and the digest they were shown, both
    // required, so a request without either is refused as malformed; showing
    // one is a read.
    #[test]
    fn accepting_an_instruction_file_requires_its_path_and_the_digest_shown() {
        let request = Request::InstructionsAccept(InstructionsAcceptParams {
            root: "/home/user/project".into(),
            path: "AGENTS.md".into(),
            digest: "blake3:00".into(),
        });
        assert_eq!(request.method().as_str(), "instructions.accept");
        assert!(request.acts_on_authority());
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "instructions.accept");
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);
        for without in ["path", "digest"] {
            let mut json = serde_json::to_value(&request).unwrap();
            json["params"].as_object_mut().unwrap().remove(without);
            assert!(
                serde_json::from_value::<Request>(json).is_err(),
                "accepted without its {without}"
            );
        }
        assert!(Method::all().contains(&Method::InstructionsAccept));
        assert!(Method::InstructionsAccept.has_typed_shape());

        let show = Request::InstructionsShow(InstructionsShowParams {
            root: "/home/user/project".into(),
            path: "AGENTS.md".into(),
        });
        assert_eq!(show.method().as_str(), "instructions.show");
        assert!(!show.acts_on_authority());
        let json = serde_json::to_value(&show).unwrap();
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), show);
        assert!(Method::all().contains(&Method::InstructionsShow));
    }

    // Accepting an integration's held-back tools is the person's act on
    // authority, under its wire name, naming the integration, the digest shown,
    // and a tool or none; a listing's additions are absent for what has none,
    // so an older client reads every entry it read before.
    #[test]
    fn accepting_held_back_tools_is_the_persons_act_with_its_wire_name() {
        let request = Request::IntegrationToolsAccept(IntegrationToolsAcceptParams {
            integration_id: ExtensionId::generate(),
            tool: None,
            digest: "blake3:00".into(),
        });
        assert_eq!(request.method().as_str(), "integration.tools.accept");
        assert!(request.acts_on_authority());
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "integration.tools.accept");
        assert!(json["params"].get("tool").is_none());
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);
        assert!(Method::all().contains(&Method::IntegrationToolsAccept));
        assert!(Method::IntegrationToolsAccept.has_typed_shape());

        let older = serde_json::json!({
            "local_name": "mcp.github.list",
            "remote_name": "list",
            "description": "List.",
            "classification": "READ",
            "available": true,
        });
        let entry: IntegrationToolEntry = serde_json::from_value(older.clone()).unwrap();
        assert_eq!(entry.held_back, None);
        assert_eq!(serde_json::to_value(&entry).unwrap(), older);
    }

    #[test]
    fn a_kernel_restart_is_plain_unless_it_asks_to_be_clean() {
        // `clean` is optional, absent meaning a plain restart, whose namespace
        // is saved and restored; and the restart is the person's act.
        let params: KernelRestartParams =
            serde_json::from_value(serde_json::json!({ "session_id": SessionId::generate() }))
                .unwrap();
        assert!(!params.clean);
        assert!(
            serde_json::to_value(&params)
                .unwrap()
                .get("clean")
                .is_none()
        );
        let request = Request::KernelRestart(KernelRestartParams {
            clean: true,
            ..params
        });
        assert_eq!(request.method(), Method::KernelRestart);
        assert!(request.acts_on_authority());
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["method"], "kernel.restart");
        assert_eq!(json["params"]["clean"], true);
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);
    }

    #[test]
    fn a_byte_range_is_additive_and_its_answer_fits_one_frame() {
        // An older client's request, which names no byte range, still reads,
        // and an answer at the bound, base64 with its envelope, fits one frame.
        let older: ArtifactGetParams = serde_json::from_value(serde_json::json!({
            "artifact_id": ArtifactId::generate(),
            "line_range": [1, 5]
        }))
        .unwrap();
        assert!(older.byte_range.is_none());
        assert!(
            serde_json::to_value(&older)
                .unwrap()
                .get("byte_range")
                .is_none()
        );
        let asked: ArtifactGetParams = serde_json::from_value(serde_json::json!({
            "artifact_id": ArtifactId::generate(),
            "line_range": null,
            "byte_range": { "offset": 10, "length": 20 }
        }))
        .unwrap();
        assert_eq!(
            asked.byte_range,
            Some(ByteRange {
                offset: 10,
                length: 20
            })
        );
        let largest = (ArtifactBytes::MAX_LENGTH as usize).div_ceil(3) * 4;
        assert!(
            largest + 64 * 1024 < crate::transport::MAX_FRAME_BYTES,
            "{largest}"
        );
    }

    #[test]
    fn an_artifact_fetch_asks_for_a_range_rather_than_everything() {
        // Bulk content enters through bounded representations.
        let params = ArtifactGetParams {
            artifact_id: ArtifactId::generate(),
            line_range: Some((800, 900)),
            byte_range: None,
        };
        assert_eq!(params.line_range, Some((800, 900)));
    }

    #[test]
    fn what_a_child_was_handed_is_additive_in_its_inspection() {
        // An agent's inspection names the skills and tools its delegation
        // handed it, absent when none, so an inspection written before reads
        // back as it was.
        use crate::dto::{AgentState, AgentSummary, SpendSummary, TaskState, TaskSummary};
        let agent: oath_core::ids::AgentId = oath_core::ids::AgentId::generate();
        let task = oath_core::ids::TaskId::generate();
        let inspected = AgentInspectResult {
            agent: AgentSummary {
                agent_id: agent,
                task_id: task,
                status: AgentState::Admitted,
                parent_agent_id: Some(oath_core::ids::AgentId::generate()),
                depth: 1,
                profile: None,
                objective: None,
                folder: None,
            },
            profile: "explorer@4".into(),
            task: TaskSummary {
                task_id: task,
                parent_task_id: None,
                objective: "look".into(),
                status: TaskState::Created,
                assigned_agent_id: Some(agent),
                updated_at: oath_core::time::Timestamp::UNIX_EPOCH,
                taints: Vec::new(),
            },
            deliverable: None,
            success_criteria: Vec::new(),
            constraints: Vec::new(),
            files_offered: Vec::new(),
            skills_handed: Vec::new(),
            tools_handed: Vec::new(),
            structured_result: true,
            current: Vec::new(),
            completed: Vec::new(),
            blocked: Vec::new(),
            unresolved: Vec::new(),
            budget: None,
            spent: SpendSummary {
                model_calls: 0,
                tool_calls: 0,
                input_tokens: 0,
                output_tokens: 0,
                cost_micros: 0,
            },
            result: None,
        };
        let plain = serde_json::to_value(&inspected).unwrap();
        assert!(plain.get("skills_handed").is_none());
        assert!(plain.get("tools_handed").is_none());
        assert_eq!(
            serde_json::from_value::<AgentInspectResult>(plain).unwrap(),
            inspected
        );
        let handed = AgentInspectResult {
            skills_handed: vec!["release-review".into()],
            tools_handed: vec!["mcp.tracker.get_issue".into()],
            ..inspected
        };
        let wire = serde_json::to_value(&handed).unwrap();
        assert_eq!(wire["skills_handed"], serde_json::json!(["release-review"]));
        assert_eq!(
            wire["tools_handed"],
            serde_json::json!(["mcp.tracker.get_issue"])
        );
        assert_eq!(
            serde_json::from_value::<AgentInspectResult>(wire).unwrap(),
            handed
        );
    }
}
