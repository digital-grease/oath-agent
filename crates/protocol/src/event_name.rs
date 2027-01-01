//! Which durable events reach a client, and what each is called on the wire.
//!
//! This is the protocol's exposure registry. Two of its rules shape the file:
//!
//! > **Membership of the ledger's event catalog never implies public
//! > exposure.**
//!
//! > `WITHHELD` is the default.
//!
//! A durable event is written because the host must be able to reconstruct
//! itself. That is a different question from whether something outside the host
//! should be told, and answering the first does not answer the second.
//! The design says the same from the ledger's side: public protocol events "need
//! not expose every internal event".
//!
//! # What `EXPOSED` means here
//!
//! Safe, and useful to a supported protocol client. Safe in the sense that no
//! domain-internal state and no infrastructure identifier becomes a public
//! contract value by the event's doing. Useful in the sense that some client of
//! this protocol has a reason to receive it, which is not the same as the shell
//! happening to render it today.
//!
//! The set below is that review, not the catalog copied. Catalogued events are
//! withheld each for a reason recorded beside it in [`WITHHELD`]. The first five
//! were rendered by the shell before the review, which is how they came to be
//! exposed in the first place: they were on the wire because they existed, and
//! that is the reasoning the registry exists to reject.
//!
//! # Changing it
//!
//! Moving a row from [`WITHHELD`] to [`public_name`] is additive and ordinary.
//! Moving one the other way takes back a value a client may depend on, and
//! after v1 that is a protocol major. The asymmetry is the reason the default is
//! silence.
//!
//! `scripts/check_public_conformance.py` compares both halves against the
//! domain's events, and the specification conformance check those against
//! the catalog: an identifier in neither half fails the build, and so does
//! one in both.

use oath_core::event::DomainEvent;
use serde::{Deserialize, Serialize};

/// A public event name.
///
/// The complete set of names *this build* may emit, and an **open** vocabulary
/// for anyone reading.
///
/// Those are two statements, and the distinction is the whole design. A server
/// build emits nothing outside [`Self::ALL`], which is what makes the exposed
/// set reviewable; the review recorded here governs what goes into it. A
/// *consumer* must accept more than that, because promoting an event from
/// withheld to exposed is additive, so a newer server sends names an older
/// client has never heard of. Encoding `ALL` as a closed schema `enum` would
/// turn that additive change into a breaking one for every client generated
/// from the schema.
///
/// So the generated schema types the field as a string and publishes the known
/// names as `x-known-event-names` metadata, and a read that meets an unknown
/// name keeps it as [`Self::Unrecognised`] rather than failing.
///
/// One list, not two: [`public_name`] returns these values and the published
/// metadata is generated from the same constant, so the registry and the schema
/// cannot drift apart, and `just schema-check` still sees the set change. Adding
/// a variant here without a [`public_name`] arm exposes nothing, and the
/// conformance check compares this vocabulary against the catalog either way.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PublicEvent {
    /// A session was created.
    SessionCreated,
    /// A person said something.
    UserMessageReceived,
    /// The agent finished an answer.
    AssistantMessageCompleted,
    /// A turn began.
    TurnStarted,
    /// A turn ended.
    TurnCompleted,
    /// A turn stopped to wait for approvals. Not an ending.
    TurnWaiting,
    /// The person said something to a turn as it works.
    TurnMessageReceived,
    /// A turn's model is given what they said, and after which of its answers.
    TurnMessageHeard,
    /// They took back what they had said to one.
    TurnMessageWithdrawn,
    /// The model asked for a tool.
    ToolCallRequested,
    /// An operation began.
    OperationStarted,
    /// An operation finished.
    OperationCompleted,
    /// An operation did not finish successfully.
    OperationFailed,
    /// An operation's effect never happened.
    OperationCancelled,
    /// The host cannot tell whether an operation's effect happened.
    OperationUnknown,
    /// A person settled an operation whose outcome was unknown.
    OperationResolved,
    /// A task's execution state changed.
    TaskStateUpdated,
    /// A model invocation finished.
    InferenceInvocationCompleted,
    /// A turn waits for a provider's limit to pass.
    InferenceWaiting,
    /// A model declined, or its provider's policy blocked the request.
    InferenceRefused,
    /// Something about how a deployment serves that its person should know.
    InferenceNoted,
    /// Something a process is kept from, a secret of its person's among them,
    /// was replaced or made while it ran, and what became of it.
    SandboxCoverChanged,
    /// An agent proposed a change of its person's settings.
    SettingProposed,
    /// Its person applied one.
    SettingApplied,
    /// They undid one they had applied.
    SettingUndone,
    /// One will not be applied.
    SettingDismissed,
    /// Part of an answer, as it is produced.
    ///
    /// Transient: token and output deltas are droppable, and a delta is marked
    /// so by the absence of a cursor. Named here because the protocol names it
    /// as a wire name, and because a vocabulary that could not express a frame
    /// the protocol describes would push the first client that streams back to
    /// free strings. Emitted as a model's text arrives.
    AgentOutputDelta,
    /// Part of what a model says beside its answer as it works, as it is
    /// produced: what it writes for the person, or its reasoning.
    ///
    /// Transient, as `agent.output.delta` is. What it wrote for the person is
    /// said again when its call completes, by
    /// `session.assistant_progress.recorded`; its reasoning is said once and
    /// kept nowhere.
    AgentThinkingDelta,
    /// What a command under way printed last, as it runs. Transient, with no cursor: its result says it all.
    OperationOutput,
    /// What a model wrote for the person as it worked, apart from its answer.
    AssistantProgressRecorded,
    /// A session was closed by a person.
    SessionClosed,
    /// The person is asked where a memory applies.
    MemoryScopeQuestionRaised,
    /// And answered.
    MemoryScopeQuestionAnswered,
    /// Or the question ended unanswered.
    MemoryScopeQuestionWithdrawn,
    /// A session's context was compacted.
    ContextCheckpointCreated,
    /// A child agent was admitted.
    AgentAdmitted,
    /// An agent ended.
    AgentEnded,
    /// A verifier's verdict on a change set.
    ChangeSetVerified,
    /// A message between a parent and one of its children.
    AgentMessageSent,
    /// An extension was found, or a new version of one.
    ExtensionInstalled,
    /// A person enabled an extension.
    ExtensionEnabled,
    /// An extension was disabled.
    ExtensionDisabled,
    /// An agent took up a declarative skill for its task.
    SkillActivated,
    /// A person is asked to allow something, so a client can present the
    /// question as it is raised.
    ApprovalRequested,
    /// And allowed it.
    ApprovalGranted,
    /// Or refused it.
    ApprovalDenied,
    /// Or nobody answered in time.
    ApprovalExpired,
    /// Or it was withdrawn before anyone answered.
    ApprovalCancelled,
    /// A person paused a session.
    SessionPaused,
    /// A session was called something: by its person, its agent or its first
    /// prompt.
    SessionTitleSet,
    /// A person held a session to a model or a provider.
    SessionRoutePinned,
    /// And let its routing choose again.
    SessionRouteUnpinned,
    /// A person set how hard a session's turns think.
    SessionReasoningSet,
    /// A person set how fast a session's calls are served.
    SessionSpeedSet,
    /// And resumed it.
    SessionResumed,
    /// A person archived a session.
    SessionArchived,
    /// And unarchived it, restoring what it was.
    SessionUnarchived,
    /// A person deleted a session and everything it held.
    SessionDeleted,
    /// A session's root agent asked its person a question.
    PersonQuestionAsked,
    /// And the person answered it.
    PersonQuestionAnswered,
    /// Or it ended unanswered.
    PersonQuestionWithdrawn,
    /// A Python execution displayed something, each representation stored as
    /// an artifact a client fetches.
    KernelDisplayProduced,
    /// A task read from a source its person marked private, so every
    /// open-world write of it asks them.
    TaskTainted,
    /// A daemon did not continue an interrupted task by itself, and it
    /// waits for its person, who is told why.
    TaskContinuationHeld,
    /// A call to a remote MCP server was held unsent until its person signs
    /// in, the model's or one from an execution's code.
    IntegrationSignInRequested,
    /// The person declined that sign-in, and the calls held for it end
    /// unsent.
    IntegrationSignInDeclined,
    /// A restore point was taken as a span of a turn's work in its folder
    /// began, or a restore's own did.
    RestorePointTaken,
    /// And closed as the span ended, its changes counted.
    RestorePointClosed,
    /// A person's restore of a folder and its conversation began.
    RestoreStarted,
    /// And completed: the folder put back, the conversation continued.
    WorkspaceRestored,
    /// Or was rolled back, the folder and the conversation as they were.
    RestoreRolledBack,
    /// A task was given to an agent program.
    ProgramTaskCreated,
    /// Its program began on it, or was taken up again.
    ProgramTaskStarted,
    /// It opened its conversation, and says what model it uses.
    ProgramConversationOpened,
    /// It said something as it worked.
    ProgramSaid,
    /// It said what it means to do, or how far along it is.
    ProgramPlanned,
    /// It began a step of its work.
    ProgramStepBegan,
    /// It finished a step of its work.
    ProgramStepEnded,
    /// A question of its is waited on no more.
    ProgramQuestionSettled,
    /// It asked or told the agent that gave it its task something.
    ProgramMessageReceived,
    /// That agent answered it, or told it more.
    ProgramMessageSent,
    /// A person told it something themselves.
    ProgramPersonMessageSent,
    /// Its task was paused, its work kept.
    ProgramTaskPaused,
    /// Its task was given more to go on with, or told to.
    ProgramTaskExtended,
    /// Its task ended.
    ProgramTaskEnded,
    /// The host is winding down.
    ///
    /// Not a durable event: the protocol requires clients to be notified and
    /// names no event, so this is transient by construction and carries no
    /// cursor. **Provisional**, as the registry governs durable events and this
    /// is not one.
    DaemonStopping,
    /// The history an attach asked to have replayed has all been sent, and
    /// what follows is live.
    ///
    /// Not a durable event, as [`Self::DaemonStopping`] is not: it marks a
    /// point in one connection's delivery, which no other client and no
    /// ledger shares, so it carries no cursor. An editor's `session/load` must
    /// replay the whole conversation before it answers, and a client cannot
    /// otherwise tell the replay's end from a quiet session. **Provisional**,
    /// for the same reason as the stop's notice.
    SessionCaughtUp,
    /// Mining drafted cases that wait for the person to accept or reject
    /// them: sent to every connected client when a pass leaves new drafts, its
    /// data the number waiting.
    ///
    /// Not a durable event: the drafts are evaluation records, kept in the
    /// evaluation store and never in the ledger, so this is a notice and
    /// carries no cursor, as [`Self::DaemonStopping`] does. **Provisional**,
    /// for the same reason as the stop's notice.
    EvalDraftsWaiting,
    /// A configuration file the daemon read at its start changed, appeared
    /// or disappeared since, or its executable on disk was replaced: sent to
    /// every attached client once per change, its data
    /// [`crate::dto::ConfigurationChanged`].
    ///
    /// Not a durable event, as [`Self::DaemonStopping`] is not: it concerns
    /// the host and what a restart would apply, which no ledger holds, so
    /// it carries no cursor and names no session. **Provisional**, for the
    /// same reason as the stop's notice.
    DaemonConfigurationChanged,
    /// What `extension.list` answers may have changed: an extension was let
    /// run or stopped, or a server's own list of what it offers was read
    /// anew. Sent to every connected client, its data nothing: a client that
    /// shows any of it asks again.
    ///
    /// Not a durable event, as [`Self::DaemonStopping`] is not: those it
    /// stands for are the host's and name no session, and it carries no
    /// cursor. **Provisional**, for the same reason as the stop's notice.
    ExtensionListChanged,
    /// A name this build does not know.
    ///
    /// Deliberately tolerant, and only in this direction. The schema published
    /// for a frame lists the names above and nothing else, because that is the
    /// contract this build promises to *send*. What it will *accept* is wider:
    /// a client that failed to parse a frame carrying a name it had not been
    /// taught would drop the event entirely, which is worse than showing it
    /// plainly, and it would make every additive server change a breaking one
    /// for older clients. The protocol asks for unknown things to be safely
    /// ignorable rather than fatal.
    ///
    /// Nothing in this build constructs one. It exists for what arrives.
    Unrecognised(String),
}

impl PublicEvent {
    /// The name as it appears on the wire.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::SessionCreated => "session.created",
            Self::UserMessageReceived => "session.user_message.received",
            Self::AssistantMessageCompleted => "session.assistant_message.completed",
            Self::TurnStarted => "turn.started",
            Self::TurnCompleted => "turn.completed",
            Self::TurnWaiting => "turn.waiting",
            Self::TurnMessageReceived => "turn.message.received",
            Self::TurnMessageHeard => "turn.message.heard",
            Self::TurnMessageWithdrawn => "turn.message.withdrawn",
            Self::ToolCallRequested => "tool.call.requested",
            Self::OperationStarted => "operation.started",
            Self::OperationCompleted => "operation.completed",
            Self::OperationFailed => "operation.failed",
            Self::OperationCancelled => "operation.cancelled",
            Self::OperationUnknown => "operation.unknown",
            Self::OperationResolved => "operation.resolved",
            Self::TaskStateUpdated => "task.state.updated",
            Self::InferenceInvocationCompleted => "inference.invocation.completed",
            Self::InferenceWaiting => "inference.waiting",
            Self::InferenceRefused => "inference.refused",
            Self::InferenceNoted => "inference.noted",
            Self::SandboxCoverChanged => "sandbox.cover.changed",
            Self::SettingProposed => "setting.proposed",
            Self::SettingApplied => "setting.applied",
            Self::SettingUndone => "setting.undone",
            Self::SettingDismissed => "setting.dismissed",
            Self::AgentOutputDelta => "agent.output.delta",
            Self::AgentThinkingDelta => "agent.thinking.delta",
            Self::OperationOutput => "operation.output",
            Self::AssistantProgressRecorded => "session.assistant_progress.recorded",
            Self::SessionClosed => "session.closed",
            Self::MemoryScopeQuestionRaised => "memory.scope_question.raised",
            Self::MemoryScopeQuestionAnswered => "memory.scope_question.answered",
            Self::MemoryScopeQuestionWithdrawn => "memory.scope_question.withdrawn",
            Self::ContextCheckpointCreated => "context.checkpoint.created",
            Self::AgentAdmitted => "agent.admitted",
            Self::AgentEnded => "agent.ended",
            Self::ChangeSetVerified => "changeset.verified",
            Self::AgentMessageSent => "agent.message.sent",
            Self::ExtensionInstalled => "extension.installed",
            Self::ExtensionEnabled => "extension.enabled",
            Self::ExtensionDisabled => "extension.disabled",
            Self::SkillActivated => "skill.activated",
            Self::ApprovalRequested => "approval.requested",
            Self::ApprovalGranted => "approval.granted",
            Self::ApprovalDenied => "approval.denied",
            Self::ApprovalExpired => "approval.expired",
            Self::ApprovalCancelled => "approval.cancelled",
            Self::SessionPaused => "session.paused",
            Self::SessionTitleSet => "session.title.set",
            Self::SessionRoutePinned => "session.route.pinned",
            Self::SessionRouteUnpinned => "session.route.unpinned",
            Self::SessionReasoningSet => "session.reasoning.set",
            Self::SessionSpeedSet => "session.speed.set",
            Self::SessionResumed => "session.resumed",
            Self::SessionArchived => "session.archived",
            Self::SessionUnarchived => "session.unarchived",
            Self::SessionDeleted => "session.deleted",
            Self::PersonQuestionAsked => "session.question.asked",
            Self::PersonQuestionAnswered => "session.question.answered",
            Self::PersonQuestionWithdrawn => "session.question.withdrawn",
            Self::KernelDisplayProduced => "kernel.display.produced",
            Self::TaskTainted => "task.tainted",
            Self::TaskContinuationHeld => "task.continuation.held",
            Self::IntegrationSignInRequested => "integration.sign_in.requested",
            Self::IntegrationSignInDeclined => "integration.sign_in.declined",
            Self::RestorePointTaken => "workspace.restore_point.taken",
            Self::RestorePointClosed => "workspace.restore_point.closed",
            Self::RestoreStarted => "workspace.restore.started",
            Self::WorkspaceRestored => "workspace.restored",
            Self::RestoreRolledBack => "workspace.restore.rolled_back",
            Self::ProgramTaskCreated => "program_task.created",
            Self::ProgramTaskStarted => "program_task.started",
            Self::ProgramConversationOpened => "program_task.conversation.opened",
            Self::ProgramSaid => "program_task.said",
            Self::ProgramPlanned => "program_task.planned",
            Self::ProgramStepBegan => "program_task.step.began",
            Self::ProgramStepEnded => "program_task.step.ended",
            Self::ProgramQuestionSettled => "program_task.question.settled",
            Self::ProgramMessageReceived => "program_task.message.received",
            Self::ProgramMessageSent => "program_task.message.sent",
            Self::ProgramPersonMessageSent => "program_task.person_message.sent",
            Self::ProgramTaskPaused => "program_task.paused",
            Self::ProgramTaskExtended => "program_task.extended",
            Self::ProgramTaskEnded => "program_task.ended",
            Self::DaemonStopping => "daemon.stopping",
            Self::SessionCaughtUp => "session.caught_up",
            Self::EvalDraftsWaiting => "eval.drafts_waiting",
            Self::DaemonConfigurationChanged => "daemon.configuration_changed",
            Self::ExtensionListChanged => "extension.list_changed",
            Self::Unrecognised(name) => name,
        }
    }

    /// The variant for a wire name, or [`Self::Unrecognised`].
    fn parse(name: &str) -> Self {
        Self::ALL
            .iter()
            .find(|known| known.as_str() == name)
            .cloned()
            .unwrap_or_else(|| Self::Unrecognised(name.to_owned()))
    }

    /// Every name this build can send, for tests and for the conformance check.
    pub const ALL: &'static [Self] = &[
        Self::SessionCreated,
        Self::UserMessageReceived,
        Self::AssistantMessageCompleted,
        Self::TurnStarted,
        Self::TurnCompleted,
        Self::TurnWaiting,
        Self::TurnMessageReceived,
        Self::TurnMessageHeard,
        Self::TurnMessageWithdrawn,
        Self::ToolCallRequested,
        Self::OperationStarted,
        Self::OperationCompleted,
        Self::OperationFailed,
        Self::OperationCancelled,
        Self::OperationUnknown,
        Self::OperationResolved,
        Self::TaskStateUpdated,
        Self::InferenceInvocationCompleted,
        Self::InferenceWaiting,
        Self::InferenceRefused,
        Self::InferenceNoted,
        Self::SandboxCoverChanged,
        Self::SettingProposed,
        Self::SettingApplied,
        Self::SettingUndone,
        Self::SettingDismissed,
        Self::AgentOutputDelta,
        Self::AgentThinkingDelta,
        Self::OperationOutput,
        Self::AssistantProgressRecorded,
        Self::ProgramTaskCreated,
        Self::ProgramTaskStarted,
        Self::ProgramConversationOpened,
        Self::ProgramSaid,
        Self::ProgramPlanned,
        Self::ProgramStepBegan,
        Self::ProgramStepEnded,
        Self::ProgramQuestionSettled,
        Self::ProgramMessageReceived,
        Self::ProgramMessageSent,
        Self::ProgramPersonMessageSent,
        Self::ProgramTaskPaused,
        Self::ProgramTaskExtended,
        Self::ProgramTaskEnded,
        Self::DaemonStopping,
        Self::SessionCaughtUp,
        Self::EvalDraftsWaiting,
        Self::DaemonConfigurationChanged,
        Self::ExtensionListChanged,
        Self::SessionClosed,
        Self::MemoryScopeQuestionRaised,
        Self::MemoryScopeQuestionAnswered,
        Self::MemoryScopeQuestionWithdrawn,
        Self::ContextCheckpointCreated,
        Self::AgentAdmitted,
        Self::AgentEnded,
        Self::ChangeSetVerified,
        Self::AgentMessageSent,
        Self::ExtensionInstalled,
        Self::ExtensionEnabled,
        Self::ExtensionDisabled,
        Self::SkillActivated,
        Self::ApprovalRequested,
        Self::ApprovalGranted,
        Self::ApprovalDenied,
        Self::ApprovalExpired,
        Self::ApprovalCancelled,
        Self::SessionPaused,
        Self::SessionTitleSet,
        Self::SessionRoutePinned,
        Self::SessionRouteUnpinned,
        Self::SessionReasoningSet,
        Self::SessionSpeedSet,
        Self::SessionResumed,
        Self::SessionArchived,
        Self::SessionUnarchived,
        Self::SessionDeleted,
        Self::PersonQuestionAsked,
        Self::PersonQuestionAnswered,
        Self::PersonQuestionWithdrawn,
        Self::KernelDisplayProduced,
        Self::TaskTainted,
        Self::TaskContinuationHeld,
        Self::IntegrationSignInRequested,
        Self::IntegrationSignInDeclined,
        Self::RestorePointTaken,
        Self::RestorePointClosed,
        Self::RestoreStarted,
        Self::WorkspaceRestored,
        Self::RestoreRolledBack,
    ];
}

impl Serialize for PublicEvent {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PublicEvent {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self::parse(&String::deserialize(deserializer)?))
    }
}

/// What the generated schema says about an event name.
///
/// Kept out of the schema body so the sentence a client author reads is written
/// as prose rather than as an escaped string literal folded by rustfmt.
const DESCRIPTION: &str = "A public event name.\n\n\
This vocabulary is OPEN. `x-known-event-names` lists the names this server build \
may emit. A newer build may emit a name that is not in that list, because \
promoting an event from withheld to exposed is an additive change. \
A client MUST accept a name it \
does not recognise and MUST NOT treat one as a protocol error. Narrowing the set \
is the breaking direction and is a protocol major.";

impl schemars::JsonSchema for PublicEvent {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("PublicEvent")
    }

    // Open, and deliberately. `ALL` is the complete set *this build* may emit,
    // and publishing it as a JSON-Schema `enum` would make it the complete set a
    // consumer accepts, which is a different and wrong claim. Promotion from
    // `WITHHELD` to `EXPOSED` is additive, so a newer server sends names an
    // older client has never heard of, and a validator built from a closed enum
    // would reject frames that are perfectly valid.
    //
    // So the type is `string` and the known values ride along as metadata: a
    // generated annotation a reader or a code generator can use, and that no
    // validator enforces. `x-` keeps it clear of JSON Schema's own vocabulary,
    // where unknown keywords are ignored by design.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": DESCRIPTION,
            "type": "string",
            "x-known-event-names": Self::ALL
                .iter()
                .map(|event| event.as_str())
                .collect::<Vec<_>>(),
        })
    }
}

impl std::fmt::Display for PublicEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Durable events deliberately withheld from clients.
///
/// Not a list of events nobody got to. Each of these was reviewed and kept off
/// the wire, and the reason is the comment above it. The common thread is that
/// they describe how the host reached an answer rather than what the answer was:
/// publishing them would make the shape of this harness's own cognition a
/// public contract, and freeze internals that are expected to move.
pub const WITHHELD: &[&str] = &[
    // The pre-route estimate: three token counts the context compiler produced
    // for its own budgeting. A client cannot act on an estimate of work that
    // has not been routed yet, and the numbers are meaningful only against a
    // compiler that is expected to change how it makes them.
    "context.demand.planned",
    // Pairs a demand with a route decision and says nothing else. It marks an
    // internal phase boundary.
    "context.compilation.started",
    // Fragment counts, an input budget and an output reserve: the context
    // compiler's working numbers. The intended path for this material is
    // `context.inspect`, on request, where redaction can apply; pushing it
    // unasked would route around that.
    "context.compiled",
    // Names the selected model and, more to the point, the selected deployment.
    // A deployment identifier is infrastructure: which endpoint in which region
    // served a request is an operational fact about the host, and the public
    // contract is what it would become part of. Routing is policy and its
    // decisions are expected to move. The snapshot's own route field is absent
    // for the neighbouring reason, that a model cannot yet be named without a
    // catalog.
    "inference.route.selected",
    // Pairs an invocation with the route and manifest that produced it: three
    // internal identifiers and nothing renderable. A client that wants to know
    // work is in progress has `turn.started`, and one that wants it token by
    // token wants the transient delta path, not this.
    "inference.invocation.started",
    // An operation's authorization: its capabilities and the grants that
    // authorized them. Grant identities are the same host identifiers and
    // policy internals the authority rows below keep off the wire, and a client
    // that wants to show a tool call in progress already has the tool-call
    // events it is sent.
    "operation.authorized",
    // ── Authority ───────────────────────────────────────────────────────────
    // Written with the grant and rule rows they commit beside. Withheld because
    // a raw grant carries its subject, issuer and resource scope, which are
    // host identifiers and policy internals kept off the wire. The approval
    // events beside them were withheld until the first presenter, the editor
    // adapter, reviewed what a client is shown of a question, and are exposed
    // above.
    "capability.grant.issued",
    "capability.grant.consumed",
    "capability.grant.revoked",
    "capability.denied",
    "capability.approval_required",
    "policy.rule.created",
    // Trust changes. Withheld for the same reason and one more: a path subject
    // is a location on the host's filesystem, which is infrastructure kept out
    // of the public contract until a projection decides how much of it a client
    // needs.
    "workspace.trust.granted",
    "workspace.trust.revoked",
    // ── Processes and sandboxes ─────────────────────────────────────────────
    // A registered process's life and a refusal to launch one. Withheld because
    // they carry a sandbox spec digest, a backend name and a command line: how
    // this host confines code is infrastructure kept off the wire, and a
    // command line can carry whatever the model put in it. A client that wants
    // to show a command running has the tool-call events it is sent, which say
    // the same thing at the level of the conversation.
    "process.started",
    "process.ended",
    "sandbox.denied",
    // ── A person's settings ─────────────────────────────────────────────────
    // That a proposed change is about to be written, and that it was not after
    // all: steps of its person's answer, withheld because the answer says what
    // came of it and its end is sent.
    "setting.begun",
    "setting.stopped",
    // Whether a server it named answered, which is told to whoever asked it to
    // be asked, with why one did not.
    "setting.checked",
    // ── Browsers ────────────────────────────────────────────────────────────
    // A browser's run for an agent, where its pages went and whom they asked.
    // Withheld because a client shows what an agent does in one by the calls it
    // makes, and shows the browser itself by asking for it, and since the hosts
    // a page loads from are its business and not the conversation's.
    "browser.started",
    "browser.navigated",
    "browser.loaded",
    "browser.taken_over",
    "browser.ended",
    // ── Structured output ───────────────────────────────────────────────────
    // A deliverable's provenance and an output-contract failure. Withheld
    // because each names artifacts, and a rejection carries a validator's
    // account of a value the model produced: a client reads the outcome on
    // `turn.completed` and the mechanism on `inference.invocation.completed`,
    // which is what it can act on. Exposing the deliverable itself waits for a
    // projection that decides how much of an artifact a client is sent.
    "task.deliverable.produced",
    "inference.output.rejected",
    // ── Workspaces and change sets ──────────────────────────────────────────
    // A workspace's life, a change set's, and the journal of its publication.
    // Withheld because a root names its host directory and a change set names
    // the files it touches and the artifacts that hold them: what a client may
    // see of a workspace waited for the parent-review flow, which settled it:
    // they stay withheld, and a client reads a change set through the snapshot
    // and `changeset.inspect`.
    "workspace.created",
    "workspace.ended",
    "changeset.created",
    "changeset.publish.started",
    "changeset.published",
    "changeset.conflicted",
    "changeset.rejected",
    // A rule withdrawn because its policy file no longer holds it, withheld
    // with the rest of policy, and a waiting turn resumed, withheld until a
    // client acts on it: a resumed turn is visible to one already through the
    // tool and message events that follow.
    "policy.rule.revoked",
    "turn.resumed",
    // ── The Python kernel ───────────────────────────────────────────────────
    // A kernel's life and its saved namespaces. Withheld: a client sees
    // executions through the tool and operation events it already receives, and
    // a snapshot names the variables of a namespace no client is shown.
    "kernel.started",
    "kernel.ended",
    "kernel.snapshot.created",
    "kernel.restored",
    // Discard of a session's saved namespace, withheld with the rest of the
    // kernel's life: a client sees a restart in the method's answer, and a save
    // names variables no client is shown.
    "kernel.namespace.discarded",
    // The packages a person adds for a folder's kernels, withheld with
    // the rest of the kernel's life: the person who added them sees them at
    // their terminal, and an execution's result says what a kernel could not be
    // given.
    "kernel.environment.recorded",
    // ── Memory ──────────────────────────────────────────────────────────────
    // How the host formed, curated, recalled and indexed what it learned.
    // Withheld: they describe how the host reached an answer, and a memory's
    // words travel only in artifacts that forgetting purges, which a client
    // must never have been handed as a public value.
    "memory.proposal.created",
    "memory.proposal.refused",
    "memory.curated",
    "memory.created",
    "memory.evidence.added",
    "memory.relation.added",
    "memory.verified",
    "memory.retracted",
    "memory.superseded",
    "memory.expired",
    "memory.retention.changed",
    "memory.forgotten",
    "memory.consolidation.started",
    "memory.consolidation.completed",
    "memory.recalled",
    "memory.embedding_space.created",
    "memory.index.rebuilt",
    // Child agents: a child's task, first turn, result, budget and working
    // memory are read through `agent.inspect` or not at all. Working memory is
    // never sent to a client.
    "task.created",
    "agent.started",
    "agent.result.recorded",
    "budget.allocated",
    "budget.released",
    "working_memory.item.created",
    "working_memory.item.expired",
    // A message's read state is its recipient's.
    "agent.message.read",
    // A client reads an integration's tools through `extension.list`, and which
    // files of a skill an agent loaded is the agent's working; a credential
    // binding is the host's, and names where its material is kept.
    "skill.reference.loaded",
    "integration.catalog.updated",
    // A remote agent's card, as an MCP server's catalog: a client reads it
    // through `extension.list`.
    "integration.card.recorded",
    "extension.editor_server.forgotten",
    "credential.binding.recorded",
    "credential.binding.revoked",
    // Routing records, withheld as `inference.route.selected` is: a deployment,
    // its health and the lease holding it are infrastructure and expected to
    // move, and a model's catalog record is the host's configuration. A person
    // sees the route a session holds, by model name and provider kind with any
    // pin, in its snapshot. Exposing one later is not a breaking change;
    // withdrawing one would be.
    "inference.model.recorded",
    "inference.deployment.recorded",
    "inference.deployment.unavailable",
    "inference.capability.recorded",
    "inference.capability.withdrawn",
    "inference.deployment.health.changed",
    "inference.route.lease.started",
    "inference.route.lease.ended",
    // The dispatch mark is a timing internal to the host; the grant sweep's two
    // are withheld as every grant event is; and a host's recovery is the
    // host's, a client seeing the settlements that touch its session instead.
    // Exposing one later is not a breaking change.
    "operation.dispatched",
    "capability.grant.expired",
    "capability.grant.invalidated",
    // An answer held for its call, and recovery's release of one, withheld as
    // every grant event is.
    "capability.grant.held",
    "capability.grant.released",
    // A runtime plugin's run is the host's, as a deployment's health is.
    "extension.plugin.started",
    "extension.plugin.health_changed",
    "extension.plugin.stopped",
    "recovery.started",
    "recovery.completed",
    // A client's own account of having shown a person a question. Another
    // client has no use for it, and it changes nothing about the question,
    // whose end is exposed.
    "approval.presented",
    // A task delegated to a remote agent: its record names the remote agent's
    // own identities for it, and its question and the answer to it carry the
    // remote agent's words and the agent's to it, which the session's tool
    // calls already show the person through the operations that sent and joined
    // them. Withheld, as a child's result and its working are; exposing one
    // later is additive.
    "remote_task.created",
    "remote_task.updated",
    "remote_task.ended",
    "remote_task.message.received",
    "remote_task.message.sent",
    // Of a task given to an agent program: its report's arrival, which its end
    // tells with the result, and that its person's words reached it, which says
    // nothing the words' own event does not.
    "program_task.reported",
    "program_task.person_message.read",
    // Runtime checkpoint: an accelerator of the host's own resume, which says nothing a
    // client renders. A client sees a session's pause, archive and fork through the
    // session events it is sent.
    "runtime.checkpoint.created",
    // ── Protected paths, egress and secrets ─────────────────────────────────
    // A protected path a process created and its quarantine, the egress
    // gateway's refusals and its use, and a process asking for a secret's
    // value. Withheld, as `sandbox.denied` is: they name destinations,
    // addresses, workspace paths and credential bindings, which are how this
    // host confines code and what it holds, infrastructure kept off the wire. A
    // client sees what a call did through the tool and operation events it is
    // sent, and a reveal's question through the approval it raises.
    "workspace.protected_path.attempted",
    "egress.denied",
    "egress.used",
    "secret.reveal.requested",
    // ── Sign-ins and instruction files ──────────────────────────────────────
    // A person's sign-in to an MCP server and their sign-out, on the
    // integration's stream, and a folder's instruction file accepted, on its
    // root workspace's. None is on a session's stream, and the protocol leaves
    // open which events of other streams a client receives, so they are
    // withheld and their state reaches a client through the snapshot: the
    // sign-ins a held call waits for and the instruction files not accepted. An
    // issuer and its scopes, and a folder's paths, are the host's. A read of an
    // instruction file found changed while an agent could have written it is
    // withheld for the same reasons, its state the snapshot's unaccepted
    // instruction files.
    "integration.signed_in",
    "integration.signed_out",
    "workspace.instruction.accepted",
    "workspace.instruction.changed",
    // ── Artifact collection ─────────────────────────────────────────────────
    // A host start's collection of the artifacts nothing references, on the
    // `SYSTEM` stream: it describes the host, as recovery's events do, and
    // names no session's record.
    "artifact.collected",
    // ── Held-back tools and changed accounts ────────────────────────────────
    // A person's acceptance of an integration's held-back tools, and a sign-in
    // as another account withdrawing the answers and grants given for it, each
    // on the integration's stream as `integration.signed_in` is: withheld for
    // the same reasons, the person told by the command or the turn that caused
    // them.
    "integration.tools.accepted",
    "integration.account_changed",
    // ── Restore points ──────────────────────────────────────────────────────
    // An expiry pass's counts and bytes, on the `SYSTEM` stream: it describes
    // the host, as `artifact.collected` does, and names no session's record. A
    // person sees how far back undo reaches through `session.restore_points`.
    "workspace.restore_point.expired",
    // ── A store restored from a backup ──────────────────────────────────────
    // A person's restore of the store from a backup, on the `SYSTEM` stream: it
    // describes the host, as `recovery.started` does. A person sees what it
    // decides through `task.continuation.held`, which names the backup's time,
    // and the snapshot's hold.
    "store.restored",
];

/// The wire name for a durable event, or `None` if it has none.
///
/// A table rather than a passthrough of
/// [`DomainEvent::event_type`](oath_core::event::DomainEvent). `DomainEvent` is
/// `#[non_exhaustive]`, so this cannot be a match the compiler proves total;
/// what it can be is a match whose default *withholds*. An event nobody has
/// reviewed is not published, which is the direction the registry fixes: a
/// client can ignore a name it does not know, and a name it was never sent
/// cannot leak a domain-internal state onto a public contract.
///
/// Every name here is the durable identifier the event catalog gives the event.
/// Nothing is coarsened. Coarsening, which the protocol also allows, is
/// available and unused: the events that would need a coarser public form are
/// the ones this registry withholds outright.
#[must_use]
pub const fn public_name(event: &DomainEvent) -> Option<PublicEvent> {
    match event {
        // ── Session and conversation ────────────────────────────────────────
        DomainEvent::SessionCreated(_) => Some(PublicEvent::SessionCreated),
        DomainEvent::UserMessageReceived(_) => Some(PublicEvent::UserMessageReceived),
        DomainEvent::AssistantMessageCompleted(_) => Some(PublicEvent::AssistantMessageCompleted),
        DomainEvent::AssistantProgressRecorded(_) => Some(PublicEvent::AssistantProgressRecorded),
        // ── Turn lifecycle ──────────────────────────────────────────────────
        DomainEvent::TurnStarted(_) => Some(PublicEvent::TurnStarted),
        DomainEvent::TurnCompleted(_) => Some(PublicEvent::TurnCompleted),
        // Exposed: a client must know a turn stopped and which questions it
        // stopped on. It names approvals by identifier only; what each asks is
        // in the snapshot.
        DomainEvent::TurnWaiting(_) => Some(PublicEvent::TurnWaiting),
        DomainEvent::TurnMessageReceived(_) => Some(PublicEvent::TurnMessageReceived),
        DomainEvent::TurnMessageHeard(_) => Some(PublicEvent::TurnMessageHeard),
        DomainEvent::TurnMessageWithdrawn(_) => Some(PublicEvent::TurnMessageWithdrawn),
        // ── What the agent is doing, and what came of it ────────────────────
        DomainEvent::ToolCallRequested(_) => Some(PublicEvent::ToolCallRequested),
        DomainEvent::OperationStarted(_) => Some(PublicEvent::OperationStarted),
        DomainEvent::OperationCompleted(_) => Some(PublicEvent::OperationCompleted),
        DomainEvent::OperationFailed(_) => Some(PublicEvent::OperationFailed),
        // Exposed as `operation.failed` is: a person sees an uncertainty as it
        // is recorded, and its settlement.
        DomainEvent::OperationCancelled(_) => Some(PublicEvent::OperationCancelled),
        DomainEvent::OperationUnknown(_) => Some(PublicEvent::OperationUnknown),
        DomainEvent::OperationResolved(_) => Some(PublicEvent::OperationResolved),
        // ── Coordination state a client is meant to reflect ─────────────────
        DomainEvent::TaskStateUpdated(_) => Some(PublicEvent::TaskStateUpdated),
        // ── What an invocation cost ─────────────────────────────────────────
        // The completion, not the start: it carries the finish reason and the
        // usage, which is the part a client showing progress or spend needs.
        DomainEvent::InferenceInvocationCompleted(_) => {
            Some(PublicEvent::InferenceInvocationCompleted)
        }
        // Exposed: a person watching sees that the turn waits, for what and
        // until when, that a model declined and why, and what a deployment does
        // less of than it might. Each names a deployment or a model by the name
        // its person gave it, never an identity.
        DomainEvent::InferenceWaiting(_) => Some(PublicEvent::InferenceWaiting),
        DomainEvent::InferenceRefused(_) => Some(PublicEvent::InferenceRefused),
        DomainEvent::InferenceNoted(_) => Some(PublicEvent::InferenceNoted),
        // Exposed: a person must hear that a program they left running may have
        // read what they just saved. It names paths of their own folder and the
        // command as its call already showed it, and nothing any file holds.
        DomainEvent::SandboxCoverChanged(_) => Some(PublicEvent::SandboxCoverChanged),
        // Exposed: a person answers a proposal, in whichever client they are,
        // and sees there what became of it. By the settings' keys alone: what
        // would change is asked for.
        DomainEvent::SettingProposed(_) => Some(PublicEvent::SettingProposed),
        DomainEvent::SettingApplied(_) => Some(PublicEvent::SettingApplied),
        DomainEvent::SettingUndone(_) => Some(PublicEvent::SettingUndone),
        DomainEvent::SettingDismissed(_) => Some(PublicEvent::SettingDismissed),
        // ── A session's end, and the questions a person answers ─────────────
        // Exposed: a client shows a session's end, and must put a scope
        // question in front of the person who answers it. What the question
        // asks is in the snapshot, not in the event.
        DomainEvent::SessionClosed(_) => Some(PublicEvent::SessionClosed),
        DomainEvent::MemoryScopeQuestionRaised(_) => Some(PublicEvent::MemoryScopeQuestionRaised),
        DomainEvent::MemoryScopeQuestionAnswered(_) => {
            Some(PublicEvent::MemoryScopeQuestionAnswered)
        }
        DomainEvent::MemoryScopeQuestionWithdrawn(_) => {
            Some(PublicEvent::MemoryScopeQuestionWithdrawn)
        }
        // ── Compaction ──────────────────────────────────────────────────────
        // Exposed: a client can show that a session's context was compacted.
        // The event names the checkpoint, its sequence and the event it covers
        // through; the body stays an artifact.
        DomainEvent::ContextCheckpointCreated(_) => Some(PublicEvent::ContextCheckpointCreated),
        DomainEvent::AgentAdmitted(_) => Some(PublicEvent::AgentAdmitted),
        DomainEvent::AgentEnded(_) => Some(PublicEvent::AgentEnded),
        // Exposed: a client shows a verdict and a message as they happen.
        DomainEvent::ChangeSetVerified(_) => Some(PublicEvent::ChangeSetVerified),
        DomainEvent::AgentMessageSent(_) => Some(PublicEvent::AgentMessageSent),
        // Exposed: a client shows what extensions a host has, which a person
        // enabled, and when an agent took up a skill.
        DomainEvent::ExtensionInstalled(_) => Some(PublicEvent::ExtensionInstalled),
        DomainEvent::ExtensionEnabled(_) => Some(PublicEvent::ExtensionEnabled),
        DomainEvent::ExtensionDisabled(_) => Some(PublicEvent::ExtensionDisabled),
        DomainEvent::SkillActivated(_) => Some(PublicEvent::SkillActivated),
        // ── Approvals ───────────────────────────────────────────────────────
        // Exposed: the editor adapter is the first presenter, and puts a
        // question in front of the person as it is raised and takes it down
        // however it ends. Each body is the question as the snapshot gives it,
        // with no principal, grant or host path.
        DomainEvent::ApprovalRequested(_) => Some(PublicEvent::ApprovalRequested),
        DomainEvent::ApprovalGranted(_) => Some(PublicEvent::ApprovalGranted),
        DomainEvent::ApprovalDenied(_) => Some(PublicEvent::ApprovalDenied),
        DomainEvent::ApprovalExpired(_) => Some(PublicEvent::ApprovalExpired),
        DomainEvent::ApprovalCancelled(_) => Some(PublicEvent::ApprovalCancelled),
        // ── A session's lifecycle, and a question put to its person ─────────
        // Exposed, as `session.closed` is: a client shows a session paused,
        // archived or deleted, and must put an agent's question in front of the
        // person who answers it. A deletion's body names the session alone: the
        // ranges it removed are `global_seq`, which is not a public value.
        DomainEvent::SessionPaused(_) => Some(PublicEvent::SessionPaused),
        DomainEvent::SessionResumed(_) => Some(PublicEvent::SessionResumed),
        DomainEvent::SessionArchived(_) => Some(PublicEvent::SessionArchived),
        DomainEvent::SessionUnarchived(_) => Some(PublicEvent::SessionUnarchived),
        DomainEvent::SessionDeleted(_) => Some(PublicEvent::SessionDeleted),
        // ── What a session is called, and what its person set of it ─────────
        // Exposed: a client that shows any of them shows it as it is now, and
        // another client of the same person's may have changed it. Each body is
        // what the snapshot has of it, and no more.
        DomainEvent::SessionTitleSet(_) => Some(PublicEvent::SessionTitleSet),
        DomainEvent::SessionRoutePinned(_) => Some(PublicEvent::SessionRoutePinned),
        DomainEvent::SessionRouteUnpinned(_) => Some(PublicEvent::SessionRouteUnpinned),
        DomainEvent::SessionReasoningSet(_) => Some(PublicEvent::SessionReasoningSet),
        DomainEvent::SessionSpeedSet(_) => Some(PublicEvent::SessionSpeedSet),
        DomainEvent::PersonQuestionAsked(_) => Some(PublicEvent::PersonQuestionAsked),
        DomainEvent::PersonQuestionAnswered(_) => Some(PublicEvent::PersonQuestionAnswered),
        DomainEvent::PersonQuestionWithdrawn(_) => Some(PublicEvent::PersonQuestionWithdrawn),
        // ── What an execution displayed ─────────────────────────────────────
        // Exposed, the one kernel event that is: a client shows a plot or a
        // table as it is displayed. The body names the execution's operation,
        // the display's index, each representation's media type, size and
        // artifact, and its text form; the bytes are fetched through
        // `artifact.get`. A display is the code's output, which the model
        // wrote, so a client renders HTML and SVG only with scripts and the
        // network off.
        DomainEvent::KernelDisplayProduced(_) => Some(PublicEvent::KernelDisplayProduced),
        // ── A task's taint ──────────────────────────────────────────────────
        // Exposed: while it holds, every open-world write of the task asks the
        // person, never waived, and a client shows why. The body names the
        // task, the kind, the private integration and the read it descends
        // from, and the task it passed from; never what was read.
        DomainEvent::TaskTainted(_) => Some(PublicEvent::TaskTainted),
        // ── A task held for its person ──────────────────────────────────────
        // Exposed, on the session's stream: a person sees on their session that
        // a task waits for them and why. The body names the task, the
        // interrupted turn, the reason, how long its host was down and how many
        // turns in a row; nothing of the host.
        DomainEvent::TaskContinuationHeld(_) => Some(PublicEvent::TaskContinuationHeld),
        // ── A call held for a sign-in ───────────────────────────────────────
        // Exposed, on the session's stream: a client presents a held call as it
        // is held, the model's or one from code, and takes it down however it
        // ends, by a decline among others. Each body names the integration and
        // the calls, never a token, an address or a scope's consent text.
        DomainEvent::IntegrationSignInRequested(_) => Some(PublicEvent::IntegrationSignInRequested),
        DomainEvent::IntegrationSignInDeclined(_) => Some(PublicEvent::IntegrationSignInDeclined),
        // ── A span's restore point, and a person's restore ──────────────────
        // Exposed, on the session's stream: a client says when a turn's restore
        // point is partial or holds nothing, how many files a span changed, and
        // what a restore did. Each body names identities and counts, never a
        // path's content or a digest, and an artifact only in a completion's
        // difference.
        DomainEvent::RestorePointTaken(_) => Some(PublicEvent::RestorePointTaken),
        DomainEvent::RestorePointClosed(_) => Some(PublicEvent::RestorePointClosed),
        DomainEvent::RestoreStarted(_) => Some(PublicEvent::RestoreStarted),
        DomainEvent::WorkspaceRestored(_) => Some(PublicEvent::WorkspaceRestored),
        DomainEvent::RestoreRolledBack(_) => Some(PublicEvent::RestoreRolledBack),
        // ── An agent program at work ────────────────────────────────────────
        // Exposed, unlike a child's own words and a remote task's: it works on
        // its person's plan, beside whatever else the session does, and they may
        // speak to it, so they are shown what it does as it does it, under its
        // own name. Each body carries the program's words, past the secret gate,
        // and what it says it used; never its view, its process or where it
        // reaches.
        DomainEvent::ProgramTaskCreated(_) => Some(PublicEvent::ProgramTaskCreated),
        DomainEvent::ProgramTaskStarted(_) => Some(PublicEvent::ProgramTaskStarted),
        DomainEvent::ProgramConversationOpened(_) => Some(PublicEvent::ProgramConversationOpened),
        DomainEvent::ProgramSaid(_) => Some(PublicEvent::ProgramSaid),
        DomainEvent::ProgramPlanned(_) => Some(PublicEvent::ProgramPlanned),
        DomainEvent::ProgramStepBegan(_) => Some(PublicEvent::ProgramStepBegan),
        DomainEvent::ProgramStepEnded(_) => Some(PublicEvent::ProgramStepEnded),
        DomainEvent::ProgramQuestionSettled(_) => Some(PublicEvent::ProgramQuestionSettled),
        DomainEvent::ProgramMessageReceived(_) => Some(PublicEvent::ProgramMessageReceived),
        DomainEvent::ProgramMessageSent(_) => Some(PublicEvent::ProgramMessageSent),
        DomainEvent::ProgramPersonMessageSent(_) => Some(PublicEvent::ProgramPersonMessageSent),
        DomainEvent::ProgramTaskPaused(_) => Some(PublicEvent::ProgramTaskPaused),
        DomainEvent::ProgramTaskExtended(_) => Some(PublicEvent::ProgramTaskExtended),
        DomainEvent::ProgramTaskEnded(_) => Some(PublicEvent::ProgramTaskEnded),
        // Not a catch-all for convenience: `DomainEvent` is `#[non_exhaustive]`,
        // so a wildcard is mandatory, and withholding is the default.
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::event::{ContextDemandPlanned, SessionCreated, TurnStarted};
    use oath_core::ids::{ContextDemandId, EventId, PrincipalId, SessionId, TurnId};

    #[test]
    fn a_reviewed_event_has_the_name_the_catalog_gives_it() {
        // What this checks is the mapping's content. What it *cannot* check is
        // the structural claim — that a name comes from a table rather than from
        // `DomainEvent::type_name` — because the two agree for every exposed
        // event by design. `scripts/check_public_conformance.py` is what holds
        // that: it fails on a durable event named in neither this table nor
        // `WITHHELD`, which a passthrough would never do.
        let event = DomainEvent::SessionCreated(SessionCreated {
            session_id: SessionId::generate(),
            principal_id: PrincipalId::generate(),
            parent_session_id: None,
            fork_cursor: None,
        });
        assert_eq!(public_name(&event), Some(PublicEvent::SessionCreated));
    }

    #[test]
    fn an_exposed_name_is_the_durable_identifier_it_maps_from() {
        // Nothing is coarsened (permits it, as unused; no case needs it yet).
        // Stated as a test so a coarsened name, which would be a decision nobody
        // has taken, shows up here rather than as a surprise on the wire.
        let event = DomainEvent::TurnStarted(TurnStarted {
            turn_id: TurnId::generate(),
            trigger_event_id: EventId::generate(),
            intent: None,
            budget_id: None,
        });
        assert_eq!(
            public_name(&event).map(|name| name.as_str().to_owned()),
            Some(event.type_name().to_owned())
        );
    }

    #[test]
    fn a_catalogued_event_written_every_turn_is_still_not_published() {
        // Catalog membership never implies exposure. This event is written to
        // the ledger on every single turn and is still not published, which is
        // the whole point of the registry being a review rather than a
        // reflection of what exists.
        //
        // Note what this does *not* claim. `public_name` withholds through the
        // wildcard, so mechanically this event is withheld by omission; the
        // wildcard is unavoidable because `DomainEvent` is `#[non_exhaustive]`.
        // What makes it a decision rather than an oversight is the `WITHHELD`
        // row, which no Rust code reads and which
        // `scripts/check_public_conformance.py` compares against the domain's
        // events. Both halves are asserted here for that reason.
        let event = DomainEvent::ContextDemandPlanned(ContextDemandPlanned {
            context_demand_id: ContextDemandId::generate(),
            estimated_mandatory_tokens: 100,
            estimated_desired_tokens: 200,
            expected_output_tokens: 50,
        });
        assert_eq!(public_name(&event), None);
        assert!(WITHHELD.contains(&event.type_name()));
    }
}
