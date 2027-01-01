//! The `TraceBundle`: an immutable export snapshot, not a ledger.
//!
//! A bundle is produced by a versioned projection from canonical records, and
//! neither it nor a later bundle over the same records becomes canonical history.
//! Its identity is a [`TraceBundleId`], a type of its own, so it
//! cannot be passed where an event identity is expected.
//!
//! # What a bundle holds, and what it never holds
//!
//! Metadata, references and digests. **Never content bodies.** A bundle names
//! where content lives ([`ContentHandle`]) and a reader dereferences it live,
//! through an access check made at that moment, against records that deletion
//! and retention may since have removed. That is what makes "an immutable export
//! snapshot is not an exemption from deletion" hold by construction rather than
//! by a sweep that has to find every copy: there is no copy.
//!
//! The metadata a bundle does hold is still classified. A field that can carry
//! user content (a source reference is a file path, an exclusion reason names
//! what was dropped, a denial names the resource) is an [`Evidence`], which is
//! either present, redacted with a category, or unavailable with a reason. A
//! redacted field keeps no trace of its value: no digest, no length, no preview.
//!
//! # Missing is not absent
//!
//! Every place a record could be missing says so, in [`Gap`], and every metric
//! that could not be measured is [`Metric::Unknown`] rather than zero. A bundle
//! that silently omitted what it could not see would let a reader take "no
//! record" for "did not happen", which.
//!
//! # Provisional
//!
//! [`TRACE_BUNDLE_FORMAT_VERSION`] 1 is not a frozen schema. Lists the choices
//! to record before freezing it; this slice records its provisional answers.
//! When the format is frozen it becomes durable schema, then puts its owner.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use oath_core::capability::{Capability, DenialReason, ResourceScope};
use oath_core::context::{CandidateCoverage, Fidelity, FragmentKind, SemanticRole};
use oath_core::event::{EventType, GlobalSeq};
use oath_core::ids::{
    AgentId, ApprovalRequestId, ArtifactId, ContextDemandId, ContextManifestId, DeploymentId,
    EventId, GrantId, InvocationId, ModelId, OperationId, PrincipalId, RouteDecisionId, SessionId,
    TaskId, TurnId, WorkspaceId,
};
use oath_core::inference::{FinishReason, ReasoningCarriedCounts, ReasoningIntensity, RetryReason};
use oath_core::operation::OperationStatus;
use oath_core::sensitivity::Sensitivity;
use oath_core::session::{LoopOutcome, TurnStatus};
use oath_core::task::TaskStatus;
use oath_core::time::Timestamp;

use crate::redaction::TraceVisibility;

/// The bundle format this build writes. Provisional; see the module notes.
pub const TRACE_BUNDLE_FORMAT_VERSION: u32 = 1;

/// The projection that turned canonical records into a bundle.
///
/// Separate from the format: the same format can be filled by a revised
/// projection that reads the records differently, and a comparison must refuse
/// to align two bundles whose projections disagree.
///
/// Version 2: a tool call's arguments are fingerprinted by their canonical form
/// (`oath_core::json`), so a call written with other whitespace, keys in
/// another order or a string escaped otherwise is the same call; under 1 the
/// fingerprint was a digest of the text as the model wrote it.
pub const TRACE_PROJECTION_VERSION: u32 = 2;

/// Which field classifications and redaction rules applied.
pub const REDACTION_VERSION: u32 = 1;

/// Which export policy decided discovery and content access.
pub const EXPORT_POLICY_VERSION: u32 = 1;

/// A bundle's identity.
///
/// Derived from the bundle's metadata-only form ([`TraceBundle::identity_form`]),
/// never from content: an identity every reader sees must not let a reader
/// confirm a guess about a field withheld from it. The full body is checked by
/// [`TraceBundle::body_digest`], which only a reader at the writer's level is
/// shown. Deliberately not an [`EventId`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TraceBundleId(String);

impl TraceBundleId {
    /// The prefix every bundle identity carries.
    pub const PREFIX: &'static str = "trace-bundle_";

    /// The placeholder a body is digested with, before it has an identity.
    #[must_use]
    pub fn unsealed() -> Self {
        Self(String::new())
    }

    /// An identity from a digest's textual form.
    #[must_use]
    pub fn from_digest(digest: &str) -> Self {
        Self(format!("{}{digest}", Self::PREFIX))
    }

    /// Whether this is the unsealed placeholder.
    #[must_use]
    pub fn is_unsealed(&self) -> bool {
        self.0.is_empty()
    }

    /// The textual form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for TraceBundleId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A field that may carry user content, and whether this reader may see it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "state", content = "value")]
pub enum Evidence<T> {
    /// The value, which this reader may see.
    Present(T),
    /// Withheld from this reader. Nothing about the value is kept.
    Redacted(RedactionCategory),
    /// Not recorded, or no longer available.
    Unavailable(Unavailability),
}

impl<T> Evidence<T> {
    /// The value, if this reader may see it.
    #[must_use]
    pub const fn present(&self) -> Option<&T> {
        match self {
            Self::Present(value) => Some(value),
            Self::Redacted(_) | Self::Unavailable(_) => None,
        }
    }
}

/// What kind of field was withheld. Counts of these form the redaction report;
/// the values never appear in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RedactionCategory {
    /// Where a context fragment came from: often a file path.
    SourceRef,
    /// Why the compiler kept or dropped a fragment: names what it concerned.
    CompilerReason,
    /// What a capability request would have applied to.
    ResourceScope,
    /// A failure's text, which may quote what failed.
    ErrorText,
    /// A fingerprint of a tool's arguments. Low-entropy arguments make a digest
    /// guessable, so it is withheld with the arguments rather than treated as
    /// an opaque identifier.
    ArgumentsFingerprint,
    /// A digest of content: an artifact's, the source events', or the bundle
    /// body's. For the same reason as a fingerprint: a digest of low-entropy
    /// content confirms a guess of that content.
    ContentDigest,
    /// A denial's detail. Its kind is metadata; some kinds carry text, such as
    /// the constraint that could not be enforced.
    DenialDetail,
}

/// Why a field has no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Unavailability {
    /// The canonical record never held it.
    NotRecorded,
    /// The record that held it has been deleted or has expired.
    SourceRemoved,
}

/// A measured quantity, or an explicit statement that there is none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "state", content = "value")]
pub enum Metric {
    /// Measured.
    Value(u64),
    /// Not measured, or not measurable from what was recorded.
    Unknown,
    /// Does not apply to this run.
    NotApplicable,
}

impl Metric {
    /// The value, if measured.
    #[must_use]
    pub const fn value(self) -> Option<u64> {
        match self {
            Self::Value(v) => Some(v),
            Self::Unknown | Self::NotApplicable => None,
        }
    }
}

/// Where a piece of content lives, without the content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentHandle {
    /// The event whose payload names the content.
    pub event_id: EventId,
    /// Where within the canonical records it is.
    pub locator: ContentLocator,
    /// Its classification when exported: the stricter of the event's and the
    /// artifact's. A reader re-checks the artifact's current classification.
    pub sensitivity: Sensitivity,
}

/// Where a [`ContentHandle`]'s content is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum ContentLocator {
    /// Inline in the event's payload.
    Inline,
    /// In the artifact store.
    Artifact {
        /// Which artifact.
        artifact_id: ArtifactId,
        /// Its digest when exported, so a reader can tell the same bytes from
        /// different ones, and a deleted artifact from one never captured.
        /// Classified with the content it digests.
        digest: Evidence<String>,
    },
}

/// The bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceBundle {
    /// Identity from the metadata-only form; [`TraceBundleId::unsealed`] until
    /// exported.
    pub id: TraceBundleId,
    /// A digest of the whole body as exported, for integrity. Withheld from
    /// any reader who does not see the body as it was written, since it could
    /// otherwise confirm a guess about what was withheld.
    pub body_digest: Evidence<String>,
    /// [`TRACE_BUNDLE_FORMAT_VERSION`] when written.
    pub format_version: u32,
    /// [`TRACE_PROJECTION_VERSION`] when written.
    pub projection_version: u32,
    /// When the export ran.
    pub created_at: Timestamp,
    /// Which canonical records it was projected from.
    pub source: BundleSource,
    /// Digests, references and gaps.
    pub source_integrity: SourceIntegrity,
    /// Under what access it was produced, and what that withheld.
    pub access: AccessRecord,
    /// The workspaces the run touched.
    pub environment: Environment,
    /// Routes and model invocations.
    pub inference: InferenceTrace,
    /// Demands and manifests.
    pub context: ContextTrace,
    /// Tool calls, operations and authority decisions.
    pub activity: ActivityTrace,
    /// How each turn ended.
    pub outcome: OutcomeTrace,
    /// Tokens, cost, calls, errors.
    pub usage: UsageTrace,
    /// Every source event, as metadata only.
    pub events: Vec<EventIndexEntry>,
}

/// Which records a bundle came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSource {
    /// The session.
    pub session_id: SessionId,
    /// The task.
    pub task_id: TaskId,
    /// Agents that appear in the records.
    pub agent_ids: Vec<AgentId>,
    /// Turns, in the order they started.
    pub turn_ids: Vec<TurnId>,
    /// The first event projected, if any.
    pub first_global_seq: Option<GlobalSeq>,
    /// The ledger position the export read up to, and no further.
    ///
    /// Export is snapshot-consistent across the selected range. Events
    /// committed after this position are outside the bundle even if they
    /// concern the same task.
    pub high_water: GlobalSeq,
}

/// What a reader can verify, and what could not be seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceIntegrity {
    /// A digest over the source events as read. Classified at the strictest
    /// sensitivity among them, because inline content is part of what it
    /// digests.
    pub event_digest: Evidence<String>,
    /// That strictest sensitivity.
    pub event_sensitivity: Sensitivity,
    /// Every artifact the source events reference.
    pub artifacts: Vec<ArtifactEvidence>,
    /// What is missing or incomplete.
    pub gaps: Vec<Gap>,
}

/// One artifact the source events reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactEvidence {
    /// Which artifact.
    pub artifact_id: ArtifactId,
    /// Its digest when exported, if it was still catalogued, classified with
    /// its content.
    pub digest: Evidence<String>,
    /// Its catalogued classification.
    pub sensitivity: Sensitivity,
    /// Whether its bytes were present and matched.
    pub state: ArtifactState,
}

/// An artifact's condition when a bundle was exported or reopened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ArtifactState {
    /// Catalogued, present, and matching its digest.
    Available,
    /// Deleted, expired, or never stored. The reference and any digest remain
    /// as historical metadata.
    Unavailable,
    /// Present, but its bytes no longer match the recorded digest.
    DigestMismatch,
}

/// Something a reader must not mistake for absence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum Gap {
    /// A compilation event names a manifest that could not be read.
    ManifestMissing {
        /// Which manifest.
        manifest_id: ContextManifestId,
    },
    /// A manifest's excluded list is not known to be whole, so absence from it
    /// proves nothing.
    CandidateCoverageIncomplete {
        /// Which manifest.
        manifest_id: ContextManifestId,
        /// What it says about itself.
        coverage: CandidateCoverage,
    },
    /// Excluded entries that do not say what they excluded.
    ExclusionSourceNotRecorded {
        /// Which manifest.
        manifest_id: ContextManifestId,
        /// How many entries.
        count: u32,
    },
    /// A turn that started and has no recorded end within the range.
    TurnIncomplete {
        /// Which turn.
        turn_id: TurnId,
    },
    /// An invocation that started and has no recorded completion.
    InvocationIncomplete {
        /// Which invocation.
        invocation_id: InvocationId,
    },
    /// A tool call with no recorded outcome.
    OperationUnsettled {
        /// Which operation.
        operation_id: OperationId,
    },
    /// An artifact a source event references is not available.
    ArtifactUnavailable {
        /// Which artifact.
        artifact_id: ArtifactId,
    },
    /// An artifact is present but does not match its digest.
    ArtifactDigestMismatch {
        /// Which artifact.
        artifact_id: ArtifactId,
    },
    /// An operation that started with no `operation.authorized`: journaled
    /// before authorizations were recorded. Not evidence that it was
    /// unauthorized.
    AuthorizationNotRecorded {
        /// Which operation.
        operation_id: OperationId,
    },
    /// Denials that name no operation: recorded before, or refusals of checks
    /// that belonged to none. Such a denial cannot be attributed to one tool
    /// call from the record alone.
    DenialsNotLinkedToOperations,
    /// Source events that existed at export and have since been removed.
    SourceEventsRemoved {
        /// How many.
        count: u32,
    },
}

/// Under what access a bundle was produced or viewed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRecord {
    /// Who.
    pub principal_id: PrincipalId,
    /// At what level.
    pub visibility: TraceVisibility,
    /// [`EXPORT_POLICY_VERSION`].
    pub export_policy_version: u32,
    /// [`REDACTION_VERSION`].
    pub redaction_version: u32,
    /// What was withheld, by category and count only.
    pub redaction_report: Vec<RedactionCount>,
    /// Whether anything is missing or withheld.
    pub content_completeness: Completeness,
}

/// How many fields of one category were withheld.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionCount {
    /// The category.
    pub category: RedactionCategory,
    /// How many.
    pub count: u32,
}

/// Whether a bundle is whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Completeness {
    /// No gaps and nothing withheld.
    Complete,
    /// Something is missing or withheld; see the gaps and the report.
    Partial,
}

/// The workspaces the run touched.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Environment {
    /// Workspaces named by the source events.
    pub workspace_ids: Vec<WorkspaceId>,
}

/// Routes and invocations.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InferenceTrace {
    /// Every route selected.
    pub routes: Vec<RouteTrace>,
    /// Every invocation started.
    pub invocations: Vec<InvocationTrace>,
}

/// One route decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTrace {
    /// Which decision.
    pub route_decision_id: RouteDecisionId,
    /// The `inference.route.selected` event.
    pub event_id: EventId,
    /// The model.
    pub model_id: ModelId,
    /// The deployment.
    pub deployment_id: DeploymentId,
    /// The reasoning level.
    pub reasoning_effort: ReasoningIntensity,
}

/// One model invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationTrace {
    /// Which invocation.
    pub invocation_id: InvocationId,
    /// The route it used.
    pub route_decision_id: RouteDecisionId,
    /// What it was given.
    pub context_manifest_id: ContextManifestId,
    /// The turn it belongs to, if the event named one.
    pub turn_id: Option<TurnId>,
    /// `inference.invocation.started`.
    pub started_event_id: EventId,
    /// `inference.invocation.completed`, if recorded.
    pub completed_event_id: Option<EventId>,
    /// Why generation stopped, if recorded.
    pub finish_reason: Option<FinishReason>,
    /// Tokens sent.
    pub input_tokens: Metric,
    /// Tokens generated.
    pub output_tokens: Metric,
    /// Cost in micro-units.
    pub cost_micros: Metric,
    /// Whether the provider reported the figures, or the host estimated them.
    pub provider_reported: Option<bool>,
    /// 1 for a first attempt.
    pub attempt_index: u32,
    /// The attempt this one retried, if it is a retry.
    pub retry_of_invocation_id: Option<InvocationId>,
    /// Why the retried attempt ended.
    pub retry_reason: Option<RetryReason>,
    /// How much of its turn's reasoning state it carried, and how much of
    /// that its provider set aside, where it carried any: so a reader sees
    /// whether a deployment uses the reasoning it is sent. Absent from a bundle
    /// written before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_carried: Option<ReasoningCarriedCounts>,
    /// The invocation whose answer it goes on with, where its provider cut
    /// that off. Absent from a bundle written before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continues_invocation_id: Option<InvocationId>,
    /// What it would have cost at the ordinary price, where it was served at less
    /// since nobody waited for it. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordinary_cost_micros: Option<u64>,
}

/// Demands and manifests.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ContextTrace {
    /// Every demand planned.
    pub demand_ids: Vec<ContextDemandId>,
    /// Every manifest compiled.
    pub manifests: Vec<ManifestTrace>,
}

/// One compiled context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestTrace {
    /// Which manifest.
    pub manifest_id: ContextManifestId,
    /// The `context.compiled` event.
    pub event_id: EventId,
    /// The turn it was compiled for; absent for a host workload's, a memory
    /// curator's or a consolidation's.
    pub turn_id: Option<TurnId>,
    /// The event's classification, which its content fields inherit.
    pub sensitivity: Sensitivity,
    /// The route's window.
    pub context_limit: u64,
    /// Tokens allocated to input.
    pub input_budget: u64,
    /// Tokens held back for output.
    pub output_reserve: u64,
    /// Whether the excluded list is whole.
    pub coverage: CandidateCoverage,
    /// What was kept.
    pub selected: Vec<SelectedTrace>,
    /// What was left out.
    pub excluded: Vec<ExcludedTrace>,
}

/// One selected fragment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedTrace {
    /// What it was to the compiler.
    pub kind: FragmentKind,
    /// Its standing when rendered.
    pub semantic_role: SemanticRole,
    /// How much of it was rendered.
    pub fidelity: Fidelity,
    /// Its estimated cost at that fidelity.
    pub token_cost: u64,
    /// Where it came from.
    pub source: Evidence<String>,
    /// Why it was kept.
    pub reason: Evidence<String>,
}

/// One excluded candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcludedTrace {
    /// Where it came from.
    pub source: Evidence<String>,
    /// Why it was dropped.
    pub reason: Evidence<String>,
}

/// Tool calls and authority decisions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ActivityTrace {
    /// Every tool call requested.
    pub tool_calls: Vec<ToolCallTrace>,
    /// Every authority decision recorded.
    pub authority: Vec<AuthorityTrace>,
}

/// One tool call and what became of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallTrace {
    /// The operation it became.
    pub operation_id: OperationId,
    /// The tool.
    pub tool_name: String,
    /// The turn it was requested in, if the event named one.
    pub turn_id: Option<TurnId>,
    /// `tool.call.requested`.
    pub requested_event_id: EventId,
    /// The request's classification.
    pub sensitivity: Sensitivity,
    /// Where the arguments are.
    pub arguments: ContentHandle,
    /// A fingerprint of the arguments, for aligning the same call across runs.
    pub arguments_fingerprint: Evidence<String>,
    /// The operation's recorded authorization, if it was authorized. Absent for a
    /// refused operation, and for one journaled before authorizations were
    /// recorded, which [`Gap::AuthorizationNotRecorded`] then says.
    pub authorization: Option<AuthorizationTrace>,
    /// What happened.
    pub outcome: ToolOutcomeTrace,
}

/// An operation's `operation.authorized`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationTrace {
    /// The event.
    pub event_id: EventId,
    /// What was authorized.
    pub capabilities: Vec<Capability>,
    /// The grants that authorized it.
    pub grant_ids: Vec<GrantId>,
}

/// How a tool call ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum ToolOutcomeTrace {
    /// `operation.completed`.
    Completed {
        /// The event.
        event_id: EventId,
        /// Where the observation is.
        observation: ContentHandle,
    },
    /// `operation.failed`.
    Failed {
        /// The event.
        event_id: EventId,
        /// The event's classification, which the error text inherits.
        sensitivity: Sensitivity,
        /// The terminal status.
        status: OperationStatus,
        /// What went wrong.
        error: Evidence<String>,
    },
    /// No outcome recorded within the range.
    Unsettled,
}

/// One recorded authority decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityTrace {
    /// The event.
    pub event_id: EventId,
    /// The operation the decision concerned, when the record names one.
    pub operation_id: Option<OperationId>,
    /// The event's classification.
    pub sensitivity: Sensitivity,
    /// What was decided.
    pub decision: AuthorityDecisionTrace,
}

/// The authority decisions the ledger records.
///
/// Denials, escalations, grants and approvals. An effectful operation's
/// successful authorization is on its tool call, as
/// [`ToolCallTrace::authorization`]; an allowed check that belongs to no
/// operation is not evented, and a bundle cannot list one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum AuthorityDecisionTrace {
    /// `capability.denied`.
    Denied {
        /// What was asked for.
        capability: Capability,
        /// What it would have applied to.
        resource: Evidence<ResourceScope>,
        /// Which kind of denial, as metadata.
        reason_kind: String,
        /// The denial in full, which some kinds give free text.
        reason: Evidence<DenialReason>,
    },
    /// `capability.approval_required`.
    ApprovalRequired {
        /// What was asked for.
        capability: Capability,
        /// What it would have applied to.
        resource: Evidence<ResourceScope>,
    },
    /// `capability.grant.issued`.
    GrantIssued {
        /// Which grant.
        grant_id: GrantId,
        /// What it authorizes.
        capability: Capability,
    },
    /// `capability.grant.consumed`.
    GrantConsumed {
        /// Which grant.
        grant_id: GrantId,
    },
    /// `capability.grant.revoked`.
    GrantRevoked {
        /// Which grant.
        grant_id: GrantId,
    },
    /// `approval.requested`, `.granted`, `.denied`, `.expired` or `.cancelled`.
    Approval {
        /// Which request.
        approval_id: ApprovalRequestId,
        /// Which of the five.
        event_type: EventType,
    },
}

/// How the run ended.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OutcomeTrace {
    /// Every turn.
    pub turns: Vec<TurnTrace>,
    /// The task's status at the last recorded update in range.
    pub final_task_status: Option<TaskStatus>,
}

/// One turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnTrace {
    /// Which turn.
    pub turn_id: TurnId,
    /// `turn.started`.
    pub started_event_id: EventId,
    /// `turn.completed`, if recorded.
    pub completed_event_id: Option<EventId>,
    /// How it ended, if recorded.
    pub status: Option<TurnStatus>,
    /// What the loop concluded, if recorded.
    pub outcome: Option<LoopOutcome>,
    /// Where the final assistant message is, if there was one.
    pub assistant_message: Option<ContentHandle>,
}

/// Resource use, derived from usage records rather than the transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageTrace {
    /// Input tokens across every completed invocation.
    pub input_tokens: Metric,
    /// Output tokens likewise.
    pub output_tokens: Metric,
    /// Cost, when every invocation reported one.
    pub cost_micros: Metric,
    /// What that would have been at the ordinary price, where some of it was
    /// served at less since nobody waited for it. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordinary_cost_micros: Option<u64>,
    /// Whether any figure was estimated by the host rather than reported.
    pub tokens_estimated: bool,
    /// Invocations started.
    pub model_calls: Metric,
    /// Tool calls requested.
    pub tool_calls: Metric,
    /// Tool calls that failed.
    pub tool_errors: Metric,
    /// Invocations that retried an earlier one.
    pub retries: Metric,
    /// First turn start to last turn end, from event timestamps.
    pub wall_time_millis: Metric,
}

impl UsageTrace {
    /// The cost a run is compared by: at the ordinary price, whatever it was served at.
    #[must_use]
    pub fn compared_cost(&self) -> Metric {
        (self.ordinary_cost_micros).map_or(self.cost_micros, Metric::Value)
    }
}

/// One source event, as metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventIndexEntry {
    /// Which event.
    pub event_id: EventId,
    /// Its ledger position.
    pub global_seq: GlobalSeq,
    /// Its durable type.
    pub event_type: EventType,
    /// The turn, if any.
    pub turn_id: Option<TurnId>,
    /// What caused it, if recorded.
    pub causation_id: Option<EventId>,
    /// Its classification.
    pub sensitivity: Sensitivity,
}

impl TraceBundle {
    /// Every content handle the bundle names, for checking a read request
    /// against: a reader may dereference only what its bundle actually names.
    #[must_use]
    pub fn content_handles(&self) -> Vec<&ContentHandle> {
        let mut out = Vec::new();
        for call in &self.activity.tool_calls {
            out.push(&call.arguments);
            if let ToolOutcomeTrace::Completed { observation, .. } = &call.outcome {
                out.push(observation);
            }
        }
        for turn in &self.outcome.turns {
            if let Some(message) = &turn.assistant_message {
                out.push(message);
            }
        }
        out
    }

    /// Every source event identity.
    #[must_use]
    pub fn event_ids(&self) -> BTreeSet<EventId> {
        self.events.iter().map(|e| e.event_id).collect()
    }

    /// The body a digest is computed over: the bundle with its identity and
    /// body digest blanked.
    #[must_use]
    pub fn unsealed(&self) -> Self {
        let mut body = self.clone();
        body.id = TraceBundleId::unsealed();
        body.body_digest = Evidence::Unavailable(Unavailability::NotRecorded);
        body
    }
}
