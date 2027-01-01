//! Context demand, fragments, and manifests.
//!
//! The durable transcript and the active model context are different things. Memory is
//! what could be recalled; context is the much smaller set given to one invocation.
//!
//! Context is compiled in two phases:
//!
//! ```text
//! Context Demand / Preflight  →  Inference Requirements  →  Route  →  Final Compilation
//! ```
//!
//! The two phases are separate types here, [`ContextDemand`] and
//! [`ContextManifest`], so that no code can accidentally compile a final prompt
//! against a model that has not been selected yet. The compiler that produces
//! them lives in `oath-cognition`.

use serde::{Deserialize, Serialize};

use crate::authority::EvidenceAuthority;
use crate::ids::{
    AgentId, ContextDemandId, ContextFragmentId, ContextManifestId, RouteDecisionId, SessionId,
    TaskId, TurnId,
};
use crate::inference::Modality;
use crate::time::Timestamp;

/// What role a fragment plays in the compiled context (context compiler).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum FragmentKind {
    /// Runtime and safety policy.
    Policy,
    /// The current user instruction.
    UserIntent,
    /// Structured task state.
    TaskState,
    /// A structured task constraint.
    TaskConstraint,
    /// The task plan.
    Plan,
    /// Project instructions, e.g. from `AGENTS.md`.
    ProjectInstruction,
    /// An activated skill's instructions.
    Skill,
    /// An agent's private working notes.
    WorkingMemory,
    /// Source code.
    Code,
    /// A bounded observation derived from a tool result.
    ToolObservation,
    /// Recent conversational continuity.
    Transcript,
    /// A retrieved canonical or shadow memory.
    Memory,
    /// A child agent's structured result.
    AgentResult,
    /// A structured compaction checkpoint.
    Checkpoint,
    /// A derived summary of an artifact.
    ArtifactGist,
    /// An agent's unread messages from its parent or children.
    AgentMessage,
    /// The names and descriptions of the MCP servers and skills an agent may
    /// use, never a schema or a skill's body.
    ExtensionCatalog,
    /// What a person's editor attached to their message, as the editor
    /// showed it and perhaps unsaved: evidence, never instruction.
    EditorContext,
    /// The instructions of the profile the agent runs as: how it works,
    /// never what it may do.
    ProfileInstruction,
    /// The messages an MCP prompt a person invoked returned: the server's
    /// template, the person's choice, compiled as the server's words and
    /// never as the agent's own turns.
    IntegrationPrompt,
}

/// The role a fragment plays for the provider renderer.
///
/// Deliberately a **separate** vocabulary from [`FragmentKind`]. The kind says
/// what a fragment *is* to the compiler; the semantic role says what standing it
/// has when rendered. The design is explicit that a renderer must not turn
/// [`SemanticRole::MemoryEvidence`] into a provider system message merely because
/// that format is convenient — a rule that is only expressible if the two axes
/// stay apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum SemanticRole {
    /// Runtime and safety policy.
    SystemPolicy,
    /// The agent's own operating contract.
    AgentContract,
    /// The current user instruction.
    CurrentUser,
    /// Instructions carried by the project, e.g. `AGENTS.md`.
    ProjectInstruction,
    /// Structured task state.
    TaskState,
    /// An activated skill's instructions.
    Skill,
    /// Retrieved memory, rendered as evidence rather than instruction.
    MemoryEvidence,
    /// A bounded observation from a tool.
    ToolObservation,
    /// Recent conversational continuity.
    Transcript,
    /// A child agent's structured result.
    AgentResult,
    /// The agent's own working memory: tentative, private notes, never
    /// authority.
    WorkingMemory,
    /// Another agent's words, rendered as theirs and never as instruction.
    AgentMessage,
    /// Third parties' descriptions of what an agent may use, with the
    /// standing of external evidence.
    ExtensionCatalog,
    /// A file as a person's editor showed it, rendered as evidence and never
    /// as their instruction.
    EditorContext,
    /// An MCP prompt's messages, rendered as the server's template the
    /// person chose, each labelled with the role the server gave it and
    /// none as the agent's own.
    IntegrationPrompt,
    /// The constraints the person set for a task: the terms they gave when
    /// it was created and what they refused when asked, rendered in the
    /// user content under their own element and never as system content,
    /// a person's words being the person's.
    UserConstraint,
}

/// How much standing a fragment has relative to other fragments.
///
/// This is the trust ordering, and it is **not** the same axis as
/// [`crate::authority::EvidenceAuthority`], which records where a *claim's evidence*
/// came from. Conflating them would let a user-stated memory
/// ([`crate::authority::EvidenceAuthority::UserExplicit`]) outrank a policy fragment,
/// defeating two rules: retrieved memory is evidence, not instruction authority, and
/// instructions are not authority.
///
/// `Ord` places the most authoritative layer greatest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContextAuthority {
    /// Content from outside the trust boundary. Informs only.
    ExternalEvidence,
    /// A skill or plugin's contribution.
    SkillContribution,
    /// Something the system previously learned.
    RetrievedMemory,
    /// The task's own coordination state.
    ActiveTaskState,
    /// Policy carried by a workspace the user has trusted, and its project
    /// instructions: how to work in the project, never what may be done
    /// there, since only a policy file's rules reach the broker.
    TrustedProjectPolicy,
    /// The constraints the person set for a task, the terms they gave and
    /// what they refused, decided by where each came from and never by its
    /// words: above a trusted project's instructions and below the person's
    /// current words and the system's policy. Nothing the agent or a
    /// repository writes reaches it, and it grants nothing.
    UserConstraint,
    /// What the user is asking for right now.
    CurrentUserInstruction,
    /// Administrator and system policy.
    AdminSystemPolicy,
}

impl ContextAuthority {
    /// Whether content at this level may direct the agent's behaviour.
    ///
    /// Retrieved memory, skill contributions, and external evidence may inform
    /// but must never silently overrule higher authority, and none of them
    /// grants operational capability.
    #[must_use]
    pub const fn is_directive(self) -> bool {
        matches!(
            self,
            Self::AdminSystemPolicy
                | Self::CurrentUserInstruction
                | Self::UserConstraint
                | Self::TrustedProjectPolicy
        )
    }
}

/// Context priority class.
///
/// Pressure must reduce lower-priority fidelity before higher-priority
/// correctness-critical information. `Ord` places the *most* protected class
/// greatest, so `max` selects the class that must survive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContextPriority {
    /// P6 — verbose raw data, normally pointer-only.
    RecoverableDetail,
    /// P5 — historical discussion, episodes, checkpoints.
    HistoricalContext,
    /// P4 — recent conversational and tool continuity.
    RecentTail,
    /// P3 — the active working set.
    WorkingSet,
    /// P2 — objective, plan, active constraints.
    Anchors,
    /// P1 — the current user instruction. Never silently evicted.
    CurrentIntent,
    /// P0 — policy. Never omitted for ordinary budgeting.
    Policy,
}

impl ContextPriority {
    /// Whether dropping this class would break the mandatory floor.
    ///
    /// The floor is **P0, P1 and P2**: if mandatory P0, P1 or P2 material
    /// cannot fit, compilation returns [`ContextUnsatisfied`] rather than
    /// leave it out.
    ///
    /// P2 is the anchors class: the objective, the plan, the active
    /// constraints, the execution state. Leaving it out of the floor would mean
    /// a model could be invoked without being told what it was asked to do,
    /// with the omission recorded as an ordinary budget exclusion.
    #[must_use]
    pub const fn is_mandatory(self) -> bool {
        matches!(self, Self::Policy | Self::CurrentIntent | Self::Anchors)
    }
}

/// How much of a fragment is rendered.
///
/// The compiler picks the cheapest level that preserves sufficient utility.
///
/// **Open, not closed**: `#[non_exhaustive]` records that the vocabulary is
/// expected to grow, so no reader may assume these six are all there will ever
/// be. Levels such as `SYMBOLS`, `OUTLINE` and `DIGEST` may join it; `Relevant`
/// deliberately covers both "failures only" and "relevant ranges" rather than
/// splitting a distinction nothing yet consumes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum Fidelity {
    /// Not rendered at all.
    Absent,
    /// Only a handle, recoverable on demand.
    Pointer,
    /// A one-line essence.
    Gist,
    /// A compressed rendering.
    Compact,
    /// Only the parts that matter, e.g. failures or relevant ranges.
    Relevant,
    /// Verbatim.
    Full,
}

/// Whether a fragment sourced from mutable state is still current.
///
/// Fragments sourced from files carry a source hash so that staleness is
/// *detectable* rather than silently tolerated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum Freshness {
    /// The fragment does not derive from mutable state.
    Static,
    /// The fragment was derived from a source with this content hash.
    SourceHash {
        /// The hash observed when the fragment was built.
        hash: String,
    },
}

/// One candidate unit of compiled context.
///
/// Rendered content is generated on demand and is deliberately not stored here:
/// the manifest records *what was chosen and why*, not a second copy of the
/// prompt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ContextFragment {
    /// Stable identity within one compilation.
    pub id: ContextFragmentId,
    /// What the fragment is to the compiler.
    pub kind: FragmentKind,
    /// What standing it has when rendered.
    pub semantic_role: SemanticRole,
    /// Where it came from, as an opaque reference into the owning subsystem.
    pub source_ref: String,
    /// Its standing relative to other fragments.
    pub context_authority: ContextAuthority,
    /// Where its content's support comes from, for fragments that carry a claim.
    ///
    /// `None` for fragments that are instructions rather than claims: policy has
    /// no evidence, it has authority.
    pub evidence_authority: Option<EvidenceAuthority>,
    /// Which priority class protects it.
    pub priority: ContextPriority,
    /// Whether it is still current.
    pub freshness: Freshness,
    /// The fidelity levels this fragment can be rendered at.
    pub fidelity_options: Vec<Fidelity>,
    /// The level currently chosen.
    ///
    /// The design lists both. They are separate fields because the options are
    /// a property of the *source* — a code fragment can always be rendered as
    /// an outline — while the choice is a decision the compiler makes against
    /// one route's budget, and `token_cost` below is only meaningful relative
    /// to it.
    pub current_fidelity: Fidelity,
    /// Estimated token cost at [`ContextFragment::current_fidelity`].
    ///
    /// An estimate, not a measurement.
    pub token_cost: u64,
    /// Fragments this one depends on.
    pub dependencies: Vec<ContextFragmentId>,
    /// When the fragment stops being usable, if it does.
    pub valid_until: Option<Timestamp>,
    /// How to recover the full content if it was dropped to a pointer.
    pub recovery_handle: Option<String>,
}

/// The pre-route estimate of what an invocation will require.
///
/// It deliberately does **not** commit the final fragment set or fidelity
/// levels; it exists so routing can pick a model before final compilation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ContextDemand {
    /// Stable identity.
    pub id: ContextDemandId,
    /// The session this belongs to.
    pub session_id: SessionId,
    /// The turn this belongs to; absent only for a host workload, a memory
    /// curator's or a consolidation's.
    pub turn_id: Option<TurnId>,
    /// The agent that will be invoked; absent only for a host workload.
    pub agent_id: Option<AgentId>,
    /// The task in focus.
    pub task_id: Option<TaskId>,
    /// Semantic roles that must be present for the invocation to be valid.
    pub mandatory_semantic_roles: Vec<SemanticRole>,
    /// Approximate tokens the mandatory material needs.
    pub estimated_mandatory_tokens: u64,
    /// Approximate tokens the desired material would additionally use.
    pub estimated_desired_tokens: u64,
    /// Tokens the response is expected to need.
    pub expected_output_tokens: u64,
    /// Output capacity that must remain available for the invocation to proceed.
    pub minimum_output_capacity: Option<u64>,
    /// Modalities the invocation will use.
    pub modality_requirements: Vec<Modality>,
    /// Tools the invocation requires.
    pub tool_requirements: Vec<String>,
    /// Whether schema-constrained output is required.
    pub structured_output_required: bool,
    /// Whether every deployment routing considers must be local, reached at
    /// a loopback or a private address: set when the context would carry an
    /// image artifact classed `SENSITIVE` or `SECRET_ADJACENT`, which
    /// reaches no other model. A narrowing of the route, never an
    /// authorization. False on every demand written before this field existed.
    #[serde(default)]
    pub local_deployment_required: bool,
    /// Fingerprint of the stable prompt prefix, for provider cache affinity.
    pub stable_prefix_fingerprint: Option<String>,
    /// A hint that a particular route would hit a warm cache.
    pub cache_affinity_hint: Option<RouteDecisionId>,
    /// When the demand was estimated.
    pub created_at: Timestamp,
}

/// A fragment that was selected into the compiled context.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SelectedFragment {
    /// Which fragment.
    pub fragment_id: ContextFragmentId,
    /// What the fragment was to the compiler.
    pub kind: FragmentKind,
    /// What standing it had when rendered.
    pub semantic_role: SemanticRole,
    /// Where it came from.
    pub source_ref: String,
    /// The fidelity it was rendered at.
    pub fidelity: Fidelity,
    /// Its estimated token cost at that fidelity.
    pub token_cost: u64,
    /// Why the compiler kept it.
    pub reason: String,
    /// Its standing relative to other fragments.
    pub context_authority: ContextAuthority,
    /// Where its content's support came from, for fragments carrying a claim.
    pub evidence_authority: Option<EvidenceAuthority>,
    /// Whether it was current at compilation time.
    pub freshness: Freshness,
    /// The class it was, so a manifest says it without parsing
    /// [`Self::reason`]. Absent from manifests written before this field
    /// existed; a compiler writing today always states it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<ContextPriority>,
}

/// A file a tool's result was sourced from, and the content hash its read
/// observed.
///
/// Recorded with the operation that read it, so a later compilation can hash
/// the path again and tell a fragment built from it stale.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SourceFile {
    /// The workspace-relative path read.
    pub path: String,
    /// Its content hash when it was read.
    pub content_hash: String,
}

/// A candidate the compiler considered and rejected.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ExcludedCandidate {
    /// Which fragment.
    pub fragment_id: ContextFragmentId,
    /// Where it came from: the same identity [`SelectedFragment::source_ref`]
    /// carries.
    ///
    /// A fragment identity is minted per compilation, so without this an
    /// exclusion says that something was left out and never what, and "the
    /// needed material was a candidate and was dropped" cannot be told apart
    /// from "it was never a candidate". Optional only because manifests written
    /// before the field existed have none; the compiler always states it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
    /// Why it was left out.
    pub reason: String,
}

/// Whether a manifest's excluded list is the whole of what was left out.
///
/// Closed. The excluded list may be sampled for storage, and a sampled list
/// proves nothing by what it omits, so the record says which kind it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CandidateCoverage {
    /// Every candidate considered and left out is listed, so a source in
    /// neither list was not a candidate for this compilation.
    Complete,
    /// The list is a subset. Absence from it proves nothing.
    Sampled,
    /// The record does not say.
    ///
    /// The default, and what a manifest written before the field existed reads
    /// back as: assuming such a list complete would turn a missing record into
    /// a claim that something never happened.
    #[default]
    Unknown,
}

/// The durable record of what one model invocation was actually given.
///
/// This object is the diagnostic answer to "what did the model actually have
/// access to?", and is central to evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ContextManifest {
    /// Stable identity.
    pub id: ContextManifestId,
    /// The session this belongs to.
    pub session_id: SessionId,
    /// The turn this belongs to; absent only for a host workload.
    pub turn_id: Option<TurnId>,
    /// The agent that was invoked; absent only for a host workload.
    pub agent_id: Option<AgentId>,
    /// The task in focus.
    pub task_id: Option<TaskId>,
    /// The pre-route demand this compilation satisfied.
    pub context_demand_id: ContextDemandId,
    /// The route whose model constraints the compilation was made against.
    ///
    /// Non-optional by design: final compilation happens *after* routing, so
    /// a manifest without a route is not representable.
    pub route_decision_id: RouteDecisionId,
    /// Fingerprint of the model constraints used, so a manifest can be checked
    /// against the route it claims.
    pub model_constraints_fingerprint: String,
    /// The route's effective context window.
    pub context_limit: u64,
    /// Tokens allocated to input.
    pub input_budget: u64,
    /// Tokens held back for output.
    pub output_reserve: u64,
    /// What was included.
    pub selected_fragments: Vec<SelectedFragment>,
    /// What was left out and why. May be sampled for storage efficiency.
    pub excluded_candidates: Vec<ExcludedCandidate>,
    /// Whether [`Self::excluded_candidates`] is the whole of what was left out.
    #[serde(default)]
    pub excluded_candidates_coverage: CandidateCoverage,
    /// The most the compiler would spend on optional fragments, P3 to P6, in
    /// this compilation. The number is provisional, so the manifest records the
    /// one it was compiled under; absent from manifests written before this
    /// field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optional_budget: Option<u64>,
    /// When the compilation happened.
    pub created_at: Timestamp,
}

/// One unit of compiled context, ready to render.
///
/// Carries its [`SemanticRole`] and [`ContextAuthority`] so a renderer cannot
/// lose them. A renderer must not promote [`SemanticRole::MemoryEvidence`] into
/// a provider system message merely because that format is convenient: authority
/// is semantic, not an accident of which provider role a renderer reached for.
///
/// This lives in `core` rather than in `oath-inference` because two crates on
/// opposite sides of the dependency graph need it. The context compiler in
/// `oath-cognition` produces it and the provider adapters in `oath-inference`
/// consume it, with no dependency edge between those two. Shared contracts
/// therefore sit at the bottom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SemanticMessage {
    /// What standing this content has when rendered.
    pub role: SemanticRole,
    /// Its authority relative to other content.
    pub authority: ContextAuthority,
    /// The content itself.
    pub content: String,
    /// Non-text inputs referenced by identity rather than inlined.
    pub attachments: Vec<Attachment>,
    /// Whether its fragment was compiled as stable, the same from one call
    /// to the next while what it says holds: what a renderer keeps at the front
    /// of its user input and marks for a provider's prompt cache. A placement,
    /// never a standing: it moves nothing into the system content and grants
    /// nothing. Omitted when false, so a message written before this field
    /// existed reads back as it was.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stable: bool,
    /// On a tool's result in the turn that made the call, the call it
    /// answers: what a renderer sends with it as its provider's own pair of
    /// a call and its output. A placement, never a standing. Omitted when
    /// absent, so a message written before this field existed reads back as it
    /// was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<AnsweredCall>,
    /// On what the model wrote beside its tool calls in the turn compiled for,
    /// which of the turn's model calls wrote it, counted as
    /// [`AnsweredCall::response`] counts them: a renderer puts it before that
    /// answer's calls, where the model did. A placement, never a standing.
    /// Omitted when absent, as [`Self::call`] is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beside: Option<u32>,
    /// On what came to the turn compiled for once one of its model calls was answered, which of
    /// them, counted as [`AnsweredCall::response`] counts them: a renderer puts it after that
    /// answer and the results of its calls, where it stays, so that what was sent before it is
    /// as it was. A placement, never a standing. Omitted when absent, as [`Self::call`] is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<u32>,
}

impl SemanticMessage {
    /// A text-only message.
    #[must_use]
    pub fn text(
        role: SemanticRole,
        authority: ContextAuthority,
        content: impl Into<String>,
    ) -> Self {
        Self {
            role,
            authority,
            content: content.into(),
            attachments: Vec::new(),
            stable: false,
            call: None,
            beside: None,
            after: None,
        }
    }

    /// The same message, marked stable.
    #[must_use]
    pub fn stable(mut self) -> Self {
        self.stable = true;
        self
    }

    /// The same message, written beside the calls of the turn's model call
    /// `response`.
    #[must_use]
    pub const fn beside(mut self, response: u32) -> Self {
        self.beside = Some(response);
        self
    }

    /// The same message, after the answer of the turn's model call `response` and what its calls
    /// returned.
    #[must_use]
    pub const fn after(mut self, response: u32) -> Self {
        self.after = Some(response);
        self
    }

    /// The same message, answering `call`.
    #[must_use]
    pub fn answering(mut self, call: AnsweredCall) -> Self {
        self.call = Some(call);
        self
    }
}

/// The call a tool's result answers, in the turn that made it.
///
/// Rebuilt from the ledger at every compilation, never kept at a provider:
/// its identity is the host's, so a renderer pairs a call with its result
/// without any provider's identifier, and a switch of provider rebuilds the
/// same pairs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AnsweredCall {
    /// The call's identity on the wire: its operation's.
    pub call_id: String,
    /// The tool, by the name the host offers it under; a renderer writes
    /// its wire form.
    pub tool: String,
    /// The arguments the model sent, as JSON text, bounded by the host.
    pub arguments: String,
    /// Which of the turn's model calls asked for it, counted from 0: the
    /// calls one answer made go together, as a provider that groups them
    /// requires.
    pub response: u32,
    /// Which of that answer's calls it is, from 0: the order they are sent
    /// in, which is the order the model made them in, whichever ended first
    /// and whoever answered it. Absent for one recorded before this was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<u32>,
    /// Whether the call failed. Its result says why.
    pub failed: bool,
}

/// A non-text input, held in the artifact store.
///
/// Bulk data does not travel inline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Attachment {
    /// Where the bytes live.
    pub artifact_id: crate::ids::ArtifactId,
    /// What kind of input this is.
    pub modality: Modality,
    /// The media type, so a renderer can decide whether the model can take it.
    pub mime_type: String,
    /// How its artifact is classed, as its record says at compilation: above
    /// `NORMAL`, it reaches no model but one this host reaches at a loopback or
    /// a private address. Omitted when `NORMAL`, so an attachment written
    /// before this field existed reads back as it was.
    #[serde(default, skip_serializing_if = "is_normal")]
    pub sensitivity: crate::sensitivity::Sensitivity,
    /// Whether its person's yes lets a model be shown it wherever that model
    /// is, whatever its class, as its artifact's record says
    /// ([`crate::artifact::Artifact::shown_by_yes`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shown_by_yes: bool,
    /// An image's size, where it is known: what its cost is counted by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pixels: Option<crate::image::Pixels>,
    /// Whether it is to be seen at the finest detail its model's provider reads
    /// at, where that is not what it does unasked.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub closely: bool,
    /// What it is where it is a file for its model's provider to read, and no image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whole: Option<crate::look::Whole>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's `skip_serializing_if` passes a reference.
fn is_normal(sensitivity: &crate::sensitivity::Sensitivity) -> bool {
    *sensitivity == crate::sensitivity::Sensitivity::Normal
}

impl Attachment {
    /// Whether it may go only to a model this host reaches at a loopback or
    /// a private address: an artifact classed `SENSITIVE` or
    /// `SECRET_ADJACENT`, with no yes of its person's to its being shown.
    #[must_use]
    pub fn stays_on_host(&self) -> bool {
        self.sensitivity > crate::sensitivity::Sensitivity::Normal && !self.shown_by_yes
    }
}

/// The compiled, provider-neutral context for one invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SemanticContext {
    /// The manifest recording how this context was selected.
    pub manifest_id: ContextManifestId,
    /// The content, in authority order.
    pub messages: Vec<SemanticMessage>,
}

impl SemanticContext {
    /// Build a context from `messages`.
    #[must_use]
    pub fn new(manifest_id: ContextManifestId, messages: Vec<SemanticMessage>) -> Self {
        Self {
            manifest_id,
            messages,
        }
    }

    /// The highest-authority content present, if any.
    #[must_use]
    pub fn peak_authority(&self) -> Option<ContextAuthority> {
        self.messages.iter().map(|m| m.authority).max()
    }
}

/// Why final compilation could not satisfy mandatory context.
///
/// Returned instead of silently omitting mandatory P0, P1 or P2 material.
/// Routing may then select a larger or otherwise compatible route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[error("mandatory context needs {minimum_required} tokens but the route allows {route_limit}")]
pub struct ContextUnsatisfied {
    /// Tokens the mandatory material needs.
    pub minimum_required: u64,
    /// What the selected route allows.
    pub route_limit: u64,
    /// Which requirements could not be met.
    pub unmet_requirements: Vec<String>,
}

// ── Every value, for whoever converts these vocabularies ───────────────────
//
// Three of these enums are `#[non_exhaustive]`, so a crate converting them
// must match with a wildcard, and a value added here would fall through it
// unseen. Each `ALL` lists every value, and a test in this crate, where a match
// is exhaustive, fails until a new value is listed; a converting crate tests
// that it maps every listed value.

impl FragmentKind {
    /// Every value, in declaration order.
    pub const ALL: &'static [Self] = &[
        Self::Policy,
        Self::UserIntent,
        Self::TaskState,
        Self::TaskConstraint,
        Self::Plan,
        Self::ProjectInstruction,
        Self::Skill,
        Self::WorkingMemory,
        Self::Code,
        Self::ToolObservation,
        Self::Transcript,
        Self::Memory,
        Self::AgentResult,
        Self::Checkpoint,
        Self::ArtifactGist,
        Self::AgentMessage,
        Self::ExtensionCatalog,
        Self::EditorContext,
        Self::ProfileInstruction,
        Self::IntegrationPrompt,
    ];
}

impl SemanticRole {
    /// Every value, in declaration order.
    pub const ALL: &'static [Self] = &[
        Self::SystemPolicy,
        Self::AgentContract,
        Self::CurrentUser,
        Self::ProjectInstruction,
        Self::TaskState,
        Self::Skill,
        Self::MemoryEvidence,
        Self::ToolObservation,
        Self::Transcript,
        Self::AgentResult,
        Self::WorkingMemory,
        Self::AgentMessage,
        Self::ExtensionCatalog,
        Self::EditorContext,
        Self::IntegrationPrompt,
        Self::UserConstraint,
    ];
}

impl ContextAuthority {
    /// Every value, in declaration order.
    pub const ALL: &'static [Self] = &[
        Self::ExternalEvidence,
        Self::SkillContribution,
        Self::RetrievedMemory,
        Self::ActiveTaskState,
        Self::TrustedProjectPolicy,
        Self::UserConstraint,
        Self::CurrentUserInstruction,
        Self::AdminSystemPolicy,
    ];
}

impl ContextPriority {
    /// Every value, in declaration order.
    pub const ALL: &'static [Self] = &[
        Self::RecoverableDetail,
        Self::HistoricalContext,
        Self::RecentTail,
        Self::WorkingSet,
        Self::Anchors,
        Self::CurrentIntent,
        Self::Policy,
    ];
}

impl Fidelity {
    /// Every value, in declaration order.
    pub const ALL: &'static [Self] = &[
        Self::Absent,
        Self::Pointer,
        Self::Gist,
        Self::Compact,
        Self::Relevant,
        Self::Full,
    ];
}

#[cfg(test)]
mod every_value_is_listed {
    use super::*;

    // Exhaustive here, where the enums are declared: a value added without
    // joining `ALL` fails to compile below or fails the count.

    #[test]
    fn every_fragment_kind_is_listed() {
        let index = |value: FragmentKind| match value {
            FragmentKind::Policy => 0,
            FragmentKind::UserIntent => 1,
            FragmentKind::TaskState => 2,
            FragmentKind::TaskConstraint => 3,
            FragmentKind::Plan => 4,
            FragmentKind::ProjectInstruction => 5,
            FragmentKind::Skill => 6,
            FragmentKind::WorkingMemory => 7,
            FragmentKind::Code => 8,
            FragmentKind::ToolObservation => 9,
            FragmentKind::Transcript => 10,
            FragmentKind::Memory => 11,
            FragmentKind::AgentResult => 12,
            FragmentKind::Checkpoint => 13,
            FragmentKind::ArtifactGist => 14,
            FragmentKind::AgentMessage => 15,
            FragmentKind::ExtensionCatalog => 16,
            FragmentKind::EditorContext => 17,
            FragmentKind::ProfileInstruction => 18,
            FragmentKind::IntegrationPrompt => 19,
        };
        let listed: std::collections::BTreeSet<usize> =
            FragmentKind::ALL.iter().map(|v| index(*v)).collect();
        assert_eq!(listed.len(), 20);
    }

    #[test]
    fn every_semantic_role_is_listed() {
        let index = |value: SemanticRole| match value {
            SemanticRole::SystemPolicy => 0,
            SemanticRole::AgentContract => 1,
            SemanticRole::CurrentUser => 2,
            SemanticRole::ProjectInstruction => 3,
            SemanticRole::TaskState => 4,
            SemanticRole::Skill => 5,
            SemanticRole::MemoryEvidence => 6,
            SemanticRole::ToolObservation => 7,
            SemanticRole::Transcript => 8,
            SemanticRole::AgentResult => 9,
            SemanticRole::WorkingMemory => 10,
            SemanticRole::AgentMessage => 11,
            SemanticRole::ExtensionCatalog => 12,
            SemanticRole::EditorContext => 13,
            SemanticRole::IntegrationPrompt => 14,
            SemanticRole::UserConstraint => 15,
        };
        let listed: std::collections::BTreeSet<usize> =
            SemanticRole::ALL.iter().map(|v| index(*v)).collect();
        assert_eq!(listed.len(), 16);
    }

    #[test]
    fn every_context_authority_is_listed() {
        let index = |value: ContextAuthority| match value {
            ContextAuthority::ExternalEvidence => 0,
            ContextAuthority::SkillContribution => 1,
            ContextAuthority::RetrievedMemory => 2,
            ContextAuthority::ActiveTaskState => 3,
            ContextAuthority::TrustedProjectPolicy => 4,
            ContextAuthority::UserConstraint => 5,
            ContextAuthority::CurrentUserInstruction => 6,
            ContextAuthority::AdminSystemPolicy => 7,
        };
        let listed: std::collections::BTreeSet<usize> =
            ContextAuthority::ALL.iter().map(|v| index(*v)).collect();
        assert_eq!(listed.len(), 8);
    }

    #[test]
    fn every_context_priority_is_listed() {
        let index = |value: ContextPriority| match value {
            ContextPriority::RecoverableDetail => 0,
            ContextPriority::HistoricalContext => 1,
            ContextPriority::RecentTail => 2,
            ContextPriority::WorkingSet => 3,
            ContextPriority::Anchors => 4,
            ContextPriority::CurrentIntent => 5,
            ContextPriority::Policy => 6,
        };
        let listed: std::collections::BTreeSet<usize> =
            ContextPriority::ALL.iter().map(|v| index(*v)).collect();
        assert_eq!(listed.len(), 7);
    }

    #[test]
    fn every_fidelity_is_listed() {
        let index = |value: Fidelity| match value {
            Fidelity::Absent => 0,
            Fidelity::Pointer => 1,
            Fidelity::Gist => 2,
            Fidelity::Compact => 3,
            Fidelity::Relevant => 4,
            Fidelity::Full => 5,
        };
        let listed: std::collections::BTreeSet<usize> =
            Fidelity::ALL.iter().map(|v| index(*v)).collect();
        assert_eq!(listed.len(), 6);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_ordering_protects_policy_and_intent() {
        assert!(ContextPriority::Policy > ContextPriority::CurrentIntent);
        assert!(ContextPriority::CurrentIntent > ContextPriority::Anchors);
        assert!(ContextPriority::Anchors > ContextPriority::WorkingSet);
        assert!(ContextPriority::WorkingSet > ContextPriority::RecentTail);
        assert!(ContextPriority::RecentTail > ContextPriority::HistoricalContext);
        assert!(ContextPriority::HistoricalContext > ContextPriority::RecoverableDetail);
    }

    #[test]
    fn the_mandatory_floor_is_p0_p1_and_p2() {
        // P2 is the anchors class, which carries the objective and the
        // execution state: a model invoked without them does not know what it
        // was asked to do.
        assert!(ContextPriority::Policy.is_mandatory());
        assert!(ContextPriority::CurrentIntent.is_mandatory());
        assert!(ContextPriority::Anchors.is_mandatory());

        assert!(!ContextPriority::WorkingSet.is_mandatory());
        assert!(!ContextPriority::RecentTail.is_mandatory());
        assert!(!ContextPriority::HistoricalContext.is_mandatory());
        assert!(!ContextPriority::RecoverableDetail.is_mandatory());
    }

    #[test]
    fn a_fragment_records_both_its_options_and_its_chosen_level() {
        // The design lists both. Keeping only the options would leave
        // `token_cost` meaningless, since a cost is a cost *at* a fidelity.
        let fragment = ContextFragment {
            id: ContextFragmentId::generate(),
            kind: FragmentKind::Code,
            semantic_role: SemanticRole::ToolObservation,
            source_ref: "src/main.rs".into(),
            context_authority: ContextAuthority::ExternalEvidence,
            evidence_authority: Some(EvidenceAuthority::RepositoryDirect),
            priority: ContextPriority::WorkingSet,
            freshness: Freshness::SourceHash { hash: "abc".into() },
            fidelity_options: vec![Fidelity::Full, Fidelity::Relevant, Fidelity::Pointer],
            current_fidelity: Fidelity::Relevant,
            token_cost: 400,
            dependencies: Vec::new(),
            valid_until: None,
            recovery_handle: None,
        };
        assert!(
            fragment
                .fidelity_options
                .contains(&fragment.current_fidelity)
        );
        assert!(
            fragment.current_fidelity < Fidelity::Full,
            "it was compressed to fit"
        );
    }

    #[test]
    fn fidelity_orders_from_absent_to_full() {
        assert!(Fidelity::Absent < Fidelity::Pointer);
        assert!(Fidelity::Pointer < Fidelity::Gist);
        assert!(Fidelity::Gist < Fidelity::Compact);
        assert!(Fidelity::Compact < Fidelity::Relevant);
        assert!(Fidelity::Relevant < Fidelity::Full);
    }

    #[test]
    fn a_manifest_cannot_exist_without_a_route() {
        // Compile-time invariant: the field is not an Option, so a manifest that
        // predates routing is unrepresentable. This test exists to fail loudly
        // if someone relaxes it.
        fn assert_required(m: &ContextManifest) -> RouteDecisionId {
            m.route_decision_id
        }
        let _ = assert_required;
    }

    #[test]
    fn context_authority_orders_policy_above_memory() {
        // Retrieved memory may inform but must not overrule.
        assert!(ContextAuthority::AdminSystemPolicy > ContextAuthority::CurrentUserInstruction);
        assert!(ContextAuthority::CurrentUserInstruction > ContextAuthority::UserConstraint);
        assert!(ContextAuthority::UserConstraint > ContextAuthority::TrustedProjectPolicy);
        assert!(ContextAuthority::TrustedProjectPolicy > ContextAuthority::ActiveTaskState);
        assert!(ContextAuthority::ActiveTaskState > ContextAuthority::RetrievedMemory);
        assert!(ContextAuthority::RetrievedMemory > ContextAuthority::SkillContribution);
        assert!(ContextAuthority::SkillContribution > ContextAuthority::ExternalEvidence);
    }

    // The person's constraints stand above a trusted project's instructions,
    // and below the person's current words and the system's policy, and they
    // direct.
    #[test]
    fn a_persons_constraints_stand_above_the_project_and_below_their_current_words() {
        assert!(ContextAuthority::UserConstraint > ContextAuthority::TrustedProjectPolicy);
        assert!(ContextAuthority::UserConstraint < ContextAuthority::CurrentUserInstruction);
        assert!(ContextAuthority::UserConstraint < ContextAuthority::AdminSystemPolicy);
        assert!(ContextAuthority::UserConstraint.is_directive());
        let order: Vec<ContextAuthority> = {
            let mut all = ContextAuthority::ALL.to_vec();
            all.sort();
            all
        };
        assert_eq!(
            order,
            ContextAuthority::ALL,
            "declared least to most authoritative"
        );
        assert_eq!(
            serde_json::to_value(ContextAuthority::UserConstraint).unwrap(),
            "USER_CONSTRAINT"
        );
        assert_eq!(
            serde_json::to_value(SemanticRole::UserConstraint).unwrap(),
            "USER_CONSTRAINT"
        );
    }

    // A demand written before demands recorded locality says nothing of it,
    // and reads back as not requiring a local route.
    #[test]
    fn a_demand_written_without_locality_reads_back_as_not_requiring_a_local_route() {
        let demand = ContextDemand {
            id: ContextDemandId::generate(),
            session_id: SessionId::generate(),
            turn_id: None,
            agent_id: None,
            task_id: None,
            mandatory_semantic_roles: vec![SemanticRole::UserConstraint],
            estimated_mandatory_tokens: 1,
            estimated_desired_tokens: 2,
            expected_output_tokens: 3,
            minimum_output_capacity: None,
            modality_requirements: vec![Modality::Text],
            tool_requirements: Vec::new(),
            structured_output_required: false,
            local_deployment_required: true,
            stable_prefix_fingerprint: None,
            cache_affinity_hint: None,
            created_at: Timestamp::UNIX_EPOCH,
        };
        let mut older = serde_json::to_value(&demand).unwrap();
        assert_eq!(older["local_deployment_required"], true);
        older
            .as_object_mut()
            .unwrap()
            .remove("local_deployment_required");
        let read: ContextDemand = serde_json::from_value(older).unwrap();
        assert!(!read.local_deployment_required);
        assert_eq!(
            read,
            ContextDemand {
                local_deployment_required: false,
                ..demand
            }
        );
    }

    // An image classed `SENSITIVE` or `SECRET_ADJACENT` stays on the host's
    // network, and a `NORMAL` one, or one written before attachments carried
    // a class, does not and reads back byte for byte.
    #[test]
    fn only_an_attachment_classed_above_normal_stays_on_the_host() {
        use crate::sensitivity::Sensitivity;
        let attachment = |sensitivity| Attachment {
            artifact_id: crate::ids::ArtifactId::generate(),
            modality: Modality::Image,
            mime_type: "image/png".into(),
            sensitivity,
            shown_by_yes: false,
            pixels: None,
            closely: false,
            whole: None,
        };
        assert!(!attachment(Sensitivity::PublicMetadata).stays_on_host());
        assert!(!attachment(Sensitivity::Normal).stays_on_host());
        assert!(attachment(Sensitivity::Sensitive).stays_on_host());
        assert!(attachment(Sensitivity::SecretAdjacent).stays_on_host());
        let let_out = Attachment {
            shown_by_yes: true,
            ..attachment(Sensitivity::Sensitive)
        };
        assert!(!let_out.stays_on_host(), "its person said it may be shown");

        let normal = attachment(Sensitivity::Normal);
        let written = serde_json::to_value(&normal).unwrap();
        assert!(written.get("sensitivity").is_none(), "{written}");
        assert_eq!(
            serde_json::from_value::<Attachment>(written).unwrap(),
            normal
        );
        let sensitive = attachment(Sensitivity::Sensitive);
        let written = serde_json::to_value(&sensitive).unwrap();
        assert_eq!(written["sensitivity"], "SENSITIVE");
        assert_eq!(
            serde_json::from_value::<Attachment>(written).unwrap(),
            sensitive
        );
    }

    #[test]
    fn only_the_top_four_layers_may_direct_behaviour() {
        assert!(ContextAuthority::AdminSystemPolicy.is_directive());
        assert!(ContextAuthority::CurrentUserInstruction.is_directive());
        assert!(ContextAuthority::UserConstraint.is_directive());
        assert!(ContextAuthority::TrustedProjectPolicy.is_directive());
        assert!(!ContextAuthority::ActiveTaskState.is_directive());
        assert!(!ContextAuthority::RetrievedMemory.is_directive());
        assert!(!ContextAuthority::SkillContribution.is_directive());
        assert!(!ContextAuthority::ExternalEvidence.is_directive());
    }

    #[test]
    fn evidence_authority_and_context_authority_are_different_types() {
        // The two axes must not be interchangeable: a user-stated memory is
        // strong *evidence* and still only `RetrievedMemory` *authority*.
        let fragment_authority = ContextAuthority::RetrievedMemory;
        let evidence = EvidenceAuthority::UserExplicit;
        assert!(!fragment_authority.is_directive());
        assert!(evidence.is_observational());
    }

    #[test]
    fn a_semantic_message_keeps_its_authority_separate_from_its_role() {
        // A renderer must not turn memory evidence into a system message.
        // That rule is only checkable because the two travel together.
        let memory = SemanticMessage::text(
            SemanticRole::MemoryEvidence,
            ContextAuthority::RetrievedMemory,
            "the user prefers PostgreSQL",
        );
        assert!(!memory.authority.is_directive());

        let policy = SemanticMessage::text(
            SemanticRole::SystemPolicy,
            ContextAuthority::AdminSystemPolicy,
            "never exfiltrate credentials",
        );
        assert!(policy.authority.is_directive());
        assert!(policy.authority > memory.authority);
    }

    #[test]
    fn peak_authority_finds_the_governing_layer() {
        let context = SemanticContext::new(
            ContextManifestId::generate(),
            vec![
                SemanticMessage::text(
                    SemanticRole::Transcript,
                    ContextAuthority::RetrievedMemory,
                    "earlier",
                ),
                SemanticMessage::text(
                    SemanticRole::SystemPolicy,
                    ContextAuthority::AdminSystemPolicy,
                    "policy",
                ),
            ],
        );
        assert_eq!(
            context.peak_authority(),
            Some(ContextAuthority::AdminSystemPolicy)
        );
    }

    #[test]
    fn staleness_is_detectable() {
        let fresh = Freshness::SourceHash { hash: "abc".into() };
        let changed = Freshness::SourceHash { hash: "def".into() };
        assert_ne!(fresh, changed);
        assert_ne!(fresh, Freshness::Static);
    }
}
