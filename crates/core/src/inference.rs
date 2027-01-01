//! Model, deployment, route, and credential identities.
//!
//! Three identities are kept apart:
//!
//! ```text
//! Model      = reasoning system identity
//! Deployment = where/how it is served
//! Route      = deployment + endpoint + credentials + service tier for one invocation
//! ```
//!
//! No correctness-critical state may live only inside provider-owned conversation or
//! reasoning state. Provider continuation handles appear here only as
//! [`ProviderStateRef`], which is explicitly optional, route-specific, and
//! non-authoritative.
//!
//! The provider-neutral *invocation* contract (request, streaming events,
//! result, error classification, and the scripted test double) lives in
//! `oath-inference`. This module holds only the durable identities and the
//! records the event ledger and current-state tables refer to.

use serde::{Deserialize, Serialize};

use crate::ids::{
    AgentId, ArtifactId, BudgetId, ContextDemandId, ContextManifestId, CredentialBindingId,
    CredentialPoolId, DeploymentId, InferenceIntentId, InvocationId, ModelId, PrincipalId,
    RouteDecisionId, RouteLeaseId, SessionId, TaskId,
};
use crate::time::Timestamp;

/// Normalized reasoning effort.
///
/// Adapters map only to the levels a provider actually supports. Unsupported
/// levels are **not** silently invented unless policy explicitly permits
/// approximation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReasoningIntensity {
    /// No extended reasoning.
    Off,
    /// The smallest amount the provider offers.
    Minimal,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Above high.
    Xhigh,
    /// The most the provider offers.
    Max,
}

impl ReasoningIntensity {
    /// Every level, lowest first: scale, which the derived order follows.
    pub const ALL: [Self; 7] = [
        Self::Off,
        Self::Minimal,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Xhigh,
        Self::Max,
    ];

    /// The level `name` names, in either case: `medium` or `MEDIUM`, as a
    /// person types one into `config.toml`, the shell or the command line.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|level| level.word().eq_ignore_ascii_case(name.trim()))
    }

    /// Its name as a person types it: `medium`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Xhigh => "xhigh",
            Self::Max => "max",
        }
    }
}

/// What a model invocation is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum WorkloadClass {
    /// The interactive agent turn.
    AgentForeground,
    /// A delegated child agent's work.
    AgentSubtask,
    /// Independent verification of a claim.
    Verification,
    /// Extracting memory candidates from evidence.
    MemoryExtraction,
    /// Deferred memory consolidation.
    MemoryConsolidation,
    /// Compacting context into a checkpoint.
    ContextCompaction,
    /// Reranking retrieval candidates.
    RetrievalRerank,
    /// Analysing images.
    VisionAnalysis,
    /// Naming a session or task.
    TitleGeneration,
    /// Assigning a label from a fixed set.
    Classification,
    /// Producing embeddings.
    Embedding,
    /// Writing down what is said in a recording.
    Transcription,
    /// Searching the web, and writing down what its pages say.
    WebSearch,
}

impl WorkloadClass {
    /// Every class, in the order they are declared.
    pub const ALL: [Self; 13] = [
        Self::AgentForeground,
        Self::AgentSubtask,
        Self::Verification,
        Self::MemoryExtraction,
        Self::MemoryConsolidation,
        Self::ContextCompaction,
        Self::RetrievalRerank,
        Self::VisionAnalysis,
        Self::TitleGeneration,
        Self::Classification,
        Self::Embedding,
        Self::Transcription,
        Self::WebSearch,
    ];
}

/// An input or output modality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum Modality {
    /// Plain text.
    Text,
    /// Raster images.
    Image,
    /// Audio.
    Audio,
    /// Paged documents such as PDF.
    Document,
    /// Moving pictures, and what is heard with them.
    Video,
}

impl Modality {
    /// Every modality, in the order they are declared.
    pub const ALL: [Self; 5] = [
        Self::Text,
        Self::Image,
        Self::Audio,
        Self::Document,
        Self::Video,
    ];
}

/// How much a capability claim can be trusted.
///
/// A deployment advertises [`CapabilityClaimSource::Verified`] only after the
/// mandatory provider contract suite passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CapabilityClaimSource {
    /// Asserted by documentation or configuration.
    Declared,
    /// Observed by probing the endpoint.
    Discovered,
    /// Proven by the contract test suite.
    Verified,
}

/// What a deployment's adapter speaks: its `provider`.
///
/// Closed, and a protocol property, never a trust guarantee. Policy names one
/// in a setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProviderKind {
    /// The Anthropic Messages API.
    Anthropic,
    /// OpenAI's Responses API.
    Openai,
    /// Google's Interactions API.
    Google,
    /// A server speaking the Chat Completions wire format, assumed to support
    /// nothing it is not declared or found.
    OpenaiCompatible,
    /// The deterministic scripted model, which sends nothing anywhere.
    Scripted,
}

impl ProviderKind {
    /// The name configuration and policy settings use for it.
    #[must_use]
    pub const fn config_name(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::Openai => "openai",
            Self::Google => "google",
            Self::OpenaiCompatible => "openai_compatible",
            Self::Scripted => "scripted",
        }
    }

    /// The kind configuration and policy settings name `name`, if any.
    #[must_use]
    pub fn from_config_name(name: &str) -> Option<Self> {
        [
            Self::Anthropic,
            Self::Openai,
            Self::Google,
            Self::OpenaiCompatible,
            Self::Scripted,
        ]
        .into_iter()
        .find(|kind| kind.config_name() == name)
    }
}

/// Whether a model may be routed. Open: a later lifecycle state must not make a
/// stored model unreadable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum ModelLifecycle {
    /// Routed to normally.
    Active,
    /// Kept for replay and reproducibility, not routed to normally.
    Deprecated,
    /// Never routed to.
    Disabled,
    /// Not known.
    Unknown,
}

/// Whether configuration still declares a deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DeploymentStatus {
    /// Declared, and a routing candidate.
    Available,
    /// No longer declared: kept so that what used it stays explicable.
    Unavailable,
}

/// A deployment's policy label. Closed.
///
/// `LOCAL`, `LAN` and `CLOUD` are derived from the address a connection
/// uses and never declared; the rest are an operator's word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyTag {
    /// Reached at a loopback address.
    Local,
    /// Reached at a private network address.
    Lan,
    /// Reached at any other address.
    Cloud,
    /// The provider keeps nothing sent to it.
    NoExternalRetention,
    /// The provider does not train on what it is sent.
    TrainingOptout,
    /// Served in the United States.
    RegionUs,
    /// Served in the European Union.
    RegionEu,
}

impl PolicyTag {
    /// Every label, in the order they are declared.
    pub const ALL: [Self; 7] = [
        Self::Local,
        Self::Lan,
        Self::Cloud,
        Self::NoExternalRetention,
        Self::TrainingOptout,
        Self::RegionUs,
        Self::RegionEu,
    ];

    /// Whether this tag says where a deployment is reached, which is derived
    /// rather than declared.
    #[must_use]
    pub const fn is_location(self) -> bool {
        matches!(self, Self::Local | Self::Lan | Self::Cloud)
    }
}

/// Whose capability a claim is: a model's, true of it wherever it is served, or
/// one deployment's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum ClaimSubject {
    /// A model.
    Model {
        /// Which.
        model_id: ModelId,
    },
    /// A deployment.
    Deployment {
        /// Which.
        deployment_id: DeploymentId,
    },
}

/// One capability claim and where it comes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CapabilityClaim {
    /// Whose capability it is.
    pub subject: ClaimSubject,
    /// What is claimed, such as `tools` or `structured_output`.
    pub capability: String,
    /// The claimed value: a flag, a number or a list, as the capability is.
    pub value: serde_json::Value,
    /// Declared, discovered, or verified.
    pub source: CapabilityClaimSource,
    /// When the claim was made or observed.
    pub observed_at: Timestamp,
    /// The contract suite's version, for a verified claim.
    pub test_version: Option<String>,
}

/// The capabilities a claim names in this build. A claim's `capability` stays
/// an open string, so that a later build's claim is still readable; the router
/// reads only these.
pub mod capability {
    /// Whether it calls tools: a flag.
    pub const TOOLS: &str = "tools";
    /// Whether it constrains its output to a schema: a flag.
    pub const STRUCTURED_OUTPUT: &str = "structured_output";
    /// The reasoning levels it takes: a list of levels.
    pub const REASONING: &str = "reasoning";
    /// Whether it reads an image shown beside a tool's result: a flag
    /// (`image_tool_results`), probed only where the deployment claims `IMAGE`.
    /// Found absent, it narrows `IMAGE` out of what the deployment is routed
    /// for.
    pub const IMAGE_TOOL_RESULTS: &str = "image_tool_results";
    /// Whether it reads a document shown beside a tool's result: a flag, probed only where
    /// the deployment claims `DOCUMENT`. Found absent, it narrows `DOCUMENT` out as an
    /// image's does `IMAGE`, and a document's pages are shown as pictures.
    pub const DOCUMENT_TOOL_RESULTS: &str = "document_tool_results";
    /// The longest side, in pixels, the model reads an image at: a whole
    /// number from 1 to [`crate::image::MAX_VIEW_SIDE`], declared by a
    /// model's `image_long_edge` in `models.toml`. A value of another shape is
    /// no claim, so nothing is scaled by it.
    pub const IMAGE_LONG_EDGE: &str = "image_long_edge";
}

/// Whether `name` may name a model or a deployment in configuration: 1 to
/// 64 lowercase letters, digits, `-`, `.` and `_`, beginning with a letter
/// or a digit. Wider than a skill's name, since a model's is often written
/// with a version's dots.
#[must_use]
pub fn valid_catalog_name(name: &str) -> bool {
    name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.' | '_'))
}

/// A model's configured quality for one workload class (`benchmark_scores`): a
/// number an operator wrote, higher preferred, until harness evals measure one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkloadScore {
    /// The workload class.
    pub workload_class: WorkloadClass,
    /// Its score.
    pub score: u32,
}

/// What a thousand searches of the web cost where a deployment's price does not
/// say, in micro-units: ten dollars, as Anthropic and OpenAI both ask.
pub const USUAL_SEARCH_THOUSAND: u64 = 10_000_000;

/// What a deployment costs, from a date, in micro-units of the accounting
/// currency per million tokens of each class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Pricing {
    /// When these prices took effect.
    pub effective_from: Timestamp,
    /// Per million input tokens.
    pub input_micros_per_mtok: u64,
    /// Per million output tokens.
    pub output_micros_per_mtok: u64,
    /// Per million input tokens served from cache, where priced apart.
    pub cached_input_micros_per_mtok: Option<u64>,
    /// Per million tokens written to cache, where priced apart.
    pub cache_write_micros_per_mtok: Option<u64>,
    /// Per million tokens written to be kept longer than a provider keeps one
    /// by default, where priced apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lasting_cache_write_micros_per_mtok: Option<u64>,
    /// Per million reasoning tokens, where priced apart from output.
    pub reasoning_micros_per_mtok: Option<u64>,
    /// A minute of sound sent, where its provider asks for that beside any token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sound_minute_micros: Option<u64>,
    /// A thousand searches of the web, where its provider makes any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_thousand_micros: Option<u64>,
    /// What a call costs instead once its prompt is long, every token of it,
    /// where its provider charges more for one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub long: Option<LongPricing>,
}

/// What a call with a long prompt costs, in micro-units of the accounting
/// currency per million tokens of each class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct LongPricing {
    /// The prompt it begins past, in tokens, those read from a cache counted.
    pub over_input_tokens: u64,
    /// Per million input tokens.
    pub input_micros_per_mtok: u64,
    /// Per million output tokens.
    pub output_micros_per_mtok: u64,
    /// Per million input tokens served from cache, where priced apart.
    pub cached_input_micros_per_mtok: Option<u64>,
    /// Per million tokens written to cache, where priced apart.
    pub cache_write_micros_per_mtok: Option<u64>,
    /// Per million tokens written to be kept longer than a provider keeps one
    /// by default, where priced apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lasting_cache_write_micros_per_mtok: Option<u64>,
}

impl Pricing {
    /// The prices of a call whose prompt is `input` tokens: its long prompt's
    /// where it is one.
    #[must_use]
    pub fn of_prompt(&self, input: u64) -> Self {
        let Some(long) = self.long.filter(|long| input > long.over_input_tokens) else {
            return Self {
                long: None,
                ..self.clone()
            };
        };
        Self {
            effective_from: self.effective_from,
            input_micros_per_mtok: long.input_micros_per_mtok,
            output_micros_per_mtok: long.output_micros_per_mtok,
            cached_input_micros_per_mtok: long.cached_input_micros_per_mtok,
            cache_write_micros_per_mtok: long.cache_write_micros_per_mtok,
            lasting_cache_write_micros_per_mtok: long.lasting_cache_write_micros_per_mtok,
            reasoning_micros_per_mtok: self.reasoning_micros_per_mtok,
            sound_minute_micros: self.sound_minute_micros,
            long: None,
            search_thousand_micros: None,
        }
    }

    /// These prices as `percent` hundredths of them, each part of a micro-unit
    /// counted whole.
    #[must_use]
    pub fn charged_at(&self, percent: u32) -> Self {
        let at = |price: u64| {
            let whole = (u128::from(price) * u128::from(percent)).div_ceil(100);
            u64::try_from(whole).unwrap_or(u64::MAX)
        };
        Self {
            effective_from: self.effective_from,
            input_micros_per_mtok: at(self.input_micros_per_mtok),
            output_micros_per_mtok: at(self.output_micros_per_mtok),
            cached_input_micros_per_mtok: self.cached_input_micros_per_mtok.map(at),
            cache_write_micros_per_mtok: self.cache_write_micros_per_mtok.map(at),
            lasting_cache_write_micros_per_mtok: self.lasting_cache_write_micros_per_mtok.map(at),
            reasoning_micros_per_mtok: self.reasoning_micros_per_mtok.map(at),
            sound_minute_micros: self.sound_minute_micros.map(at),
            long: self.long.map(|long| LongPricing {
                over_input_tokens: long.over_input_tokens,
                input_micros_per_mtok: at(long.input_micros_per_mtok),
                output_micros_per_mtok: at(long.output_micros_per_mtok),
                cached_input_micros_per_mtok: long.cached_input_micros_per_mtok.map(at),
                cache_write_micros_per_mtok: long.cache_write_micros_per_mtok.map(at),
                lasting_cache_write_micros_per_mtok: long
                    .lasting_cache_write_micros_per_mtok
                    .map(at),
            }),
            search_thousand_micros: None,
        }
    }

    /// The most one input token can cost: a token sent fresh, read from
    /// cache or written to it, each class priced apart or else at the input
    /// price, as a call's cost is reckoned. A turn's input ceiling counts all
    /// three, so a bound on what its input costs before a call is made,
    /// which cannot know how the provider will split it, prices every token
    /// at this (a cache write costs a quarter more than a fresh token on
    /// Anthropic's list).
    #[must_use]
    pub fn dearest_input_micros_per_mtok(&self) -> u64 {
        dearest_input(
            self.input_micros_per_mtok,
            self.cached_input_micros_per_mtok,
            self.cache_write_micros_per_mtok,
            self.lasting_cache_write_micros_per_mtok,
        )
    }

    /// What `millis` thousandths of a second of sound cost by the minute, in
    /// micro-units, a part of one charged whole; nothing where it is not so priced.
    #[must_use]
    pub fn of_sound(&self, millis: u64) -> u64 {
        let minute = u128::from(self.sound_minute_micros.unwrap_or(0));
        u64::try_from((u128::from(millis) * minute).div_ceil(60_000)).unwrap_or(u64::MAX)
    }

    /// What `searches` of the web cost, in micro-units, a part of one charged
    /// whole; what every provider asks for one where it is not said.
    #[must_use]
    pub fn of_searches(&self, searches: u32) -> u64 {
        let thousand = u128::from(self.search_thousand_micros.unwrap_or(USUAL_SEARCH_THOUSAND));
        u64::try_from((u128::from(searches) * thousand).div_ceil(1_000)).unwrap_or(u64::MAX)
    }

    /// The most one output token can cost: the dearer of the output and
    /// reasoning prices.
    #[must_use]
    pub fn dearest_output_micros_per_mtok(&self) -> u64 {
        self.output_micros_per_mtok
            .max(self.reasoning_micros_per_mtok.unwrap_or(0))
    }
}

/// The dearest of a fresh, a cached and a cache-written input token, each at the
/// input price where not priced apart: what
/// [`Pricing::dearest_input_micros_per_mtok`] and a declaration's price alike
/// bound an input token at. A write kept longer counts only where it is priced,
/// since only a deployment asked to makes one.
#[must_use]
pub fn dearest_input(
    input: u64,
    cached: Option<u64>,
    cache_write: Option<u64>,
    lasting_cache_write: Option<u64>,
) -> u64 {
    input
        .max(cached.unwrap_or(input))
        .max(cache_write.unwrap_or(input))
        .max(lasting_cache_write.unwrap_or(input))
}

/// A deployment's health as one host observes it. Closed: an observation,
/// recorded only as a change of state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HealthState {
    /// Not yet called by this host.
    Unknown,
    /// Answering.
    Healthy,
    /// Answering, with a quarter of recent calls failed.
    Degraded,
    /// Throttled until its provider's hint passes.
    Cooldown,
    /// Failing; not routed to until one trial call succeeds.
    OpenCircuit,
}

/// Which step fallback order a decision was made at. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FallbackStep {
    /// The same route again.
    SameRoute,
    /// The same model on another deployment of the same provider.
    SameModelDeployment,
    /// The same model through another provider.
    SameModelProvider,
    /// Another model meeting the same hard requirements and the workload's
    /// minimum quality.
    CompatibleModel,
    /// A model below that minimum, only where policy permits.
    DegradedModel,
}

/// Why a route lease ended. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LeaseEndReason {
    /// Its route failed hard.
    RouteFailed,
    /// Its task's requirements changed.
    RequirementsChanged,
    /// Its deployment moved to a worse state than it began in.
    Health,
    /// A person pinned the session elsewhere.
    Pin,
    /// Another candidate scored materially higher.
    BetterRoute,
    /// Its task, turn or pass ended.
    TaskEnded,
    /// The host that held it stopped.
    HostRestart,
}

/// What holds a route: an agent's for its task, or for a turn with none, and
/// the curator's for a pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RouteLease {
    /// Stable identity.
    pub id: RouteLeaseId,
    /// The session it serves.
    pub session_id: SessionId,
    /// The agent holding it; absent for the curator.
    pub agent_id: Option<AgentId>,
    /// The task it holds for, if any.
    pub task_id: Option<TaskId>,
    /// The workload it routes.
    pub workload_class: WorkloadClass,
    /// The model held.
    pub model_id: ModelId,
    /// The deployment held.
    pub deployment_id: DeploymentId,
    /// When it began.
    pub started_at: Timestamp,
    /// When it ended, if it has.
    pub ended_at: Option<Timestamp>,
    /// Why it ended, if it has.
    pub end_reason: Option<LeaseEndReason>,
}

/// Where an invocation's cost came. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CostSource {
    /// The provider's own figure.
    Provider,
    /// The host's computation from the usage and the deployment's price.
    Price,
    /// Covered by the plan of the account the call was made with, so
    /// nothing per token: told, and zero.
    Plan,
}

/// What an agent profile needs from a model, expressed without naming one.
///
/// Profiles express requirements, not model names. Users may still pin a model
/// explicitly, but that is a routing input, not a profile field.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct InferenceRequirements {
    /// Smallest usable context window in tokens.
    pub min_context_tokens: Option<u64>,
    /// Output capacity that must remain available.
    pub min_output_tokens: Option<u64>,
    /// Modalities the invocation will actually use.
    pub required_modalities: Vec<Modality>,
    /// Whether tool calling is mandatory.
    pub requires_tools: bool,
    /// Whether schema-constrained output is mandatory.
    pub requires_structured_output: bool,
    /// The reasoning level the agent's profile requires, its `[inference]
    /// reasoning`: a deployment that does not advertise it is excluded, never
    /// asked for another level.
    pub desired_reasoning: Option<ReasoningIntensity>,
    /// Whether the profile prefers a model family other than the one whose
    /// work it checks: a verifier's soft preference, scored and never a
    /// filter, and never a source of a verdict's authority.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prefer_different_model_family: bool,
}

/// A reasoning system identity, independent of where it is served.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ModelDescriptor {
    /// Stable identity, minted when its name is first recorded.
    pub id: ModelId,
    /// Its configured name, its identity across starts.
    pub name: String,
    /// Model family, e.g. a vendor's line of models. What a verifier's
    /// preference for another family compares.
    pub family: String,
    /// Version within the family.
    pub version: String,
    /// The name it is known by across providers, where it has one.
    pub provider_agnostic_name: Option<String>,
    /// Supported modalities.
    pub modalities: Vec<Modality>,
    /// Advertised context window in tokens.
    pub context_limit: u64,
    /// Advertised maximum output tokens.
    pub output_limit: u64,
    /// What it is claimed to do, each with its source.
    pub capability_claims: Vec<CapabilityClaim>,
    /// Its configured quality per workload class.
    pub benchmark_scores: Vec<WorkloadScore>,
    /// Whether it may be routed to.
    pub lifecycle_status: ModelLifecycle,
    /// The digest of the configuration that declared it, absent for one no
    /// configuration file declared.
    pub config_digest: Option<String>,
}

/// Where and how a model is served.
///
/// No `health`: health is a host's observation of its own calls, read by the
/// router and recorded only as a change of state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct DeploymentDescriptor {
    /// Stable identity, minted when its name is first recorded.
    pub id: DeploymentId,
    /// Its configured name, unique within a host and its identity across
    /// starts.
    pub name: String,
    /// Which model this serves.
    pub model_id: ModelId,
    /// What its adapter speaks. A protocol property, never a trust guarantee.
    pub provider: ProviderKind,
    /// The name its provider knows the model by, sent with every call. One
    /// model has a name of its own and is served under another by each
    /// provider.
    pub provider_model: String,
    /// Endpoint the adapter talks to.
    pub endpoint: String,
    /// Serving region, where it matters for data residency.
    pub region: Option<String>,
    /// The stored binding its calls use; absent when it needs none.
    pub credential_binding_id: Option<CredentialBindingId>,
    /// Unset until credential pools are built.
    pub credential_pool_id: Option<CredentialPoolId>,
    /// Provider-specific service tier.
    pub service_tier: Option<String>,
    /// A server's configured window, below its model's.
    pub context_override: Option<u64>,
    /// How many calls it takes at once.
    pub slots: Option<u32>,
    /// Whether plain HTTP to a private address is permitted.
    pub local_network: bool,
    /// Its prices, if configured.
    pub pricing: Option<Pricing>,
    /// Policy labels used by privacy and residency rules.
    pub policy_tags: Vec<PolicyTag>,
    /// The workload classes it may serve; empty means every agent workload
    /// and no memory one.
    pub workloads: Vec<WorkloadClass>,
    /// Whether configuration still declares it.
    pub status: DeploymentStatus,
    /// The digest of the configuration that declared it, absent for one no
    /// configuration file declared.
    pub config_digest: Option<String>,
}

impl DeploymentDescriptor {
    /// Whether it may serve `workload`: one naming none serves every agent
    /// workload and no memory one, since serving memory is consent to send
    /// memory content to it, nor any recording for its words, which its model may not
    /// hear, nor a search of the web, which it may not make. One that serves the conversation serves its workers
    /// too, though routing takes one named for them before it
    /// ([`Self::names`]).
    #[must_use]
    pub fn serves(&self, workload: WorkloadClass) -> bool {
        if self.workloads.is_empty() {
            !matches!(
                workload,
                WorkloadClass::MemoryExtraction
                    | WorkloadClass::MemoryConsolidation
                    | WorkloadClass::Transcription
                    | WorkloadClass::WebSearch
            )
        } else {
            self.names(workload)
                || workload == WorkloadClass::AgentSubtask
                    && self.names(WorkloadClass::AgentForeground)
        }
    }

    /// Whether its person named it for `workload`.
    #[must_use]
    pub fn names(&self, workload: WorkloadClass) -> bool {
        self.workloads.contains(&workload)
    }

    /// Where it is reached, as recorded: its one `LOCAL`, `LAN` or `CLOUD`
    /// tag, none for the scripted model, which is reached nowhere.
    #[must_use]
    pub fn place(&self) -> Option<PolicyTag> {
        self.policy_tags.iter().copied().find(|t| t.is_location())
    }
}

/// A stable host-side reference to one credential or identity source.
///
/// The actual secret material stays out of ordinary config and
/// session state. This record holds only a reference to where the host
/// credential subsystem keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CredentialBinding {
    /// Stable identity.
    pub id: CredentialBindingId,
    /// The unique name configuration refers to it by.
    pub name: String,
    /// What kind of credential this is.
    pub credential_type: CredentialType,
    /// Which provider or integration it authenticates to: an integration's
    /// name, [`deployment_binding_target`] of a deployment's,
    /// [`crate::plugin::plugin_binding_target`] of an exporter's
    /// destination's, or [`crate::process::process_binding_target`] of a
    /// binding for processes.
    pub provider_or_integration: String,
    /// Whose credential it is.
    pub principal_id: PrincipalId,
    /// Where the host reads its material, in the order to try. **Never** the
    /// secret itself.
    pub storage_ref: Vec<CredentialSource>,
    /// Policy labels used by privacy and residency rules.
    pub policy_tags: Vec<String>,
    /// Whether it may currently be used.
    pub status: CredentialStatus,
    /// For a `process:<name>` binding, the destinations its stand-in may be
    /// swapped at by the process's egress gateway, at most
    /// [`MAX_BINDING_DESTINATIONS`]. Empty for every other binding, and left
    /// out of the serialization when empty, so a binding recorded before this
    /// field existed reads back as it was.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<crate::egress::NetworkDestination>,
    /// For a `process:<name>` binding, whether it was declared for
    /// revealing: its value may be put in a process's environment, under
    /// `secrets.reveal`, asked of the person for each process. False for every
    /// other binding, and left out when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reveal: bool,
    /// For a `process:<name>` binding that declares `destinations`, how the
    /// egress gateway puts the credential into a request in place of the
    /// stand-in: a bearer token, basic authentication, or a named header.
    /// `None` for every other binding, and left out of the serialization when
    /// so, so a binding recorded before this field existed reads back as it
    /// was. A binding for processes recorded with destinations before migration
    /// 0036 has none, and its stand-in is refused until its declaration is read
    /// again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub injection: Option<CredentialInjection>,
}

/// How the egress gateway puts a binding's credential into a request, in
/// place of the stand-in a process sent. Closed.
///
/// The form says which header carries the credential and how its value is
/// written; the gateway replaces the value of that header, wherever it holds
/// the process's stand-in, with the credential written this way, and refuses
/// a stand-in in any other header.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind", deny_unknown_fields)]
pub enum CredentialInjection {
    /// `Authorization: Bearer <credential>` (RFC 6750).
    Bearer,
    /// `Authorization: Basic <base64 of username:credential>` (RFC 7617):
    /// the credential is the password, and the user, which is not secret, is
    /// configuration's.
    Basic {
        /// The user, at most [`MAX_INJECTION_FIELD_BYTES`] bytes, with no
        /// colon and no control character.
        username: String,
    },
    /// `<name>: <credential>`, the credential as it is.
    Header {
        /// The header's name, an HTTP token at most
        /// [`MAX_INJECTION_FIELD_BYTES`] bytes, written as configured and
        /// compared without regard to case; none of [`RESERVED_HEADERS`].
        name: String,
    },
}

/// The longest user or header name a [`CredentialInjection`] names.
/// **Provisional**: longer than any a service asks for.
pub const MAX_INJECTION_FIELD_BYTES: usize = 128;

/// Headers a [`CredentialInjection::Header`] may not name, lowercase: those
/// that frame or route a request, or belong to one hop, which a credential
/// written into would change what the request is rather than who sends it.
pub const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "content-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "upgrade",
    "expect",
];

impl CredentialInjection {
    /// The header the credential goes in, lowercase.
    #[must_use]
    pub fn header(&self) -> String {
        match self {
            Self::Bearer | Self::Basic { .. } => "authorization".to_owned(),
            Self::Header { name } => name.to_ascii_lowercase(),
        }
    }

    /// Refuse a form whose user or header could not be written into a
    /// request as it says.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        let malformed = |reason| {
            Err(crate::error::DomainError::Malformed {
                field: "credential_binding.injection",
                reason,
            })
        };
        match self {
            Self::Bearer => Ok(()),
            Self::Basic { username } => {
                if username.is_empty()
                    || username.len() > MAX_INJECTION_FIELD_BYTES
                    || username.contains(':')
                    || username.chars().any(char::is_control)
                {
                    return malformed(
                        "a basic user is 1 to 128 bytes with no colon and no control character",
                    );
                }
                Ok(())
            }
            Self::Header { name } => {
                let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
                if name.is_empty()
                    || name.len() > MAX_INJECTION_FIELD_BYTES
                    || !name.bytes().all(token)
                {
                    return malformed("a header's name is an HTTP token of 1 to 128 bytes");
                }
                let lower = name.to_ascii_lowercase();
                if RESERVED_HEADERS.contains(&lower.as_str()) || lower.starts_with("proxy-") {
                    return malformed(
                        "a credential's header is none that frames, routes or belongs to one hop",
                    );
                }
                Ok(())
            }
        }
    }
}

/// The most destinations a `process:<name>` binding declares.
///
/// **Provisional**: the per-process bound on destinations, since a process that
/// holds the binding's stand-in needs `network.connect` to each, eight at most,
/// and a person reads the binding's destinations in that approval.
pub const MAX_BINDING_DESTINATIONS: usize = 8;

impl CredentialBinding {
    /// Refuse a binding whose process half does not hold together: a
    /// `process:<name>` binding declares either destinations or `reveal`,
    /// exactly one, at most [`MAX_BINDING_DESTINATIONS`] destinations, and is
    /// an `API_KEY`; one with destinations declares its credential's form
    /// ([`CredentialInjection`]), and no other binding declares any of the
    /// three.
    ///
    /// **Provisional**: exactly one, rather than either or both. A binding that
    /// may be revealed would make its stand-in pointless, since a process
    /// could ask for the value instead, so the two are kept to separate
    /// bindings.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        self.validate_oauth()?;
        self.validate_protected_file()?;
        self.validate_cloud_identity()?;
        let malformed = |reason| {
            Err(crate::error::DomainError::Malformed {
                field: "credential_binding.process",
                reason,
            })
        };
        if !crate::process::is_process_binding_target(&self.provider_or_integration) {
            if !self.destinations.is_empty() || self.reveal || self.injection.is_some() {
                return malformed(
                    "only a binding for processes declares destinations, reveal or a form",
                );
            }
            return Ok(());
        }
        if self.credential_type != CredentialType::ApiKey {
            return malformed("a binding for processes is an API_KEY");
        }
        if self.destinations.is_empty() == !self.reveal {
            return malformed(
                "a binding for processes declares destinations or reveal, exactly one",
            );
        }
        if self.destinations.len() > MAX_BINDING_DESTINATIONS {
            return malformed("a binding for processes declares at most eight destinations");
        }
        match &self.injection {
            Some(_) if self.destinations.is_empty() => {
                malformed("only a binding for processes with destinations declares a form")
            }
            Some(injection) => injection.validate(),
            None if !self.destinations.is_empty() => malformed(
                "a binding for processes with destinations declares the form its credential \
                 takes in a request",
            ),
            None => Ok(()),
        }
    }
}

impl CredentialBinding {
    /// Refuse an OAuth binding that is not an integration's, read from its
    /// own session alone: an `OAUTH` binding is for an MCP integration, never a
    /// deployment, an exporter's destination or processes, and has exactly one
    /// source, the `OAUTH_SESSION` of that integration; and an `OAUTH_SESSION`
    /// is the source of an `OAUTH` binding alone.
    fn validate_oauth(&self) -> Result<(), crate::error::DomainError> {
        let malformed = |reason| {
            Err(crate::error::DomainError::Malformed {
                field: "credential_binding.oauth",
                reason,
            })
        };
        let sessions = self
            .storage_ref
            .iter()
            .filter(|source| matches!(source, CredentialSource::OAuthSession { .. }))
            .count();
        if self.credential_type != CredentialType::OAuth {
            if sessions > 0 {
                return malformed("an OAuth session is the source of an OAUTH binding alone");
            }
            return Ok(());
        }
        // An integration's name is a skill's form, which no deployment's,
        // exporter's or process's recorded target, each prefixed, can take.
        let target = &self.provider_or_integration;
        if !crate::extension::valid_skill_name(target) {
            return malformed("an OAUTH binding is for an MCP integration");
        }
        let [source @ CredentialSource::OAuthSession { integration, .. }] =
            self.storage_ref.as_slice()
        else {
            return malformed(
                "an OAUTH binding is read from its integration's OAuth session alone",
            );
        };
        if integration != target {
            return malformed("an OAUTH binding's session is its own integration's");
        }
        source.validate()
    }
}

impl CredentialBinding {
    /// Refuse a protected file anywhere but as a keyring's next source: a
    /// binding naming one reads the keyring entry, then the file, then at most
    /// one environment variable, in that order, and is no subscription and no
    /// OAuth binding, whose one source is their own.
    ///
    /// The order is the resolver's, held by the record as well as by the
    /// store's check, so a binding's sources say the order its material is
    /// read in; and the third source a binding may hold is the file's alone,
    /// so a binding without one keeps its bound of two sources.
    fn validate_protected_file(&self) -> Result<(), crate::error::DomainError> {
        if !self
            .storage_ref
            .iter()
            .any(|source| matches!(source, CredentialSource::ProtectedFile))
        {
            return Ok(());
        }
        let in_place = matches!(
            self.credential_type,
            CredentialType::ApiKey | CredentialType::None
        ) && matches!(
            self.storage_ref.as_slice(),
            [
                CredentialSource::Keyring { .. },
                CredentialSource::ProtectedFile
            ] | [
                CredentialSource::Keyring { .. },
                CredentialSource::ProtectedFile,
                CredentialSource::Environment { .. },
            ]
        );
        if in_place {
            return Ok(());
        }
        Err(crate::error::DomainError::Malformed {
            field: "credential_binding.storage_ref",
            reason: "a protected file is a keyring entry's next source, before at most one \
                     environment variable, and never a subscription's, an OAuth binding's or a \
                     cloud identity's",
        })
    }
}

impl CredentialBinding {
    /// Refuse a cloud identity that is not a deployment's, read from its one
    /// source: a `CLOUD_IDENTITY` binding has exactly one, a federation, a cloud's
    /// credentials or a command that prints access, and each is the source
    /// of a `CLOUD_IDENTITY` binding alone, so no integration, exporter or
    /// process is handed what a person's own program printed for a model's
    /// provider.
    fn validate_cloud_identity(&self) -> Result<(), crate::error::DomainError> {
        let malformed = |reason| {
            Err(crate::error::DomainError::Malformed {
                field: "credential_binding.cloud_identity",
                reason,
            })
        };
        let exchanged = |source: &CredentialSource| {
            matches!(
                source,
                CredentialSource::AnthropicFederation { .. }
                    | CredentialSource::AccessCommand(_)
                    | CredentialSource::OpenaiFederation { .. }
                    | CredentialSource::GoogleCredentials { .. }
                    | CredentialSource::AwsCommand(_)
            )
        };
        if self.credential_type != CredentialType::CloudIdentity {
            if self.storage_ref.iter().any(exchanged) {
                return malformed(
                    "a federation, a cloud's credentials and a command that prints access are \
                     the source of a CLOUD_IDENTITY binding alone",
                );
            }
            return Ok(());
        }
        if !self
            .provider_or_integration
            .starts_with(DEPLOYMENT_TARGET_PREFIX)
        {
            return malformed("a CLOUD_IDENTITY binding is for a deployment");
        }
        let [source] = self.storage_ref.as_slice() else {
            return malformed("a CLOUD_IDENTITY binding has one source");
        };
        if !exchanged(source) {
            return malformed(
                "a CLOUD_IDENTITY binding is read from a federation, a cloud's credentials or a \
                 command that prints access alone",
            );
        }
        source.validate()
    }
}

/// What begins the recorded target of a deployment's binding.
const DEPLOYMENT_TARGET_PREFIX: &str = "deployment:";

/// What a deployment's binding records as its `provider_or_integration`:
/// `deployment:<name>`, a form no integration's name can take, so that an
/// integration naming a provider's binding is refused rather than handed the
/// provider's key.
#[must_use]
pub fn deployment_binding_target(deployment: &str) -> String {
    format!("{DEPLOYMENT_TARGET_PREFIX}{deployment}")
}

/// Where a credential's material may be read from (`storage_ref`). A name,
/// never the material.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum CredentialSource {
    /// An entry in the operating system's keyring.
    Keyring {
        /// The keyring service.
        service: String,
        /// The account within it.
        account: String,
    },
    /// An environment variable of the host's.
    Environment {
        /// Its name.
        variable: String,
    },
    /// A signed-in account the host keeps and renews, for a
    /// [`CredentialType::Subscription`] alone: its record names where its
    /// tokens are.
    Account {
        /// The account's name, as `oath model login` gave it.
        account: String,
    },
    /// The OAuth session the host keeps for an MCP integration, signed in
    /// by its person, for a [`CredentialType::OAuth`] binding alone and
    /// its one source. Its tokens are outside the store, its record a file
    /// under the host's state directory; this names which session, and how a
    /// person signs in to make one, never a token.
    #[serde(rename = "OAUTH_SESSION")]
    OAuthSession {
        /// The integration whose session it is: the binding's own, by its
        /// configured name.
        integration: String,
        /// The authorization server to sign in at, which the integration's
        /// protected resource metadata must list; the first it lists when
        /// absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issuer: Option<String>,
        /// A client the person registered with the authorization server;
        /// the host registers itself when absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_id: Option<String>,
        /// The loopback port a configured client's redirect names.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        redirect_port: Option<u16>,
        /// The scopes to ask for, the person's choice before the server's.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        scopes: Vec<String>,
    },
    /// The protected file the host keeps a key in where no keyring can be
    /// reached, `keys/<binding>.key` under the host's state directory, `0600`
    /// in a directory `0700`. Named by the binding, so it carries no path and
    /// never the material: a binding that names a keyring entry has it as its
    /// next source, read before its environment variable. A keyring's next
    /// source alone, never a subscription's or an OAuth binding's
    /// ([`CredentialBinding::validate`]).
    ProtectedFile,
    /// Anthropic's workload identity federation, for a
    /// [`CredentialType::CloudIdentity`] binding alone and its one source: an
    /// identity token something else issues is exchanged at Anthropic's token
    /// endpoint for access that lives minutes or hours. What it names are
    /// identifiers and where the identity token comes from, none of them
    /// secret; the access is the host's sign-in store's, never recorded here.
    AnthropicFederation {
        /// The Anthropic organization, a UUID.
        organization: String,
        /// The federation rule the identity token is judged by, `fdrl_...`.
        rule: String,
        /// The rule's service account, `svac_...`, where the person names it:
        /// the rule decides, and one that is not its own is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service_account: Option<String>,
        /// The workspace the access is for, `wrkspc_...`: needed where the
        /// rule covers more than one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace: Option<String>,
        /// Where the identity token comes from.
        identity: IdentityTokenSource,
    },
    /// A program of the person's that prints the access token itself, one a
    /// sign-in of its own keeps fresh, for a
    /// [`CredentialType::CloudIdentity`] binding alone and its one source.
    AccessCommand(TokenCommand),
    /// OpenAI's workload identity federation, as
    /// [`CredentialSource::AnthropicFederation`] is Anthropic's.
    OpenaiFederation {
        /// The identity provider set up at OpenAI for whoever issues the token.
        identity_provider: String,
        /// The service account the access is for.
        service_account: String,
        /// Where the identity token comes from.
        identity: IdentityTokenSource,
    },
    /// Google's own credentials, as its clients read them, for a
    /// [`CredentialType::CloudIdentity`] binding alone and its one source: what the file holds
    /// is read at each use and is never recorded here.
    GoogleCredentials {
        /// Where they are.
        from: GoogleCredentialsFrom,
        /// The service account they stand in for, by its address, where they do.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        impersonate: Option<String>,
        /// The program that prints the identity token a federation file is for, where the
        /// file names one: a file's own words are never run.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity: Option<TokenCommand>,
    },
    /// A program of the person's that prints a session of Amazon's, in the form its own tools
    /// read (`credential_process`), for a [`CredentialType::CloudIdentity`] binding alone and
    /// its one source. Each request is signed with it, and it is sent nowhere.
    AwsCommand(TokenCommand),
}

/// Where Google's credentials are. Closed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum GoogleCredentialsFrom {
    /// The file `gcloud auth application-default login` writes.
    Default,
    /// The file at an absolute path.
    File {
        /// The path.
        path: String,
    },
    /// This machine's own, in Google's cloud, asked for at its one address.
    Machine,
}

/// Where an identity token to exchange comes from. Closed.
///
/// Read again at each exchange, since a token naming itself by a `jti` is
/// exchanged once and refused the second time.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum IdentityTokenSource {
    /// A file something else keeps fresh, as a cluster projects one.
    File {
        /// Its absolute path.
        path: String,
    },
    /// A program of the person's that prints one.
    Command(TokenCommand),
}

/// A program of the person's that prints a token: an argument list, never a
/// shell's line, which the host runs itself, outside any sandbox and for no
/// agent. Declared in the system's or the person's configuration alone.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TokenCommand {
    /// The program, a bare name the system's directories hold or an absolute
    /// path, and its arguments, at most [`MAX_TOKEN_COMMAND_ARGUMENTS`]. None
    /// holds a credential: what the program needs, it reads itself.
    pub command: Vec<String>,
    /// The variables of the host's it is given beside the fixed ones, by
    /// name, at most [`MAX_TOKEN_COMMAND_VARIABLES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub environment_kept: Vec<String>,
}

/// The most arguments, its program among them, a [`TokenCommand`] has.
///
/// **Provisional**: the longest a provider documents, with every flag given,
/// is about a dozen.
pub const MAX_TOKEN_COMMAND_ARGUMENTS: usize = 32;

/// The longest argument of a [`TokenCommand`], and the longest path of an
/// identity token's file. **Provisional**: a path's own bound on Linux.
pub const MAX_TOKEN_COMMAND_ARGUMENT_BYTES: usize = 4_096;

/// The most variables a [`TokenCommand`] is given beside the fixed ones.
///
/// **Provisional**: a cloud's command line reads a handful, a profile, a
/// region and its own credentials.
pub const MAX_TOKEN_COMMAND_VARIABLES: usize = 16;

/// The longest identifier of Anthropic's a
/// [`CredentialSource::AnthropicFederation`] names. **Provisional**: several
/// times the length of any it issues.
pub const MAX_FEDERATION_ID_BYTES: usize = 128;

impl TokenCommand {
    /// Refuse a command that could not be run as it says, or that holds a
    /// credential.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`] naming the rule, and
    /// quoting nothing of the command.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        let malformed = |reason| {
            Err(crate::error::DomainError::Malformed {
                field: "credential_binding.storage_ref.command",
                reason,
            })
        };
        let Some(program) = self.command.first() else {
            return malformed("a token command is a program and its arguments");
        };
        if self.command.len() > MAX_TOKEN_COMMAND_ARGUMENTS {
            return malformed("a token command is a program and at most 31 arguments");
        }
        if self.command.iter().any(|argument| {
            argument.is_empty()
                || argument.len() > MAX_TOKEN_COMMAND_ARGUMENT_BYTES
                || argument.chars().any(char::is_control)
        }) {
            return malformed(
                "each argument is 1 to 4,096 bytes on one line, with no control character",
            );
        }
        if program.contains('/') && !program.starts_with('/') {
            return malformed("a token command's program is a bare name or an absolute path");
        }
        if self
            .command
            .iter()
            .any(|argument| crate::secret::screen(argument).is_err())
        {
            return malformed(
                "an argument holds a credential, which a binding never does; the program reads \
                 it itself, from a variable `environment_kept` names or a file",
            );
        }
        let name = |variable: &String| {
            !variable.is_empty()
                && variable.len() <= MAX_FEDERATION_ID_BYTES
                && variable
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !variable.starts_with(|c: char| c.is_ascii_digit())
        };
        let distinct = self
            .environment_kept
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == self.environment_kept.len();
        if self.environment_kept.len() > MAX_TOKEN_COMMAND_VARIABLES
            || !distinct
            || !self.environment_kept.iter().all(name)
        {
            return malformed("at most 16 distinct variables' names are kept for a token command");
        }
        if self.environment_kept.iter().any(|v| v == "PATH") {
            return malformed(
                "a token command's PATH is the system's; name a program elsewhere by its \
                 absolute path",
            );
        }
        Ok(())
    }
}

/// Whether `text` is a UUID as its 36 characters write it.
fn is_uuid_text(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(at, b)| match at {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Whether `text` is `prefix` and an identifier after it.
fn is_tagged_id(text: &str, prefix: &str) -> bool {
    text.len() <= MAX_FEDERATION_ID_BYTES
        && text.strip_prefix(prefix).is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

/// The most scopes an [`CredentialSource::OAuthSession`] names.
///
/// **Provisional**: more than any server's documented set a person would ask
/// for at once.
pub const MAX_OAUTH_SCOPES: usize = 32;

/// The longest issuer, client identity or scope an
/// [`CredentialSource::OAuthSession`] names.
///
/// **Provisional**: longer than any issuer URL or client identity a server
/// issues, short enough to show a person whole.
pub const MAX_OAUTH_FIELD_BYTES: usize = 512;

impl CredentialSource {
    /// The program of the person's it is read from, where it is one's.
    #[must_use]
    pub const fn command(&self) -> Option<&TokenCommand> {
        match self {
            Self::AccessCommand(command)
            | Self::AwsCommand(command)
            | Self::AnthropicFederation {
                identity: IdentityTokenSource::Command(command),
                ..
            }
            | Self::OpenaiFederation {
                identity: IdentityTokenSource::Command(command),
                ..
            }
            | Self::GoogleCredentials {
                identity: Some(command),
                ..
            } => Some(command),
            _ => None,
        }
    }

    /// Refuse an OAuth session's source that could not name a sign-in: an
    /// issuer that is not an `https` or `http` URL with a host and no
    /// fragment, a client identity outside RFC 6749's visible characters, a
    /// port below 1024, which an unprivileged host cannot listen on, or a
    /// scope that is not RFC 6749 token, more than [`MAX_OAUTH_SCOPES`] of them
    /// or one twice; and a federation or a token command that could not be
    /// what it says ([`TokenCommand::validate`]). Every other source is what
    /// its kind says and is not checked here.
    ///
    /// Whether an `http` issuer may be used is the sign-in's to decide,
    /// against the integration's own URL.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        let (integration, issuer, client_id, redirect_port, scopes) = match self {
            Self::OAuthSession {
                integration,
                issuer,
                client_id,
                redirect_port,
                scopes,
            } => (integration, issuer, client_id, redirect_port, scopes),
            Self::AnthropicFederation { .. } => return self.validate_federation(),
            Self::AccessCommand(command) | Self::AwsCommand(command) => return command.validate(),
            Self::OpenaiFederation { .. } => return self.validate_openai(),
            Self::GoogleCredentials {
                from,
                impersonate,
                identity,
            } => return validate_google(from, impersonate.as_deref(), identity.as_ref()),
            Self::Keyring { .. }
            | Self::Environment { .. }
            | Self::Account { .. }
            | Self::ProtectedFile => return Ok(()),
        };
        let malformed = |field, reason| Err(crate::error::DomainError::Malformed { field, reason });
        if integration.is_empty() {
            return malformed(
                "credential_binding.storage_ref.integration",
                "an OAuth session names its integration",
            );
        }
        let bounded = |text: &str| !text.is_empty() && text.len() <= MAX_OAUTH_FIELD_BYTES;
        if let Some(issuer) = issuer {
            let rest = issuer
                .strip_prefix("https://")
                .or_else(|| issuer.strip_prefix("http://"));
            let host_given = rest.is_some_and(|r| !r.is_empty() && !r.starts_with('/'));
            if !bounded(issuer)
                || !host_given
                || issuer.contains('#')
                || issuer.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return malformed(
                    "credential_binding.storage_ref.issuer",
                    "an https or http URL with a host and no fragment, at most 512 bytes",
                );
            }
        }
        if let Some(client_id) = client_id
            && (!bounded(client_id) || !client_id.bytes().all(|b| (0x20..=0x7e).contains(&b)))
        {
            return malformed(
                "credential_binding.storage_ref.client_id",
                "1 to 512 visible characters",
            );
        }
        if redirect_port.is_some_and(|port| port < 1024) {
            return malformed(
                "credential_binding.storage_ref.redirect_port",
                "a port from 1024, which an unprivileged host can listen on",
            );
        }
        let token = |b: u8| b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b);
        let distinct = scopes
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == scopes.len();
        if scopes.len() > MAX_OAUTH_SCOPES
            || !distinct
            || !scopes
                .iter()
                .all(|scope| bounded(scope) && scope.bytes().all(token))
        {
            return malformed(
                "credential_binding.storage_ref.scopes",
                "at most 32 distinct scope tokens",
            );
        }
        Ok(())
    }

    /// Refuse a federation whose identifiers are not of the form Anthropic
    /// issues each in, so one written in another's place is refused by name
    /// here rather than by an answer that says nothing, or whose identity
    /// token could come from nowhere.
    fn validate_federation(&self) -> Result<(), crate::error::DomainError> {
        let Self::AnthropicFederation {
            organization,
            rule,
            service_account,
            workspace,
            identity,
        } = self
        else {
            return Ok(());
        };
        let malformed = |field, reason| Err(crate::error::DomainError::Malformed { field, reason });
        if !is_uuid_text(organization) {
            return malformed(
                "credential_binding.storage_ref.organization",
                "an Anthropic organization's id is a UUID",
            );
        }
        if !is_tagged_id(rule, "fdrl_") {
            return malformed(
                "credential_binding.storage_ref.rule",
                "a federation rule's id begins `fdrl_`",
            );
        }
        if service_account
            .as_deref()
            .is_some_and(|id| !is_tagged_id(id, "svac_"))
        {
            return malformed(
                "credential_binding.storage_ref.service_account",
                "a service account's id begins `svac_`",
            );
        }
        if workspace
            .as_deref()
            .is_some_and(|id| !is_tagged_id(id, "wrkspc_"))
        {
            return malformed(
                "credential_binding.storage_ref.workspace",
                "a workspace's id begins `wrkspc_`, the default workspace's too",
            );
        }
        identity.validate()
    }

    /// Refuse a federation of OpenAI's whose identifiers could be none, or whose identity
    /// token could come from nowhere.
    fn validate_openai(&self) -> Result<(), crate::error::DomainError> {
        let Self::OpenaiFederation {
            identity_provider,
            service_account,
            identity,
        } = self
        else {
            return Ok(());
        };
        let malformed = |field, reason| Err(crate::error::DomainError::Malformed { field, reason });
        if !is_tagged_id(identity_provider, "") {
            return malformed(
                "credential_binding.storage_ref.identity_provider",
                "an identity provider's id, as OpenAI's settings show it",
            );
        }
        if !is_tagged_id(service_account, "") {
            return malformed(
                "credential_binding.storage_ref.service_account",
                "a service account's id, as OpenAI's settings show it",
            );
        }
        identity.validate()
    }
}

impl IdentityTokenSource {
    /// Refuse a source an identity token could not come from.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        match self {
            Self::Command(command) => command.validate(),
            Self::File { path } if !is_absolute(path) => {
                Err(crate::error::DomainError::Malformed {
                    field: "credential_binding.storage_ref.identity.path",
                    reason: "an identity token's file is named by its absolute path",
                })
            }
            Self::File { .. } => Ok(()),
        }
    }
}

/// Whether `path` is an absolute one a binding may name.
fn is_absolute(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= MAX_TOKEN_COMMAND_ARGUMENT_BYTES
        && !path.chars().any(char::is_control)
}

/// Whether `text` is a service account's address at Google.
#[must_use]
pub fn is_google_service_account(text: &str) -> bool {
    let word = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    };
    text.len() <= 256
        && text.split_once('@').is_some_and(|(name, host)| {
            word(name) && word(host) && host.ends_with(".gserviceaccount.com")
        })
}

fn validate_google(
    from: &GoogleCredentialsFrom,
    impersonate: Option<&str>,
    identity: Option<&TokenCommand>,
) -> Result<(), crate::error::DomainError> {
    let malformed = |field, reason| Err(crate::error::DomainError::Malformed { field, reason });
    if let GoogleCredentialsFrom::File { path } = from
        && !is_absolute(path)
    {
        return malformed(
            "credential_binding.storage_ref.from.path",
            "Google's credentials are `default`, `machine` or a file's absolute path",
        );
    }
    if impersonate.is_some_and(|account| !is_google_service_account(account)) {
        return malformed(
            "credential_binding.storage_ref.impersonate",
            "a service account's address, `name@project.iam.gserviceaccount.com`",
        );
    }
    match identity {
        Some(_) if *from == GoogleCredentialsFrom::Machine => malformed(
            "credential_binding.storage_ref.identity",
            "this machine's own credentials need no identity token",
        ),
        Some(command) => command.validate(),
        None => Ok(()),
    }
}

/// What kind of credential a binding refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum CredentialType {
    /// A long-lived API key.
    ApiKey,
    /// An OAuth token pair requiring refresh. Spelled `OAUTH`, not the
    /// `O_AUTH` the rename rule would make of it, as it is first stored.
    #[serde(rename = "OAUTH")]
    OAuth,
    /// A plan a signed-in account holds, used in place of a per-token
    /// price: a ChatGPT plan, read from an [`CredentialSource::Account`].
    Subscription,
    /// Access that lives minutes or hours, got from an identity something
    /// else vouches for and with no key kept: a workload's identity token
    /// exchanged for it, or a program of the person's that prints it.
    CloudIdentity,
    /// No credential required.
    None,
}

/// Whether a credential may currently be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CredentialStatus {
    /// Usable.
    Active,
    /// Temporarily unusable, e.g. quota exhausted.
    Suspended,
    /// Permanently unusable.
    Revoked,
}

/// A group of compatible credential bindings for a deployment.
///
/// Rotation is attempted *within* an eligible pool before cross-provider
/// fallback, where policy permits. Nothing builds or stores one yet, on
/// purpose: a deployment has at most one binding, and a second credential for
/// one model is a second deployment of it, which fallback already reaches
/// before another provider's. Which side of a pool references the other is
/// left open until pools are built.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CredentialPool {
    /// Stable identity.
    pub id: CredentialPoolId,
    /// The deployment this pool serves.
    pub deployment_id: DeploymentId,
    /// The bindings in the pool, in preference order.
    ///
    /// Order *is* the rotation policy: rotation is attempted down this list
    /// before cross-provider fallback. A pool's own `rotation_policy` and
    /// `quota_policy` are not built, as pools are not.
    pub binding_ids: Vec<CredentialBindingId>,
    /// Whether the pool may currently be used.
    pub status: CredentialStatus,
}

/// Why the runtime needs a model invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct InferenceIntent {
    /// Stable identity.
    pub id: InferenceIntentId,
    /// What the invocation is for.
    pub workload_class: WorkloadClass,
    /// The session it serves: an agent's, or the one a host workload such as
    /// the memory curator works for.
    pub session_id: SessionId,
    /// Which agent needs it; absent only for a host workload.
    pub agent_id: Option<AgentId>,
    /// Which task it serves.
    pub task_id: Option<TaskId>,
    /// The budget it must fit inside.
    pub budget_id: Option<BudgetId>,
    /// The pre-route demand that shaped the requirements.
    pub context_demand_id: Option<ContextDemandId>,
    /// What the invocation needs from a model.
    pub requirements: InferenceRequirements,
    /// The level a person prefers for this invocation, their session's or
    /// their host's default: met exactly where the chosen deployment advertises
    /// it, and otherwise by the nearest level it does. A requirement of the
    /// profile's, in [`Self::requirements`], stands over it.
    pub desired_reasoning: Option<ReasoningIntensity>,
    /// When the intent was formed.
    pub created_at: Timestamp,
}

/// One candidate that survived the hard filter, with its score.
///
/// Scores and exclusions are two lists rather than one list of
/// optionally-scored candidates: the hard filter eliminates before anything is
/// scored, so a candidate is scored or excluded and never both, and a single
/// list would make "scored and excluded" and "neither" representable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CandidateScore {
    /// The model considered.
    pub model_id: ModelId,
    /// The deployment considered.
    pub deployment_id: DeploymentId,
    /// What it scored.
    pub score: f64,
}

/// One candidate the hard filter eliminated, and why.
///
/// Each route decision records excluded candidates *and why*, so routing is
/// inspectable rather than opaque.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RouteExclusion {
    /// The model considered.
    pub model_id: ModelId,
    /// The deployment considered.
    pub deployment_id: DeploymentId,
    /// Why it was eliminated.
    pub reason: String,
}

/// The audited outcome of routing one inference.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RouteDecision {
    /// Stable identity.
    pub id: RouteDecisionId,
    /// The intent being routed.
    pub inference_intent_id: InferenceIntentId,
    /// The model chosen.
    pub selected_model_id: ModelId,
    /// The deployment chosen.
    pub selected_deployment_id: DeploymentId,
    /// The credential chosen, making credential selection auditable.
    pub selected_credential_binding_id: Option<CredentialBindingId>,
    /// Everything that survived the hard filter, with its score.
    pub candidate_scores: Vec<CandidateScore>,
    /// Everything the hard filter eliminated, with the reason.
    pub exclusions: Vec<RouteExclusion>,
    /// The effort actually requested of the provider.
    pub reasoning_effort: ReasoningIntensity,
    /// The level a person preferred, where one shaped the decision: for a
    /// session or as the host's default, met by `reasoning_effort` exactly
    /// or by the nearest level the deployment offers.
    #[serde(default)]
    pub reasoning_asked: Option<ReasoningIntensity>,
    /// The stability lease this decision was taken under ([`RouteLease`]).
    pub route_lease_id: Option<RouteLeaseId>,
    /// The step fallback order it was made at; absent for a first decision.
    #[serde(default)]
    pub fallback_step: Option<FallbackStep>,
    /// The policy version in force when the decision was made.
    pub policy_version: String,
    /// When the decision was made.
    pub created_at: Timestamp,
}

/// What a model must be able to do for a request to be satisfiable.
///
/// Supplied by the router from the selected route, so the context compiler and
/// the provider adapter agree on the same numbers.
///
/// It lives here rather than in `oath-inference` for the reason
/// [`crate::context::SemanticMessage`] does: the compiler in `oath-cognition`
/// must select fragments against these constraints, and cognition has no
/// dependency on inference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ModelConstraints {
    /// The effective context window.
    pub context_limit: u64,
    /// The maximum output the model will produce.
    pub output_limit: u64,
    /// Which modalities the model accepts.
    pub supported_modalities: Vec<Modality>,
    /// Which reasoning levels the model actually supports.
    ///
    /// Unsupported levels are **not** silently invented.
    pub supported_reasoning: Vec<ReasoningIntensity>,
    /// Whether the model can call tools.
    pub supports_tools: bool,
    /// Whether the model can be constrained to a schema.
    pub supports_structured_output: bool,
    /// The longest side, in pixels, the model reads an image at, where its
    /// model declares one ([`capability::IMAGE_LONG_EDGE`]): an image past
    /// it is scaled to it before it is sent, never up, or, where the copy
    /// would not be smaller in bytes, sent as it is for the provider to
    /// scale. `None` scales nothing for the model's sake. Configuration, not a
    /// record: not in [`Self::fingerprint`], since the compiler selects nothing
    /// by it, and absent from what serializes when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_long_edge: Option<u32>,
}

impl ModelConstraints {
    /// Whether `level` can be requested of this model.
    #[must_use]
    pub fn supports_reasoning(&self, level: ReasoningIntensity) -> bool {
        self.supported_reasoning.contains(&level)
    }

    /// Whether the model reasons: it offers a level above `OFF`, so a call
    /// that leaves its level unsaid asks for its own default, which need
    /// not be none.
    #[must_use]
    pub fn reasons(&self) -> bool {
        self.supported_reasoning
            .iter()
            .any(|level| *level > ReasoningIntensity::Off)
    }

    /// The level asked of this model for a preference of `preferred`: the
    /// level itself where the model offers it, and otherwise the nearest it
    /// offers on scale, the lower of two equally near; none where it offers no
    /// level at all.
    ///
    /// This is the approximation only where policy explicitly permits it, and
    /// the policy is the person's: a level a person prefers, for a session or
    /// as a host's default, is met by the nearest one, which the route decision
    /// records beside the level asked. A level a profile requires is never
    /// approximated ([`Self::supports_reasoning`]).
    #[must_use]
    pub fn nearest_reasoning(&self, preferred: ReasoningIntensity) -> Option<ReasoningIntensity> {
        let rank = |level: ReasoningIntensity| level as i16;
        self.supported_reasoning
            .iter()
            .copied()
            .min_by_key(|level| ((rank(*level) - rank(preferred)).abs(), *level))
    }

    /// A stable fingerprint of these constraints.
    ///
    /// Recorded on a [`crate::context::ContextManifest`] so a manifest can be
    /// checked against the route it claims to have been compiled for. Derived
    /// from the values rather than from an identity, because two routes with the
    /// same numbers are interchangeable to the compiler and a manifest is a
    /// record of what the compiler was working against.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let modalities: Vec<String> = self
            .supported_modalities
            .iter()
            .map(|m| format!("{m:?}"))
            .collect();
        let reasoning: Vec<String> = self
            .supported_reasoning
            .iter()
            .map(|r| format!("{r:?}"))
            .collect();
        format!(
            "ctx={};out={};mod={};reason={};tools={};schema={}",
            self.context_limit,
            self.output_limit,
            modalities.join("+"),
            reasoning.join("+"),
            self.supports_tools,
            self.supports_structured_output,
        )
    }
}

/// An opaque provider continuation handle.
///
/// Provider thread IDs and reasoning continuation state may be stored, but they
/// are **not** canonical session state. Losing one costs a context
/// recompilation, never a session.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProviderStateRef {
    /// The route this handle is valid for. A handle is meaningless elsewhere.
    pub route_decision_id: RouteDecisionId,
    /// The provider's opaque token.
    pub handle: String,
}

/// Normalized token and cost accounting for one invocation.
///
/// Provider-reported and host-estimated figures are kept separately so that a
/// provider that reports nothing is distinguishable from one that reports zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Usage {
    /// Tokens sent.
    pub input_tokens: u64,
    /// Tokens generated.
    pub output_tokens: u64,
    /// Reasoning tokens, where the provider bills them separately.
    pub reasoning_tokens: Option<u64>,
    /// Of the tokens generated, those the model thought in, where its provider
    /// says: counted in [`Self::output_tokens`] and never beside it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_tokens: Option<u64>,
    /// Input tokens served from provider cache.
    pub cached_input_tokens: Option<u64>,
    /// Tokens written to provider cache.
    pub cache_write_tokens: Option<u64>,
    /// Of the tokens written to a cache, those written to be kept longer than
    /// its provider keeps one by default: counted in
    /// [`Self::cache_write_tokens`], and dearer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lasting_cache_write_tokens: Option<u64>,
    /// How long the sound it sent lasts, in thousandths of a second, where its provider
    /// is one that charges by the minute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sound_millis: Option<u64>,
    /// How many searches of the web its provider made for it, and charges for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub searches: Option<u32>,
    /// What the call is charged of its deployment's price, in hundredths,
    /// where its provider said it served it another way than the price is for:
    /// 200 for one put ahead of others at twice the price.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price_percent: Option<u32>,
    /// Cost in micro-units of the accounting currency.
    pub cost_micros: Option<u64>,
    /// Where `cost_micros` came from; present exactly when it is.
    #[serde(default)]
    pub cost_source: Option<CostSource>,
    /// Whether the provider reported the token counts or the host estimated
    /// them.
    pub provider_reported: bool,
}

impl Usage {
    /// What it would have cost at the ordinary price, where it was served at less since nobody
    /// waited for it; else what it cost. What it is compared with others by.
    #[must_use]
    pub fn cost_at_ordinary(&self) -> Option<u64> {
        let cost = self.cost_micros?;
        Some(match self.price_percent {
            Some(percent @ 1..100) => cost.saturating_mul(100) / u64::from(percent),
            _ => cost,
        })
    }

    /// Every input token the call sent: fresh, read from a provider's cache
    /// and written to it, what an input-token ceiling counts, as a session's
    /// usage says what was sent.
    #[must_use]
    pub const fn sent_input_tokens(&self) -> u64 {
        let cached = match self.cached_input_tokens {
            Some(n) => n,
            None => 0,
        };
        let written = match self.cache_write_tokens {
            Some(n) => n,
            None => 0,
        };
        self.input_tokens
            .saturating_add(cached)
            .saturating_add(written)
    }

    /// Whether an invocation that used `self` and stopped for `finish`
    /// contributed anything to a turn's or a session's totals: anything but
    /// zero tokens with an ending that says no answer came, a cancel, a
    /// provider's failure or no reason received (partial output is not final).
    /// A model that legitimately produced nothing still stopped for its own
    /// reason, so the ending is what tells the two apart.
    #[must_use]
    pub fn contributed(&self, finish: Option<FinishReason>) -> bool {
        let empty = self.input_tokens == 0 && self.output_tokens == 0;
        let unanswered = matches!(
            finish,
            None | Some(FinishReason::Cancelled | FinishReason::Error | FinishReason::Unknown)
        );
        !(empty && unanswered)
    }
}

/// How a structured value was produced.
///
/// Two facts about production, not two levels of trust. The design puts both
/// through the same host validation, so a value that became a
/// `StructuredOutput` satisfied its schema whichever produced it. What this
/// supports is diagnosis, routing analysis and policy review.
///
/// There is deliberately no `MODEL_REPAIRED`: V1 fallback parsing is
/// deterministic host-side extraction only, because a second inference to fix
/// the first has the same failure mode as the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StructuredOutputMechanism {
    /// The provider constrained its own output to the requested schema.
    ProviderConstrained,
    /// The provider could not, policy permitted a fallback, and the host
    /// extracted the value from an unconstrained response by deterministic
    /// parsing.
    ///
    /// Never recorded for a provider that *claimed* constrained output and
    /// returned something invalid. No fallback occurred there; that is an
    /// output-contract failure, and recording it here would turn a provider
    /// defect into a quiet change of mechanism.
    FallbackParsed,
}

/// Why a structured output did not become a deliverable.
///
/// Closed. An output-contract failure, never a provider failure: the invocation
/// that produced it stays `COMPLETED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OutputRejectionReason {
    /// The requested schema is not usable Draft 2020-12. The caller that
    /// supplied it is at fault, not the model.
    SchemaInvalid,
    /// The value did not satisfy the schema.
    ValueRejected,
    /// A fallback route's answer held no value the parser accepts.
    NotParseable,
    /// A schema-bearing turn finished with no value.
    Missing,
}

/// Why a model invocation stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
// Not `#[non_exhaustive]`: this list is closed, and a closed vocabulary that
// downstream crates must still match with a wildcard is closed in the
// document only. The wildcard is what lets a variant added here reach the wire
// without anyone deciding, so the compiler is left able to refuse.
pub enum FinishReason {
    /// The model finished its output.
    Stop,
    /// The output length limit was reached.
    Length,
    /// The model requested one or more tools.
    ToolCall,
    /// The model declined on safety or policy grounds. Distinct from an
    /// availability failure: it must not trigger model cycling to obtain a
    /// different answer.
    Refusal,
    /// The request violated the provider's content policy.
    ///
    /// Distinct from [`FinishReason::Refusal`]: the model declined versus the
    /// provider blocked. Neither is an availability failure.
    ContentFilter,
    /// The runtime cancelled the invocation.
    Cancelled,
    /// The provider failed.
    Error,
    /// The provider reported a reason this build does not recognise, or no
    /// reason was received: a call its host stopped before an answer
    /// arrived, ended `UNKNOWN` by recovery, whose row's status is
    /// `UNKNOWN` and its finish reason absent.
    ///
    /// Required so a newly introduced provider value cannot make historical
    /// rows impossible to deserialize.
    Unknown,
}

/// Lifecycle of a model invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InvocationStatus {
    /// In flight.
    Started,
    /// Finished.
    Completed,
    /// The provider failed.
    Failed,
    /// Stopped by request. Partial output is not treated as final.
    Cancelled,
    /// The runtime cannot determine whether the invocation completed.
    ///
    /// Narrower than [`crate::operation::OperationStatus::Unknown`]: a model
    /// invocation is not an arbitrary non-idempotent external effect, but after
    /// transport or process loss it is also not always resolvable.
    Unknown,
}

/// One model invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct InferenceInvocation {
    /// Stable identity.
    pub id: InvocationId,
    /// The route used.
    pub route_decision_id: RouteDecisionId,
    /// What the model was actually given.
    pub context_manifest_id: ContextManifestId,
    /// Lifecycle state.
    pub status: InvocationStatus,
    /// When it started.
    pub started_at: Timestamp,
    /// When it finished, if it has.
    pub completed_at: Option<Timestamp>,
    /// Token and cost accounting.
    pub usage: Usage,
    /// Why it stopped, if it has.
    pub finish_reason: Option<FinishReason>,
    /// The provider's own identifier for the request, for support and
    /// diagnostics. Never read to reconstruct state.
    pub provider_request_id: Option<String>,
    /// The provider's own identifier for the response, likewise.
    pub provider_response_id: Option<String>,
    /// Optional, non-authoritative provider continuation handle.
    pub provider_state_ref: Option<ProviderStateRef>,
    /// How a structured value was produced, if one was.
    ///
    /// Absent when the invocation produced no structured output, including when
    /// a schema was requested and the result did not satisfy it.
    pub structured_output_mechanism: Option<StructuredOutputMechanism>,
    /// The exact schema a structured value was validated against.
    ///
    /// Stored as an artifact rather than inline: a schema is bounded-but-large
    /// content kept out of records. Re-validating an old invocation needs the
    /// schema itself, which is why a digest alone would not do.
    pub output_schema_artifact_ref: Option<ArtifactId>,
    /// The digest of that schema, for identity and integrity.
    ///
    /// Kept beside the reference so two invocations can be compared without
    /// fetching either.
    pub output_schema_digest: Option<String>,
    /// 1 for a first attempt, counting up along a chain of retries.
    #[serde(default = "first_attempt")]
    pub attempt_index: u32,
    /// The attempt this one retries, if it is a retry.
    #[serde(default)]
    pub retry_of_invocation_id: Option<InvocationId>,
    /// The normalized error class the retried attempt ended with.
    #[serde(default)]
    pub retry_reason: Option<RetryReason>,
    /// The normalized error class a `FAILED` attempt ended with, so the last
    /// attempt of a chain, which no retry names, still says why. The classes
    /// are [`RetryReason`]'s.
    #[serde(default)]
    pub error_class: Option<RetryReason>,
    /// How much of its turn's reasoning state it carried, and how much of
    /// that its provider set aside. Absent where it carried none, or ended
    /// without an answer to say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_carried: Option<ReasoningCarriedCounts>,
    /// The most it was admitted to spend. Absent on an invocation started
    /// before this was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admitted: Option<AdmittedSpend>,
    /// What is known of what it was billed, once it ended. Absent while it
    /// runs, and on one ended before this was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing: Option<Billing>,
    /// The invocation whose answer it goes on with, where its provider cut
    /// that off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continues_invocation_id: Option<InvocationId>,
}

/// How much of a turn's reasoning state an invocation carried, counted,
/// never what it carried: so a person or an evaluation can see whether a
/// deployment takes the reasoning it is sent.
///
/// Made only by [`ReasoningCarriedCounts::new`], which holds its rules: at
/// least one item, and no more withheld than were sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(try_from = "UncheckedCarriedCounts")]
pub struct ReasoningCarriedCounts {
    items: u32,
    withheld: u32,
}

/// [`ReasoningCarriedCounts`] as read, before its rules are checked; its
/// schema is the counts' too.
#[derive(Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
struct UncheckedCarriedCounts {
    items: u32,
    withheld: u32,
}

impl TryFrom<UncheckedCarriedCounts> for ReasoningCarriedCounts {
    type Error = &'static str;

    fn try_from(read: UncheckedCarriedCounts) -> Result<Self, Self::Error> {
        if read.items == 0 {
            return Err("reasoning_carried counts at least one item");
        }
        if read.withheld > read.items {
            return Err("reasoning_carried withholds no more items than it carried");
        }
        Ok(Self {
            items: read.items,
            withheld: read.withheld,
        })
    }
}

impl ReasoningCarriedCounts {
    /// `items` carried, `withheld` of them set aside; `None` where none was
    /// carried. A provider that says it set aside more than it was sent is
    /// taken to have set aside all of them, the most it could have.
    #[must_use]
    pub fn new(items: usize, withheld: usize) -> Option<Self> {
        let items = u32::try_from(items).unwrap_or(u32::MAX);
        (items > 0).then(|| Self {
            items,
            withheld: u32::try_from(withheld).unwrap_or(u32::MAX).min(items),
        })
    }

    /// How many reasoning items were sent.
    #[must_use]
    pub const fn items(self) -> u32 {
        self.items
    }

    /// How many of them the provider set aside.
    #[must_use]
    pub const fn withheld(self) -> u32 {
        self.withheld
    }

    /// How many of them the provider kept, which is what the model could
    /// use.
    #[must_use]
    pub const fn kept(self) -> u32 {
        self.items - self.withheld
    }
}

/// The most an invocation was admitted to spend, decided before it was made:
/// what its turn's budget charges for it where what it was billed is not
/// known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AdmittedSpend {
    /// The input tokens the host estimated it sends.
    pub input_tokens: u64,
    /// The most output it was allowed.
    pub output_tokens: u64,
    /// Both at the dearest of its deployment's prices, each input token at
    /// the dearest input price and each output token at the dearest output
    /// price; absent where the deployment has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_micros: Option<u64>,
    /// The most searches of the web it was allowed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub searches: Option<u32>,
}

impl AdmittedSpend {
    /// A call of `input` tokens allowed `output` more, at `pricing`, each
    /// input token at the dearest input price and each output token at the
    /// dearest output price, a part of a micro-unit charged whole, as a turn
    /// admits a call. No cost without prices.
    #[must_use]
    pub fn at(input: u64, output: u64, pricing: Option<&Pricing>) -> Self {
        let cost_micros = pricing.map(|pricing| {
            let pricing = pricing.of_prompt(input);
            let millionths = u128::from(input)
                * u128::from(pricing.dearest_input_micros_per_mtok())
                + u128::from(output) * u128::from(pricing.dearest_output_micros_per_mtok());
            u64::try_from(millionths.div_ceil(1_000_000)).unwrap_or(u64::MAX)
        });
        Self {
            input_tokens: input,
            output_tokens: output,
            cost_micros,
            searches: None,
        }
    }

    /// It, allowed `searches` of the web, and what they cost.
    #[must_use]
    pub fn with_searches(mut self, searches: u32, pricing: Option<&Pricing>) -> Self {
        self.searches = Some(searches);
        if let (Some(cost), Some(pricing)) = (self.cost_micros.as_mut(), pricing) {
            *cost = cost.saturating_add(pricing.of_searches(searches));
        }
        self
    }

    /// It, with what `millis` thousandths of a second of sound cost by the minute.
    #[must_use]
    pub fn with_sound(mut self, millis: u64, pricing: Option<&Pricing>) -> Self {
        if let (Some(cost), Some(pricing)) = (self.cost_micros.as_mut(), pricing) {
            *cost = cost.saturating_add(pricing.of_sound(millis));
        }
        self
    }
}

/// What is known of what a provider billed for an invocation, as it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Billing {
    /// Its usage is what the provider billed, nothing where it reported
    /// none: every answer, and every error the provider answered. Or what the
    /// host reckons it wrote, where its person's words ended it, its usage
    /// then saying that no provider reported it.
    Reported,
    /// Its request never left the host: nothing was billed.
    NotSent,
    /// It was sent, or may have been, and its answer was lost, cut short,
    /// stalled, timed out or cancelled, or its host stopped while it was in
    /// flight: billed perhaps more than its usage says, up to what it was
    /// admitted to spend.
    AtMost,
}

/// What a budget counts for an invocation that reported `usage`, ended as
/// `billing` says, and was admitted `admitted`: its usage, or, where it was
/// billed at most its admitted spend, each of the input, the output and the
/// cost the larger of that and what was reported. Input is counted as every
/// token sent, as [`Usage::sent_input_tokens`] does.
///
/// An invocation whose billing or admission was not recorded, one written
/// before either was, counts its usage alone, as it always did.
#[must_use]
pub fn charged(usage: &Usage, billing: Option<Billing>, admitted: Option<&AdmittedSpend>) -> Usage {
    match (billing, admitted) {
        (Some(Billing::AtMost), Some(admitted)) => Usage {
            input_tokens: usage.sent_input_tokens().max(admitted.input_tokens),
            output_tokens: usage.output_tokens.max(admitted.output_tokens),
            reasoning_tokens: usage.reasoning_tokens,
            thinking_tokens: usage.thinking_tokens,
            cached_input_tokens: None,
            cache_write_tokens: None,
            lasting_cache_write_tokens: None,
            sound_millis: usage.sound_millis,
            searches: usage.searches.or(admitted.searches),
            price_percent: usage.price_percent,
            cost_micros: match (usage.cost_micros, admitted.cost_micros) {
                (Some(told), Some(most)) => Some(told.max(most)),
                (told, most) => told.or(most),
            },
            cost_source: usage.cost_source,
            provider_reported: usage.provider_reported,
        },
        _ => *usage,
    }
}

/// How fast a call is served, where its provider sells more than one speed: the same model
/// and the same answer, sooner and at more. Closed, ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Speed {
    /// The ordinary one.
    Standard,
    /// Its provider's faster one: twice the price at Anthropic and OpenAI.
    Fast,
    /// OpenAI's fastest: three to six times the price. Elsewhere the fast one is asked for.
    Ultrafast,
}

impl Speed {
    /// Every speed, slowest first.
    pub const ALL: [Self; 3] = [Self::Standard, Self::Fast, Self::Ultrafast];

    /// The speed a person's word names.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|speed| speed.word().eq_ignore_ascii_case(name.trim()))
    }

    /// It in a word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Fast => "fast",
            Self::Ultrafast => "ultrafast",
        }
    }

    /// The most a call at it costs of its deployment's price, in hundredths: what it is
    /// admitted at, before its answer says what served it.
    #[must_use]
    pub const fn at_most_percent(self) -> u32 {
        match self {
            Self::Standard => 100,
            Self::Fast => 200,
            Self::Ultrafast => 600,
        }
    }
}

/// A setting of how a deployment is served that its server may refuse. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ServedSetting {
    /// `verbosity`.
    Verbosity,
    /// `reasoning_mode`.
    ReasoningMode,
    /// `identify`.
    Identify,
}

impl ServedSetting {
    /// Its key in `models.toml`.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Verbosity => "verbosity",
            Self::ReasoningMode => "reasoning_mode",
            Self::Identify => "identify",
        }
    }
}

/// Something about how a deployment serves that its person should know and no
/// failure says. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum ServingNote {
    /// Its server refused the reasoning a turn carries from one call to the
    /// next, so a turn on it goes on without, until the host restarts.
    ReasoningNotCarried,
    /// Its server refused a turn's calls as calls while its model reasons, so
    /// each is written out with its result instead, until the host restarts.
    CallsAsText,
    /// A call's prompt is longer than this many tokens, past which every token
    /// of the call costs its deployment's higher price.
    LongPrompt {
        /// Where the higher price begins.
        over_input_tokens: u64,
    },
    /// A call asked for at a faster speed was served at the ordinary one, and those after
    /// it are: `for_now`, the faster one being at its limit; or else until the host
    /// restarts, its server having refused it.
    OrdinarySpeed {
        /// Whether it is asked for again in a while.
        for_now: bool,
    },
    /// Its server refused a setting its person gave it, so calls go without until the host
    /// restarts.
    SettingRefused {
        /// Which.
        setting: ServedSetting,
    },
    /// An answer said its call ran elsewhere than its deployment's `inference_geo` says.
    RanElsewhere,
}

/// The attempt index of an invocation that retries nothing.
#[must_use]
pub const fn first_attempt() -> u32 {
    1
}

/// Why an invocation retried an earlier one.
///
/// The normalized provider error classes, owned because a persisted field uses
/// them. Closed. A reason here records why a retry happened; it does not make a
/// retry permitted: a safety refusal is never retried to obtain a different
/// answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RetryReason {
    /// The provider throttled the request.
    RateLimit,
    /// The plan of the account the call was made with reached its usage
    /// limit.
    UsageLimit,
    /// The provider was overloaded.
    Overloaded,
    /// Credentials were rejected.
    Authentication,
    /// The credential lacked permission.
    Authorization,
    /// The account could not pay: out of credit, or at a limit on what it may
    /// spend.
    Billing,
    /// The request exceeded the model's window.
    ContextOverflow,
    /// A parameter was not supported.
    UnsupportedParameter,
    /// The request was malformed.
    InvalidRequest,
    /// The provider said the model or the endpoint does not exist: the
    /// deployment's fault, often passing, so the chain falls back and the
    /// deployment is held out for a while. Recorded for a provider's `404`.
    NotFound,
    /// A tool schema was rejected.
    InvalidToolSchema,
    /// The provider failed internally.
    ProviderInternal,
    /// The network failed.
    Network,
    /// The attempt timed out.
    Timeout,
    /// The attempt was cancelled.
    Cancelled,
    /// The provider refused on safety grounds.
    SafetyRefusal,
    /// The provider's content policy blocked the request.
    ContentPolicy,
    /// Unclassified.
    Unknown,
}

impl RetryReason {
    /// Every class, order, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::RateLimit,
            Self::UsageLimit,
            Self::Overloaded,
            Self::Authentication,
            Self::Authorization,
            Self::Billing,
            Self::ContextOverflow,
            Self::UnsupportedParameter,
            Self::InvalidRequest,
            Self::NotFound,
            Self::InvalidToolSchema,
            Self::ProviderInternal,
            Self::Network,
            Self::Timeout,
            Self::Cancelled,
            Self::SafetyRefusal,
            Self::ContentPolicy,
            Self::Unknown,
        ]
    }
}

#[cfg(test)]
mod tests {

    // What is compared is what a call would cost a person who waits: one served at less at the ordinary price, and one served
    // faster at what it cost.
    #[test]
    fn a_call_served_at_less_is_compared_at_the_ordinary_price() {
        let of = |price_percent, cost_micros| {
            let usage = super::Usage {
                price_percent,
                cost_micros,
                ..super::Usage::default()
            };
            usage.cost_at_ordinary()
        };
        assert_eq!(of(Some(50), Some(7)), Some(14));
        assert_eq!(of(Some(200), Some(7)), Some(7));
        assert_eq!(of(None, Some(7)), Some(7));
        assert_eq!(of(Some(50), None), None);
        assert_eq!(of(Some(0), Some(7)), Some(7), "nothing is divided by none");
    }

    // An OAUTH binding is an MCP integration's, read from that integration's
    // OAuth session alone, and an OAuth session is an OAUTH binding's source
    // alone; the session names a sign-in a person can make, never a token.
    #[test]
    fn an_oauth_binding_is_an_integrations_read_from_its_own_session_alone() {
        let session = |integration: &str| CredentialSource::OAuthSession {
            integration: integration.into(),
            issuer: Some("https://auth.example.com".into()),
            client_id: None,
            redirect_port: Some(8_765),
            scopes: vec!["repo".into(), "read:org".into()],
        };
        let binding = |kind, target: &str, sources: Vec<CredentialSource>| CredentialBinding {
            id: CredentialBindingId::generate(),
            name: "github-oauth".into(),
            credential_type: kind,
            provider_or_integration: target.into(),
            principal_id: crate::principal::LOCAL_USER,
            storage_ref: sources,
            policy_tags: Vec::new(),
            status: CredentialStatus::Active,
            destinations: Vec::new(),
            reveal: false,
            injection: None,
        };
        let ok = binding(CredentialType::OAuth, "github", vec![session("github")]);
        assert!(ok.validate().is_ok());
        let wire = serde_json::to_value(&ok.storage_ref).unwrap();
        assert_eq!(wire[0]["kind"], "OAUTH_SESSION");
        assert_eq!(wire[0]["integration"], "github");
        assert!(wire[0].get("client_id").is_none(), "{wire}");
        let back: Vec<CredentialSource> = serde_json::from_value(wire).unwrap();
        assert_eq!(back, ok.storage_ref);
        let key = CredentialSource::Environment {
            variable: "GITHUB_TOKEN".into(),
        };
        for refused in [
            // Another integration's session.
            binding(CredentialType::OAuth, "github", vec![session("gitlab")]),
            // A key beside it, or in its place.
            binding(
                CredentialType::OAuth,
                "github",
                vec![session("github"), key.clone()],
            ),
            binding(CredentialType::OAuth, "github", vec![key.clone()]),
            binding(CredentialType::OAuth, "github", Vec::new()),
            // A deployment's binding.
            binding(
                CredentialType::OAuth,
                &deployment_binding_target("sonnet"),
                vec![session(&deployment_binding_target("sonnet"))],
            ),
            // A session read for an API key.
            binding(CredentialType::ApiKey, "github", vec![session("github")]),
            // A session that could name no sign-in.
            binding(
                CredentialType::OAuth,
                "github",
                vec![CredentialSource::OAuthSession {
                    integration: "github".into(),
                    issuer: Some("ftp://auth.example.com".into()),
                    client_id: None,
                    redirect_port: None,
                    scopes: Vec::new(),
                }],
            ),
            binding(
                CredentialType::OAuth,
                "github",
                vec![CredentialSource::OAuthSession {
                    integration: "github".into(),
                    issuer: Some("https://auth.example.com/#x".into()),
                    client_id: None,
                    redirect_port: None,
                    scopes: Vec::new(),
                }],
            ),
            binding(
                CredentialType::OAuth,
                "github",
                vec![CredentialSource::OAuthSession {
                    integration: "github".into(),
                    issuer: None,
                    client_id: Some("client\tid".into()),
                    redirect_port: None,
                    scopes: Vec::new(),
                }],
            ),
            binding(
                CredentialType::OAuth,
                "github",
                vec![CredentialSource::OAuthSession {
                    integration: "github".into(),
                    issuer: None,
                    client_id: None,
                    redirect_port: Some(80),
                    scopes: Vec::new(),
                }],
            ),
            binding(
                CredentialType::OAuth,
                "github",
                vec![CredentialSource::OAuthSession {
                    integration: "github".into(),
                    issuer: None,
                    client_id: None,
                    redirect_port: None,
                    scopes: vec!["a b".into()],
                }],
            ),
            binding(
                CredentialType::OAuth,
                "github",
                vec![CredentialSource::OAuthSession {
                    integration: "github".into(),
                    issuer: None,
                    client_id: None,
                    redirect_port: None,
                    scopes: vec!["repo".into(), "repo".into()],
                }],
            ),
        ] {
            assert!(refused.validate().is_err(), "{:?}", refused.storage_ref);
        }
    }
    use super::*;

    #[test]
    fn reasoning_levels_are_ordered_as_the_baseline_lists_them() {
        assert!(ReasoningIntensity::Off < ReasoningIntensity::Minimal);
        assert!(ReasoningIntensity::Minimal < ReasoningIntensity::Low);
        assert!(ReasoningIntensity::High < ReasoningIntensity::Xhigh);
        assert!(ReasoningIntensity::Xhigh < ReasoningIntensity::Max);
        assert!(
            ReasoningIntensity::ALL
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        );
    }

    #[test]
    fn a_level_is_named_by_its_word_in_either_case_and_by_nothing_else() {
        for level in ReasoningIntensity::ALL {
            assert_eq!(ReasoningIntensity::named(level.word()), Some(level));
            assert_eq!(
                ReasoningIntensity::named(&level.word().to_ascii_uppercase()),
                Some(level)
            );
            // The word is the wire's name, lowered.
            assert_eq!(
                serde_json::to_value(level).unwrap(),
                serde_json::json!(level.word().to_ascii_uppercase())
            );
        }
        assert_eq!(
            ReasoningIntensity::named(" High "),
            Some(ReasoningIntensity::High)
        );
        for nothing in ["", "default", "med", "x-high", "none"] {
            assert_eq!(ReasoningIntensity::named(nothing), None, "{nothing}");
        }
    }

    // A preferred level is met exactly where it is offered, and otherwise by
    // the nearest offered, the lower of two equally near.
    #[test]
    fn a_preferred_level_is_met_exactly_or_by_the_nearest_offered_the_lower_of_two() {
        use ReasoningIntensity::{High, Low, Max, Medium, Minimal, Off, Xhigh};
        let offering = |levels: &[ReasoningIntensity]| ModelConstraints {
            context_limit: 1,
            output_limit: 1,
            supported_modalities: Vec::new(),
            supported_reasoning: levels.to_vec(),
            supports_tools: false,
            supports_structured_output: false,
            image_long_edge: None,
        };
        let plan = offering(&[Off, Low, Medium, High]);
        assert_eq!(plan.nearest_reasoning(Medium), Some(Medium));
        assert_eq!(
            plan.nearest_reasoning(Minimal),
            Some(Off),
            "equally near Off and Low"
        );
        assert_eq!(plan.nearest_reasoning(Max), Some(High));
        assert_eq!(plan.nearest_reasoning(Xhigh), Some(High));
        let gapped = offering(&[Off, Low, High]);
        assert_eq!(
            gapped.nearest_reasoning(Medium),
            Some(Low),
            "the lower of two"
        );
        assert_eq!(offering(&[Off, High]).nearest_reasoning(Medium), Some(High));
        assert_eq!(offering(&[Off]).nearest_reasoning(Max), Some(Off));
        assert_eq!(offering(&[Low, Medium]).nearest_reasoning(Off), Some(Low));
        assert_eq!(offering(&[]).nearest_reasoning(Medium), None);
    }

    fn deployment(workloads: Vec<WorkloadClass>) -> DeploymentDescriptor {
        DeploymentDescriptor {
            id: DeploymentId::generate(),
            name: "d".into(),
            model_id: ModelId::generate(),
            provider: ProviderKind::Anthropic,
            provider_model: "m".into(),
            endpoint: "https://api.example".into(),
            region: None,
            credential_binding_id: None,
            credential_pool_id: None,
            service_tier: None,
            context_override: None,
            slots: None,
            local_network: false,
            pricing: None,
            policy_tags: Vec::new(),
            workloads,
            status: DeploymentStatus::Available,
            config_digest: None,
        }
    }

    // Serving memory is consent to send memory content to a deployment, so only
    // one that names a memory workload serves it.
    #[test]
    fn a_deployment_serves_memory_only_where_it_names_it() {
        let any = deployment(Vec::new());
        assert!(any.serves(WorkloadClass::AgentForeground));
        assert!(any.serves(WorkloadClass::Verification));
        assert!(!any.serves(WorkloadClass::MemoryExtraction));
        assert!(!any.serves(WorkloadClass::MemoryConsolidation));
        let curator = deployment(vec![WorkloadClass::MemoryExtraction]);
        assert!(curator.serves(WorkloadClass::MemoryExtraction));
        assert!(!curator.serves(WorkloadClass::MemoryConsolidation));
        assert!(!curator.serves(WorkloadClass::AgentForeground));
        assert!(!curator.serves(WorkloadClass::AgentSubtask));
        // One set aside for the conversation still serves its workers, and one
        // named for them does not serve it.
        let set_aside = |workloads| DeploymentDescriptor {
            workloads,
            ..any.clone()
        };
        let conversation = set_aside(vec![WorkloadClass::AgentForeground]);
        assert!(conversation.serves(WorkloadClass::AgentSubtask));
        assert!(!conversation.names(WorkloadClass::AgentSubtask));
        assert!(!conversation.serves(WorkloadClass::Verification));
        let workers = set_aside(vec![WorkloadClass::AgentSubtask]);
        assert!(!workers.serves(WorkloadClass::AgentForeground));
    }

    // Where a deployment is reached is derived, never declared.
    #[test]
    fn location_tags_are_the_derived_three() {
        let derived: Vec<PolicyTag> = [
            PolicyTag::Local,
            PolicyTag::Lan,
            PolicyTag::Cloud,
            PolicyTag::NoExternalRetention,
            PolicyTag::TrainingOptout,
            PolicyTag::RegionUs,
            PolicyTag::RegionEu,
        ]
        .into_iter()
        .filter(|t| t.is_location())
        .collect();
        assert_eq!(
            derived,
            [PolicyTag::Local, PolicyTag::Lan, PolicyTag::Cloud]
        );
    }

    // The durable spelling is the vocabulary's; configuration and policy
    // settings name a provider in lowercase.
    #[test]
    fn a_provider_kind_has_its_durable_and_its_configured_name() {
        assert_eq!(
            serde_json::to_value(ProviderKind::OpenaiCompatible).unwrap(),
            serde_json::json!("OPENAI_COMPATIBLE")
        );
        assert_eq!(
            ProviderKind::OpenaiCompatible.config_name(),
            "openai_compatible"
        );
        assert_eq!(ProviderKind::Openai.config_name(), "openai");
        for kind in [
            ProviderKind::Anthropic,
            ProviderKind::Openai,
            ProviderKind::OpenaiCompatible,
            ProviderKind::Scripted,
        ] {
            assert_eq!(
                ProviderKind::from_config_name(kind.config_name()),
                Some(kind)
            );
        }
        assert_eq!(ProviderKind::from_config_name("OPENAI"), None);
    }

    // A model's name may carry a version's dots, and never a path, a space or
    // an upper-case letter.
    #[test]
    fn a_catalog_name_is_lowercase_and_may_carry_dots() {
        for good in ["gpt-4.1", "claude-sonnet-4-5", "qwen2.5_coder", "7b"] {
            assert!(valid_catalog_name(good), "{good}");
        }
        for bad in [
            "",
            "-a",
            ".a",
            "Model",
            "a b",
            "a/b",
            "a:b",
            &"a".repeat(65),
        ] {
            assert!(!valid_catalog_name(bad), "{bad}");
        }
    }

    // A deployment's binding is recorded in a form no integration's name takes,
    // so the two can never be confused.
    #[test]
    fn a_deployments_binding_target_is_never_an_integrations_name() {
        let target = deployment_binding_target("local");
        assert_eq!(target, "deployment:local");
        assert!(!crate::extension::valid_skill_name(&target));
    }

    // Every usage written before cost had a source still reads.
    #[test]
    fn a_usage_without_a_cost_source_reads_as_none() {
        let old = serde_json::json!({
            "input_tokens": 1, "output_tokens": 2, "reasoning_tokens": null,
            "cached_input_tokens": null, "cache_write_tokens": null,
            "cost_micros": null, "provider_reported": true
        });
        let usage: Usage = serde_json::from_value(old).unwrap();
        assert_eq!(usage.cost_source, None);
    }

    #[test]
    fn capability_claims_strengthen_toward_verified() {
        assert!(CapabilityClaimSource::Declared < CapabilityClaimSource::Discovered);
        assert!(CapabilityClaimSource::Discovered < CapabilityClaimSource::Verified);
    }

    #[test]
    fn provider_state_is_bound_to_one_route() {
        // A continuation handle from another route is meaningless, so the type
        // carries the route rather than floating free on the session.
        let route = RouteDecisionId::generate();
        let state = ProviderStateRef {
            route_decision_id: route,
            handle: "resp_123".into(),
        };
        assert_eq!(state.route_decision_id, route);
    }

    #[test]
    fn requirements_name_no_model() {
        let requirements = InferenceRequirements {
            min_context_tokens: Some(128_000),
            requires_tools: true,
            ..Default::default()
        };
        let json = serde_json::to_string(&requirements).unwrap();
        assert!(!json.contains("model_id"));
    }

    #[test]
    fn usage_distinguishes_reported_from_estimated() {
        let estimated = Usage {
            input_tokens: 10,
            provider_reported: false,
            ..Default::default()
        };
        let reported = Usage {
            input_tokens: 10,
            provider_reported: true,
            ..Default::default()
        };
        assert_ne!(estimated, reported);
        assert_eq!(estimated.reasoning_tokens, None, "absent is not zero");
    }

    fn process_binding(injection: Option<CredentialInjection>) -> CredentialBinding {
        CredentialBinding {
            id: crate::ids::CredentialBindingId::generate(),
            name: "gh-token".into(),
            credential_type: CredentialType::ApiKey,
            provider_or_integration: "process:gh-token".into(),
            principal_id: crate::principal::LOCAL_USER,
            storage_ref: Vec::new(),
            policy_tags: Vec::new(),
            status: CredentialStatus::Active,
            destinations: vec!["api.github.com:443".parse().unwrap()],
            reveal: false,
            injection,
        }
    }

    // A binding with destinations declares the form its credential takes in a
    // request, and only it does.
    #[test]
    fn a_stand_ins_binding_declares_its_credentials_form_and_no_other_binding_does() {
        assert!(
            process_binding(Some(CredentialInjection::Bearer))
                .validate()
                .is_ok()
        );
        assert!(
            process_binding(None).validate().is_err(),
            "a form is required"
        );
        let revealed = CredentialBinding {
            destinations: Vec::new(),
            reveal: true,
            ..process_binding(Some(CredentialInjection::Bearer))
        };
        assert!(revealed.validate().is_err(), "a revealed value has no form");
        let integration = CredentialBinding {
            provider_or_integration: "github".into(),
            destinations: Vec::new(),
            ..process_binding(Some(CredentialInjection::Bearer))
        };
        assert!(integration.validate().is_err());
        let json = serde_json::to_value(process_binding(Some(CredentialInjection::Basic {
            username: "ci".into(),
        })))
        .unwrap();
        assert_eq!(
            json["injection"],
            serde_json::json!({"kind": "BASIC", "username": "ci"})
        );
        let json = serde_json::to_value(process_binding(Some(CredentialInjection::Header {
            name: "X-Api-Key".into(),
        })))
        .unwrap();
        assert_eq!(
            json["injection"],
            serde_json::json!({"kind": "HEADER", "name": "X-Api-Key"})
        );
        assert_eq!(
            serde_json::to_value(CredentialInjection::Bearer).unwrap(),
            serde_json::json!({"kind": "BEARER"})
        );
        // Left out when absent, so a binding recorded before this field
        // existed reads back.
        let mut plain = process_binding(None);
        plain.destinations.clear();
        plain.reveal = true;
        assert!(!serde_json::to_string(&plain).unwrap().contains("injection"));
    }

    // A user and a header the gateway could not write as they say are refused,
    // as are headers that frame, route or belong to a hop.
    #[test]
    fn a_form_that_could_not_be_written_as_it_says_is_refused() {
        let basic = |username: &str| CredentialInjection::Basic {
            username: username.into(),
        };
        let header = |name: &str| CredentialInjection::Header { name: name.into() };
        assert!(basic("ci-bot").validate().is_ok());
        assert!(header("X-Api-Key").validate().is_ok());
        assert!(header("Authorization").validate().is_ok());
        for bad in [
            basic(""),
            basic("a:b"),
            basic("a\nb"),
            basic(&"u".repeat(129)),
            header(""),
            header("X Api"),
            header("X:Api"),
            header("Host"),
            header("content-length"),
            header("Transfer-Encoding"),
            header("Proxy-Authorization"),
            header("Proxy-Anything"),
            header("Connection"),
            header("Upgrade"),
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        assert_eq!(header("X-Api-Key").header(), "x-api-key");
        assert_eq!(CredentialInjection::Bearer.header(), "authorization");
    }

    // A protected file is a keyring entry's next source, before at most one
    // environment variable, and never a subscription's, an OAuth binding's or a
    // cloud identity's; it names no path and no material.
    #[test]
    fn a_protected_file_is_a_keyring_entrys_next_source_alone() {
        let keyring = || CredentialSource::Keyring {
            service: "oath".into(),
            account: "anthropic".into(),
        };
        let variable = || CredentialSource::Environment {
            variable: "ANTHROPIC_API_KEY".into(),
        };
        let binding = |kind, sources: Vec<CredentialSource>| CredentialBinding {
            id: CredentialBindingId::generate(),
            name: "anthropic".into(),
            credential_type: kind,
            provider_or_integration: deployment_binding_target("anthropic"),
            principal_id: crate::principal::LOCAL_USER,
            storage_ref: sources,
            policy_tags: Vec::new(),
            status: CredentialStatus::Active,
            destinations: Vec::new(),
            reveal: false,
            injection: None,
        };
        let file = CredentialSource::ProtectedFile;
        assert_eq!(
            serde_json::to_value(&file).unwrap(),
            serde_json::json!({"kind": "PROTECTED_FILE"}),
            "named by the binding, so it carries nothing"
        );
        let back: CredentialSource =
            serde_json::from_value(serde_json::json!({"kind": "PROTECTED_FILE"})).unwrap();
        assert_eq!(back, file);
        assert!(
            binding(CredentialType::CloudIdentity, vec![keyring(), file.clone()])
                .validate()
                .is_err()
        );
        for kind in [CredentialType::ApiKey, CredentialType::None] {
            assert!(
                binding(kind, vec![keyring(), file.clone()])
                    .validate()
                    .is_ok()
            );
            assert!(
                binding(kind, vec![keyring(), file.clone(), variable()])
                    .validate()
                    .is_ok()
            );
        }
        for sources in [
            vec![file.clone()],
            vec![file.clone(), keyring()],
            vec![variable(), file.clone()],
            vec![keyring(), variable(), file.clone()],
            vec![keyring(), file.clone(), file.clone()],
            vec![keyring(), file.clone(), keyring()],
            vec![keyring(), file.clone(), variable(), variable()],
        ] {
            assert!(
                binding(CredentialType::ApiKey, sources.clone())
                    .validate()
                    .is_err(),
                "{sources:?}"
            );
        }
        assert!(
            binding(
                CredentialType::Subscription,
                vec![
                    CredentialSource::Account {
                        account: "me".into()
                    },
                    file.clone()
                ]
            )
            .validate()
            .is_err()
        );
        assert!(
            binding(CredentialType::Subscription, vec![keyring(), file.clone()])
                .validate()
                .is_err()
        );
        let mut oauth = binding(CredentialType::OAuth, vec![keyring(), file]);
        oauth.provider_or_integration = "github".into();
        assert!(oauth.validate().is_err());
        // A binding naming no protected file is judged as before.
        assert!(
            binding(CredentialType::ApiKey, vec![keyring(), variable()])
                .validate()
                .is_ok()
        );
    }

    fn federation() -> CredentialSource {
        CredentialSource::AnthropicFederation {
            organization: "01234567-89ab-cdef-0123-456789abcdef".into(),
            rule: "fdrl_01AbC".into(),
            service_account: Some("svac_01AbC".into()),
            workspace: Some("wrkspc_01AbC".into()),
            identity: IdentityTokenSource::File {
                path: "/var/run/secrets/anthropic.com/token".into(),
            },
        }
    }

    fn token_command(command: &[&str], kept: &[&str]) -> TokenCommand {
        TokenCommand {
            command: command.iter().map(|&a| a.to_owned()).collect(),
            environment_kept: kept.iter().map(|&v| v.to_owned()).collect(),
        }
    }

    // A cloud identity is a deployment's, read from one source of its own, a
    // federation or an access command, and either is a cloud identity's source
    // alone: nothing else is handed what it gives.
    #[test]
    fn a_cloud_identity_is_a_deployments_read_from_its_one_source_alone() {
        let binding = |kind, target: &str, sources: Vec<CredentialSource>| CredentialBinding {
            id: CredentialBindingId::generate(),
            name: "anthropic".into(),
            credential_type: kind,
            provider_or_integration: target.into(),
            principal_id: crate::principal::LOCAL_USER,
            storage_ref: sources,
            policy_tags: Vec::new(),
            status: CredentialStatus::Active,
            destinations: Vec::new(),
            reveal: false,
            injection: None,
        };
        let deployment = deployment_binding_target("sonnet");
        let access = || {
            CredentialSource::AccessCommand(token_command(
                &["ant", "auth", "print-credentials", "--access-token"],
                &[],
            ))
        };
        let variable = || CredentialSource::Environment {
            variable: "ANTHROPIC_API_KEY".into(),
        };
        for source in [federation(), access()] {
            let held = binding(
                CredentialType::CloudIdentity,
                &deployment,
                vec![source.clone()],
            );
            assert!(held.validate().is_ok(), "{source:?}");
            let wire = serde_json::to_value(&held).unwrap();
            let back: CredentialBinding = serde_json::from_value(wire).unwrap();
            assert_eq!(back, held);
            for (kind, target, sources) in [
                (
                    CredentialType::CloudIdentity,
                    "github",
                    vec![source.clone()],
                ),
                (
                    CredentialType::CloudIdentity,
                    "process:x",
                    vec![source.clone()],
                ),
                (
                    CredentialType::CloudIdentity,
                    deployment.as_str(),
                    vec![source.clone(), variable()],
                ),
                (
                    CredentialType::ApiKey,
                    deployment.as_str(),
                    vec![source.clone()],
                ),
                (
                    CredentialType::ApiKey,
                    deployment.as_str(),
                    vec![variable(), source.clone()],
                ),
                (
                    CredentialType::Subscription,
                    deployment.as_str(),
                    vec![source.clone()],
                ),
            ] {
                assert!(
                    binding(kind, target, sources.clone()).validate().is_err(),
                    "{kind:?} {target} {sources:?}"
                );
            }
        }
        for sources in [vec![], vec![variable()]] {
            assert!(
                binding(CredentialType::CloudIdentity, &deployment, sources)
                    .validate()
                    .is_err()
            );
        }
        assert_eq!(
            serde_json::to_value(access()).unwrap(),
            serde_json::json!({
                "kind": "ACCESS_COMMAND",
                "command": ["ant", "auth", "print-credentials", "--access-token"],
            })
        );
        assert_eq!(
            serde_json::to_value(federation()).unwrap()["identity"],
            serde_json::json!({
                "kind": "FILE",
                "path": "/var/run/secrets/anthropic.com/token",
            })
        );
    }

    // Each identifier of a federation is of the form Anthropic issues it in,
    // so one written in another's place is refused by name: the token endpoint
    // would refuse it with an answer that says nothing.
    #[test]
    fn a_federations_identifiers_are_each_of_their_own_form() {
        type Change = fn(&mut CredentialSource);
        let wrong: [(&str, Change); 7] = [
            ("organization", |s| {
                if let CredentialSource::AnthropicFederation { organization, .. } = s {
                    *organization = "acme".into();
                }
            }),
            ("rule", |s| {
                if let CredentialSource::AnthropicFederation { rule, .. } = s {
                    *rule = "svac_01AbC".into();
                }
            }),
            ("rule", |s| {
                if let CredentialSource::AnthropicFederation { rule, .. } = s {
                    *rule = "fdrl_".into();
                }
            }),
            ("service_account", |s| {
                if let CredentialSource::AnthropicFederation {
                    service_account, ..
                } = s
                {
                    *service_account = Some("fdrl_01AbC".into());
                }
            }),
            ("workspace", |s| {
                if let CredentialSource::AnthropicFederation { workspace, .. } = s {
                    *workspace = Some("default".into());
                }
            }),
            ("identity.path", |s| {
                if let CredentialSource::AnthropicFederation { identity, .. } = s {
                    *identity = IdentityTokenSource::File {
                        path: "token".into(),
                    };
                }
            }),
            ("command", |s| {
                if let CredentialSource::AnthropicFederation { identity, .. } = s {
                    *identity = IdentityTokenSource::Command(TokenCommand {
                        command: Vec::new(),
                        environment_kept: Vec::new(),
                    });
                }
            }),
        ];
        assert!(federation().validate().is_ok());
        for (field, change) in wrong {
            let mut source = federation();
            change(&mut source);
            let error = source.validate().unwrap_err().to_string();
            assert!(
                error.contains(&format!("storage_ref.{field}")),
                "{field}: {error}"
            );
        }
        // The two a rule may do without.
        let mut bare = federation();
        if let CredentialSource::AnthropicFederation {
            service_account,
            workspace,
            ..
        } = &mut bare
        {
            *service_account = None;
            *workspace = None;
        }
        assert!(bare.validate().is_ok());
        let wire = serde_json::to_value(&bare).unwrap();
        assert!(wire.get("workspace").is_none(), "{wire}");
    }

    // A token command is a program and its arguments, run as written: one
    // that could not be run so is refused, as is one an argument of which is a
    // credential, and the commands the providers document are not.
    #[test]
    fn a_token_command_is_an_argument_list_that_holds_no_credential() {
        for documented in [
            &["ant", "auth", "print-credentials", "--access-token"][..],
            &[
                "aws",
                "sts",
                "get-web-identity-token",
                "--region",
                "us-east-1",
                "--audience",
                "https://api.anthropic.com",
                "--signing-algorithm",
                "RS256",
                "--duration-seconds",
                "900",
                "--query",
                "WebIdentityToken",
                "--output",
                "text",
            ],
            &[
                "gcloud",
                "auth",
                "print-identity-token",
                "--impersonate-service-account=ci@project-123456.iam.gserviceaccount.com",
                "--audiences=https://api.anthropic.com",
                "--include-email",
            ],
            &[
                "az",
                "account",
                "get-access-token",
                "--resource",
                "api://01234567-89ab-cdef-0123-456789abcdef",
                "--query",
                "accessToken",
                "--output",
                "tsv",
            ],
            &["/home/p/bin/anthropic-identity"],
        ] {
            assert!(
                token_command(documented, &["AWS_PROFILE", "AWS_REGION"])
                    .validate()
                    .is_ok(),
                "{documented:?}"
            );
        }
        let long = "a".repeat(MAX_TOKEN_COMMAND_ARGUMENT_BYTES + 1);
        let key = format!("sk-ant-{}", "a1b2c3d4e5f6".repeat(4));
        for refused in [
            &[][..],
            &[""],
            &["bin/token"],
            &["./token"],
            &["token", "two\nlines"],
            &["token", long.as_str()],
            &["token", key.as_str()],
            &["a"; MAX_TOKEN_COMMAND_ARGUMENTS + 1],
        ] {
            let error = token_command(refused, &[]).validate().unwrap_err();
            assert!(!error.to_string().contains(&key), "{error}");
        }
        for kept in [
            &["AWS PROFILE"][..],
            &[""],
            &["1X"],
            &["A=b"],
            &["AWS_PROFILE", "AWS_PROFILE"],
            &["PATH"],
        ] {
            assert!(
                token_command(&["aws"], kept).validate().is_err(),
                "{kept:?}"
            );
        }
        let many: Vec<String> = (0..=MAX_TOKEN_COMMAND_VARIABLES)
            .map(|n| format!("V{n}"))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(token_command(&["aws"], &many).validate().is_err());
    }

    // A model or an endpoint that does not exist is a class of its own, spelled
    // `NOT_FOUND`.
    #[test]
    fn a_missing_model_is_a_class_of_its_own() {
        assert_eq!(
            serde_json::to_value(RetryReason::NotFound).unwrap(),
            "NOT_FOUND"
        );
        assert_ne!(RetryReason::NotFound, RetryReason::InvalidRequest);
        assert_ne!(RetryReason::NotFound, RetryReason::Authorization);
    }

    // What a call was admitted is its input and its allowed output, each token
    // at the dearest its class can be, a part of a micro-unit charged whole;
    // without prices, tokens alone.
    #[test]
    fn a_calls_admitted_spend_prices_every_token_at_its_dearest() {
        let pricing = super::Pricing {
            effective_from: crate::time::Timestamp::UNIX_EPOCH,
            input_micros_per_mtok: 3_000_000,
            output_micros_per_mtok: 15_000_000,
            cached_input_micros_per_mtok: Some(300_000),
            cache_write_micros_per_mtok: Some(3_750_000),
            lasting_cache_write_micros_per_mtok: None,
            reasoning_micros_per_mtok: None,
            sound_minute_micros: None,
            long: None,
            search_thousand_micros: None,
        };
        let admitted = super::AdmittedSpend::at(1_000, 101, Some(&pricing));
        // 1,000 at the cache-write price, 3.75, and 101 at 15: 3,750 + 1,515.
        assert_eq!(admitted.cost_micros, Some(5_265));
        assert_eq!(
            (admitted.input_tokens, admitted.output_tokens),
            (1_000, 101)
        );
        assert_eq!(
            super::AdmittedSpend::at(1, 0, Some(&pricing)).cost_micros,
            Some(4),
            "3.75 micro-units charged as 4"
        );
        assert_eq!(super::AdmittedSpend::at(1_000, 101, None).cost_micros, None);
    }

    // A call billed at most what it was admitted is charged that, each of its
    // input, output and cost the larger of the bound and what it reported, so a
    // partial usage never adds to the bound; a call billed as reported, never
    // sent, or recorded before billing was, is charged its usage alone.
    #[test]
    fn a_call_billed_at_most_its_admission_is_charged_the_larger_of_that_and_its_usage() {
        use super::{AdmittedSpend, Billing, Usage, charged};
        let admitted = AdmittedSpend {
            input_tokens: 1_000,
            output_tokens: 500,
            cost_micros: Some(9_000),
            searches: None,
        };
        let partial = Usage {
            input_tokens: 200,
            output_tokens: 40,
            cached_input_tokens: Some(1_100),
            cost_micros: Some(700),
            provider_reported: true,
            ..Usage::default()
        };
        let lost = charged(&partial, Some(Billing::AtMost), Some(&admitted));
        assert_eq!(
            lost.sent_input_tokens(),
            1_300,
            "more was sent than estimated"
        );
        assert_eq!(lost.output_tokens, 500);
        assert_eq!(lost.cost_micros, Some(9_000));
        let nothing = charged(&Usage::default(), Some(Billing::AtMost), Some(&admitted));
        assert_eq!(
            (
                nothing.sent_input_tokens(),
                nothing.output_tokens,
                nothing.cost_micros
            ),
            (1_000, 500, Some(9_000))
        );
        for billing in [Some(Billing::Reported), Some(Billing::NotSent), None] {
            assert_eq!(
                charged(&partial, billing, Some(&admitted)),
                partial,
                "{billing:?}"
            );
        }
        assert_eq!(
            charged(&partial, Some(Billing::AtMost), None),
            partial,
            "nothing says what it was admitted"
        );
        let unpriced = AdmittedSpend {
            cost_micros: None,
            ..admitted
        };
        assert_eq!(
            charged(&Usage::default(), Some(Billing::AtMost), Some(&unpriced)).cost_micros,
            None
        );
    }

    // Counts of the reasoning an invocation carried hold at least one item and
    // no more withheld than were sent, whether made or read; a provider saying
    // it set aside more than it was sent is taken to have set aside them all.
    #[test]
    fn carried_counts_hold_an_item_and_withhold_no_more_than_they_carry() {
        assert_eq!(ReasoningCarriedCounts::new(0, 0), None);
        let counts = ReasoningCarriedCounts::new(3, 1).unwrap();
        assert_eq!(
            (counts.items(), counts.withheld(), counts.kept()),
            (3, 1, 2)
        );
        let over = ReasoningCarriedCounts::new(2, 5).unwrap();
        assert_eq!((over.withheld(), over.kept()), (2, 0));

        assert_eq!(
            serde_json::to_value(counts).unwrap(),
            serde_json::json!({ "items": 3, "withheld": 1 })
        );
        let read: ReasoningCarriedCounts =
            serde_json::from_value(serde_json::json!({ "items": 3, "withheld": 1 })).unwrap();
        assert_eq!(read, counts);
        for refused in [
            serde_json::json!({ "items": 0, "withheld": 0 }),
            serde_json::json!({ "items": 2, "withheld": 3 }),
            serde_json::json!({ "items": 2 }),
        ] {
            assert!(
                serde_json::from_value::<ReasoningCarriedCounts>(refused.clone()).is_err(),
                "{refused} is refused"
            );
        }
    }
}
