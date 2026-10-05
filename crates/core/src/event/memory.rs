//! Memory's events, and a session's end.
//!
//! The words of a memory or a proposal (its content, entities, tags and
//! rationale) enter these events only as a body artifact, never inline, so
//! forgetting a memory purges that artifact and rewrites nothing in the ledger.
//! What a curation or a recall records names memories and scores, never their
//! words.

use serde::{Deserialize, Serialize};

use crate::authority::EvidenceAuthority;
use crate::ids::{
    ArtifactId, EmbeddingSpaceId, EventId, MemoryCurationId, MemoryId, MemoryProposalId,
    MemoryScopeQuestionId, SessionId,
};
use crate::memory::{
    CurationAction, CuratorKind, Currency, EmbeddingSource, EmbeddingSpace, MemoryCreator,
    MemoryEvidence, MemoryRelationKind, MemoryScope, MemoryType, ProposalStatus, Proposer,
    RetentionTier, ScopeAnswer, UnitInterval, Veracity,
};
use crate::time::Timestamp;

/// A proposal recorded. On its session's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryProposalCreated {
    /// The proposal.
    pub proposal_id: MemoryProposalId,
    /// Who proposed.
    pub proposed_by: Proposer,
    /// The kind of knowledge proposed.
    pub proposed_type: MemoryType,
    /// The authority of the proposer's step.
    pub authority: EvidenceAuthority,
    /// Its content, entities and rationale, stored.
    pub body_artifact_id: ArtifactId,
    /// The events it was proposed from.
    pub source_events: Vec<EventId>,
    /// Where it would apply; absent while the person is asked.
    pub proposed_scope: Option<MemoryScope>,
}

/// A candidate refused before it was persisted: too large, malformed, or
/// holding credential material. Carries none of its content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryProposalRefused {
    /// Who proposed it.
    pub proposed_by: Proposer,
    /// Why, in words that quote nothing of it.
    pub reason: String,
}

/// A curation recorded and the proposal's status set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryCurated {
    /// The curation.
    pub curation_id: MemoryCurationId,
    /// The proposal decided.
    pub proposal_id: MemoryProposalId,
    /// What was done.
    pub action: CurationAction,
    /// Who did it.
    pub curator: CuratorKind,
    /// Its version.
    pub curator_version: String,
    /// The memory it produced, merged into, or superseded with.
    pub memory_id: Option<MemoryId>,
    /// The proposal's status afterwards.
    pub proposal_status: ProposalStatus,
    /// Why, naming memories and evidence and never quoting content.
    pub reason: String,
}

/// A memory established, with its evidence. On the memory's stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryCreated {
    /// The memory.
    pub memory_id: MemoryId,
    /// What kind of knowledge it is.
    #[serde(rename = "type")]
    pub r#type: MemoryType,
    /// The authority of the step that established it.
    pub authority: EvidenceAuthority,
    /// Whether its claim holds.
    pub veracity: Veracity,
    /// Whether it applies now.
    pub currency: Currency,
    /// How long it is kept.
    pub retention_tier: RetentionTier,
    /// Expected usefulness.
    pub importance: UnitInterval,
    /// Computed from evidence.
    pub confidence: UnitInterval,
    /// How strongly it competes for attention.
    pub retrieval_priority: UnitInterval,
    /// Where it applies.
    pub scope: MemoryScope,
    /// What established it.
    pub created_by: MemoryCreator,
    /// The curator's version, when one decided it.
    pub curator_version: Option<String>,
    /// When it began to apply.
    pub valid_from: Option<Timestamp>,
    /// When it stopped applying.
    pub valid_until: Option<Timestamp>,
    /// Its content, entities and tags, stored.
    pub body_artifact_id: ArtifactId,
    /// Its evidence.
    pub evidence: Vec<MemoryEvidence>,
    /// The embedding space its content was sent to, if any.
    pub embedding_space_id: Option<EmbeddingSpaceId>,
}

/// Evidence merged into an existing memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryEvidenceAdded {
    /// The memory.
    pub memory_id: MemoryId,
    /// What was added.
    pub evidence: Vec<MemoryEvidence>,
    /// Its confidence afterwards.
    pub confidence: UnitInterval,
}

/// A relation between two memories recorded. The relation's `source_event_id`
/// is this event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryRelationAdded {
    /// The memory it is from.
    pub source_memory_id: MemoryId,
    /// What it is.
    pub relation: MemoryRelationKind,
    /// The memory it is to.
    pub target_memory_id: MemoryId,
}

/// A memory's veracity set `VERIFIED`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryVerified {
    /// The memory.
    pub memory_id: MemoryId,
}

/// A memory's veracity set `RETRACTED`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryRetracted {
    /// The memory.
    pub memory_id: MemoryId,
}

/// A memory's currency set `SUPERSEDED`, its validity ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemorySuperseded {
    /// The memory superseded.
    pub memory_id: MemoryId,
    /// The memory that supersedes it.
    pub superseded_by: MemoryId,
    /// When it stopped applying.
    pub valid_until: Timestamp,
}

/// A memory's currency set `EXPIRED`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryExpired {
    /// The memory.
    pub memory_id: MemoryId,
}

/// A memory's retention tier or importance changed, a pin included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryRetentionChanged {
    /// The memory.
    pub memory_id: MemoryId,
    /// Its tier afterwards.
    pub retention_tier: RetentionTier,
    /// Its importance afterwards.
    pub importance: UnitInterval,
}

/// Content purged at the person's request, identity kept. Names the memory
/// forgotten, if one was, and every proposal whose words went with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryForgotten {
    /// The memory forgotten.
    pub memory_id: Option<MemoryId>,
    /// The proposals forgotten.
    pub proposal_ids: Vec<MemoryProposalId>,
}

/// The person asked where a memory applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryScopeQuestionRaised {
    /// The question.
    pub question_id: MemoryScopeQuestionId,
    /// The proposal waiting on it.
    pub proposal_id: MemoryProposalId,
    /// The session it was asked in.
    pub session_id: SessionId,
}

/// The person answered a scope question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryScopeQuestionAnswered {
    /// The question.
    pub question_id: MemoryScopeQuestionId,
    /// The answer.
    pub answer: ScopeAnswer,
}

/// A scope question ended unanswered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryScopeQuestionWithdrawn {
    /// The question.
    pub question_id: MemoryScopeQuestionId,
}

/// A consolidation began, over an event range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryConsolidationStarted {
    /// The session consolidated.
    pub session_id: SessionId,
    /// The first event of the range.
    pub first_event_id: EventId,
    /// The last.
    pub last_event_id: EventId,
}

/// A consolidation ended, with what it did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryConsolidationCompleted {
    /// The session consolidated.
    pub session_id: SessionId,
    /// The last event of the range covered.
    pub last_event_id: EventId,
    /// The episode it created, if it created one.
    pub episode_id: Option<MemoryId>,
    /// Shadow proposals it decided.
    pub proposals_decided: u32,
    /// Duplicates it merged.
    pub duplicates_merged: u32,
    /// Memories it expired.
    pub memories_expired: u32,
}

/// Which three recall paths a recall took.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RecallPath {
    /// The small, always-present working set.
    Ambient,
    /// Turn-level grounding before a model call.
    Proactive,
    /// An agent's own search.
    Explicit,
}

/// Which retrieval channels this build runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RecallChannel {
    /// Exact identifiers.
    Exact,
    /// Full-text search.
    Lexical,
    /// Embedding similarity.
    Semantic,
}

/// A recall's plan, candidates, score components and selection, and what
/// failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryRecalled {
    /// Which path.
    pub path: RecallPath,
    /// The memories selected, in rank order.
    pub selected: Vec<MemoryId>,
    /// The shadow proposals selected, in rank order.
    pub shadow_selected: Vec<MemoryProposalId>,
    /// The channels that ran.
    pub channels: Vec<RecallChannel>,
    /// The channels that failed.
    pub failed_channels: Vec<RecallChannel>,
    /// The plan and every candidate with its score components, stored.
    pub candidates_artifact_id: Option<ArtifactId>,
    /// The space the query was embedded in, if it was.
    pub embedding_space_id: Option<EmbeddingSpaceId>,
    /// Why the recall failed, when it did.
    pub failure: Option<String>,
}

/// An embedding space began. On the system stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct EmbeddingSpaceCreated {
    /// The space.
    pub space_id: EmbeddingSpaceId,
    /// Where its vectors come from.
    pub source: EmbeddingSource,
    /// The model.
    pub model: String,
    /// The deployment.
    pub deployment: String,
    /// The vectors' dimension.
    pub dimensions: u32,
}

impl From<&EmbeddingSpace> for EmbeddingSpaceCreated {
    fn from(space: &EmbeddingSpace) -> Self {
        Self {
            space_id: space.id,
            source: space.source,
            model: space.model.clone(),
            deployment: space.deployment.clone(),
            dimensions: space.dimensions,
        }
    }
}

/// A derived vector index rebuilt. On the system stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryIndexRebuilt {
    /// The space rebuilt.
    pub space_id: EmbeddingSpaceId,
    /// How many vectors it now holds.
    pub vectors: u64,
}

/// A session ended `COMPLETED` by a person's act.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionClosed {
    /// The session.
    pub session_id: SessionId,
}
