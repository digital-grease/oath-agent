//! Native memory: what the system has learned, and how it came.
//!
//! Memory is structured, not a vector store. A [`Memory`] is a derived claim
//! backed by evidence ([`MemoryEvidence`]), related to other memories
//! ([`MemoryRelation`]), scoped to where it applies ([`MemoryScope`]), and
//! established only through a [`MemoryProposal`] that a curator decided
//! ([`MemoryCuration`]): the agent proposes, and evidence and curation
//! establish.

use serde::{Deserialize, Serialize};

use crate::authority::EvidenceAuthority;
use crate::error::DomainError;
use crate::ids::{
    AgentId, ArtifactId, EmbeddingSpaceId, EventId, MemoryCurationId, MemoryId, MemoryProposalId,
    MemoryScopeQuestionId, PrincipalId, SessionId, TaskId, WorkingMemoryItemId, WorkspaceId,
};
use crate::time::Timestamp;

/// The most a memory's content may hold, in bytes.
///
/// **Provisional**: a memory is a claim, not a document. Content past this is
/// refused at proposal, and the proposer told why.
pub const MAX_CONTENT_BYTES: usize = 4 * 1024;

/// A number from 0 to 1: a memory's importance, confidence or retrieval
/// priority.
///
/// Never NaN and never outside the interval, which is what makes equality and
/// hashing on it sound.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(try_from = "f64", into = "f64")]
pub struct UnitInterval(f64);

impl UnitInterval {
    /// Zero.
    pub const ZERO: Self = Self(0.0);
    /// One.
    pub const ONE: Self = Self(1.0);

    /// `value`, if it is a number from 0 to 1.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] for NaN or a value outside `[0, 1]`.
    pub fn new(value: f64) -> Result<Self, DomainError> {
        if (0.0..=1.0).contains(&value) {
            Ok(Self(value))
        } else {
            Err(DomainError::Malformed {
                field: "UnitInterval",
                reason: "a number from 0 to 1",
            })
        }
    }

    /// `value`, clamped into the interval; NaN becomes 0.
    #[must_use]
    pub fn clamped(value: f64) -> Self {
        if value.is_nan() {
            Self::ZERO
        } else {
            Self(value.clamp(0.0, 1.0))
        }
    }

    /// The number.
    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }
}

impl Eq for UnitInterval {}

impl std::hash::Hash for UnitInterval {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.to_bits().hash(state);
    }
}

impl TryFrom<f64> for UnitInterval {
    type Error = DomainError;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<UnitInterval> for f64 {
    fn from(value: UnitInterval) -> Self {
        value.0
    }
}

/// What kind of knowledge a memory is. Closed in this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MemoryType {
    /// Durable knowledge about the world or the work.
    Fact,
    /// A choice that was made.
    Decision,
    /// Something that must or must not be done.
    Constraint,
    /// What someone wants.
    Preference,
    /// Something observed, as observed.
    Observation,
    /// A claim not yet established.
    Hypothesis,
    /// An approach that failed, and how.
    KnownFailure,
    /// How to do a recurring piece of work.
    Procedure,
    /// A stretch of past work.
    Episode,
    /// Something still to be found out.
    OpenQuestion,
}

/// Whether a memory's claim holds. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Veracity {
    /// Kept as useful, not established.
    Unverified,
    /// Evidence meets the verification threshold.
    Verified,
    /// Evidence established it was wrong.
    Retracted,
}

/// Whether a memory applies now. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Currency {
    /// Currently applicable.
    Active,
    /// Replaced by a newer memory; history.
    Superseded,
    /// Its validity ended.
    Expired,
}

/// How long a memory is kept. Closed in this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RetentionTier {
    /// Kept, and always in view: the person pinned it.
    Pinned,
    /// Kept indefinitely.
    Durable,
    /// Kept while useful.
    Normal,
    /// For the work in hand.
    Working,
    /// For moments.
    Ephemeral,
}

/// Who may see a memory. Conceptual; this build creates only
/// [`MemoryVisibility::SharedCanonical`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MemoryVisibility {
    /// Shared, canonical knowledge.
    SharedCanonical,
    /// Visible within one task tree.
    TaskTree,
    /// One agent's own.
    AgentPrivate,
}

/// What established a memory. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MemoryCreator {
    /// The person, by their own act.
    Person,
    /// The deterministic rules.
    Rules,
    /// A model curator.
    ModelCurator,
    /// Consolidation.
    Consolidation,
}

/// The kinds a scope binding may have. Closed in this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScopeKind {
    /// Everywhere.
    Global,
    /// One person.
    User,
    /// One workspace root.
    Project,
    /// One task.
    Task,
    /// One session.
    Session,
}

/// One dimension of where a memory applies.
///
/// Typed by kind: a `USER` binding names a principal, a `PROJECT` binding a
/// workspace root, and so on, so a binding cannot name the wrong kind of thing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(tag = "kind", content = "id", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScopeBinding {
    /// Everywhere; carries no identity.
    Global,
    /// One person.
    User(PrincipalId),
    /// One workspace root.
    Project(WorkspaceId),
    /// One task.
    Task(TaskId),
    /// One session.
    Session(SessionId),
}

impl ScopeBinding {
    /// Its kind.
    #[must_use]
    pub const fn kind(&self) -> ScopeKind {
        match self {
            Self::Global => ScopeKind::Global,
            Self::User(_) => ScopeKind::User,
            Self::Project(_) => ScopeKind::Project,
            Self::Task(_) => ScopeKind::Task,
            Self::Session(_) => ScopeKind::Session,
        }
    }

    /// Its identity, as text, or `None` for `GLOBAL`.
    #[must_use]
    pub fn id(&self) -> Option<String> {
        match self {
            Self::Global => None,
            Self::User(id) => Some(id.to_string()),
            Self::Project(id) => Some(id.to_string()),
            Self::Task(id) => Some(id.to_string()),
            Self::Session(id) => Some(id.to_string()),
        }
    }

    /// The binding of `kind` naming `id`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] for an identity of the wrong kind,
    /// or one given or missing against the kind.
    pub fn from_parts(kind: ScopeKind, id: Option<&str>) -> Result<Self, DomainError> {
        let malformed = || DomainError::Malformed {
            field: "ScopeBinding.id",
            reason: "an identity of the binding's kind, and none for GLOBAL",
        };
        Ok(match (kind, id) {
            (ScopeKind::Global, None) => Self::Global,
            (ScopeKind::User, Some(id)) => Self::User(id.parse().map_err(|_| malformed())?),
            (ScopeKind::Project, Some(id)) => Self::Project(id.parse().map_err(|_| malformed())?),
            (ScopeKind::Task, Some(id)) => Self::Task(id.parse().map_err(|_| malformed())?),
            (ScopeKind::Session, Some(id)) => Self::Session(id.parse().map_err(|_| malformed())?),
            _ => return Err(malformed()),
        })
    }
}

/// Where a memory applies: one or more bindings, at most one of each kind.
///
/// Not a containment tree. A memory is eligible in a situation only where
/// every binding it carries is matched by the situation; `GLOBAL` matches
/// everywhere.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(try_from = "Vec<ScopeBinding>", into = "Vec<ScopeBinding>")]
pub struct MemoryScope(Vec<ScopeBinding>);

impl MemoryScope {
    /// The scope of `bindings`, kept in a canonical order.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Empty`] for no binding and
    /// [`DomainError::Malformed`] for two of one kind, or `GLOBAL` beside
    /// another.
    pub fn new(bindings: impl IntoIterator<Item = ScopeBinding>) -> Result<Self, DomainError> {
        let mut bindings: Vec<ScopeBinding> = bindings.into_iter().collect();
        if bindings.is_empty() {
            return Err(DomainError::Empty {
                field: "MemoryScope",
            });
        }
        bindings.sort();
        if bindings.windows(2).any(|w| w[0].kind() == w[1].kind()) {
            return Err(DomainError::Malformed {
                field: "MemoryScope",
                reason: "at most one binding of each kind",
            });
        }
        if bindings.len() > 1 && bindings.contains(&ScopeBinding::Global) {
            return Err(DomainError::Malformed {
                field: "MemoryScope",
                reason: "GLOBAL is a binding alone",
            });
        }
        Ok(Self(bindings))
    }

    /// Everywhere.
    #[must_use]
    pub fn global() -> Self {
        Self(vec![ScopeBinding::Global])
    }

    /// Its bindings, in canonical order.
    #[must_use]
    pub fn bindings(&self) -> &[ScopeBinding] {
        &self.0
    }

    /// Whether a memory of this scope is eligible in `situation`: every
    /// binding it carries is among the situation's.
    #[must_use]
    pub fn eligible_in(&self, situation: &[ScopeBinding]) -> bool {
        self.0
            .iter()
            .all(|binding| *binding == ScopeBinding::Global || situation.contains(binding))
    }
}

impl TryFrom<Vec<ScopeBinding>> for MemoryScope {
    type Error = DomainError;

    fn try_from(bindings: Vec<ScopeBinding>) -> Result<Self, Self::Error> {
        Self::new(bindings)
    }
}

impl From<MemoryScope> for Vec<ScopeBinding> {
    fn from(scope: MemoryScope) -> Self {
        scope.0
    }
}

/// A canonical memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Memory {
    /// Stable identity.
    pub id: MemoryId,
    /// What kind of knowledge it is.
    #[serde(rename = "type")]
    pub r#type: MemoryType,
    /// A finer kind, free text, where one helps.
    pub subtype: Option<String>,
    /// The claim, at most [`MAX_CONTENT_BYTES`].
    pub content: String,
    /// Where it applies.
    pub scope: MemoryScope,
    /// Expected usefulness, not truth.
    pub importance: UnitInterval,
    /// Computed from evidence, never from a model's report.
    pub confidence: UnitInterval,
    /// The authority of the step that established it.
    pub authority: EvidenceAuthority,
    /// Whether the claim holds.
    pub veracity: Veracity,
    /// Whether it applies now.
    pub currency: Currency,
    /// How long it is kept.
    pub retention_tier: RetentionTier,
    /// How strongly it competes for attention now.
    pub retrieval_priority: UnitInterval,
    /// Who may see it.
    pub visibility: MemoryVisibility,
    /// When it began to apply.
    pub valid_from: Option<Timestamp>,
    /// When it stopped applying.
    pub valid_until: Option<Timestamp>,
    /// When evidence last confirmed it.
    pub last_verified_at: Option<Timestamp>,
    /// When it was established.
    pub created_at: Timestamp,
    /// When it last changed.
    pub updated_at: Timestamp,
    /// When it was last recalled.
    pub last_accessed_at: Option<Timestamp>,
    /// How often it has been recalled.
    pub access_count: u64,
    /// The entities it is about.
    pub entities: Vec<String>,
    /// Free labels.
    pub tags: Vec<String>,
    /// What established it.
    pub created_by: MemoryCreator,
    /// The curator's version, when one decided it.
    pub curator_version: Option<String>,
    /// When the person had it forgotten; its content is then empty.
    pub forgotten_at: Option<Timestamp>,
}

impl Memory {
    /// Check the shape.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Empty`] for empty content,
    /// [`DomainError::TooLarge`] for content past [`MAX_CONTENT_BYTES`], and
    /// [`DomainError::Malformed`] for a remote agent's assertion as its
    /// authority, a forgotten memory that keeps content, entities or tags, a
    /// validity that ends before it begins, a superseded memory with no end
    /// to its validity, or a retracted memory with confidence.
    pub fn validate(&self) -> Result<(), DomainError> {
        refuse_remote_assertion("Memory.authority", self.authority)?;
        if self.forgotten_at.is_some() {
            if !self.content.is_empty() || !self.entities.is_empty() || !self.tags.is_empty() {
                return Err(DomainError::Malformed {
                    field: "Memory.forgotten_at",
                    reason: "a forgotten memory keeps no content, entities or tags",
                });
            }
        } else {
            check_content(&self.content)?;
        }
        if let (Some(from), Some(until)) = (self.valid_from, self.valid_until)
            && until < from
        {
            return Err(DomainError::Malformed {
                field: "Memory.valid_until",
                reason: "validity ends no earlier than it begins",
            });
        }
        if self.currency == Currency::Superseded && self.valid_until.is_none() {
            return Err(DomainError::Malformed {
                field: "Memory.valid_until",
                reason: "a superseded memory's validity has an end",
            });
        }
        if self.veracity == Veracity::Retracted && self.confidence != UnitInterval::ZERO {
            return Err(DomainError::Malformed {
                field: "Memory.confidence",
                reason: "a retracted memory has no confidence",
            });
        }
        Ok(())
    }

    /// Whether it is current: not forgotten, active, not retracted, and
    /// within its validity at `now`.
    #[must_use]
    pub fn is_current_at(&self, now: Timestamp) -> bool {
        self.forgotten_at.is_none()
            && self.currency == Currency::Active
            && self.veracity != Veracity::Retracted
            && self.valid_from.is_none_or(|from| from <= now)
            && self.valid_until.is_none_or(|until| now < until)
    }
}

/// Check a claim's content: present, and within the bound.
///
/// # Errors
///
/// Returns [`DomainError::Empty`] or [`DomainError::TooLarge`].
pub fn check_content(content: &str) -> Result<(), DomainError> {
    if content.trim().is_empty() {
        return Err(DomainError::Empty {
            field: "Memory.content",
        });
    }
    if content.len() > MAX_CONTENT_BYTES {
        return Err(DomainError::TooLarge {
            field: "Memory.content",
            limit: MAX_CONTENT_BYTES as u64,
            actual: content.len() as u64,
        });
    }
    Ok(())
}

/// What a piece of evidence is. Closed in this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceKind {
    /// An event in the ledger.
    Event,
    /// A stored artifact.
    Artifact,
    /// Another memory.
    Memory,
}

/// What a piece of evidence does for a memory. Closed in this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceRelation {
    /// Supports the claim.
    Supports,
    /// Contradicts it.
    Contradicts,
    /// The claim was derived from it.
    DerivedFrom,
    /// Verifies it.
    Verifies,
    /// Invalidates it.
    Invalidates,
    /// Gives it context.
    Contextualizes,
}

/// What a piece of evidence is, by identity (`evidence_kind` and `evidence_id`,
/// typed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "evidence_kind",
    content = "evidence_id",
    rename_all = "SCREAMING_SNAKE_CASE"
)]
pub enum EvidenceRef {
    /// An event.
    Event(EventId),
    /// An artifact.
    Artifact(ArtifactId),
    /// Another memory.
    Memory(MemoryId),
}

impl EvidenceRef {
    /// Its kind.
    #[must_use]
    pub const fn kind(&self) -> EvidenceKind {
        match self {
            Self::Event(_) => EvidenceKind::Event,
            Self::Artifact(_) => EvidenceKind::Artifact,
            Self::Memory(_) => EvidenceKind::Memory,
        }
    }
}

/// One piece of evidence for a memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryEvidence {
    /// The memory it is evidence for.
    pub memory_id: MemoryId,
    /// What the evidence is.
    #[serde(flatten)]
    pub evidence: EvidenceRef,
    /// What it does for the memory.
    pub relation: EvidenceRelation,
    /// Where its support comes from.
    pub authority: EvidenceAuthority,
    /// The family it is not independent.
    pub independent_family_id: String,
    /// How much it counts, where that is known.
    pub weight: Option<UnitInterval>,
}

/// Refuse a remote agent's assertion as a memory's, a proposal's or an
/// evidence edge's authority: it is never proposed to memory directly, and a
/// memory that cites a remote task's result carries the proposing agent's
/// own inference.
///
/// # Errors
///
/// Returns [`DomainError::Malformed`] for
/// [`EvidenceAuthority::ExternalAgentAssertion`].
pub fn refuse_remote_assertion(
    field: &'static str,
    authority: EvidenceAuthority,
) -> Result<(), DomainError> {
    if authority == EvidenceAuthority::ExternalAgentAssertion {
        return Err(DomainError::Malformed {
            field,
            reason: "a remote agent's assertion is never memory's authority",
        });
    }
    Ok(())
}

/// The family every inference belongs to, by any agent or curator in any
/// session: inference never corroborates inference.
pub const INFERENCE_FAMILY: &str = "inference";

/// How one memory bears on another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MemoryRelationKind {
    /// Supports it.
    Supports,
    /// Contradicts it.
    Contradicts,
    /// Replaces it.
    Supersedes,
    /// Was derived from it.
    DerivedFrom,
    /// Depends on it.
    DependsOn,
    /// Relates to it.
    RelatesTo,
    /// Was caused by it.
    CausedBy,
    /// Was resolved by it.
    ResolvedBy,
    /// Implements it.
    Implements,
    /// Is part of it.
    PartOf,
}

/// A provenance-bearing relation between two memories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryRelation {
    /// The memory the relation is from.
    pub source_memory_id: MemoryId,
    /// What it is.
    pub relation: MemoryRelationKind,
    /// The memory it is to.
    pub target_memory_id: MemoryId,
    /// When it was recorded.
    pub created_at: Timestamp,
    /// The event that recorded it.
    pub source_event_id: EventId,
}

/// Where a proposal is. Statuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProposalStatus {
    /// Not yet decided.
    Proposed,
    /// Kept, non-canonical, recallable conservatively.
    Shadow,
    /// Became a memory.
    Accepted,
    /// Refused.
    Rejected,
    /// Merged into an existing memory.
    Merged,
    /// Replaced by a later proposal.
    Superseded,
}

/// Who proposed. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Proposer {
    /// An agent, by `memory.propose`.
    Agent,
    /// The person, by a command or the "remember" phrase.
    Person,
    /// The deterministic rules.
    Rules,
    /// Consolidation.
    Consolidation,
}

/// A candidate for memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryProposal {
    /// Stable identity.
    pub id: MemoryProposalId,
    /// Who proposed.
    pub proposed_by: Proposer,
    /// The events it was proposed from.
    pub source_events: Vec<EventId>,
    /// The kind of knowledge proposed.
    pub proposed_type: MemoryType,
    /// The claim proposed.
    pub proposed_content: String,
    /// Where it would apply; absent only while the person is asked, or once
    /// the proposal is rejected.
    pub proposed_scope: Option<MemoryScope>,
    /// The entities it is about.
    pub proposed_entities: Vec<String>,
    /// The authority of the proposer's step.
    pub authority: EvidenceAuthority,
    /// Why it was proposed.
    pub rationale: String,
    /// Where it is.
    pub status: ProposalStatus,
    /// The memory it became or merged into.
    pub memory_id: Option<MemoryId>,
    /// When it was proposed.
    pub created_at: Timestamp,
    /// When it was decided.
    pub decided_at: Option<Timestamp>,
    /// When the person had it forgotten; its words are then empty.
    pub forgotten_at: Option<Timestamp>,
}

impl MemoryProposal {
    /// Check the shape.
    ///
    /// # Errors
    ///
    /// Returns the content's error, and [`DomainError::Malformed`] for a
    /// remote agent's assertion as its authority, a forgotten proposal that
    /// keeps content, entities or rationale, a decided proposal with no
    /// decision time or an undecided one with one, an accepted or merged
    /// proposal naming no memory, or a decided proposal other than a rejected
    /// one with no scope.
    pub fn validate(&self) -> Result<(), DomainError> {
        refuse_remote_assertion("MemoryProposal.authority", self.authority)?;
        if self.forgotten_at.is_some() {
            if !self.proposed_content.is_empty()
                || !self.proposed_entities.is_empty()
                || !self.rationale.is_empty()
            {
                return Err(DomainError::Malformed {
                    field: "MemoryProposal.forgotten_at",
                    reason: "a forgotten proposal keeps no content, entities or rationale",
                });
            }
        } else {
            check_content(&self.proposed_content)?;
        }
        let decided = self.status != ProposalStatus::Proposed;
        if decided != self.decided_at.is_some() {
            return Err(DomainError::Malformed {
                field: "MemoryProposal.decided_at",
                reason: "set when, and only when, the proposal is decided",
            });
        }
        if matches!(
            self.status,
            ProposalStatus::Accepted | ProposalStatus::Merged
        ) && self.memory_id.is_none()
        {
            return Err(DomainError::Malformed {
                field: "MemoryProposal.memory_id",
                reason: "an accepted or merged proposal names its memory",
            });
        }
        if decided && self.status != ProposalStatus::Rejected && self.proposed_scope.is_none() {
            return Err(DomainError::Malformed {
                field: "MemoryProposal.proposed_scope",
                reason: "only an undecided or rejected proposal lacks a scope",
            });
        }
        Ok(())
    }
}

/// What a curator did with a proposal. Closed in this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CurationAction {
    /// Refused it.
    Reject,
    /// Kept it as shadow.
    KeepShadow,
    /// Made it a memory.
    Promote,
    /// Merged it into an existing memory.
    Merge,
    /// Made it a memory that supersedes another.
    Supersede,
}

/// Which curator decided. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CuratorKind {
    /// The deterministic rules.
    Rules,
    /// A model, through the `MEMORY_EXTRACTION` workload.
    Model,
}

/// What decided a proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryCuration {
    /// Stable identity.
    pub id: MemoryCurationId,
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
    /// Why, naming memories and evidence and never quoting content.
    pub reason: String,
    /// When.
    pub decided_at: Timestamp,
}

impl MemoryCuration {
    /// Check the shape.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] when the action and the memory do
    /// not agree: promoting, merging and superseding name a memory, and
    /// rejecting or keeping as shadow name none; and [`DomainError::Empty`]
    /// for an empty curator version.
    pub fn validate(&self) -> Result<(), DomainError> {
        let names = matches!(
            self.action,
            CurationAction::Promote | CurationAction::Merge | CurationAction::Supersede
        );
        if names != self.memory_id.is_some() {
            return Err(DomainError::Malformed {
                field: "MemoryCuration.memory_id",
                reason: "promoting, merging and superseding name a memory; nothing else does",
            });
        }
        if self.curator_version.is_empty() {
            return Err(DomainError::Empty {
                field: "MemoryCuration.curator_version",
            });
        }
        Ok(())
    }
}

/// What an `EPISODE` memory summarizes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct EpisodeDetail {
    /// The episode memory.
    pub memory_id: MemoryId,
    /// The session it covers.
    pub session_id: SessionId,
    /// The task in focus, if any.
    pub task_id: Option<TaskId>,
    /// When the covered range began.
    pub started_at: Timestamp,
    /// When it ended.
    pub ended_at: Timestamp,
    /// The task's objective.
    pub objective: String,
    /// The operations run, by kind and count.
    pub approach: String,
    /// The task's status and the last turn's outcome.
    pub outcome: String,
    /// The operations that failed, with their errors.
    pub failures: Vec<String>,
    /// The memories made, by identity, never by their words.
    pub decision_memory_ids: Vec<MemoryId>,
    /// The artifacts the work produced.
    pub artifact_ids: Vec<ArtifactId>,
    /// What was left unresolved.
    pub unresolved: Vec<String>,
    /// The first event of the covered range.
    pub first_event_id: EventId,
    /// The last.
    pub last_event_id: EventId,
}

/// Where a scope question is. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScopeQuestionStatus {
    /// Waiting for the person.
    Pending,
    /// Answered.
    Answered,
    /// Ended unanswered.
    Withdrawn,
}

/// What the person answered. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScopeAnswer {
    /// This project, for this person.
    Project,
    /// This person, everywhere.
    Everywhere,
}

/// A question put to the person about where a memory applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct MemoryScopeQuestion {
    /// Stable identity.
    pub id: MemoryScopeQuestionId,
    /// The proposal waiting on it.
    pub proposal_id: MemoryProposalId,
    /// The session it was asked in.
    pub session_id: SessionId,
    /// Where it is.
    pub status: ScopeQuestionStatus,
    /// The answer, once answered.
    pub answer: Option<ScopeAnswer>,
    /// When it was asked.
    pub asked_at: Timestamp,
    /// When it was answered.
    pub answered_at: Option<Timestamp>,
}

impl MemoryScopeQuestion {
    /// Check the shape.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] when an answer and its time are not
    /// set together, and only on an answered question.
    pub fn validate(&self) -> Result<(), DomainError> {
        let answered = self.status == ScopeQuestionStatus::Answered;
        if answered != self.answer.is_some() || answered != self.answered_at.is_some() {
            return Err(DomainError::Malformed {
                field: "MemoryScopeQuestion.answer",
                reason: "an answer and its time are set together, and only when answered",
            });
        }
        Ok(())
    }
}

impl ScopeAnswer {
    /// The scope it gives a proposal made by `person` in `project`.
    #[must_use]
    pub fn scope(self, person: PrincipalId, project: WorkspaceId) -> MemoryScope {
        match self {
            Self::Project => MemoryScope(vec![
                ScopeBinding::User(person),
                ScopeBinding::Project(project),
            ]),
            Self::Everywhere => MemoryScope(vec![ScopeBinding::User(person)]),
        }
    }
}

/// Where an embedding space's vectors come from. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EmbeddingSource {
    /// An OpenAI-compatible endpoint.
    Endpoint,
    /// The local model, in the host process.
    Local,
}

/// The model and dimension a set of comparable vectors came.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct EmbeddingSpace {
    /// Stable identity.
    pub id: EmbeddingSpaceId,
    /// Where its vectors come from.
    pub source: EmbeddingSource,
    /// The model.
    pub model: String,
    /// The deployment that serves it.
    pub deployment: String,
    /// How many numbers a vector holds.
    pub dimensions: u32,
    /// When it began.
    pub created_at: Timestamp,
}

impl EmbeddingSpace {
    /// Check the shape.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Empty`] for an unnamed model or deployment and
    /// [`DomainError::Malformed`] for no dimensions.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.model.is_empty() {
            return Err(DomainError::Empty {
                field: "EmbeddingSpace.model",
            });
        }
        if self.deployment.is_empty() {
            return Err(DomainError::Empty {
                field: "EmbeddingSpace.deployment",
            });
        }
        if self.dimensions == 0 {
            return Err(DomainError::Malformed {
                field: "EmbeddingSpace.dimensions",
                reason: "a vector has at least one number",
            });
        }
        Ok(())
    }
}

/// What kind of note a working-memory item is. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WorkingMemoryKind {
    /// A guess under test.
    TentativeHypothesis,
    /// A note to self.
    PrivateNote,
    /// Something to look for again.
    RecallCue,
    /// A file to keep in mind.
    AttentionFile,
    /// A symbol to keep in mind.
    AttentionSymbol,
    /// Something to do.
    PrivateTodo,
    /// Something that may be in the way.
    TentativeBlocker,
    /// A pointer at a `TaskState` entry.
    TaskStateRef,
}

impl WorkingMemoryKind {
    /// Every kind, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::TentativeHypothesis,
            Self::PrivateNote,
            Self::RecallCue,
            Self::AttentionFile,
            Self::AttentionSymbol,
            Self::PrivateTodo,
            Self::TentativeBlocker,
            Self::TaskStateRef,
        ]
    }
}

/// Whether a working-memory item is in force. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WorkingMemoryStatus {
    /// Shown to its agent.
    Active,
    /// Expired, its words removed.
    Expired,
}

impl WorkingMemoryStatus {
    /// Every status, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[Self::Active, Self::Expired]
    }
}

/// The most a note may hold. **Provisional**: a note, not a document.
pub const MAX_NOTE_BYTES: usize = 2_000;

/// One note in an agent's working memory.
///
/// Stored and disposable: shown only to its agent, never authoritative, never
/// evidence, and expired, its words removed, when its task ends. Its words
/// live in the artifact the note's call stored, so expiry can remove them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkingMemoryItem {
    /// Stable identity.
    pub id: WorkingMemoryItemId,
    /// The task it was noted for.
    pub task_id: TaskId,
    /// The agent whose note it is.
    pub agent_id: AgentId,
    /// What kind of note.
    pub kind: WorkingMemoryKind,
    /// Its words; empty once expired.
    pub content: String,
    /// What it points at, where it says.
    pub source_ref: Option<String>,
    /// How much it matters to its agent, 0 to 1.
    pub priority: UnitInterval,
    /// Whether it is in force.
    pub status: WorkingMemoryStatus,
    /// When it was noted.
    pub created_at: Timestamp,
    /// When it lapses, if it was given a time.
    pub expires_at: Option<Timestamp>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> Timestamp {
        Timestamp::from_unix_nanos(i128::from(seconds) * 1_000_000_000).unwrap()
    }

    #[test]
    fn a_number_from_zero_to_one_refuses_anything_else() {
        assert!(UnitInterval::new(0.5).is_ok());
        for bad in [f64::NAN, -0.01, 1.01, f64::INFINITY] {
            assert!(UnitInterval::new(bad).is_err(), "{bad}");
        }
        assert!(serde_json::from_str::<UnitInterval>("1.5").is_err());
        assert_eq!(UnitInterval::clamped(f64::NAN), UnitInterval::ZERO);
    }

    #[test]
    fn a_scope_has_one_binding_of_a_kind_and_global_stands_alone() {
        let person = PrincipalId::generate();
        let project = WorkspaceId::generate();
        let scope =
            MemoryScope::new([ScopeBinding::Project(project), ScopeBinding::User(person)]).unwrap();
        assert_eq!(
            scope.bindings(),
            &[ScopeBinding::User(person), ScopeBinding::Project(project)]
        );
        assert!(MemoryScope::new([]).is_err());
        assert!(
            MemoryScope::new([
                ScopeBinding::User(person),
                ScopeBinding::User(PrincipalId::generate())
            ])
            .is_err()
        );
        assert!(MemoryScope::new([ScopeBinding::Global, ScopeBinding::User(person)]).is_err());
        let json = serde_json::to_value(&scope).unwrap();
        assert_eq!(json[0]["kind"], "USER");
        assert_eq!(serde_json::from_value::<MemoryScope>(json).unwrap(), scope);
        assert!(
            serde_json::from_value::<MemoryScope>(serde_json::json!([])).is_err(),
            "the invariant holds through deserialization"
        );
    }

    #[test]
    fn a_project_memory_is_eligible_only_in_its_project() {
        // Acceptance: a project-only preference does not leak.
        let person = PrincipalId::generate();
        let here = WorkspaceId::generate();
        let elsewhere = WorkspaceId::generate();
        let memory = ScopeAnswer::Project.scope(person, here);
        assert!(memory.eligible_in(&[ScopeBinding::User(person), ScopeBinding::Project(here)]));
        assert!(
            !memory.eligible_in(&[ScopeBinding::User(person), ScopeBinding::Project(elsewhere)])
        );
        assert!(!memory.eligible_in(&[ScopeBinding::User(person)]));
        let everywhere = ScopeAnswer::Everywhere.scope(person, here);
        assert!(
            everywhere.eligible_in(&[ScopeBinding::User(person), ScopeBinding::Project(elsewhere)])
        );
        assert!(MemoryScope::global().eligible_in(&[]));
    }

    #[test]
    fn a_binding_is_rebuilt_only_from_an_identity_of_its_kind() {
        let task = TaskId::generate();
        let binding = ScopeBinding::Task(task);
        let rebuilt = ScopeBinding::from_parts(binding.kind(), binding.id().as_deref()).unwrap();
        assert_eq!(rebuilt, binding);
        assert!(ScopeBinding::from_parts(ScopeKind::User, Some(&task.to_string())).is_err());
        assert!(ScopeBinding::from_parts(ScopeKind::Global, Some("x")).is_err());
        assert!(ScopeBinding::from_parts(ScopeKind::Session, None).is_err());
    }

    fn memory() -> Memory {
        Memory {
            id: MemoryId::generate(),
            r#type: MemoryType::Decision,
            subtype: None,
            content: "PostgreSQL is the canonical datastore.".into(),
            scope: MemoryScope::global(),
            importance: UnitInterval::new(0.5).unwrap(),
            confidence: UnitInterval::new(0.95).unwrap(),
            authority: EvidenceAuthority::UserExplicit,
            veracity: Veracity::Verified,
            currency: Currency::Active,
            retention_tier: RetentionTier::Durable,
            retrieval_priority: UnitInterval::new(0.5).unwrap(),
            visibility: MemoryVisibility::SharedCanonical,
            valid_from: Some(at(100)),
            valid_until: None,
            last_verified_at: None,
            created_at: at(100),
            updated_at: at(100),
            last_accessed_at: None,
            access_count: 0,
            entities: vec!["PostgreSQL".into()],
            tags: Vec::new(),
            created_by: MemoryCreator::Person,
            curator_version: None,
            forgotten_at: None,
        }
    }

    #[test]
    fn a_memory_is_verified_and_superseded_at_once_without_contradiction() {
        // The two fields exist so this can be said.
        let mut old = memory();
        assert!(old.validate().is_ok());
        assert!(old.is_current_at(at(150)));
        old.currency = Currency::Superseded;
        assert!(
            old.validate().is_err(),
            "superseded with no end to validity"
        );
        old.valid_until = Some(at(200));
        assert!(old.validate().is_ok());
        assert_eq!(old.veracity, Veracity::Verified);
        assert!(!old.is_current_at(at(150)), "superseded is never current");
    }

    #[test]
    fn a_memory_is_current_only_inside_its_validity() {
        let mut bounded = memory();
        bounded.valid_until = Some(at(200));
        assert!(!bounded.is_current_at(at(50)));
        assert!(bounded.is_current_at(at(150)));
        assert!(!bounded.is_current_at(at(200)));
        bounded.valid_until = Some(at(10));
        assert!(bounded.validate().is_err(), "ends before it begins");
    }

    #[test]
    fn a_retracted_memory_has_no_confidence_and_is_never_current() {
        let mut wrong = memory();
        wrong.veracity = Veracity::Retracted;
        assert!(wrong.validate().is_err());
        wrong.confidence = UnitInterval::ZERO;
        assert!(wrong.validate().is_ok());
        assert!(!wrong.is_current_at(at(150)));
    }

    #[test]
    fn a_forgotten_memory_keeps_its_identity_and_none_of_its_words() {
        // Forgetting clears content and keeps identity.
        let mut forgotten = memory();
        forgotten.forgotten_at = Some(at(300));
        assert!(forgotten.validate().is_err(), "content still there");
        forgotten.content.clear();
        forgotten.entities.clear();
        assert!(forgotten.validate().is_ok());
        assert!(
            !forgotten.is_current_at(at(150)),
            "forgotten is current nowhere"
        );
    }

    #[test]
    fn content_is_present_and_bounded() {
        let mut long = memory();
        long.content = "x".repeat(MAX_CONTENT_BYTES + 1);
        assert!(matches!(long.validate(), Err(DomainError::TooLarge { .. })));
        long.content = "  ".into();
        assert!(matches!(long.validate(), Err(DomainError::Empty { .. })));
    }

    #[test]
    fn a_memory_serializes_its_type_under_its_schema_name() {
        let json = serde_json::to_value(memory()).unwrap();
        assert_eq!(json["type"], "DECISION");
        assert_eq!(json["veracity"], "VERIFIED");
        assert_eq!(json["currency"], "ACTIVE");
    }

    #[test]
    fn evidence_names_its_kind_and_identity_flat() {
        let event = EventId::generate();
        let evidence = MemoryEvidence {
            memory_id: MemoryId::generate(),
            evidence: EvidenceRef::Event(event),
            relation: EvidenceRelation::DerivedFrom,
            authority: EvidenceAuthority::UserExplicit,
            independent_family_id: event.to_string(),
            weight: None,
        };
        let json = serde_json::to_value(&evidence).unwrap();
        assert_eq!(json["evidence_kind"], "EVENT");
        assert_eq!(json["evidence_id"], event.to_string());
        assert_eq!(
            serde_json::from_value::<MemoryEvidence>(json).unwrap(),
            evidence
        );
    }

    // A remote agent's assertion is never memory's authority; a memory citing a
    // remote task's result carries the proposer's inference.
    #[test]
    fn a_remote_agents_assertion_is_never_a_memorys_or_a_proposals_authority() {
        let mut held = memory();
        held.authority = EvidenceAuthority::ExternalAgentAssertion;
        assert!(held.validate().is_err());
        let mut proposed = proposal();
        proposed.authority = EvidenceAuthority::ExternalAgentAssertion;
        assert!(proposed.validate().is_err());
        proposed.authority = EvidenceAuthority::AgentInference;
        assert!(proposed.validate().is_ok());
    }

    fn proposal() -> MemoryProposal {
        MemoryProposal {
            id: MemoryProposalId::generate(),
            proposed_by: Proposer::Person,
            source_events: vec![EventId::generate()],
            proposed_type: MemoryType::Preference,
            proposed_content: "No ORMs in generated code.".into(),
            proposed_scope: None,
            proposed_entities: Vec::new(),
            authority: EvidenceAuthority::UserExplicit,
            rationale: "the person asked".into(),
            status: ProposalStatus::Proposed,
            memory_id: None,
            created_at: at(100),
            decided_at: None,
            forgotten_at: None,
        }
    }

    #[test]
    fn a_proposal_lacks_a_scope_only_while_undecided_or_rejected() {
        // Absent only while the person is still being asked, or once the
        // proposal is rejected for want of an answer.
        let mut waiting = proposal();
        assert!(waiting.validate().is_ok());
        waiting.status = ProposalStatus::Shadow;
        waiting.decided_at = Some(at(110));
        assert!(waiting.validate().is_err(), "a shadow item has a scope");
        waiting.status = ProposalStatus::Rejected;
        assert!(waiting.validate().is_ok(), "rejected for want of an answer");
    }

    #[test]
    fn an_accepted_proposal_names_its_memory_and_when() {
        let mut accepted = proposal();
        accepted.proposed_scope = Some(MemoryScope::global());
        accepted.status = ProposalStatus::Accepted;
        assert!(accepted.validate().is_err(), "no decision time");
        accepted.decided_at = Some(at(110));
        assert!(accepted.validate().is_err(), "no memory");
        accepted.memory_id = Some(MemoryId::generate());
        assert!(accepted.validate().is_ok());
    }

    #[test]
    fn a_curation_names_a_memory_exactly_when_it_made_or_changed_one() {
        let mut curation = MemoryCuration {
            id: MemoryCurationId::generate(),
            proposal_id: MemoryProposalId::generate(),
            action: CurationAction::KeepShadow,
            curator: CuratorKind::Rules,
            curator_version: "rules/1".into(),
            memory_id: None,
            reason: "inference, uncorroborated".into(),
            decided_at: at(100),
        };
        assert!(curation.validate().is_ok());
        curation.action = CurationAction::Promote;
        assert!(curation.validate().is_err());
        curation.memory_id = Some(MemoryId::generate());
        assert!(curation.validate().is_ok());
    }

    #[test]
    fn a_scope_question_is_answered_with_its_time_or_not_at_all() {
        let mut question = MemoryScopeQuestion {
            id: MemoryScopeQuestionId::generate(),
            proposal_id: MemoryProposalId::generate(),
            session_id: SessionId::generate(),
            status: ScopeQuestionStatus::Pending,
            answer: None,
            asked_at: at(100),
            answered_at: None,
        };
        assert!(question.validate().is_ok());
        question.status = ScopeQuestionStatus::Answered;
        question.answer = Some(ScopeAnswer::Everywhere);
        assert!(question.validate().is_err());
        question.answered_at = Some(at(110));
        assert!(question.validate().is_ok());
        question.status = ScopeQuestionStatus::Withdrawn;
        assert!(question.validate().is_err(), "withdrawn carries no answer");
    }

    #[test]
    fn an_embedding_space_names_its_model_and_dimension() {
        let mut space = EmbeddingSpace {
            id: EmbeddingSpaceId::generate(),
            source: EmbeddingSource::Local,
            model: "all-MiniLM-L6-v2".into(),
            deployment: "local".into(),
            dimensions: 384,
            created_at: at(100),
        };
        assert!(space.validate().is_ok());
        space.dimensions = 0;
        assert!(space.validate().is_err());
    }
}
