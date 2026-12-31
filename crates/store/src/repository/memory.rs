//! The memory store.
//!
//! Owns the tables: memories with their scope bindings, entities, tags,
//! evidence and relations; proposals with their sources, scopes and entities;
//! curations; episode details; scope questions; and embedding spaces. Each
//! write here commits with the event that records it, through a
//! [`crate::StateMutation`].
//!
//! Beside them are two derived indexes, `memory_fts` and `memory_vectors`,
//! which are not canonical: full-text rows are written with the memory or
//! proposal they index and cleared when it is forgotten, and vectors are
//! written after the fact and rebuildable.

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use oath_core::Timestamp;
use oath_core::authority::EvidenceAuthority;
use oath_core::ids::{
    EmbeddingSpaceId, EventId, MemoryCurationId, MemoryId, MemoryProposalId, MemoryScopeQuestionId,
    SessionId,
};
use oath_core::memory::{
    CurationAction, EmbeddingSpace, EpisodeDetail, EvidenceRef, Memory, MemoryCuration,
    MemoryEvidence, MemoryProposal, MemoryRelation, MemoryScope, MemoryScopeQuestion,
    ProposalStatus, RetentionTier, ScopeAnswer, ScopeBinding, ScopeKind, ScopeQuestionStatus,
    UnitInterval, Veracity,
};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql, timestamp_from_sql,
    u64_from_sql, u64_to_sql,
};
use crate::db::Database;
use crate::error::{StoreError, StoreResult};

const MEMORY: &str = "memory";
const PROPOSAL: &str = "memory proposal";
const QUESTION: &str = "memory scope question";

const MEMORY_COLUMNS: &str = "id, type, subtype, content, importance, confidence, authority, \
                              veracity, currency, retention_tier, retrieval_priority, \
                              visibility, valid_from, valid_until, last_verified_at, \
                              created_at, updated_at, last_accessed_at, access_count, \
                              created_by, curator_version, forgotten_at";

const PROPOSAL_COLUMNS: &str = "id, proposed_by, proposed_type, proposed_content, authority, \
                                rationale, status, memory_id, created_at, decided_at, \
                                forgotten_at";

/// What an index row belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndexOwner {
    /// A memory.
    Memory(MemoryId),
    /// A shadow proposal.
    Proposal(MemoryProposalId),
}

impl IndexOwner {
    const fn kind(self) -> &'static str {
        match self {
            Self::Memory(_) => "MEMORY",
            Self::Proposal(_) => "PROPOSAL",
        }
    }

    fn id(self) -> String {
        match self {
            Self::Memory(id) => id.to_string(),
            Self::Proposal(id) => id.to_string(),
        }
    }

    fn from_parts(kind: &str, id: &str) -> StoreResult<Self> {
        match kind {
            "MEMORY" => Ok(Self::Memory(id_from_sql("memory_fts", "owner_id", id)?)),
            "PROPOSAL" => Ok(Self::Proposal(id_from_sql("memory_fts", "owner_id", id)?)),
            other => Err(StoreError::corrupt(
                "memory_fts",
                "owner_kind",
                format!("{other:?}"),
            )),
        }
    }
}

// ── Writes, each committed with its event ──────────────────────────────────

/// Record a proposal, its sources, scope and entities, and index its words.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a proposal that contradicts itself,
/// [`StoreError::AlreadyExists`] for one already stored, and
/// [`StoreError::MissingReference`] for a source event not in the ledger.
pub(crate) fn insert_proposal(tx: &Transaction<'_>, proposal: &MemoryProposal) -> StoreResult<()> {
    proposal.validate()?;
    let id = proposal.id.to_string();
    tx.execute(
        &format!(
            "INSERT INTO memory_proposals ({PROPOSAL_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
        ),
        params![
            &id,
            enum_to_sql(&proposal.proposed_by)?,
            enum_to_sql(&proposal.proposed_type)?,
            proposal.proposed_content,
            enum_to_sql(&proposal.authority)?,
            proposal.rationale,
            enum_to_sql(&proposal.status)?,
            proposal.memory_id.map(|m| m.to_string()),
            proposal.created_at.to_rfc3339(),
            proposal.decided_at.map(|at| at.to_rfc3339()),
            proposal.forgotten_at.map(|at| at.to_rfc3339()),
        ],
    )
    .map_err(|e| classify_insert_error(PROPOSAL, id.clone(), e))?;
    for (position, event) in proposal.source_events.iter().enumerate() {
        tx.execute(
            "INSERT INTO memory_proposal_sources (proposal_id, position, event_id)
             VALUES (?1, ?2, ?3)",
            params![&id, position as i64, event.to_string()],
        )
        .map_err(|e| classify_insert_error(PROPOSAL, id.clone(), e))?;
    }
    if let Some(scope) = &proposal.proposed_scope {
        insert_proposal_scope(tx, proposal.id, scope)?;
    }
    for entity in &proposal.proposed_entities {
        tx.execute(
            "INSERT OR IGNORE INTO memory_proposal_entities (proposal_id, entity)
             VALUES (?1, ?2)",
            params![&id, entity],
        )?;
    }
    index_text(
        tx,
        IndexOwner::Proposal(proposal.id),
        &proposal.proposed_content,
    )
}

fn insert_proposal_scope(
    tx: &Transaction<'_>,
    proposal: MemoryProposalId,
    scope: &MemoryScope,
) -> StoreResult<()> {
    for binding in scope.bindings() {
        tx.execute(
            "INSERT INTO memory_proposal_scope_bindings (proposal_id, kind, scope_id)
             VALUES (?1, ?2, ?3)",
            params![
                proposal.to_string(),
                enum_to_sql(&binding.kind())?,
                binding.id()
            ],
        )?;
    }
    Ok(())
}

/// Record a curation and set the proposal's status, decision time and memory.
///
/// A proposal is decided once, except that a shadow item may be decided
/// again: consolidation, or later evidence, may still promote, merge or reject
/// it.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a curation that contradicts itself,
/// [`StoreError::NotFound`] for an unknown proposal, and
/// [`StoreError::InvalidTransition`] for one already decided otherwise than
/// as shadow.
pub(crate) fn curate(
    tx: &Transaction<'_>,
    curation: &MemoryCuration,
    status: ProposalStatus,
) -> StoreResult<()> {
    curation.validate()?;
    let id = curation.proposal_id.to_string();
    let changed = tx.execute(
        "UPDATE memory_proposals SET status = ?1, decided_at = ?2,
                memory_id = COALESCE(?3, memory_id)
         WHERE id = ?4 AND status IN ('PROPOSED', 'SHADOW')",
        params![
            enum_to_sql(&status)?,
            curation.decided_at.to_rfc3339(),
            curation.memory_id.map(|m| m.to_string()),
            &id,
        ],
    )?;
    if changed != 1 {
        return match get_proposal(tx, curation.proposal_id)? {
            None => Err(StoreError::NotFound {
                entity: PROPOSAL,
                id,
            }),
            Some(found) => Err(StoreError::InvalidTransition {
                entity: PROPOSAL,
                id,
                actual: enum_to_sql(&found.status)?,
                target: "a decision, which only an undecided or shadow proposal takes",
            }),
        };
    }
    tx.execute(
        "INSERT INTO memory_curations (id, proposal_id, action, curator, curator_version,
                                       memory_id, reason, decided_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            curation.id.to_string(),
            &id,
            enum_to_sql(&curation.action)?,
            enum_to_sql(&curation.curator)?,
            curation.curator_version,
            curation.memory_id.map(|m| m.to_string()),
            curation.reason,
            curation.decided_at.to_rfc3339(),
        ],
    )
    .map_err(|e| classify_insert_error("memory curation", curation.id.to_string(), e))?;
    // A proposal no longer shadow is no longer recalled as one.
    if status != ProposalStatus::Shadow {
        unindex(tx, IndexOwner::Proposal(curation.proposal_id))?;
    }
    Ok(())
}

/// Record a memory, its scope, entities, tags and evidence, and index it.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a memory that contradicts itself or
/// evidence for another memory, and [`StoreError::AlreadyExists`] for one
/// already stored.
pub(crate) fn insert_memory(
    tx: &Transaction<'_>,
    memory: &Memory,
    evidence: &[MemoryEvidence],
) -> StoreResult<()> {
    memory.validate()?;
    let id = memory.id.to_string();
    tx.execute(
        &format!(
            "INSERT INTO memories ({MEMORY_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                     ?16, ?17, ?18, ?19, ?20, ?21, ?22)"
        ),
        params![
            &id,
            enum_to_sql(&memory.r#type)?,
            memory.subtype,
            memory.content,
            memory.importance.get(),
            memory.confidence.get(),
            enum_to_sql(&memory.authority)?,
            enum_to_sql(&memory.veracity)?,
            enum_to_sql(&memory.currency)?,
            enum_to_sql(&memory.retention_tier)?,
            memory.retrieval_priority.get(),
            enum_to_sql(&memory.visibility)?,
            memory.valid_from.map(|at| at.to_rfc3339()),
            memory.valid_until.map(|at| at.to_rfc3339()),
            memory.last_verified_at.map(|at| at.to_rfc3339()),
            memory.created_at.to_rfc3339(),
            memory.updated_at.to_rfc3339(),
            memory.last_accessed_at.map(|at| at.to_rfc3339()),
            u64_to_sql("memories", "access_count", memory.access_count)?,
            enum_to_sql(&memory.created_by)?,
            memory.curator_version,
            memory.forgotten_at.map(|at| at.to_rfc3339()),
        ],
    )
    .map_err(|e| classify_insert_error(MEMORY, id.clone(), e))?;
    for binding in memory.scope.bindings() {
        tx.execute(
            "INSERT INTO memory_scope_bindings (memory_id, kind, scope_id) VALUES (?1, ?2, ?3)",
            params![&id, enum_to_sql(&binding.kind())?, binding.id()],
        )?;
    }
    for entity in &memory.entities {
        tx.execute(
            "INSERT OR IGNORE INTO memory_entities (memory_id, entity) VALUES (?1, ?2)",
            params![&id, entity],
        )?;
    }
    for tag in &memory.tags {
        tx.execute(
            "INSERT OR IGNORE INTO memory_tags (memory_id, tag) VALUES (?1, ?2)",
            params![&id, tag],
        )?;
    }
    add_evidence(tx, memory.id, evidence, None)?;
    index_text(tx, IndexOwner::Memory(memory.id), &memory.content)
}

/// Add evidence to a memory, and set its confidence if given.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for evidence naming another memory and
/// [`StoreError::NotFound`] for an unknown memory.
pub(crate) fn add_evidence(
    tx: &Transaction<'_>,
    memory_id: MemoryId,
    evidence: &[MemoryEvidence],
    confidence: Option<UnitInterval>,
) -> StoreResult<()> {
    let id = memory_id.to_string();
    // A forgotten memory takes no new evidence: a merge that raced the forget
    // fails, and its proposal stays undecided.
    let forgotten: Option<Option<String>> = tx
        .query_row(
            "SELECT forgotten_at FROM memories WHERE id = ?1",
            [&id],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(Some(_)) = forgotten {
        return Err(StoreError::InvalidTransition {
            entity: MEMORY,
            id,
            actual: "forgotten".to_owned(),
            target: "new evidence, which a forgotten memory takes none of",
        });
    }
    for edge in evidence {
        if edge.memory_id != memory_id {
            return Err(StoreError::Domain(oath_core::DomainError::Malformed {
                field: "MemoryEvidence.memory_id",
                reason: "evidence names the memory it is added to",
            }));
        }
        oath_core::memory::refuse_remote_assertion("MemoryEvidence.authority", edge.authority)?;
        let (kind, evidence_id) = match edge.evidence {
            EvidenceRef::Event(e) => ("EVENT", e.to_string()),
            EvidenceRef::Artifact(a) => ("ARTIFACT", a.to_string()),
            EvidenceRef::Memory(m) => ("MEMORY", m.to_string()),
        };
        tx.execute(
            "INSERT OR IGNORE INTO memory_evidence (memory_id, evidence_kind, evidence_id,
                 relation, authority, independent_family_id, weight)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &id,
                kind,
                evidence_id,
                enum_to_sql(&edge.relation)?,
                enum_to_sql(&edge.authority)?,
                edge.independent_family_id,
                edge.weight.map(UnitInterval::get),
            ],
        )
        .map_err(|e| classify_insert_error(MEMORY, id.clone(), e))?;
    }
    if let Some(confidence) = confidence {
        let changed = tx.execute(
            "UPDATE memories SET confidence = ?1 WHERE id = ?2",
            params![confidence.get(), &id],
        )?;
        if changed != 1 {
            return Err(StoreError::NotFound { entity: MEMORY, id });
        }
    }
    Ok(())
}

/// Record a relation between two memories.
///
/// # Errors
///
/// Returns [`StoreError::MissingReference`] for a memory not stored and
/// [`StoreError::AlreadyExists`] for the same relation recorded twice.
pub(crate) fn insert_relation(tx: &Transaction<'_>, relation: &MemoryRelation) -> StoreResult<()> {
    let key = format!(
        "{} {} {}",
        relation.source_memory_id,
        enum_to_sql(&relation.relation)?,
        relation.target_memory_id
    );
    tx.execute(
        "INSERT INTO memory_relations (source_memory_id, relation, target_memory_id,
                                       created_at, source_event_id)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            relation.source_memory_id.to_string(),
            enum_to_sql(&relation.relation)?,
            relation.target_memory_id.to_string(),
            relation.created_at.to_rfc3339(),
            relation.source_event_id.to_string(),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error("memory relation", key, e))
}

/// Set a memory's veracity, and its confidence with it.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown memory, and
/// [`StoreError::InvalidTransition`] for a forgotten or retracted one: a
/// retraction is final.
pub(crate) fn set_veracity(
    tx: &Transaction<'_>,
    memory_id: MemoryId,
    veracity: Veracity,
    confidence: UnitInterval,
    now: Timestamp,
) -> StoreResult<()> {
    let id = memory_id.to_string();
    let verified = (veracity == Veracity::Verified).then(|| now.to_rfc3339());
    let changed = tx.execute(
        "UPDATE memories SET veracity = ?1, confidence = ?2, updated_at = ?3,
                last_verified_at = COALESCE(?4, last_verified_at)
         WHERE id = ?5 AND veracity <> 'RETRACTED' AND forgotten_at IS NULL",
        params![
            enum_to_sql(&veracity)?,
            confidence.get(),
            now.to_rfc3339(),
            verified,
            &id
        ],
    )?;
    expect_one(
        tx,
        changed,
        memory_id,
        "a veracity, which a retracted or forgotten memory keeps",
    )
}

/// Supersede a current memory: currency `SUPERSEDED`, validity ended at
/// `valid_until`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown memory and
/// [`StoreError::InvalidTransition`] for one not active.
pub(crate) fn supersede(
    tx: &Transaction<'_>,
    memory_id: MemoryId,
    valid_until: Timestamp,
    now: Timestamp,
) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE memories SET currency = 'SUPERSEDED', valid_until = ?1, updated_at = ?2
         WHERE id = ?3 AND currency = 'ACTIVE'",
        params![
            valid_until.to_rfc3339(),
            now.to_rfc3339(),
            memory_id.to_string()
        ],
    )?;
    expect_one(
        tx,
        changed,
        memory_id,
        "SUPERSEDED, which only an active memory becomes",
    )
}

/// Expire a current memory.
///
/// # Errors
///
/// As [`supersede`].
pub(crate) fn expire(tx: &Transaction<'_>, memory_id: MemoryId, now: Timestamp) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE memories SET currency = 'EXPIRED', updated_at = ?1
         WHERE id = ?2 AND currency = 'ACTIVE'",
        params![now.to_rfc3339(), memory_id.to_string()],
    )?;
    expect_one(
        tx,
        changed,
        memory_id,
        "EXPIRED, which only an active memory becomes",
    )
}

/// Set a memory's retention tier and importance.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown memory and
/// [`StoreError::InvalidTransition`] for a forgotten one.
pub(crate) fn set_retention(
    tx: &Transaction<'_>,
    memory_id: MemoryId,
    tier: RetentionTier,
    importance: UnitInterval,
    now: Timestamp,
) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE memories SET retention_tier = ?1, importance = ?2, updated_at = ?3
         WHERE id = ?4 AND forgotten_at IS NULL",
        params![
            enum_to_sql(&tier)?,
            importance.get(),
            now.to_rfc3339(),
            memory_id.to_string()
        ],
    )?;
    expect_one(
        tx,
        changed,
        memory_id,
        "a retention, which a forgotten memory keeps",
    )
}

/// Forget: clear the words of a memory and of the proposals named, from every
/// store memory keeps, keeping identities. The artifacts that held the words
/// are purged by the caller.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown memory or proposal, and
/// [`StoreError::InvalidTransition`] for one already forgotten.
pub(crate) fn forget(
    tx: &Transaction<'_>,
    memory_id: Option<MemoryId>,
    proposals: &[MemoryProposalId],
    now: Timestamp,
) -> StoreResult<()> {
    if let Some(memory) = memory_id {
        let id = memory.to_string();
        let changed = tx.execute(
            "UPDATE memories SET content = '', forgotten_at = ?1, updated_at = ?1
             WHERE id = ?2 AND forgotten_at IS NULL",
            params![now.to_rfc3339(), &id],
        )?;
        expect_one(tx, changed, memory, "forgotten, which a memory is once")?;
        tx.execute("DELETE FROM memory_entities WHERE memory_id = ?1", [&id])?;
        tx.execute("DELETE FROM memory_tags WHERE memory_id = ?1", [&id])?;
        tx.execute(
            "UPDATE episode_details SET objective = '', approach = '', outcome = '',
                    failures = '[]', unresolved = '[]'
             WHERE memory_id = ?1",
            [&id],
        )?;
        unindex(tx, IndexOwner::Memory(memory))?;
    }
    for proposal in proposals {
        let id = proposal.to_string();
        let changed = tx.execute(
            "UPDATE memory_proposals SET proposed_content = '', rationale = '', forgotten_at = ?1
             WHERE id = ?2 AND forgotten_at IS NULL",
            params![now.to_rfc3339(), &id],
        )?;
        if changed != 1 {
            return match get_proposal(tx, *proposal)? {
                None => Err(StoreError::NotFound {
                    entity: PROPOSAL,
                    id,
                }),
                Some(_) => Err(StoreError::InvalidTransition {
                    entity: PROPOSAL,
                    id,
                    actual: "forgotten".to_owned(),
                    target: "forgotten, which a proposal is once",
                }),
            };
        }
        tx.execute(
            "DELETE FROM memory_proposal_entities WHERE proposal_id = ?1",
            [&id],
        )?;
        unindex(tx, IndexOwner::Proposal(*proposal))?;
    }
    Ok(())
}

/// Record a question to the person.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a question that contradicts itself and
/// [`StoreError::AlreadyExists`] for a second question about one proposal.
pub(crate) fn insert_question(
    tx: &Transaction<'_>,
    question: &MemoryScopeQuestion,
) -> StoreResult<()> {
    question.validate()?;
    tx.execute(
        "INSERT INTO memory_scope_questions (id, proposal_id, session_id, status, answer,
                                             asked_at, answered_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            question.id.to_string(),
            question.proposal_id.to_string(),
            question.session_id.to_string(),
            enum_to_sql(&question.status)?,
            question.answer.as_ref().map(enum_to_sql).transpose()?,
            question.asked_at.to_rfc3339(),
            question.answered_at.map(|at| at.to_rfc3339()),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error(QUESTION, question.id.to_string(), e))
}

/// Record the person's answer, and give the proposal the scope it names.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown question and
/// [`StoreError::InvalidTransition`] for one no longer pending.
pub(crate) fn answer_question(
    tx: &Transaction<'_>,
    question_id: MemoryScopeQuestionId,
    answer: ScopeAnswer,
    scope: &MemoryScope,
    now: Timestamp,
) -> StoreResult<()> {
    let id = question_id.to_string();
    let changed = tx.execute(
        "UPDATE memory_scope_questions SET status = 'ANSWERED', answer = ?1, answered_at = ?2
         WHERE id = ?3 AND status = 'PENDING'",
        params![enum_to_sql(&answer)?, now.to_rfc3339(), &id],
    )?;
    let question = get_question(tx, question_id)?.ok_or_else(|| StoreError::NotFound {
        entity: QUESTION,
        id: id.clone(),
    })?;
    if changed != 1 {
        return Err(StoreError::InvalidTransition {
            entity: QUESTION,
            id,
            actual: enum_to_sql(&question.status)?,
            target: "ANSWERED, which only a pending question becomes",
        });
    }
    insert_proposal_scope(tx, question.proposal_id, scope)
}

/// End a pending question unanswered.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown question and
/// [`StoreError::InvalidTransition`] for one no longer pending.
pub(crate) fn withdraw_question(
    tx: &Transaction<'_>,
    question_id: MemoryScopeQuestionId,
) -> StoreResult<()> {
    let id = question_id.to_string();
    let changed = tx.execute(
        "UPDATE memory_scope_questions SET status = 'WITHDRAWN'
         WHERE id = ?1 AND status = 'PENDING'",
        [&id],
    )?;
    if changed == 1 {
        return Ok(());
    }
    match get_question(tx, question_id)? {
        None => Err(StoreError::NotFound {
            entity: QUESTION,
            id,
        }),
        Some(found) => Err(StoreError::InvalidTransition {
            entity: QUESTION,
            id,
            actual: enum_to_sql(&found.status)?,
            target: "WITHDRAWN, which only a pending question becomes",
        }),
    }
}

/// Record what an episode memory summarizes.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] for a second episode over one range
/// and [`StoreError::MissingReference`] for a memory, session or event not
/// stored.
pub(crate) fn insert_episode(tx: &Transaction<'_>, episode: &EpisodeDetail) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO episode_details (memory_id, session_id, task_id, started_at, ended_at,
             objective, approach, outcome, failures, decision_memory_ids, artifact_ids,
             unresolved, first_event_id, last_event_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            episode.memory_id.to_string(),
            episode.session_id.to_string(),
            episode.task_id.map(|t| t.to_string()),
            episode.started_at.to_rfc3339(),
            episode.ended_at.to_rfc3339(),
            episode.objective,
            episode.approach,
            episode.outcome,
            json_to_sql("episode_details", "failures", &episode.failures)?,
            json_to_sql(
                "episode_details",
                "decision_memory_ids",
                &episode.decision_memory_ids
            )?,
            json_to_sql("episode_details", "artifact_ids", &episode.artifact_ids)?,
            json_to_sql("episode_details", "unresolved", &episode.unresolved)?,
            episode.first_event_id.to_string(),
            episode.last_event_id.to_string(),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error("episode", episode.memory_id.to_string(), e))
}

/// Record an embedding space.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a space that contradicts itself and
/// [`StoreError::AlreadyExists`] for one already stored.
pub(crate) fn insert_space(tx: &Transaction<'_>, space: &EmbeddingSpace) -> StoreResult<()> {
    space.validate()?;
    tx.execute(
        "INSERT INTO embedding_spaces (id, source, model, deployment, dimensions, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            space.id.to_string(),
            enum_to_sql(&space.source)?,
            space.model,
            space.deployment,
            i64::from(space.dimensions),
            space.created_at.to_rfc3339(),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error("embedding space", space.id.to_string(), e))
}

/// Record that memories were recalled: their access time and count.
///
/// # Errors
///
/// Returns the store's error.
pub(crate) fn record_access(
    tx: &Transaction<'_>,
    memories: &[MemoryId],
    now: Timestamp,
) -> StoreResult<()> {
    for memory in memories {
        tx.execute(
            "UPDATE memories SET last_accessed_at = ?1, access_count = access_count + 1
             WHERE id = ?2",
            params![now.to_rfc3339(), memory.to_string()],
        )?;
    }
    Ok(())
}

fn expect_one(
    tx: &Transaction<'_>,
    changed: usize,
    memory_id: MemoryId,
    target: &'static str,
) -> StoreResult<()> {
    if changed == 1 {
        return Ok(());
    }
    let id = memory_id.to_string();
    match get(tx, memory_id)? {
        None => Err(StoreError::NotFound { entity: MEMORY, id }),
        Some(found) => Err(StoreError::InvalidTransition {
            entity: MEMORY,
            id,
            actual: format!(
                "{}, {}{}",
                enum_to_sql(&found.veracity)?,
                enum_to_sql(&found.currency)?,
                if found.forgotten_at.is_some() {
                    ", forgotten"
                } else {
                    ""
                }
            ),
            target,
        }),
    }
}

fn index_text(tx: &Transaction<'_>, owner: IndexOwner, text: &str) -> StoreResult<()> {
    if text.is_empty() {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO memory_fts (owner_kind, owner_id, content) VALUES (?1, ?2, ?3)",
        params![owner.kind(), owner.id(), text],
    )?;
    Ok(())
}

fn unindex(tx: &Transaction<'_>, owner: IndexOwner) -> StoreResult<()> {
    tx.execute(
        "DELETE FROM memory_fts WHERE owner_kind = ?1 AND owner_id = ?2",
        params![owner.kind(), owner.id()],
    )?;
    tx.execute(
        "DELETE FROM memory_vectors WHERE owner_kind = ?1 AND owner_id = ?2",
        params![owner.kind(), owner.id()],
    )?;
    Ok(())
}

// ── The derived vector index ───────────────────────────────────────────────

/// Store a vector for an indexed memory or shadow proposal in `space`,
/// replacing one already there. Derived, so written outside any event, through
/// the database's single writer.
///
/// # Errors
///
/// Returns [`StoreError::MissingReference`] for a space not stored.
pub fn put_vector(
    db: &Database,
    owner: IndexOwner,
    space: EmbeddingSpaceId,
    vector: &[f32],
) -> StoreResult<()> {
    let bytes: Vec<u8> = vector.iter().flat_map(|v| v.to_le_bytes()).collect();
    // Only for what is still there: a forget that committed while this
    // vector was being computed must not have it written back.
    db.writer()
        .execute(
            "INSERT OR REPLACE INTO memory_vectors (owner_kind, owner_id, space_id, vector)
             SELECT ?1, ?2, ?3, ?4
             WHERE (?1 = 'MEMORY' AND EXISTS (SELECT 1 FROM memories
                                              WHERE id = ?2 AND forgotten_at IS NULL))
                OR (?1 = 'PROPOSAL' AND EXISTS (SELECT 1 FROM memory_proposals
                                                WHERE id = ?2 AND forgotten_at IS NULL))",
            params![owner.kind(), owner.id(), space.to_string(), bytes],
        )
        .map(|_| ())
        .map_err(|e| classify_insert_error("memory vector", owner.id(), e))
}

/// Every vector in `space`, with what it belongs to.
///
/// # Errors
///
/// Returns the store's error, or [`StoreError::CorruptRow`] for a vector whose
/// bytes are not whole numbers.
pub fn vectors(
    connection: &Connection,
    space: EmbeddingSpaceId,
) -> StoreResult<Vec<(IndexOwner, Vec<f32>)>> {
    let mut statement = connection
        .prepare("SELECT owner_kind, owner_id, vector FROM memory_vectors WHERE space_id = ?1")?;
    let mut rows = statement.query([space.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let kind: String = column(row, 0)?;
        let id: String = column(row, 1)?;
        let bytes: Vec<u8> = column(row, 2)?;
        let (whole, rest) = bytes.as_chunks::<4>();
        if !rest.is_empty() {
            return Err(StoreError::corrupt(
                "memory_vectors",
                "vector",
                "not whole f32s",
            ));
        }
        let vector = whole.iter().map(|c| f32::from_le_bytes(*c)).collect();
        out.push((IndexOwner::from_parts(&kind, &id)?, vector));
    }
    Ok(out)
}

/// Drop every vector of `space`, before a rebuild.
///
/// # Errors
///
/// Returns the store's error.
pub fn clear_vectors(db: &Database, space: EmbeddingSpaceId) -> StoreResult<u64> {
    let removed = db.writer().execute(
        "DELETE FROM memory_vectors WHERE space_id = ?1",
        [space.to_string()],
    )?;
    Ok(removed as u64)
}

// ── Reads ──────────────────────────────────────────────────────────────────

/// Every memory's identity, newest first: what a person's listing pages
/// through. Whose each is, and what a filter keeps, are the caller's to decide.
///
/// # Errors
///
/// Returns the store's error.
pub fn ids_newest_first(connection: &Connection) -> StoreResult<Vec<MemoryId>> {
    let mut statement =
        connection.prepare("SELECT id FROM memories ORDER BY created_at DESC, rowid DESC")?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let raw: String = column(row, 0)?;
        out.push(id_from_sql("memories", "id", &raw)?);
    }
    Ok(out)
}

/// One memory by identity.
///
/// # Errors
///
/// Returns the store's error, or [`StoreError::CorruptRow`] for a row that does
/// not read back.
pub fn get(connection: &Connection, memory_id: MemoryId) -> StoreResult<Option<Memory>> {
    let row = connection
        .query_row(
            &format!("SELECT {MEMORY_COLUMNS} FROM memories WHERE id = ?1"),
            [memory_id.to_string()],
            |row| Ok(raw_memory(row)),
        )
        .optional()?;
    row.map(|raw| hydrate_memory(connection, raw?)).transpose()
}

/// Every memory eligible in `situation`: each binding it carries is among the
/// situation's. With `current_only`, only memories current at `now`.
///
/// # Errors
///
/// As [`get`].
pub fn eligible(
    connection: &Connection,
    situation: &[ScopeBinding],
    current_only: bool,
    now: Timestamp,
) -> StoreResult<Vec<Memory>> {
    // A memory is ineligible if any binding it carries is missing from the
    // situation. Asked of SQL directly, so no row outside the scope is read.
    let mut clauses = Vec::new();
    let mut values: Vec<String> = Vec::new();
    for binding in situation {
        values.push(enum_to_sql(&binding.kind())?);
        let kind_index = values.len();
        match binding.id() {
            Some(id) => {
                values.push(id);
                clauses.push(format!(
                    "(b.kind = ?{kind_index} AND b.scope_id = ?{})",
                    values.len()
                ));
            }
            None => clauses.push(format!("(b.kind = ?{kind_index} AND b.scope_id IS NULL)")),
        }
    }
    let matched = if clauses.is_empty() {
        "0".to_owned()
    } else {
        clauses.join(" OR ")
    };
    let sql = format!(
        "SELECT {MEMORY_COLUMNS} FROM memories m
         WHERE NOT EXISTS (
             SELECT 1 FROM memory_scope_bindings b
             WHERE b.memory_id = m.id AND b.kind <> 'GLOBAL' AND NOT ({matched})
         )
         ORDER BY m.created_at, m.id"
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query(rusqlite::params_from_iter(values.iter()))?;
    let mut raws = Vec::new();
    while let Some(row) = rows.next()? {
        raws.push(raw_memory(row)?);
    }
    drop(rows);
    let mut out = Vec::new();
    for raw in raws {
        let memory = hydrate_memory(connection, raw)?;
        debug_assert!(memory.scope.eligible_in(situation));
        if !current_only || memory.is_current_at(now) {
            out.push(memory);
        }
    }
    Ok(out)
}

/// The memories a full-text query matches, with their BM25 rank (lower is
/// better), at most `limit`. Memories and shadow proposals alike; eligibility
/// is the caller's to apply.
///
/// # Errors
///
/// Returns the store's error.
pub fn search_text(
    connection: &Connection,
    query: &str,
    limit: usize,
) -> StoreResult<Vec<(IndexOwner, f64)>> {
    let Some(expression) = fts_expression(query) else {
        return Ok(Vec::new());
    };
    let mut statement = connection.prepare(
        "SELECT owner_kind, owner_id, bm25(memory_fts) FROM memory_fts
         WHERE memory_fts MATCH ?1 ORDER BY bm25(memory_fts) LIMIT ?2",
    )?;
    let mut rows = statement.query(params![expression, limit as i64])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let kind: String = column(row, 0)?;
        let id: String = column(row, 1)?;
        let rank: f64 = column(row, 2)?;
        out.push((IndexOwner::from_parts(&kind, &id)?, rank));
    }
    Ok(out)
}

/// An FTS5 expression for free text: each word quoted, so nothing a person
/// or a model types is read as query syntax, joined by `OR`.
fn fts_expression(query: &str) -> Option<String> {
    let words: Vec<String> = query
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
        .filter(|w| w.chars().count() >= 2)
        .take(32)
        .map(|w| format!("\"{}\"", w.replace('"', "")))
        .collect();
    (!words.is_empty()).then(|| words.join(" OR "))
}

/// One proposal by identity.
///
/// # Errors
///
/// As [`get`].
pub fn get_proposal(
    connection: &Connection,
    proposal_id: MemoryProposalId,
) -> StoreResult<Option<MemoryProposal>> {
    let row = connection
        .query_row(
            &format!("SELECT {PROPOSAL_COLUMNS} FROM memory_proposals WHERE id = ?1"),
            [proposal_id.to_string()],
            |row| Ok(raw_proposal(row)),
        )
        .optional()?;
    row.map(|raw| hydrate_proposal(connection, raw?))
        .transpose()
}

/// The proposals whose sources are events of `session`, in order, with
/// `status` if given.
///
/// # Errors
///
/// As [`get`].
pub fn proposals_for_session(
    connection: &Connection,
    session: SessionId,
    status: Option<ProposalStatus>,
) -> StoreResult<Vec<MemoryProposal>> {
    let mut statement = connection.prepare(&format!(
        "SELECT DISTINCT {cols} FROM memory_proposals p
         JOIN memory_proposal_sources s ON s.proposal_id = p.id
         JOIN events e ON e.id = s.event_id
         WHERE e.session_id = ?1 AND (?2 IS NULL OR p.status = ?2)
         ORDER BY p.created_at, p.id",
        cols = PROPOSAL_COLUMNS
            .split(", ")
            .map(|c| format!("p.{c}"))
            .collect::<Vec<_>>()
            .join(", ")
    ))?;
    let status = status.as_ref().map(enum_to_sql).transpose()?;
    let mut rows = statement.query(params![session.to_string(), status])?;
    let mut raws = Vec::new();
    while let Some(row) = rows.next()? {
        raws.push(raw_proposal(row)?);
    }
    drop(rows);
    raws.into_iter()
        .map(|raw| hydrate_proposal(connection, raw))
        .collect()
}

/// Every shadow proposal eligible in `situation`.
///
/// # Errors
///
/// As [`get`].
pub fn shadow_eligible(
    connection: &Connection,
    situation: &[ScopeBinding],
) -> StoreResult<Vec<MemoryProposal>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {PROPOSAL_COLUMNS} FROM memory_proposals
         WHERE status = 'SHADOW' AND forgotten_at IS NULL ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([])?;
    let mut raws = Vec::new();
    while let Some(row) = rows.next()? {
        raws.push(raw_proposal(row)?);
    }
    drop(rows);
    let mut out = Vec::new();
    for raw in raws {
        let proposal = hydrate_proposal(connection, raw)?;
        if proposal
            .proposed_scope
            .as_ref()
            .is_some_and(|scope| scope.eligible_in(situation))
        {
            out.push(proposal);
        }
    }
    Ok(out)
}

/// A memory's evidence.
///
/// # Errors
///
/// As [`get`].
pub fn evidence(connection: &Connection, memory_id: MemoryId) -> StoreResult<Vec<MemoryEvidence>> {
    let mut statement = connection.prepare(
        "SELECT evidence_kind, evidence_id, relation, authority, independent_family_id, weight
         FROM memory_evidence WHERE memory_id = ?1 ORDER BY rowid",
    )?;
    let mut rows = statement.query([memory_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let kind: String = column(row, 0)?;
        let raw_id: String = column(row, 1)?;
        let evidence = match kind.as_str() {
            "EVENT" => EvidenceRef::Event(id_from_sql("memory_evidence", "evidence_id", &raw_id)?),
            "ARTIFACT" => {
                EvidenceRef::Artifact(id_from_sql("memory_evidence", "evidence_id", &raw_id)?)
            }
            "MEMORY" => {
                EvidenceRef::Memory(id_from_sql("memory_evidence", "evidence_id", &raw_id)?)
            }
            other => {
                return Err(StoreError::corrupt(
                    "memory_evidence",
                    "evidence_kind",
                    format!("{other:?}"),
                ));
            }
        };
        let weight: Option<f64> = column(row, 5)?;
        out.push(MemoryEvidence {
            memory_id,
            evidence,
            relation: enum_from_sql("memory_evidence", "relation", &column::<String>(row, 2)?)?,
            authority: enum_from_sql("memory_evidence", "authority", &column::<String>(row, 3)?)?,
            independent_family_id: column(row, 4)?,
            weight: weight.map(unit("memory_evidence", "weight")).transpose()?,
        });
    }
    Ok(out)
}

/// Every memory changed, or contradicted, at or after `since`: what may
/// have stopped being current since a session recalled it, which mining
/// reads back to the sessions that did.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored identity cannot be
/// decoded.
pub fn changed_since(connection: &Connection, since: Timestamp) -> StoreResult<Vec<MemoryId>> {
    let mut statement = connection.prepare(
        "SELECT id FROM memories WHERE updated_at >= ?1
         UNION SELECT source_memory_id FROM memory_relations
               WHERE relation = 'CONTRADICTS' AND created_at >= ?1
         UNION SELECT target_memory_id FROM memory_relations
               WHERE relation = 'CONTRADICTS' AND created_at >= ?1",
    )?;
    let mut rows = statement.query([since.to_rfc3339()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(id_from_sql("memories", "id", &row.get::<_, String>(0)?)?);
    }
    Ok(out)
}

/// The relations a memory takes part in, from it or to it.
///
/// # Errors
///
/// As [`get`].
pub fn relations(connection: &Connection, memory_id: MemoryId) -> StoreResult<Vec<MemoryRelation>> {
    let mut statement = connection.prepare(
        "SELECT source_memory_id, relation, target_memory_id, created_at, source_event_id
         FROM memory_relations WHERE source_memory_id = ?1 OR target_memory_id = ?1
         ORDER BY created_at, rowid",
    )?;
    let mut rows = statement.query([memory_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(MemoryRelation {
            source_memory_id: id_from_sql(
                "memory_relations",
                "source_memory_id",
                &column::<String>(row, 0)?,
            )?,
            relation: enum_from_sql("memory_relations", "relation", &column::<String>(row, 1)?)?,
            target_memory_id: id_from_sql(
                "memory_relations",
                "target_memory_id",
                &column::<String>(row, 2)?,
            )?,
            created_at: timestamp_from_sql(
                "memory_relations",
                "created_at",
                &column::<String>(row, 3)?,
            )?,
            source_event_id: id_from_sql::<EventId>(
                "memory_relations",
                "source_event_id",
                &column::<String>(row, 4)?,
            )?,
        });
    }
    Ok(out)
}

/// The curations of a proposal, in order.
///
/// # Errors
///
/// As [`get`].
pub fn curations(
    connection: &Connection,
    proposal_id: MemoryProposalId,
) -> StoreResult<Vec<MemoryCuration>> {
    let mut statement = connection.prepare(
        "SELECT id, action, curator, curator_version, memory_id, reason, decided_at
         FROM memory_curations WHERE proposal_id = ?1 ORDER BY decided_at, rowid",
    )?;
    let mut rows = statement.query([proposal_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(MemoryCuration {
            id: id_from_sql::<MemoryCurationId>(
                "memory_curations",
                "id",
                &column::<String>(row, 0)?,
            )?,
            proposal_id,
            action: enum_from_sql::<CurationAction>(
                "memory_curations",
                "action",
                &column::<String>(row, 1)?,
            )?,
            curator: enum_from_sql("memory_curations", "curator", &column::<String>(row, 2)?)?,
            curator_version: column(row, 3)?,
            memory_id: opt_id_from_sql("memory_curations", "memory_id", opt_text(row, 4)?)?,
            reason: column(row, 5)?,
            decided_at: timestamp_from_sql(
                "memory_curations",
                "decided_at",
                &column::<String>(row, 6)?,
            )?,
        });
    }
    Ok(out)
}

/// A question by identity.
///
/// # Errors
///
/// As [`get`].
pub fn get_question(
    connection: &Connection,
    question_id: MemoryScopeQuestionId,
) -> StoreResult<Option<MemoryScopeQuestion>> {
    questions_where(connection, "id = ?1", &question_id.to_string()).map(|mut q| q.pop())
}

/// A session's questions still waiting for the person.
///
/// # Errors
///
/// As [`get`].
pub fn pending_questions(
    connection: &Connection,
    session: SessionId,
) -> StoreResult<Vec<MemoryScopeQuestion>> {
    questions_where(
        connection,
        "session_id = ?1 AND status = 'PENDING'",
        &session.to_string(),
    )
}

fn questions_where(
    connection: &Connection,
    clause: &str,
    value: &str,
) -> StoreResult<Vec<MemoryScopeQuestion>> {
    let mut statement = connection.prepare(&format!(
        "SELECT id, proposal_id, session_id, status, answer, asked_at, answered_at
         FROM memory_scope_questions WHERE {clause} ORDER BY asked_at, id"
    ))?;
    let mut rows = statement.query([value])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        const T: &str = "memory_scope_questions";
        out.push(MemoryScopeQuestion {
            id: id_from_sql(T, "id", &column::<String>(row, 0)?)?,
            proposal_id: id_from_sql(T, "proposal_id", &column::<String>(row, 1)?)?,
            session_id: id_from_sql(T, "session_id", &column::<String>(row, 2)?)?,
            status: enum_from_sql::<ScopeQuestionStatus>(T, "status", &column::<String>(row, 3)?)?,
            answer: opt_text(row, 4)?
                .map(|a| enum_from_sql(T, "answer", &a))
                .transpose()?,
            asked_at: timestamp_from_sql(T, "asked_at", &column::<String>(row, 5)?)?,
            answered_at: opt_timestamp_from_sql(T, "answered_at", opt_text(row, 6)?)?,
        });
    }
    Ok(out)
}

/// The episode over a session's range, if one was made.
///
/// # Errors
///
/// As [`get`].
pub fn episode_for_range(
    connection: &Connection,
    session: SessionId,
    first: EventId,
    last: EventId,
) -> StoreResult<Option<MemoryId>> {
    connection
        .query_row(
            "SELECT memory_id FROM episode_details
             WHERE session_id = ?1 AND first_event_id = ?2 AND last_event_id = ?3",
            params![session.to_string(), first.to_string(), last.to_string()],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .map(|raw| id_from_sql("episode_details", "memory_id", &raw))
        .transpose()
}

/// A session's latest episode, if any: the one a later consolidation would
/// supersede.
///
/// # Errors
///
/// As [`get`].
pub fn latest_episode(
    connection: &Connection,
    session: SessionId,
) -> StoreResult<Option<EpisodeDetail>> {
    let mut statement = connection.prepare(
        "SELECT d.memory_id, d.task_id, d.started_at, d.ended_at, d.objective, d.approach,
                d.outcome, d.failures, d.decision_memory_ids, d.artifact_ids, d.unresolved,
                d.first_event_id, d.last_event_id
         FROM episode_details d JOIN memories m ON m.id = d.memory_id
         WHERE d.session_id = ?1 AND m.currency = 'ACTIVE'
         ORDER BY d.ended_at DESC, d.rowid DESC LIMIT 1",
    )?;
    let mut rows = statement.query([session.to_string()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    const T: &str = "episode_details";
    Ok(Some(EpisodeDetail {
        memory_id: id_from_sql(T, "memory_id", &column::<String>(row, 0)?)?,
        session_id: session,
        task_id: opt_id_from_sql(T, "task_id", opt_text(row, 1)?)?,
        started_at: timestamp_from_sql(T, "started_at", &column::<String>(row, 2)?)?,
        ended_at: timestamp_from_sql(T, "ended_at", &column::<String>(row, 3)?)?,
        objective: column(row, 4)?,
        approach: column(row, 5)?,
        outcome: column(row, 6)?,
        failures: json_from_sql(T, "failures", &column::<String>(row, 7)?)?,
        decision_memory_ids: json_from_sql(T, "decision_memory_ids", &column::<String>(row, 8)?)?,
        artifact_ids: json_from_sql(T, "artifact_ids", &column::<String>(row, 9)?)?,
        unresolved: json_from_sql(T, "unresolved", &column::<String>(row, 10)?)?,
        first_event_id: id_from_sql(T, "first_event_id", &column::<String>(row, 11)?)?,
        last_event_id: id_from_sql(T, "last_event_id", &column::<String>(row, 12)?)?,
    }))
}

/// The embedding space of a model and deployment, if one began.
///
/// # Errors
///
/// As [`get`].
pub fn find_space(
    connection: &Connection,
    source: oath_core::memory::EmbeddingSource,
    model: &str,
    deployment: &str,
    dimensions: u32,
) -> StoreResult<Option<EmbeddingSpace>> {
    let mut statement = connection.prepare(
        "SELECT id, created_at FROM embedding_spaces
         WHERE source = ?1 AND model = ?2 AND deployment = ?3 AND dimensions = ?4",
    )?;
    let mut rows = statement.query(params![
        enum_to_sql(&source)?,
        model,
        deployment,
        i64::from(dimensions)
    ])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    Ok(Some(EmbeddingSpace {
        id: id_from_sql("embedding_spaces", "id", &column::<String>(row, 0)?)?,
        source,
        model: model.to_owned(),
        deployment: deployment.to_owned(),
        dimensions,
        created_at: timestamp_from_sql(
            "embedding_spaces",
            "created_at",
            &column::<String>(row, 1)?,
        )?,
    }))
}

// ── Row mapping ─────────────────────────────────────────────────────────────

struct RawMemory {
    memory: Memory,
}

fn unit(table: &'static str, column: &'static str) -> impl Fn(f64) -> StoreResult<UnitInterval> {
    move |value| UnitInterval::new(value).map_err(|e| StoreError::corrupt(table, column, e))
}

fn raw_memory(row: &rusqlite::Row<'_>) -> StoreResult<RawMemory> {
    const T: &str = "memories";
    Ok(RawMemory {
        memory: Memory {
            id: id_from_sql(T, "id", &column::<String>(row, 0)?)?,
            r#type: enum_from_sql(T, "type", &column::<String>(row, 1)?)?,
            subtype: opt_text(row, 2)?,
            content: column(row, 3)?,
            // Filled from the bindings table by `hydrate_memory`.
            scope: MemoryScope::global(),
            importance: unit(T, "importance")(column(row, 4)?)?,
            confidence: unit(T, "confidence")(column(row, 5)?)?,
            authority: enum_from_sql::<EvidenceAuthority>(
                T,
                "authority",
                &column::<String>(row, 6)?,
            )?,
            veracity: enum_from_sql(T, "veracity", &column::<String>(row, 7)?)?,
            currency: enum_from_sql(T, "currency", &column::<String>(row, 8)?)?,
            retention_tier: enum_from_sql(T, "retention_tier", &column::<String>(row, 9)?)?,
            retrieval_priority: unit(T, "retrieval_priority")(column(row, 10)?)?,
            visibility: enum_from_sql(T, "visibility", &column::<String>(row, 11)?)?,
            valid_from: opt_timestamp_from_sql(T, "valid_from", opt_text(row, 12)?)?,
            valid_until: opt_timestamp_from_sql(T, "valid_until", opt_text(row, 13)?)?,
            last_verified_at: opt_timestamp_from_sql(T, "last_verified_at", opt_text(row, 14)?)?,
            created_at: timestamp_from_sql(T, "created_at", &column::<String>(row, 15)?)?,
            updated_at: timestamp_from_sql(T, "updated_at", &column::<String>(row, 16)?)?,
            last_accessed_at: opt_timestamp_from_sql(T, "last_accessed_at", opt_text(row, 17)?)?,
            access_count: u64_from_sql(T, "access_count", column(row, 18)?)?,
            entities: Vec::new(),
            tags: Vec::new(),
            created_by: enum_from_sql(T, "created_by", &column::<String>(row, 19)?)?,
            curator_version: opt_text(row, 20)?,
            forgotten_at: opt_timestamp_from_sql(T, "forgotten_at", opt_text(row, 21)?)?,
        },
    })
}

fn hydrate_memory(connection: &Connection, raw: RawMemory) -> StoreResult<Memory> {
    let mut memory = raw.memory;
    let id = memory.id.to_string();
    memory.scope = scope_of(connection, "memory_scope_bindings", "memory_id", &id)?
        .ok_or_else(|| StoreError::corrupt("memory_scope_bindings", "memory_id", "no binding"))?;
    memory.entities = strings(
        connection,
        "SELECT entity FROM memory_entities WHERE memory_id = ?1 ORDER BY entity",
        &id,
    )?;
    memory.tags = strings(
        connection,
        "SELECT tag FROM memory_tags WHERE memory_id = ?1 ORDER BY tag",
        &id,
    )?;
    Ok(memory)
}

fn scope_of(
    connection: &Connection,
    table: &'static str,
    key: &str,
    id: &str,
) -> StoreResult<Option<MemoryScope>> {
    let mut statement = connection.prepare(&format!(
        "SELECT kind, scope_id FROM {table} WHERE {key} = ?1"
    ))?;
    let mut rows = statement.query([id])?;
    let mut bindings = Vec::new();
    while let Some(row) = rows.next()? {
        let kind: ScopeKind = enum_from_sql(table, "kind", &column::<String>(row, 0)?)?;
        let scope_id = opt_text(row, 1)?;
        bindings.push(
            ScopeBinding::from_parts(kind, scope_id.as_deref())
                .map_err(|e| StoreError::corrupt(table, "scope_id", e))?,
        );
    }
    if bindings.is_empty() {
        return Ok(None);
    }
    MemoryScope::new(bindings)
        .map(Some)
        .map_err(|e| StoreError::corrupt(table, "kind", e))
}

fn strings(connection: &Connection, sql: &str, id: &str) -> StoreResult<Vec<String>> {
    let mut statement = connection.prepare(sql)?;
    let rows = statement.query_map([id], |row| row.get::<_, String>(0))?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

fn raw_proposal(row: &rusqlite::Row<'_>) -> StoreResult<MemoryProposal> {
    const T: &str = "memory_proposals";
    Ok(MemoryProposal {
        id: id_from_sql(T, "id", &column::<String>(row, 0)?)?,
        proposed_by: enum_from_sql(T, "proposed_by", &column::<String>(row, 1)?)?,
        source_events: Vec::new(),
        proposed_type: enum_from_sql(T, "proposed_type", &column::<String>(row, 2)?)?,
        proposed_content: column(row, 3)?,
        proposed_scope: None,
        proposed_entities: Vec::new(),
        authority: enum_from_sql(T, "authority", &column::<String>(row, 4)?)?,
        rationale: column(row, 5)?,
        status: enum_from_sql(T, "status", &column::<String>(row, 6)?)?,
        memory_id: opt_id_from_sql(T, "memory_id", opt_text(row, 7)?)?,
        created_at: timestamp_from_sql(T, "created_at", &column::<String>(row, 8)?)?,
        decided_at: opt_timestamp_from_sql(T, "decided_at", opt_text(row, 9)?)?,
        forgotten_at: opt_timestamp_from_sql(T, "forgotten_at", opt_text(row, 10)?)?,
    })
}

fn hydrate_proposal(
    connection: &Connection,
    mut proposal: MemoryProposal,
) -> StoreResult<MemoryProposal> {
    let id = proposal.id.to_string();
    proposal.source_events = strings(
        connection,
        "SELECT event_id FROM memory_proposal_sources WHERE proposal_id = ?1 ORDER BY position",
        &id,
    )?
    .iter()
    .map(|raw| id_from_sql("memory_proposal_sources", "event_id", raw))
    .collect::<StoreResult<_>>()?;
    proposal.proposed_scope = scope_of(
        connection,
        "memory_proposal_scope_bindings",
        "proposal_id",
        &id,
    )?;
    proposal.proposed_entities = strings(
        connection,
        "SELECT entity FROM memory_proposal_entities WHERE proposal_id = ?1 ORDER BY entity",
        &id,
    )?;
    Ok(proposal)
}

// ── What the memory service reads of the ledger ────────────────────────────

/// An event a proposal cites, as much of it as decides the evidence edge's
/// authority and family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceEvent {
    /// The event.
    pub id: EventId,
    /// Its durable type.
    pub event_type: String,
    /// Its stream's kind, as stored.
    pub stream_kind: String,
    /// Its stream's identity.
    pub stream_id: String,
    /// The principal it was recorded for, if any.
    pub principal_id: Option<oath_core::ids::PrincipalId>,
    /// The session it belongs to, if any.
    pub session_id: Option<SessionId>,
    /// For an event on an operation's stream, the operation's kind: what
    /// says whether its observation is a tool's or another agent's words.
    pub operation_kind: Option<String>,
    /// The evidence authority an operation's completion recorded, when it
    /// recorded one: a Python execution's whose calls returned a third
    /// party's words, which a memory citing it never rises above.
    pub recorded_authority: Option<oath_core::authority::EvidenceAuthority>,
}

/// The events `ids` name, in the order given; one not in the ledger is left
/// out.
///
/// # Errors
///
/// As [`get`].
pub fn source_events(connection: &Connection, ids: &[EventId]) -> StoreResult<Vec<SourceEvent>> {
    let mut statement = connection.prepare(
        "SELECT type, stream_kind, stream_id, principal_id, session_id,
                json_extract(payload, '$.evidence_authority')
         FROM events WHERE id = ?1",
    )?;
    let mut out = Vec::new();
    for id in ids {
        let row = statement
            .query_row([id.to_string()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                ))
            })
            .optional()?;
        if let Some((event_type, stream_kind, stream_id, principal, session, recorded)) = row {
            // Only an operation's completion records one; anything else in
            // that place is not an authority this reads.
            let recorded_authority = match recorded {
                Some(word) if event_type == "operation.completed" => Some(
                    serde_json::from_value(serde_json::Value::String(word))
                        .map_err(|e| StoreError::corrupt("events", "payload", e))?,
                ),
                _ => None,
            };
            let operation_kind = if stream_kind == "OPERATION" {
                connection
                    .query_row(
                        "SELECT kind FROM operations WHERE id = ?1",
                        [&stream_id],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?
            } else {
                None
            };
            out.push(SourceEvent {
                id: *id,
                event_type,
                stream_kind,
                stream_id,
                principal_id: opt_id_from_sql("events", "principal_id", principal)?,
                session_id: opt_id_from_sql("events", "session_id", session)?,
                operation_kind,
                recorded_authority,
            });
        }
    }
    Ok(out)
}

/// The first and last events of a session's own work, for consolidation:
/// memory's own events, the session's close with what it causes (its root
/// agent's end), and a host workload's model calls (a curator's, with no turn)
/// are left out, so that consolidating, recalling, curating or closing does not
/// lengthen the range a later consolidation sees. So is its setup: its
/// creation, and the grants the host's configuration issues and revokes for its
/// root, uncaused and outside any turn, so a session that has done nothing yet
/// has no work to consolidate. And so is what an undo undid, each of its
/// [`undone_spans`].
///
/// # Errors
///
/// As [`get`].
pub fn work_range(
    connection: &Connection,
    session: SessionId,
) -> StoreResult<Option<(EventId, EventId)>> {
    // A session an undo took back is never learned within what the undo
    // undid: its undone turns never are, and what the session did before
    // them, or after its person brought it back, is.
    let undone = spans_json(&undone_spans(connection, session)?);
    let bound = |order: &str| -> StoreResult<Option<EventId>> {
        connection
            .query_row(
                &format!(
                    "SELECT id FROM events
                     WHERE session_id = ?1
                       AND NOT EXISTS (SELECT 1 FROM json_each(?2) u
                                       WHERE (events.global_seq > json_extract(u.value, '$[0]')
                                              AND events.global_seq <= json_extract(u.value, '$[1]'))
                                          OR events.causation_id IN
                                             (SELECT r.id FROM events r
                                              WHERE r.type IN ('workspace.restore.started', 'workspace.restored')
                                                AND json_extract(r.payload, '$.restore_id')
                                                    = json_extract(u.value, '$[2]')
                                              UNION
                                              SELECT r.causation_id FROM events r
                                              WHERE r.type = 'workspace.restored'
                                                AND json_extract(r.payload, '$.restore_id')
                                                    = json_extract(u.value, '$[2]')))
                       AND type NOT LIKE 'memory.%' AND type <> 'session.closed'
                       AND NOT (turn_id IS NULL AND (type LIKE 'context.%' OR type LIKE 'inference.%'))
                       AND NOT (causation_id IS NOT NULL AND causation_id IN
                                (SELECT id FROM events WHERE session_id = ?1 AND type = 'session.closed'))
                       AND type <> 'session.created'
                       AND NOT (turn_id IS NULL AND causation_id IS NULL AND type LIKE 'capability.grant.%')
                     ORDER BY global_seq {order} LIMIT 1"
                ),
                params![session.to_string(), undone],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .map(|raw| id_from_sql("events", "id", &raw))
            .transpose()
    };
    Ok(bound("ASC")?.zip(bound("DESC")?))
}

/// What one undo took back of a session's history: its events after the undo's
/// checkpoint cut, through the undo's completion, its `workspace.restored`.
/// What the session did before the cut the undo kept, and what it did after the
/// completion, once its person brought it back with `session.unarchive`, is its
/// own work again; neither is undone. What the undo itself caused in the
/// session is the undo's wherever it lies, and so is what the act that
/// completed it caused there: a host's start that completes an undo a killed
/// host left open sweeps the session's grants after the completion, each caused
/// by its `recovery.started`. [`work_range`] leaves those out by their cause,
/// and nothing else reads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UndoneSpan {
    /// The undo.
    pub restore_id: oath_core::ids::RestoreId,
    /// Its checkpoint's cut: the span begins after it.
    pub cut: oath_core::event::GlobalSeq,
    /// Its completion's position, the span's last; the ledger's end where
    /// a completed undo has no `workspace.restored`, which no host
    /// commits, so a span read so fails closed.
    pub through: oath_core::event::GlobalSeq,
    /// Its `workspace.restored`, which a rejection of what the span holds
    /// is caused by, and by which a redo's revival finds that rejection.
    pub completed: Option<EventId>,
}

impl UndoneSpan {
    /// Whether the ledger position `seq` lies in the span.
    #[must_use]
    pub fn covers(&self, seq: oath_core::event::GlobalSeq) -> bool {
        seq > self.cut && seq <= self.through
    }
}

/// The spans of `session`'s history undone, earliest cut first: one for each
/// `COMPLETED` undo that reversed any of the session's spans and was not itself
/// redone. None where no such undo is. A restore still unsettled undoes nothing
/// yet: idle consolidation passes such a session by
/// ([`archived_owing_consolidation`]).
///
/// # Errors
///
/// As [`get`].
pub fn undone_spans(connection: &Connection, session: SessionId) -> StoreResult<Vec<UndoneSpan>> {
    let mut statement = connection.prepare(
        "SELECT c.at_global_seq, j.id,
                (SELECT w.global_seq FROM events w
                 WHERE w.type = 'workspace.restored'
                   AND json_extract(w.payload, '$.restore_id') = j.id),
                (SELECT w.id FROM events w
                 WHERE w.type = 'workspace.restored'
                   AND json_extract(w.payload, '$.restore_id') = j.id)
         FROM restore_journals j
         JOIN runtime_checkpoints c ON c.id = j.checkpoint_id
         WHERE j.status = 'COMPLETED' AND j.target <> 'RESTORE'
           AND EXISTS (SELECT 1 FROM restore_journal_points jp
                       JOIN restore_points p ON p.id = jp.restore_point_id
                       WHERE jp.journal_id = j.id AND p.session_id = ?1)
           AND NOT EXISTS (SELECT 1 FROM restore_journals r
                           WHERE r.target_restore_id = j.id AND r.status = 'COMPLETED')
         ORDER BY c.at_global_seq, j.id",
    )?;
    let mut rows = statement.query([session.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let cut: i64 = row.get(0)?;
        let restore: String = column(row, 1)?;
        let through: Option<i64> = row.get(2)?;
        let completed = opt_text(row, 3)?;
        out.push(UndoneSpan {
            restore_id: id_from_sql("restore_journals", "id", &restore)?,
            cut: oath_core::event::GlobalSeq::new(u64::try_from(cut).unwrap_or(0)),
            through: oath_core::event::GlobalSeq::new(
                through.map_or(u64::MAX, |seq| u64::try_from(seq).unwrap_or(u64::MAX)),
            ),
            completed: completed
                .map(|raw| id_from_sql("events", "id", &raw))
                .transpose()?,
        });
    }
    Ok(out)
}

/// The spans as SQL reads them: a JSON array of `[cut, through, restore]`.
fn spans_json(spans: &[UndoneSpan]) -> String {
    let triples: Vec<serde_json::Value> = spans
        .iter()
        .map(|span| {
            serde_json::json!([
                i64::try_from(span.cut.get()).unwrap_or(i64::MAX),
                i64::try_from(span.through.get()).unwrap_or(i64::MAX),
                span.restore_id.to_string(),
            ])
        })
        .collect();
    serde_json::Value::Array(triples).to_string()
}

/// The earliest cut among [`undone_spans`], with its undo: where what the
/// session kept before any undo ends. `None` where no undo took it back.
///
/// # Errors
///
/// As [`get`].
pub fn undo_bound(
    connection: &Connection,
    session: SessionId,
) -> StoreResult<Option<(oath_core::event::GlobalSeq, oath_core::ids::RestoreId)>> {
    Ok(undone_spans(connection, session)?
        .first()
        .map(|span| (span.cut, span.restore_id)))
}

/// The first of `spans` holding an event `proposal` cites: a proposal an
/// undone turn's evidence made, which an undo's consolidation rejects. `None`
/// where it cites none of theirs.
///
/// # Errors
///
/// As [`get`].
pub fn undone_source(
    connection: &Connection,
    proposal: MemoryProposalId,
    spans: &[UndoneSpan],
) -> StoreResult<Option<UndoneSpan>> {
    if spans.is_empty() {
        return Ok(None);
    }
    let mut statement = connection.prepare(
        "SELECT e.global_seq FROM memory_proposal_sources s JOIN events e ON e.id = s.event_id
         WHERE s.proposal_id = ?1 ORDER BY e.global_seq",
    )?;
    let seqs = statement
        .query_map([proposal.to_string()], |row| row.get::<_, i64>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(seqs.into_iter().find_map(|seq| {
        let seq = oath_core::event::GlobalSeq::new(u64::try_from(seq).unwrap_or(0));
        spans.iter().find(|span| span.covers(seq)).copied()
    }))
}

/// A session's proposals still undecided: those `PROPOSED`, then those
/// `SHADOW`, as [`proposals_for_session`] gives each.
///
/// # Errors
///
/// As [`get`].
pub fn undecided_proposals(
    connection: &Connection,
    session: SessionId,
) -> StoreResult<Vec<MemoryProposal>> {
    let mut all = proposals_for_session(connection, session, Some(ProposalStatus::Proposed))?;
    all.extend(proposals_for_session(
        connection,
        session,
        Some(ProposalStatus::Shadow),
    )?);
    Ok(all)
}

/// The rejections of `session`'s proposals an undo caused that a redo has
/// since undone, each not yet proposed again, oldest first, with the
/// proposal each rejected: a rejection an undo caused is the `memory.curated`
/// rejecting caused by that undo's `workspace.restored`; one proposed again is
/// the cause of a `memory.proposal.created`, or of a `memory.proposal.refused`.
///
/// # Errors
///
/// As [`get`].
pub fn redone_rejections(
    connection: &Connection,
    session: SessionId,
) -> StoreResult<Vec<(EventId, MemoryProposalId)>> {
    let mut statement = connection.prepare(
        "SELECT c.id, json_extract(c.payload, '$.proposal_id') FROM events c
         JOIN events w ON w.id = c.causation_id AND w.type = 'workspace.restored'
         WHERE c.session_id = ?1 AND c.type = 'memory.curated'
           AND json_extract(c.payload, '$.action') = 'REJECT'
           AND EXISTS (SELECT 1 FROM restore_journals r
                       WHERE r.target_restore_id = json_extract(w.payload, '$.restore_id')
                         AND r.status = 'COMPLETED')
           AND NOT EXISTS (SELECT 1 FROM events p
                           WHERE p.causation_id = c.id
                             AND p.type IN ('memory.proposal.created', 'memory.proposal.refused'))
         ORDER BY c.global_seq",
    )?;
    let mut rows = statement.query([session.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let event: String = column(row, 0)?;
        let proposal: String = column(row, 1)?;
        out.push((
            id_from_sql("events", "id", &event)?,
            id_from_sql("memory_proposals", "id", &proposal)?,
        ));
    }
    Ok(out)
}

/// The types and stream identities of the events `cause` caused.
///
/// # Errors
///
/// As [`get`].
pub fn caused_by(connection: &Connection, cause: EventId) -> StoreResult<Vec<(String, String)>> {
    let mut statement = connection.prepare(
        "SELECT type, stream_id FROM events WHERE causation_id = ?1 ORDER BY global_seq",
    )?;
    let rows = statement.query_map([cause.to_string()], |row| Ok((row.get(0)?, row.get(1)?)))?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

/// The artifact a proposal's words were stored in, from its
/// `memory.proposal.created`.
///
/// # Errors
///
/// As [`get`].
pub fn proposal_body(
    connection: &Connection,
    proposal: MemoryProposalId,
) -> StoreResult<Option<oath_core::ids::ArtifactId>> {
    connection
        .query_row(
            "SELECT json_extract(payload, '$.body_artifact_id') FROM events
             WHERE type = 'memory.proposal.created'
               AND json_extract(payload, '$.proposal_id') = ?1",
            [proposal.to_string()],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten()
        .map(|raw| id_from_sql("events", "payload", &raw))
        .transpose()
}

/// The proposals that became or merged into `memory`, whose words forgetting
/// it clears.
///
/// # Errors
///
/// As [`get`].
pub fn proposals_of(
    connection: &Connection,
    memory: MemoryId,
) -> StoreResult<Vec<MemoryProposalId>> {
    let ids = strings(
        connection,
        "SELECT id FROM memory_proposals WHERE memory_id = ?1 ORDER BY created_at, id",
        &memory.to_string(),
    )?;
    ids.iter()
        .map(|raw| id_from_sql("memory_proposals", "id", raw))
        .collect()
}

/// The session a proposal's evidence came from, if any.
///
/// # Errors
///
/// As [`get`].
pub fn proposal_session(
    connection: &Connection,
    proposal: MemoryProposalId,
) -> StoreResult<Option<SessionId>> {
    connection
        .query_row(
            "SELECT e.session_id FROM memory_proposal_sources s JOIN events e ON e.id = s.event_id
             WHERE s.proposal_id = ?1 AND e.session_id IS NOT NULL
             ORDER BY s.position LIMIT 1",
            [proposal.to_string()],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .map(|raw| id_from_sql("events", "session_id", &raw))
        .transpose()
}

/// The relations an event recorded.
///
/// # Errors
///
/// As [`get`].
pub fn relations_recorded_by(
    connection: &Connection,
    event: EventId,
) -> StoreResult<Vec<MemoryRelation>> {
    let mut statement = connection.prepare(
        "SELECT source_memory_id, relation, target_memory_id, created_at
         FROM memory_relations WHERE source_event_id = ?1 ORDER BY rowid",
    )?;
    let mut rows = statement.query([event.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        const T: &str = "memory_relations";
        out.push(MemoryRelation {
            source_memory_id: id_from_sql(T, "source_memory_id", &column::<String>(row, 0)?)?,
            relation: enum_from_sql(T, "relation", &column::<String>(row, 1)?)?,
            target_memory_id: id_from_sql(T, "target_memory_id", &column::<String>(row, 2)?)?,
            created_at: timestamp_from_sql(T, "created_at", &column::<String>(row, 3)?)?,
            source_event_id: event,
        });
    }
    Ok(out)
}

/// The kind and status of every operation of a session's tasks, in the order
/// they were requested: what an episode's approach and failures are read from.
///
/// # Errors
///
/// As [`get`].
pub fn session_operations(
    connection: &Connection,
    session: SessionId,
) -> StoreResult<Vec<(String, String)>> {
    let mut statement = connection.prepare(
        "SELECT o.kind, o.status FROM operations o JOIN tasks t ON t.id = o.task_id
         WHERE t.session_id = ?1 ORDER BY o.requested_at, o.id",
    )?;
    let rows = statement.query_map([session.to_string()], |row| Ok((row.get(0)?, row.get(1)?)))?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

/// Every memory and proposal forgotten, for finishing their purge at host
/// start: a forget commits before its artifacts are purged.
///
/// # Errors
///
/// As [`get`].
pub fn forgotten_proposals(connection: &Connection) -> StoreResult<Vec<MemoryProposalId>> {
    let mut statement = connection
        .prepare("SELECT id FROM memory_proposals WHERE forgotten_at IS NOT NULL ORDER BY id")?;
    let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
    rows.map(|raw| id_from_sql("memory_proposals", "id", &raw?))
        .collect()
}

/// Each active session with the time of its last work, as
/// [`work_range`] counts work: what idle consolidation reads.
///
/// # Errors
///
/// As [`get`].
pub fn last_work(connection: &Connection) -> StoreResult<Vec<(SessionId, Timestamp)>> {
    let mut statement = connection.prepare(
        "SELECT s.id, (SELECT e.recorded_at FROM events e
                       WHERE e.session_id = s.id AND e.type NOT LIKE 'memory.%'
                         AND NOT (e.turn_id IS NULL
                                  AND (e.type LIKE 'context.%' OR e.type LIKE 'inference.%'))
                         AND e.type <> 'session.closed'
                         AND e.type <> 'session.created'
                         AND NOT (e.turn_id IS NULL AND e.causation_id IS NULL
                                  AND e.type LIKE 'capability.grant.%')
                         AND NOT (e.causation_id IS NOT NULL AND e.causation_id IN
                                  (SELECT c.id FROM events c
                                   WHERE c.session_id = s.id AND c.type = 'session.closed'))
                       ORDER BY e.global_seq DESC LIMIT 1)
         FROM sessions s WHERE s.status = 'ACTIVE' ORDER BY s.id",
    )?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let session: String = column(row, 0)?;
        if let Some(at) = opt_text(row, 1)? {
            out.push((
                id_from_sql("sessions", "id", &session)?,
                timestamp_from_sql("events", "recorded_at", &at)?,
            ));
        }
    }
    Ok(out)
}

/// The archived sessions whose archive never finished the consolidation it
/// owed: archived from anything but `COMPLETED`, a close having consolidated
/// that one, and with no `memory.consolidation.completed` after their latest
/// `session.archived`. Read from the ledger, so a host stopped between the
/// archive's commit and its consolidation leaves the debt durable, and idle
/// consolidation pays it (as built after the sweep). An archive that
/// consolidated records its completion after its `session.archived`, since that
/// event is work the consolidation covers.
///
/// # Errors
///
/// As [`get`].
pub fn archived_owing_consolidation(connection: &Connection) -> StoreResult<Vec<SessionId>> {
    let mut statement = connection.prepare(
        "SELECT s.id FROM sessions s
         WHERE s.status = 'ARCHIVED' AND s.archived_from IS NOT NULL
           AND s.archived_from <> 'COMPLETED'
           AND NOT EXISTS (
               SELECT 1 FROM events c
               WHERE c.session_id = s.id AND c.type = 'memory.consolidation.completed'
                 AND c.global_seq > (SELECT MAX(a.global_seq) FROM events a
                                     WHERE a.session_id = s.id AND a.type = 'session.archived'))
           -- An undo's archive still unsettled sets no bound yet, and a fork
           -- a redo archived owes nothing.
           AND NOT EXISTS (
               SELECT 1 FROM restore_journals j
               WHERE j.id = (SELECT json_extract(a.payload, '$.restore_id') FROM events a
                             WHERE a.session_id = s.id AND a.type = 'session.archived'
                             ORDER BY a.global_seq DESC LIMIT 1)
                 AND (j.status IN ('OPEN', 'ROLLING_BACK') OR j.target = 'RESTORE'))
         ORDER BY s.id",
    )?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let session: String = column(row, 0)?;
        out.push(id_from_sql("sessions", "id", &session)?);
    }
    Ok(out)
}

/// The tasks a proposal's evidence came from: where proactive recall may
/// show it as a shadow item.
///
/// # Errors
///
/// As [`get`].
pub fn proposal_tasks(
    connection: &Connection,
    proposal: MemoryProposalId,
) -> StoreResult<Vec<oath_core::ids::TaskId>> {
    let ids = strings(
        connection,
        "SELECT DISTINCT e.task_id FROM memory_proposal_sources s JOIN events e ON e.id = s.event_id
         WHERE s.proposal_id = ?1 AND e.task_id IS NOT NULL",
        &proposal.to_string(),
    )?;
    ids.iter()
        .map(|raw| id_from_sql("events", "task_id", raw))
        .collect()
}

/// The latest message of the person's in a session its agent was given: what an
/// agent's proposal cites as the person's words. One said to a turn as it works
/// counts from when that turn's model was given it, and not before.
///
/// # Errors
///
/// As [`get`].
pub fn latest_user_message(
    connection: &Connection,
    session: SessionId,
) -> StoreResult<Option<EventId>> {
    connection
        .query_row(
            "SELECT CASE type WHEN 'turn.message.heard'
                    THEN json_extract(payload, '$.messages[#-1]') ELSE id END
             FROM events
             WHERE session_id = ?1
               AND type IN ('session.user_message.received', 'turn.message.heard')
             ORDER BY global_seq DESC LIMIT 1",
            [session.to_string()],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .map(|raw| id_from_sql("events", "id", &raw))
        .transpose()
}

/// The events that ended the operations named, in `session`: what an agent's
/// proposal cites as a tool's observation. An operation not of the session is
/// left out, and so is one of the memory tools': recalling a claim is not
/// observing it, and adds no family.
///
/// # Errors
///
/// As [`get`].
pub fn operation_outcomes(
    connection: &Connection,
    session: SessionId,
    operations: &[oath_core::ids::OperationId],
) -> StoreResult<Vec<EventId>> {
    let mut statement = connection.prepare(
        "SELECT e.id FROM events e JOIN operations o ON o.id = e.stream_id
         WHERE e.stream_kind = ?1 AND e.stream_id = ?2 AND e.session_id = ?3
           AND e.type IN ('operation.completed', 'operation.failed')
           AND o.kind NOT LIKE 'memory.%'
         ORDER BY e.global_seq DESC LIMIT 1",
    )?;
    let mut out = Vec::new();
    for operation in operations {
        let found = statement
            .query_row(
                params![
                    oath_core::event::StreamKind::Operation.label(),
                    operation.to_string(),
                    session.to_string()
                ],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        if let Some(raw) = found {
            out.push(id_from_sql("events", "id", &raw)?);
        }
    }
    Ok(out)
}

/// The embedding space a memory or shadow item has a vector in, if any: what
/// its `memory.created` names.
///
/// # Errors
///
/// As [`get`].
pub fn vector_space(
    connection: &Connection,
    owner: IndexOwner,
) -> StoreResult<Option<EmbeddingSpaceId>> {
    connection
        .query_row(
            "SELECT space_id FROM memory_vectors WHERE owner_kind = ?1 AND owner_id = ?2 LIMIT 1",
            params![owner.kind(), owner.id()],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .map(|raw| id_from_sql("memory_vectors", "space_id", &raw))
        .transpose()
}

/// Every memory not forgotten, with its words: what an index rebuild embeds.
///
/// # Errors
///
/// As [`get`].
pub fn live_contents(connection: &Connection) -> StoreResult<Vec<(MemoryId, String)>> {
    let mut statement = connection.prepare(
        "SELECT id, content FROM memories WHERE forgotten_at IS NULL ORDER BY created_at, id",
    )?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push((
            id_from_sql("memories", "id", &column::<String>(row, 0)?)?,
            column(row, 1)?,
        ));
    }
    Ok(out)
}

/// As [`search_text`], among `allowed` owners only, so a recall's lexical
/// channel ranks and caps within its scope rather than across the host.
///
/// # Errors
///
/// Returns the store's error.
pub fn search_text_within(
    connection: &Connection,
    query: &str,
    allowed: &std::collections::HashSet<IndexOwner>,
    limit: usize,
) -> StoreResult<Vec<(IndexOwner, f64)>> {
    let Some(expression) = fts_expression(query) else {
        return Ok(Vec::new());
    };
    if allowed.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }
    let mut statement = connection.prepare(
        "SELECT owner_kind, owner_id, bm25(memory_fts) FROM memory_fts
         WHERE memory_fts MATCH ?1 ORDER BY bm25(memory_fts)",
    )?;
    let mut rows = statement.query([expression])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let kind: String = column(row, 0)?;
        let id: String = column(row, 1)?;
        let owner = IndexOwner::from_parts(&kind, &id)?;
        if allowed.contains(&owner) {
            out.push((owner, column(row, 2)?));
            if out.len() >= limit {
                break;
            }
        }
    }
    Ok(out)
}

/// Whether a consolidation of `session` through `last` has completed, with
/// or without an episode: what makes consolidating a range again do nothing,
/// even when its episode was refused.
///
/// # Errors
///
/// As [`get`].
pub fn consolidated_through(
    connection: &Connection,
    session: SessionId,
    last: EventId,
) -> StoreResult<bool> {
    Ok(connection
        .query_row(
            "SELECT 1 FROM events
             WHERE session_id = ?1 AND type = 'memory.consolidation.completed'
               AND json_extract(payload, '$.last_event_id') = ?2
             LIMIT 1",
            params![session.to_string(), last.to_string()],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}
