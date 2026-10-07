//! What a person can ask about a context and about their memory.
//!
//! Both are reads of the records, and record nothing. A context is explained
//! by its manifest: the budget it was compiled under, what it kept and why,
//! what it left out and why, the checkpoint it showed, and for each memory why
//! recall chose it, joined from the turn's `memory.recalled` records. A
//! person's memory is listed and shown in full: what each says, where it
//! applies, how it stands, and what made it.

use std::collections::HashMap;
use std::sync::Arc;

use oath_cognition::memory::rank::Score;
use oath_core::checkpoint::ContextCheckpoint;
use oath_core::context::{ContextManifest, FragmentKind};
use oath_core::event::{DomainEvent, RecallChannel, RecallPath};
use oath_core::ids::{ContextManifestId, MemoryId, PrincipalId, SessionId, TurnId};
use oath_core::memory::{
    Currency, Memory, MemoryCuration, MemoryEvidence, MemoryRelation, MemoryType, RetentionTier,
    ScopeBinding, ScopeKind, Veracity,
};
use oath_store::artifact::ArtifactStore;
use oath_store::repository::{context as context_repo, inference, memory as memory_repo};
use oath_store::{Database, EventQuery, EventStore};

use crate::error::{RuntimeError, RuntimeResult};
use crate::recall::{CandidateKey, RecallRecord};

/// Which manifest to explain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestChoice {
    /// The session's latest.
    Latest,
    /// A turn's last.
    Turn(TurnId),
    /// This one.
    Manifest(ContextManifestId),
}

/// Why recall chose a memory a context showed.
#[derive(Debug, Clone, PartialEq)]
pub struct RecallWhy {
    /// Ambient, proactive or explicit.
    pub path: RecallPath,
    /// The channels the recall ran.
    pub channels: Vec<RecallChannel>,
    /// The memory's rank among the recall's candidates, from 1, by score.
    pub rank: usize,
    /// How many candidates there were.
    pub of: usize,
    /// Its score, component by component.
    pub score: Score,
}

/// A manifest, explained.
#[derive(Debug, Clone)]
pub struct ContextExplanation {
    /// The manifest.
    pub manifest: ContextManifest,
    /// What its selected fragments cost together.
    pub spent: u64,
    /// The checkpoint it showed, if any.
    pub checkpoint: Option<ContextCheckpoint>,
    /// Why recall chose each memory and shadow item it showed, by source.
    pub recalls: HashMap<String, RecallWhy>,
}

/// Explain a manifest of `session`.
///
/// # Errors
///
/// Returns [`RuntimeError::NotFound`] when the session has no such manifest,
/// and the store's error otherwise.
pub fn explain_context(
    db: &Database,
    events: &dyn EventStore,
    artifacts: &Arc<dyn ArtifactStore>,
    session_id: SessionId,
    choice: ManifestChoice,
) -> RuntimeResult<ContextExplanation> {
    let reader = db.reader()?;
    let manifest = match choice {
        ManifestChoice::Latest => inference::latest_manifest_for_session(&reader, session_id)?,
        ManifestChoice::Turn(turn) => inference::list_manifests_for_turn(&reader, turn)?.pop(),
        ManifestChoice::Manifest(id) => inference::get_manifest(&reader, id)?,
    }
    .filter(|manifest| manifest.session_id == session_id)
    .ok_or_else(|| RuntimeError::NotFound(format!("a context of session {session_id}")))?;

    let checkpoint = manifest
        .selected_fragments
        .iter()
        .filter(|f| f.kind == FragmentKind::Checkpoint)
        .find_map(|f| f.source_ref.strip_prefix("context-checkpoint:"))
        .and_then(|id| id.parse().ok())
        .map(|id| context_repo::get(&reader, id))
        .transpose()?
        .flatten();

    // The recalls of the manifest's turn up to its compilation, oldest first,
    // so the latest that selected a memory is the one that explains it. A
    // recall's event names the session and not the turn, so the turn is
    // bounded by its position in the ledger: from the turn's start to this
    // manifest's `context.compiled`.
    let mut recalls = HashMap::new();
    if let Some(turn) = manifest.turn_id {
        let all = events.read(&EventQuery::for_session(session_id))?;
        let started = all.iter().position(
            |event| matches!(&event.payload, DomainEvent::TurnStarted(t) if t.turn_id == turn),
        );
        let compiled = all.iter().position(|event| {
            matches!(&event.payload,
                DomainEvent::ContextCompiled(c) if c.context_manifest_id == manifest.id)
        });
        let window = match (started, compiled) {
            (Some(from), Some(to)) if from <= to => &all[from..=to],
            _ => &all[..0],
        };
        for event in window {
            let DomainEvent::MemoryRecalled(recalled) = &event.payload else {
                continue;
            };
            let Some(artifact) = recalled.candidates_artifact_id else {
                continue;
            };
            let Ok(bytes) = artifacts.get(artifact) else {
                continue;
            };
            let Ok(record) = serde_json::from_slice::<RecallRecord>(&bytes) else {
                continue;
            };
            let mut ranked: Vec<&crate::recall::CandidateRecord> =
                record.candidates.iter().collect();
            ranked.sort_by(|a, b| b.score.total.total_cmp(&a.score.total));
            for (index, candidate) in ranked.iter().enumerate() {
                if !candidate.selected {
                    continue;
                }
                let source = match candidate.key {
                    CandidateKey::Memory(id) => format!("memory:{id}"),
                    CandidateKey::Shadow(id) => format!("memory-proposal:{id}"),
                };
                recalls.insert(
                    source,
                    RecallWhy {
                        path: record.path,
                        channels: record.channels.clone(),
                        rank: index + 1,
                        of: ranked.len(),
                        score: candidate.score,
                    },
                );
            }
        }
    }
    recalls.retain(|source, _| {
        manifest
            .selected_fragments
            .iter()
            .any(|f| &f.source_ref == source)
    });

    let spent = manifest
        .selected_fragments
        .iter()
        .map(|f| f.token_cost)
        .sum();
    Ok(ContextExplanation {
        manifest,
        spent,
        checkpoint,
        recalls,
    })
}

/// What a listing keeps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryFilter {
    /// Only memories with a binding of this kind.
    pub scope: Option<ScopeKind>,
    /// Only memories of this type.
    pub kind: Option<MemoryType>,
    /// Only memories of this veracity.
    pub veracity: Option<Veracity>,
    /// Only memories of this currency.
    pub currency: Option<Currency>,
    /// Only pinned memories, or only unpinned ones.
    pub pinned: Option<bool>,
}

/// The most memories one listing returns, and its default. **Provisional.**
pub const MAX_LISTED: usize = 100;

/// A person's memories, newest first: those bound to them or to no person,
/// kept by `filter`, at most `limit`, after `after` when it is given. A
/// forgotten memory is listed as forgotten, without its words.
///
/// # Errors
///
/// Returns the store's error.
pub fn list_memories(
    db: &Database,
    by: PrincipalId,
    filter: MemoryFilter,
    limit: usize,
    after: Option<MemoryId>,
) -> RuntimeResult<Vec<Memory>> {
    let reader = db.reader()?;
    let ids = memory_repo::ids_newest_first(&reader)?;
    let start = match after {
        Some(after) => ids
            .iter()
            .position(|id| *id == after)
            .map_or(ids.len(), |i| i + 1),
        None => 0,
    };
    let mut out = Vec::new();
    for id in &ids[start..] {
        if out.len() >= limit.clamp(1, MAX_LISTED) {
            break;
        }
        let Some(memory) = memory_repo::get(&reader, *id)? else {
            continue;
        };
        if owned_by(&memory, by) && kept(&memory, filter) {
            out.push(memory);
        }
    }
    Ok(out)
}

/// One memory, with what made it.
#[derive(Debug, Clone)]
pub struct MemoryDetail {
    /// The memory.
    pub memory: Memory,
    /// Its evidence edges.
    pub evidence: Vec<MemoryEvidence>,
    /// Its relations, either way.
    pub relations: Vec<MemoryRelation>,
    /// The curations of every proposal that became or merged into it.
    pub curations: Vec<MemoryCuration>,
}

/// Show one of `by`'s memories in full.
///
/// # Errors
///
/// Returns [`RuntimeError::NotFound`] for a memory that is not `by`'s, so
/// another person's is not disclosed, and the store's error otherwise.
pub fn memory_detail(
    db: &Database,
    by: PrincipalId,
    memory_id: MemoryId,
) -> RuntimeResult<MemoryDetail> {
    let reader = db.reader()?;
    let memory = memory_repo::get(&reader, memory_id)?
        .filter(|memory| owned_by(memory, by))
        .ok_or_else(|| RuntimeError::NotFound(format!("memory {memory_id}")))?;
    let mut curations = Vec::new();
    for proposal in memory_repo::proposals_of(&reader, memory_id)? {
        curations.extend(memory_repo::curations(&reader, proposal)?);
    }
    Ok(MemoryDetail {
        evidence: memory_repo::evidence(&reader, memory_id)?,
        relations: memory_repo::relations(&reader, memory_id)?,
        curations,
        memory,
    })
}

/// A memory is a person's when it is bound to them, or to no person at all.
fn owned_by(memory: &Memory, by: PrincipalId) -> bool {
    memory.scope.bindings().iter().all(|binding| match binding {
        ScopeBinding::User(person) => *person == by,
        _ => true,
    })
}

fn kept(memory: &Memory, filter: MemoryFilter) -> bool {
    filter
        .scope
        .is_none_or(|kind| memory.scope.bindings().iter().any(|b| b.kind() == kind))
        && filter.kind.is_none_or(|kind| memory.r#type == kind)
        && filter
            .veracity
            .is_none_or(|veracity| memory.veracity == veracity)
        && filter
            .currency
            .is_none_or(|currency| memory.currency == currency)
        && filter
            .pinned
            .is_none_or(|pinned| (memory.retention_tier == RetentionTier::Pinned) == pinned)
}
