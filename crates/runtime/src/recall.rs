//! Recall: which memories reach a model, and how they are shown
//! (`cognition/12`).
//!
//! Three paths, one procedure. Candidates are eligible by scope first, which
//! the store's query enforces; each channel that runs proposes candidates,
//! exact identifiers and full-text relevance in this unit; every candidate is
//! scored by `oath_cognition::memory::rank` and every score component is
//! recorded; near-duplicates are suppressed after scoring; and what is selected
//! reaches the context as a `MEMORY` fragment rendered with its epistemic
//! identity, below every instruction.
//!
//! - **Ambient** recall is what is always in view: pinned memories in scope,
//!   and the person's active constraints and preferences.
//! - **Proactive** recall runs before a model call with a query from the
//!   situation, and a shadow item enters it only from the same task.
//! - **Explicit** recall is the memory tools'; it may return history, ranked
//!   lower and rendered as history.
//!
//! Ambient and proactive recall never offer a superseded, retracted or expired
//! memory as current: those are filtered out, not merely penalized.

use serde::Serialize;

use oath_cognition::context::{FragmentSource, Rendering};
use oath_cognition::memory::rank::{self, Score, Signals};
use oath_core::artifact::ArtifactKind;
use oath_core::context::{
    ContextAuthority, ContextPriority, Fidelity, FragmentKind, Freshness, SemanticRole,
};
use oath_core::event::{DomainEvent, MemoryRecalled, RecallChannel, RecallPath};
use oath_core::ids::{EventId, MemoryId, MemoryProposalId};
use oath_core::memory::{
    Memory, MemoryProposal, MemoryRelationKind, MemoryScope, MemoryType, RetentionTier,
    ScopeBinding, UnitInterval,
};
use oath_store::StateMutation;
use oath_store::artifact::PutRequest;
use oath_store::repository::memory::{self as memory_repo, IndexOwner};

use crate::error::RuntimeResult;
use crate::memory::{MemoryHost, Origin};

/// The most memories ambient recall shows. **Provisional**: a handful of
/// standing facts, not a briefing.
pub const AMBIENT_LIMIT: usize = 8;
/// The most memories proactive recall shows. **Provisional**.
pub const PROACTIVE_LIMIT: usize = 5;
/// The most tokens proactive recall spends. **Provisional**: a little of a
/// context window, so recall informs and never crowds out.
pub const PROACTIVE_TOKENS: u64 = 1_200;
/// The most results explicit recall returns. **Provisional.**
pub const EXPLICIT_LIMIT: usize = 20;
/// How similar a memory must be to the query to be a candidate on that alone.
/// **Provisional:** for the pinned model a related memory scores about 0.7
/// and an unrelated one about 0.45; 0.6 admits the first and not the second.
/// An endpoint's model may sit differently, which telemetry will show.
pub const SEMANTIC_FLOOR: f64 = 0.6;
/// How many full-text matches a recall considers before scoring.
/// **Provisional:** enough that scoring, not the index, decides.
const LEXICAL_CANDIDATES: usize = 50;

/// What to recall.
#[derive(Debug, Clone)]
pub struct RecallRequest<'a> {
    /// Which path.
    pub path: RecallPath,
    /// The words of the situation or the question; empty for ambient recall.
    pub query: &'a str,
    /// Entities the query names, if any.
    pub query_entities: &'a [String],
    /// At most this many.
    pub limit: usize,
    /// At most this many tokens of rendered memory, if bounded.
    pub token_budget: Option<u64>,
    /// Whether explicit recall may return what is no longer current.
    pub include_history: bool,
    /// Recall as of this moment rather than now (`memory.as_of`): only what
    /// was valid then is a candidate, and currency is judged then, so
    /// history takes no penalty for being history.
    pub at: Option<oath_core::time::Timestamp>,
}

/// A recalled memory or shadow item, with its score.
#[derive(Debug, Clone)]
pub enum Recalled {
    /// A memory.
    Memory {
        /// The memory.
        memory: Box<Memory>,
        /// How it scored.
        score: Score,
    },
    /// A shadow proposal.
    Shadow {
        /// The proposal.
        proposal: Box<MemoryProposal>,
        /// How it scored.
        score: Score,
    },
}

impl Recalled {
    /// Its score.
    #[must_use]
    pub const fn score(&self) -> &Score {
        match self {
            Self::Memory { score, .. } | Self::Shadow { score, .. } => score,
        }
    }

    fn text(&self) -> &str {
        match self {
            Self::Memory { memory, .. } => &memory.content,
            Self::Shadow { proposal, .. } => &proposal.proposed_content,
        }
    }

    fn key(&self) -> CandidateKey {
        match self {
            Self::Memory { memory, .. } => CandidateKey::Memory(memory.id),
            Self::Shadow { proposal, .. } => CandidateKey::Shadow(proposal.id),
        }
    }

    /// The context fragment it is shown: its type, scope, veracity and
    /// currency, authority, confidence, validity and source, as retrieved
    /// memory below every instruction.
    #[must_use]
    pub fn fragment(&self) -> FragmentSource {
        let (source_ref, header, authority, priority) = match self {
            Self::Memory { memory, .. } => (
                format!("memory:{}", memory.id),
                memory_header(memory),
                memory.authority,
                if memory.retention_tier == RetentionTier::Pinned {
                    ContextPriority::Anchors
                } else {
                    ContextPriority::WorkingSet
                },
            ),
            Self::Shadow { proposal, .. } => (
                format!("memory-proposal:{}", proposal.id),
                shadow_header(proposal),
                proposal.authority,
                ContextPriority::WorkingSet,
            ),
        };
        FragmentSource {
            kind: FragmentKind::Memory,
            semantic_role: SemanticRole::MemoryEvidence,
            context_authority: ContextAuthority::RetrievedMemory,
            evidence_authority: Some(authority),
            priority,
            source_ref: source_ref.clone(),
            freshness: Freshness::Static,
            renderings: vec![
                Rendering::new(Fidelity::Pointer, format!("{header} (see {source_ref})")),
                Rendering::new(Fidelity::Full, format!("{header}\n{}", self.text())),
            ],
            note: None,
            stable: false,
        }
    }
}

/// What a recall candidate was: a memory, or a shadow proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum CandidateKey {
    Memory(MemoryId),
    Shadow(MemoryProposalId),
}

/// The recall's record: its plan and every candidate's score, in an artifact.
/// Names and numbers only, never content. Read back by `context.inspect` to
/// explain a memory's selection.
#[derive(Debug, Serialize, serde::Deserialize)]
pub(crate) struct RecallRecord {
    pub(crate) path: RecallPath,
    pub(crate) query_chars: usize,
    pub(crate) channels: Vec<RecallChannel>,
    pub(crate) limit: usize,
    pub(crate) token_budget: Option<u64>,
    pub(crate) include_history: bool,
    pub(crate) candidates: Vec<CandidateRecord>,
}

/// One candidate's score and fate, in a [`RecallRecord`].
#[derive(Debug, Serialize, serde::Deserialize)]
pub(crate) struct CandidateRecord {
    #[serde(flatten)]
    pub(crate) key: CandidateKey,
    pub(crate) score: Score,
    pub(crate) selected: bool,
    pub(crate) suppressed_as_duplicate: bool,
}

impl MemoryHost {
    /// Recall for `origin` along `request`'s path, record it, and count the
    /// access. A queried recall that found nothing among memories it could
    /// have found is recorded too.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn recall(
        &self,
        origin: &Origin,
        request: &RecallRequest<'_>,
        estimate: &dyn Fn(&str) -> u64,
        caused_by: Option<EventId>,
    ) -> RuntimeResult<Vec<Recalled>> {
        let now = self.clock().now();
        let reader = self.db().reader()?;
        let situation = origin.situation();
        let current_only = request.at.is_none()
            && (request.path != RecallPath::Explicit || !request.include_history);
        let mut eligible = memory_repo::eligible(&reader, &situation, current_only, now)?;
        if let Some(at) = request.at {
            eligible.retain(|m| m.forgotten_at.is_none() && valid_at(m, at));
        }
        // Shadow items in scope, found before ranking so that the lexical
        // channel searches only what is eligible.
        let shadows = if request.path == RecallPath::Ambient || request.at.is_some() {
            Vec::new()
        } else {
            memory_repo::shadow_eligible(&reader, &situation)?
        };
        // Whether a query could have found anything: what makes a recall that
        // found nothing a miss worth recording.
        let searchable =
            request.path != RecallPath::Ambient && (!eligible.is_empty() || !shadows.is_empty());
        let mut channels = Vec::new();
        let mut failed_channels = Vec::new();
        let mut embedded_in = None;

        let mut candidates: Vec<Recalled> = Vec::new();
        match request.path {
            RecallPath::Ambient => {
                for memory in eligible {
                    let standing = memory.retention_tier == RetentionTier::Pinned
                        || (matches!(
                            memory.r#type,
                            MemoryType::Constraint | MemoryType::Preference
                        ) && bound_to_person_or_project(&memory.scope));
                    if standing {
                        let contradicted = memory_repo::relations(&reader, memory.id)?
                            .iter()
                            .any(|r| r.relation == MemoryRelationKind::Contradicts);
                        let score = Self::score_memory(
                            &memory,
                            origin,
                            request,
                            (false, None, None),
                            contradicted,
                            now,
                        );
                        candidates.push(Recalled::Memory {
                            memory: Box::new(memory),
                            score,
                        });
                    }
                }
            }
            RecallPath::Proactive | RecallPath::Explicit => {
                channels.push(RecallChannel::Exact);
                let lexical = if request.query.trim().is_empty() {
                    Vec::new()
                } else {
                    channels.push(RecallChannel::Lexical);
                    // Ranked and capped within the scope, never across the
                    // host.
                    let allowed: std::collections::HashSet<IndexOwner> = eligible
                        .iter()
                        .map(|m| IndexOwner::Memory(m.id))
                        .chain(shadows.iter().map(|p| IndexOwner::Proposal(p.id)))
                        .collect();
                    memory_repo::search_text_within(
                        &reader,
                        request.query,
                        &allowed,
                        LEXICAL_CANDIDATES,
                    )?
                };
                let normalized =
                    rank::normalize_bm25(&lexical.iter().map(|(_, r)| *r).collect::<Vec<_>>());
                let lexical_of = |owner: IndexOwner| {
                    lexical
                        .iter()
                        .zip(&normalized)
                        .find(|((o, _), _)| *o == owner)
                        .map(|(_, n)| *n)
                };
                // The semantic channel, where an embedding source is
                // configured: the query embedded, compared within its space
                // alone. A failure is recorded and recall goes on with the
                // other channels.
                let mut similarity = std::collections::HashMap::new();
                if !request.query.trim().is_empty() {
                    match self.embedding_space() {
                        Ok(Some((embedder, space))) => {
                            channels.push(RecallChannel::Semantic);
                            match embedder.embed(
                                &[request.query.to_owned()],
                                oath_inference::embedding::EmbedPurpose::Query,
                            ) {
                                Ok(query) => {
                                    embedded_in = Some(space);
                                    for (owner, vector) in memory_repo::vectors(&reader, space)? {
                                        if let (IndexOwner::Memory(id), Some(score)) =
                                            (owner, rank::cosine(&query[0], &vector))
                                        {
                                            similarity.insert(id, score);
                                        }
                                    }
                                }
                                Err(error) => {
                                    tracing::warn!(%error, "the semantic channel failed");
                                    failed_channels.push(RecallChannel::Semantic);
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(error) => {
                            tracing::warn!(%error, "the semantic channel failed");
                            failed_channels.push(RecallChannel::Semantic);
                        }
                    }
                }
                for memory in eligible {
                    let exact = rank::exact_match(request.query, &memory.content, &memory.entities);
                    let lexical = lexical_of(IndexOwner::Memory(memory.id));
                    let semantic = similarity.get(&memory.id).copied();
                    if !exact && lexical.is_none() && semantic.is_none_or(|s| s < SEMANTIC_FLOOR) {
                        continue;
                    }
                    let contradicted = memory_repo::relations(&reader, memory.id)?
                        .iter()
                        .any(|r| r.relation == MemoryRelationKind::Contradicts);
                    let score = Self::score_memory(
                        &memory,
                        origin,
                        request,
                        (exact, lexical, semantic),
                        contradicted,
                        now,
                    );
                    candidates.push(Recalled::Memory {
                        memory: Box::new(memory),
                        score,
                    });
                }
                for proposal in shadows {
                    let lexical = lexical_of(IndexOwner::Proposal(proposal.id));
                    let exact = rank::exact_match(
                        request.query,
                        &proposal.proposed_content,
                        &proposal.proposed_entities,
                    );
                    if !exact && lexical.is_none() {
                        continue;
                    }
                    // Proactive recall takes a shadow item only from the same
                    // task; explicit recall takes any in scope.
                    if request.path == RecallPath::Proactive {
                        let same_task = origin.task_id.is_some_and(|task| {
                            memory_repo::proposal_tasks(&reader, proposal.id)
                                .is_ok_and(|tasks| tasks.contains(&task))
                        });
                        if !same_task {
                            continue;
                        }
                    }
                    let score = shadow_score(&proposal, request, exact, lexical, origin, now);
                    candidates.push(Recalled::Shadow {
                        proposal: Box::new(proposal),
                        score,
                    });
                }
            }
        }
        drop(reader);
        // A recall is recorded when it found something, when a channel
        // failed, which is the recall's to report, and when a query found
        // nothing among memories it could have found: a miss is evidence
        // retrieval is scored against. A recall with nothing to search, and the
        // ambient set when nothing stands, record nothing, so a person with no
        // memories gets no event for them.
        if candidates.is_empty() && failed_channels.is_empty() && !searchable {
            return Ok(Vec::new());
        }

        candidates.sort_by(|a, b| b.score().total.total_cmp(&a.score().total));
        let texts: Vec<&str> = candidates.iter().map(Recalled::text).collect();
        let kept = rank::suppress_near_duplicates(&texts);
        let mut selected_keys = Vec::new();
        let mut spent = 0_u64;
        for &index in &kept {
            if selected_keys.len() >= request.limit {
                break;
            }
            let item = &candidates[index];
            let cost = estimate(&item.fragment().renderings[1].text);
            if let Some(budget) = request.token_budget
                && spent + cost > budget
            {
                continue;
            }
            spent += cost;
            selected_keys.push(item.key());
        }

        let record = RecallRecord {
            path: request.path,
            query_chars: request.query.chars().count(),
            channels: channels.clone(),
            limit: request.limit,
            token_budget: request.token_budget,
            include_history: request.include_history,
            candidates: candidates
                .iter()
                .enumerate()
                .map(|(i, c)| CandidateRecord {
                    key: c.key(),
                    score: *c.score(),
                    selected: selected_keys.contains(&c.key()),
                    suppressed_as_duplicate: !kept.contains(&i),
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&record)
            .map_err(|error| crate::error::RuntimeError::Configuration(error.to_string()))?;
        let artifact = self.artifacts().put(
            &bytes,
            PutRequest::new(ArtifactKind::ResultSet, "application/json"),
        )?;

        let selected: Vec<Recalled> = candidates
            .into_iter()
            .filter(|c| selected_keys.contains(&c.key()))
            .collect();
        let mut memories = Vec::new();
        let mut shadows = Vec::new();
        // In rank order, as recorded.
        for key in &selected_keys {
            match key {
                CandidateKey::Memory(id) => memories.push(*id),
                CandidateKey::Shadow(id) => shadows.push(*id),
            }
        }
        self.writer().commit(
            self.memory_event(
                origin,
                DomainEvent::MemoryRecalled(MemoryRecalled {
                    path: request.path,
                    selected: memories.clone(),
                    shadow_selected: shadows,
                    channels,
                    // Without an embedding source the semantic channel does
                    // not run rather than fail, and no space is named.
                    failed_channels,
                    candidates_artifact_id: Some(artifact.id),
                    embedding_space_id: embedded_in,
                    failure: None,
                }),
                caused_by,
            ),
            vec![StateMutation::RecordMemoryAccess {
                memory_ids: memories,
            }],
        )?;

        let mut ordered = Vec::with_capacity(selected.len());
        for key in &selected_keys {
            if let Some(item) = selected.iter().find(|c| c.key() == *key) {
                ordered.push(item.clone());
            }
        }
        Ok(ordered)
    }

    fn score_memory(
        memory: &Memory,
        origin: &Origin,
        request: &RecallRequest<'_>,
        matched: (bool, Option<f64>, Option<f64>),
        contradicted: bool,
        now: oath_core::time::Timestamp,
    ) -> Score {
        let (exact, lexical, semantic) = matched;
        let touched = memory
            .last_accessed_at
            .map_or(memory.updated_at, |at| at.max(memory.updated_at));
        rank::score(
            &Signals {
                exact,
                lexical,
                semantic,
                scope: &memory.scope,
                bound_to_task: origin.task_id.is_some_and(|task| {
                    memory.scope.bindings().contains(&ScopeBinding::Task(task))
                }),
                query_entities: request.query_entities,
                entities: &memory.entities,
                r#type: memory.r#type,
                authority: memory.authority,
                confidence: memory.confidence,
                importance: memory.importance,
                verified_or_created: memory.last_verified_at.unwrap_or(memory.created_at),
                touched,
                current: request
                    .at
                    .map_or_else(|| memory.is_current_at(now), |at| valid_at(memory, at)),
                shadow: false,
                contradicted,
            },
            request.path,
            now,
        )
    }
}

fn shadow_score(
    proposal: &MemoryProposal,
    request: &RecallRequest<'_>,
    exact: bool,
    lexical: Option<f64>,
    origin: &Origin,
    now: oath_core::time::Timestamp,
) -> Score {
    let scope = proposal
        .proposed_scope
        .clone()
        .unwrap_or_else(MemoryScope::global);
    rank::score(
        &Signals {
            exact,
            lexical,
            semantic: None,
            scope: &scope,
            bound_to_task: origin
                .task_id
                .is_some_and(|task| scope.bindings().contains(&ScopeBinding::Task(task))),
            query_entities: request.query_entities,
            entities: &proposal.proposed_entities,
            r#type: proposal.proposed_type,
            authority: proposal.authority,
            // A shadow item has no computed confidence: it is unverified, and
            // its authority already says it is an inference.
            confidence: UnitInterval::ZERO,
            importance: UnitInterval::ZERO,
            verified_or_created: proposal.created_at,
            touched: proposal.created_at,
            current: true,
            shadow: true,
            contradicted: false,
        },
        request.path,
        now,
    )
}

/// Whether a memory was in force at `at`: established by then and not yet
/// ended, its currency then rather than now.
fn valid_at(memory: &Memory, at: oath_core::time::Timestamp) -> bool {
    memory.valid_from.unwrap_or(memory.created_at) <= at
        && memory.valid_until.is_none_or(|until| at < until)
        && memory.veracity != oath_core::memory::Veracity::Retracted
}

/// Whether a scope binds to a person or a project, as the person's standing
/// constraints and preferences do.
fn bound_to_person_or_project(scope: &MemoryScope) -> bool {
    scope
        .bindings()
        .iter()
        .any(|b| matches!(b, ScopeBinding::User(_) | ScopeBinding::Project(_)))
}

fn memory_header(memory: &Memory) -> String {
    let mut header = format!(
        "[memory {} · {} · scope {} · {} · {} · {} · confidence {:.2}",
        memory.id,
        screaming(&memory.r#type),
        scope_words(&memory.scope),
        screaming(&memory.veracity),
        screaming(&memory.currency),
        screaming(&memory.authority),
        memory.confidence.get(),
    );
    if let Some(from) = memory.valid_from {
        header.push_str(&format!(" · valid from {}", from.to_rfc3339()));
    }
    if let Some(until) = memory.valid_until {
        header.push_str(&format!(" · valid until {}", until.to_rfc3339()));
    }
    header.push_str(&format!(" · source {}]", screaming(&memory.created_by)));
    header
}

fn shadow_header(proposal: &MemoryProposal) -> String {
    format!(
        "[SHADOW/UNVERIFIED proposal {} · {} · {} · evidence {} event{} · not established; do not treat as a current fact]",
        proposal.id,
        screaming(&proposal.proposed_type),
        screaming(&proposal.authority),
        proposal.source_events.len(),
        if proposal.source_events.len() == 1 {
            ""
        } else {
            "s"
        },
    )
}

fn scope_words(scope: &MemoryScope) -> String {
    scope
        .bindings()
        .iter()
        .map(|b| screaming(&b.kind()))
        .collect::<Vec<_>>()
        .join("+")
}

/// A closed vocabulary's wire spelling.
fn screaming<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}
