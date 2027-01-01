//! Native memory's host side.
//!
//! [`MemoryHost`] is where a proposal becomes a record and a curation becomes
//! memory, through the ledger: every change it makes commits with the event
//! that records it. Its rules are `oath_cognition::memory`'s; this module gathers
//! what they need from the store, asks, and records the answer.
//!
//! - **Words go to artifacts.** A proposal's content, entities and rationale
//!   are stored in a body artifact, and its events name the artifact, never
//!   the words. A memory a proposal became names the same artifact, so forgetting
//!   purges one artifact per proposal and rewrites nothing in the ledger.
//! - **A decision commits at once.** `memory.curated` carries every state
//!   change its decision makes: the memory it created, the evidence it
//!   merged, the supersession it applied, the curation itself. The memory's
//!   own stream then records its part, `memory.created`, `memory.evidence.added`,
//!   `memory.superseded`, `memory.relation.added`, each caused by the curation. A
//!   host stopped between the two leaves state whole and a record missing;
//!   [`MemoryHost::complete_records`] writes it at the next start.
//! - **The person acts as themselves.** Remembering, forgetting, pinning,
//!   correcting and answering a scope question are acts of the principal the
//!   host identified, on that principal's own memory.

use std::sync::Arc;

use serde::Serialize;

use oath_cognition::memory::confidence::{self, EvidenceOrigin};
use oath_cognition::memory::curate::{self, Decision, RulesContext, Verdict};
use oath_cognition::memory::remember::{self, StatedScope};
use oath_cognition::memory::secret;
use oath_core::artifact::ArtifactKind;
use oath_core::authority::EvidenceAuthority;
use oath_core::event::{
    ContentRef, DomainEvent, EventEnvelope, MemoryConsolidationCompleted,
    MemoryConsolidationStarted, MemoryCreated, MemoryCurated, MemoryEvidenceAdded, MemoryExpired,
    MemoryForgotten, MemoryProposalCreated, MemoryProposalRefused, MemoryRelationAdded,
    MemoryRetentionChanged, MemoryScopeQuestionAnswered, MemoryScopeQuestionRaised,
    MemoryScopeQuestionWithdrawn, MemorySuperseded, NewEvent, StreamRef,
};
use oath_core::ids::{
    AgentId, ArtifactId, EventId, MemoryId, MemoryProposalId, MemoryScopeQuestionId, PrincipalId,
    SessionId, TaskId, WorkspaceId,
};
use oath_core::memory::{
    CurationAction, CuratorKind, Currency, EpisodeDetail, EvidenceRef, EvidenceRelation, Memory,
    MemoryCuration, MemoryEvidence, MemoryProposal, MemoryRelation, MemoryRelationKind,
    MemoryScope, MemoryScopeQuestion, MemoryType, MemoryVisibility, ProposalStatus, Proposer,
    RetentionTier, ScopeAnswer, ScopeBinding, ScopeQuestionStatus, UnitInterval, Veracity,
    check_content,
};
use oath_core::time::{Clock, Timestamp};
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::memory as memory_repo;
use oath_store::repository::{agent as agent_repo, session as session_repo, task as task_repo};
use oath_store::{Database, EventQuery, EventStore, EventWriter, SqliteEventStore, StateMutation};

use crate::error::{RuntimeError, RuntimeResult};

/// The most entities a proposal names. **Provisional:** a claim is about a
/// few things; more is a list, not a claim.
pub const MAX_ENTITIES: usize = 32;
/// The longest entity. **Provisional**, for the same reason.
pub const MAX_ENTITY_BYTES: usize = 128;
/// The longest rationale. **Provisional:** a reason, not an argument.
pub const MAX_RATIONALE_BYTES: usize = 1024;
/// The most operations a proposal cites, from the model or from code, and
/// so the most a proposal from code naming none cites by default, the most
/// recent of its execution's calls.
///
/// **Provisional:** a claim rests on a few observations; sixty-four is more
/// than a claim is plausibly drawn from, and its events, about 45 bytes each
/// in a proposal's record, stay far inside the event writer's bound, which
/// a proposal citing every call of a long execution had passed, failing
/// as a storage error rather than a refusal. Past it a proposal is refused
/// `invalid_arguments`, saying so.
pub const MAX_CITATIONS: usize = 64;
/// The most events a proposal rests on: its citations' outcomes and the
/// person's latest message. Past it the pipeline refuses the proposal, as
/// a second guard behind [`MAX_CITATIONS`] for every proposer.
pub const MAX_SOURCE_EVENTS: usize = MAX_CITATIONS + 1;
/// The most proposals one pass of the model curator decides. **Provisional:**
/// a turn's or a consolidation's worth; the rest wait for the next pass.
pub const MAX_MODEL_CURATIONS: usize = 8;

/// The most of a task's objective an episode carries. **Provisional:** enough
/// to recognise the work by, inside a memory's bound.
pub const MAX_EPISODE_OBJECTIVE_CHARS: usize = 1000;

/// Where a memory act happens: whose it is, in which project, and in which
/// session, task and agent if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Origin {
    /// Whose act it is.
    pub principal_id: PrincipalId,
    /// The project, a workspace root, if the act is in one.
    pub project: Option<WorkspaceId>,
    /// The session, if the act is in one.
    pub session_id: Option<SessionId>,
    /// The task, if the act is in one.
    pub task_id: Option<TaskId>,
    /// The agent, if an agent acted.
    pub agent_id: Option<AgentId>,
}

impl Origin {
    /// A person's act outside any session, in `project` if they are in one.
    #[must_use]
    pub const fn person(principal_id: PrincipalId, project: Option<WorkspaceId>) -> Self {
        Self {
            principal_id,
            project,
            session_id: None,
            task_id: None,
            agent_id: None,
        }
    }

    /// The situation this origin is: the bindings a memory may carry to be
    /// eligible here.
    #[must_use]
    pub fn situation(&self) -> Vec<ScopeBinding> {
        let mut out = vec![ScopeBinding::User(self.principal_id)];
        out.extend(self.project.map(ScopeBinding::Project));
        out.extend(self.task_id.map(ScopeBinding::Task));
        out.extend(self.session_id.map(ScopeBinding::Session));
        out
    }

    /// Where proposals, curation and questions are recorded: the session's
    /// stream, or the system's for an act in no session.
    fn stream(&self) -> StreamRef {
        self.session_id
            .map_or_else(StreamRef::system, StreamRef::session)
    }
}

/// A candidate for memory.
#[derive(Debug, Clone)]
pub struct ProposalRequest {
    /// Who proposes.
    pub proposed_by: Proposer,
    /// The authority of the proposer's step.
    pub authority: EvidenceAuthority,
    /// The kind of knowledge proposed.
    pub r#type: MemoryType,
    /// The claim.
    pub content: String,
    /// What it is about.
    pub entities: Vec<String>,
    /// Why it is proposed.
    pub rationale: String,
    /// Where it would apply. Absent for the person, they are asked; absent
    /// for anyone else, the person's in the project.
    pub scope: Option<MemoryScope>,
    /// The events it is proposed from. Empty for a person's command, which
    /// cites its own event.
    pub source_events: Vec<EventId>,
    /// A memory the person replaces with this one (`correct`).
    pub supersedes: Option<MemoryId>,
    /// The event that led to the proposal, if any.
    pub caused_by: Option<EventId>,
}

/// What became of a candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proposed {
    /// Refused before it was persisted, for the reason given.
    Refused {
        /// Why, quoting nothing of the candidate.
        reason: String,
    },
    /// Recorded as a proposal, and curated as far as it could be.
    Recorded {
        /// The proposal.
        proposal_id: MemoryProposalId,
        /// What curation did.
        curated: Curated,
    },
}

/// What curation did with a proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Curated {
    /// It became this memory.
    Promoted(MemoryId),
    /// It was merged into this memory as further evidence.
    Merged(MemoryId),
    /// It became `memory_id`, which supersedes `superseded`.
    Superseded {
        /// The memory it became.
        memory_id: MemoryId,
        /// The memory it replaced.
        superseded: MemoryId,
    },
    /// It is kept as shadow.
    Shadow,
    /// It was rejected.
    Rejected {
        /// Why, quoting nothing of it.
        reason: String,
    },
    /// The person is asked its scope; nothing is remembered until they answer.
    AwaitingScope(MemoryScopeQuestionId),
    /// A model curator decides it.
    ForModel,
    /// Nothing changed.
    Unchanged,
}

/// What a person may forget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForgetTarget {
    /// A memory, and every proposal that became or merged into it.
    Memory(MemoryId),
    /// A proposal that became no memory: a shadow item, or one rejected.
    Proposal(MemoryProposalId),
}

/// What a consolidation did (`memory.consolidation.completed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consolidation {
    /// The last event of the range consolidated.
    pub last_event_id: EventId,
    /// The episode made, if one was.
    pub episode_id: Option<MemoryId>,
    /// Proposals decided.
    pub proposals_decided: u32,
    /// Proposals merged into a memory that already said the same.
    pub duplicates_merged: u32,
    /// Memories expired.
    pub memories_expired: u32,
}

/// A proposal's words, as its body artifact stores them.
#[derive(Debug, Serialize)]
struct Body<'a> {
    content: &'a str,
    entities: &'a [String],
    rationale: &'a str,
}

/// How a host recalls, of its harness policy.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Recalls {
    /// How what is found is ranked.
    pub(crate) ranking: oath_core::harness::RankingPolicy,
    /// How similar a memory must be to a query to be a candidate on that
    /// alone.
    pub(crate) semantic_floor: oath_core::harness::Fraction,
}

impl Recalls {
    pub(crate) const fn by(policy: &oath_core::harness::HarnessPolicy) -> Self {
        Self {
            ranking: policy.ranking,
            semantic_floor: policy.recall.semantic_floor,
        }
    }
}

/// Native memory's host side, over one store.
#[derive(Debug, Clone)]
pub struct MemoryHost {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<dyn Clock>,
    model_curator: bool,
    /// Where vectors come from, when an embedding source is configured.
    embedder: oath_execution::held::Held<Option<Arc<dyn oath_inference::embedding::Embedder>>>,
    /// Its space, once found or begun.
    space: Arc<std::sync::Mutex<Option<oath_core::ids::EmbeddingSpaceId>>>,
    /// The model curator, when a deployment is configured for it.
    curator: Option<Arc<crate::curator::ModelCurator>>,
    /// How recall works.
    pub(crate) recalls: oath_execution::held::Held<Recalls>,
}

impl MemoryHost {
    /// Over `db`, writing through `writer`. No model curator is configured:
    /// inferences stay shadow.
    #[must_use]
    pub fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        artifacts: Arc<dyn ArtifactStore>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            db,
            writer,
            artifacts,
            clock,
            model_curator: false,
            embedder: oath_execution::held::Held::default(),
            space: Arc::new(std::sync::Mutex::new(None)),
            curator: None,
            recalls: oath_execution::held::Held::new(Recalls::by(
                &oath_core::harness::HarnessPolicy::BUILTIN,
            )),
        }
    }

    /// The same host, recalling as `policy` says: its ranking, and its
    /// semantic floor.
    #[must_use]
    pub fn with_harness(mut self, policy: &oath_core::harness::HarnessPolicy) -> Self {
        self.recalls = oath_execution::held::Held::new(Recalls::by(policy));
        self
    }

    /// The same host, with a model curator deciding what the rules hand
    /// over: an inference no longer goes straight to shadow, but waits,
    /// `PROPOSED`, for [`MemoryHost::curate_with_model`].
    #[must_use]
    pub fn with_curator(mut self, curator: Arc<crate::curator::ModelCurator>) -> Self {
        self.curator = Some(curator);
        self.model_curator = true;
        self
    }

    /// The model curator, while a deployment is held that curates.
    pub(crate) fn curates(&self) -> Option<Arc<crate::curator::ModelCurator>> {
        self.curator.clone().filter(|curator| curator.is_there())
    }

    fn is_paused(&self, session_id: SessionId) -> RuntimeResult<bool> {
        let session = oath_store::repository::session::get(&self.db.reader()?, session_id)?;
        Ok(session
            .is_some_and(|session| session.status == oath_core::session::SessionStatus::Paused))
    }

    /// Ask the model curator about each proposal of `session` the rules hand
    /// it, at most [`MAX_MODEL_CURATIONS`] at a time, and record what it
    /// decides once the rules admit it; a decision they refuse, an answer that
    /// cannot be read or a call that fails keeps the proposal as shadow.
    /// Returns how many were decided. Nothing without a curator.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub async fn curate_with_model(
        &self,
        session_id: SessionId,
        cancellation: &crate::Cancellation,
    ) -> RuntimeResult<usize> {
        self.curate_waiting(session_id, cancellation, None).await
    }

    /// [`Self::curate_with_model`], where nobody waits for it and its provider may have no room to
    /// serve it at less for so long as it `can_wait`.
    pub(crate) async fn curate_waiting(
        &self,
        session_id: SessionId,
        cancellation: &crate::Cancellation,
        can_wait: Option<std::time::Duration>,
    ) -> RuntimeResult<usize> {
        // Nothing an undone turn's evidence made is curated.
        self.reject_undone(session_id)?;
        let Some(curator) = self.curates() else {
            return Ok(0);
        };
        let origin = self.session_origin(session_id)?;
        let situation = origin.situation();
        let pending: Vec<MemoryProposal> = {
            let reader = self.db.reader()?;
            let mut all = memory_repo::proposals_for_session(
                &reader,
                session_id,
                Some(ProposalStatus::Proposed),
            )?;
            all.extend(memory_repo::proposals_for_session(
                &reader,
                session_id,
                Some(ProposalStatus::Shadow),
            )?);
            all
        };
        let mut decided = 0;
        for proposal in pending.into_iter().take(MAX_MODEL_CURATIONS) {
            // A cancelled pass stops between proposals, and so does one whose
            // session was paused meanwhile, which starts no model call; what
            // it did not reach stays for a later one.
            if cancellation.is_cancelled() || self.is_paused(session_id)? {
                break;
            }
            // Those before it took their time, and it may be forgotten, or decided, since.
            let Some(proposal) = memory_repo::get_proposal(&self.db.reader()?, proposal.id)?
                .filter(|now| now.status == proposal.status)
            else {
                continue;
            };
            let current =
                memory_repo::eligible(&self.db.reader()?, &situation, true, self.clock.now())?;
            let ctx = RulesContext {
                origin: &situation,
                current: &current,
                supersedes: None,
                model_curator: true,
            };
            match curate::rules(&proposal, ctx) {
                Verdict::ForModel => {}
                Verdict::Decided(decision) => {
                    self.apply(&origin, &proposal, &decision, None, None)?;
                    decided += 1;
                    continue;
                }
                Verdict::AwaitingScope | Verdict::Unchanged => continue,
            }
            let brief = self.brief(&curator, &proposal, &current)?;
            let deciding = curator.decide(&origin, &brief, None, can_wait, cancellation);
            let answered = deciding.await;
            if cancellation.is_cancelled() {
                break;
            }
            // A model takes its time, and the session went on meanwhile: what
            // was decided, undone or purged since is left as it is, and the
            // rest is held against what is remembered now.
            let Some(proposal) = memory_repo::get_proposal(&self.db.reader()?, proposal.id)?
                .filter(|now| now.status == proposal.status)
            else {
                continue;
            };
            let current =
                memory_repo::eligible(&self.db.reader()?, &situation, true, self.clock.now())?;
            let ctx = RulesContext {
                current: &current,
                ..ctx
            };
            let decision = match answered {
                Ok((answer, version)) => {
                    // The model's word is not enough: the person's cited
                    // message must itself state the claim.
                    let cites_person = brief.evidence.iter().any(|(_, kind, text)| {
                        kind == "the person's message"
                            && curate::stated_in(text, &proposal.proposed_content)
                    });
                    curate::admit_model_decision(
                        &proposal,
                        ctx,
                        answer.action,
                        answer.merge_into,
                        answer.stated_by_person && cites_person,
                    )
                    // The model's own reason is not recorded: a curation's
                    // reason names memories and evidence and never quotes
                    // content, and a model's prose may.
                    .map(|d| (d, (CuratorKind::Model, version)))
                    .map_err(str::to_owned)
                }
                Err(why) => Err(why),
            };
            let (decision, by) = match decision {
                Ok(admitted) => admitted,
                Err(why) => (
                    Decision {
                        action: CurationAction::KeepShadow,
                        status: ProposalStatus::Shadow,
                        reason: format!("the model curator did not decide it: {why}"),
                        target: None,
                        promotion: None,
                    },
                    (CuratorKind::Rules, curate::RULES_VERSION.to_owned()),
                ),
            };
            // A shadow item kept as shadow again is nothing to record.
            if proposal.status == ProposalStatus::Shadow
                && decision.action == CurationAction::KeepShadow
            {
                continue;
            }
            self.apply_by(&origin, &proposal, &decision, None, None, (by.0, &by.1))?;
            decided += 1;
        }
        curator.end_pass(
            &origin,
            oath_core::inference::WorkloadClass::MemoryExtraction,
        );
        Ok(decided)
    }

    /// Let the curator's model read the session's recent conversation and
    /// propose what is worth remembering, once per range of work, each
    /// candidate a consolidation's proposal curated as any other. Returns how
    /// many it proposed. Nothing without a curator.
    ///
    /// # Errors
    ///
    /// Returns the store's error; a model that fails is logged and proposes
    /// nothing.
    pub async fn extract_with_model(
        &self,
        session_id: SessionId,
        cancellation: &crate::Cancellation,
    ) -> RuntimeResult<usize> {
        self.extract_waiting(session_id, cancellation, None).await
    }

    /// [`Self::extract_with_model`], where nobody waits for it, as [`Self::curate_waiting`] is.
    pub(crate) async fn extract_waiting(
        &self,
        session_id: SessionId,
        cancellation: &crate::Cancellation,
        can_wait: Option<std::time::Duration>,
    ) -> RuntimeResult<usize> {
        let Some(curator) = self.curates() else {
            return Ok(0);
        };
        let reader = self.db.reader()?;
        let Some((first, last)) = memory_repo::work_range(&reader, session_id)? else {
            return Ok(0);
        };
        if memory_repo::episode_for_range(&reader, session_id, first, last)?.is_some()
            || memory_repo::consolidated_through(&reader, session_id, last)?
            || memory_repo::proposals_for_session(&reader, session_id, None)?
                .iter()
                .any(|p| {
                    p.proposed_by == Proposer::Consolidation && p.source_events.contains(&last)
                })
        {
            return Ok(0);
        }
        // What it reads leaves out what an undo undid, as its range does: the
        // undone turns are never learned.
        let undone = memory_repo::undone_spans(&reader, session_id)?;
        drop(reader);
        let events = oath_store::SqliteEventStore::from_writer(&self.writer);
        let tail = crate::situation::transcript_tail_kept(&events, session_id, &undone)?;
        if tail.is_empty() {
            return Ok(0);
        }
        let transcript = tail
            .iter()
            .map(|entry| format!("{}: {}", entry.speaker, entry.text))
            .collect::<Vec<_>>()
            .join("\n");
        let origin = Origin {
            agent_id: None,
            ..self.session_origin(session_id)?
        };
        let extracting = curator.extract(&origin, &transcript, None, can_wait, cancellation);
        let answered = extracting.await;
        // One call is the pass, answered or not.
        curator.end_pass(
            &origin,
            oath_core::inference::WorkloadClass::MemoryConsolidation,
        );
        if cancellation.is_cancelled() {
            return Ok(0);
        }
        let extracted = match answered {
            Ok(extracted) => extracted,
            Err(why) => {
                tracing::warn!(%session_id, why, "the model extracted nothing");
                return Ok(0);
            }
        };
        let mut proposed = 0;
        for item in extracted {
            let outcome = self.propose(
                &origin,
                ProposalRequest {
                    proposed_by: Proposer::Consolidation,
                    authority: EvidenceAuthority::AgentInference,
                    r#type: item.r#type,
                    content: item.content,
                    entities: Vec::new(),
                    rationale: String::new(),
                    scope: None,
                    source_events: vec![first, last],
                    supersedes: None,
                    caused_by: None,
                },
            )?;
            if matches!(outcome, Proposed::Recorded { .. }) {
                proposed += 1;
            }
        }
        Ok(proposed)
    }

    /// Reject, by the host, every proposal of `session_id` still `PROPOSED`
    /// or `SHADOW` whose evidence lies in what an undo took back of the
    /// session's history (`memory_repo::undone_spans`), its reason naming the
    /// restore and caused by the restore's `workspace.restored`, recorded as
    /// any rejection is: so neither curation nor consolidation ever learns an
    /// undone turn. A proposal curated or consolidated before the undo stands,
    /// among what no undo undoes. First, each proposal such a rejection decided
    /// whose undo a redo has since undone is proposed again
    /// ([`MemoryHost::propose_redone`]). Returns how many it rejected; none
    /// without such an undo.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn reject_undone(&self, session_id: SessionId) -> RuntimeResult<usize> {
        self.propose_redone(session_id)?;
        let reader = self.db.reader()?;
        let spans = memory_repo::undone_spans(&reader, session_id)?;
        if spans.is_empty() {
            return Ok(0);
        }
        let mut undone = Vec::new();
        for proposal in memory_repo::undecided_proposals(&reader, session_id)? {
            if let Some(span) = memory_repo::undone_source(&reader, proposal.id, &spans)? {
                undone.push((proposal, span));
            }
        }
        drop(reader);
        if undone.is_empty() {
            return Ok(0);
        }
        let origin = self.session_origin(session_id)?;
        for (proposal, span) in &undone {
            self.apply(
                &origin,
                proposal,
                &Decision {
                    action: CurationAction::Reject,
                    status: ProposalStatus::Rejected,
                    reason: format!(
                        "its evidence lies in a turn restore {} undid, which is never learned",
                        span.restore_id
                    ),
                    target: None,
                    promotion: None,
                },
                None,
                span.completed,
            )?;
        }
        Ok(undone.len())
    }

    /// Propose again, as it was proposed, each proposal of `session_id`
    /// that the host rejected for an undo a redo has since undone, the new
    /// proposal caused by that rejection, which so is proposed again once: a
    /// redo brings the undone turns back, and the session's later curation and
    /// consolidation learn them whole. A rejection is final, so what the redo
    /// brings back is a proposal of its own. One whose evidence lies in what
    /// another undo still takes back waits for that undo's redo. Returns how
    /// many it proposed again.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn propose_redone(&self, session_id: SessionId) -> RuntimeResult<usize> {
        let reader = self.db.reader()?;
        let rejections = memory_repo::redone_rejections(&reader, session_id)?;
        if rejections.is_empty() {
            return Ok(0);
        }
        let spans = memory_repo::undone_spans(&reader, session_id)?;
        let mut again = Vec::new();
        for (rejection, proposal_id) in rejections {
            let Some(proposal) = memory_repo::get_proposal(&reader, proposal_id)? else {
                continue;
            };
            if proposal.forgotten_at.is_some()
                || memory_repo::undone_source(&reader, proposal.id, &spans)?.is_some()
            {
                continue;
            }
            again.push((rejection, proposal));
        }
        drop(reader);
        let session_origin = self.session_origin(session_id)?;
        let mut proposed = 0;
        for (rejection, proposal) in again {
            // As the first was proposed: an extraction's for no agent.
            let origin = if proposal.proposed_by == Proposer::Consolidation {
                Origin {
                    agent_id: None,
                    ..session_origin
                }
            } else {
                session_origin
            };
            self.propose(
                &origin,
                ProposalRequest {
                    proposed_by: proposal.proposed_by,
                    authority: proposal.authority,
                    r#type: proposal.proposed_type,
                    content: proposal.proposed_content,
                    entities: proposal.proposed_entities,
                    rationale: proposal.rationale,
                    scope: proposal.proposed_scope,
                    source_events: proposal.source_events,
                    supersedes: None,
                    caused_by: Some(rejection),
                },
            )?;
            proposed += 1;
        }
        Ok(proposed)
    }

    /// Whether consolidating an archived session that owes it
    /// (`memory_repo::archived_owing_consolidation`) could still do
    /// anything: reject a proposal an undone turn's evidence made, or
    /// consolidate a range not yet consolidated. An undo's original whose
    /// kept turns were all consolidated before the undo, or whose own turns
    /// it undid every one, the cut an ancestor's, has nothing left to learn
    /// under its spans, and its debt is paid by what was done before.
    fn owes_work(&self, session_id: SessionId) -> RuntimeResult<bool> {
        let reader = self.db.reader()?;
        let spans = memory_repo::undone_spans(&reader, session_id)?;
        if !spans.is_empty() {
            for proposal in memory_repo::undecided_proposals(&reader, session_id)? {
                if memory_repo::undone_source(&reader, proposal.id, &spans)?.is_some() {
                    return Ok(true);
                }
            }
        }
        let Some((first, last)) = memory_repo::work_range(&reader, session_id)? else {
            return Ok(false);
        };
        Ok(
            memory_repo::episode_for_range(&reader, session_id, first, last)?.is_none()
                && !memory_repo::consolidated_through(&reader, session_id, last)?,
        )
    }

    /// What the curator is shown about a proposal: the words of the events it
    /// cites, and the current memories whose words are nearest its own.
    fn brief(
        &self,
        curator: &crate::curator::ModelCurator,
        proposal: &MemoryProposal,
        current: &[Memory],
    ) -> RuntimeResult<crate::curator::CuratorBrief> {
        let evidence = proposal
            .source_events
            .iter()
            .filter_map(|event| {
                curator
                    .describe(*event)
                    .map(|(kind, text)| (*event, kind, text))
            })
            .collect();
        // Only memories eligible where the proposal's evidence came from:
        // another project's or person's words never reach the curator's
        // model.
        let reader = self.db.reader()?;
        let allowed: std::collections::HashSet<memory_repo::IndexOwner> = current
            .iter()
            .map(|m| memory_repo::IndexOwner::Memory(m.id))
            .collect();
        let mut similar = Vec::new();
        for (owner, _) in
            memory_repo::search_text_within(&reader, &proposal.proposed_content, &allowed, 5)?
        {
            if let memory_repo::IndexOwner::Memory(id) = owner
                && let Some(memory) = current.iter().find(|m| m.id == id)
            {
                similar.push((id, memory.content.clone()));
            }
        }
        Ok(crate::curator::CuratorBrief {
            proposal: proposal.clone(),
            evidence,
            similar,
        })
    }

    /// The same host, embedding memory with `embedder`.
    #[must_use]
    pub fn with_embedder(mut self, embedder: Arc<dyn oath_inference::embedding::Embedder>) -> Self {
        self.embedder = oath_execution::held::Held::new(Some(embedder));
        self.space = Arc::new(std::sync::Mutex::new(None));
        self
    }

    /// Embed memory with `embedder` from now on, or with nothing, in every clone of this host:
    /// its space is found, or begun, the next time it is needed.
    pub(crate) fn take_embedder(
        &self,
        embedder: Option<Arc<dyn oath_inference::embedding::Embedder>>,
    ) {
        let mut space = self
            .space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.embedder.take(embedder);
        *space = None;
    }

    /// The configured embedding source and its space, the space found or
    /// begun the first time it is needed: a space begins with
    /// `memory.embedding_space.created`, naming the model and deployment
    /// memory content is sent.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn embedding_space(
        &self,
    ) -> RuntimeResult<
        Option<(
            Arc<dyn oath_inference::embedding::Embedder>,
            oath_core::ids::EmbeddingSpaceId,
        )>,
    > {
        let mut cached = self
            .space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Read under the space's lock, since the two change together.
        let Some(embedder) = self.embedder.now() else {
            return Ok(None);
        };
        if let Some(space) = *cached {
            return Ok(Some((embedder, space)));
        }
        let identity = embedder.identity();
        let space = match memory_repo::find_space(
            &self.db.reader()?,
            identity.source,
            &identity.model,
            &identity.deployment,
            identity.dimensions,
        )? {
            Some(space) => space.id,
            None => {
                let space = oath_core::memory::EmbeddingSpace {
                    id: self.writer.ids().next(),
                    source: identity.source,
                    model: identity.model.clone(),
                    deployment: identity.deployment.clone(),
                    dimensions: identity.dimensions,
                    created_at: self.clock.now(),
                };
                self.writer.commit(
                    NewEvent::builder(
                        StreamRef::system(),
                        self.clock.now(),
                        DomainEvent::EmbeddingSpaceCreated(
                            oath_core::event::EmbeddingSpaceCreated::from(&space),
                        ),
                    )
                    .build(),
                    vec![StateMutation::InsertEmbeddingSpace(Box::new(space.clone()))],
                )?;
                space.id
            }
        };
        *cached = Some(space);
        Ok(Some((embedder, space)))
    }

    /// Embed memories into the configured space, as passages. Derived, so a
    /// failure leaves a memory without a vector and is not an error of the
    /// memory's: it is logged, and found again by a rebuild.
    fn embed_memories(&self, memories: &[(MemoryId, String)]) -> usize {
        let space = match self.embedding_space() {
            Ok(Some(space)) => space,
            Ok(None) => return 0,
            Err(error) => {
                tracing::warn!(%error, "could not begin the embedding space");
                return 0;
            }
        };
        let (embedder, space_id) = space;
        let texts: Vec<String> = memories.iter().map(|(_, text)| text.clone()).collect();
        let mut stored = 0;
        let vectors = embedder.embed_each(&texts, oath_inference::embedding::EmbedPurpose::Passage);
        for ((memory_id, _), vector) in memories.iter().zip(vectors) {
            let vector = match vector {
                Ok(vector) => vector,
                Err(error) => {
                    tracing::warn!(
                        %error, %memory_id,
                        "could not embed a memory; recall has its other channels"
                    );
                    continue;
                }
            };
            match memory_repo::put_vector(
                &self.db,
                memory_repo::IndexOwner::Memory(*memory_id),
                space_id,
                &vector,
            ) {
                Ok(()) => stored += 1,
                Err(error) => tracing::warn!(%error, %memory_id, "could not store a vector"),
            }
        }
        stored
    }

    /// Rebuild the configured space's index from canonical memory: every
    /// memory not forgotten embedded again, its vector replaced in place, and
    /// `memory.index.rebuilt` recorded with how many were written. `None` with
    /// no embedding source configured.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn rebuild_index(&self) -> RuntimeResult<Option<(oath_core::ids::EmbeddingSpaceId, u64)>> {
        let Some((_, space)) = self.embedding_space()? else {
            return Ok(None);
        };
        // Rebuilt in place, never cleared first: each memory's vector is
        // replaced as its new one is written, so a memory that fails to embed
        // keeps the vector it had rather than none (found). Forgotten memories
        // have none to keep.
        let memories = memory_repo::live_contents(&self.db.reader()?)?;
        let mut stored = 0_u64;
        for batch in memories.chunks(oath_inference::embedding::MAX_BATCH) {
            stored += self.embed_memories(batch) as u64;
        }
        let missed = memories.len() as u64 - stored.min(memories.len() as u64);
        if missed > 0 {
            tracing::warn!(
                missed,
                "memories could not be embedded; they keep their previous vectors"
            );
        }
        self.writer.commit(
            NewEvent::builder(
                StreamRef::system(),
                self.clock.now(),
                DomainEvent::MemoryIndexRebuilt(oath_core::event::MemoryIndexRebuilt {
                    space_id: space,
                    vectors: stored,
                }),
            )
            .build(),
            Vec::new(),
        )?;
        Ok(Some((space, stored)))
    }

    /// The origin of an act in `session`: its person, the project its agent
    /// works in, its current task and its root agent.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session.
    pub fn session_origin(&self, session_id: SessionId) -> RuntimeResult<Origin> {
        let reader = self.db.reader()?;
        let session = session_repo::get(&reader, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        let agent = match session.root_agent_id {
            Some(agent_id) => agent_repo::get_agent(&reader, agent_id)?,
            None => None,
        };
        Ok(Origin {
            principal_id: session.principal_id,
            project: agent.as_ref().and_then(|a| a.workspace_id),
            session_id: Some(session_id),
            task_id: session.current_task_id,
            agent_id: agent.map(|a| a.id),
        })
    }

    /// The project `dir` is in: the workspace root recorded for it or for the
    /// nearest directory above it, if a session has worked there. `None` for
    /// a directory in no project this host knows.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a path that is not a directory.
    pub fn project_of(&self, dir: &std::path::Path) -> RuntimeResult<Option<WorkspaceId>> {
        let canonical = std::fs::canonicalize(dir)
            .map_err(|_| RuntimeError::Refused("the path does not name a directory".to_owned()))?;
        let reader = self.db.reader()?;
        for candidate in canonical.ancestors() {
            let Some(text) = candidate.to_str() else {
                continue;
            };
            if let Some(root) = oath_store::repository::workspace::find_root(&reader, text)? {
                return Ok(Some(root.id));
            }
        }
        Ok(None)
    }

    /// The origin of a person's act in `session_id`: theirs, in the session's
    /// project and task, with no agent acting.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a session that is not `by`'s.
    pub fn person_in_session(
        &self,
        by: PrincipalId,
        session_id: SessionId,
    ) -> RuntimeResult<Origin> {
        let origin = self.session_origin(session_id)?;
        if origin.principal_id != by {
            return Err(RuntimeError::Refused(
                "the session is another principal's".to_owned(),
            ));
        }
        Ok(Origin {
            agent_id: None,
            ..origin
        })
    }

    // ── Proposing and curating ─────────────────────────────────────────────

    /// Record a candidate as a proposal, or refuse it, and curate it as far
    /// as the rules can.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a person's candidate with no
    /// scope outside a session, where there is no one to ask, and the store's
    /// error otherwise.
    pub fn propose(&self, origin: &Origin, request: ProposalRequest) -> RuntimeResult<Proposed> {
        let entities = tidy_entities(&request.entities);
        if let Some(reason) = refusal(&request, &entities) {
            self.writer.commit(
                self.event(
                    origin,
                    origin.stream(),
                    DomainEvent::MemoryProposalRefused(MemoryProposalRefused {
                        proposed_by: request.proposed_by,
                        reason: reason.clone(),
                    }),
                    request.caused_by,
                ),
                Vec::new(),
            )?;
            return Ok(Proposed::Refused { reason });
        }
        let from_person = request.proposed_by == Proposer::Person;
        let scope = match (&request.scope, from_person) {
            (Some(scope), _) => Some(scope.clone()),
            (None, true) if origin.session_id.is_none() => {
                return Err(RuntimeError::Refused(
                    "no scope was given, and there is no session to ask it in".to_owned(),
                ));
            }
            (None, true) => None,
            (None, false) => curate::default_scope(&origin.situation()),
        };

        let body = self.put_body(&Body {
            content: &request.content,
            entities: &entities,
            rationale: &request.rationale,
        })?;
        let event_id: EventId = self.writer.ids().next();
        let source_events = if request.source_events.is_empty() && from_person {
            // A person's command is its own evidence.
            vec![event_id]
        } else {
            request.source_events.clone()
        };
        let proposal = MemoryProposal {
            id: self.writer.ids().next(),
            proposed_by: request.proposed_by,
            source_events: source_events.clone(),
            proposed_type: request.r#type,
            proposed_content: request.content.clone(),
            proposed_scope: scope.clone(),
            proposed_entities: entities,
            authority: request.authority,
            rationale: request.rationale.clone(),
            status: ProposalStatus::Proposed,
            memory_id: None,
            created_at: self.clock.now(),
            decided_at: None,
            forgotten_at: None,
        };
        let mut event = self.event(
            origin,
            origin.stream(),
            DomainEvent::MemoryProposalCreated(MemoryProposalCreated {
                proposal_id: proposal.id,
                proposed_by: proposal.proposed_by,
                proposed_type: proposal.proposed_type,
                authority: proposal.authority,
                body_artifact_id: body,
                source_events,
                proposed_scope: scope.clone(),
            }),
            request.caused_by,
        );
        event.id = event_id;
        self.writer.commit(
            event,
            vec![StateMutation::InsertMemoryProposal(Box::new(
                proposal.clone(),
            ))],
        )?;

        let curated = if scope.is_none() {
            Curated::AwaitingScope(self.ask_scope(origin, &proposal, event_id)?)
        } else {
            self.curate(origin, proposal.id, request.supersedes, Some(event_id))?
        };
        Ok(Proposed::Recorded {
            proposal_id: proposal.id,
            curated,
        })
    }

    /// Curate a proposal by the rules, and record what they decide.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::NotFound`] for an unknown proposal or memory to
    /// supersede, and the store's error otherwise.
    pub fn curate(
        &self,
        origin: &Origin,
        proposal_id: MemoryProposalId,
        supersedes: Option<MemoryId>,
        caused_by: Option<EventId>,
    ) -> RuntimeResult<Curated> {
        let reader = self.db.reader()?;
        let proposal = memory_repo::get_proposal(&reader, proposal_id)?
            .ok_or_else(|| RuntimeError::NotFound(format!("memory proposal {proposal_id}")))?;
        let situation = origin.situation();
        let current = memory_repo::eligible(&reader, &situation, true, self.clock.now())?;
        let old = supersedes
            .map(|id| {
                memory_repo::get(&reader, id)?
                    .ok_or_else(|| RuntimeError::NotFound(format!("memory {id}")))
            })
            .transpose()?;
        drop(reader);
        let verdict = curate::rules(
            &proposal,
            RulesContext {
                origin: &situation,
                current: &current,
                supersedes: old.as_ref(),
                model_curator: self.model_curator
                    && (self.curator.is_none() || self.curates().is_some()),
            },
        );
        match verdict {
            Verdict::Decided(decision) => self.apply(origin, &proposal, &decision, None, caused_by),
            Verdict::ForModel => Ok(Curated::ForModel),
            Verdict::Unchanged => Ok(Curated::Unchanged),
            Verdict::AwaitingScope => {
                let Some(session_id) = origin.session_id else {
                    return Ok(Curated::Unchanged);
                };
                let question = memory_repo::pending_questions(&self.db.reader()?, session_id)?
                    .into_iter()
                    .find(|q| q.proposal_id == proposal.id);
                Ok(question.map_or(Curated::Unchanged, |q| Curated::AwaitingScope(q.id)))
            }
        }
    }

    /// Record a decision: `memory.curated` with every state change it makes,
    /// then the memory's own records (module documentation).
    fn apply(
        &self,
        origin: &Origin,
        proposal: &MemoryProposal,
        decision: &Decision,
        episode: Option<EpisodeDraft>,
        caused_by: Option<EventId>,
    ) -> RuntimeResult<Curated> {
        self.apply_by(
            origin,
            proposal,
            decision,
            episode,
            caused_by,
            (CuratorKind::Rules, curate::RULES_VERSION),
        )
    }

    /// As [`MemoryHost::apply`], recording the curator that decided and its
    /// version.
    fn apply_by(
        &self,
        origin: &Origin,
        proposal: &MemoryProposal,
        decision: &Decision,
        episode: Option<EpisodeDraft>,
        caused_by: Option<EventId>,
        by: (CuratorKind, &str),
    ) -> RuntimeResult<Curated> {
        let (curator, version) = by;
        let now = self.clock.now();
        let curated_id: EventId = self.writer.ids().next();
        let created: Option<MemoryId> = decision
            .promotion
            .as_ref()
            .map(|_| self.writer.ids().next());
        let named = match decision.action {
            CurationAction::Promote | CurationAction::Supersede => created,
            CurationAction::Merge => decision.target,
            CurationAction::Reject | CurationAction::KeepShadow => None,
        };
        let curation = MemoryCuration {
            id: self.writer.ids().next(),
            proposal_id: proposal.id,
            action: decision.action,
            curator,
            curator_version: version.to_owned(),
            memory_id: named,
            reason: decision.reason.clone(),
            decided_at: now,
        };

        let mut mutations = Vec::new();
        let mut superseded = None;
        if let (Some(memory_id), Some(promotion)) = (created, decision.promotion.as_ref()) {
            let evidence = self.evidence_for(proposal, memory_id, origin)?;
            let memory = Memory {
                id: memory_id,
                r#type: proposal.proposed_type,
                subtype: None,
                content: proposal.proposed_content.clone(),
                scope: promotion.scope.clone(),
                importance: promotion.importance,
                confidence: confidence::from_evidence(promotion.authority, &evidence, 0, false),
                authority: promotion.authority,
                veracity: promotion.veracity,
                currency: Currency::Active,
                retention_tier: promotion.retention_tier,
                retrieval_priority: promotion.retrieval_priority,
                visibility: MemoryVisibility::SharedCanonical,
                valid_from: Some(now),
                valid_until: None,
                last_verified_at: (promotion.veracity == Veracity::Verified).then_some(now),
                created_at: now,
                updated_at: now,
                last_accessed_at: None,
                access_count: 0,
                entities: proposal.proposed_entities.clone(),
                tags: Vec::new(),
                created_by: promotion.created_by,
                curator_version: Some(version.to_owned()),
                forgotten_at: None,
            };
            mutations.push(StateMutation::InsertMemory {
                memory: Box::new(memory),
                evidence,
            });
            if let Some(draft) = episode.as_ref() {
                mutations.push(StateMutation::InsertEpisodeDetail(Box::new(
                    draft.detail(memory_id),
                )));
            }
            let replaced = match decision.action {
                CurationAction::Supersede => decision.target,
                _ => episode.as_ref().and_then(|d| d.supersedes),
            };
            if let Some(old) = replaced {
                mutations.push(StateMutation::SupersedeMemory {
                    memory_id: old,
                    valid_until: now,
                });
                mutations.push(StateMutation::InsertMemoryRelation(Box::new(
                    MemoryRelation {
                        source_memory_id: memory_id,
                        relation: MemoryRelationKind::Supersedes,
                        target_memory_id: old,
                        created_at: now,
                        source_event_id: curated_id,
                    },
                )));
                superseded = Some(old);
            }
        }
        if decision.action == CurationAction::Merge
            && let Some(target) = decision.target
        {
            let evidence = self.evidence_for(proposal, target, origin)?;
            let reader = self.db.reader()?;
            let memory = memory_repo::get(&reader, target)?
                .ok_or_else(|| RuntimeError::NotFound(format!("memory {target}")))?;
            let mut all = memory_repo::evidence(&reader, target)?;
            all.extend(evidence.iter().cloned());
            mutations.push(StateMutation::AddMemoryEvidence {
                memory_id: target,
                evidence,
                confidence: Some(confidence::from_evidence(
                    memory.authority,
                    &all,
                    0,
                    memory.veracity == Veracity::Retracted,
                )),
            });
        }
        mutations.push(StateMutation::CurateMemoryProposal {
            curation: Box::new(curation.clone()),
            status: decision.status,
        });

        let mut event = self.event(
            origin,
            origin.stream(),
            DomainEvent::MemoryCurated(MemoryCurated {
                curation_id: curation.id,
                proposal_id: proposal.id,
                action: curation.action,
                curator: curation.curator,
                curator_version: curation.curator_version.clone(),
                memory_id: curation.memory_id,
                proposal_status: decision.status,
                reason: curation.reason.clone(),
            }),
            caused_by,
        );
        event.id = curated_id;
        let envelope = self.writer.commit(event, mutations)?;
        // Curated, and the records it implies not yet written: the next start
        // writes them.
        oath_core::failpoint!("memory.curated");
        // Embedded once it exists and before its record is written, so the
        // record names the space its words were sent.
        if let Some(memory_id) = created {
            self.embed_memories(&[(memory_id, proposal.proposed_content.clone())]);
        }
        self.write_records(&envelope)?;

        Ok(match (decision.action, created, superseded) {
            (CurationAction::Supersede, Some(memory_id), Some(old)) => Curated::Superseded {
                memory_id,
                superseded: old,
            },
            (CurationAction::Promote | CurationAction::Supersede, Some(memory_id), _) => {
                Curated::Promoted(memory_id)
            }
            (CurationAction::Merge, _, _) => {
                Curated::Merged(decision.target.unwrap_or_else(|| {
                    unreachable!("a merge names its target, by the rules' construction")
                }))
            }
            (CurationAction::KeepShadow, _, _) => Curated::Shadow,
            _ => Curated::Rejected {
                reason: decision.reason.clone(),
            },
        })
    }

    /// The evidence edges a proposal gives `memory_id`: one per event it
    /// cites, each with the authority and family of where that event came,
    /// `DERIVED_FROM`.
    fn evidence_for(
        &self,
        proposal: &MemoryProposal,
        memory_id: MemoryId,
        origin: &Origin,
    ) -> RuntimeResult<Vec<MemoryEvidence>> {
        let reader = self.db.reader()?;
        let sources = memory_repo::source_events(&reader, &proposal.source_events)?;
        sources
            .iter()
            .map(|source| {
                let relayed = self.relays_another_agent(source)?;
                let (authority, from) = classify(source, relayed, proposal, origin);
                Ok(MemoryEvidence {
                    memory_id,
                    evidence: EvidenceRef::Event(source.id),
                    relation: EvidenceRelation::DerivedFrom,
                    authority,
                    independent_family_id: confidence::family(from),
                    weight: None,
                })
            })
            .collect()
    }

    /// Whether `source`, an event a memory cites, may show another agent's
    /// words rather than what a tool observed: a join's, a message's or a
    /// delegation's, which relay a child's or a remote agent's words; an
    /// `artifact.read` of an artifact a child's or a remote task's result
    /// names; and what reads back what was recorded before, the `history.*`
    /// tools and `artifact.search`, which may show either and cannot be told
    /// apart.
    fn relays_another_agent(&self, source: &memory_repo::SourceEvent) -> RuntimeResult<bool> {
        let Some(kind) = source.operation_kind.as_deref() else {
            return Ok(false);
        };
        if RELAYING_TOOLS.contains(&kind) {
            return Ok(true);
        }
        if !reads_an_artifact(kind) {
            return Ok(false);
        }
        // The artifact the read named, from its call's arguments.
        let Ok(operation) = source.stream_id.parse() else {
            return Ok(false);
        };
        let reader = self.db.reader()?;
        let Some(request) = oath_store::repository::operation::request_event(&reader, operation)?
        else {
            return Ok(false);
        };
        drop(reader);
        let events = SqliteEventStore::from_writer(&self.writer);
        Ok(match events.read_one(request)? {
            Some(EventEnvelope {
                payload: DomainEvent::ToolCallRequested(requested),
                ..
            }) => match &requested.arguments {
                ContentRef::Inline { text, .. } => reads_a_relayed_artifact(&self.db, text),
                // An argument too large to be inline names no artifact the
                // host can check, so it is read as relayed.
                ContentRef::Artifact { .. } => true,
            },
            _ => false,
        })
    }

    // ── The memory's own records ───────────────────────────────────────────

    /// Write whatever records a curation's decision implies on the memories'
    /// own streams that are not yet written, each caused by the curation.
    fn write_records(&self, curated: &EventEnvelope) -> RuntimeResult<usize> {
        let DomainEvent::MemoryCurated(payload) = &curated.payload else {
            return Ok(0);
        };
        let reader = self.db.reader()?;
        let existing = memory_repo::caused_by(&reader, curated.id)?;
        let has = |kind: &str, id: &str| existing.iter().any(|(t, s)| t == kind && s == id);
        let mut records: Vec<(MemoryId, DomainEvent)> = Vec::new();

        if let Some(memory_id) = payload.memory_id {
            let key = memory_id.to_string();
            match payload.action {
                CurationAction::Promote | CurationAction::Supersede
                    if !has("memory.created", &key) =>
                {
                    if let Some(record) = self.created_record(memory_id, payload.proposal_id)? {
                        records.push((memory_id, record));
                    }
                }
                CurationAction::Merge if !has("memory.evidence.added", &key) => {
                    let proposal = memory_repo::get_proposal(&reader, payload.proposal_id)?;
                    let memory = memory_repo::get(&reader, memory_id)?;
                    if let (Some(proposal), Some(memory)) = (proposal, memory) {
                        let added: Vec<MemoryEvidence> = memory_repo::evidence(&reader, memory_id)?
                            .into_iter()
                            .filter(|e| matches!(e.evidence, EvidenceRef::Event(id) if proposal.source_events.contains(&id)))
                            .collect();
                        records.push((
                            memory_id,
                            DomainEvent::MemoryEvidenceAdded(MemoryEvidenceAdded {
                                memory_id,
                                evidence: added,
                                confidence: memory.confidence,
                            }),
                        ));
                    }
                }
                _ => {}
            }
        }
        for relation in memory_repo::relations_recorded_by(&reader, curated.id)? {
            let target = relation.target_memory_id;
            if relation.relation == MemoryRelationKind::Supersedes
                && !has("memory.superseded", &target.to_string())
                && let Some(old) = memory_repo::get(&reader, target)?
                && let Some(valid_until) = old.valid_until
            {
                records.push((
                    target,
                    DomainEvent::MemorySuperseded(MemorySuperseded {
                        memory_id: target,
                        superseded_by: relation.source_memory_id,
                        valid_until,
                    }),
                ));
            }
            if !has(
                "memory.relation.added",
                &relation.source_memory_id.to_string(),
            ) {
                records.push((
                    relation.source_memory_id,
                    DomainEvent::MemoryRelationAdded(MemoryRelationAdded {
                        source_memory_id: relation.source_memory_id,
                        relation: relation.relation,
                        target_memory_id: target,
                    }),
                ));
            }
        }
        drop(reader);
        let written = records.len();
        for (memory_id, payload) in records {
            self.writer.commit(
                record_event(
                    curated,
                    StreamRef::memory(memory_id),
                    payload,
                    self.clock.now(),
                ),
                Vec::new(),
            )?;
        }
        Ok(written)
    }

    fn created_record(
        &self,
        memory_id: MemoryId,
        proposal_id: MemoryProposalId,
    ) -> RuntimeResult<Option<DomainEvent>> {
        let reader = &self.db.reader()?;
        let Some(memory) = memory_repo::get(reader, memory_id)? else {
            return Ok(None);
        };
        let Some(body) = memory_repo::proposal_body(reader, proposal_id)? else {
            tracing::warn!(%proposal_id, "no body artifact for a promoted proposal");
            return Ok(None);
        };
        Ok(Some(DomainEvent::MemoryCreated(MemoryCreated {
            memory_id,
            r#type: memory.r#type,
            authority: memory.authority,
            veracity: memory.veracity,
            currency: memory.currency,
            retention_tier: memory.retention_tier,
            importance: memory.importance,
            confidence: memory.confidence,
            retrieval_priority: memory.retrieval_priority,
            scope: memory.scope.clone(),
            created_by: memory.created_by,
            curator_version: memory.curator_version.clone(),
            valid_from: memory.valid_from,
            valid_until: memory.valid_until,
            body_artifact_id: body,
            evidence: memory_repo::evidence(reader, memory_id)?,
            embedding_space_id: memory_repo::vector_space(
                reader,
                memory_repo::IndexOwner::Memory(memory_id),
            )?,
        })))
    }

    /// Write every memory record a curation implies and a stopped host left
    /// unwritten. A host runs it when it starts. Returns how many it wrote.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn complete_records(&self) -> RuntimeResult<usize> {
        let events = SqliteEventStore::from_writer(&self.writer);
        let curations = events.read(&EventQuery {
            event_type: Some(
                oath_core::event::EventType::new("memory.curated")
                    .map_err(|error| RuntimeError::Configuration(error.to_string()))?,
            ),
            ..EventQuery::default()
        })?;
        let mut written = 0;
        for curated in &curations {
            written += self.write_records(curated)?;
        }
        Ok(written)
    }

    /// Finish what a stopped host left of memory's work: the records a
    /// decision implies, and the purges a forget asked for. A host runs it
    /// when it starts, before it serves a session. Returns how many records
    /// it wrote and artifacts it purged.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn recover(&self) -> RuntimeResult<(usize, usize)> {
        let written = self.complete_records()?;
        let purged = self.finish_purges()?;
        if written > 0 {
            tracing::info!(
                count = written,
                "wrote memory records a previous host left unwritten"
            );
        }
        Ok((written, purged))
    }

    /// The active sessions whose last work is older than `idle`: what a
    /// daemon consolidates. A session whose work was already consolidated is
    /// among them, and consolidating it again does nothing. A paused session is
    /// not, nor an archived one, which its archive consolidated; except an
    /// archived session whose archive never finished that consolidation, its
    /// host stopped between the archive's commit and it, which is among them
    /// whatever its age: its work ended with its archive, and nothing else will
    /// consolidate it (as built after the sweep).
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn idle_sessions(&self, idle: std::time::Duration) -> RuntimeResult<Vec<SessionId>> {
        let now = self.clock.now();
        let cutoff = now.unix_nanos() - i128::try_from(idle.as_nanos()).unwrap_or(i128::MAX);
        let reader = self.db.reader()?;
        let mut idle = Vec::new();
        for (session, last) in memory_repo::last_work(&reader)? {
            if last.unix_nanos() > cutoff {
                continue;
            }
            // A paused session is not idle but held, and consolidating it
            // would start the curator's model call, which a pause stops; an
            // archived one was consolidated when it was archived, or is owed
            // it, which is read below.
            let held = oath_store::repository::session::get(&reader, session)?.is_some_and(|s| {
                matches!(
                    s.status,
                    oath_core::session::SessionStatus::Paused
                        | oath_core::session::SessionStatus::Archived
                )
            });
            if !held {
                idle.push(session);
            }
        }
        drop(reader);
        for owed in memory_repo::archived_owing_consolidation(&self.db.reader()?)? {
            // An undo's original with nothing left to learn under its spans
            // is not passed again at each look.
            if !idle.contains(&owed) && self.owes_work(owed)? {
                idle.push(owed);
            }
        }
        Ok(idle)
    }

    // ── Scope questions ────────────────────────────────────────

    fn ask_scope(
        &self,
        origin: &Origin,
        proposal: &MemoryProposal,
        caused_by: EventId,
    ) -> RuntimeResult<MemoryScopeQuestionId> {
        let session_id = origin
            .session_id
            .ok_or_else(|| RuntimeError::Refused("there is no session to ask in".to_owned()))?;
        let question = MemoryScopeQuestion {
            id: self.writer.ids().next(),
            proposal_id: proposal.id,
            session_id,
            status: ScopeQuestionStatus::Pending,
            answer: None,
            asked_at: self.clock.now(),
            answered_at: None,
        };
        self.writer.commit(
            self.event(
                origin,
                origin.stream(),
                DomainEvent::MemoryScopeQuestionRaised(MemoryScopeQuestionRaised {
                    question_id: question.id,
                    proposal_id: proposal.id,
                    session_id,
                }),
                Some(caused_by),
            ),
            vec![StateMutation::InsertMemoryScopeQuestion(Box::new(
                question.clone(),
            ))],
        )?;
        Ok(question.id)
    }

    /// Answer a scope question as `by`, and curate its proposal.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::NotFound`] for an unknown question,
    /// [`RuntimeError::Refused`] for one asked of someone else or no longer
    /// pending, or a project answer where the session has no project.
    pub fn answer_scope(
        &self,
        by: PrincipalId,
        question_id: MemoryScopeQuestionId,
        answer: ScopeAnswer,
    ) -> RuntimeResult<Curated> {
        let question =
            memory_repo::get_question(&self.db.reader()?, question_id)?.ok_or_else(|| {
                RuntimeError::NotFound(format!("memory scope question {question_id}"))
            })?;
        let origin = self.session_origin(question.session_id)?;
        if origin.principal_id != by {
            return Err(RuntimeError::Refused(
                "the question was asked of another principal".to_owned(),
            ));
        }
        if question.status != ScopeQuestionStatus::Pending {
            return Err(RuntimeError::Refused(
                "the question is no longer pending".to_owned(),
            ));
        }
        let scope = scope_for(answer, &origin)?;
        let answered = self.writer.commit(
            self.event(
                &origin,
                origin.stream(),
                DomainEvent::MemoryScopeQuestionAnswered(MemoryScopeQuestionAnswered {
                    question_id,
                    answer,
                }),
                None,
            ),
            vec![StateMutation::AnswerMemoryScopeQuestion {
                question_id,
                answer,
                scope,
            }],
        )?;
        self.curate(&origin, question.proposal_id, None, Some(answered.id))
    }

    /// Withdraw a session's pending questions, each proposal ending rejected
    /// for want of a scope. Returns how many.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn withdraw_questions(&self, session_id: SessionId) -> RuntimeResult<usize> {
        let origin = self.session_origin(session_id)?;
        let pending = memory_repo::pending_questions(&self.db.reader()?, session_id)?;
        for question in &pending {
            let withdrawn = self.writer.commit(
                self.event(
                    &origin,
                    origin.stream(),
                    DomainEvent::MemoryScopeQuestionWithdrawn(MemoryScopeQuestionWithdrawn {
                        question_id: question.id,
                    }),
                    None,
                ),
                vec![StateMutation::WithdrawMemoryScopeQuestion {
                    question_id: question.id,
                }],
            )?;
            if let Some(proposal) =
                memory_repo::get_proposal(&self.db.reader()?, question.proposal_id)?
                && proposal.status == ProposalStatus::Proposed
            {
                self.apply(
                    &origin,
                    &proposal,
                    &Decision {
                        action: CurationAction::Reject,
                        status: ProposalStatus::Rejected,
                        reason: "no scope was given before the session closed".to_owned(),
                        target: None,
                        promotion: None,
                    },
                    None,
                    Some(withdrawn.id),
                )?;
            }
        }
        Ok(pending.len())
    }

    // ── The person's acts ───────────────────────────────

    /// Read a person's message for "remember" and, if it asks, propose what
    /// it asks as theirs, cited to the message. Only for a message recorded
    /// from the person.
    ///
    /// # Errors
    ///
    /// As [`MemoryHost::propose`].
    pub fn remember_in_message(
        &self,
        origin: &Origin,
        message: &str,
        message_event: EventId,
    ) -> RuntimeResult<Option<Proposed>> {
        let Some(request) = remember::detect(message) else {
            return Ok(None);
        };
        let scope = match request.scope {
            Some(StatedScope::Everywhere) => Some(scope_for(ScopeAnswer::Everywhere, origin)?),
            Some(StatedScope::Project) => Some(scope_for(ScopeAnswer::Project, origin)?),
            None => None,
        };
        self.propose(
            origin,
            ProposalRequest {
                proposed_by: Proposer::Person,
                authority: EvidenceAuthority::UserExplicit,
                r#type: MemoryType::Fact,
                content: request.content,
                entities: Vec::new(),
                rationale: String::new(),
                scope,
                source_events: vec![message_event],
                supersedes: None,
                caused_by: Some(message_event),
            },
        )
        .map(Some)
    }

    /// Remember `content` as the person's, where `answer` says.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a project answer outside any
    /// project, and as [`MemoryHost::propose`].
    pub fn remember(
        &self,
        origin: &Origin,
        content: &str,
        r#type: MemoryType,
        answer: ScopeAnswer,
    ) -> RuntimeResult<Proposed> {
        let scope = scope_for(answer, origin)?;
        self.propose(
            origin,
            ProposalRequest {
                proposed_by: Proposer::Person,
                authority: EvidenceAuthority::UserExplicit,
                r#type,
                content: content.to_owned(),
                entities: Vec::new(),
                rationale: String::new(),
                scope: Some(scope),
                source_events: Vec::new(),
                supersedes: None,
                caused_by: None,
            },
        )
    }

    /// Correct a current memory: the person's new claim, which supersedes it.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a memory that is not the
    /// person's or not current, and as [`MemoryHost::propose`].
    pub fn correct(
        &self,
        origin: &Origin,
        memory_id: MemoryId,
        content: &str,
    ) -> RuntimeResult<Proposed> {
        let old = self.owned_memory(origin.principal_id, memory_id)?;
        if !old.is_current_at(self.clock.now()) {
            return Err(RuntimeError::Refused(
                "only a current memory is corrected; this one is history".to_owned(),
            ));
        }
        self.propose(
            origin,
            ProposalRequest {
                proposed_by: Proposer::Person,
                authority: EvidenceAuthority::UserExplicit,
                r#type: old.r#type,
                content: content.to_owned(),
                entities: old.entities.clone(),
                rationale: String::new(),
                scope: Some(old.scope.clone()),
                source_events: Vec::new(),
                supersedes: Some(memory_id),
                caused_by: None,
            },
        )
    }

    /// Pin a memory: kept, always in view, and of full importance.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a memory that is not the
    /// person's, and the store's error for a forgotten one.
    pub fn pin(&self, origin: &Origin, memory_id: MemoryId) -> RuntimeResult<()> {
        self.owned_memory(origin.principal_id, memory_id)?;
        self.writer.commit(
            self.event(
                origin,
                StreamRef::memory(memory_id),
                DomainEvent::MemoryRetentionChanged(MemoryRetentionChanged {
                    memory_id,
                    retention_tier: RetentionTier::Pinned,
                    importance: UnitInterval::ONE,
                }),
                None,
            ),
            vec![StateMutation::SetMemoryRetention {
                memory_id,
                retention_tier: RetentionTier::Pinned,
                importance: UnitInterval::ONE,
            }],
        )?;
        Ok(())
    }

    /// Forget: clear the words of a memory, or of a proposal that became
    /// none, from every store memory keeps, keep the identities, and purge
    /// the artifacts that held the words.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for something not the person's, or
    /// a proposal that became a memory (forget the memory instead), and
    /// [`RuntimeError::NotFound`] for something unknown.
    pub fn forget(&self, origin: &Origin, target: ForgetTarget) -> RuntimeResult<()> {
        let reader = self.db.reader()?;
        let (memory_id, proposals, stream) = match target {
            ForgetTarget::Memory(memory_id) => {
                drop(reader);
                self.owned_memory(origin.principal_id, memory_id)?;
                let proposals = memory_repo::proposals_of(&self.db.reader()?, memory_id)?;
                (Some(memory_id), proposals, StreamRef::memory(memory_id))
            }
            ForgetTarget::Proposal(proposal_id) => {
                let proposal = memory_repo::get_proposal(&reader, proposal_id)?
                    .filter(|proposal| proposal.forgotten_at.is_none())
                    .ok_or_else(|| {
                        RuntimeError::NotFound(format!("memory proposal {proposal_id}"))
                    })?;
                if let Some(memory_id) = proposal.memory_id {
                    return Err(RuntimeError::Refused(format!(
                        "the proposal became memory {memory_id}; forget that memory instead"
                    )));
                }
                let session = memory_repo::proposal_session(&reader, proposal_id)?;
                let session_principal = match session {
                    Some(id) => session_repo::get(&reader, id)?.map(|s| s.principal_id),
                    None => None,
                };
                let scope_owner = proposal.proposed_scope.as_ref().and_then(user_of);
                let owner = scope_owner.or(session_principal);
                if owner != Some(origin.principal_id) {
                    return Err(RuntimeError::Refused(
                        "the proposal is not this principal's to forget".to_owned(),
                    ));
                }
                let stream = session.map_or_else(StreamRef::system, StreamRef::session);
                // A question about a proposal being forgotten asks nothing
                // any more: it is withdrawn first, so the person is not asked
                // to choose a scope for words that are gone.
                if let Some(session_id) = session {
                    for question in memory_repo::pending_questions(&reader, session_id)?
                        .into_iter()
                        .filter(|q| q.proposal_id == proposal_id)
                    {
                        self.writer.commit(
                            self.event(
                                origin,
                                stream.clone(),
                                DomainEvent::MemoryScopeQuestionWithdrawn(
                                    MemoryScopeQuestionWithdrawn {
                                        question_id: question.id,
                                    },
                                ),
                                None,
                            ),
                            vec![StateMutation::WithdrawMemoryScopeQuestion {
                                question_id: question.id,
                            }],
                        )?;
                    }
                }
                (None, vec![proposal_id], stream)
            }
        };
        self.writer.commit(
            self.event(
                origin,
                stream,
                DomainEvent::MemoryForgotten(MemoryForgotten {
                    memory_id,
                    proposal_ids: proposals.clone(),
                }),
                None,
            ),
            vec![StateMutation::ForgetMemory {
                memory_id,
                proposal_ids: proposals.clone(),
            }],
        )?;
        self.purge(&proposals);
        Ok(())
    }

    /// Purge the body artifacts of `proposals`. A purge that fails is left
    /// for [`MemoryHost::finish_purges`] at the next start: the forget is
    /// committed, and the words are cleared from every table already. A
    /// session's deletion purges the bodies of the proposals it forgot
    /// with a memory the same way.
    pub(crate) fn purge(&self, proposals: &[MemoryProposalId]) -> usize {
        let Ok(reader) = self.db.reader() else {
            return 0;
        };
        let mut purged = 0;
        for proposal in proposals {
            match memory_repo::proposal_body(&reader, *proposal) {
                Ok(Some(artifact)) => match self.artifacts.purge_content(artifact) {
                    Ok(_) => purged += 1,
                    Err(error) => {
                        tracing::warn!(%error, %artifact, "could not purge a forgotten memory's words")
                    }
                },
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(%error, %proposal, "could not find a forgotten proposal's words")
                }
            }
        }
        purged
    }

    /// Finish purging the words of everything forgotten. A host runs it when
    /// it starts; a purge already done is done again harmlessly.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn finish_purges(&self) -> RuntimeResult<usize> {
        let proposals = memory_repo::forgotten_proposals(&self.db.reader()?)?;
        Ok(self.purge(&proposals))
    }

    /// The memory, if it is `by`'s: bound to them, or to no person at all.
    /// A forgotten memory is not found: there is nothing left to pin,
    /// correct or forget again.
    fn owned_memory(&self, by: PrincipalId, memory_id: MemoryId) -> RuntimeResult<Memory> {
        let memory = memory_repo::get(&self.db.reader()?, memory_id)?
            .filter(|memory| memory.forgotten_at.is_none())
            .ok_or_else(|| RuntimeError::NotFound(format!("memory {memory_id}")))?;
        match user_of(&memory.scope) {
            Some(owner) if owner != by => Err(RuntimeError::Refused(
                "the memory is another principal's".to_owned(),
            )),
            _ => Ok(memory),
        }
    }

    // ── Consolidation ─────────────────────────────────────────

    /// Consolidate a session: decide its undecided proposals, expire what has
    /// lapsed, and make an episode of its work, superseding its earlier one.
    /// Idempotent by event range: `None` when the range was consolidated
    /// already, or the session has done no work.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session, and
    /// the store's error otherwise.
    pub fn consolidate(&self, session_id: SessionId) -> RuntimeResult<Option<Consolidation>> {
        // Nothing an undone turn's evidence made is consolidated, and its
        // range ends at the undo's cut.
        self.reject_undone(session_id)?;
        let origin = self.session_origin(session_id)?;
        let reader = self.db.reader()?;
        let Some((first, last)) = memory_repo::work_range(&reader, session_id)? else {
            return Ok(None);
        };
        if memory_repo::episode_for_range(&reader, session_id, first, last)?.is_some()
            || memory_repo::consolidated_through(&reader, session_id, last)?
        {
            return Ok(None);
        }
        drop(reader);

        let started = self.writer.commit(
            self.event(
                &origin,
                origin.stream(),
                DomainEvent::MemoryConsolidationStarted(MemoryConsolidationStarted {
                    session_id,
                    first_event_id: first,
                    last_event_id: last,
                }),
                None,
            ),
            Vec::new(),
        )?;

        let mut decided = 0_u32;
        let mut merged = 0_u32;
        let undecided: Vec<MemoryProposal> = {
            let reader = self.db.reader()?;
            let mut all = memory_repo::proposals_for_session(
                &reader,
                session_id,
                Some(ProposalStatus::Proposed),
            )?;
            all.extend(memory_repo::proposals_for_session(
                &reader,
                session_id,
                Some(ProposalStatus::Shadow),
            )?);
            all
        };
        for proposal in undecided {
            // What an interrupted host left undecided, and nothing else will
            // decide, is rejected rather than kept forever: an episode whose
            // making stopped half way (this consolidation makes the range's
            // episode afresh), and a proposal waiting on a scope with no
            // question left to ask it.
            if let Some(reason) = self.orphaned(session_id, &proposal)? {
                self.apply(
                    &origin,
                    &proposal,
                    &Decision {
                        action: CurationAction::Reject,
                        status: ProposalStatus::Rejected,
                        reason,
                        target: None,
                        promotion: None,
                    },
                    None,
                    Some(started.id),
                )?;
                decided += 1;
                continue;
            }
            match self.curate(&origin, proposal.id, None, Some(started.id))? {
                Curated::Merged(_) => {
                    decided += 1;
                    merged += 1;
                }
                Curated::Promoted(_) | Curated::Superseded { .. } | Curated::Rejected { .. } => {
                    decided += 1;
                }
                Curated::Shadow => {
                    if proposal.status == ProposalStatus::Proposed {
                        decided += 1;
                    }
                }
                Curated::AwaitingScope(_) | Curated::ForModel | Curated::Unchanged => {}
            }
        }

        let expired = self.expire_lapsed(&origin, started.id)?;
        let episode_id = self.make_episode(&origin, session_id, first, last, started.id)?;

        self.writer.commit(
            self.event(
                &origin,
                origin.stream(),
                DomainEvent::MemoryConsolidationCompleted(MemoryConsolidationCompleted {
                    session_id,
                    last_event_id: last,
                    episode_id,
                    proposals_decided: decided,
                    duplicates_merged: merged,
                    memories_expired: expired,
                }),
                Some(started.id),
            ),
            Vec::new(),
        )?;
        Ok(Some(Consolidation {
            last_event_id: last,
            episode_id,
            proposals_decided: decided,
            duplicates_merged: merged,
            memories_expired: expired,
        }))
    }

    /// Why a proposal is an orphan to reject, if it is one.
    fn orphaned(
        &self,
        session_id: SessionId,
        proposal: &MemoryProposal,
    ) -> RuntimeResult<Option<String>> {
        if proposal.status != ProposalStatus::Proposed {
            return Ok(None);
        }
        if proposal.proposed_by == Proposer::Rules && proposal.proposed_type == MemoryType::Episode
        {
            return Ok(Some(
                "an episode whose making was interrupted; the range is consolidated afresh"
                    .to_owned(),
            ));
        }
        if proposal.proposed_scope.is_none()
            && !memory_repo::pending_questions(&self.db.reader()?, session_id)?
                .iter()
                .any(|q| q.proposal_id == proposal.id)
        {
            return Ok(Some(
                "no scope was given, and no question is left to ask".to_owned(),
            ));
        }
        Ok(None)
    }

    /// Expire every active memory in the session's situation whose validity
    /// has ended.
    fn expire_lapsed(&self, origin: &Origin, caused_by: EventId) -> RuntimeResult<u32> {
        let now = self.clock.now();
        let lapsed: Vec<MemoryId> =
            memory_repo::eligible(&self.db.reader()?, &origin.situation(), false, now)?
                .into_iter()
                .filter(|m| {
                    m.currency == Currency::Active
                        && m.forgotten_at.is_none()
                        && m.valid_until.is_some_and(|until| until <= now)
                })
                .map(|m| m.id)
                .collect();
        for memory_id in &lapsed {
            self.writer.commit(
                self.event(
                    origin,
                    StreamRef::memory(*memory_id),
                    DomainEvent::MemoryExpired(MemoryExpired {
                        memory_id: *memory_id,
                    }),
                    Some(caused_by),
                ),
                vec![StateMutation::ExpireMemory {
                    memory_id: *memory_id,
                }],
            )?;
        }
        Ok(u32::try_from(lapsed.len()).unwrap_or(u32::MAX))
    }

    /// Assemble an episode of the session's work from the ledger and the
    /// records, interpreting nothing, and promote it through the rules as the
    /// host's own observation.
    fn make_episode(
        &self,
        origin: &Origin,
        session_id: SessionId,
        first: EventId,
        last: EventId,
        caused_by: EventId,
    ) -> RuntimeResult<Option<MemoryId>> {
        let reader = self.db.reader()?;
        let session = session_repo::get(&reader, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        let task = match session.current_task_id {
            Some(task_id) => task_repo::get(&reader, task_id)?,
            None => None,
        };
        let turns = session_repo::list_turns(&reader, session_id)?;
        let operations = memory_repo::session_operations(&reader, session_id)?;
        let made: Vec<MemoryId> = memory_repo::proposals_for_session(
            &reader,
            session_id,
            Some(ProposalStatus::Accepted),
        )?
        .into_iter()
        .filter_map(|p| p.memory_id)
        .collect();
        let earlier = memory_repo::latest_episode(&reader, session_id)?.map(|d| d.memory_id);
        drop(reader);

        let objective: String = task
            .as_ref()
            .map(|t| {
                t.objective
                    .chars()
                    .take(MAX_EPISODE_OBJECTIVE_CHARS)
                    .collect()
            })
            .unwrap_or_default();
        let outcome = turns
            .last()
            .map(|t| format!("{:?}", t.status).to_uppercase())
            .unwrap_or_else(|| "NO TURNS".to_owned());
        let approach = summarize_kinds(operations.iter().map(|(kind, _)| kind.as_str()));
        let failures: Vec<String> = operations
            .iter()
            .filter(|(_, status)| status == "FAILED")
            .map(|(kind, _)| kind.clone())
            .collect();
        let content = format!(
            "Session {session_id}: {objective}. {turns} turn{s}, the last {outcome}. {approach}{failed}",
            turns = turns.len(),
            s = if turns.len() == 1 { "" } else { "s" },
            approach = if approach.is_empty() {
                "No tools were used.".to_owned()
            } else {
                format!("Used {approach}.")
            },
            failed = if failures.is_empty() {
                String::new()
            } else {
                format!(
                    " {} operation{} failed.",
                    failures.len(),
                    if failures.len() == 1 { "" } else { "s" }
                )
            },
        );
        let content = clip_to_bound(&content);

        let draft = EpisodeDraft {
            session_id,
            task_id: task.as_ref().map(|t| t.id),
            started_at: session.created_at,
            ended_at: self.clock.now(),
            objective,
            approach,
            outcome,
            failures,
            decision_memory_ids: made,
            first,
            last,
            supersedes: earlier,
        };
        let proposed = self.propose_episode(origin, &content, draft, caused_by)?;
        Ok(proposed)
    }

    fn propose_episode(
        &self,
        origin: &Origin,
        content: &str,
        draft: EpisodeDraft,
        caused_by: EventId,
    ) -> RuntimeResult<Option<MemoryId>> {
        let request = ProposalRequest {
            proposed_by: Proposer::Rules,
            authority: EvidenceAuthority::ToolDirectObservation,
            r#type: MemoryType::Episode,
            content: content.to_owned(),
            entities: Vec::new(),
            rationale: String::new(),
            scope: curate::default_scope(&origin.situation()),
            source_events: vec![draft.first, draft.last],
            supersedes: None,
            caused_by: Some(caused_by),
        };
        let entities = tidy_entities(&request.entities);
        if let Some(reason) = refusal(&request, &entities) {
            self.writer.commit(
                self.event(
                    origin,
                    origin.stream(),
                    DomainEvent::MemoryProposalRefused(MemoryProposalRefused {
                        proposed_by: Proposer::Rules,
                        reason,
                    }),
                    Some(caused_by),
                ),
                Vec::new(),
            )?;
            return Ok(None);
        }
        let Some(scope) = request.scope.clone() else {
            return Ok(None);
        };
        // Record the proposal as any other, then decide it here, with the
        // episode's detail and its supersession in the same commit.
        let body = self.put_body(&Body {
            content,
            entities: &entities,
            rationale: "",
        })?;
        let proposal = MemoryProposal {
            id: self.writer.ids().next(),
            proposed_by: Proposer::Rules,
            source_events: request.source_events.clone(),
            proposed_type: MemoryType::Episode,
            proposed_content: content.to_owned(),
            proposed_scope: Some(scope.clone()),
            proposed_entities: Vec::new(),
            authority: EvidenceAuthority::ToolDirectObservation,
            rationale: String::new(),
            status: ProposalStatus::Proposed,
            memory_id: None,
            created_at: self.clock.now(),
            decided_at: None,
            forgotten_at: None,
        };
        let created = self.writer.commit(
            self.event(
                origin,
                origin.stream(),
                DomainEvent::MemoryProposalCreated(MemoryProposalCreated {
                    proposal_id: proposal.id,
                    proposed_by: Proposer::Rules,
                    proposed_type: MemoryType::Episode,
                    authority: EvidenceAuthority::ToolDirectObservation,
                    body_artifact_id: body,
                    source_events: request.source_events.clone(),
                    proposed_scope: Some(scope.clone()),
                }),
                Some(caused_by),
            ),
            vec![StateMutation::InsertMemoryProposal(Box::new(
                proposal.clone(),
            ))],
        )?;
        let situation = origin.situation();
        let verdict = curate::rules(
            &proposal,
            RulesContext {
                origin: &situation,
                // An episode is never a duplicate of another: each covers its
                // own range, and a later one supersedes the earlier.
                current: &[],
                supersedes: None,
                model_curator: false,
            },
        );
        let Verdict::Decided(decision) = verdict else {
            return Ok(None);
        };
        match self.apply(origin, &proposal, &decision, Some(draft), Some(created.id))? {
            Curated::Promoted(memory_id) | Curated::Superseded { memory_id, .. } => {
                Ok(Some(memory_id))
            }
            _ => Ok(None),
        }
    }

    // ── Plumbing ───────────────────────────────────────────────────────────

    pub(crate) fn db(&self) -> &Arc<Database> {
        &self.db
    }

    pub(crate) fn writer(&self) -> &Arc<EventWriter> {
        &self.writer
    }

    pub(crate) fn artifacts(&self) -> &Arc<dyn ArtifactStore> {
        &self.artifacts
    }

    pub(crate) fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// An event on the origin's stream, recall's and the tools' among them.
    pub(crate) fn memory_event(
        &self,
        origin: &Origin,
        payload: DomainEvent,
        caused_by: Option<EventId>,
    ) -> NewEvent {
        self.event(origin, origin.stream(), payload, caused_by)
    }

    fn put_body(&self, body: &Body<'_>) -> RuntimeResult<ArtifactId> {
        let bytes = serde_json::to_vec(body)
            .map_err(|error| RuntimeError::Configuration(error.to_string()))?;
        Ok(self
            .artifacts
            .put(
                &bytes,
                PutRequest::new(ArtifactKind::Blob, "application/json"),
            )?
            .id)
    }

    fn event(
        &self,
        origin: &Origin,
        stream: StreamRef,
        payload: DomainEvent,
        caused_by: Option<EventId>,
    ) -> NewEvent {
        let mut builder =
            NewEvent::builder(stream, self.clock.now(), payload).principal(origin.principal_id);
        if let Some(id) = origin.session_id {
            builder = builder.session(id);
        }
        if let Some(id) = origin.task_id {
            builder = builder.task(id);
        }
        if let Some(id) = origin.agent_id {
            builder = builder.agent(id);
        }
        if let Some(id) = origin.project {
            builder = builder.workspace(id);
        }
        if let Some(id) = caused_by {
            builder = builder.caused_by(id);
        }
        builder.build()
    }
}

/// The embedding source `source` names, its key, where it needs one,
/// resolved by the host's keyring and environment: for a host that keeps
/// memory without running sessions, as the CLI's memory commands do.
///
/// # Errors
///
/// Returns [`RuntimeError::Configuration`] for a source that cannot be used.
pub fn embedder_for(
    source: &crate::config::EmbeddingConfig,
) -> RuntimeResult<Arc<dyn oath_inference::embedding::Embedder>> {
    crate::session::build_embedder(
        source,
        Arc::new(oath_execution::credential::HostCredentialResolver::system()),
    )
}

/// An episode's detail before the memory it belongs to has an identity.
#[derive(Debug, Clone)]
struct EpisodeDraft {
    session_id: SessionId,
    task_id: Option<TaskId>,
    started_at: Timestamp,
    ended_at: Timestamp,
    objective: String,
    approach: String,
    outcome: String,
    failures: Vec<String>,
    decision_memory_ids: Vec<MemoryId>,
    first: EventId,
    last: EventId,
    /// The session's earlier episode, which this one supersedes.
    supersedes: Option<MemoryId>,
}

impl EpisodeDraft {
    fn detail(&self, memory_id: MemoryId) -> EpisodeDetail {
        EpisodeDetail {
            memory_id,
            session_id: self.session_id,
            task_id: self.task_id,
            started_at: self.started_at,
            ended_at: self.ended_at,
            objective: self.objective.clone(),
            approach: self.approach.clone(),
            outcome: self.outcome.clone(),
            failures: self.failures.clone(),
            decision_memory_ids: self.decision_memory_ids.clone(),
            artifact_ids: Vec::new(),
            unresolved: Vec::new(),
            first_event_id: self.first,
            last_event_id: self.last,
        }
    }
}

/// A follow-up record of a curation: on a memory's stream, caused by the
/// curation, attributed as the curation was.
fn record_event(
    curated: &EventEnvelope,
    stream: StreamRef,
    payload: DomainEvent,
    at: Timestamp,
) -> NewEvent {
    let mut builder = NewEvent::builder(stream, at, payload).caused_by(curated.id);
    if let Some(id) = curated.principal_id {
        builder = builder.principal(id);
    }
    if let Some(id) = curated.session_id {
        builder = builder.session(id);
    }
    if let Some(id) = curated.task_id {
        builder = builder.task(id);
    }
    if let Some(id) = curated.agent_id {
        builder = builder.agent(id);
    }
    if let Some(id) = curated.workspace_id {
        builder = builder.workspace(id);
    }
    builder.build()
}

/// The tools whose results may be another agent's words, read whatever they
/// were given: a memory citing one's call carries the proposer's own inference,
/// never a tool's observation. One list for the memory pipeline and for an
/// execution's evidence ([`crate::sdk::result_authority`]), so that a read from
/// code is classed as the same read by the model is; an `artifact.read` relays
/// when a child's or a remote task's result names its artifact
/// (`reads_a_relayed_artifact`).
pub const RELAYING_TOOLS: &[&str] = &[
    "agents.join",
    "agents.message",
    crate::remote_tasks::TOOL,
    "history.search",
    "history.read",
    "history.event",
    "artifact.search",
];

/// Whether a call of `tool` shows one artifact it names in its arguments,
/// which relays another agent's words when a child's or a remote task's
/// result names that artifact: `artifact.read`, and `artifact.view`, which
/// shows an image as a read shows lines.
pub(crate) fn reads_an_artifact(tool: &str) -> bool {
    matches!(tool, "artifact.read" | "artifact.view")
}

/// Whether an `artifact.read` whose call's `arguments` are these read an
/// artifact a child's or a remote task's result names, or what a search of the
/// web or a browser came to, and so may show another agent's words or a model's account: what the memory pipeline asks of a cited read and an
/// execution of a read from code. Arguments that name no artifact name none the
/// host can check, and are not; a store that cannot be read fails closed, as
/// relayed.
pub(crate) fn reads_a_relayed_artifact(db: &Database, arguments: &str) -> bool {
    let Some(artifact) = serde_json::from_str::<serde_json::Value>(arguments)
        .ok()
        .and_then(|v| v["artifact_id"].as_str().and_then(|id| id.parse().ok()))
    else {
        return false;
    };
    db.reader()
        .and_then(|reader| {
            Ok(agent_repo::result_names_artifact(&reader, artifact)?
                || agent_repo::keeps_a_result_of(&reader, artifact, crate::searching::TOOL)?
                || agent_repo::keeps_a_result_of(&reader, artifact, crate::browsers::TOOL)?)
        })
        .unwrap_or(true)
}

/// The authority and family of an evidence edge citing `source`.
fn classify(
    source: &memory_repo::SourceEvent,
    relays_an_agent: bool,
    proposal: &MemoryProposal,
    origin: &Origin,
) -> (EvidenceAuthority, EvidenceOrigin) {
    let (authority, from) = classify_source(source, relays_an_agent, proposal, origin);
    // What the operation recorded only ever lowers it: a memory citing a
    // Python execution that read an MCP tool's answer rests on that
    // answer's authority, never a direct observation's.
    let authority = source
        .recorded_authority
        .map_or(authority, |recorded| recorded.min(authority));
    (authority, from)
}

fn classify_source(
    source: &memory_repo::SourceEvent,
    relays_an_agent: bool,
    proposal: &MemoryProposal,
    origin: &Origin,
) -> (EvidenceAuthority, EvidenceOrigin) {
    let person = source.principal_id.unwrap_or(origin.principal_id);
    match source.event_type.as_str() {
        // The person's message, or the person's own command.
        "session.user_message.received" | "turn.message.received" => {
            return (
                EvidenceAuthority::UserExplicit,
                EvidenceOrigin::Person(person),
            );
        }
        "memory.proposal.created" if proposal.proposed_by == Proposer::Person => {
            return (
                EvidenceAuthority::UserExplicit,
                EvidenceOrigin::Person(person),
            );
        }
        _ => {}
    }
    // What may be another agent's words, a child's inference or a remote
    // agent's assertion, is never a tool's observation: a memory citing it
    // carries the proposer's own inference.
    if source.stream_kind == oath_core::event::StreamKind::Operation.label()
        && !relays_an_agent
        && let Ok(operation) = source.stream_id.parse()
    {
        // An MCP tool's answer is a third party's, external evidence and
        // never a direct observation.
        let authority = if source
            .operation_kind
            .as_deref()
            .is_some_and(crate::resources::answers_from_a_server)
        {
            EvidenceAuthority::ExternalSource
        } else {
            EvidenceAuthority::ToolDirectObservation
        };
        return (authority, EvidenceOrigin::Operation(operation));
    }
    if proposal.proposed_by == Proposer::Rules
        && let Some(session) = source.session_id
    {
        // What the host read out of a session's own ledger.
        return (
            EvidenceAuthority::ToolDirectObservation,
            EvidenceOrigin::Ledger(session),
        );
    }
    (EvidenceAuthority::AgentInference, EvidenceOrigin::Inference)
}

/// Why a candidate must not be persisted, quoting nothing of it.
fn refusal(request: &ProposalRequest, entities: &[String]) -> Option<String> {
    if let Err(error) = check_content(&request.content) {
        return Some(format!("its content is unusable: {error}"));
    }
    if entities.len() > MAX_ENTITIES {
        return Some(format!("it names more than {MAX_ENTITIES} entities"));
    }
    if entities.iter().any(|e| e.len() > MAX_ENTITY_BYTES) {
        return Some(format!("an entity is longer than {MAX_ENTITY_BYTES} bytes"));
    }
    if request.source_events.len() > MAX_SOURCE_EVENTS {
        return Some(format!(
            "it rests on more than {MAX_SOURCE_EVENTS} events; a proposal cites at most \
             {MAX_CITATIONS} operations"
        ));
    }
    if request.rationale.len() > MAX_RATIONALE_BYTES {
        return Some(format!(
            "its rationale is longer than {MAX_RATIONALE_BYTES} bytes"
        ));
    }
    for text in std::iter::once(request.content.as_str())
        .chain(entities.iter().map(String::as_str))
        .chain(std::iter::once(request.rationale.as_str()))
    {
        if let Err(refused) = secret::screen(text) {
            return Some(format!("it holds {}", refused.reason));
        }
    }
    None
}

/// Entities trimmed, emptied ones dropped, each once.
fn tidy_entities(entities: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for entity in entities {
        let entity = entity.trim();
        if !entity.is_empty() && !out.iter().any(|e| e == entity) {
            out.push(entity.to_owned());
        }
    }
    out
}

/// The scope an answer names for an origin's person and project.
fn scope_for(answer: ScopeAnswer, origin: &Origin) -> RuntimeResult<MemoryScope> {
    match (answer, origin.project) {
        (ScopeAnswer::Project, Some(project)) => Ok(answer.scope(origin.principal_id, project)),
        (ScopeAnswer::Project, None) => Err(RuntimeError::Refused(
            "there is no project here to remember it in; remember it everywhere instead".to_owned(),
        )),
        (ScopeAnswer::Everywhere, _) => {
            Ok(MemoryScope::new([ScopeBinding::User(origin.principal_id)])?)
        }
    }
}

/// The person a scope binds to, if any.
fn user_of(scope: &MemoryScope) -> Option<PrincipalId> {
    scope.bindings().iter().find_map(|b| match b {
        ScopeBinding::User(person) => Some(*person),
        _ => None,
    })
}

/// "fs.read ×3, process.run" from operation kinds, in first-use order.
fn summarize_kinds<'a>(kinds: impl Iterator<Item = &'a str>) -> String {
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for kind in kinds {
        match counts.iter_mut().find(|(k, _)| *k == kind) {
            Some((_, n)) => *n += 1,
            None => counts.push((kind, 1)),
        }
    }
    counts
        .iter()
        .map(|(kind, n)| {
            if *n == 1 {
                (*kind).to_owned()
            } else {
                format!("{kind} ×{n}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Content cut to a memory's bound at a character boundary.
fn clip_to_bound(content: &str) -> String {
    let bound = oath_core::memory::MAX_CONTENT_BYTES;
    if content.len() <= bound {
        return content.to_owned();
    }
    let mut end = bound - '…'.len_utf8();
    while !content.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &content[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::memory::{MemoryType, ProposalStatus};

    fn proposal(by: Proposer) -> MemoryProposal {
        MemoryProposal {
            id: oath_core::ids::MemoryProposalId::generate(),
            proposed_by: by,
            source_events: Vec::new(),
            proposed_type: MemoryType::Fact,
            proposed_content: "the parser drops trailing commas".into(),
            proposed_scope: None,
            proposed_entities: Vec::new(),
            authority: EvidenceAuthority::AgentInference,
            rationale: "a review said so".into(),
            status: ProposalStatus::Proposed,
            memory_id: None,
            created_at: oath_core::Timestamp::UNIX_EPOCH,
            decided_at: None,
            forgotten_at: None,
        }
    }

    fn on_operation(kind: &str) -> memory_repo::SourceEvent {
        memory_repo::SourceEvent {
            id: oath_core::ids::EventId::generate(),
            event_type: "operation.completed".into(),
            stream_kind: oath_core::event::StreamKind::Operation.label().into(),
            stream_id: oath_core::ids::OperationId::generate().to_string(),
            principal_id: None,
            session_id: None,
            operation_kind: Some(kind.into()),
            recorded_authority: None,
        }
    }

    // A memory citing an `artifact.view` of an image a child's or a remote
    // task's result names rests on that agent's words, as one citing
    // `artifact.read` of it does.
    #[test]
    fn a_view_relays_as_a_read_of_the_same_artifact_does() {
        assert!(reads_an_artifact("artifact.read"));
        assert!(reads_an_artifact("artifact.view"));
        assert!(!reads_an_artifact("artifact.search"));
        assert!(!reads_an_artifact("inspect.file"));
    }

    // A tool's observation cited by a memory is the tool's; a join's, a
    // delegation's or a message's is another agent's words, a child's inference
    // or a remote agent's assertion, which a memory citing it carries only as
    // the proposer's own inference.
    #[test]
    fn evidence_relayed_from_another_agent_is_never_a_tools_observation() {
        let origin = Origin {
            principal_id: oath_core::principal::LOCAL_USER,
            project: None,
            session_id: None,
            task_id: None,
            agent_id: None,
        };
        let proposal = proposal(Proposer::Agent);
        let (read, _) = classify(&on_operation("inspect.file"), false, &proposal, &origin);
        assert_eq!(read, EvidenceAuthority::ToolDirectObservation);
        for kind in RELAYING_TOOLS {
            let (relayed, from) = classify(&on_operation(kind), true, &proposal, &origin);
            assert_eq!(relayed, EvidenceAuthority::AgentInference, "{kind}");
            assert_eq!(from, EvidenceOrigin::Inference, "{kind}");
        }
    }

    // A memory citing an MCP tool's answer, or a Python execution whose calls
    // read one, rests on it at `EXTERNAL_SOURCE`, never as a direct
    // observation; and what an operation recorded never raises a citation.
    #[test]
    fn a_cited_third_partys_words_are_never_a_direct_observation() {
        let origin = Origin {
            principal_id: oath_core::principal::LOCAL_USER,
            project: None,
            session_id: None,
            task_id: None,
            agent_id: None,
        };
        let proposal = proposal(Proposer::Agent);
        let (mcp, _) = classify(
            &on_operation("mcp.github.list_issues"),
            false,
            &proposal,
            &origin,
        );
        assert_eq!(mcp, EvidenceAuthority::ExternalSource);
        let mut execution = on_operation("python.execute");
        let (plain, _) = classify(&execution, false, &proposal, &origin);
        assert_eq!(plain, EvidenceAuthority::ToolDirectObservation);
        execution.recorded_authority = Some(EvidenceAuthority::ExternalSource);
        let (laundered, _) = classify(&execution, false, &proposal, &origin);
        assert_eq!(laundered, EvidenceAuthority::ExternalSource);
        let mut read = on_operation("inspect.file");
        read.recorded_authority = Some(EvidenceAuthority::UserExplicit);
        let (raised, _) = classify(&read, false, &proposal, &origin);
        assert_eq!(raised, EvidenceAuthority::ToolDirectObservation);
    }
}
