//! The memory store.
//!
//! A memory keeps its scope, entities, tags and evidence; it is eligible only
//! where every binding it carries matches; currency moves once; a retraction
//! is final; forgetting clears its words from every store memory keeps; a
//! proposal is decided once unless it is shadow; a scope question is answered
//! or withdrawn once; an episode is made once per range; and a session closes
//! only when nothing of it runs.

use crate::common;

use common::{Bootstrap, Harness};
use oath_core::authority::EvidenceAuthority;
use oath_core::ids::{EventId, MemoryId, MemoryProposalId, WorkspaceId};
use oath_core::memory::{
    CurationAction, CuratorKind, Currency, EmbeddingSource, EmbeddingSpace, EpisodeDetail,
    EvidenceRef, EvidenceRelation, Memory, MemoryCreator, MemoryCuration, MemoryEvidence,
    MemoryProposal, MemoryRelation, MemoryRelationKind, MemoryScope, MemoryScopeQuestion,
    MemoryType, MemoryVisibility, ProposalStatus, Proposer, RetentionTier, ScopeAnswer,
    ScopeBinding, ScopeQuestionStatus, UnitInterval, Veracity,
};
use oath_core::session::{SessionStatus, Turn, TurnStatus};
use oath_store::repository::memory::{self, IndexOwner};
use oath_store::{StateMutation, StoreError};

// --------------------------------------------------------------------------------
// Fixtures
// --------------------------------------------------------------------------------

/// Commit `mutations` on a carrier event, returning the event's identity.
///
/// The event and its state update are one transaction; which event carries them
/// is irrelevant to these assertions, as in the session store's tests.
fn commit(
    h: &Harness,
    b: &Bootstrap,
    mutations: Vec<StateMutation>,
) -> Result<EventId, StoreError> {
    h.writer
        .commit(h.user_message(b.session_id, "carrier"), mutations)
        .map(|envelope| envelope.id)
}

fn source(h: &Harness, b: &Bootstrap) -> EventId {
    commit(h, b, Vec::new()).unwrap()
}

fn unit(value: f64) -> UnitInterval {
    UnitInterval::new(value).unwrap()
}

fn person_scope(b: &Bootstrap) -> MemoryScope {
    MemoryScope::new([ScopeBinding::User(b.principal_id)]).unwrap()
}

fn project_scope(b: &Bootstrap, project: WorkspaceId) -> MemoryScope {
    MemoryScope::new([
        ScopeBinding::User(b.principal_id),
        ScopeBinding::Project(project),
    ])
    .unwrap()
}

fn memory_with(h: &Harness, content: &str, scope: MemoryScope) -> Memory {
    let now = h.now();
    Memory {
        id: h.world.next_id(),
        r#type: MemoryType::Decision,
        subtype: None,
        content: content.to_owned(),
        scope,
        importance: unit(0.6),
        confidence: unit(0.8),
        authority: EvidenceAuthority::UserExplicit,
        veracity: Veracity::Unverified,
        currency: Currency::Active,
        retention_tier: RetentionTier::Durable,
        retrieval_priority: unit(0.5),
        visibility: MemoryVisibility::SharedCanonical,
        valid_from: Some(now),
        valid_until: None,
        last_verified_at: None,
        created_at: now,
        updated_at: now,
        last_accessed_at: None,
        access_count: 0,
        entities: vec!["sqlite".into(), "ledger".into()],
        tags: vec!["storage".into()],
        created_by: MemoryCreator::Person,
        curator_version: None,
        forgotten_at: None,
    }
}

fn evidence_for(memory: &Memory, event: EventId) -> MemoryEvidence {
    MemoryEvidence {
        memory_id: memory.id,
        evidence: EvidenceRef::Event(event),
        relation: EvidenceRelation::Supports,
        authority: EvidenceAuthority::UserExplicit,
        independent_family_id: "person".into(),
        weight: Some(unit(1.0)),
    }
}

fn store_memory(h: &Harness, b: &Bootstrap, memory: &Memory) {
    let event = source(h, b);
    commit(
        h,
        b,
        vec![StateMutation::InsertMemory {
            memory: Box::new(memory.clone()),
            evidence: vec![evidence_for(memory, event)],
        }],
    )
    .unwrap();
}

fn proposal_with(
    h: &Harness,
    b: &Bootstrap,
    content: &str,
    scope: Option<MemoryScope>,
) -> MemoryProposal {
    MemoryProposal {
        id: h.world.next_id(),
        proposed_by: Proposer::Agent,
        source_events: vec![source(h, b), source(h, b)],
        proposed_type: MemoryType::Fact,
        proposed_content: content.to_owned(),
        proposed_scope: scope,
        proposed_entities: vec!["tokio".into()],
        authority: EvidenceAuthority::AgentInference,
        rationale: "the agent saw it twice".into(),
        status: ProposalStatus::Proposed,
        memory_id: None,
        created_at: h.now(),
        decided_at: None,
        forgotten_at: None,
    }
}

fn curation(
    h: &Harness,
    proposal: MemoryProposalId,
    action: CurationAction,
    memory_id: Option<MemoryId>,
) -> MemoryCuration {
    MemoryCuration {
        id: h.world.next_id(),
        proposal_id: proposal,
        action,
        curator: CuratorKind::Rules,
        curator_version: "rules/1".into(),
        memory_id,
        reason: "test".into(),
        decided_at: h.now(),
    }
}

fn indexed(h: &Harness, query: &str) -> Vec<IndexOwner> {
    let connection = h.db.reader().unwrap();
    memory::search_text(&connection, query, 50)
        .unwrap()
        .into_iter()
        .map(|(owner, _)| owner)
        .collect()
}

fn assert_refused_transition(result: Result<EventId, StoreError>) {
    let err = result.unwrap_err();
    assert!(
        matches!(err, StoreError::InvalidTransition { .. }),
        "expected an invalid transition, got {err:?}"
    );
}

// --------------------------------------------------------------------------------
// Memories
// --------------------------------------------------------------------------------

#[test]
fn a_memory_reads_back_with_its_scope_entities_tags_and_evidence() {
    let h = Harness::new();
    let b = h.bootstrap();
    let project: WorkspaceId = h.world.next_id();
    let stored = memory_with(&h, "Use SQLite WAL mode", project_scope(&b, project));
    store_memory(&h, &b, &stored);

    let connection = h.db.reader().unwrap();
    let read = memory::get(&connection, stored.id).unwrap().unwrap();
    let mut expected = stored.clone();
    expected.entities.sort();
    assert_eq!(read, expected);

    let evidence = memory::evidence(&connection, stored.id).unwrap();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].authority, EvidenceAuthority::UserExplicit);
    assert_eq!(indexed(&h, "WAL"), vec![IndexOwner::Memory(stored.id)]);
}

#[test]
fn a_memory_that_contradicts_itself_is_refused_with_its_event() {
    let h = Harness::new();
    let b = h.bootstrap();
    let mut bad = memory_with(&h, "superseded without an end", person_scope(&b));
    bad.currency = Currency::Superseded;
    let err = commit(
        &h,
        &b,
        vec![StateMutation::InsertMemory {
            memory: Box::new(bad.clone()),
            evidence: Vec::new(),
        }],
    )
    .unwrap_err();
    assert!(matches!(err, StoreError::Domain(_)), "{err:?}");
    assert!(
        memory::get(&h.db.reader().unwrap(), bad.id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn evidence_for_another_memory_is_refused() {
    let h = Harness::new();
    let b = h.bootstrap();
    let one = memory_with(&h, "one", person_scope(&b));
    let other = memory_with(&h, "other", person_scope(&b));
    let event = source(&h, &b);
    let err = commit(
        &h,
        &b,
        vec![StateMutation::InsertMemory {
            memory: Box::new(one.clone()),
            evidence: vec![evidence_for(&other, event)],
        }],
    )
    .unwrap_err();
    assert!(matches!(err, StoreError::Domain(_)), "{err:?}");
}

// A memory is eligible only where every binding it carries matches. A
// project-only preference must not leak into another project, and a person's
// memory must not reach another person.
#[test]
fn eligibility_requires_every_binding_to_match_so_project_memory_does_not_leak() {
    let h = Harness::new();
    let b = h.bootstrap();
    let here: WorkspaceId = h.world.next_id();
    let elsewhere: WorkspaceId = h.world.next_id();
    let global = memory_with(&h, "global", MemoryScope::global());
    let personal = memory_with(&h, "personal", person_scope(&b));
    let local = memory_with(&h, "local", project_scope(&b, here));
    let foreign = memory_with(&h, "foreign", project_scope(&b, elsewhere));
    for m in [&global, &personal, &local, &foreign] {
        store_memory(&h, &b, m);
    }
    let connection = h.db.reader().unwrap();
    let ids = |situation: &[ScopeBinding]| -> Vec<MemoryId> {
        memory::eligible(&connection, situation, true, h.now())
            .unwrap()
            .into_iter()
            .map(|m| m.id)
            .collect()
    };

    let in_here = ids(&[
        ScopeBinding::User(b.principal_id),
        ScopeBinding::Project(here),
    ]);
    assert_eq!(in_here, vec![global.id, personal.id, local.id]);

    let nowhere_in_particular = ids(&[ScopeBinding::User(b.principal_id)]);
    assert_eq!(nowhere_in_particular, vec![global.id, personal.id]);

    let someone_else = ids(&[
        ScopeBinding::User(h.world.next_id()),
        ScopeBinding::Project(here),
    ]);
    assert_eq!(someone_else, vec![global.id]);
}

// Superseded, retracted and expired memories are not current, and stay readable
// as history.
#[test]
fn current_recall_excludes_superseded_retracted_and_expired_but_history_keeps_them() {
    let h = Harness::new();
    let b = h.bootstrap();
    let old = memory_with(&h, "old", person_scope(&b));
    let new = memory_with(&h, "new", person_scope(&b));
    let wrong = memory_with(&h, "wrong", person_scope(&b));
    let stale = memory_with(&h, "stale", person_scope(&b));
    for m in [&old, &new, &wrong, &stale] {
        store_memory(&h, &b, m);
    }
    commit(
        &h,
        &b,
        vec![
            StateMutation::SupersedeMemory {
                memory_id: old.id,
                valid_until: h.now(),
            },
            StateMutation::SetMemoryVeracity {
                memory_id: wrong.id,
                veracity: Veracity::Retracted,
                confidence: UnitInterval::ZERO,
            },
            StateMutation::ExpireMemory {
                memory_id: stale.id,
            },
        ],
    )
    .unwrap();

    let connection = h.db.reader().unwrap();
    let situation = [ScopeBinding::User(b.principal_id)];
    let current: Vec<_> = memory::eligible(&connection, &situation, true, h.now())
        .unwrap()
        .into_iter()
        .map(|m| m.id)
        .collect();
    assert_eq!(current, vec![new.id]);

    let history = memory::eligible(&connection, &situation, false, h.now()).unwrap();
    assert_eq!(history.len(), 4);
    let old_read = history.iter().find(|m| m.id == old.id).unwrap();
    assert_eq!(old_read.currency, Currency::Superseded);
    assert!(old_read.valid_until.is_some());
}

#[test]
fn a_memory_is_superseded_or_expired_only_while_active() {
    let h = Harness::new();
    let b = h.bootstrap();
    let m = memory_with(&h, "once", person_scope(&b));
    store_memory(&h, &b, &m);
    commit(
        &h,
        &b,
        vec![StateMutation::ExpireMemory { memory_id: m.id }],
    )
    .unwrap();
    assert_refused_transition(commit(
        &h,
        &b,
        vec![StateMutation::SupersedeMemory {
            memory_id: m.id,
            valid_until: h.now(),
        }],
    ));
    assert_refused_transition(commit(
        &h,
        &b,
        vec![StateMutation::ExpireMemory { memory_id: m.id }],
    ));

    let missing = commit(
        &h,
        &b,
        vec![StateMutation::ExpireMemory {
            memory_id: h.world.next_id(),
        }],
    )
    .unwrap_err();
    assert!(
        matches!(missing, StoreError::NotFound { .. }),
        "{missing:?}"
    );
}

#[test]
fn a_retraction_is_final() {
    let h = Harness::new();
    let b = h.bootstrap();
    let m = memory_with(&h, "claimed", person_scope(&b));
    store_memory(&h, &b, &m);
    commit(
        &h,
        &b,
        vec![StateMutation::SetMemoryVeracity {
            memory_id: m.id,
            veracity: Veracity::Retracted,
            confidence: UnitInterval::ZERO,
        }],
    )
    .unwrap();
    assert_refused_transition(commit(
        &h,
        &b,
        vec![StateMutation::SetMemoryVeracity {
            memory_id: m.id,
            veracity: Veracity::Verified,
            confidence: unit(0.9),
        }],
    ));
}

#[test]
fn a_retraction_with_confidence_is_refused_by_the_schema() {
    let h = Harness::new();
    let b = h.bootstrap();
    let m = memory_with(&h, "claimed", person_scope(&b));
    store_memory(&h, &b, &m);
    let err = commit(
        &h,
        &b,
        vec![StateMutation::SetMemoryVeracity {
            memory_id: m.id,
            veracity: Veracity::Retracted,
            confidence: unit(0.4),
        }],
    )
    .unwrap_err();
    assert!(
        !matches!(err, StoreError::InvalidTransition { .. }),
        "{err:?}"
    );
    let read = memory::get(&h.db.reader().unwrap(), m.id).unwrap().unwrap();
    assert_eq!(read.veracity, Veracity::Unverified);
}

#[test]
fn verifying_records_when_and_evidence_sets_confidence() {
    let h = Harness::new();
    let b = h.bootstrap();
    let m = memory_with(&h, "verified later", person_scope(&b));
    store_memory(&h, &b, &m);
    let artifact_event = source(&h, &b);
    let mut more = evidence_for(&m, artifact_event);
    more.authority = EvidenceAuthority::TestReproduced;
    more.independent_family_id = "test".into();
    commit(
        &h,
        &b,
        vec![
            StateMutation::AddMemoryEvidence {
                memory_id: m.id,
                evidence: vec![more],
                confidence: Some(unit(0.95)),
            },
            StateMutation::SetMemoryVeracity {
                memory_id: m.id,
                veracity: Veracity::Verified,
                confidence: unit(0.95),
            },
        ],
    )
    .unwrap();
    let connection = h.db.reader().unwrap();
    let read = memory::get(&connection, m.id).unwrap().unwrap();
    assert_eq!(read.veracity, Veracity::Verified);
    assert_eq!(read.confidence, unit(0.95));
    assert!(read.last_verified_at.is_some());
    assert_eq!(memory::evidence(&connection, m.id).unwrap().len(), 2);
}

#[test]
fn relations_read_back_from_either_end_and_a_memory_cannot_relate_to_itself() {
    let h = Harness::new();
    let b = h.bootstrap();
    let old = memory_with(&h, "old", person_scope(&b));
    let new = memory_with(&h, "new", person_scope(&b));
    store_memory(&h, &b, &old);
    store_memory(&h, &b, &new);
    let carrier = source(&h, &b);
    let relation = MemoryRelation {
        source_memory_id: new.id,
        relation: MemoryRelationKind::Supersedes,
        target_memory_id: old.id,
        created_at: h.now(),
        source_event_id: carrier,
    };
    commit(
        &h,
        &b,
        vec![StateMutation::InsertMemoryRelation(Box::new(
            relation.clone(),
        ))],
    )
    .unwrap();
    let connection = h.db.reader().unwrap();
    assert_eq!(
        memory::relations(&connection, old.id).unwrap(),
        vec![relation.clone()]
    );
    assert_eq!(
        memory::relations(&connection, new.id).unwrap(),
        vec![relation]
    );

    let looped = MemoryRelation {
        source_memory_id: old.id,
        relation: MemoryRelationKind::RelatesTo,
        target_memory_id: old.id,
        created_at: h.now(),
        source_event_id: carrier,
    };
    assert!(
        commit(
            &h,
            &b,
            vec![StateMutation::InsertMemoryRelation(Box::new(looped))]
        )
        .is_err()
    );
}

#[test]
fn retention_changes_and_recall_counts_access() {
    let h = Harness::new();
    let b = h.bootstrap();
    let m = memory_with(&h, "pin me", person_scope(&b));
    store_memory(&h, &b, &m);
    commit(
        &h,
        &b,
        vec![
            StateMutation::SetMemoryRetention {
                memory_id: m.id,
                retention_tier: RetentionTier::Pinned,
                importance: unit(1.0),
            },
            StateMutation::RecordMemoryAccess {
                memory_ids: vec![m.id],
            },
        ],
    )
    .unwrap();
    commit(
        &h,
        &b,
        vec![StateMutation::RecordMemoryAccess {
            memory_ids: vec![m.id],
        }],
    )
    .unwrap();
    let read = memory::get(&h.db.reader().unwrap(), m.id).unwrap().unwrap();
    assert_eq!(read.retention_tier, RetentionTier::Pinned);
    assert_eq!(read.access_count, 2);
    assert!(read.last_accessed_at.is_some());
}

// --------------------------------------------------------------------------------
// Forgetting
// --------------------------------------------------------------------------------

// Forgetting clears the words of a memory and of the proposals that carried
// them from every store memory keeps, the derived indexes included, and keeps
// their identities.
#[test]
fn forgetting_clears_words_from_every_memory_store_and_keeps_identities() {
    let h = Harness::new();
    let b = h.bootstrap();
    let mut proposal = proposal_with(
        &h,
        &b,
        "the deploy key lives in vault",
        Some(person_scope(&b)),
    );
    commit(
        &h,
        &b,
        vec![StateMutation::InsertMemoryProposal(Box::new(
            proposal.clone(),
        ))],
    )
    .unwrap();
    let m = memory_with(&h, "the deploy key lives in vault", person_scope(&b));
    store_memory(&h, &b, &m);
    commit(
        &h,
        &b,
        vec![StateMutation::CurateMemoryProposal {
            curation: Box::new(curation(
                &h,
                proposal.id,
                CurationAction::Promote,
                Some(m.id),
            )),
            status: ProposalStatus::Accepted,
        }],
    )
    .unwrap();
    let space = EmbeddingSpace {
        id: h.world.next_id(),
        source: EmbeddingSource::Local,
        model: "test-model".into(),
        deployment: "local".into(),
        dimensions: 3,
        created_at: h.now(),
    };
    commit(
        &h,
        &b,
        vec![StateMutation::InsertEmbeddingSpace(Box::new(space.clone()))],
    )
    .unwrap();
    memory::put_vector(&h.db, IndexOwner::Memory(m.id), space.id, &[0.1, 0.2, 0.3]).unwrap();
    assert_eq!(indexed(&h, "vault"), vec![IndexOwner::Memory(m.id)]);

    commit(
        &h,
        &b,
        vec![StateMutation::ForgetMemory {
            memory_id: Some(m.id),
            proposal_ids: vec![proposal.id],
        }],
    )
    .unwrap();

    let connection = h.db.reader().unwrap();
    let read = memory::get(&connection, m.id).unwrap().unwrap();
    assert!(read.content.is_empty());
    assert!(read.entities.is_empty());
    assert!(read.tags.is_empty());
    assert!(read.forgotten_at.is_some());
    assert!(indexed(&h, "vault").is_empty());
    assert!(indexed(&h, "deploy").is_empty());
    assert!(memory::vectors(&connection, space.id).unwrap().is_empty());

    let read_proposal = memory::get_proposal(&connection, proposal.id)
        .unwrap()
        .unwrap();
    assert!(read_proposal.proposed_content.is_empty());
    assert!(read_proposal.rationale.is_empty());
    assert!(read_proposal.proposed_entities.is_empty());
    assert!(read_proposal.forgotten_at.is_some());
    // Identities, status and evidence remain.
    proposal.status = ProposalStatus::Accepted;
    assert_eq!(read_proposal.status, proposal.status);
    assert_eq!(read_proposal.memory_id, Some(m.id));
    assert_eq!(memory::evidence(&connection, m.id).unwrap().len(), 1);

    // Nothing remains in any table that held the words.
    let hits: i64 = connection
        .query_row(
            "SELECT (SELECT count(*) FROM memories WHERE content LIKE '%vault%')
                  + (SELECT count(*) FROM memory_proposals
                     WHERE proposed_content LIKE '%vault%' OR rationale LIKE '%twice%')
                  + (SELECT count(*) FROM memory_entities WHERE memory_id = ?1)
                  + (SELECT count(*) FROM memory_tags WHERE memory_id = ?1)
                  + (SELECT count(*) FROM memory_proposal_entities WHERE proposal_id = ?2)",
            [m.id.to_string(), proposal.id.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(hits, 0);
}

#[test]
fn a_memory_is_forgotten_once_and_a_forgotten_memory_takes_no_new_state() {
    let h = Harness::new();
    let b = h.bootstrap();
    let m = memory_with(&h, "forget me", person_scope(&b));
    store_memory(&h, &b, &m);
    let forget = || StateMutation::ForgetMemory {
        memory_id: Some(m.id),
        proposal_ids: Vec::new(),
    };
    commit(&h, &b, vec![forget()]).unwrap();
    assert_refused_transition(commit(&h, &b, vec![forget()]));
    assert_refused_transition(commit(
        &h,
        &b,
        vec![StateMutation::SetMemoryRetention {
            memory_id: m.id,
            retention_tier: RetentionTier::Pinned,
            importance: unit(1.0),
        }],
    ));
    assert_refused_transition(commit(
        &h,
        &b,
        vec![StateMutation::SetMemoryVeracity {
            memory_id: m.id,
            veracity: Veracity::Verified,
            confidence: unit(1.0),
        }],
    ));
}

#[test]
fn forgetting_an_episode_clears_its_detail() {
    let h = Harness::new();
    let b = h.bootstrap();
    let first = source(&h, &b);
    let last = source(&h, &b);
    let mut episode = memory_with(&h, "worked on the ledger", person_scope(&b));
    episode.r#type = MemoryType::Episode;
    store_memory(&h, &b, &episode);
    let detail = EpisodeDetail {
        memory_id: episode.id,
        session_id: b.session_id,
        task_id: Some(b.task_id),
        started_at: h.now(),
        ended_at: h.now(),
        objective: "secret objective".into(),
        approach: "secret approach".into(),
        outcome: "secret outcome".into(),
        failures: vec!["secret failure".into()],
        decision_memory_ids: Vec::new(),
        artifact_ids: Vec::new(),
        unresolved: vec!["secret question".into()],
        first_event_id: first,
        last_event_id: last,
    };
    commit(
        &h,
        &b,
        vec![StateMutation::InsertEpisodeDetail(Box::new(detail))],
    )
    .unwrap();
    commit(
        &h,
        &b,
        vec![StateMutation::ForgetMemory {
            memory_id: Some(episode.id),
            proposal_ids: Vec::new(),
        }],
    )
    .unwrap();
    let connection = h.db.reader().unwrap();
    let hits: i64 = connection
        .query_row(
            "SELECT count(*) FROM episode_details
             WHERE objective || approach || outcome || failures || unresolved LIKE '%secret%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(hits, 0);
}

// --------------------------------------------------------------------------------
// Proposals and curation
// --------------------------------------------------------------------------------

#[test]
fn a_proposal_reads_back_with_its_sources_scope_and_entities_and_is_found_by_session() {
    let h = Harness::new();
    let b = h.bootstrap();
    let proposal = proposal_with(&h, &b, "tokio is the runtime", Some(person_scope(&b)));
    commit(
        &h,
        &b,
        vec![StateMutation::InsertMemoryProposal(Box::new(
            proposal.clone(),
        ))],
    )
    .unwrap();
    let connection = h.db.reader().unwrap();
    assert_eq!(
        memory::get_proposal(&connection, proposal.id)
            .unwrap()
            .unwrap(),
        proposal
    );
    assert_eq!(
        memory::proposals_for_session(&connection, b.session_id, None).unwrap(),
        vec![proposal.clone()]
    );
    assert_eq!(
        memory::proposals_for_session(&connection, b.session_id, Some(ProposalStatus::Shadow))
            .unwrap(),
        Vec::new()
    );
    // Another session's proposals are not this one's.
    assert!(
        memory::proposals_for_session(&connection, h.world.next_id(), None)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_proposal_from_events_not_in_the_ledger_is_refused() {
    let h = Harness::new();
    let b = h.bootstrap();
    let mut proposal = proposal_with(&h, &b, "from nowhere", None);
    proposal.source_events = vec![h.world.next_id()];
    let err = commit(
        &h,
        &b,
        vec![StateMutation::InsertMemoryProposal(Box::new(proposal))],
    )
    .unwrap_err();
    assert!(
        matches!(err, StoreError::MissingReference { .. }),
        "{err:?}"
    );
}

// A shadow item may be decided again, by consolidation or later evidence; any
// other decision is final.
#[test]
fn a_proposal_is_decided_once_unless_it_is_shadow() {
    let h = Harness::new();
    let b = h.bootstrap();
    let proposal = proposal_with(&h, &b, "maybe true", Some(person_scope(&b)));
    commit(
        &h,
        &b,
        vec![StateMutation::InsertMemoryProposal(Box::new(
            proposal.clone(),
        ))],
    )
    .unwrap();
    commit(
        &h,
        &b,
        vec![StateMutation::CurateMemoryProposal {
            curation: Box::new(curation(&h, proposal.id, CurationAction::KeepShadow, None)),
            status: ProposalStatus::Shadow,
        }],
    )
    .unwrap();
    assert_eq!(
        indexed(&h, "maybe"),
        vec![IndexOwner::Proposal(proposal.id)]
    );
    let situation = [ScopeBinding::User(b.principal_id)];
    {
        let connection = h.db.reader().unwrap();
        assert_eq!(
            memory::shadow_eligible(&connection, &situation)
                .unwrap()
                .len(),
            1
        );
    }

    commit(
        &h,
        &b,
        vec![StateMutation::CurateMemoryProposal {
            curation: Box::new(curation(&h, proposal.id, CurationAction::Reject, None)),
            status: ProposalStatus::Rejected,
        }],
    )
    .unwrap();
    // No longer shadow, so no longer indexed or recalled as shadow.
    assert!(indexed(&h, "maybe").is_empty());
    {
        let connection = h.db.reader().unwrap();
        assert!(
            memory::shadow_eligible(&connection, &situation)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            memory::curations(&connection, proposal.id).unwrap().len(),
            2
        );
    }

    assert_refused_transition(commit(
        &h,
        &b,
        vec![StateMutation::CurateMemoryProposal {
            curation: Box::new(curation(&h, proposal.id, CurationAction::KeepShadow, None)),
            status: ProposalStatus::Shadow,
        }],
    ));
}

#[test]
fn a_promotion_without_a_memory_is_refused() {
    let h = Harness::new();
    let b = h.bootstrap();
    let proposal = proposal_with(&h, &b, "promote me", Some(person_scope(&b)));
    commit(
        &h,
        &b,
        vec![StateMutation::InsertMemoryProposal(Box::new(
            proposal.clone(),
        ))],
    )
    .unwrap();
    let err = commit(
        &h,
        &b,
        vec![StateMutation::CurateMemoryProposal {
            curation: Box::new(curation(&h, proposal.id, CurationAction::Promote, None)),
            status: ProposalStatus::Accepted,
        }],
    )
    .unwrap_err();
    assert!(matches!(err, StoreError::Domain(_)), "{err:?}");
}

#[test]
fn shadow_recall_respects_scope() {
    let h = Harness::new();
    let b = h.bootstrap();
    let here: WorkspaceId = h.world.next_id();
    let proposal = proposal_with(&h, &b, "only here", Some(project_scope(&b, here)));
    commit(
        &h,
        &b,
        vec![
            StateMutation::InsertMemoryProposal(Box::new(proposal.clone())),
            StateMutation::CurateMemoryProposal {
                curation: Box::new(curation(&h, proposal.id, CurationAction::KeepShadow, None)),
                status: ProposalStatus::Shadow,
            },
        ],
    )
    .unwrap();
    let connection = h.db.reader().unwrap();
    let elsewhere = [
        ScopeBinding::User(b.principal_id),
        ScopeBinding::Project(h.world.next_id()),
    ];
    assert!(
        memory::shadow_eligible(&connection, &elsewhere)
            .unwrap()
            .is_empty()
    );
    let in_here = [
        ScopeBinding::User(b.principal_id),
        ScopeBinding::Project(here),
    ];
    assert_eq!(
        memory::shadow_eligible(&connection, &in_here)
            .unwrap()
            .len(),
        1
    );
}

// --------------------------------------------------------------------------------
// Scope questions
// --------------------------------------------------------------------------------

fn question(h: &Harness, b: &Bootstrap, proposal: MemoryProposalId) -> MemoryScopeQuestion {
    MemoryScopeQuestion {
        id: h.world.next_id(),
        proposal_id: proposal,
        session_id: b.session_id,
        status: ScopeQuestionStatus::Pending,
        answer: None,
        asked_at: h.now(),
        answered_at: None,
    }
}

// An answer gives the proposal the scope it names, once.
#[test]
fn an_answer_gives_the_proposal_its_scope_and_a_question_is_answered_once() {
    let h = Harness::new();
    let b = h.bootstrap();
    let project: WorkspaceId = h.world.next_id();
    let proposal = proposal_with(&h, &b, "use two spaces", None);
    let q = question(&h, &b, proposal.id);
    commit(
        &h,
        &b,
        vec![
            StateMutation::InsertMemoryProposal(Box::new(proposal.clone())),
            StateMutation::InsertMemoryScopeQuestion(Box::new(q.clone())),
        ],
    )
    .unwrap();
    {
        let connection = h.db.reader().unwrap();
        assert_eq!(
            memory::pending_questions(&connection, b.session_id).unwrap(),
            vec![q.clone()]
        );
    }
    let answer = |a: ScopeAnswer| StateMutation::AnswerMemoryScopeQuestion {
        question_id: q.id,
        answer: a,
        scope: a.scope(b.principal_id, project),
    };
    commit(&h, &b, vec![answer(ScopeAnswer::Project)]).unwrap();
    assert_refused_transition(commit(&h, &b, vec![answer(ScopeAnswer::Everywhere)]));
    assert_refused_transition(commit(
        &h,
        &b,
        vec![StateMutation::WithdrawMemoryScopeQuestion { question_id: q.id }],
    ));

    let connection = h.db.reader().unwrap();
    assert!(
        memory::pending_questions(&connection, b.session_id)
            .unwrap()
            .is_empty()
    );
    let read = memory::get_question(&connection, q.id).unwrap().unwrap();
    assert_eq!(read.status, ScopeQuestionStatus::Answered);
    assert_eq!(read.answer, Some(ScopeAnswer::Project));
    let scoped = memory::get_proposal(&connection, proposal.id)
        .unwrap()
        .unwrap();
    assert_eq!(scoped.proposed_scope, Some(project_scope(&b, project)));
}

#[test]
fn one_question_per_proposal_and_withdrawal_only_while_pending() {
    let h = Harness::new();
    let b = h.bootstrap();
    let proposal = proposal_with(&h, &b, "ask once", None);
    let q = question(&h, &b, proposal.id);
    commit(
        &h,
        &b,
        vec![
            StateMutation::InsertMemoryProposal(Box::new(proposal.clone())),
            StateMutation::InsertMemoryScopeQuestion(Box::new(q.clone())),
        ],
    )
    .unwrap();
    let again = commit(
        &h,
        &b,
        vec![StateMutation::InsertMemoryScopeQuestion(Box::new(
            question(&h, &b, proposal.id),
        ))],
    )
    .unwrap_err();
    assert!(
        matches!(again, StoreError::AlreadyExists { .. }),
        "{again:?}"
    );

    commit(
        &h,
        &b,
        vec![StateMutation::WithdrawMemoryScopeQuestion { question_id: q.id }],
    )
    .unwrap();
    assert_refused_transition(commit(
        &h,
        &b,
        vec![StateMutation::WithdrawMemoryScopeQuestion { question_id: q.id }],
    ));
    let read = memory::get_question(&h.db.reader().unwrap(), q.id)
        .unwrap()
        .unwrap();
    assert_eq!(read.status, ScopeQuestionStatus::Withdrawn);
}

// --------------------------------------------------------------------------------
// Episodes and embedding spaces
// --------------------------------------------------------------------------------

// Consolidation is idempotent by event range.
#[test]
fn one_episode_per_range_and_the_latest_active_is_the_one_to_supersede() {
    let h = Harness::new();
    let b = h.bootstrap();
    let first = source(&h, &b);
    let middle = source(&h, &b);
    let last = source(&h, &b);
    let detail = |memory_id: MemoryId, last_event_id: EventId| EpisodeDetail {
        memory_id,
        session_id: b.session_id,
        task_id: None,
        started_at: h.now(),
        ended_at: h.now(),
        objective: "o".into(),
        approach: "a".into(),
        outcome: "r".into(),
        failures: Vec::new(),
        decision_memory_ids: Vec::new(),
        artifact_ids: Vec::new(),
        unresolved: Vec::new(),
        first_event_id: first,
        last_event_id,
    };
    let mut earlier = memory_with(&h, "earlier episode", person_scope(&b));
    earlier.r#type = MemoryType::Episode;
    let mut later = memory_with(&h, "later episode", person_scope(&b));
    later.r#type = MemoryType::Episode;
    let mut duplicate = memory_with(&h, "duplicate episode", person_scope(&b));
    duplicate.r#type = MemoryType::Episode;
    for m in [&earlier, &later, &duplicate] {
        store_memory(&h, &b, m);
    }
    commit(
        &h,
        &b,
        vec![StateMutation::InsertEpisodeDetail(Box::new(detail(
            earlier.id, middle,
        )))],
    )
    .unwrap();
    let again = commit(
        &h,
        &b,
        vec![StateMutation::InsertEpisodeDetail(Box::new(detail(
            duplicate.id,
            middle,
        )))],
    )
    .unwrap_err();
    assert!(
        matches!(again, StoreError::AlreadyExists { .. }),
        "{again:?}"
    );

    {
        let connection = h.db.reader().unwrap();
        assert_eq!(
            memory::episode_for_range(&connection, b.session_id, first, middle).unwrap(),
            Some(earlier.id)
        );
        assert_eq!(
            memory::latest_episode(&connection, b.session_id)
                .unwrap()
                .unwrap()
                .memory_id,
            earlier.id
        );
    }
    commit(
        &h,
        &b,
        vec![
            StateMutation::InsertEpisodeDetail(Box::new(detail(later.id, last))),
            StateMutation::SupersedeMemory {
                memory_id: earlier.id,
                valid_until: h.now(),
            },
        ],
    )
    .unwrap();
    let connection = h.db.reader().unwrap();
    assert_eq!(
        memory::latest_episode(&connection, b.session_id)
            .unwrap()
            .unwrap()
            .memory_id,
        later.id
    );
}

#[test]
fn an_embedding_space_is_found_by_its_model_and_vectors_round_trip_within_it() {
    let h = Harness::new();
    let b = h.bootstrap();
    let space = EmbeddingSpace {
        id: h.world.next_id(),
        source: EmbeddingSource::Endpoint,
        model: "embed-small".into(),
        deployment: "https://embeddings.example".into(),
        dimensions: 2,
        created_at: h.now(),
    };
    commit(
        &h,
        &b,
        vec![StateMutation::InsertEmbeddingSpace(Box::new(space.clone()))],
    )
    .unwrap();
    let mut same = space.clone();
    same.id = h.world.next_id();
    let err = commit(
        &h,
        &b,
        vec![StateMutation::InsertEmbeddingSpace(Box::new(same))],
    )
    .unwrap_err();
    assert!(matches!(err, StoreError::AlreadyExists { .. }), "{err:?}");

    let m = memory_with(&h, "vectorized", person_scope(&b));
    store_memory(&h, &b, &m);
    let connection = h.db.reader().unwrap();
    assert_eq!(
        memory::find_space(
            &connection,
            EmbeddingSource::Endpoint,
            "embed-small",
            "https://embeddings.example",
            2
        )
        .unwrap(),
        Some(space.clone())
    );
    assert!(
        memory::find_space(
            &connection,
            EmbeddingSource::Local,
            "embed-small",
            "https://embeddings.example",
            2
        )
        .unwrap()
        .is_none()
    );
    memory::put_vector(&h.db, IndexOwner::Memory(m.id), space.id, &[0.5, -1.25]).unwrap();
    memory::put_vector(&h.db, IndexOwner::Memory(m.id), space.id, &[0.75, 2.0]).unwrap();
    assert_eq!(
        memory::vectors(&connection, space.id).unwrap(),
        vec![(IndexOwner::Memory(m.id), vec![0.75, 2.0])]
    );
    let unknown = memory::put_vector(&h.db, IndexOwner::Memory(m.id), h.world.next_id(), &[1.0]);
    assert!(unknown.is_err());
    assert_eq!(memory::clear_vectors(&h.db, space.id).unwrap(), 1);
    assert!(memory::vectors(&connection, space.id).unwrap().is_empty());
}

// Text a person or a model types is searched for, never read as FTS5 syntax.
#[test]
fn full_text_search_reads_no_query_syntax_from_its_input() {
    let h = Harness::new();
    let b = h.bootstrap();
    let m = memory_with(&h, "prefer ripgrep over grep", person_scope(&b));
    store_memory(&h, &b, &m);
    for hostile in [
        "NEAR(",
        "\"unbalanced",
        "ripgrep*",
        "content:grep",
        "a OR",
        "-ripgrep",
        "",
        "^",
    ] {
        let connection = h.db.reader().unwrap();
        memory::search_text(&connection, hostile, 10)
            .unwrap_or_else(|e| panic!("query {hostile:?} failed: {e:?}"));
    }
    assert_eq!(
        indexed(&h, "ripgrep, please"),
        vec![IndexOwner::Memory(m.id)]
    );
}

// --------------------------------------------------------------------------------
// Session close
// --------------------------------------------------------------------------------

fn activate(h: &Harness, b: &Bootstrap) {
    commit(
        h,
        b,
        vec![StateMutation::SetSessionStatus {
            session_id: b.session_id,
            status: SessionStatus::Active,
            expected_version: 1,
        }],
    )
    .unwrap();
}

fn close(h: &Harness, b: &Bootstrap) -> Result<EventId, StoreError> {
    commit(
        h,
        b,
        vec![StateMutation::CloseSession {
            session_id: b.session_id,
        }],
    )
}

fn session_status(h: &Harness, b: &Bootstrap) -> SessionStatus {
    oath_store::repository::session::get(&h.db.reader().unwrap(), b.session_id)
        .unwrap()
        .unwrap()
        .status
}

// A session closes from ACTIVE, and not while a turn runs or waits.
#[test]
fn a_session_closes_only_when_active_with_no_turn_in_flight() {
    let h = Harness::new();
    let b = h.bootstrap();
    assert_refused_transition(close(&h, &b));
    activate(&h, &b);

    let turn = Turn {
        agent_id: None,
        id: h.world.next_id(),
        session_id: b.session_id,
        task_id: None,
        root_agent_id: b.agent_id,
        status: TurnStatus::Running,
        trigger_event_id: h.world.next_id(),
        intent: None,
        budget_id: None,
        started_at: h.now(),
        completed_at: None,
    };
    commit(
        &h,
        &b,
        vec![StateMutation::InsertTurn(Box::new(turn.clone()))],
    )
    .unwrap();
    assert_refused_transition(close(&h, &b));
    commit(&h, &b, vec![StateMutation::WaitTurn { turn_id: turn.id }]).unwrap();
    assert_refused_transition(close(&h, &b));
    assert_eq!(session_status(&h, &b), SessionStatus::Active);

    // A waiting turn resumes before it ends.
    commit(
        &h,
        &b,
        vec![
            StateMutation::ResumeTurn { turn_id: turn.id },
            StateMutation::CompleteTurn {
                turn_id: turn.id,
                status: TurnStatus::Completed,
            },
        ],
    )
    .unwrap();
    close(&h, &b).unwrap();
    assert_eq!(session_status(&h, &b), SessionStatus::Completed);
    assert_refused_transition(close(&h, &b));
}

#[test]
fn closing_an_unknown_session_is_not_found() {
    let h = Harness::new();
    let b = h.bootstrap();
    let err = commit(
        &h,
        &b,
        vec![StateMutation::CloseSession {
            session_id: h.world.next_id(),
        }],
    )
    .unwrap_err();
    assert!(matches!(err, StoreError::NotFound { .. }), "{err:?}");
}
