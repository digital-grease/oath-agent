//! Native memory's host side: what a person's message, command and close do to
//! memory, through real sessions driven by the scripted model.
//!
//! Each test names the rule it protects. The ledger is read back, not only
//! the state, because memory's records are the ledger's: a promotion is a
//! `memory.curated` followed by the memory's own `memory.created`.

use std::sync::Arc;

use oath_core::authority::EvidenceAuthority;
use oath_core::event::{DomainEvent, EventEnvelope, NewEvent, StreamRef};
use oath_core::ids::{EventId, MemoryId, PrincipalId, SessionId};
use oath_core::memory::{
    CurationAction, CuratorKind, Currency, EvidenceRef, Memory, MemoryCreator, MemoryCuration,
    MemoryEvidence, MemoryScope, MemoryType, MemoryVisibility, ProposalStatus, Proposer,
    RetentionTier, ScopeAnswer, ScopeBinding, ScopeQuestionStatus, UnitInterval, Veracity,
};
use oath_core::session::SessionStatus;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_runtime::memory::{Curated, ForgetTarget, MemoryHost, Origin, ProposalRequest, Proposed};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, RuntimeError,
    SessionRuntime, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::memory as memory_repo;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace")).unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    /// A runtime whose model answers each turn with a sentence.
    fn runtime(&self, turns: usize) -> InProcessSessionRuntime {
        let script: Vec<_> = (0..turns).map(|i| text(&format!("answer {i}"))).collect();
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": script }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap();
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn host(&self) -> MemoryHost {
        MemoryHost::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
        )
    }

    fn events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
    }

    fn of_type(&self, event_type: &str) -> Vec<EventEnvelope> {
        self.events()
            .into_iter()
            .filter(|e| e.event_type.as_str() == event_type)
            .collect()
    }

    fn memory(&self, id: MemoryId) -> Memory {
        memory_repo::get(&self.db.reader().unwrap(), id)
            .unwrap()
            .unwrap()
    }
}

async fn session(rt: &InProcessSessionRuntime) -> (SessionId, PrincipalId) {
    let id = rt.create_session("work on the store").await.unwrap();
    let principal = rt.snapshot(id).await.unwrap().session.principal_id;
    (id, principal)
}

async fn say(rt: &InProcessSessionRuntime, session: SessionId, message: &str) {
    rt.prompt(session, message, Cancellation::new())
        .await
        .unwrap();
}

fn promoted(proposed: &Proposed) -> MemoryId {
    match proposed {
        Proposed::Recorded {
            curated: Curated::Promoted(id),
            ..
        } => *id,
        other => panic!("expected a promotion, got {other:?}"),
    }
}

fn user_message_event(lab: &Lab, session: SessionId) -> EventId {
    lab.of_type("session.user_message.received")
        .into_iter()
        .rfind(|e| e.session_id == Some(session))
        .unwrap()
        .id
}

// --------------------------------------------------------------------------------
// The "remember" phrase
// --------------------------------------------------------------------------------

#[tokio::test]
async fn remember_with_a_stated_scope_becomes_the_persons_verified_memory() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, person) = session(&rt).await;
    say(&rt, session, "remember everywhere: I use fish as my shell").await;

    // The message still went to the model.
    assert_eq!(lab.of_type("turn.completed").len(), 1);

    let created = lab.of_type("memory.created");
    assert_eq!(created.len(), 1);
    let DomainEvent::MemoryCreated(record) = &created[0].payload else {
        unreachable!()
    };
    let memory = lab.memory(record.memory_id);
    assert_eq!(memory.content, "I use fish as my shell");
    assert_eq!(memory.authority, EvidenceAuthority::UserExplicit);
    assert_eq!(memory.veracity, Veracity::Verified);
    assert_eq!(memory.created_by, MemoryCreator::Person);
    assert_eq!(
        memory.scope,
        MemoryScope::new([ScopeBinding::User(person)]).unwrap()
    );

    // Cited to the person's message, and recorded on the memory's stream,
    // caused by the curation.
    let evidence = memory_repo::evidence(&lab.db.reader().unwrap(), memory.id).unwrap();
    assert_eq!(
        evidence[0].evidence,
        EvidenceRef::Event(user_message_event(&lab, session))
    );
    let curated = lab.of_type("memory.curated");
    assert_eq!(created[0].causation_id, Some(curated[0].id));
    assert_eq!(created[0].stream, StreamRef::memory(memory.id));
}

// Nothing is remembered until the person answers.
#[tokio::test]
async fn remember_without_a_scope_asks_and_remembers_only_on_the_answer() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, person) = session(&rt).await;
    say(&rt, session, "remember: indent with four spaces").await;

    assert!(lab.of_type("memory.created").is_empty());
    let pending = memory_repo::pending_questions(&lab.db.reader().unwrap(), session).unwrap();
    assert_eq!(pending.len(), 1);

    let curated = lab
        .host()
        .answer_scope(person, pending[0].id, ScopeAnswer::Project)
        .unwrap();
    let Curated::Promoted(memory_id) = curated else {
        panic!("{curated:?}")
    };
    let memory = lab.memory(memory_id);
    let project = lab.host().session_origin(session).unwrap().project.unwrap();
    assert_eq!(
        memory.scope,
        MemoryScope::new([ScopeBinding::User(person), ScopeBinding::Project(project)]).unwrap()
    );
    let question = memory_repo::get_question(&lab.db.reader().unwrap(), pending[0].id)
        .unwrap()
        .unwrap();
    assert_eq!(question.status, ScopeQuestionStatus::Answered);
}

#[tokio::test]
async fn a_scope_question_is_answered_only_by_whom_it_asks() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, _) = session(&rt).await;
    say(&rt, session, "remember: indent with four spaces").await;
    let pending = memory_repo::pending_questions(&lab.db.reader().unwrap(), session).unwrap();
    let stranger: PrincipalId = lab.writer.ids().next();
    let err = lab
        .host()
        .answer_scope(stranger, pending[0].id, ScopeAnswer::Everywhere)
        .unwrap_err();
    assert!(matches!(err, RuntimeError::Refused(_)), "{err:?}");
    assert!(lab.of_type("memory.created").is_empty());
}

#[tokio::test]
async fn an_ordinary_message_proposes_nothing() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, _) = session(&rt).await;
    say(&rt, session, "do you remember: the old parser?").await;
    assert!(lab.of_type("memory.proposal.created").is_empty());
    assert!(lab.of_type("memory.proposal.refused").is_empty());
}

// A secret is refused before persistence, and the refusal records none of it.
#[tokio::test]
async fn a_secret_in_a_remember_is_refused_and_its_refusal_holds_none_of_it() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, _) = session(&rt).await;
    let token = format!("{}{}", "ghp_", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8");
    say(
        &rt,
        session,
        &format!("remember everywhere: the token is {token}"),
    )
    .await;

    assert!(lab.of_type("memory.proposal.created").is_empty());
    let refused = lab.of_type("memory.proposal.refused");
    assert_eq!(refused.len(), 1);
    let payload = serde_json::to_string(&refused[0].payload).unwrap();
    assert!(!payload.contains(&token), "{payload}");
    assert!(!payload.contains("a1b2c3"), "{payload}");
}

// --------------------------------------------------------------------------------
// Proposals from an agent
// --------------------------------------------------------------------------------

// Hallucination: an agent's claim, citing nothing a person said, stays shadow
// and never becomes a current memory without a model curator.
#[tokio::test]
async fn an_agents_inference_stays_shadow_and_is_never_current_memory() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, _) = session(&rt).await;
    say(&rt, session, "look at the parser").await;
    let host = lab.host();
    let origin = host.session_origin(session).unwrap();
    let cited = lab.of_type("session.assistant_message.completed")[0].id;
    let proposed = host
        .propose(
            &origin,
            ProposalRequest {
                proposed_by: Proposer::Agent,
                authority: EvidenceAuthority::AgentInference,
                r#type: MemoryType::Fact,
                content: "the parser is quadratic".into(),
                entities: vec!["parser".into()],
                rationale: "it looked slow".into(),
                scope: None,
                source_events: vec![cited],
                supersedes: None,
                caused_by: None,
            },
        )
        .unwrap();
    let Proposed::Recorded {
        proposal_id,
        curated: Curated::Shadow,
    } = proposed
    else {
        panic!("{proposed:?}")
    };
    assert!(lab.of_type("memory.created").is_empty());
    let reader = lab.db.reader().unwrap();
    let proposal = memory_repo::get_proposal(&reader, proposal_id)
        .unwrap()
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Shadow);
    // Given the person's scope in the project, never broader.
    assert_eq!(
        proposal.proposed_scope,
        Some(
            MemoryScope::new([
                ScopeBinding::User(origin.principal_id),
                ScopeBinding::Project(origin.project.unwrap())
            ])
            .unwrap()
        )
    );
    assert!(
        memory_repo::eligible(&reader, &origin.situation(), true, lab.clock.now())
            .unwrap()
            .is_empty()
    );
}

// --------------------------------------------------------------------------------
// The person's commands
// --------------------------------------------------------------------------------

#[tokio::test]
async fn remembering_the_same_thing_twice_merges_and_adds_no_confidence() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, person) = session(&rt).await;
    let host = lab.host();
    let origin = Origin::person(person, host.session_origin(session).unwrap().project);
    let first = promoted(
        &host
            .remember(
                &origin,
                "Deploys go out on Tuesdays",
                MemoryType::Decision,
                ScopeAnswer::Everywhere,
            )
            .unwrap(),
    );
    let before = lab.memory(first).confidence;
    let second = host
        .remember(
            &origin,
            "deploys go out on tuesdays.",
            MemoryType::Decision,
            ScopeAnswer::Everywhere,
        )
        .unwrap();
    assert!(matches!(
        second,
        Proposed::Recorded { curated: Curated::Merged(id), .. } if id == first
    ));
    // One person is one family: restating is not corroborating.
    assert_eq!(lab.memory(first).confidence, before);
    assert_eq!(lab.of_type("memory.evidence.added").len(), 1);
}

// A correction supersedes; the old memory stays as history.
#[tokio::test]
async fn a_correction_supersedes_the_old_memory_which_stays_as_history() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, person) = session(&rt).await;
    let host = lab.host();
    let origin = Origin::person(person, host.session_origin(session).unwrap().project);
    let old = promoted(
        &host
            .remember(
                &origin,
                "deploy on Mondays",
                MemoryType::Decision,
                ScopeAnswer::Everywhere,
            )
            .unwrap(),
    );
    let corrected = host.correct(&origin, old, "deploy on Tuesdays").unwrap();
    let Proposed::Recorded {
        curated: Curated::Superseded {
            memory_id,
            superseded,
        },
        proposal_id,
    } = corrected
    else {
        panic!("{corrected:?}")
    };
    assert_eq!(superseded, old);
    let old_memory = lab.memory(old);
    assert_eq!(old_memory.currency, Currency::Superseded);
    assert!(old_memory.valid_until.is_some());
    assert_eq!(old_memory.content, "deploy on Mondays");
    assert!(lab.memory(memory_id).is_current_at(lab.clock.now()));

    let proposal = memory_repo::get_proposal(&lab.db.reader().unwrap(), proposal_id)
        .unwrap()
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Accepted);
    assert_eq!(proposal.memory_id, Some(memory_id));
    assert_eq!(lab.of_type("memory.superseded").len(), 1);
    assert_eq!(lab.of_type("memory.relation.added").len(), 1);

    // History cannot be corrected again.
    let err = host
        .correct(&origin, old, "deploy on Wednesdays")
        .unwrap_err();
    assert!(matches!(err, RuntimeError::Refused(_)), "{err:?}");
}

#[tokio::test]
async fn pinning_makes_a_memory_pinned_and_only_its_person_may() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, person) = session(&rt).await;
    let host = lab.host();
    let origin = Origin::person(person, host.session_origin(session).unwrap().project);
    let id = promoted(
        &host
            .remember(
                &origin,
                "never force-push main",
                MemoryType::Constraint,
                ScopeAnswer::Everywhere,
            )
            .unwrap(),
    );
    host.pin(&origin, id).unwrap();
    let memory = lab.memory(id);
    assert_eq!(memory.retention_tier, RetentionTier::Pinned);
    assert_eq!(memory.importance, UnitInterval::ONE);

    let stranger = Origin::person(lab.writer.ids().next(), None);
    assert!(matches!(
        host.pin(&stranger, id).unwrap_err(),
        RuntimeError::Refused(_)
    ));
    assert!(matches!(
        host.forget(&stranger, ForgetTarget::Memory(id))
            .unwrap_err(),
        RuntimeError::Refused(_)
    ));
}

// Forgetting purges the words and keeps the identity; what was said in the
// session is history and stays.
#[tokio::test]
async fn forgetting_purges_the_words_keeps_the_identity_and_leaves_history() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, person) = session(&rt).await;
    say(
        &rt,
        session,
        "remember everywhere: my locker code is behind the desk",
    )
    .await;
    let memory_id = match &lab.of_type("memory.created")[0].payload {
        DomainEvent::MemoryCreated(record) => record.memory_id,
        _ => unreachable!(),
    };
    let body = match &lab.of_type("memory.created")[0].payload {
        DomainEvent::MemoryCreated(record) => record.body_artifact_id,
        _ => unreachable!(),
    };
    assert!(lab.artifacts.get(body).is_ok());

    let host = lab.host();
    host.forget(
        &Origin::person(person, None),
        ForgetTarget::Memory(memory_id),
    )
    .unwrap();

    let memory = lab.memory(memory_id);
    assert!(memory.content.is_empty());
    assert!(memory.forgotten_at.is_some());
    assert!(
        lab.artifacts.get(body).is_err(),
        "the words' artifact is purged"
    );
    assert!(
        memory_repo::search_text(&lab.db.reader().unwrap(), "locker", 10)
            .unwrap()
            .is_empty()
    );
    assert_eq!(lab.of_type("memory.forgotten").len(), 1);
    // The person's message is history, not memory.
    assert_eq!(lab.of_type("session.user_message.received").len(), 1);

    assert!(
        host.forget(
            &Origin::person(person, None),
            ForgetTarget::Memory(memory_id)
        )
        .is_err()
    );
    // Finishing purges at a later start is harmless.
    host.finish_purges().unwrap();
}

#[tokio::test]
async fn a_shadow_proposal_can_be_forgotten_and_a_promoted_one_is_forgotten_through_its_memory() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, person) = session(&rt).await;
    say(&rt, session, "look").await;
    let host = lab.host();
    let origin = host.session_origin(session).unwrap();
    let cited = lab.of_type("session.assistant_message.completed")[0].id;
    let Proposed::Recorded { proposal_id, .. } = host
        .propose(
            &origin,
            ProposalRequest {
                proposed_by: Proposer::Agent,
                authority: EvidenceAuthority::AgentInference,
                r#type: MemoryType::Hypothesis,
                content: "the person dislikes long answers".into(),
                entities: Vec::new(),
                rationale: String::new(),
                scope: None,
                source_events: vec![cited],
                supersedes: None,
                caused_by: None,
            },
        )
        .unwrap()
    else {
        panic!()
    };
    host.forget(
        &Origin::person(person, None),
        ForgetTarget::Proposal(proposal_id),
    )
    .unwrap();
    let proposal = memory_repo::get_proposal(&lab.db.reader().unwrap(), proposal_id)
        .unwrap()
        .unwrap();
    assert!(proposal.proposed_content.is_empty());

    let remembered = host
        .remember(
            &Origin::person(person, None),
            "short answers please",
            MemoryType::Preference,
            ScopeAnswer::Everywhere,
        )
        .unwrap();
    let Proposed::Recorded { proposal_id, .. } = remembered else {
        panic!()
    };
    assert!(matches!(
        host.forget(
            &Origin::person(person, None),
            ForgetTarget::Proposal(proposal_id)
        )
        .unwrap_err(),
        RuntimeError::Refused(_)
    ));
}

// --------------------------------------------------------------------------------
// Close and consolidation
// --------------------------------------------------------------------------------

#[tokio::test]
async fn closing_withdraws_questions_consolidates_and_completes_the_session() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, person) = session(&rt).await;
    say(&rt, session, "remember: never answered").await;
    let question =
        memory_repo::pending_questions(&lab.db.reader().unwrap(), session).unwrap()[0].clone();

    let consolidation = rt
        .close_session(person, session, &oath_runtime::Cancellation::new())
        .await
        .unwrap()
        .unwrap();
    let episode = lab.memory(consolidation.episode_id.unwrap());
    assert_eq!(episode.r#type, MemoryType::Episode);
    assert_eq!(episode.authority, EvidenceAuthority::ToolDirectObservation);
    assert!(
        episode.content.contains("work on the store"),
        "{}",
        episode.content
    );

    let reader = lab.db.reader().unwrap();
    let withdrawn = memory_repo::get_question(&reader, question.id)
        .unwrap()
        .unwrap();
    assert_eq!(withdrawn.status, ScopeQuestionStatus::Withdrawn);
    let proposal = memory_repo::get_proposal(&reader, question.proposal_id)
        .unwrap()
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Rejected);
    assert_eq!(
        rt.snapshot(session).await.unwrap().session.status,
        SessionStatus::Completed
    );
    assert_eq!(lab.of_type("session.closed").len(), 1);

    assert!(matches!(
        rt.close_session(person, session, &oath_runtime::Cancellation::new())
            .await
            .unwrap_err(),
        RuntimeError::Refused(_)
    ));
    assert!(
        rt.prompt(session, "more", Cancellation::new())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn only_the_sessions_person_closes_it() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, _) = session(&rt).await;
    let err = rt
        .close_session(
            lab.writer.ids().next(),
            session,
            &oath_runtime::Cancellation::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, RuntimeError::Refused(_)), "{err:?}");
    assert_eq!(
        rt.snapshot(session).await.unwrap().session.status,
        SessionStatus::Active
    );
}

// Idempotent by range; a longer range's episode supersedes.
#[tokio::test]
async fn consolidation_is_idempotent_by_range_and_a_later_episode_supersedes_the_earlier() {
    let lab = Lab::new();
    let rt = lab.runtime(2);
    let (session, _) = session(&rt).await;
    say(&rt, session, "first").await;
    let host = lab.host();
    let first = host.consolidate(session).unwrap().unwrap();
    assert!(
        host.consolidate(session).unwrap().is_none(),
        "the same range again creates nothing"
    );

    say(&rt, session, "second").await;
    let second = host.consolidate(session).unwrap().unwrap();
    let earlier = lab.memory(first.episode_id.unwrap());
    let later = lab.memory(second.episode_id.unwrap());
    assert_eq!(earlier.currency, Currency::Superseded);
    assert_eq!(later.currency, Currency::Active);
    assert!(later.content.contains("2 turns"), "{}", later.content);
    assert_eq!(lab.of_type("memory.consolidation.completed").len(), 2);
}

// A session that has only been created has done no work, though its creation
// stored its root's grants; it is neither consolidated nor counted idle, so an
// idle sweep cannot make it an empty episode before its first prompt and
// another after.
#[tokio::test]
async fn a_session_with_only_its_setup_has_no_work_to_consolidate() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, _) = session(&rt).await;
    assert!(
        !lab.of_type("capability.grant.issued").is_empty(),
        "its root's grants were stored"
    );
    let host = lab.host();
    assert!(host.consolidate(session).unwrap().is_none());
    assert!(
        host.idle_sessions(std::time::Duration::ZERO)
            .unwrap()
            .is_empty(),
        "not idle, since it has done nothing"
    );

    say(&rt, session, "first").await;
    assert_eq!(
        host.idle_sessions(std::time::Duration::ZERO).unwrap(),
        vec![session]
    );
    assert!(host.consolidate(session).unwrap().is_some());
}

#[tokio::test]
async fn consolidation_expires_what_has_lapsed() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, person) = session(&rt).await;
    say(&rt, session, "hello").await;
    let host = lab.host();
    let origin = host.session_origin(session).unwrap();
    let id = promoted(
        &host
            .remember(
                &Origin::person(person, origin.project),
                "the build server is down",
                MemoryType::Observation,
                ScopeAnswer::Project,
            )
            .unwrap(),
    );
    // Give it an end, as a curator learning it was temporary would, and let
    // the end pass.
    let until = Timestamp::from_unix_nanos(lab.clock.now().unix_nanos() + 1).unwrap();
    {
        // Validity is set at creation in this build; set it in the store as
        // the expiry test's precondition.
        let path = lab.dir.path().join("state.db");
        let connection = rusqlite::Connection::open(path).unwrap();
        connection
            .execute(
                "UPDATE memories SET valid_until = ?1 WHERE id = ?2",
                [until.to_rfc3339(), id.to_string()],
            )
            .unwrap();
    }
    lab.clock.advance(std::time::Duration::from_secs(1));
    let done = host.consolidate(session).unwrap().unwrap();
    assert_eq!(done.memories_expired, 1);
    assert_eq!(lab.memory(id).currency, Currency::Expired);
    assert_eq!(lab.of_type("memory.expired").len(), 1);
}

// --------------------------------------------------------------------------------
// Recovery: a decision's records (module documentation)
// --------------------------------------------------------------------------------

// A host stopped between `memory.curated` and the memory's own record leaves
// state whole and the record missing; the next start writes it.
#[tokio::test]
async fn a_missing_memory_record_is_written_at_the_next_start() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, person) = session(&rt).await;
    let host = lab.host();
    // A proposal recorded the usual way, kept as shadow, then decided as if
    // the host stopped right after committing the decision.
    say(&rt, session, "look").await;
    let cited = lab.of_type("session.assistant_message.completed")[0].id;
    let origin = host.session_origin(session).unwrap();
    let Proposed::Recorded { proposal_id, .. } = host
        .propose(
            &origin,
            ProposalRequest {
                proposed_by: Proposer::Agent,
                authority: EvidenceAuthority::AgentInference,
                r#type: MemoryType::Fact,
                content: "the cache is warm".into(),
                entities: Vec::new(),
                rationale: String::new(),
                scope: None,
                source_events: vec![cited],
                supersedes: None,
                caused_by: None,
            },
        )
        .unwrap()
    else {
        panic!()
    };
    let memory_id: MemoryId = lab.writer.ids().next();
    let now = lab.clock.now();
    let memory = Memory {
        id: memory_id,
        r#type: MemoryType::Fact,
        subtype: None,
        content: "the cache is warm".into(),
        scope: MemoryScope::new([
            ScopeBinding::User(person),
            ScopeBinding::Project(origin.project.unwrap()),
        ])
        .unwrap(),
        importance: UnitInterval::ONE,
        confidence: UnitInterval::ONE,
        authority: EvidenceAuthority::AgentInference,
        veracity: Veracity::Unverified,
        currency: Currency::Active,
        retention_tier: RetentionTier::Normal,
        retrieval_priority: UnitInterval::ONE,
        visibility: MemoryVisibility::SharedCanonical,
        valid_from: Some(now),
        valid_until: None,
        last_verified_at: None,
        created_at: now,
        updated_at: now,
        last_accessed_at: None,
        access_count: 0,
        entities: Vec::new(),
        tags: Vec::new(),
        created_by: MemoryCreator::ModelCurator,
        curator_version: Some("test".into()),
        forgotten_at: None,
    };
    let curation = MemoryCuration {
        id: lab.writer.ids().next(),
        proposal_id,
        action: CurationAction::Promote,
        curator: CuratorKind::Model,
        curator_version: "test".into(),
        memory_id: Some(memory_id),
        reason: "test".into(),
        decided_at: now,
    };
    let curated = lab
        .writer
        .commit(
            NewEvent::builder(
                StreamRef::session(session),
                now,
                DomainEvent::MemoryCurated(oath_core::event::MemoryCurated {
                    curation_id: curation.id,
                    proposal_id,
                    action: CurationAction::Promote,
                    curator: CuratorKind::Model,
                    curator_version: "test".into(),
                    memory_id: Some(memory_id),
                    proposal_status: ProposalStatus::Accepted,
                    reason: "test".into(),
                }),
            )
            .principal(person)
            .session(session)
            .build(),
            vec![
                StateMutation::InsertMemory {
                    memory: Box::new(memory),
                    evidence: Vec::<MemoryEvidence>::new(),
                },
                StateMutation::CurateMemoryProposal {
                    curation: Box::new(curation),
                    status: ProposalStatus::Accepted,
                },
            ],
        )
        .unwrap();
    assert!(lab.of_type("memory.created").is_empty());

    assert_eq!(host.complete_records().unwrap(), 1);
    let created = lab.of_type("memory.created");
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].causation_id, Some(curated.id));
    assert_eq!(created[0].stream, StreamRef::memory(memory_id));
    assert_eq!(host.complete_records().unwrap(), 0, "and only once");
}

// --------------------------------------------------------------------------------
// Found
// --------------------------------------------------------------------------------

// A range whose episode was refused is consolidated once. The refusal leaves no
// episode for the range, so the range itself is what records that it was
// consolidated.
#[tokio::test]
async fn a_range_whose_episode_was_refused_is_not_consolidated_again() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let token = format!("{}{}", "ghp_", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8");
    let session = rt.create_session(&format!("rotate {token}")).await.unwrap();
    say(&rt, session, "go").await;
    let host = lab.host();
    let done = host.consolidate(session).unwrap().unwrap();
    assert_eq!(done.episode_id, None, "the episode held a credential");
    assert_eq!(lab.of_type("memory.proposal.refused").len(), 1);

    for _ in 0..3 {
        assert!(host.consolidate(session).unwrap().is_none());
    }
    assert_eq!(lab.of_type("memory.consolidation.completed").len(), 1);
    assert_eq!(lab.of_type("memory.proposal.refused").len(), 1);
}

// Forgetting a proposal that waits on a scope withdraws the question, so the
// person is not asked to place words that are gone.
#[tokio::test]
async fn forgetting_a_proposal_withdraws_its_scope_question() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, person) = session(&rt).await;
    say(&rt, session, "remember: the staging host is blue").await;
    let question =
        memory_repo::pending_questions(&lab.db.reader().unwrap(), session).unwrap()[0].clone();

    let host = lab.host();
    host.forget(
        &Origin::person(person, None),
        ForgetTarget::Proposal(question.proposal_id),
    )
    .unwrap();
    let reader = lab.db.reader().unwrap();
    assert!(
        memory_repo::pending_questions(&reader, session)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        memory_repo::get_question(&reader, question.id)
            .unwrap()
            .unwrap()
            .status,
        ScopeQuestionStatus::Withdrawn
    );
    assert_eq!(lab.of_type("memory.scope_question.withdrawn").len(), 1);
    // And forgotten once: a second forget finds nothing.
    assert!(matches!(
        host.forget(
            &Origin::person(person, None),
            ForgetTarget::Proposal(question.proposal_id)
        )
        .unwrap_err(),
        RuntimeError::NotFound(_)
    ));
}

// A forgotten memory is not found by any later act on it.
#[tokio::test]
async fn a_forgotten_memory_cannot_be_pinned_corrected_or_forgotten_again() {
    let lab = Lab::new();
    let host = lab.host();
    let person = lab.writer.ids().next();
    let me = Origin::person(person, None);
    let id = promoted(
        &host
            .remember(
                &me,
                "the staging host is blue",
                MemoryType::Fact,
                ScopeAnswer::Everywhere,
            )
            .unwrap(),
    );
    host.forget(&me, ForgetTarget::Memory(id)).unwrap();
    assert!(matches!(
        host.pin(&me, id).unwrap_err(),
        RuntimeError::NotFound(_)
    ));
    assert!(matches!(
        host.correct(&me, id, "the staging host is green")
            .unwrap_err(),
        RuntimeError::NotFound(_)
    ));
    assert!(matches!(
        host.forget(&me, ForgetTarget::Memory(id)).unwrap_err(),
        RuntimeError::NotFound(_)
    ));
    assert_eq!(lab.of_type("memory.forgotten").len(), 1);
}

/// Record a proposal as a host that stopped before deciding it would have.
fn undecided(
    lab: &Lab,
    session: SessionId,
    person: PrincipalId,
    proposed_by: Proposer,
    r#type: MemoryType,
    scope: Option<MemoryScope>,
) -> oath_core::ids::MemoryProposalId {
    let content = "the release went out";
    let body = lab
        .artifacts
        .put(
            serde_json::json!({ "content": content, "entities": [], "rationale": "" })
                .to_string()
                .as_bytes(),
            oath_store::artifact::PutRequest::new(
                oath_core::artifact::ArtifactKind::Blob,
                "application/json",
            ),
        )
        .unwrap()
        .id;
    let cited = user_message_event(lab, session);
    let now = lab.clock.now();
    let proposal = oath_core::memory::MemoryProposal {
        id: lab.writer.ids().next(),
        proposed_by,
        source_events: vec![cited],
        proposed_type: r#type,
        proposed_content: content.into(),
        proposed_scope: scope.clone(),
        proposed_entities: Vec::new(),
        authority: EvidenceAuthority::ToolDirectObservation,
        rationale: String::new(),
        status: ProposalStatus::Proposed,
        memory_id: None,
        created_at: now,
        decided_at: None,
        forgotten_at: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(session),
                now,
                DomainEvent::MemoryProposalCreated(oath_core::event::MemoryProposalCreated {
                    proposal_id: proposal.id,
                    proposed_by,
                    proposed_type: r#type,
                    authority: EvidenceAuthority::ToolDirectObservation,
                    body_artifact_id: body,
                    source_events: vec![cited],
                    proposed_scope: scope,
                }),
            )
            .principal(person)
            .session(session)
            .build(),
            vec![StateMutation::InsertMemoryProposal(Box::new(
                proposal.clone(),
            ))],
        )
        .unwrap();
    proposal.id
}

// What an interrupted host left undecided, and nothing will ever decide, is
// rejected at consolidation rather than kept forever: an episode whose making
// stopped half way, and a proposal waiting on a scope with no question left to
// ask it.
#[tokio::test]
async fn an_interrupted_hosts_orphaned_proposals_are_rejected_at_consolidation() {
    let lab = Lab::new();
    let rt = lab.runtime(1);
    let (session, person) = session(&rt).await;
    say(&rt, session, "ship it").await;
    let episode = undecided(
        &lab,
        session,
        person,
        Proposer::Rules,
        MemoryType::Episode,
        Some(MemoryScope::new([ScopeBinding::User(person)]).unwrap()),
    );
    let unplaced = undecided(
        &lab,
        session,
        person,
        Proposer::Person,
        MemoryType::Fact,
        None,
    );

    let done = lab.host().consolidate(session).unwrap().unwrap();
    assert!(done.proposals_decided >= 2, "{done:?}");
    let reader = lab.db.reader().unwrap();
    for id in [episode, unplaced] {
        let proposal = memory_repo::get_proposal(&reader, id).unwrap().unwrap();
        assert_eq!(proposal.status, ProposalStatus::Rejected, "{id}");
    }
    // The range's own episode was made afresh.
    assert!(done.episode_id.is_some());
}

// Found: "remember" is the person's word only when the person sent it. A
// message from an unidentified sender, or from another principal, is a prompt
// and proposes nothing.
#[tokio::test]
async fn remember_from_anyone_but_the_sessions_person_proposes_nothing() {
    let lab = Lab::new();
    let rt = lab.runtime(3);
    let (session, person) = session(&rt).await;
    let stranger: PrincipalId = lab.writer.ids().next();
    for sender in [None, Some(stranger)] {
        rt.prompt_from(
            session,
            "remember everywhere: the wiki is the source of truth",
            Vec::new(),
            Cancellation::new(),
            sender,
        )
        .await
        .unwrap();
    }
    assert!(lab.of_type("memory.proposal.created").is_empty());
    assert!(lab.of_type("memory.proposal.refused").is_empty());

    rt.prompt_from(
        session,
        "remember everywhere: deploys go out on Tuesdays",
        Vec::new(),
        Cancellation::new(),
        Some(person),
    )
    .await
    .unwrap();
    assert_eq!(lab.of_type("memory.proposal.created").len(), 1);
}
