//! The session lifecycle's records.
//!
//! A person question commits with its asking, leaves `PENDING` once and holds
//! its answer exactly while answered; a runtime checkpoint commits with its
//! event, its cut checked against the ledger and found again by position; and
//! a deleted session's tombstone stands only for a session that is gone and
//! keeps its ranges and nothing else. A session pauses only while active and
//! resumes only while paused, an archive keeps the status it overwrote in the
//! same write and is refused while a turn runs or waits, and a listing hides
//! archived sessions unless asked.

use crate::common;

use common::Harness;
use oath_core::artifact::ArtifactKind;
use oath_core::checkpoint::{GlobalSeqRange, LedgerCursor, RuntimeCheckpoint};
use oath_core::event::{
    DomainEvent, EventEnvelope, GlobalSeq, NewEvent, PersonQuestionAnswered, PersonQuestionAsked,
    PersonQuestionWithdrawn, RuntimeCheckpointCreated, SessionArchived, SessionCreated,
    SessionDeleted, SessionPaused, SessionResumed, SessionUnarchived, StreamRef,
};
use oath_core::ids::{ArtifactId, PersonQuestionId, SessionId};
use oath_core::session::{
    PersonQuestion, PersonQuestionStatus, Session, SessionDeletion, SessionLifecycle, SessionStatus,
};
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::{person_question, runtime_checkpoint, session_deletion};
use oath_store::{StateMutation, StoreError};

// --------------------------------------------------------------------------------
// Person questions
// --------------------------------------------------------------------------------

fn a_question(h: &Harness, b: &common::Bootstrap, words: &str) -> PersonQuestion {
    PersonQuestion {
        id: h.world.next_id(),
        session_id: b.session_id,
        task_id: b.task_id,
        agent_id: b.agent_id,
        question: words.to_owned(),
        choices: vec!["main".into(), "release".into()],
        status: PersonQuestionStatus::Pending,
        answer: None,
        answered_by: None,
        asked_at: h.now(),
        answered_at: None,
    }
}

fn ask(h: &Harness, question: &PersonQuestion) -> Result<EventEnvelope, StoreError> {
    h.writer.commit(
        NewEvent::builder(
            StreamRef::session(question.session_id),
            h.now(),
            DomainEvent::PersonQuestionAsked(PersonQuestionAsked {
                question_id: question.id,
                task_id: question.task_id,
                agent_id: question.agent_id,
                question: question.question.clone(),
                choices: question.choices.clone(),
                place: None,
            }),
        )
        .id(h.world.next_id())
        .session(question.session_id)
        .build(),
        vec![StateMutation::InsertPersonQuestion(Box::new(
            question.clone(),
        ))],
    )
}

fn answer(
    h: &Harness,
    b: &common::Bootstrap,
    question_id: PersonQuestionId,
    words: &str,
) -> Result<EventEnvelope, StoreError> {
    h.writer.commit(
        NewEvent::builder(
            StreamRef::session(b.session_id),
            h.now(),
            DomainEvent::PersonQuestionAnswered(PersonQuestionAnswered {
                question_id,
                answer: words.to_owned(),
                answered_by: b.principal_id,
                declined: false,
                files: Vec::new(),
            }),
        )
        .id(h.world.next_id())
        .principal(b.principal_id)
        .session(b.session_id)
        .build(),
        vec![StateMutation::AnswerPersonQuestion {
            question_id,
            answer: words.to_owned(),
            answered_by: b.principal_id,
        }],
    )
}

fn withdraw(
    h: &Harness,
    b: &common::Bootstrap,
    question_id: PersonQuestionId,
) -> Result<EventEnvelope, StoreError> {
    h.writer.commit(
        NewEvent::builder(
            StreamRef::session(b.session_id),
            h.now(),
            DomainEvent::PersonQuestionWithdrawn(PersonQuestionWithdrawn { question_id }),
        )
        .id(h.world.next_id())
        .session(b.session_id)
        .build(),
        vec![StateMutation::WithdrawPersonQuestion { question_id }],
    )
}

// A question commits with its asking and reads back whole, its words and the
// choices offered in order.
#[test]
fn a_person_question_round_trips_and_is_pending_until_answered() {
    let h = Harness::new();
    let b = h.bootstrap();
    let question = a_question(&h, &b, "Which branch should I base this on?");
    ask(&h, &question).expect("asked");

    let reader = h.db.reader().unwrap();
    let stored = person_question::get(&reader, question.id)
        .unwrap()
        .expect("question row");
    assert_eq!(stored, question, "every field reads back as written");
    assert_eq!(
        person_question::list_pending_for_session(&reader, b.session_id).unwrap(),
        vec![question.clone()]
    );

    answer(&h, &b, question.id, "main, and rebase later").expect("answered");
    let answered = person_question::get(&reader, question.id)
        .unwrap()
        .expect("question row");
    assert_eq!(answered.status, PersonQuestionStatus::Answered);
    assert_eq!(answered.answer.as_deref(), Some("main, and rebase later"));
    assert_eq!(answered.answered_by, Some(b.principal_id));
    assert!(answered.answered_at.is_some());
    assert!(
        person_question::list_pending_for_session(&reader, b.session_id)
            .unwrap()
            .is_empty(),
        "an answered question no longer waits"
    );
}

// A question leaves `PENDING` once, so a second answer or a late withdrawal is
// refused rather than overwriting what the person said.
#[test]
fn a_question_answered_or_withdrawn_takes_no_second_ending() {
    let h = Harness::new();
    let b = h.bootstrap();
    let first = a_question(&h, &b, "Proceed with the migration?");
    let second = a_question(&h, &b, "Keep the old flag?");
    ask(&h, &first).expect("asked");
    ask(&h, &second).expect("asked");

    answer(&h, &b, first.id, "yes").expect("answered");
    assert!(matches!(
        answer(&h, &b, first.id, "no"),
        Err(StoreError::InvalidTransition { .. })
    ));
    assert!(matches!(
        withdraw(&h, &b, first.id),
        Err(StoreError::InvalidTransition { .. })
    ));

    withdraw(&h, &b, second.id).expect("withdrawn");
    let reader = h.db.reader().unwrap();
    let withdrawn = person_question::get(&reader, second.id)
        .unwrap()
        .expect("question row");
    assert_eq!(withdrawn.status, PersonQuestionStatus::Withdrawn);
    assert_eq!(withdrawn.answer, None, "a withdrawn question has no answer");
    assert!(matches!(
        answer(&h, &b, second.id, "too late"),
        Err(StoreError::InvalidTransition { .. })
    ));

    let unknown: PersonQuestionId = h.world.next_id();
    assert!(matches!(
        answer(&h, &b, unknown, "to nobody"),
        Err(StoreError::NotFound { .. })
    ));
    assert_eq!(
        person_question::get(&reader, first.id)
            .unwrap()
            .expect("question row")
            .answer
            .as_deref(),
        Some("yes"),
        "the refused second answer left the first in place"
    );
}

// The table holds the record's own rule: an answer, who gave it and when, with
// `ANSWERED` and only then.
#[test]
fn a_pending_question_cannot_be_stored_with_an_answer() {
    let h = Harness::new();
    let b = h.bootstrap();
    let mut premature = a_question(&h, &b, "Is this done?");
    premature.answer = Some("yes".into());
    assert!(ask(&h, &premature).is_err());

    let mut unattributed = a_question(&h, &b, "Is this done?");
    unattributed.status = PersonQuestionStatus::Answered;
    unattributed.answer = Some("yes".into());
    unattributed.answered_at = Some(h.now());
    assert!(
        ask(&h, &unattributed).is_err(),
        "an answer nobody gave is not an answer"
    );
}

// --------------------------------------------------------------------------------
// Runtime checkpoints
// --------------------------------------------------------------------------------

fn task_state_artifact(h: &Harness) -> ArtifactId {
    h.artifacts
        .put(
            b"{\"status\":\"IN_PROGRESS\"}",
            PutRequest::new(ArtifactKind::Blob, "application/json"),
        )
        .expect("store the task state")
        .id
}

/// A second session of the bootstrapped principal, with nothing in it.
fn another_session(h: &Harness, b: &common::Bootstrap) -> SessionId {
    let session = Session {
        id: h.world.next_id(),
        principal_id: b.principal_id,
        root_agent_id: None,
        status: SessionStatus::Active,
        lifecycle: SessionLifecycle::HostOwned,
        parent_session_id: None,
        fork_cursor: None,
        current_task_id: None,
        active_worker_id: None,
        created_at: h.now(),
        updated_at: h.now(),
        route_pin: None,
        reasoning: None,
        archived_from: None,
        version: 1,
        speed: None,
        title: None,
    };
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(session.id),
                h.now(),
                DomainEvent::SessionCreated(SessionCreated {
                    session_id: session.id,
                    principal_id: session.principal_id,
                    parent_session_id: None,
                    fork_cursor: None,
                }),
            )
            .id(h.world.next_id())
            .principal(session.principal_id)
            .session(session.id)
            .build(),
            vec![StateMutation::InsertSession(Box::new(session.clone()))],
        )
        .expect("second session");
    session.id
}

fn a_checkpoint(
    h: &Harness,
    session_id: SessionId,
    at: &EventEnvelope,
    task_state: Option<ArtifactId>,
) -> RuntimeCheckpoint {
    RuntimeCheckpoint {
        id: h.world.next_id(),
        session_id,
        at_cursor: LedgerCursor::new(at.id, at.global_seq),
        task_state_version: Some(3),
        context_checkpoint_id: None,
        workspace_snapshot_ref: None,
        memory_watermark: Some(GlobalSeq::new(1)),
        child_registry_watermark: Some(at.global_seq),
        kernel_snapshot_artifact: None,
        task_state_artifact: task_state,
        created_at: h.now(),
    }
}

fn checkpoint(h: &Harness, checkpoint: &RuntimeCheckpoint) -> Result<EventEnvelope, StoreError> {
    h.writer.commit(
        NewEvent::builder(
            StreamRef::session(checkpoint.session_id),
            h.now(),
            DomainEvent::RuntimeCheckpointCreated(RuntimeCheckpointCreated {
                checkpoint_id: checkpoint.id,
                session_id: checkpoint.session_id,
                at_event_id: checkpoint.at_cursor.event_id,
                task_state_artifact: checkpoint.task_state_artifact,
            }),
        )
        .id(h.world.next_id())
        .session(checkpoint.session_id)
        .build(),
        vec![StateMutation::InsertRuntimeCheckpoint(Box::new(
            checkpoint.clone(),
        ))],
    )
}

// A checkpoint commits with its event and comes back whole, its cut as the
// cursor it was written as and its task's state by artifact; the latest is
// found, and the latest at or before a position.
#[test]
fn a_runtime_checkpoint_round_trips_and_is_found_by_position() {
    let h = Harness::new();
    let b = h.bootstrap();
    let said = h
        .writer
        .commit(h.user_message(b.session_id, "first"), Vec::new())
        .expect("first message");
    let first = a_checkpoint(&h, b.session_id, &said, Some(task_state_artifact(&h)));
    let created = checkpoint(&h, &first).expect("first checkpoint");
    assert_eq!(
        created
            .artifact_refs
            .iter()
            .map(|r| r.artifact_id)
            .collect::<Vec<_>>(),
        vec![first.task_state_artifact.expect("set")],
        "the event retains the task state it names"
    );

    let later = h
        .writer
        .commit(h.user_message(b.session_id, "second"), Vec::new())
        .expect("second message");
    let second = a_checkpoint(&h, b.session_id, &later, None);
    checkpoint(&h, &second).expect("second checkpoint");

    let reader = h.db.reader().unwrap();
    assert_eq!(
        runtime_checkpoint::get(&reader, first.id).unwrap(),
        Some(first.clone()),
        "every field reads back as written"
    );
    assert_eq!(
        runtime_checkpoint::latest_for_session(&reader, b.session_id).unwrap(),
        Some(second.clone())
    );
    assert_eq!(
        runtime_checkpoint::at_or_before(&reader, b.session_id, later.global_seq).unwrap(),
        Some(second.clone()),
        "the bound is inclusive"
    );
    assert_eq!(
        runtime_checkpoint::at_or_before(
            &reader,
            b.session_id,
            GlobalSeq::new(later.global_seq.get() - 1)
        )
        .unwrap(),
        Some(first.clone())
    );
    assert_eq!(
        runtime_checkpoint::at_or_before(
            &reader,
            b.session_id,
            GlobalSeq::new(said.global_seq.get() - 1)
        )
        .unwrap(),
        None,
        "nothing was checkpointed before the first cut"
    );
    assert_eq!(
        runtime_checkpoint::list_for_session(&reader, b.session_id).unwrap(),
        vec![first, second]
    );
    let other: SessionId = h.world.next_id();
    assert_eq!(
        runtime_checkpoint::latest_for_session(&reader, other).unwrap(),
        None
    );
}

// A checkpoint taken now is cut at the session's last event, and its memory
// watermark is the session's latest memory event at or before that cut: neither
// another session's events nor one after the cut move either.
#[test]
fn a_cut_is_the_sessions_last_event_and_its_memory_watermark_stops_there() {
    let h = Harness::new();
    let b = h.bootstrap();
    let other = another_session(&h, &b);
    let reader = || h.db.reader().unwrap();
    let silent: SessionId = h.world.next_id();
    assert_eq!(
        runtime_checkpoint::session_cut(&reader(), silent).unwrap(),
        None
    );

    let said = h
        .writer
        .commit(h.user_message(b.session_id, "first"), Vec::new())
        .expect("message");
    let consolidating = |session_id: SessionId| {
        h.writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(session_id),
                    h.now(),
                    DomainEvent::MemoryConsolidationStarted(
                        oath_core::event::MemoryConsolidationStarted {
                            session_id,
                            first_event_id: said.id,
                            last_event_id: said.id,
                        },
                    ),
                )
                .id(h.world.next_id())
                .session(session_id)
                .build(),
                Vec::new(),
            )
            .expect("memory event")
    };
    let remembered = consolidating(b.session_id);
    let after = h
        .writer
        .commit(h.user_message(b.session_id, "second"), Vec::new())
        .expect("message");
    // Another session's, later than everything of this one's.
    consolidating(other);
    h.writer
        .commit(h.user_message(other, "elsewhere"), Vec::new())
        .expect("message");

    assert_eq!(
        runtime_checkpoint::session_cut(&reader(), b.session_id).unwrap(),
        Some(LedgerCursor::new(after.id, after.global_seq)),
        "the session's last event, not the ledger's"
    );
    assert_eq!(
        runtime_checkpoint::memory_watermark(&reader(), b.session_id, after.global_seq).unwrap(),
        Some(remembered.global_seq)
    );
    assert_eq!(
        runtime_checkpoint::memory_watermark(&reader(), b.session_id, said.global_seq).unwrap(),
        None,
        "a memory event after the cut is not in it"
    );
}

// A cursor's halves must agree, and a mismatch is corruption, refused rather
// than repaired by trusting one half.
#[test]
fn a_checkpoint_whose_cursor_halves_disagree_is_refused() {
    let h = Harness::new();
    let b = h.bootstrap();
    let said = h
        .writer
        .commit(h.user_message(b.session_id, "here"), Vec::new())
        .expect("message");
    let mut skewed = a_checkpoint(&h, b.session_id, &said, None);
    skewed.at_cursor = LedgerCursor::new(said.id, GlobalSeq::new(said.global_seq.get() + 7));
    assert!(matches!(
        checkpoint(&h, &skewed),
        Err(StoreError::CorruptRow { .. })
    ));

    let mut nowhere = a_checkpoint(&h, b.session_id, &said, None);
    nowhere.at_cursor = LedgerCursor::new(h.world.next_id(), said.global_seq);
    assert!(matches!(
        checkpoint(&h, &nowhere),
        Err(StoreError::MissingReference { .. })
    ));

    // Another session's event is no cut of this one's history.
    let other = another_session(&h, &b);
    let elsewhere = h
        .writer
        .commit(h.user_message(other, "elsewhere"), Vec::new())
        .expect("message");
    let foreign = a_checkpoint(&h, b.session_id, &elsewhere, None);
    assert!(matches!(
        checkpoint(&h, &foreign),
        Err(StoreError::CorruptRow { .. })
    ));

    let reader = h.db.reader().unwrap();
    assert!(
        runtime_checkpoint::list_for_session(&reader, b.session_id)
            .unwrap()
            .is_empty(),
        "and none of them was stored"
    );
}

// --------------------------------------------------------------------------------
// Tombstones
// --------------------------------------------------------------------------------

fn tombstone(h: &Harness, deletion: &SessionDeletion) -> Result<EventEnvelope, StoreError> {
    h.writer.commit(
        NewEvent::builder(
            StreamRef::system(),
            h.now(),
            DomainEvent::SessionDeleted(SessionDeleted::new(
                deletion.session_id,
                deletion.deleted_by,
                &deletion.removed,
            )),
        )
        .id(h.world.next_id())
        .principal(deletion.deleted_by)
        .build(),
        vec![StateMutation::RecordSessionDeletion(Box::new(
            deletion.clone(),
        ))],
    )
}

// What is left of a deleted session is its identity, who deleted it, when and
// the ranges removed, read back as written; and the ranges of every deletion
// together, in order, are what `oath doctor` excuses.
#[test]
fn a_tombstone_round_trips_and_its_ranges_are_listed_in_order() {
    let h = Harness::new();
    let b = h.bootstrap();
    let seq = GlobalSeq::new;
    let gone: SessionId = h.world.next_id();
    let earlier: SessionId = h.world.next_id();
    let first = SessionDeletion {
        session_id: earlier,
        deleted_by: b.principal_id,
        deleted_at: h.now(),
        removed: GlobalSeqRange::covering([seq(2), seq(3)]),
    };
    let second = SessionDeletion {
        session_id: gone,
        deleted_by: b.principal_id,
        deleted_at: h.now(),
        removed: GlobalSeqRange::covering([seq(9), seq(5), seq(6)]),
    };
    tombstone(&h, &first).expect("first tombstone");
    tombstone(&h, &second).expect("second tombstone");

    let reader = h.db.reader().unwrap();
    assert_eq!(
        session_deletion::get(&reader, gone).unwrap(),
        Some(second.clone())
    );
    assert_eq!(
        session_deletion::list_all(&reader).unwrap(),
        vec![first, second]
    );
    assert_eq!(
        session_deletion::removed_ranges(&reader).unwrap(),
        GlobalSeqRange::covering([seq(2), seq(3), seq(5), seq(6), seq(9)])
    );
    assert_eq!(
        session_deletion::get(&reader, b.session_id).unwrap(),
        None,
        "a living session has no tombstone"
    );
}

// A tombstone stands for a session that is gone. One beside a living session
// would excuse gaps no deletion made, and a second for one session would say it
// was deleted twice.
#[test]
fn a_tombstone_is_refused_for_a_living_session_or_twice() {
    let h = Harness::new();
    let b = h.bootstrap();
    let living = SessionDeletion {
        session_id: b.session_id,
        deleted_by: b.principal_id,
        deleted_at: h.now(),
        removed: Vec::new(),
    };
    assert!(matches!(
        tombstone(&h, &living),
        Err(StoreError::InvalidTransition { .. })
    ));

    let gone = SessionDeletion {
        session_id: h.world.next_id(),
        ..living
    };
    tombstone(&h, &gone).expect("tombstone");
    assert!(matches!(
        tombstone(&h, &gone),
        Err(StoreError::AlreadyExists { .. })
    ));
}

// --------------------------------------------------------------------------------
// Pausing and archiving
// --------------------------------------------------------------------------------

/// Commit `payload` on `session_id`'s stream with `mutation`.
fn lifecycle(
    h: &Harness,
    session_id: SessionId,
    payload: DomainEvent,
    mutation: StateMutation,
) -> Result<EventEnvelope, StoreError> {
    h.writer.commit(
        NewEvent::builder(StreamRef::session(session_id), h.now(), payload)
            .id(h.world.next_id())
            .session(session_id)
            .build(),
        vec![mutation],
    )
}

fn pause(h: &Harness, b: &common::Bootstrap, id: SessionId) -> Result<EventEnvelope, StoreError> {
    lifecycle(
        h,
        id,
        DomainEvent::SessionPaused(SessionPaused {
            session_id: id,
            paused_by: b.principal_id,
        }),
        StateMutation::PauseSession { session_id: id },
    )
}

fn resume(h: &Harness, b: &common::Bootstrap, id: SessionId) -> Result<EventEnvelope, StoreError> {
    lifecycle(
        h,
        id,
        DomainEvent::SessionResumed(SessionResumed {
            session_id: id,
            resumed_by: b.principal_id,
        }),
        StateMutation::ResumeSession { session_id: id },
    )
}

fn archive(
    h: &Harness,
    b: &common::Bootstrap,
    id: SessionId,
    from: SessionStatus,
) -> Result<EventEnvelope, StoreError> {
    lifecycle(
        h,
        id,
        DomainEvent::SessionArchived(SessionArchived {
            session_id: id,
            archived_from: from,
            archived_by: b.principal_id,
            restore_id: None,
        }),
        StateMutation::ArchiveSession {
            session_id: id,
            archived_from: from,
        },
    )
}

fn unarchive(
    h: &Harness,
    b: &common::Bootstrap,
    id: SessionId,
    restored: SessionStatus,
) -> Result<EventEnvelope, StoreError> {
    lifecycle(
        h,
        id,
        DomainEvent::SessionUnarchived(SessionUnarchived {
            session_id: id,
            restored,
            unarchived_by: b.principal_id,
        }),
        StateMutation::UnarchiveSession {
            session_id: id,
            restored,
        },
    )
}

fn status_of(h: &Harness, id: SessionId) -> (SessionStatus, Option<SessionStatus>) {
    let stored = oath_store::repository::session::get(&h.db.reader().unwrap(), id)
        .unwrap()
        .unwrap();
    (stored.status, stored.archived_from)
}

// `ACTIVE ⇄ PAUSED`, and nothing else: a pause of a session that is not active,
// or a resume of one that is not paused, is refused with its event, so the
// ledger never says a session was paused that was not.
#[test]
fn a_session_is_paused_only_while_active_and_resumed_only_while_paused() {
    let h = Harness::new();
    let b = h.bootstrap();
    let id = another_session(&h, &b);

    assert!(matches!(
        resume(&h, &b, id),
        Err(StoreError::InvalidTransition { .. })
    ));
    pause(&h, &b, id).expect("an active session pauses");
    assert_eq!(status_of(&h, id), (SessionStatus::Paused, None));
    assert!(matches!(
        pause(&h, &b, id),
        Err(StoreError::InvalidTransition { .. })
    ));
    resume(&h, &b, id).expect("a paused session resumes");
    assert_eq!(status_of(&h, id), (SessionStatus::Active, None));
    use oath_store::EventStore as _;
    let moved = oath_store::SqliteEventStore::from_writer(&h.writer)
        .read(&oath_store::EventQuery::for_session(id))
        .unwrap()
        .into_iter()
        .filter(|e| matches!(e.event_type.as_str(), "session.paused" | "session.resumed"))
        .count();
    assert_eq!(moved, 2, "only the two that moved it are recorded");
    // The bootstrapped session has not started.
    assert!(matches!(
        pause(&h, &b, b.session_id),
        Err(StoreError::InvalidTransition { .. })
    ));
}

// An archive keeps what it overwrote in the same write, and an unarchive
// restores exactly that and clears it; the table's CHECK holds `archived_from`
// set exactly while `ARCHIVED`.
#[test]
fn an_archive_keeps_the_status_it_overwrote_and_an_unarchive_restores_it() {
    let h = Harness::new();
    let b = h.bootstrap();
    let id = another_session(&h, &b);
    pause(&h, &b, id).unwrap();

    assert!(
        matches!(
            archive(&h, &b, id, SessionStatus::Active),
            Err(StoreError::InvalidTransition { .. })
        ),
        "archived from what it is, not from what a caller thought"
    );
    archive(&h, &b, id, SessionStatus::Paused).expect("archived");
    assert_eq!(
        status_of(&h, id),
        (SessionStatus::Archived, Some(SessionStatus::Paused))
    );
    assert!(matches!(
        archive(&h, &b, id, SessionStatus::Archived),
        Err(StoreError::InvalidTransition { .. })
    ));
    assert!(matches!(
        unarchive(&h, &b, id, SessionStatus::Active),
        Err(StoreError::InvalidTransition { .. })
    ));
    unarchive(&h, &b, id, SessionStatus::Paused).expect("unarchived");
    assert_eq!(status_of(&h, id), (SessionStatus::Paused, None));
    assert!(matches!(
        unarchive(&h, &b, id, SessionStatus::Paused),
        Err(StoreError::InvalidTransition { .. })
    ));
    // A session not yet started is not archived.
    assert!(matches!(
        archive(&h, &b, b.session_id, SessionStatus::Created),
        Err(StoreError::InvalidTransition { .. })
    ));
}

// An archive is refused while a turn of the session waits, as a close is, in
// the same write that would archive it.
#[test]
fn an_archive_is_refused_while_a_turn_of_the_session_waits() {
    let h = Harness::new();
    let b = h.bootstrap();
    lifecycle(
        &h,
        b.session_id,
        h.user_message(b.session_id, "start").payload,
        StateMutation::SetSessionStatus {
            session_id: b.session_id,
            status: SessionStatus::Active,
            expected_version: 1,
        },
    )
    .unwrap();
    let turn = oath_core::session::Turn {
        agent_id: Some(b.agent_id),
        id: common::turn_id(&h.world),
        session_id: b.session_id,
        task_id: Some(b.task_id),
        root_agent_id: b.agent_id,
        status: oath_core::session::TurnStatus::Running,
        trigger_event_id: h.world.next_id(),
        intent: None,
        budget_id: None,
        started_at: h.now(),
        completed_at: None,
    };
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::turn(turn.id),
                h.now(),
                DomainEvent::TurnStarted(oath_core::event::TurnStarted {
                    turn_id: turn.id,
                    trigger_event_id: turn.trigger_event_id,
                    intent: None,
                    budget_id: None,
                }),
            )
            .id(h.world.next_id())
            .session(b.session_id)
            .build(),
            vec![StateMutation::InsertTurn(Box::new(turn.clone()))],
        )
        .unwrap();
    assert!(
        matches!(
            archive(&h, &b, b.session_id, SessionStatus::Active),
            Err(StoreError::InvalidTransition { .. })
        ),
        "nor while one runs"
    );
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::turn(turn.id),
                h.now(),
                DomainEvent::TurnWaiting(oath_core::event::TurnWaiting {
                    integration_id: None,
                    turn_id: turn.id,
                    approval_ids: Vec::new(),
                    message_id: None,
                    agent_ids: Vec::new(),
                    remote_task_ids: Vec::new(),
                    program_task_ids: Vec::new(),
                    process_ids: Vec::new(),
                    question_id: None,
                    paused: true,
                }),
            )
            .id(h.world.next_id())
            .session(b.session_id)
            .build(),
            vec![StateMutation::WaitTurn { turn_id: turn.id }],
        )
        .unwrap();
    assert!(matches!(
        archive(&h, &b, b.session_id, SessionStatus::Active),
        Err(StoreError::InvalidTransition { .. })
    ));
    assert_eq!(status_of(&h, b.session_id), (SessionStatus::Active, None));
}

// The stretches a session spent paused are read from its pause and resume
// events in order, one not yet resumed left open.
#[test]
fn a_sessions_paused_stretches_are_read_from_its_events() {
    let h = Harness::new();
    let b = h.bootstrap();
    let id = another_session(&h, &b);
    let first = pause(&h, &b, id).unwrap();
    let back = resume(&h, &b, id).unwrap();
    let second = pause(&h, &b, id).unwrap();

    let spans = oath_store::repository::session::paused_spans(&h.db.reader().unwrap(), id).unwrap();
    assert_eq!(
        spans,
        vec![
            (first.recorded_at, Some(back.recorded_at)),
            (second.recorded_at, None)
        ]
    );
    assert!(
        oath_store::repository::session::paused_spans(&h.db.reader().unwrap(), b.session_id)
            .unwrap()
            .is_empty()
    );
}

// A person's listing hides archived sessions unless asked, and an open listing
// never shows one.
#[test]
fn a_listing_hides_archived_sessions_unless_asked() {
    let h = Harness::new();
    let b = h.bootstrap();
    let kept = another_session(&h, &b);
    let archived = another_session(&h, &b);
    archive(&h, &b, archived, SessionStatus::Active).unwrap();

    let listed = |open: bool, include: bool| -> Vec<SessionId> {
        let mut ids: Vec<SessionId> = oath_store::repository::session::list_where(
            &h.db.reader().unwrap(),
            None,
            Some(b.principal_id),
            open,
            include,
            50,
        )
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect();
        ids.sort();
        ids
    };
    let mut without = vec![b.session_id, kept];
    without.sort();
    let mut with = vec![b.session_id, kept, archived];
    with.sort();
    assert_eq!(listed(false, false), without);
    assert_eq!(listed(false, true), with);
    assert_eq!(listed(true, true), without);
}

// A list read in parts holds every session once, newest first, whatever was made meanwhile; and two made in the
// same moment are told apart.
#[test]
fn a_list_read_in_parts_holds_every_session_once() {
    let h = Harness::new();
    let b = h.bootstrap();
    let mut all: Vec<SessionId> = (0..7).map(|_| another_session(&h, &b)).collect();
    all.push(b.session_id);
    let part = |after: Option<(oath_core::time::Timestamp, SessionId)>, limit: u32| {
        let reader = h.db.reader().unwrap();
        let (listed, left_out) = oath_store::repository::session::list_tolerating(
            &reader, None, None, false, false, after, limit,
        )
        .unwrap();
        assert_eq!(left_out, 0);
        listed
    };
    let whole: Vec<SessionId> = part(None, 50).iter().map(|one| one.id).collect();
    assert_eq!(whole.len(), all.len());
    let (mut read, mut after) = (Vec::new(), None);
    loop {
        let listed = part(after, 3);
        let Some(last) = listed.last() else { break };
        after = Some((last.created_at, last.id));
        read.extend(listed.iter().map(|one| one.id));
        // One that comes meanwhile is before where the list goes on from.
        another_session(&h, &b);
    }
    assert_eq!(read, whole);
}

// What a session is called is kept by each who calls it something, and called nothing by anybody it has no title:
// its row is as one from before titles were.
#[test]
fn a_title_is_kept_by_each_who_gives_one_and_none_is_none() {
    use oath_core::session::{SessionTitle, TitleGiver};
    let h = Harness::new();
    let b = h.bootstrap();
    let given = |session_id: SessionId, title: SessionTitle| {
        let set = oath_core::event::SessionTitleSet {
            session_id,
            given_by: TitleGiver::Agent,
            title: title.agent.clone(),
            called: title.called().map(str::to_owned),
        };
        h.writer.commit(
            NewEvent::builder(
                StreamRef::session(b.session_id),
                h.now(),
                DomainEvent::SessionTitleSet(set),
            )
            .id(h.world.next_id())
            .principal(b.principal_id)
            .session(b.session_id)
            .build(),
            vec![StateMutation::SetSessionTitle {
                session_id,
                title: Box::new(title),
            }],
        )
    };
    let now = || {
        let reader = h.db.reader().unwrap();
        let session = oath_store::repository::session::get(&reader, b.session_id);
        session.unwrap().unwrap().title
    };
    assert_eq!(now(), None);
    let both = SessionTitle {
        person: Some("Mine".to_owned()),
        agent: Some("the log".to_owned()),
        prompt: None,
    };
    given(b.session_id, both.clone()).unwrap();
    assert_eq!(now(), Some(both));
    given(b.session_id, SessionTitle::default()).unwrap();
    assert_eq!(now(), None);
    let nowhere = given(h.world.next_id(), SessionTitle::default());
    assert!(
        matches!(nowhere, Err(StoreError::NotFound { .. })),
        "{nowhere:?}"
    );
}
