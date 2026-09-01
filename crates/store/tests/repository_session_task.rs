//! Integration tests for the principal, session, turn, and task stores.
//!
//! These cover the current-state half: the tables that answer "what is true
//! now". The ledger half — how it got there — is covered by `event_ledger.rs`.
//!
//! Every write here goes through [`oath_store::EventWriter::commit`], because a
//! typed mutation list is the only way a caller can change canonical state.
//! Every read goes through the repository that owns the table.

mod common;

use common::Harness;
use oath_core::event::{
    DomainEvent, NewEvent, SessionCreated, StreamRef, TaskStateUpdated, TurnStarted,
};
use oath_core::ids::{AgentId, EventId, PrincipalId, SessionId, WorkerId};
use oath_core::principal::{Principal, PrincipalKind, PrincipalStatus};
use oath_core::session::{Session, SessionLifecycle, SessionStatus, Turn, TurnStatus};
use oath_core::task::{Task, TaskStatus};
use oath_core::time::Timestamp;
use oath_store::repository::{principal, session, task};
use oath_store::{EventQuery, EventStore, SqliteEventStore, StateMutation, StoreError};

// --------------------------------------------------------------------------------
// Fixtures
// --------------------------------------------------------------------------------

/// Commit `mutations` on a carrier event.
///
/// State never moves on its own: an event and its state update are one
/// transaction, so a test that only cares about the state half still has to
/// supply an event. Which event is irrelevant to these assertions, so this uses
/// the cheapest one the harness offers.
fn commit(
    h: &Harness,
    session_id: SessionId,
    note: &str,
    mutations: Vec<StateMutation>,
) -> Result<(), StoreError> {
    h.writer
        .commit(h.user_message(session_id, note), mutations)
        .map(|_| ())
}

/// A session for `principal_id` with every optional field left empty.
fn plain_session(h: &Harness, principal_id: PrincipalId) -> Session {
    let now = h.now();
    Session {
        id: h.world.next_id(),
        principal_id,
        root_agent_id: None,
        status: SessionStatus::Created,
        lifecycle: SessionLifecycle::default(),
        parent_session_id: None,
        fork_event_id: None,
        current_task_id: None,
        active_worker_id: None,
        created_at: now,
        updated_at: now,
        version: 1,
    }
}

/// Record `session`, announced by the `session.created` event on its own stream.
///
/// Deliberately not a carrier event on somebody else's stream: the fork tests
/// count events per stream, and that is only meaningful if a new session's
/// creation lands where it belongs.
fn insert_session(h: &Harness, session: &Session) -> Result<(), StoreError> {
    let event = NewEvent::builder(
        StreamRef::session(session.id),
        h.now(),
        DomainEvent::SessionCreated(SessionCreated {
            session_id: session.id,
            principal_id: session.principal_id,
            parent_session_id: session.parent_session_id,
            fork_event_id: session.fork_event_id,
        }),
    )
    .id(h.world.next_id())
    .principal(session.principal_id)
    .session(session.id)
    .build();
    h.writer
        .commit(
            event,
            vec![StateMutation::InsertSession(Box::new(session.clone()))],
        )
        .map(|_| ())
}

/// A turn on `session_id`, started now and still running.
fn plain_turn(h: &Harness, session_id: SessionId, root_agent_id: AgentId) -> Turn {
    Turn {
        id: h.world.next_id(),
        session_id,
        task_id: None,
        root_agent_id,
        status: TurnStatus::Active,
        trigger_event_id: h.world.next_id(),
        started_at: h.now(),
        completed_at: None,
    }
}

/// Record `turn`, announced by the `turn.started` event.
fn insert_turn(h: &Harness, turn: &Turn) -> Result<(), StoreError> {
    let event = NewEvent::builder(
        StreamRef::session(turn.session_id),
        h.now(),
        DomainEvent::TurnStarted(TurnStarted {
            turn_id: turn.id,
            trigger_event_id: turn.trigger_event_id,
        }),
    )
    .id(h.world.next_id())
    .session(turn.session_id)
    .turn(turn.id)
    .build();
    h.writer
        .commit(
            event,
            vec![StateMutation::InsertTurn(Box::new(turn.clone()))],
        )
        .map(|_| ())
}

/// A freshly created task in `session_id`, with no parent and no assignee.
fn plain_task(h: &Harness, session_id: SessionId, objective: &str) -> Task {
    let now = h.now();
    Task {
        id: h.world.next_id(),
        session_id,
        parent_task_id: None,
        assigned_agent_id: None,
        objective: objective.to_owned(),
        deliverable: None,
        success_criteria: Vec::new(),
        status: TaskStatus::Created,
        created_at: now,
        updated_at: now,
        completed_at: None,
        version: 1,
    }
}

/// Record `task`, announced by the `task.state_updated` event on its own stream.
fn insert_task(h: &Harness, task: &Task) -> Result<(), StoreError> {
    let event = NewEvent::builder(
        StreamRef::task(task.id),
        h.now(),
        DomainEvent::TaskStateUpdated(TaskStateUpdated {
            task_id: task.id,
            status: task.status,
            version: task.version,
        }),
    )
    .id(h.world.next_id())
    .session(task.session_id)
    .task(task.id)
    .build();
    h.writer
        .commit(
            event,
            vec![StateMutation::InsertTask(Box::new(task.clone()))],
        )
        .map(|_| ())
}

/// Read one text column straight out of the table, bypassing the repository.
///
/// Used only where the assertion is about the *stored* form rather than about
/// what the repository hands back, so that a decoder and an encoder cannot
/// agree on a wrong value and still pass.
fn stored_text(h: &Harness, sql: &str, id: &str) -> String {
    let reader = h.db.reader().expect("reader");
    reader
        .query_row(sql, [id], |row| row.get(0))
        .expect("column")
}

/// The text a [`SessionStatus`] is stored as.
///
/// Exhaustive on purpose. The stored label *is* a migration contract — every
/// historical row already carries it — so a new variant must be given one here
/// rather than acquiring one silently from a serde rename.
fn session_status_label(status: SessionStatus) -> &'static str {
    match status {
        SessionStatus::Created => "CREATED",
        SessionStatus::Active => "ACTIVE",
        SessionStatus::Paused => "PAUSED",
        SessionStatus::Completed => "COMPLETED",
        SessionStatus::Failed => "FAILED",
        SessionStatus::Cancelled => "CANCELLED",
        SessionStatus::Archived => "ARCHIVED",
    }
}

/// The text a [`TaskStatus`] is stored as. Exhaustive for the same reason.
fn task_status_label(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Created => "CREATED",
        TaskStatus::Queued => "QUEUED",
        TaskStatus::Assigned => "ASSIGNED",
        TaskStatus::Running => "RUNNING",
        TaskStatus::Waiting => "WAITING",
        TaskStatus::Blocked => "BLOCKED",
        TaskStatus::Completed => "COMPLETED",
        TaskStatus::Failed => "FAILED",
        TaskStatus::Cancelled => "CANCELLED",
    }
}

// --------------------------------------------------------------------------------
// Principals
// --------------------------------------------------------------------------------

#[test]
fn a_principal_round_trips_every_field() {
    let h = Harness::new();
    let b = h.bootstrap();
    let principal = Principal {
        id: h.world.next_id(),
        kind: PrincipalKind::Service,
        display_name: Some("nightly exporter".into()),
        tenant_scope: Some("tenant-eu-west".into()),
        status: PrincipalStatus::Suspended,
        created_at: h.now(),
    };

    commit(
        &h,
        b.session_id,
        "register a service principal",
        vec![StateMutation::InsertPrincipal(Box::new(principal.clone()))],
    )
    .expect("insert principal");

    let reader = h.db.reader().unwrap();
    let stored = principal::get(&reader, principal.id)
        .unwrap()
        .expect("principal row");
    assert_eq!(stored.id, principal.id);
    assert_eq!(stored.kind, PrincipalKind::Service);
    // `display_name` and `tenant_scope` are adjacent nullable text columns, so
    // they carry deliberately different values: a swapped index must show.
    assert_eq!(stored.display_name.as_deref(), Some("nightly exporter"));
    assert_eq!(stored.tenant_scope.as_deref(), Some("tenant-eu-west"));
    assert_eq!(
        stored.status,
        PrincipalStatus::Suspended,
        "suspension is not an authorization"
    );
    assert_eq!(stored.created_at, principal.created_at);
    assert_eq!(stored, principal, "and no other field drifted");

    let unknown: PrincipalId = h.world.next_id();
    assert!(
        principal::get(&reader, unknown).unwrap().is_none(),
        "an absent row reads as None"
    );
}

#[test]
fn a_principal_cannot_be_recorded_twice() {
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();
    let existing = principal::get(&reader, b.principal_id)
        .unwrap()
        .expect("principal row");
    let store = SqliteEventStore::from_writer(&h.writer);
    let head_before = store.head().unwrap();

    let err = commit(
        &h,
        b.session_id,
        "register the same principal again",
        vec![StateMutation::InsertPrincipal(Box::new(existing))],
    )
    .unwrap_err();

    assert!(
        matches!(
            err,
            StoreError::AlreadyExists {
                entity: "principal",
                ..
            }
        ),
        "got {err}"
    );
    assert_eq!(
        principal::list(&reader).unwrap().len(),
        1,
        "the duplicate did not land"
    );
    assert_eq!(
        store.head().unwrap(),
        head_before,
        "and its event rolled back with it"
    );
}

#[test]
fn principals_list_oldest_first() {
    let h = Harness::new();
    let b = h.bootstrap();

    let mut expected = vec![b.principal_id];
    for name in ["second", "third"] {
        let principal = Principal {
            id: h.world.next_id(),
            kind: PrincipalKind::User,
            display_name: Some(name.into()),
            tenant_scope: None,
            status: PrincipalStatus::Active,
            created_at: h.now(),
        };
        expected.push(principal.id);
        commit(
            &h,
            b.session_id,
            name,
            vec![StateMutation::InsertPrincipal(Box::new(principal))],
        )
        .expect("insert principal");
    }

    let reader = h.db.reader().unwrap();
    let listed = principal::list(&reader).unwrap();
    assert_eq!(listed.iter().map(|p| p.id).collect::<Vec<_>>(), expected);
}

// --------------------------------------------------------------------------------
// Sessions
// --------------------------------------------------------------------------------

#[test]
fn a_session_round_trips_every_field() {
    let h = Harness::new();
    let b = h.bootstrap();
    let fork_event_id: EventId = h.world.next_id();
    let active_worker_id: WorkerId = h.world.next_id();
    let created_at = h.now();
    let updated_at = h.now();

    let session = Session {
        id: h.world.next_id(),
        principal_id: b.principal_id,
        root_agent_id: Some(b.agent_id),
        status: SessionStatus::Paused,
        lifecycle: SessionLifecycle::ClientAttached,
        parent_session_id: Some(b.session_id),
        fork_event_id: Some(fork_event_id),
        current_task_id: Some(b.task_id),
        active_worker_id: Some(active_worker_id),
        created_at,
        updated_at,
        version: 7,
    };
    insert_session(&h, &session).expect("insert session");

    let reader = h.db.reader().unwrap();
    let stored = session::get(&reader, session.id)
        .unwrap()
        .expect("session row");
    assert_eq!(stored.id, session.id);
    assert_eq!(stored.principal_id, b.principal_id);
    assert_eq!(stored.root_agent_id, Some(b.agent_id));
    assert_eq!(stored.status, SessionStatus::Paused);
    assert_eq!(stored.lifecycle, SessionLifecycle::ClientAttached);
    // `id` and `parent_session_id` hold the same kind of value; distinct ones
    // are what makes a swapped column index visible rather than harmless.
    assert_eq!(stored.parent_session_id, Some(b.session_id));
    assert_eq!(stored.fork_event_id, Some(fork_event_id));
    assert_eq!(stored.current_task_id, Some(b.task_id));
    assert_eq!(stored.active_worker_id, Some(active_worker_id));
    assert_eq!(stored.created_at, created_at);
    assert_eq!(stored.updated_at, updated_at);
    assert_ne!(
        created_at, updated_at,
        "the two time columns are read from different places"
    );
    assert_eq!(stored.version, 7);
    assert_eq!(stored, session, "and no other field drifted");

    let unknown: SessionId = h.world.next_id();
    assert!(
        session::get(&reader, unknown).unwrap().is_none(),
        "an absent row reads as None"
    );
}

#[test]
fn a_session_is_host_owned_unless_it_explicitly_opts_out() {
    // A session outlives every client that attaches to it. That is expressed as
    // a value, not a convention, so it has to hold in three places at once —
    // the domain default, the column default a migration could quietly change,
    // and the text actually written to the row.
    let h = Harness::new();
    let b = h.bootstrap();

    assert_eq!(SessionLifecycle::default(), SessionLifecycle::HostOwned);

    let reader = h.db.reader().unwrap();
    let column_default: Option<String> = reader
        .query_row(
            "SELECT dflt_value FROM pragma_table_info('sessions') WHERE name = 'lifecycle'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        column_default.as_deref(),
        Some("'HOST_OWNED'"),
        "a row written without a lifecycle must still outlive its clients"
    );

    let bootstrapped = session::get(&reader, b.session_id)
        .unwrap()
        .expect("session row");
    assert_eq!(bootstrapped.lifecycle, SessionLifecycle::HostOwned);
    assert_eq!(
        stored_text(
            &h,
            "SELECT lifecycle FROM sessions WHERE id = ?1",
            &b.session_id.to_string()
        ),
        "HOST_OWNED"
    );

    // Opting out is possible, and survives the round trip rather than being
    // flattened back to the default on read.
    let mut attached = plain_session(&h, b.principal_id);
    attached.lifecycle = SessionLifecycle::ClientAttached;
    insert_session(&h, &attached).expect("insert session");
    let stored = session::get(&reader, attached.id)
        .unwrap()
        .expect("session row");
    assert_eq!(stored.lifecycle, SessionLifecycle::ClientAttached);
    assert_eq!(
        stored_text(
            &h,
            "SELECT lifecycle FROM sessions WHERE id = ?1",
            &attached.id.to_string()
        ),
        "CLIENT_ATTACHED"
    );
}

#[test]
fn every_session_status_survives_storage() {
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();

    for status in [
        SessionStatus::Created,
        SessionStatus::Active,
        SessionStatus::Paused,
        SessionStatus::Completed,
        SessionStatus::Failed,
        SessionStatus::Cancelled,
        SessionStatus::Archived,
    ] {
        let mut session = plain_session(&h, b.principal_id);
        session.status = status;
        insert_session(&h, &session).expect("insert session");

        let stored = session::get(&reader, session.id)
            .unwrap()
            .expect("session row");
        assert_eq!(
            stored.status, status,
            "{status:?} did not survive the round trip"
        );
        assert_eq!(
            stored_text(
                &h,
                "SELECT status FROM sessions WHERE id = ?1",
                &session.id.to_string()
            ),
            session_status_label(status),
            "{status:?} is stored under an unexpected label"
        );
    }
}

#[test]
fn a_stale_writer_loses_a_session_status_race() {
    // Storage schema: the optimistic version is what stops a writer that read
    // an older row from clobbering a newer one.
    let h = Harness::new();
    let b = h.bootstrap();

    commit(
        &h,
        b.session_id,
        "the first writer wins",
        vec![StateMutation::SetSessionStatus {
            session_id: b.session_id,
            status: SessionStatus::Active,
            expected_version: 1,
        }],
    )
    .expect("first status change");

    // A second writer that read version 1 before that landed must be refused.
    let err = commit(
        &h,
        b.session_id,
        "the stale writer must not clobber it",
        vec![StateMutation::SetSessionStatus {
            session_id: b.session_id,
            status: SessionStatus::Archived,
            expected_version: 1,
        }],
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::VersionConflict {
                entity: "session",
                expected: 1,
                actual: 2,
                ..
            }
        ),
        "got {err}"
    );

    let reader = h.db.reader().unwrap();
    let stored = session::get(&reader, b.session_id)
        .unwrap()
        .expect("session row");
    assert_eq!(
        stored.status,
        SessionStatus::Active,
        "the winner's state stands"
    );
    assert_eq!(
        stored.version, 2,
        "and the loser did not bump the version either"
    );
}

#[test]
fn setting_a_status_on_a_session_that_does_not_exist_is_not_found() {
    let h = Harness::new();
    let b = h.bootstrap();
    let ghost: SessionId = h.world.next_id();

    let err = commit(
        &h,
        b.session_id,
        "activate a session that was never created",
        vec![StateMutation::SetSessionStatus {
            session_id: ghost,
            status: SessionStatus::Active,
            expected_version: 1,
        }],
    )
    .unwrap_err();

    assert!(
        matches!(
            err,
            StoreError::NotFound {
                entity: "session",
                ..
            }
        ),
        "a missing row is not a version conflict: got {err}"
    );
}

#[test]
fn admitting_a_root_agent_points_the_session_at_it_and_bumps_the_version() {
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();
    let before = session::get(&reader, b.session_id)
        .unwrap()
        .expect("session row");
    assert_eq!(
        before.root_agent_id, None,
        "a session has no root until one is admitted"
    );

    commit(
        &h,
        b.session_id,
        "root agent admitted",
        vec![StateMutation::SetSessionRootAgent {
            session_id: b.session_id,
            root_agent_id: b.agent_id,
            expected_version: before.version,
        }],
    )
    .expect("set root agent");

    let after = session::get(&reader, b.session_id)
        .unwrap()
        .expect("session row");
    assert_eq!(after.root_agent_id, Some(b.agent_id));
    assert_eq!(
        after.version,
        before.version + 1,
        "an in-place update is versioned like any other"
    );
    assert!(
        after.updated_at > before.updated_at,
        "and stamps when it changed"
    );
    assert_eq!(
        after.created_at, before.created_at,
        "creation time is not rewritten"
    );
    assert_eq!(
        after.status, before.status,
        "nothing but the root agent moved"
    );

    // A writer still holding the pre-admission version now loses.
    let err = commit(
        &h,
        b.session_id,
        "a second, stale admission",
        vec![StateMutation::SetSessionRootAgent {
            session_id: b.session_id,
            root_agent_id: b.agent_id,
            expected_version: before.version,
        }],
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::VersionConflict {
                entity: "session",
                expected: 1,
                actual: 2,
                ..
            }
        ),
        "got {err}"
    );
}

#[test]
fn a_principals_sessions_list_newest_first_and_exclude_everyone_elses() {
    let h = Harness::new();
    let b = h.bootstrap();

    let stranger = Principal {
        id: h.world.next_id(),
        kind: PrincipalKind::User,
        display_name: Some("someone else".into()),
        tenant_scope: None,
        status: PrincipalStatus::Active,
        created_at: h.now(),
    };
    commit(
        &h,
        b.session_id,
        "a second principal",
        vec![StateMutation::InsertPrincipal(Box::new(stranger.clone()))],
    )
    .expect("insert principal");

    let older = plain_session(&h, b.principal_id);
    insert_session(&h, &older).expect("insert session");
    let newer = plain_session(&h, b.principal_id);
    insert_session(&h, &newer).expect("insert session");
    let theirs = plain_session(&h, stranger.id);
    insert_session(&h, &theirs).expect("insert session");

    let reader = h.db.reader().unwrap();
    let mine = session::list_for_principal(&reader, b.principal_id, 10).unwrap();
    assert_eq!(
        mine.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![newer.id, older.id, b.session_id],
        "newest first"
    );
    assert!(
        !mine.iter().any(|s| s.id == theirs.id),
        "a principal must not be shown another principal's session"
    );

    let capped = session::list_for_principal(&reader, b.principal_id, 1).unwrap();
    assert_eq!(
        capped.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![newer.id],
        "the limit keeps the newest, not an arbitrary one"
    );
}

#[test]
fn a_row_recorded_exactly_on_a_second_still_sorts_before_a_later_one() {
    // Storage schema, quoted by `principal::list`: timestamps are "fixed-width RFC
    // 3339 text (…) so ordering by the column is chronological". That is the
    // assumption every `ORDER BY created_at` in these repositories rests on, and
    // it does not hold for an instant that lands on a whole second.
    let h = Harness::new();
    let b = h.bootstrap();
    let later = plain_session(&h, b.principal_id);
    insert_session(&h, &later).expect("insert session");

    let earlier = Timestamp::UNIX_EPOCH.to_rfc3339();
    let after = later.created_at.to_rfc3339();
    assert!(
        earlier < after,
        "the stored text must sort the way the instants do: {earlier:?} vs {after:?}"
    );

    let reader = h.db.reader().unwrap();
    let listed = session::list_for_principal(&reader, b.principal_id, 10).unwrap();
    assert_eq!(
        listed.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![later.id, b.session_id],
        "newest first"
    );
}

#[test]
fn a_fork_records_lineage_instead_of_copying_the_parents_history() {
    // A fork stores where it diverged; it never duplicates the parent's events.
    // If forking copied history the ledger would grow by the size of the parent
    // — it grows by exactly the one event that records the fork, whatever the
    // parent's length.
    let h = Harness::new();
    let b = h.bootstrap();
    let store = SqliteEventStore::from_writer(&h.writer);
    let parent_stream = EventQuery::for_stream(StreamRef::session(b.session_id));

    let divergence = h
        .writer
        .commit(h.user_message(b.session_id, "keep this"), Vec::new())
        .unwrap();
    h.writer
        .commit(h.user_message(b.session_id, "and this"), Vec::new())
        .unwrap();
    let parent_events = store.read(&parent_stream).unwrap().len();
    assert_eq!(parent_events, 3, "session.created plus two messages");

    let head_before = store.head().unwrap().expect("a non-empty ledger");
    let mut first_fork = plain_session(&h, b.principal_id);
    first_fork.parent_session_id = Some(b.session_id);
    first_fork.fork_event_id = Some(divergence.id);
    insert_session(&h, &first_fork).expect("insert fork");

    assert_eq!(
        store.head().unwrap().expect("a non-empty ledger"),
        head_before.next(),
        "forking appended one event, not a copy of the parent's three"
    );
    assert_eq!(
        store.read(&parent_stream).unwrap().len(),
        parent_events,
        "and the parent's own stream is untouched"
    );
    assert_eq!(
        store
            .read(&EventQuery::for_stream(StreamRef::session(first_fork.id)))
            .unwrap()
            .len(),
        1,
        "the fork's stream holds only the event that created it"
    );

    let mut second_fork = plain_session(&h, b.principal_id);
    second_fork.parent_session_id = Some(b.session_id);
    second_fork.fork_event_id = Some(divergence.id);
    insert_session(&h, &second_fork).expect("insert fork");

    let reader = h.db.reader().unwrap();
    let stored = session::get(&reader, first_fork.id)
        .unwrap()
        .expect("fork row");
    assert_eq!(
        stored.parent_session_id,
        Some(b.session_id),
        "lineage is what a fork stores"
    );
    assert_eq!(
        stored.fork_event_id,
        Some(divergence.id),
        "and the point it diverged at"
    );

    let forks = session::list_forks(&reader, b.session_id).unwrap();
    assert_eq!(
        forks.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![first_fork.id, second_fork.id],
        "descendants are found by walking the relation, oldest first"
    );
    assert!(
        session::list_forks(&reader, first_fork.id)
            .unwrap()
            .is_empty(),
        "the relation is one level: a fork of the parent is not a fork of a sibling"
    );
}

// --------------------------------------------------------------------------------
// Turns
// --------------------------------------------------------------------------------

#[test]
fn a_turn_round_trips_every_field() {
    let h = Harness::new();
    let b = h.bootstrap();
    let trigger_event_id: EventId = h.world.next_id();
    let started_at = h.now();
    let completed_at = h.now();

    let turn = Turn {
        id: h.world.next_id(),
        session_id: b.session_id,
        task_id: Some(b.task_id),
        root_agent_id: b.agent_id,
        status: TurnStatus::Failed,
        trigger_event_id,
        started_at,
        completed_at: Some(completed_at),
    };
    insert_turn(&h, &turn).expect("insert turn");

    let reader = h.db.reader().unwrap();
    let stored = session::get_turn(&reader, turn.id)
        .unwrap()
        .expect("turn row");
    assert_eq!(stored.id, turn.id);
    assert_eq!(stored.session_id, b.session_id);
    assert_eq!(
        stored.task_id,
        Some(b.task_id),
        "the task in focus, which may be absent"
    );
    assert_eq!(stored.root_agent_id, b.agent_id);
    assert_eq!(stored.status, TurnStatus::Failed);
    assert_eq!(
        stored.trigger_event_id, trigger_event_id,
        "what caused it"
    );
    assert_eq!(stored.started_at, started_at);
    assert_eq!(stored.completed_at, Some(completed_at));
    assert_ne!(
        started_at, completed_at,
        "the two time columns are read from different places"
    );
    assert_eq!(stored, turn, "and no other field drifted");

    let unknown = common::turn_id(&h.world);
    assert!(
        session::get_turn(&reader, unknown).unwrap().is_none(),
        "an absent row reads as None"
    );
}

#[test]
fn a_sessions_turns_list_in_start_order_and_exclude_other_sessions() {
    let h = Harness::new();
    let b = h.bootstrap();
    let other = plain_session(&h, b.principal_id);
    insert_session(&h, &other).expect("insert session");

    let first = plain_turn(&h, b.session_id, b.agent_id);
    let second = plain_turn(&h, b.session_id, b.agent_id);
    let elsewhere = plain_turn(&h, other.id, b.agent_id);

    // Recorded out of chronological order on purpose: the listing must be
    // ordered by when the turn started, not by when the row happened to land.
    insert_turn(&h, &second).expect("insert turn");
    insert_turn(&h, &elsewhere).expect("insert turn");
    insert_turn(&h, &first).expect("insert turn");

    let reader = h.db.reader().unwrap();
    assert_eq!(
        session::list_turns(&reader, b.session_id)
            .unwrap()
            .iter()
            .map(|t| t.id)
            .collect::<Vec<_>>(),
        vec![first.id, second.id]
    );
    assert_eq!(
        session::list_turns(&reader, other.id)
            .unwrap()
            .iter()
            .map(|t| t.id)
            .collect::<Vec<_>>(),
        vec![elsewhere.id],
        "another session's turns stay in that session"
    );
}

#[test]
fn completing_a_turn_stamps_how_and_when_it_ended() {
    let h = Harness::new();
    let b = h.bootstrap();
    let turn = plain_turn(&h, b.session_id, b.agent_id);
    insert_turn(&h, &turn).expect("insert turn");

    commit(
        &h,
        b.session_id,
        "the turn was cancelled",
        vec![StateMutation::CompleteTurn {
            turn_id: turn.id,
            status: TurnStatus::Cancelled,
        }],
    )
    .expect("complete turn");

    let reader = h.db.reader().unwrap();
    let stored = session::get_turn(&reader, turn.id)
        .unwrap()
        .expect("turn row");
    assert_eq!(
        stored.status,
        TurnStatus::Cancelled,
        "a turn may end without its task ending"
    );
    let ended = stored
        .completed_at
        .expect("a closed turn carries an end time");
    assert!(ended > turn.started_at, "which is after it started");
    assert_eq!(
        stored.started_at, turn.started_at,
        "closing a turn does not rewrite its start"
    );
}

#[test]
fn completing_a_turn_that_was_never_started_is_not_found() {
    // `turns` carries no version column, so "no rows changed" is ambiguous
    // unless the store looks. It must report the missing row rather than
    // succeed having updated nothing.
    let h = Harness::new();
    let b = h.bootstrap();
    let ghost = common::turn_id(&h.world);
    let store = SqliteEventStore::from_writer(&h.writer);
    let head_before = store.head().unwrap();

    let err = commit(
        &h,
        b.session_id,
        "close a turn that is not there",
        vec![StateMutation::CompleteTurn {
            turn_id: ghost,
            status: TurnStatus::Completed,
        }],
    )
    .unwrap_err();

    assert!(
        matches!(err, StoreError::NotFound { entity: "turn", .. }),
        "got {err}"
    );
    assert_eq!(
        store.head().unwrap(),
        head_before,
        "the carrier event rolled back with it"
    );
}

// --------------------------------------------------------------------------------
// Tasks
// --------------------------------------------------------------------------------

#[test]
fn a_task_round_trips_every_field() {
    // This row is the coordination truth. If any field of it has to be
    // recovered from the transcript instead, the table has stopped doing its
    // job.
    let h = Harness::new();
    let b = h.bootstrap();
    let created_at = h.now();
    let updated_at = h.now();
    let completed_at = h.now();

    let task = Task {
        id: h.world.next_id(),
        session_id: b.session_id,
        parent_task_id: Some(b.task_id),
        assigned_agent_id: Some(b.agent_id),
        objective: "replace the retry loop with a bounded backoff".into(),
        deliverable: Some("a merged patch and a regression test".into()),
        success_criteria: vec![
            "no unbounded retry remains".into(),
            "the suite is green".into(),
        ],
        status: TaskStatus::Failed,
        created_at,
        updated_at,
        completed_at: Some(completed_at),
        version: 4,
    };
    insert_task(&h, &task).expect("insert task");

    let reader = h.db.reader().unwrap();
    let stored = task::get(&reader, task.id).unwrap().expect("task row");
    assert_eq!(stored.id, task.id);
    assert_eq!(stored.session_id, b.session_id);
    // `id` and `parent_task_id` hold the same kind of value; distinct ones are
    // what makes a swapped column index visible rather than harmless.
    assert_eq!(stored.parent_task_id, Some(b.task_id));
    assert_eq!(stored.assigned_agent_id, Some(b.agent_id));
    assert_eq!(
        stored.objective,
        "replace the retry loop with a bounded backoff"
    );
    assert_eq!(
        stored.deliverable.as_deref(),
        Some("a merged patch and a regression test")
    );
    assert_eq!(
        stored.success_criteria,
        vec![
            "no unbounded retry remains".to_owned(),
            "the suite is green".to_owned()
        ],
        "criteria keep their order, not just their membership"
    );
    assert_eq!(stored.status, TaskStatus::Failed);
    assert_eq!(stored.created_at, created_at);
    assert_eq!(stored.updated_at, updated_at);
    assert_eq!(stored.completed_at, Some(completed_at));
    assert_ne!(
        updated_at, completed_at,
        "the time columns are read from different places"
    );
    assert_eq!(stored.version, 4);
    assert_eq!(stored, task, "and no other field drifted");
}

#[test]
fn a_task_with_no_criteria_reads_back_as_an_empty_list() {
    // `success_criteria` is a JSON column with a `'[]'` default. An empty list
    // must survive as an empty list rather than becoming null or a literal
    // "[]" string that a later reader has to guess at.
    let h = Harness::new();
    let b = h.bootstrap();
    let task = plain_task(&h, b.session_id, "no criteria yet");
    insert_task(&h, &task).expect("insert task");

    let reader = h.db.reader().unwrap();
    let stored = task::get(&reader, task.id).unwrap().expect("task row");
    assert!(stored.success_criteria.is_empty());
    assert_eq!(stored.deliverable, None);
    assert_eq!(
        stored_text(
            &h,
            "SELECT success_criteria FROM tasks WHERE id = ?1",
            &task.id.to_string()
        ),
        "[]"
    );
}

#[test]
fn every_task_status_survives_storage() {
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();

    for status in [
        TaskStatus::Created,
        TaskStatus::Queued,
        TaskStatus::Assigned,
        TaskStatus::Running,
        TaskStatus::Waiting,
        TaskStatus::Blocked,
        TaskStatus::Completed,
        TaskStatus::Failed,
        TaskStatus::Cancelled,
    ] {
        let mut task = plain_task(&h, b.session_id, "one per status");
        task.status = status;
        insert_task(&h, &task).expect("insert task");

        let stored = task::get(&reader, task.id).unwrap().expect("task row");
        assert_eq!(
            stored.status, status,
            "{status:?} did not survive the round trip"
        );
        assert_eq!(
            stored_text(
                &h,
                "SELECT status FROM tasks WHERE id = ?1",
                &task.id.to_string()
            ),
            task_status_label(status),
            "{status:?} is stored under an unexpected label"
        );
    }
}

#[test]
fn a_stale_writer_loses_a_task_status_race() {
    let h = Harness::new();
    let b = h.bootstrap();

    commit(
        &h,
        b.session_id,
        "the first writer wins",
        vec![StateMutation::SetTaskStatus {
            task_id: b.task_id,
            status: TaskStatus::Running,
            expected_version: 1,
        }],
    )
    .expect("first status change");

    // A second writer that read version 1 before that landed must be refused
    // outright: silently overwriting would lose the first writer's transition.
    let err = commit(
        &h,
        b.session_id,
        "the stale writer must not clobber it",
        vec![StateMutation::SetTaskStatus {
            task_id: b.task_id,
            status: TaskStatus::Completed,
            expected_version: 1,
        }],
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::VersionConflict {
                entity: "task",
                expected: 1,
                actual: 2,
                ..
            }
        ),
        "got {err}"
    );

    let reader = h.db.reader().unwrap();
    let stored = task::get(&reader, b.task_id).unwrap().expect("task row");
    assert_eq!(
        stored.status,
        TaskStatus::Running,
        "the winner's state stands"
    );
    assert_eq!(
        stored.version, 2,
        "and the loser did not bump the version either"
    );
    assert_eq!(stored.completed_at, None, "nor did it stamp a completion");
}

#[test]
fn a_task_carries_a_finish_time_exactly_when_it_is_finished() {
    // The pair (`status`, `completed_at`) is derived, never set independently,
    // so a reader of the coordination truth can trust it.
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();

    commit(
        &h,
        b.session_id,
        "work started",
        vec![StateMutation::SetTaskStatus {
            task_id: b.task_id,
            status: TaskStatus::Running,
            expected_version: 1,
        }],
    )
    .expect("start the task");
    let running = task::get(&reader, b.task_id).unwrap().expect("task row");
    assert!(!running.status.is_terminal());
    assert_eq!(
        running.completed_at, None,
        "an unfinished task has no finish time"
    );

    commit(
        &h,
        b.session_id,
        "work cancelled",
        vec![StateMutation::SetTaskStatus {
            task_id: b.task_id,
            status: TaskStatus::Cancelled,
            expected_version: running.version,
        }],
    )
    .expect("cancel the task");
    let cancelled = task::get(&reader, b.task_id).unwrap().expect("task row");
    assert!(
        cancelled.status.is_terminal(),
        "cancelled is finished, not merely stopped"
    );
    let finished_at = cancelled
        .completed_at
        .expect("a finished task has a finish time");
    assert!(
        finished_at > running.updated_at,
        "the finish time is after the task was running"
    );
    assert_eq!(
        finished_at, cancelled.updated_at,
        "the recorded finish is the moment the transition committed"
    );
    assert_eq!(cancelled.version, running.version + 1);
}

#[test]
fn a_tasks_children_are_the_work_delegated_directly_from_it() {
    // Domain model: the task tree is independent of the transcript, so
    // delegated work is found by walking this relation rather than by
    // re-reading what was said about it.
    let h = Harness::new();
    let b = h.bootstrap();

    let mut first_child = plain_task(&h, b.session_id, "read the spec");
    first_child.parent_task_id = Some(b.task_id);
    let mut second_child = plain_task(&h, b.session_id, "write the test");
    second_child.parent_task_id = Some(b.task_id);
    let unrelated = plain_task(&h, b.session_id, "a sibling of the root, not a child");

    // Recorded newest-first so the ordering cannot come from insertion order.
    insert_task(&h, &second_child).expect("insert task");
    insert_task(&h, &first_child).expect("insert task");
    insert_task(&h, &unrelated).expect("insert task");

    let mut grandchild = plain_task(&h, b.session_id, "read one section of the spec");
    grandchild.parent_task_id = Some(first_child.id);
    insert_task(&h, &grandchild).expect("insert task");

    let reader = h.db.reader().unwrap();
    assert_eq!(
        task::list_children(&reader, b.task_id)
            .unwrap()
            .iter()
            .map(|t| t.id)
            .collect::<Vec<_>>(),
        vec![first_child.id, second_child.id],
        "direct children only, oldest first"
    );
    assert_eq!(
        task::list_children(&reader, first_child.id)
            .unwrap()
            .iter()
            .map(|t| t.id)
            .collect::<Vec<_>>(),
        vec![grandchild.id],
        "the relation is one level deep, not the whole subtree"
    );
    assert!(
        task::list_children(&reader, unrelated.id)
            .unwrap()
            .is_empty(),
        "a task that delegated nothing has no children"
    );

    // The whole session still sees every task, children included.
    assert_eq!(
        task::list_for_session(&reader, b.session_id).unwrap().len(),
        5
    );
}

#[test]
fn a_task_cannot_be_orphaned_from_its_session() {
    // `tasks.session_id` is a foreign key: the coordination truth is always
    // reachable from the session that owns it, and a task pointing at a
    // session that was never recorded must not land at all. Which error the
    // store reports is asserted separately, by
    // `a_missing_session_is_not_reported_as_a_duplicate_task`.
    let h = Harness::new();
    h.bootstrap();
    let store = SqliteEventStore::from_writer(&h.writer);
    let head_before = store.head().unwrap();

    let never_recorded: SessionId = h.world.next_id();
    let orphan = plain_task(&h, never_recorded, "work for a session that does not exist");
    insert_task(&h, &orphan).expect_err("the foreign key must reject an orphaned task");

    let reader = h.db.reader().unwrap();
    assert!(
        task::get(&reader, orphan.id).unwrap().is_none(),
        "the row must not land"
    );
    assert_eq!(
        store.head().unwrap(),
        head_before,
        "and its event rolled back with it"
    );
}

#[test]
fn a_missing_session_is_not_reported_as_a_duplicate_task() {
    // A task whose session does not exist is a missing reference. A caller that
    // saw `AlreadyExists` and responded by reusing the existing row would look
    // for a row that is not there.
    let h = Harness::new();
    h.bootstrap();
    let never_recorded: SessionId = h.world.next_id();
    let orphan = plain_task(&h, never_recorded, "work for a session that does not exist");

    let err = insert_task(&h, &orphan).unwrap_err();
    assert!(
        matches!(err, StoreError::MissingReference { entity: "task", .. }),
        "a missing session is a missing reference, not a duplicate task: got {err}"
    );
}
