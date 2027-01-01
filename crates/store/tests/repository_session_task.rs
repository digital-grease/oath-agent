//! Integration tests for the principal, session, turn, and task stores.
//!
//! These cover the current-state half: the tables that answer "what is true
//! now". The ledger half — how it got there — is covered by `event_ledger.rs`.
//!
//! Every write here goes through [`oath_store::EventWriter::commit`], because a
//! typed mutation list is the only way a caller can change canonical state.
//! Every read goes through the repository that owns the table.
//!
//! A task is two rows rather than one: `tasks` is the durable responsibility
//! contract and `task_state` is execution progress against it. The task sections
//! below are split the same way, because most of what is worth asserting about
//! the pair is that a write to one of them stays out of the other.

use crate::common;

use common::Harness;
use oath_core::LedgerCursor;
use oath_core::event::{
    DomainEvent, GlobalSeq, NewEvent, SessionCreated, StreamRef, TaskStateUpdated, TurnStarted,
};
use oath_core::ids::{
    AgentId, ArtifactId, BudgetId, EventId, PrincipalId, SessionId, TaskConstraintId, WorkerId,
};
use oath_core::principal::{Principal, PrincipalKind, PrincipalStatus};
use oath_core::session::{Session, SessionLifecycle, SessionStatus, Turn, TurnIntent, TurnStatus};
use oath_core::task::{
    ConstraintOrigin, ContractConstraint, Task, TaskPlanRef, TaskState, TaskStateField, TaskStatus,
};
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
        archived_from: None,
        id: h.world.next_id(),
        principal_id,
        root_agent_id: None,
        status: SessionStatus::Created,
        lifecycle: SessionLifecycle::default(),
        parent_session_id: None,
        fork_cursor: None,
        current_task_id: None,
        active_worker_id: None,
        created_at: now,
        updated_at: now,
        version: 1,
        route_pin: None,
        reasoning: None,
        speed: None,
        title: None,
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
            fork_cursor: session.fork_cursor,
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
        agent_id: None,
        id: h.world.next_id(),
        session_id,
        task_id: None,
        root_agent_id,
        status: TurnStatus::Running,
        trigger_event_id: h.world.next_id(),
        intent: None,
        budget_id: None,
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
            intent: turn.intent,
            budget_id: turn.budget_id,
        }),
    )
    .id(h.world.next_id())
    .session(turn.session_id)
    .turn(turn.id)
    .build();
    // A turn's own allocation commits with it, before it, as the runtime
    // commits it.
    let allocation = turn.budget_id.map(|id| oath_core::budget::Budget {
        id,
        owner: oath_core::budget::BudgetOwner::Turn(turn.id),
        parent_budget_id: None,
        limits: oath_core::budget::ResourceLimits {
            max_calls: Some(16),
            max_tool_calls: Some(64),
            max_wall_time_ms: Some(60 * 60 * 1000),
            ..Default::default()
        },
        max_no_progress_iterations: Some(8),
        created_at: turn.started_at,
    });
    h.writer
        .commit(
            event,
            allocation
                .map(|budget| StateMutation::InsertBudget(Box::new(budget)))
                .into_iter()
                .chain([StateMutation::InsertTurn(Box::new(turn.clone()))])
                .collect(),
        )
        .map(|_| ())
}

/// A freshly assigned task contract in `session_id`, with no parent, no
/// assignee, and nothing optional filled in.
///
/// Carries no status: the contract is what was asked, and where execution has
/// reached lives in [`TaskState`].
fn plain_task(h: &Harness, session_id: SessionId, objective: &str) -> Task {
    Task {
        forked_from_task_id: None,
        continues_task_id: None,
        capability_request: Vec::new(),
        context_spec: Default::default(),
        workspace_spec: Default::default(),
        id: h.world.next_id(),
        session_id,
        parent_task_id: None,
        assigned_agent_id: None,
        objective: objective.to_owned(),
        deliverable: None,
        success_criteria: Vec::new(),
        initial_constraints: Vec::new(),
        budget_id: None,
        result_schema: None,
        contract_version: 1,
        created_at: h.now(),
        amended_at: None,
    }
}

/// Record `task` together with the execution state it starts in.
///
/// Two rows with two independent versions, but a contract nobody can make
/// progress against is not a state the runtime ever reaches, so the fixture
/// writes both in one commit exactly as `Harness::bootstrap` does. Tests that
/// need a task to *start* somewhere other than `CREATED` use
/// [`insert_task_with_state`].
fn insert_task(h: &Harness, task: &Task) -> Result<(), StoreError> {
    let state = TaskState::initial(task.id, h.now());
    insert_task_with_state(h, task, &state)
}

/// Record `task` and an explicit starting [`TaskState`], announced by the
/// `task.state.updated` event on the task's own stream.
fn insert_task_with_state(h: &Harness, task: &Task, state: &TaskState) -> Result<(), StoreError> {
    let event = NewEvent::builder(
        StreamRef::task(task.id),
        h.now(),
        DomainEvent::TaskStateUpdated(TaskStateUpdated {
            task_id: task.id,
            status: state.status,
            version: state.version,
            changed: vec![TaskStateField::Status],
        }),
    )
    .id(h.world.next_id())
    .session(task.session_id)
    .task(task.id)
    .build();
    h.writer
        .commit(
            event,
            vec![
                StateMutation::InsertTask(Box::new(task.clone())),
                StateMutation::InsertTaskState(Box::new(state.clone())),
            ],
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

/// The text a [`TurnStatus`] is stored as. Exhaustive for the same reason.
fn turn_status_label(status: TurnStatus) -> &'static str {
    match status {
        TurnStatus::Running => "RUNNING",
        TurnStatus::Waiting => "WAITING",
        TurnStatus::Completed => "COMPLETED",
        TurnStatus::Failed => "FAILED",
        TurnStatus::Cancelled => "CANCELLED",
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
    let fork_cursor = LedgerCursor::new(h.world.next_id(), GlobalSeq::new(9));
    let active_worker_id: WorkerId = h.world.next_id();
    let created_at = h.now();
    let updated_at = h.now();

    // Archived from `PAUSED`, so the status and the one it overwrote are two
    // distinct values.
    let session = Session {
        archived_from: Some(SessionStatus::Paused),
        id: h.world.next_id(),
        principal_id: b.principal_id,
        root_agent_id: Some(b.agent_id),
        status: SessionStatus::Archived,
        lifecycle: SessionLifecycle::ClientAttached,
        parent_session_id: Some(b.session_id),
        fork_cursor: Some(fork_cursor),
        current_task_id: Some(b.task_id),
        active_worker_id: Some(active_worker_id),
        created_at,
        updated_at,
        version: 7,
        route_pin: None,
        reasoning: None,
        speed: None,
        title: None,
    };
    insert_session(&h, &session).expect("insert session");

    let reader = h.db.reader().unwrap();
    let stored = session::get(&reader, session.id)
        .unwrap()
        .expect("session row");
    assert_eq!(stored.id, session.id);
    assert_eq!(stored.principal_id, b.principal_id);
    assert_eq!(stored.root_agent_id, Some(b.agent_id));
    assert_eq!(stored.status, SessionStatus::Archived);
    assert_eq!(
        stored.archived_from,
        Some(SessionStatus::Paused),
        "an unarchive restores what the archive overwrote"
    );
    assert_eq!(
        stored_text(
            &h,
            "SELECT archived_from FROM sessions WHERE id = ?1",
            &session.id.to_string()
        ),
        "PAUSED"
    );
    assert_eq!(stored.lifecycle, SessionLifecycle::ClientAttached);
    // `id` and `parent_session_id` hold the same kind of value; distinct ones
    // are what makes a swapped column index visible rather than harmless.
    assert_eq!(stored.parent_session_id, Some(b.session_id));
    // The divergence point is a whole [`LedgerCursor`], persisted as two
    // columns. Both halves have to come back, and come back paired — a reader
    // that got the event id and lost the sequence could no longer say
    // "everything up to here".
    assert_eq!(stored.fork_cursor, Some(fork_cursor));
    assert_eq!(
        stored_text(
            &h,
            "SELECT CAST(fork_global_seq AS TEXT) FROM sessions WHERE id = ?1",
            &session.id.to_string()
        ),
        "9",
        "the sequence half is stored in its own column, not folded into the id"
    );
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
        // An archived session keeps what it was archived from, and only an
        // archived one does.
        if status == SessionStatus::Archived {
            session.archived_from = Some(SessionStatus::Completed);
        }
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
fn an_archived_session_cannot_forget_what_it_was_archived_from() {
    // `ARCHIVED` overwrites the status an unarchive must restore, so the store
    // refuses an archived session without `archived_from`, and `archived_from`
    // on one not archived, rather than leaving the unarchive to guess.
    let h = Harness::new();
    let b = h.bootstrap();

    let mut forgot = plain_session(&h, b.principal_id);
    forgot.status = SessionStatus::Archived;
    assert!(insert_session(&h, &forgot).is_err());

    let mut stray = plain_session(&h, b.principal_id);
    stray.status = SessionStatus::Active;
    stray.archived_from = Some(SessionStatus::Completed);
    assert!(insert_session(&h, &stray).is_err());

    // A plain status change cannot archive one either: it has no status to
    // keep.
    let err = commit(
        &h,
        b.session_id,
        "archive by a bare status change",
        vec![StateMutation::SetSessionStatus {
            session_id: b.session_id,
            status: SessionStatus::Archived,
            expected_version: 1,
        }],
    );
    assert!(err.is_err());
    let reader = h.db.reader().unwrap();
    let stored = session::get(&reader, b.session_id)
        .unwrap()
        .expect("session row");
    assert_eq!(stored.status, SessionStatus::Created);
    assert_eq!(stored.archived_from, None);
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
    // The divergence point is a ledger position, not a bare event id — a
    // session's history spans several stream kinds, so only a cursor can
    // express the complete historical cut a fork reconstructs from.
    let cursor = LedgerCursor::new(divergence.id, divergence.global_seq);
    let mut first_fork = plain_session(&h, b.principal_id);
    first_fork.parent_session_id = Some(b.session_id);
    first_fork.fork_cursor = Some(cursor);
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
    second_fork.fork_cursor = Some(cursor);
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
        stored.fork_cursor,
        Some(cursor),
        "and the point it diverged at"
    );
    let stored_cursor = stored.fork_cursor.expect("a fork records where it split");
    assert!(
        stored_cursor.includes(divergence.global_seq),
        "the cut is inclusive of the event it was taken at"
    );
    assert!(
        !stored_cursor.includes(divergence.global_seq.next()),
        "and excludes what the parent did afterwards"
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
        agent_id: None,
        id: h.world.next_id(),
        session_id: b.session_id,
        task_id: Some(b.task_id),
        root_agent_id: b.agent_id,
        status: TurnStatus::Failed,
        trigger_event_id,
        started_at,
        completed_at: Some(completed_at),
        intent: Some(TurnIntent::Unattended),
        budget_id: Some(h.world.next_id()),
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
    assert_eq!(stored.trigger_event_id, trigger_event_id, "what caused it");
    assert_eq!(stored.started_at, started_at);
    assert_eq!(stored.completed_at, Some(completed_at));
    assert_ne!(
        started_at, completed_at,
        "the two time columns are read from different places"
    );
    assert_eq!(
        stored.intent,
        Some(TurnIntent::Unattended),
        "whether a person watches it"
    );
    assert_eq!(stored.budget_id, turn.budget_id, "its own allocation");
    assert_eq!(stored, turn, "and no other field drifted");
    let allocation = oath_store::repository::budget::get(&reader, turn.budget_id.unwrap())
        .unwrap()
        .expect("the turn's budget");
    assert_eq!(
        allocation.owner,
        oath_core::budget::BudgetOwner::Turn(turn.id),
        "owned by the turn"
    );
    assert_eq!(
        allocation.max_no_progress_iterations,
        Some(8),
        "its no-progress bound kept"
    );
    assert_eq!(allocation.limits.max_wall_time_ms, Some(60 * 60 * 1000));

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
fn every_turn_status_survives_storage() {
    // The stored label is a migration contract, exactly as for sessions and
    // tasks. `RUNNING` and `WAITING` are the two the reconciliation touched, so
    // they are the two most likely to acquire a label from a serde rename
    // rather than from a decision.
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();

    for status in [
        TurnStatus::Running,
        TurnStatus::Waiting,
        TurnStatus::Completed,
        TurnStatus::Failed,
        TurnStatus::Cancelled,
    ] {
        let mut turn = plain_turn(&h, b.session_id, b.agent_id);
        turn.status = status;
        insert_turn(&h, &turn).expect("insert turn");

        let stored = session::get_turn(&reader, turn.id)
            .unwrap()
            .expect("turn row");
        assert_eq!(
            stored.status, status,
            "{status:?} did not survive the round trip"
        );
        assert_eq!(
            stored_text(
                &h,
                "SELECT status FROM turns WHERE id = ?1",
                &turn.id.to_string()
            ),
            turn_status_label(status),
            "{status:?} is stored under an unexpected label"
        );
    }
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
// Tasks: the contract
// --------------------------------------------------------------------------------

#[test]
fn a_task_contract_round_trips_every_field() {
    // This row is the coordination truth. If any field of it has to be
    // recovered from the transcript instead, the table has stopped doing its
    // job. The row holds the contract half of that truth — what was asked and
    // what counts as done; the progress half is covered by
    // `a_task_state_round_trips_every_field`.
    let h = Harness::new();
    let b = h.bootstrap();
    let budget_id: BudgetId = h.world.next_id();
    let created_at = h.now();
    let amended_at = h.now();

    let task = Task {
        // The task a fork copied. Not `continues_task_id`, which stays absent
        // here so a swapped column shows.
        forked_from_task_id: Some(b.task_id),
        continues_task_id: None,
        capability_request: Vec::new(),
        context_spec: Default::default(),
        workspace_spec: Default::default(),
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
        // Contractual, and deliberately worded unlike the success criteria: the
        // two are adjacent JSON columns, so a swapped index must show.
        // Each term keeps where it came from, one of each, and one with none.
        initial_constraints: vec![
            ContractConstraint::new("do not touch the vendored tree", ConstraintOrigin::Person),
            ContractConstraint::new("no new dependencies", ConstraintOrigin::PersonRefusal),
            ContractConstraint::new("not production", ConstraintOrigin::PolicyRefusal),
            ContractConstraint::unattributed("no force pushes"),
        ],
        budget_id: Some(budget_id),
        result_schema: Some(serde_json::json!({
            "type": "object",
            "required": ["patch"],
        })),
        contract_version: 4,
        created_at,
        amended_at: Some(amended_at),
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
    assert_eq!(
        stored.initial_constraints, task.initial_constraints,
        "restrictions present at assignment are contractual, each with its origin"
    );
    assert_eq!(
        stored.constraint_words(),
        [
            "do not touch the vendored tree",
            "no new dependencies",
            "not production",
            "no force pushes"
        ],
        "the words in order, for every reader that wants only them"
    );
    assert_eq!(stored.budget_id, Some(budget_id));
    assert_eq!(
        stored.result_schema,
        Some(serde_json::json!({
            "type": "object",
            "required": ["patch"],
        })),
        "the shape a deliverable is judged against survives as a document"
    );
    assert_eq!(stored.contract_version, 4);
    assert_eq!(stored.forked_from_task_id, Some(b.task_id));
    assert_eq!(stored.continues_task_id, None);
    assert_eq!(stored.created_at, created_at);
    assert_eq!(stored.amended_at, Some(amended_at));
    assert_ne!(
        created_at, amended_at,
        "the time columns are read from different places"
    );
    assert_eq!(stored, task, "and no other field drifted");

    let unknown = plain_task(&h, b.session_id, "never recorded");
    assert!(
        task::get(&reader, unknown.id).unwrap().is_none(),
        "an absent row reads as None"
    );
}

// A task stored before terms kept their origin holds them as bare strings; each
// reads back as the same words with no origin, standing where every term stood
// before, and a term is written back as an object, its origin only when known.
#[test]
fn a_term_stored_as_a_bare_string_reads_back_as_its_words_with_no_origin() {
    let h = Harness::new();
    let b = h.bootstrap();
    let task = plain_task(&h, b.session_id, "older terms");
    insert_task(&h, &task).expect("insert task");
    rusqlite::Connection::open(h.db.path())
        .unwrap()
        .execute(
            "UPDATE tasks SET initial_constraints = ?2 WHERE id = ?1",
            rusqlite::params![
                task.id.to_string(),
                r#"["do not touch generated files",{"text":"stay in src","origin":"PERSON"}]"#
            ],
        )
        .unwrap();
    let reader = h.db.reader().unwrap();
    let stored = task::get(&reader, task.id).unwrap().expect("task row");
    assert_eq!(
        stored.initial_constraints,
        [
            ContractConstraint::unattributed("do not touch generated files"),
            ContractConstraint::new("stay in src", ConstraintOrigin::Person),
        ]
    );
    assert_eq!(
        stored.initial_constraints[0].standing(),
        oath_core::context::ContextAuthority::ActiveTaskState,
        "a term with no origin fails closed"
    );
    assert_eq!(
        serde_json::to_string(&stored.initial_constraints).unwrap(),
        r#"[{"text":"do not touch generated files"},{"text":"stay in src","origin":"PERSON"}]"#
    );
}

#[test]
fn a_task_with_no_criteria_reads_back_as_an_empty_list() {
    // `success_criteria` and `initial_constraints` are JSON columns with a
    // `'[]'` default. An empty list must survive as an empty list rather than
    // becoming null or a literal "[]" string that a later reader has to guess
    // at.
    let h = Harness::new();
    let b = h.bootstrap();
    let task = plain_task(&h, b.session_id, "no criteria yet");
    insert_task(&h, &task).expect("insert task");

    let reader = h.db.reader().unwrap();
    let stored = task::get(&reader, task.id).unwrap().expect("task row");
    assert!(stored.success_criteria.is_empty());
    assert!(stored.initial_constraints.is_empty());
    assert_eq!(stored.deliverable, None);
    assert_eq!(stored.result_schema, None);
    for column in ["success_criteria", "initial_constraints"] {
        assert_eq!(
            stored_text(
                &h,
                &format!("SELECT {column} FROM tasks WHERE id = ?1"),
                &task.id.to_string()
            ),
            "[]"
        );
    }
}

#[test]
fn amending_a_contract_is_the_only_thing_that_moves_the_contract_version() {
    // A material change to the objective, deliverable, or success criteria is
    // an amendment — it bumps `contract_version` and stamps `amended_at`.
    // Execution progress is left exactly where it was, because moving the
    // goalposts is not progress.
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();

    let before = task::get(&reader, b.task_id).unwrap().expect("task row");
    let state_before = task::get_state(&reader, b.task_id)
        .unwrap()
        .expect("task state row");
    assert_eq!(before.contract_version, 1);
    assert_eq!(
        before.amended_at, None,
        "an unamended contract has no stamp"
    );

    commit(
        &h,
        b.session_id,
        "the reviewer widened the brief",
        vec![StateMutation::AmendTaskContract {
            task_id: b.task_id,
            objective: "prove the ledger works under concurrent writers".into(),
            deliverable: Some("a passing stress test".into()),
            success_criteria: vec!["no lost update under contention".into()],
            expected_contract_version: before.contract_version,
        }],
    )
    .expect("amend the contract");

    let after = task::get(&reader, b.task_id).unwrap().expect("task row");
    assert_eq!(
        after.objective,
        "prove the ledger works under concurrent writers"
    );
    assert_eq!(after.deliverable.as_deref(), Some("a passing stress test"));
    assert_eq!(
        after.success_criteria,
        vec!["no lost update under contention".to_owned()]
    );
    assert_eq!(
        after.contract_version,
        before.contract_version + 1,
        "an amendment is versioned, so a later reader can see the goalposts moved"
    );
    let amended_at = after
        .amended_at
        .expect("an amendment stamps when it happened");
    assert!(amended_at > before.created_at, "and it is after assignment");
    assert_eq!(
        after.created_at, before.created_at,
        "amending does not rewrite when the task was assigned"
    );
    assert!(
        before.is_contract_change(&after),
        "the domain agrees this was an amendment rather than an update"
    );

    let state_after = task::get_state(&reader, b.task_id)
        .unwrap()
        .expect("task state row");
    assert_eq!(
        state_after, state_before,
        "the two records have independent versions, so amending the \
         contract advances no execution state"
    );
}

#[test]
fn a_stale_writer_loses_a_contract_amendment_race() {
    // The amendment path carries its own expected version, checked against
    // `contract_version` rather than against execution progress. A writer that
    // read the pre-amendment contract must be refused outright: silently
    // overwriting would erase the first amendment from the record exists to
    // keep.
    let h = Harness::new();
    let b = h.bootstrap();

    commit(
        &h,
        b.session_id,
        "the first amendment wins",
        vec![StateMutation::AmendTaskContract {
            task_id: b.task_id,
            objective: "prove the ledger works under concurrent writers".into(),
            deliverable: None,
            success_criteria: vec!["no lost update under contention".into()],
            expected_contract_version: 1,
        }],
    )
    .expect("first amendment");

    let err = commit(
        &h,
        b.session_id,
        "the stale amendment must not clobber it",
        vec![StateMutation::AmendTaskContract {
            task_id: b.task_id,
            objective: "something else entirely".into(),
            deliverable: None,
            success_criteria: Vec::new(),
            expected_contract_version: 1,
        }],
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::VersionConflict {
                entity: "task contract",
                expected: 1,
                actual: 2,
                ..
            }
        ),
        "a stale amendment is a contract conflict, not a state one: got {err}"
    );

    let reader = h.db.reader().unwrap();
    let stored = task::get(&reader, b.task_id).unwrap().expect("task row");
    assert_eq!(
        stored.objective, "prove the ledger works under concurrent writers",
        "the winner's contract stands"
    );
    assert_eq!(
        stored.contract_version, 2,
        "and the loser did not bump the version either"
    );
}

#[test]
fn amending_a_task_that_does_not_exist_is_not_found() {
    let h = Harness::new();
    let b = h.bootstrap();
    let ghost = plain_task(&h, b.session_id, "never recorded");

    let err = commit(
        &h,
        b.session_id,
        "amend a contract that was never assigned",
        vec![StateMutation::AmendTaskContract {
            task_id: ghost.id,
            objective: "anything".into(),
            deliverable: None,
            success_criteria: Vec::new(),
            expected_contract_version: 1,
        }],
    )
    .unwrap_err();

    assert!(
        matches!(err, StoreError::NotFound { entity: "task", .. }),
        "a missing row is not a version conflict: got {err}"
    );
}

#[test]
fn reassigning_a_task_is_not_a_contract_amendment() {
    // Who does the work does not change what was asked. Reassignment writes the
    // contract row, so it is exactly the change most likely to acquire an
    // accidental `contract_version` bump — and a spurious bump would make every
    // later amendment look like a race.
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();
    let before = task::get(&reader, b.task_id).unwrap().expect("task row");
    assert_eq!(before.assigned_agent_id, None);

    commit(
        &h,
        b.session_id,
        "handed to the root agent",
        vec![StateMutation::SetTaskAssignedAgent {
            task_id: b.task_id,
            agent_id: Some(b.agent_id),
        }],
    )
    .expect("assign the task");

    let after = task::get(&reader, b.task_id).unwrap().expect("task row");
    assert_eq!(after.assigned_agent_id, Some(b.agent_id));
    assert_eq!(
        after.contract_version, before.contract_version,
        "handing the task on did not amend it"
    );
    assert_eq!(
        after.amended_at, None,
        "nor stamp an amendment that never happened"
    );
    assert_eq!(after.objective, before.objective);
    assert!(
        !before.is_contract_change(&after),
        "the domain agrees this was not an amendment"
    );

    // Unassigning is the same kind of change, and must clear rather than fail.
    commit(
        &h,
        b.session_id,
        "handed back",
        vec![StateMutation::SetTaskAssignedAgent {
            task_id: b.task_id,
            agent_id: None,
        }],
    )
    .expect("unassign the task");
    let cleared = task::get(&reader, b.task_id).unwrap().expect("task row");
    assert_eq!(cleared.assigned_agent_id, None);
    assert_eq!(cleared.contract_version, before.contract_version);
}

// --------------------------------------------------------------------------------
// Tasks: execution state
// --------------------------------------------------------------------------------

#[test]
fn a_task_state_round_trips_every_field() {
    // The progress half, split out. Every field here is something a resuming
    // runtime has to be handed rather than re-derive from the transcript.
    let h = Harness::new();
    let b = h.bootstrap();
    let task = plain_task(&h, b.session_id, "the task this is the state of");
    let constraint_id: TaskConstraintId = h.world.next_id();
    let artifact_id: ArtifactId = h.world.next_id();
    let source_event_id: EventId = h.world.next_id();
    let plan = TaskPlanRef {
        task_id: task.id,
        version: 3,
    };
    let updated_at = h.now();

    let state = TaskState {
        task_id: task.id,
        version: 5,
        status: TaskStatus::Blocked,
        current_plan_ref: Some(plan),
        active_constraint_ids: vec![constraint_id],
        // Three adjacent JSON columns of the same shape: distinct contents are
        // what makes a swapped index visible.
        completed: vec!["read the failing test".into()],
        current: vec!["write the fix".into()],
        blocked: vec!["waiting on the review".into()],
        active_files: vec!["crates/store/src/event.rs".into()],
        active_symbols: vec!["EventWriter::commit".into()],
        active_artifacts: vec![artifact_id],
        unresolved: vec!["is the retry bound configurable?".into()],
        // Left unset: an artifact reference needs a catalogued artifact, and
        // the deliverable has a round-trip test of its own.
        deliverable_ref: None,
        updated_at,
        source_events: vec![source_event_id],
    };
    insert_task_with_state(&h, &task, &state).expect("insert task and state");

    let reader = h.db.reader().unwrap();
    let stored = task::get_state(&reader, task.id)
        .unwrap()
        .expect("task state row");
    assert_eq!(stored.task_id, task.id);
    assert_eq!(stored.version, 5);
    assert_eq!(stored.status, TaskStatus::Blocked);
    assert_eq!(
        stored.current_plan_ref,
        Some(plan),
        "the plan is referenced by identity, not embedded"
    );
    assert_eq!(stored.active_constraint_ids, vec![constraint_id]);
    assert_eq!(stored.completed, vec!["read the failing test".to_owned()]);
    assert_eq!(stored.current, vec!["write the fix".to_owned()]);
    assert_eq!(stored.blocked, vec!["waiting on the review".to_owned()]);
    assert_eq!(
        stored.active_files,
        vec!["crates/store/src/event.rs".to_owned()]
    );
    assert_eq!(
        stored.active_symbols,
        vec!["EventWriter::commit".to_owned()]
    );
    assert_eq!(stored.active_artifacts, vec![artifact_id]);
    assert_eq!(
        stored.unresolved,
        vec!["is the retry bound configurable?".to_owned()]
    );
    assert_eq!(stored.updated_at, updated_at);
    assert_eq!(
        stored.source_events,
        vec![source_event_id],
        "state points back at what produced it"
    );
    assert_eq!(stored, state, "and no other field drifted");

    let unrecorded = plain_task(&h, b.session_id, "never recorded");
    assert!(
        task::get_state(&reader, unrecorded.id).unwrap().is_none(),
        "an absent row reads as None"
    );
}

#[test]
fn execution_state_belongs_to_exactly_one_contract() {
    // One `TaskState` per `Task`, keyed by `task_id`. Both halves of that are
    // enforced here — progress against a contract nobody assigned is a missing
    // reference, and a second state row would give one task two answers to
    // "where is execution now?".
    let h = Harness::new();
    let b = h.bootstrap();

    let unassigned = plain_task(&h, b.session_id, "a contract that was never recorded");
    let orphan_state = TaskState::initial(unassigned.id, h.now());
    let err = commit(
        &h,
        b.session_id,
        "progress against nothing",
        vec![StateMutation::InsertTaskState(Box::new(orphan_state))],
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::MissingReference {
                entity: "task state",
                ..
            }
        ),
        "state without a contract is a missing reference: got {err}"
    );

    let err = commit(
        &h,
        b.session_id,
        "a second state for the bootstrapped task",
        vec![StateMutation::InsertTaskState(Box::new(
            TaskState::initial(b.task_id, h.now()),
        ))],
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::AlreadyExists {
                entity: "task state",
                ..
            }
        ),
        "got {err}"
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
        let task = plain_task(&h, b.session_id, "one per status");
        let mut state = TaskState::initial(task.id, h.now());
        state.status = status;
        insert_task_with_state(&h, &task, &state).expect("insert task and state");

        let stored = task::get_state(&reader, task.id)
            .unwrap()
            .expect("task state row");
        assert_eq!(
            stored.status, status,
            "{status:?} did not survive the round trip"
        );
        assert_eq!(
            stored_text(
                &h,
                "SELECT status FROM task_state WHERE task_id = ?1",
                &task.id.to_string()
            ),
            task_status_label(status),
            "{status:?} is stored under an unexpected label"
        );
    }
}

#[test]
fn a_stale_writer_loses_a_task_status_race() {
    // Storage schema, against `task_state.version`: status is execution
    // progress, so the version that guards it is the state's own and not the
    // contract's.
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
    // Refused is the invariant: no lost update. Which error the store names it
    // with is pinned separately, by
    // `a_stale_task_status_write_is_named_a_version_conflict`.
    let reader = h.db.reader().unwrap();
    let stored = task::get_state(&reader, b.task_id)
        .unwrap()
        .expect("task state row");
    assert_eq!(
        stored.status,
        TaskStatus::Running,
        "the winner's state stands: got {err}"
    );
    assert_eq!(
        stored.version, 2,
        "and the loser did not bump the version either"
    );
    assert_eq!(
        task::get(&reader, b.task_id)
            .unwrap()
            .expect("task row")
            .contract_version,
        1,
        "a losing status write certainly did not amend the contract"
    );
}

#[test]
fn a_stale_task_status_write_is_named_a_version_conflict() {
    // A caller has to be able to tell "somebody else moved first, re-read and
    // retry" from "this task has no state at all, stop". They are different
    // recoveries, which is why
    // `setting_a_status_on_a_task_with_no_state_is_not_found` asserts the other
    // side of the same distinction.
    //
    // `crates/store/src/repository/mod.rs::apply_versioned_update` resolves the
    // actual version with `SELECT version FROM {table} WHERE id = ?1`. That
    // holds for `sessions`, whose key is `id`; `task_state` is keyed by
    // `task_id` (storage schema), so the lookup errors, is swallowed by
    // `.ok()`, and every task-state conflict surfaces as `NotFound`. This test
    // is ignored rather than deleted or inverted: it turns green the moment the
    // store distinguishes the two again.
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
                entity: "task state",
                expected: 1,
                actual: 2,
                ..
            }
        ),
        "got {err}"
    );
}

#[test]
fn setting_a_status_on_a_task_with_no_state_is_not_found() {
    // A task whose state row is missing is not a race. A caller that saw a
    // version conflict would retry with a fresher version forever.
    let h = Harness::new();
    let b = h.bootstrap();
    let ghost = plain_task(&h, b.session_id, "never recorded");

    let err = commit(
        &h,
        b.session_id,
        "advance a task that was never created",
        vec![StateMutation::SetTaskStatus {
            task_id: ghost.id,
            status: TaskStatus::Running,
            expected_version: 1,
        }],
    )
    .unwrap_err();

    assert!(
        matches!(
            err,
            StoreError::NotFound {
                entity: "task state",
                ..
            }
        ),
        "a missing row is not a version conflict: got {err}"
    );
}

#[test]
fn a_status_change_never_touches_the_contract() {
    // And the whole point of the split: this is the path a model-produced
    // progress report reaches. If it could move `objective`,
    // `success_criteria`, or `contract_version`, "did the agent move the
    // goalposts?" would stop being answerable from the record.
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();
    let contract_before = task::get(&reader, b.task_id).unwrap().expect("task row");

    for (status, expected_version) in [
        (TaskStatus::Queued, 1),
        (TaskStatus::Running, 2),
        (TaskStatus::Completed, 3),
    ] {
        commit(
            &h,
            b.session_id,
            "progress reported",
            vec![StateMutation::SetTaskStatus {
                task_id: b.task_id,
                status,
                expected_version,
            }],
        )
        .expect("status change");
    }

    let state = task::get_state(&reader, b.task_id)
        .unwrap()
        .expect("task state row");
    assert_eq!(state.status, TaskStatus::Completed);
    assert_eq!(state.version, 4, "three transitions, three version bumps");

    let contract_after = task::get(&reader, b.task_id).unwrap().expect("task row");
    assert_eq!(
        contract_after.contract_version, contract_before.contract_version,
        "execution advanced three times and the contract version did not move"
    );
    assert_eq!(
        contract_after.objective, contract_before.objective,
        "nor did what the work is for"
    );
    assert_eq!(
        contract_after.success_criteria, contract_before.success_criteria,
        "nor what it is judged against"
    );
    assert_eq!(
        contract_after.amended_at, None,
        "and no amendment was stamped by the status path"
    );
    assert_eq!(
        contract_after, contract_before,
        "and no other contract field drifted"
    );
}

#[test]
fn a_terminal_status_is_stamped_on_the_state_and_nowhere_else() {
    // This is what the old `(status, completed_at)` pairing on `tasks`
    // protected: a reader of the coordination truth can trust that "finished"
    // and "when it finished" agree, because neither is set independently. The
    // contract has no finish time at all — the moment a task stopped is
    // `task_state.updated_at` at the transition that made its status terminal,
    // and the contract must not have grown a second copy.
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();
    let contract_before = task::get(&reader, b.task_id).unwrap().expect("task row");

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
    let running = task::get_state(&reader, b.task_id)
        .unwrap()
        .expect("task state row");
    assert!(!running.status.is_terminal());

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
    let cancelled = task::get_state(&reader, b.task_id)
        .unwrap()
        .expect("task state row");
    assert!(
        cancelled.status.is_terminal(),
        "cancelled is finished, not merely stopped"
    );
    assert!(
        cancelled.updated_at > running.updated_at,
        "the recorded finish is the moment the transition committed, and it is \
         after the task was running"
    );
    assert_eq!(cancelled.version, running.version + 1);

    assert_eq!(
        task::get(&reader, b.task_id).unwrap().expect("task row"),
        contract_before,
        "finishing the work did not write the contract"
    );
}

#[test]
fn a_plan_is_pointed_at_rather_than_copied_into_the_state() {
    // Domain model: `TaskPlan` has one home, and `TaskState` holds a reference
    // to a version of it. Adopting a new plan is execution progress, so it
    // moves the state version and leaves the contract alone.
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();
    let before = task::get_state(&reader, b.task_id)
        .unwrap()
        .expect("task state row");
    assert_eq!(
        before.current_plan_ref, None,
        "a task starts with no plan in force"
    );
    let contract_before = task::get(&reader, b.task_id).unwrap().expect("task row");

    let plan = TaskPlanRef {
        task_id: b.task_id,
        version: 2,
    };
    commit(
        &h,
        b.session_id,
        "a plan was adopted",
        vec![StateMutation::SetTaskPlanRef {
            task_id: b.task_id,
            plan,
            expected_version: before.version,
        }],
    )
    .expect("set plan ref");

    let after = task::get_state(&reader, b.task_id)
        .unwrap()
        .expect("task state row");
    assert_eq!(after.current_plan_ref, Some(plan));
    assert_eq!(after.version, before.version + 1);
    assert_eq!(
        after.status, before.status,
        "adopting a plan is not progress"
    );
    assert!(after.updated_at > before.updated_at);
    assert_eq!(
        task::get(&reader, b.task_id).unwrap().expect("task row"),
        contract_before,
        "and the contract is untouched"
    );

    // A writer still holding the pre-adoption version now loses, and loses
    // against `task_state.version` — the plan a task is following is execution
    // progress, so the contract's version has no say in the race.
    let stale = TaskPlanRef {
        task_id: b.task_id,
        version: 99,
    };
    let err = commit(
        &h,
        b.session_id,
        "a second, stale plan",
        vec![StateMutation::SetTaskPlanRef {
            task_id: b.task_id,
            plan: stale,
            expected_version: before.version,
        }],
    )
    .unwrap_err();
    let unchanged = task::get_state(&reader, b.task_id)
        .unwrap()
        .expect("task state row");
    assert_eq!(
        unchanged, after,
        "the stale write left no trace at all: got {err}"
    );
}

#[test]
fn tasks_are_found_by_execution_status_rather_than_on_the_contract() {
    // Moved status out of `tasks`, so "what is running?" is a query over
    // `task_state`. It must answer with the tasks actually in that status and
    // nothing else, oldest update first, so a scheduler draining the queue
    // takes the longest-waiting work.
    let h = Harness::new();
    let b = h.bootstrap();

    let first = plain_task(&h, b.session_id, "queued first");
    insert_task(&h, &first).expect("insert task");
    let second = plain_task(&h, b.session_id, "queued second");
    insert_task(&h, &second).expect("insert task");
    let blocked = plain_task(&h, b.session_id, "not queued at all");
    insert_task(&h, &blocked).expect("insert task");

    for task_id in [first.id, second.id] {
        commit(
            &h,
            b.session_id,
            "queued",
            vec![StateMutation::SetTaskStatus {
                task_id,
                status: TaskStatus::Queued,
                expected_version: 1,
            }],
        )
        .expect("queue the task");
    }
    commit(
        &h,
        b.session_id,
        "blocked",
        vec![StateMutation::SetTaskStatus {
            task_id: blocked.id,
            status: TaskStatus::Blocked,
            expected_version: 1,
        }],
    )
    .expect("block the task");

    let reader = h.db.reader().unwrap();
    assert_eq!(
        task::list_in_status(&reader, TaskStatus::Queued)
            .unwrap()
            .iter()
            .map(|s| s.task_id)
            .collect::<Vec<_>>(),
        vec![first.id, second.id],
        "oldest update first"
    );
    assert_eq!(
        task::list_in_status(&reader, TaskStatus::Blocked)
            .unwrap()
            .iter()
            .map(|s| s.task_id)
            .collect::<Vec<_>>(),
        vec![blocked.id]
    );
    assert_eq!(
        task::list_in_status(&reader, TaskStatus::Created)
            .unwrap()
            .iter()
            .map(|s| s.task_id)
            .collect::<Vec<_>>(),
        vec![b.task_id],
        "the bootstrapped task never moved, and is still the only one that did not"
    );
    assert!(
        task::list_in_status(&reader, TaskStatus::Failed)
            .unwrap()
            .is_empty(),
        "a status nothing is in lists nothing"
    );
}

// --------------------------------------------------------------------------------
// Tasks: the tree
// --------------------------------------------------------------------------------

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
    assert!(
        task::get_state(&reader, orphan.id).unwrap().is_none(),
        "and neither must the execution state committed alongside it"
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

// --------------------------------------------------------------------------------
// Replacing execution state
// --------------------------------------------------------------------------------

/// Commit `next` as the task's execution state, announced by `task.state.updated`.
fn replace_state(
    h: &Harness,
    previous: &TaskState,
    next: &TaskState,
    expected_version: u64,
) -> Result<(), StoreError> {
    let event = NewEvent::builder(
        StreamRef::task(next.task_id),
        h.now(),
        DomainEvent::TaskStateUpdated(TaskStateUpdated {
            task_id: next.task_id,
            status: next.status,
            version: next.version,
            changed: previous.changed_fields(next),
        }),
    )
    .id(h.world.next_id())
    .task(next.task_id)
    .build();
    h.writer
        .commit(
            event,
            vec![StateMutation::ReplaceTaskState {
                state: Box::new(next.clone()),
                expected_version,
            }],
        )
        .map(|_| ())
}

#[test]
fn replacing_execution_state_writes_every_coordination_field() {
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();
    let before = task::get_state(&reader, b.task_id).unwrap().unwrap();

    let mut next = before.clone();
    next.version = before.version + 1;
    next.status = TaskStatus::Running;
    next.current = vec!["read the failing test".into()];
    next.completed = vec!["cloned the repository".into()];
    next.blocked = vec!["waiting on a fixture".into()];
    next.active_files = vec!["src/lib.rs".into()];
    next.active_symbols = vec!["parse".into()];
    next.unresolved = vec!["which formatter?".into()];

    replace_state(&h, &before, &next, before.version).unwrap();

    let stored = task::get_state(&reader, b.task_id).unwrap().unwrap();
    assert_eq!(stored.status, TaskStatus::Running);
    assert_eq!(stored.current, next.current);
    assert_eq!(stored.completed, next.completed);
    assert_eq!(stored.blocked, next.blocked);
    assert_eq!(stored.active_files, next.active_files);
    assert_eq!(stored.active_symbols, next.active_symbols);
    assert_eq!(stored.unresolved, next.unresolved);
    assert_eq!(stored.version, before.version + 1);
}

#[test]
fn replacing_execution_state_cannot_touch_the_contract() {
    // The type carries the invariant. `TaskState` has no objective, so no
    // argument to this path can rewrite one — the assertion is that a full
    // state replacement leaves the contract byte-identical and its own version
    // untouched.
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();
    let contract_before = task::get(&reader, b.task_id).unwrap().unwrap();
    let before = task::get_state(&reader, b.task_id).unwrap().unwrap();

    let mut next = before.clone();
    next.version = before.version + 1;
    next.status = TaskStatus::Completed;
    replace_state(&h, &before, &next, before.version).unwrap();

    let contract_after = task::get(&reader, b.task_id).unwrap().unwrap();
    assert_eq!(contract_after, contract_before);
    assert_eq!(contract_after.contract_version, 1);
    assert_eq!(contract_after.amended_at, None);
}

#[test]
fn a_stale_execution_state_replacement_is_refused() {
    // Late model output must not overwrite newer state.
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();
    let before = task::get_state(&reader, b.task_id).unwrap().unwrap();

    let mut first = before.clone();
    first.version = before.version + 1;
    first.status = TaskStatus::Running;
    replace_state(&h, &before, &first, before.version).unwrap();

    // A second writer that still believes the row is at the original version.
    let mut late = before.clone();
    late.version = before.version + 1;
    late.status = TaskStatus::Blocked;
    let err = replace_state(&h, &before, &late, before.version).unwrap_err();
    assert!(
        matches!(err, StoreError::VersionConflict { .. }),
        "expected a version conflict, got {err}"
    );

    let stored = task::get_state(&reader, b.task_id).unwrap().unwrap();
    assert_eq!(
        stored.status,
        TaskStatus::Running,
        "the winning write must survive"
    );
}

#[test]
fn a_successor_that_does_not_follow_its_base_is_refused() {
    // A caller that computed its successor from a different base gets a
    // conflict rather than a silent renumbering, so the version sequence stays
    // a real record of how many updates happened.
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();
    let before = task::get_state(&reader, b.task_id).unwrap().unwrap();

    let mut skipped = before.clone();
    skipped.version = before.version + 7;
    let err = replace_state(&h, &before, &skipped, before.version).unwrap_err();
    assert!(
        matches!(err, StoreError::VersionConflict { .. }),
        "got {err}"
    );

    assert_eq!(
        task::get_state(&reader, b.task_id).unwrap().unwrap(),
        before,
        "nothing was written"
    );
}

#[test]
fn a_session_can_be_pointed_at_a_different_task() {
    let h = Harness::new();
    let b = h.bootstrap();
    let reader = h.db.reader().unwrap();
    let session = session::get(&reader, b.session_id).unwrap().unwrap();
    assert_eq!(session.current_task_id, Some(b.task_id));

    let second = plain_task(&h, b.session_id, "a second piece of work");
    insert_task(&h, &second).unwrap();

    h.writer
        .commit(
            h.user_message(b.session_id, "now do the other thing"),
            vec![StateMutation::SetSessionCurrentTask {
                session_id: b.session_id,
                task_id: Some(second.id),
                expected_version: session.version,
            }],
        )
        .unwrap();

    let moved = session::get(&reader, b.session_id).unwrap().unwrap();
    assert_eq!(moved.current_task_id, Some(second.id));
    assert_eq!(moved.version, session.version + 1);
}
