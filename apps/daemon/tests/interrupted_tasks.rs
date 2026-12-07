//! A daemon continues a task its predecessor's death interrupted, once it
//! serves: that a killed worker resumes its task, the worker being the host. A
//! process killed at a named point is the fault injection matrix's; here the
//! stopped host's state is written as a turn leaves it.

use crate::common;

use std::sync::Arc;

use common::{ANSWERS, Harness};
use oath_core::event::{DomainEvent, NewEvent, StreamRef, TurnStarted};
use oath_core::ids::TurnId;
use oath_core::session::{LoopOutcome, Turn, TurnStatus};
use oath_core::time::{Clock, SystemClock};
use oath_protocol::command::{Request, Response, SessionCreateParams, SessionPromptParams};
use oath_store::repository::session as session_repo;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

#[tokio::test]
async fn a_daemon_continues_a_task_its_predecessors_death_interrupted() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "keep going".into(),
            workspace: None,
        }))
        .await
        .unwrap()
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    };
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "start the work".into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .unwrap();
    drop(client);
    let database = harness.data_dir().join("state.db");

    // The host stops while its next turn runs.
    let mut interrupted = None;
    let harness = harness
        .restart_after(ANSWERS, || {
            let db = Arc::new(Database::open(DatabaseConfig::new(&database)).unwrap());
            let writer = EventWriter::new(Arc::clone(&db), Arc::new(SystemClock), 16);
            let session = session_repo::get(&db.reader().unwrap(), session_id)
                .unwrap()
                .unwrap();
            let last = oath_store::SqliteEventStore::from_writer(&writer)
                .read(&EventQuery::for_session(session_id))
                .unwrap()
                .pop()
                .unwrap()
                .id;
            let turn_id: TurnId = writer.ids().next();
            let now = SystemClock.now();
            writer
                .commit(
                    NewEvent::builder(
                        StreamRef::turn(turn_id),
                        now,
                        DomainEvent::TurnStarted(TurnStarted {
                            turn_id,
                            trigger_event_id: last,
                            intent: None,
                            budget_id: None,
                        }),
                    )
                    .principal(session.principal_id)
                    .session(session_id)
                    .task(session.current_task_id.unwrap())
                    .agent(session.root_agent_id.unwrap())
                    .build(),
                    vec![StateMutation::InsertTurn(Box::new(Turn {
                        id: turn_id,
                        session_id,
                        task_id: session.current_task_id,
                        root_agent_id: session.root_agent_id.unwrap(),
                        agent_id: session.root_agent_id,
                        status: TurnStatus::Running,
                        started_at: now,
                        completed_at: None,
                        trigger_event_id: last,
                        intent: None,
                        budget_id: None,
                    }))],
                )
                .unwrap();
            interrupted = Some(turn_id);
        })
        .await;
    let interrupted = interrupted.unwrap();

    let db = Arc::new(Database::open(DatabaseConfig::new(&database)).unwrap());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let continued = loop {
        let turns = session_repo::list_turns(&db.reader().unwrap(), session_id).unwrap();
        if let Some(turn) = turns.iter().find(|t| {
            t.started_at
                > turns
                    .iter()
                    .find(|i| i.id == interrupted)
                    .unwrap()
                    .started_at
                && t.status == TurnStatus::Completed
        }) {
            break turn.clone();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the daemon never continued the interrupted task: {turns:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    };

    let writer = EventWriter::new(Arc::clone(&db), Arc::new(SystemClock), 16);
    let events = oath_store::SqliteEventStore::from_writer(&writer)
        .read(&EventQuery::default())
        .unwrap();
    let ended = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::TurnCompleted(done) if done.turn_id == interrupted => Some(done.outcome),
            _ => None,
        })
        .unwrap();
    assert_eq!(ended, LoopOutcome::Interrupted);
    let trigger = events
        .iter()
        .find(|e| e.id == continued.trigger_event_id)
        .unwrap();
    assert_eq!(
        trigger.event_type.as_str(),
        "recovery.completed",
        "the new turn's trigger is the recovery that interrupted its task"
    );
    harness.stop().await;
}

// A daemon that starts two hours after the host that ran a task's turn last
// showed it was alive holds the task for its person instead of continuing it,
// recorded once and exposed: the listing and the snapshot's session name the
// hold and why, and the person's `session.resume` continues it, after which it
// is held no longer.
#[tokio::test]
async fn a_task_held_for_its_person_is_shown_held_and_continued_by_their_resume() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "keep going".into(),
            workspace: None,
        }))
        .await
        .unwrap()
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    };
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "start the work".into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .unwrap();
    drop(client);
    let database = harness.data_dir().join("state.db");

    // A turn an earlier recovery interrupted, whose host last showed it was
    // alive two hours ago.
    let mut interrupted = None;
    let harness = harness
        .restart_after(ANSWERS, || {
            let db = Arc::new(Database::open(DatabaseConfig::new(&database)).unwrap());
            let writer = EventWriter::new(Arc::clone(&db), Arc::new(SystemClock), 16);
            let session = session_repo::get(&db.reader().unwrap(), session_id)
                .unwrap()
                .unwrap();
            let last = oath_store::SqliteEventStore::from_writer(&writer)
                .read(&EventQuery::for_session(session_id))
                .unwrap()
                .pop()
                .unwrap()
                .id;
            let turn_id: TurnId = writer.ids().next();
            let now = SystemClock.now();
            let event = |payload| {
                NewEvent::builder(StreamRef::turn(turn_id), now, payload)
                    .principal(session.principal_id)
                    .session(session_id)
                    .task(session.current_task_id.unwrap())
                    .agent(session.root_agent_id.unwrap())
                    .build()
            };
            writer
                .commit(
                    event(DomainEvent::TurnStarted(TurnStarted {
                        turn_id,
                        trigger_event_id: last,
                        intent: None,
                        budget_id: None,
                    })),
                    vec![StateMutation::InsertTurn(Box::new(Turn {
                        id: turn_id,
                        session_id,
                        task_id: session.current_task_id,
                        root_agent_id: session.root_agent_id.unwrap(),
                        agent_id: session.root_agent_id,
                        status: TurnStatus::Running,
                        started_at: now,
                        completed_at: None,
                        trigger_event_id: last,
                        intent: None,
                        budget_id: None,
                    }))],
                )
                .unwrap();
            let two_hours_ago =
                oath_core::time::Timestamp::from_unix_nanos(now.unix_nanos() - 7_200_000_000_000)
                    .unwrap();
            let mut ended =
                oath_core::event::TurnCompleted::plain(turn_id, LoopOutcome::Interrupted);
            ended.ending = Some(oath_core::session::TurnEnding {
                host_last_alive_at: Some(two_hours_ago),
                ..oath_core::session::TurnEnding::new("its host stopped while it was running")
            });
            writer
                .commit(
                    event(DomainEvent::TurnCompleted(ended)),
                    vec![StateMutation::CompleteTurn {
                        turn_id,
                        status: TurnStatus::Failed,
                    }],
                )
                .unwrap();
            interrupted = Some(turn_id);
        })
        .await;
    let interrupted = interrupted.unwrap();

    let (client, _events) = harness.client().await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let held = loop {
        if let Some(held) = listed(&client, session_id).await.held {
            break held;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the daemon never held the task"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    };
    assert_eq!(
        held.reason,
        oath_protocol::dto::ContinuationHeldReason::DownTooLong
    );
    assert_eq!(held.turn_id, interrupted);
    assert!(
        held.down_seconds.is_some_and(|down| down >= 7_200),
        "{held:?}"
    );
    match client
        .call(Request::SessionAttach(
            oath_protocol::command::SessionAttachParams {
                session_id,
                cursor: None,
            },
        ))
        .await
        .unwrap()
    {
        Response::SessionAttach(attached) => {
            assert_eq!(attached.snapshot.session.held.as_ref(), Some(&held));
        }
        other => panic!("{other:?}"),
    }

    // The person's resume continues it.
    let resumed = client
        .call(Request::SessionResume(
            oath_protocol::command::SessionResumeParams {
                session_id,
                intent: None,
            },
        ))
        .await;
    assert!(
        matches!(resumed, Ok(Response::SessionResume)),
        "{resumed:?}"
    );
    let db = Arc::new(Database::open(DatabaseConfig::new(&database)).unwrap());
    let turns = session_repo::list_turns(&db.reader().unwrap(), session_id).unwrap();
    assert!(
        turns.iter().any(|turn| turn.id != interrupted
            && turn.started_at
                >= turns
                    .iter()
                    .find(|t| t.id == interrupted)
                    .unwrap()
                    .started_at
            && turn.status == TurnStatus::Completed),
        "{turns:?}"
    );
    assert_eq!(
        listed(&client, session_id).await.held,
        None,
        "held no longer"
    );
    harness.stop().await;
}

/// `session_id`'s summary in the daemon's listing.
async fn listed(
    client: &oath_protocol::client::Client,
    session_id: oath_core::ids::SessionId,
) -> oath_protocol::dto::SessionSummary {
    match client
        .call(Request::SessionList(
            oath_protocol::command::SessionListParams::default(),
        ))
        .await
        .unwrap()
    {
        Response::SessionList(listed) => listed
            .sessions
            .into_iter()
            .find(|summary| summary.session_id == session_id)
            .unwrap(),
        other => panic!("{other:?}"),
    }
}

// A daemon reads the record its host lock held before it writes its own, and
// its recovery keeps that record's heartbeat as the dead host's last sign of
// life where it is later than the host's latest event, on `recovery.started`
// and on the turn it interrupts.
#[tokio::test]
async fn a_daemons_recovery_keeps_the_heartbeat_its_lock_held_before_its_own_record() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "keep going".into(),
            workspace: None,
        }))
        .await
        .unwrap()
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    };
    drop(client);
    let data = harness.data_dir();
    let database = data.join("state.db");
    let mut planted = None;
    let mut interrupted = None;
    let harness = harness
        .restart_after(ANSWERS, || {
            let db = Arc::new(Database::open(DatabaseConfig::new(&database)).unwrap());
            let writer = EventWriter::new(Arc::clone(&db), Arc::new(SystemClock), 16);
            let session = session_repo::get(&db.reader().unwrap(), session_id)
                .unwrap()
                .unwrap();
            let last = oath_store::SqliteEventStore::from_writer(&writer)
                .read(&EventQuery::for_session(session_id))
                .unwrap()
                .pop()
                .unwrap()
                .id;
            let turn_id: TurnId = writer.ids().next();
            let now = SystemClock.now();
            writer
                .commit(
                    NewEvent::builder(
                        StreamRef::turn(turn_id),
                        now,
                        DomainEvent::TurnStarted(TurnStarted {
                            turn_id,
                            trigger_event_id: last,
                            intent: None,
                            budget_id: None,
                        }),
                    )
                    .principal(session.principal_id)
                    .session(session_id)
                    .task(session.current_task_id.unwrap())
                    .agent(session.root_agent_id.unwrap())
                    .build(),
                    vec![StateMutation::InsertTurn(Box::new(Turn {
                        id: turn_id,
                        session_id,
                        task_id: session.current_task_id,
                        root_agent_id: session.root_agent_id.unwrap(),
                        agent_id: session.root_agent_id,
                        status: TurnStatus::Running,
                        started_at: now,
                        completed_at: None,
                        trigger_event_id: last,
                        intent: None,
                        budget_id: None,
                    }))],
                )
                .unwrap();
            // The dead host's record, its last beat after its last event.
            let beat =
                oath_core::time::Timestamp::from_unix_nanos(now.unix_nanos() + 600_000_000_000)
                    .unwrap();
            let mut record =
                oath_daemon::HostRecord::of_this_process(oath_daemon::HostRole::Daemon, now)
                    .unwrap();
            record.heartbeat_at = beat;
            std::fs::write(
                data.join(oath_daemon::host_lock::LOCK_FILE),
                serde_json::to_vec(&record).unwrap(),
            )
            .unwrap();
            planted = Some(beat);
            interrupted = Some(turn_id);
        })
        .await;
    let (planted, interrupted) = (planted.unwrap(), interrupted.unwrap());
    let db = Arc::new(Database::open(DatabaseConfig::new(&database)).unwrap());
    let writer = EventWriter::new(Arc::clone(&db), Arc::new(SystemClock), 16);
    let events = oath_store::SqliteEventStore::from_writer(&writer)
        .read(&EventQuery::default())
        .unwrap();
    let ending = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::TurnCompleted(done) if done.turn_id == interrupted => done.ending.clone(),
            _ => None,
        })
        .expect("the turn was interrupted saying why");
    assert_eq!(ending.host_last_alive_at, Some(planted));
    let started = events
        .iter()
        .rev()
        .find_map(|e| match &e.payload {
            DomainEvent::RecoveryStarted(started) => Some(started.previous_host_last_alive_at),
            _ => None,
        })
        .unwrap();
    assert_eq!(started, Some(planted));
    // Recorded on the turn it interrupted, the time is carried no longer,
    // so this daemon's own death is measured from its own heartbeat.
    assert_eq!(
        oath_daemon::HostRecord::read(&data).unwrap().inherited,
        None
    );
    harness.stop().await;
}
