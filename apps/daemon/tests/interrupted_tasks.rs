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
