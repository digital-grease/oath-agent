//! A daemon stopped by its user: `daemon.stop` is answered once the wind-down
//! has begun, with what it ends; each running root turn is interrupted at its
//! next safe boundary, never cancelled, and continued by the next daemon; the
//! host lock is let go, its record's last heartbeat the stop's.

use crate::common;

use std::sync::Arc;

use common::Harness;
use oath_core::event::DomainEvent;
use oath_core::session::{LoopOutcome, TurnStatus};
use oath_core::time::SystemClock;
use oath_protocol::command::{
    DaemonStopParams, Request, Response, SessionCreateParams, SessionPromptParams,
};
use oath_store::repository::session as session_repo;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

/// A `sleep` no other test runs, so the process can be found by its words.
const MARKER: &str = "31.4159";

/// A model script that runs the marked `sleep` and then answers.
fn sleeping() -> String {
    let arguments = serde_json::json!({ "argv": ["sleep", MARKER], "timeout_ms": 120_000 });
    serde_json::json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
          "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                      "arguments": arguments.to_string() }] },
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "slept" }] }
    ]})
    .to_string()
}

/// Whether the marked `sleep` runs anywhere on the machine.
fn marked_sleep_runs() -> bool {
    std::fs::read_dir("/proc").unwrap().flatten().any(|entry| {
        std::fs::read(entry.path().join("cmdline"))
            .is_ok_and(|line| line == format!("sleep\0{MARKER}\0").into_bytes())
    })
}

async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !done() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out until {what}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

fn events(harness_data: &std::path::Path) -> Vec<oath_core::event::EventEnvelope> {
    let db = Arc::new(Database::open(DatabaseConfig::new(harness_data.join("state.db"))).unwrap());
    let writer = EventWriter::new(db, Arc::new(SystemClock), 16);
    oath_store::SqliteEventStore::from_writer(&writer)
        .read(&EventQuery::default())
        .unwrap()
}

// A stop is answered with the daemon's process and nothing interrupted when
// nothing runs, and then the daemon ends serving and lets the host lock go, its
// record's last heartbeat written as it did.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_is_answered_and_then_the_daemon_ends_and_lets_its_lock_go() {
    let harness = Harness::start().await;
    let data = harness.data_dir();
    let record = oath_daemon::HostRecord::read(&data).expect("the lock records its host");
    assert_eq!(record.role, oath_daemon::HostRole::Daemon);
    assert_eq!(record.pid, std::process::id());
    let (client, _events) = harness.client().await;
    let Response::DaemonStop(stopped) = client
        .call(Request::DaemonStop(DaemonStopParams {}))
        .await
        .expect("a stop is answered")
    else {
        panic!("daemon.stop answers daemon.stop");
    };
    assert_eq!(stopped.pid, std::process::id());
    assert!(stopped.interrupting.is_empty());
    until("the daemon ends serving", || harness.server_finished()).await;
    assert!(!oath_daemon::host_lock::held_elsewhere(&data));
    let last = oath_daemon::HostRecord::read(&data).unwrap();
    assert!(last.heartbeat_at >= record.heartbeat_at);
}

// A stop ends a running root turn at its next safe boundary `INTERRUPTED`,
// never `CANCELLED`, naming the stop's time as its host's last sign of life;
// its process is ended, and the next daemon continues the task.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_interrupts_a_running_turn_and_the_next_daemon_continues_it() {
    let harness = Harness::start_with(&sleeping()).await;
    let data = harness.data_dir();
    let (client, _events) = harness.client().await;
    let Response::SessionCreate(created) = client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "sleep on it".into(),
            workspace: None,
        }))
        .await
        .unwrap()
    else {
        panic!("a session");
    };
    let session_id = created.session.session_id;
    // A prompt is answered when its turn ends, so it is sent from a client
    // of its own while the stop is sent from this one.
    let (prompting, _prompted) = harness.client().await;
    let prompt = tokio::spawn(async move {
        prompting
            .call(Request::SessionPrompt(SessionPromptParams {
                session_id,
                text: "sleep".into(),
                attachments: Vec::new(),
                integration_prompt: None,
                intent: None,
            }))
            .await
    });
    until("the turn's command runs", marked_sleep_runs).await;

    let Response::DaemonStop(stopped) = client
        .call(Request::DaemonStop(DaemonStopParams {}))
        .await
        .expect("a stop is answered")
    else {
        panic!("daemon.stop answers daemon.stop");
    };
    assert_eq!(stopped.interrupting, vec![session_id]);
    until("the daemon ends serving", || harness.server_finished()).await;
    assert!(
        !marked_sleep_runs(),
        "no process of the stopped host is left"
    );
    let _ = prompt.await;

    let ended: Vec<_> = events(&data)
        .into_iter()
        .filter_map(|event| match event.payload {
            DomainEvent::TurnCompleted(done) => Some(done),
            _ => None,
        })
        .collect();
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert_eq!(
        ended[0].outcome,
        LoopOutcome::Interrupted,
        "never cancelled"
    );
    let ending = ended[0].ending.as_ref().expect("it says why");
    assert!(ending.detail.contains("stopped"), "{}", ending.detail);
    assert!(ending.host_last_alive_at.is_some(), "the stop's own time");

    // The next daemon continues the task by itself.
    let harness = harness.restart_with(common::ANSWERS).await;
    let db = Arc::new(Database::open(DatabaseConfig::new(data.join("state.db"))).unwrap());
    until("the next daemon continues the task", || {
        session_repo::list_turns(&db.reader().unwrap(), session_id)
            .unwrap()
            .iter()
            .any(|turn| turn.status == TurnStatus::Completed)
    })
    .await;
    harness.stop().await;
}
