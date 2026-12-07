//! A task a daemon held for its person, as the shell shows it and as its
//! person continues it: the real shell over a real socket, driven through a
//! pipe, its renderer capturing what it drew.

use std::sync::{Arc, Mutex};

use oath_core::event::{DomainEvent, NewEvent, StreamRef, TurnStarted};
use oath_core::ids::TurnId;
use oath_core::session::{LoopOutcome, Turn, TurnStatus};
use oath_core::time::{Clock as _, SystemClock};
use oath_daemon::{Daemon, DaemonConfig, Shutdown};
use oath_protocol::client::Client;
use oath_protocol::command::{Request, Response, SessionCreateParams, SessionPromptParams};
use oath_protocol::transport::Endpoint;
use oath_runtime::{ModelSource, RuntimeConfig, tool_capabilities};
use oath_store::repository::session as session_repo;
use oath_store::{
    Database, DatabaseConfig, EventQuery, EventStore as _, EventWriter, StateMutation,
};
use oath_tui::{Renderer, Shell};

/// A renderer that keeps what it was asked to draw.
#[derive(Debug, Clone, Default)]
struct Capture(Arc<Mutex<Vec<String>>>);

impl Capture {
    fn text(&self) -> String {
        self.0.lock().unwrap().join("\n")
    }
}

impl Renderer for Capture {
    fn line(&mut self, text: &str) {
        self.0.lock().unwrap().push(text.to_owned());
    }
}

async fn until(capture: &Capture, needle: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        if capture.text().contains(needle) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("never saw {needle:?} in:\n{}", capture.text());
}

/// A daemon over `data_dir` answering with `answer`, serving at `endpoint`.
fn serve(
    endpoint: &Endpoint,
    data_dir: &std::path::Path,
    workspace: &std::path::Path,
    answer: &str,
) -> (Arc<Daemon>, Shutdown, tokio::task::JoinHandle<()>) {
    let script = serde_json::json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": answer }] }
    ]})
    .to_string();
    let runtime = RuntimeConfig::new(workspace, ModelSource::Scripted { script })
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(
            tool_capabilities()
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        )
        .expect("runtime config");
    let daemon = Daemon::open(&DaemonConfig::new(endpoint.clone(), data_dir, runtime))
        .expect("open the daemon");
    let shutdown = Shutdown::new();
    let listener = oath_protocol::transport::listen(endpoint).expect("bind");
    let serving = Arc::clone(&daemon);
    let stopping = shutdown.clone();
    let server = tokio::spawn(async move {
        let _ = serving.serve_on(listener, stopping).await;
    });
    (daemon, shutdown, server)
}

/// Record, as an earlier host's recovery would have, `session_id`'s next
/// turn interrupted, its host last alive two hours before now.
fn interrupted_two_hours_ago(database: &std::path::Path, session_id: oath_core::ids::SessionId) {
    let db = Arc::new(Database::open(DatabaseConfig::new(database)).unwrap());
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
    let mut ended = oath_core::event::TurnCompleted::plain(turn_id, LoopOutcome::Interrupted);
    ended.ending = Some(oath_core::session::TurnEnding {
        host_last_alive_at: Some(
            oath_core::time::Timestamp::from_unix_nanos(now.unix_nanos() - 7_200_000_000_000)
                .unwrap(),
        ),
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
}

// The shell attached to a session whose task a daemon held says why it waits
// and that `:resume` continues it; `:resume` is the person's resume, never a
// prompt, and continues the task.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_shell_says_why_a_task_waits_and_resume_continues_it() {
    let dir = crate::scratch::tempdir().expect("temp dir");
    let data_dir = dir.path().join("data");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&workspace).unwrap();
    let endpoint = Endpoint::unix(dir.path().join("s"));

    let (daemon, shutdown, server) = serve(&endpoint, &data_dir, &workspace, "the first answer");
    let (control, _events) = Client::connect(&endpoint, "control", Vec::new())
        .await
        .expect("connect");
    let session_id = match control
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "pick it up later".to_owned(),
            workspace: None,
        }))
        .await
        .expect("create")
    {
        Response::SessionCreate(result) => result.session.session_id,
        other => panic!("unexpected {other:?}"),
    };
    control
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "start".to_owned(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .expect("prompt");
    drop(control);
    shutdown.trigger();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(20), server).await;
    drop(daemon);

    interrupted_two_hours_ago(&data_dir.join("state.db"), session_id);
    let (_daemon, shutdown, server) = serve(
        &endpoint,
        &data_dir,
        &workspace,
        "continued at the person's asking",
    );

    let (mut typing, keyboard) = tokio::io::duplex(1024);
    let capture = Capture::default();
    let drawn = capture.clone();
    let shell_endpoint = endpoint.clone();
    let shell = tokio::spawn(async move {
        let (client, events) = Client::connect(&shell_endpoint, "shell", Vec::new())
            .await
            .expect("connect");
        let mut renderer = drawn;
        Shell::new(Arc::new(client), session_id)
            .run(events, keyboard, &mut renderer, None)
            .await
            .expect("the shell ran")
    });
    until(
        &capture,
        "held      waiting for you: the host was down 2 h 0 min, longer than an hour; \
         `:resume` continues",
    )
    .await;
    tokio::io::AsyncWriteExt::write_all(&mut typing, b":resume\n")
        .await
        .expect("type");
    until(&capture, "continued at the person's asking").await;
    tokio::io::AsyncWriteExt::write_all(&mut typing, b":quit\n")
        .await
        .expect("type");
    let outcome = shell.await.expect("the shell finished");
    assert_eq!(outcome.prompts_sent, 0, "`:resume` is no prompt");
    assert!(!capture.text().contains("> :resume"), "{}", capture.text());

    shutdown.trigger();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(20), server).await;
}

// `oath status` with no daemon and no store says no task is held, and makes no
// store: a read starts nothing.
#[test]
fn status_with_no_store_holds_nothing_and_makes_none() {
    let dir = crate::scratch::tempdir().expect("temp dir");
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let output = crate::scratch::oath_command()
        .arg("--data-dir")
        .arg(&data)
        .env("XDG_CONFIG_HOME", dir.path().join("config"))
        .env("XDG_RUNTIME_DIR", dir.path().join("run"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .arg("status")
        .output()
        .expect("run oath");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("held      none"), "{stdout}");
    assert!(
        !oath_store::paths::database_path(&data).exists(),
        "no store was made"
    );
}
