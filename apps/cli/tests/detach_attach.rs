//! Criterion: "TUI can close/reopen while session state survives".
//!
//! The design says a frontend does not own canonical state and closing one does
//! not terminate the runtime. The same from the session's side. This drives the
//! real shell over a real socket: open it, ask something, close it, let the
//! session keep working with nobody watching, then open it again and check that
//! it picks up where it left off.
//!
//! The shell is driven through a pipe rather than a terminal, and the renderer
//! captures what it drew, so the assertions are about behaviour rather than
//! about a terminal's appearance (is still open, and none of this depends on
//! which library eventually answers it).

use std::sync::{Arc, Mutex};

use oath_daemon::{Daemon, DaemonConfig, Shutdown};
use oath_protocol::client::Client;
use oath_protocol::command::{Request, Response, SessionCreateParams, SessionPromptParams};
use oath_protocol::transport::Endpoint;
use oath_runtime::{ModelSource, RuntimeConfig, tool_capabilities};
use oath_tui::{Renderer, Shell};

const SCRIPT: &str = r#"{
  "turns": [
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "the first answer" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "the answer nobody watched" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "the third answer" }] }
  ]
}"#;

/// A renderer that keeps what it was asked to draw.
#[derive(Debug, Clone)]
struct Capture {
    lines: Arc<Mutex<Vec<String>>>,
}

impl Capture {
    fn new() -> Self {
        Self {
            lines: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn text(&self) -> String {
        self.lines.lock().unwrap().join("\n")
    }
}

impl Renderer for Capture {
    fn line(&mut self, text: &str) {
        self.lines.lock().unwrap().push(text.to_owned());
    }
}

/// Wait until the captured output contains `needle`.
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_the_shell_leaves_the_session_running_and_reopening_it_catches_up() {
    let dir = crate::scratch::tempdir().expect("temp dir");
    let data_dir = dir.path().join("data");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&workspace).unwrap();

    let endpoint = Endpoint::unix(dir.path().join("s"));
    let runtime = RuntimeConfig::new(
        &workspace,
        ModelSource::Scripted {
            script: SCRIPT.to_owned(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(
        tool_capabilities()
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    )
    .expect("runtime config");
    let config = DaemonConfig::new(endpoint.clone(), data_dir, runtime);
    let daemon = Daemon::open(&config).expect("open the daemon");
    let shutdown = Shutdown::new();
    let listener = oath_protocol::transport::listen(&endpoint).expect("bind");
    let serving = Arc::clone(&daemon);
    let stopping = shutdown.clone();
    let server = tokio::spawn(async move { serving.serve_on(listener, stopping).await });

    // A session to work in.
    let (control, _control_events) = Client::connect(&endpoint, "control", Vec::new())
        .await
        .expect("connect");
    let session_id = match control
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "outlive a frontend".to_owned(),
            workspace: None,
        }))
        .await
        .expect("create")
    {
        Response::SessionCreate(result) => result.session.session_id,
        other => panic!("unexpected {other:?}"),
    };

    // ── the first shell ───────────────────────────────────────────────────
    let (mut typing, keyboard) = tokio::io::duplex(1024);
    let first = Capture::new();
    let first_renderer = first.clone();
    let first_endpoint = endpoint.clone();
    let first_shell = tokio::spawn(async move {
        let (client, events) = Client::connect(&first_endpoint, "shell", Vec::new())
            .await
            .expect("connect");
        let shell = Shell::new(Arc::new(client), session_id);
        let mut renderer = first_renderer;
        shell
            .run(events, keyboard, &mut renderer, None)
            .await
            .expect("the shell ran")
    });

    tokio::io::AsyncWriteExt::write_all(&mut typing, b"ask something\n")
        .await
        .expect("type");
    until(&first, "the first answer").await;

    // Closing the client. Nothing else.
    drop(typing);
    let left_at = first_shell.await.expect("the shell finished").cursor;
    assert!(
        left_at.is_some(),
        "a shell that saw durable events knows where it stopped"
    );
    assert!(
        first.text().contains("outlive a frontend"),
        "the snapshot named the session's objective:\n{}",
        first.text()
    );

    // ── work with nobody watching ─────────────────────────────────────────
    control
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "keep working".to_owned(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .expect("prompt with no shell attached");

    // ── the second shell ──────────────────────────────────────────────────
    let (mut typing_again, keyboard_again) = tokio::io::duplex(1024);
    let second = Capture::new();
    let second_renderer = second.clone();
    let second_endpoint = endpoint.clone();
    let second_shell = tokio::spawn(async move {
        let (client, events) = Client::connect(&second_endpoint, "shell", Vec::new())
            .await
            .expect("connect");
        let shell = Shell::new(Arc::new(client), session_id);
        let mut renderer = second_renderer;
        shell
            .run(events, keyboard_again, &mut renderer, left_at)
            .await
            .expect("the shell ran")
    });

    // What it missed is replayed, without anyone asking a second time.
    until(&second, "the answer nobody watched").await;
    tokio::io::AsyncWriteExt::write_all(&mut typing_again, b":quit\n")
        .await
        .expect("type");
    let outcome = second_shell.await.expect("the second shell finished");

    assert!(
        second.text().contains("history replayed"),
        "the reopened shell was told its position was still good:\n{}",
        second.text()
    );
    assert!(
        outcome.events_seen > 0,
        "the reopened shell received the events it had missed"
    );
    // Compared as ledger positions: a cursor is opaque on the wire, and this
    // test runs beside the host rather than as a client of it.
    let position = |cursor: Option<oath_protocol::cursor::EventCursor>| {
        cursor
            .and_then(oath_protocol::cursor::EventCursor::to_global_seq)
            .map_or(0, oath_core::event::GlobalSeq::get)
    };
    assert!(
        position(outcome.cursor) > position(left_at),
        "and its position moved forward: {:?} then {:?}",
        left_at,
        outcome.cursor
    );

    shutdown.trigger();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), server).await;
}

/// A frame the shell will treat as this session's history.
fn durable(session_id: oath_core::ids::SessionId, at: u64) -> oath_protocol::envelope::EventFrame {
    oath_protocol::envelope::EventFrame {
        protocol: 1,
        cursor: Some(oath_protocol::cursor::EventCursor::from_global_seq(
            oath_core::event::GlobalSeq::new(at),
        )),
        event: oath_protocol::event_name::PublicEvent::TurnStarted,
        session_id: Some(session_id),
        turn_id: None,
        agent_id: None,

        recorded_at: None,
        data: Default::default(),
    }
}

/// Attach, feed the shell a stream that reports `missed` dropped frames, and
/// return where it says it stopped.
async fn position_after(
    endpoint: &Endpoint,
    session_id: oath_core::ids::SessionId,
    missed: u64,
) -> oath_tui::ShellOutcome {
    let (client, _events) = Client::connect(endpoint, "shell", Vec::new())
        .await
        .expect("connect");
    let (typing, keyboard) = tokio::io::duplex(1024);
    drop(typing);
    let mut renderer = Capture::new();
    let frames = vec![durable(session_id, 40), durable(session_id, 41)];
    Shell::new(Arc::new(client), session_id)
        .run(
            oath_protocol::client::EventStream::over(frames, missed),
            keyboard,
            &mut renderer,
            None,
        )
        .await
        .expect("the shell ran")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_that_missed_frames_holds_its_position_before_the_gap() {
    // A frame dropped by the client is a hole in what the person was shown.
    // `EventStream::missed`'s own remedy is to reattach with the last cursor and
    // let the host replay, and that only works if the last cursor is still
    // *before* the hole. Advancing past it makes the loss permanent: the host
    // finds the newer position satisfiable and replays only after it.
    let dir = crate::scratch::tempdir().expect("temp dir");
    let data_dir = dir.path().join("data");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&workspace).unwrap();

    let endpoint = Endpoint::unix(dir.path().join("s"));
    let runtime = RuntimeConfig::new(
        &workspace,
        ModelSource::Scripted {
            script: SCRIPT.to_owned(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(
        tool_capabilities()
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    )
    .expect("runtime config");
    let config = DaemonConfig::new(endpoint.clone(), data_dir, runtime);
    let daemon = Daemon::open(&config).expect("open the daemon");
    let shutdown = Shutdown::new();
    let listener = oath_protocol::transport::listen(&endpoint).expect("bind");
    let serving = Arc::clone(&daemon);
    let stopping = shutdown.clone();
    let server = tokio::spawn(async move { serving.serve_on(listener, stopping).await });

    let (control, _control_events) = Client::connect(&endpoint, "control", Vec::new())
        .await
        .expect("connect");
    let session_id = match control
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "lose a frame".to_owned(),
            workspace: None,
        }))
        .await
        .expect("create")
    {
        Response::SessionCreate(result) => result.session.session_id,
        other => panic!("unexpected {other:?}"),
    };

    // The control: nothing was dropped, so the position follows the frames.
    let whole = position_after(&endpoint, session_id, 0).await;
    assert!(!whole.incomplete);
    assert_eq!(
        whole.cursor,
        Some(oath_protocol::cursor::EventCursor::from_global_seq(
            oath_core::event::GlobalSeq::new(41)
        )),
        "with nothing dropped the shell keeps the newest cursor it was given"
    );

    // The case: a frame was dropped, so the position stops where it was.
    let holed = position_after(&endpoint, session_id, 1).await;
    assert!(
        holed.incomplete,
        "the shell noticed that its view has a hole in it"
    );
    assert_ne!(
        holed.cursor,
        Some(oath_protocol::cursor::EventCursor::from_global_seq(
            oath_core::event::GlobalSeq::new(41)
        )),
        "and did not adopt a position past the gap, which is what would make it permanent"
    );
    assert_eq!(
        holed.events_seen, whole.events_seen,
        "the frames it did receive are still shown; only the position stops"
    );

    shutdown.trigger();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), server).await;
}
