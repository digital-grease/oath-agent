//! The Python SDK and kernel acceptance over the real socket: a person's restart of a
//! session's kernel, answer-free part, what an execution displays reaching a client.
//!
//! A daemon that runs Python, its kernel in a real sandbox, driven by the
//! scripted model; a client on the socket that asks and attaches as an
//! editor or the shell does; and the store, opened beside the daemon's, for
//! the records no client is shown. The runtime's acceptance
//! (`crates/runtime/tests/sdk_acceptance.rs`) holds the other criteria and
//! the map from every criterion to the tests that hold it, the model's
//! sight of a display among them. The restart through `oath python restart` is
//! `apps/cli/tests/kernel_restart_commands.rs`', over a daemon and on a command-line host;
//! a display in the shell is `apps/tui/src/render.rs`'
//! `a_display_reads_as_its_representations_and_its_text_form`, and in an editor
//! `apps/cli/tests/acp.rs`'
//! `an_editor_sees_an_image_display_as_an_image_and_html_as_a_link`.
//!
//! The daemon mints its own identities and reads the system clock, as
//! every daemon test's does; nothing here depends on either. Every process
//! a test starts, the kernel's and its code's, ends before the daemon
//! stops.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::common;

use base64::Engine as _;
use common::Harness;
use oath_core::artifact::ArtifactKind;
use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::{ArtifactId, OperationId, SessionId};
use oath_core::kernel::KernelEndReason;
use oath_core::operation::OperationStatus;
use oath_core::time::SystemClock;
use oath_protocol::client::{Client, EventStream};
use oath_protocol::command::{
    ArtifactBytes, ArtifactGetParams, ByteRange, KernelRestartParams, KernelRestartResult, Request,
    Response, SessionAttachParams, SessionCreateParams, SessionPromptParams,
};
use oath_protocol::envelope::EventFrame;
use oath_store::artifact::ArtifactCatalog as _;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore as _, EventWriter};
use serde_json::{Value, json};

fn python(code: &str) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "python.execute",
                    "arguments": json!({ "code": code }).to_string() }]
    })
}

fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

/// A daemon running Python over `turns`, and an attached client on a new
/// session.
async fn attached(turns: &[Value]) -> (Harness, Client, EventStream, SessionId) {
    let harness = Harness::start_with_python(&json!({ "turns": turns }).to_string()).await;
    let (client, events) = harness.client().await;
    let session_id = match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "the kernel's acceptance".into(),
            workspace: None,
        }))
        .await
        .expect("create")
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    };
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
    (harness, client, events, session_id)
}

async fn prompt(client: &Client, session_id: SessionId, words: &str) {
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: words.into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .expect("prompt");
}

async fn restart(client: &Client, session_id: SessionId, clean: bool) -> KernelRestartResult {
    match client
        .call(Request::KernelRestart(KernelRestartParams {
            session_id,
            clean,
        }))
        .await
        .expect("the restart is answered")
    {
        Response::KernelRestart(result) => result,
        other => panic!("{other:?}"),
    }
}

/// Read frames into `seen` until one satisfies `wanted`. A kernel's first
/// start is slower than a frame's usual wait.
async fn until(
    events: &mut EventStream,
    seen: &mut Vec<EventFrame>,
    wanted: impl Fn(&EventFrame) -> bool,
) -> EventFrame {
    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            let frame = events.next().await.expect("the stream stayed open");
            seen.push(frame.clone());
            if wanted(&frame) {
                return frame;
            }
        }
    })
    .await
    .expect("the awaited frame arrived")
}

fn turn_completed(frame: &EventFrame) -> bool {
    frame.event.as_str() == "turn.completed"
}

/// The store, opened beside the daemon's, and its events.
fn ledger(harness: &Harness, session_id: SessionId) -> (Arc<Database>, Vec<EventEnvelope>) {
    let db = Arc::new(
        Database::open(DatabaseConfig::new(oath_store::paths::database_path(
            &harness.data_dir(),
        )))
        .unwrap(),
    );
    let writer = EventWriter::new(Arc::clone(&db), Arc::new(SystemClock), 16);
    let events = oath_store::SqliteEventStore::from_writer(&writer)
        .read(&EventQuery::for_session(session_id))
        .unwrap();
    (db, events)
}

/// The observation of the last execution that completed.
fn last_execution(events: &[EventEnvelope]) -> String {
    events
        .iter()
        .rev()
        .find_map(|e| match &e.payload {
            DomainEvent::OperationCompleted(c) => {
                let said = match &c.observation {
                    oath_core::event::ContentRef::Inline { text, .. } => text.clone(),
                    oath_core::event::ContentRef::Artifact { digest_text, .. } => {
                        digest_text.clone()
                    }
                };
                said.starts_with("kernel kernel_").then_some(said)
            }
            _ => None,
        })
        .expect("an execution completed")
}

/// Wait until `path` exists: the code that writes it is running.
async fn exists(path: &Path) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    while !path.exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{} never written",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Whether the file at `path`, which a loop rewrites every 50 ms while it
/// runs, is still being rewritten: a machine with much else to do may take
/// seconds to run the loop again.
async fn changing(path: &Path) -> bool {
    let read = || std::fs::read_to_string(path).unwrap_or_default();
    let before = read();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if ![String::new(), before.clone()].contains(&read()) {
            return true;
        }
    }
    false
}

// A person restarts their session's kernel over the socket while
// an execution runs. Its answer names the kernel it ended, the namespace saved
// and the execution it interrupted. That execution ends `UNKNOWN`, and its turn
// is told why, the reason the model reads saying the person restarted the
// kernel. The process the code started with `proc.start` goes on. The kernel's
// end is recorded `REQUESTED`, naming who asked. The next execution's kernel
// restores the save, what the interrupted code had assigned included, and the
// restored process handle still reaches its process. A clean restart then sets
// the namespace aside, recorded with who asked, and the kernel after it
// restores nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_persons_restart_over_the_socket_interrupts_saves_and_restores() {
    let (harness, client, mut events, session_id) = attached(&[
        python(
            "import oath\nkept = 7\nserver = await oath.proc.start(['/bin/sh', '-c', \
             'while true; do date +%s%N > attached; sleep 0.05; done'])",
        ),
        text("set"),
        python(
            "import pathlib, time\nkept = 8\npathlib.Path('started').write_text('')\n\
             while True:\n    time.sleep(0.05)",
        ),
        text("told"),
        python("[kept * 6, (await server.status())['status'], (await server.stop())['status']]"),
        text("restored"),
        python("['kept' in dir(), 'server' in dir()]"),
        text("clean"),
    ])
    .await;
    let workspace = harness.workspace();
    let mut seen = Vec::new();

    prompt(&client, session_id, "set it").await;
    until(&mut events, &mut seen, turn_completed).await;
    assert!(changing(&workspace.join("attached")).await, "started");

    // The restart, while the second execution runs: a prompt is answered
    // once its turn ends, so the person asks from a second connection, as
    // the command line does beside an editor.
    let (person_at_terminal, _) = harness.client().await;
    let ((), restarted) = tokio::join!(prompt(&client, session_id, "run on"), async {
        exists(&workspace.join("started")).await;
        restart(&person_at_terminal, session_id, false).await
    });
    let kernel_id = restarted.kernel_id.expect("the kernel it ended");
    assert!(restarted.saved && restarted.kept >= 1, "{restarted:?}");
    assert!(!restarted.stopped && !restarted.discarded, "{restarted:?}");
    let interrupted: OperationId = restarted
        .interrupted_operation_id
        .expect("the execution it interrupted");
    until(&mut events, &mut seen, turn_completed).await;
    assert!(
        changing(&workspace.join("attached")).await,
        "the process the code started goes on"
    );

    // Its client saw the execution end unknown, and why.
    let unknown = seen
        .iter()
        .find(|f| f.event.as_str() == "operation.unknown")
        .expect("the client is told the execution ended unknown");
    assert_eq!(unknown.data["operation_id"], json!(interrupted));
    assert!(
        unknown
            .data
            .to_string()
            .contains("the person restarted the kernel"),
        "{}",
        unknown.data
    );

    let (db, recorded) = ledger(&harness, session_id);
    assert_eq!(
        oath_store::repository::operation::get(&db.reader().unwrap(), interrupted)
            .unwrap()
            .unwrap()
            .status,
        OperationStatus::Unknown
    );
    let person = oath_store::repository::session::get(&db.reader().unwrap(), session_id)
        .unwrap()
        .unwrap()
        .principal_id;
    let end = recorded
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::KernelEnded(end) if end.kernel_id == kernel_id => Some(end.clone()),
            _ => None,
        })
        .expect("the kernel's end is recorded");
    assert_eq!(end.reason, KernelEndReason::Requested);
    assert_eq!(end.requested_by, Some(person), "recorded with who asked");

    // The next kernel restores the save, and its process handle with it.
    prompt(&client, session_id, "use it").await;
    until(&mut events, &mut seen, turn_completed).await;
    let (_, recorded) = ledger(&harness, session_id);
    let said = last_execution(&recorded);
    assert!(said.contains("result: [48, 'RUNNING', "), "{said}");
    assert!(said.contains("restored from the last save"), "{said}");

    // A clean restart: the idle kernel ended, its namespace set aside.
    let clean = restart(&client, session_id, true).await;
    assert!(clean.kernel_id.is_some() && clean.discarded, "{clean:?}");
    assert!(!clean.saved && clean.interrupted_operation_id.is_none());
    let set_aside = clean.discarded_snapshot_id.expect("the save set aside");
    prompt(&client, session_id, "look").await;
    until(&mut events, &mut seen, turn_completed).await;
    let (_, recorded) = ledger(&harness, session_id);
    let said = last_execution(&recorded);
    assert!(
        said.contains("result: [False, False]"),
        "nothing restored: {said}"
    );
    let discarded = recorded
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::KernelNamespaceDiscarded(d) => Some(d.clone()),
            _ => None,
        })
        .expect("the discard is recorded");
    assert_eq!(
        (discarded.snapshot_id, discarded.discarded_by),
        (set_aside, person)
    );
    let ends: Vec<KernelEndReason> = recorded
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::KernelEnded(end) => Some(end.reason),
            _ => None,
        })
        .collect();
    assert_eq!(
        ends,
        vec![KernelEndReason::Requested, KernelEndReason::Requested]
    );
    harness.stop().await;
}

/// What a client reads of an artifact, in byte slices as large as the host
/// answers, each at most its bound.
async fn fetched(client: &Client, artifact_id: ArtifactId) -> (Vec<u8>, usize) {
    let mut bytes = Vec::new();
    let mut slices = 0;
    loop {
        let got = match client
            .call(Request::ArtifactGet(ArtifactGetParams {
                artifact_id,
                line_range: None,
                byte_range: Some(ByteRange {
                    offset: bytes.len() as u64,
                    length: u64::MAX,
                }),
            }))
            .await
            .expect("a slice")
        {
            Response::ArtifactGet(got) => got.bytes.expect("bytes, as asked"),
            other => panic!("{other:?}"),
        };
        assert!(got.length <= ArtifactBytes::MAX_LENGTH, "bounded");
        if got.length == 0 {
            return (bytes, slices);
        }
        slices += 1;
        bytes.extend(
            base64::engine::general_purpose::STANDARD
                .decode(&got.data)
                .expect("base64"),
        );
    }
}

// (the part that holds whatever is answered). What an execution displays
// reaches the session's clients over the socket as `kernel.display.produced`,
// each display with its representations, each a `DISPLAY` artifact, and never
// the kernel's identity. A client fetches each in bounded byte slices, an image
// larger than one slice in several, and reads exactly what was displayed. Each
// display is recorded on the session's stream, caused by its execution's start,
// declaring its artifacts; and the model reads a line per display, naming each
// representation's media type, size and artifact, and its text form.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_display_reaches_a_client_recorded_as_artifacts_fetched_in_slices() {
    let code = "from IPython.display import HTML, Image, display\n\
                png = b'\\x89PNG\\r\\n\\x1a\\n' + bytes(range(256)) * 2600\n\
                display(Image(data=png, format='png'))\n\
                display(HTML('<p>a <b>bold</b> claim</p>'))";
    let (harness, client, mut events, session_id) = attached(&[python(code), text("drawn")]).await;
    let mut seen = Vec::new();
    prompt(&client, session_id, "draw").await;
    until(&mut events, &mut seen, turn_completed).await;

    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    for _ in 0..2600 {
        png.extend(0..=255_u8);
    }
    let displays: Vec<&EventFrame> = seen
        .iter()
        .filter(|f| f.event.as_str() == "kernel.display.produced")
        .collect();
    assert_eq!(displays.len(), 2, "both displays reached the client");
    for (index, frame) in displays.iter().enumerate() {
        assert_eq!(frame.data["index"], index, "{}", frame.data);
        assert!(frame.data.get("kernel_id").is_none(), "{}", frame.data);
    }
    let representation = |display: usize, media_type: &str| -> (ArtifactId, u64) {
        let found = displays[display].data["representations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["media_type"] == media_type)
            .unwrap_or_else(|| panic!("{media_type}: {}", displays[display].data));
        (
            found["artifact_id"].as_str().unwrap().parse().unwrap(),
            found["size"].as_u64().unwrap(),
        )
    };
    let (image, image_size) = representation(0, "image/png");
    let (html, _) = representation(1, "text/html");
    let (image_bytes, slices) = fetched(&client, image).await;
    assert_eq!(image_bytes.len() as u64, image_size);
    assert_eq!(image_bytes, png, "the image as displayed");
    assert!(slices >= 2, "larger than one slice, read in {slices}");
    let (html_bytes, _) = fetched(&client, html).await;
    assert_eq!(html_bytes, b"<p>a <b>bold</b> claim</p>");

    // The records: caused by the execution's start, declaring its
    // artifacts, each a `DISPLAY` artifact.
    let (db, recorded) = ledger(&harness, session_id);
    let catalog = oath_store::artifact::SqliteArtifactCatalog::new(Arc::clone(&db));
    let produced: Vec<(&EventEnvelope, &oath_core::event::KernelDisplayProduced)> = recorded
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::KernelDisplayProduced(d) => Some((e, d)),
            _ => None,
        })
        .collect();
    assert_eq!(produced.len(), 2);
    for (envelope, display) in &produced {
        let started = recorded
            .iter()
            .find(|e| {
                matches!(&e.payload, DomainEvent::OperationStarted(s)
                    if s.operation_id == display.operation_id)
            })
            .expect("its execution's start");
        assert_eq!(envelope.causation_id, Some(started.id));
        for r in &display.representations {
            assert!(
                envelope
                    .artifact_refs
                    .iter()
                    .any(|a| a.artifact_id == r.artifact_id)
            );
            let artifact = catalog.get(r.artifact_id).unwrap().expect("stored");
            assert_eq!(artifact.kind, ArtifactKind::Display);
        }
    }

    // The model's line per display.
    let said = last_execution(&recorded);
    for (_, display) in &produced {
        let line = said
            .lines()
            .find(|l| l.starts_with(&format!("display {}:", display.index)))
            .unwrap_or_else(|| panic!("display {}'s line: {said}", display.index));
        for r in &display.representations {
            assert!(
                line.contains(&format!(
                    "{} ({} bytes, {})",
                    r.media_type.as_str(),
                    r.size,
                    r.artifact_id
                )),
                "{line}"
            );
        }
        assert!(line.contains("; text: \""), "{line}");
    }
    harness.stop().await;
}
