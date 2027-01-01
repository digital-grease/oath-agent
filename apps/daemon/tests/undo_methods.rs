//! Undo over the real socket: `session.restore_points`, a session's history as
//! undo sees it, and `session.undo`, a preview that writes nothing and the
//! restore made only at the digest of the plan shown, the conversation
//! continuing in a fork the snapshot names; each the identified person's,
//! refused a connection with no peer identity and answered `NOT_FOUND` for
//! another principal's session; and both run off the async executor.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::common;

use common::Harness;
use oath_core::ids::{PrincipalId, SessionId};
use oath_protocol::client::{Client, ClientError};
use oath_protocol::command::{
    Request, Response, SessionAttachParams, SessionCreateParams, SessionListParams,
    SessionPromptParams, SessionRestorePointsParams, SessionUndoParams, SessionUndoResult,
};
use oath_protocol::dto::{
    RestoreCoverage, RestoreDisposition, RestoreEntryKind, RestorePlan, RestorePointListing,
    RestoreState, SessionState, UndoTarget,
};
use oath_protocol::error::ProtocolErrorCode;
use serde_json::json;

/// A turn that makes `made.txt`, then answers.
fn making() -> String {
    json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
          "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "patch",
                      "arguments": json!({ "path": "made.txt", "operations": [
                          { "op": "CREATE_FILE", "content": "made\n" }] }).to_string() }] },
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "made" }] },
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "a later answer" }] }
    ], "structured_output": true })
    .to_string()
}

async fn session(client: &Client) -> SessionId {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "make a file".into(),
            workspace: None,
        }))
        .await
        .expect("create")
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    }
}

async fn prompt(client: &Client, session_id: SessionId, text: &str) -> Result<(), ClientError> {
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: text.into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .map(drop)
}

async fn listing(client: &Client, session_id: SessionId) -> RestorePointListing {
    match client
        .call(Request::SessionRestorePoints(SessionRestorePointsParams {
            session_id,
        }))
        .await
        .expect("listed")
    {
        Response::SessionRestorePoints(listing) => *listing,
        other => panic!("{other:?}"),
    }
}

fn undo(session_id: SessionId, target: UndoTarget) -> SessionUndoParams {
    SessionUndoParams {
        session_id,
        target,
        overwrite: Vec::new(),
        include: Vec::new(),
        leave: Vec::new(),
        diff: false,
        plan: None,
    }
}

async fn ask(client: &Client, params: SessionUndoParams) -> Result<SessionUndoResult, ClientError> {
    match client.call(Request::SessionUndo(params)).await? {
        Response::SessionUndo(answer) => Ok(answer),
        other => panic!("{other:?}"),
    }
}

async fn preview(client: &Client, params: SessionUndoParams) -> RestorePlan {
    match ask(client, params).await.expect("previewed") {
        SessionUndoResult::Plan(plan) => *plan,
        other => panic!("{other:?}"),
    }
}

fn code(error: ClientError) -> (ProtocolErrorCode, String) {
    match error {
        ClientError::Server(error) => (error.code, error.message),
        other => panic!("{other:?}"),
    }
}

/// How many restore journals the daemon's store holds.
fn journals(harness: &Harness) -> i64 {
    common::database(harness)
        .reader()
        .unwrap()
        .query_row("SELECT count(*) FROM restore_journals", [], |row| {
            row.get(0)
        })
        .unwrap()
}

/// How many events the daemon's ledger holds.
fn events(harness: &Harness) -> i64 {
    common::database(harness)
        .reader()
        .unwrap()
        .query_row("SELECT count(*) FROM events", [], |row| row.get(0))
        .unwrap()
}

fn read(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

// The listing names the turn, the first line of the person's words and what it
// changed; a preview answers with the plan and records and writes nothing; a
// restore at a digest that is not the plan's, and one at a plan's after the
// folder changed since it, are refused `CONFLICT` with nothing restored; one at
// the digest of the plan shown completes, the conversation continuing in a fork
// that the archived original's snapshot and listing name and `session.list`
// shows, and a prompt to the original is refused naming the fork; a redo asked
// of the fork brings the original back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_preview_writes_nothing_and_a_restore_is_made_only_at_the_digest_shown() {
    let harness = Harness::start_with_undo(&making()).await;
    let made = harness.workspace().join("made.txt");
    let (client, _events) = harness.client().await;
    let original = session(&client).await;
    prompt(&client, original, "make the file\nand nothing else")
        .await
        .unwrap();
    assert_eq!(read(&made).as_deref(), Some("made\n"));

    let listed = listing(&client, original).await;
    assert!(listed.enabled);
    let [turn] = listed.turns.as_slice() else {
        panic!("{listed:?}")
    };
    assert_eq!(turn.position, 1);
    assert_eq!(turn.session_id, original);
    assert_eq!(turn.first_line, "make the file");
    assert_eq!(turn.coverage, RestoreCoverage::Whole);
    assert_eq!(turn.changed.get(&RestoreEntryKind::File), Some(&1));
    assert_eq!(listed.reaches_back_to, Some(1));
    assert_eq!(listed.continued_in, None);

    let (journals_before, events_before) = (journals(&harness), events(&harness));
    let plan = preview(&client, undo(original, UndoTarget::Turn(turn.turn_id))).await;
    assert_eq!(plan.counts.get(&RestoreDisposition::Restore), Some(&1));
    assert!(
        plan.entries
            .iter()
            .any(|entry| entry.path == "made.txt"
                && entry.disposition == RestoreDisposition::Restore)
    );
    assert_eq!(
        read(&made).as_deref(),
        Some("made\n"),
        "a preview writes nothing"
    );
    assert_eq!(
        journals(&harness),
        journals_before,
        "and records no restore"
    );
    assert_eq!(events(&harness), events_before, "and no event");

    // A digest that is not the plan's restores nothing.
    let (refused, why) = code(
        ask(
            &client,
            SessionUndoParams {
                plan: Some(format!("blake3:{}", "0".repeat(64))),
                ..undo(original, UndoTarget::Turn(turn.turn_id))
            },
        )
        .await
        .unwrap_err(),
    );
    assert_eq!(refused, ProtocolErrorCode::Conflict, "{why}");
    assert!(why.contains("changed since the plan"), "{why}");
    // Nor does the plan's, once the folder changed since it was shown.
    std::fs::write(&made, "the person's own\n").unwrap();
    let (refused, why) = code(
        ask(
            &client,
            SessionUndoParams {
                plan: Some(plan.digest.clone()),
                ..undo(original, UndoTarget::Turn(turn.turn_id))
            },
        )
        .await
        .unwrap_err(),
    );
    assert_eq!(refused, ProtocolErrorCode::Conflict, "{why}");
    assert_eq!(read(&made).as_deref(), Some("the person's own\n"));
    assert_eq!(journals(&harness), journals_before, "nothing recorded");

    // Shown again, the person's file is changed since and left; named, it
    // is put back, at the digest of the plan that names it.
    let again = preview(&client, undo(original, UndoTarget::Turn(turn.turn_id))).await;
    assert_eq!(
        again.counts.get(&RestoreDisposition::ChangedSince),
        Some(&1)
    );
    let named = SessionUndoParams {
        overwrite: vec!["made.txt".to_owned()],
        ..undo(original, UndoTarget::Turn(turn.turn_id))
    };
    let shown = preview(&client, named.clone()).await;
    let SessionUndoResult::Restored(outcome) = ask(
        &client,
        SessionUndoParams {
            plan: Some(shown.digest.clone()),
            ..named
        },
    )
    .await
    .expect("restored") else {
        panic!("not restored")
    };
    assert_eq!(outcome.status, RestoreState::Completed);
    assert_eq!(outcome.counts.get(&RestoreDisposition::Restore), Some(&1));
    let fork = outcome.continued_in.expect("the conversation continues");
    assert_ne!(fork, original);
    assert!(!made.exists(), "put back as before the turn");

    // The archived original names where its conversation continues.
    let Response::SessionAttach(attached) = client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id: original,
            cursor: None,
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(attached.snapshot.continued_in, Some(fork));
    // What the undone turn used is said where the conversation goes on, apart from that session's own, and
    // once however often it was undone and brought back.
    let (used, before) = (attached.snapshot.usage, attached.snapshot.usage_before);
    assert!(
        used.invocations > 0 && before.is_none(),
        "{used:?} {before:?}"
    );
    assert_eq!(usage(&client, fork).await, (0, Some(used.invocations)));
    let after = listing(&client, original).await;
    assert_eq!(after.continued_in, Some(fork));
    assert_eq!(after.turns[0].undone_by, Some(outcome.restore_id));
    assert_eq!(after.restores[0].continued_in, Some(fork));
    let Response::SessionList(sessions) = client
        .call(Request::SessionList(SessionListParams::default()))
        .await
        .unwrap()
    else {
        panic!()
    };
    let shown: Vec<SessionId> = sessions.sessions.iter().map(|s| s.session_id).collect();
    assert!(
        shown.contains(&fork) && !shown.contains(&original),
        "{shown:?}"
    );
    let (refused, why) = code(prompt(&client, original, "go on").await.unwrap_err());
    assert_eq!(refused, ProtocolErrorCode::Conflict, "{why}");
    assert!(why.contains(&fork.to_string()), "{why}");

    // The fork inherits nothing undone, and a redo asked of it brings the
    // original back.
    let forked = listing(&client, fork).await;
    assert!(forked.turns.is_empty(), "{forked:?}");
    assert_eq!(forked.restores[0].restore_id, outcome.restore_id);
    let redo = undo(fork, UndoTarget::Restore(outcome.restore_id));
    let plan = preview(&client, redo.clone()).await;
    let SessionUndoResult::Restored(redone) = ask(
        &client,
        SessionUndoParams {
            plan: Some(plan.digest),
            ..redo
        },
    )
    .await
    .expect("redone") else {
        panic!("not redone")
    };
    assert_eq!(redone.status, RestoreState::Completed);
    assert_eq!(redone.continued_in, Some(original));
    assert_eq!(read(&made).as_deref(), Some("the person's own\n"));
    let Response::SessionAttach(attached) = client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id: original,
            cursor: None,
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(attached.snapshot.session.status, SessionState::Active);
    assert_eq!(usage(&client, original).await, (used.invocations, Some(0)));
    assert_eq!(listing(&client, fork).await.continued_in, Some(original));
    harness.stop().await;
}

/// How many model calls `session` made, and how many were made before it by those it goes on from.
async fn usage(client: &Client, session: SessionId) -> (u64, Option<u64>) {
    let attach = Request::SessionAttach(SessionAttachParams {
        session_id: session,
        cursor: None,
    });
    let Response::SessionAttach(attached) = client.call(attach).await.unwrap() else {
        panic!("not attached")
    };
    let before = attached.snapshot.usage_before;
    (
        attached.snapshot.usage.invocations,
        before.map(|before| before.invocations),
    )
}

/// A host of its own over `dir`, taking restore points, driven by
/// [`making`].
fn host_in(dir: &Path) -> oath_runtime::InProcessSessionRuntime {
    let workspace = dir.join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let db = Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(dir.join("state.db"))).unwrap(),
    );
    let clock = Arc::new(oath_core::time::SystemClock);
    let writer = Arc::new(oath_store::EventWriter::new(
        Arc::clone(&db),
        clock.clone(),
        64,
    ));
    let artifacts: Arc<dyn oath_store::artifact::ArtifactStore> = Arc::new(
        oath_store::artifact::LocalCasArtifactStore::open(
            dir.join("artifacts"),
            Arc::clone(&db),
            clock.clone(),
        )
        .unwrap(),
    );
    let settings = oath_runtime::restore_points::UndoSettings {
        bounds: oath_execution::isolation::restore::ScanBounds {
            tick: Duration::ZERO,
            disk_floor: 0,
            ..oath_execution::isolation::restore::ScanBounds::HOST
        },
        ..oath_runtime::restore_points::UndoSettings::host()
    };
    let config = oath_runtime::RuntimeConfig::new(
        workspace,
        oath_runtime::ModelSource::Scripted { script: making() },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(oath_runtime::tool_capabilities())
    .unwrap()
    .with_state_dir(dir.join("state"))
    .with_undo(settings);
    oath_runtime::InProcessSessionRuntime::new(db, writer, artifacts, clock, config).unwrap()
}

// A session of another principal is `NOT_FOUND` to its listing, its preview and
// its act alike, through the one function each host answers with, and nothing
// is restored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_principals_session_is_not_found_to_undo() {
    use oath_runtime::SessionRuntime as _;
    let dir = common::tempdir().unwrap();
    let host = host_in(dir.path());
    let session_id = host.create_session("make a file").await.unwrap();
    host.prompt(session_id, "make it", oath_runtime::Cancellation::new())
        .await
        .unwrap();
    let made = dir.path().join("workspace/made.txt");
    assert!(made.exists());
    let host: Arc<dyn oath_runtime::SessionRuntime> = Arc::new(host);
    let turn = host
        .restore_listing(oath_core::principal::LOCAL_USER, session_id)
        .unwrap()
        .turns[0]
        .turn_id;
    let stranger = PrincipalId::generate();
    let not_found = |error: oath_daemon::DaemonError| error.to_protocol().code;
    let listed = oath_daemon::undo::answer_restore_points(Arc::clone(&host), stranger, session_id)
        .await
        .unwrap_err();
    assert_eq!(not_found(listed), ProtocolErrorCode::NotFound);
    let previewed = oath_daemon::undo::answer_undo(
        Arc::clone(&host),
        stranger,
        undo(session_id, UndoTarget::Turn(turn)),
    )
    .await
    .unwrap_err();
    assert_eq!(not_found(previewed), ProtocolErrorCode::NotFound);
    let plan = oath_daemon::undo::answer_undo(
        Arc::clone(&host),
        oath_core::principal::LOCAL_USER,
        undo(session_id, UndoTarget::Turn(turn)),
    )
    .await
    .unwrap();
    let SessionUndoResult::Plan(plan) = plan else {
        panic!()
    };
    let made_by_stranger = oath_daemon::undo::answer_undo(
        Arc::clone(&host),
        stranger,
        SessionUndoParams {
            plan: Some(plan.digest.clone()),
            ..undo(session_id, UndoTarget::Turn(turn))
        },
    )
    .await
    .unwrap_err();
    assert_eq!(not_found(made_by_stranger), ProtocolErrorCode::NotFound);
    assert!(made.exists(), "nothing restored");
}

// A connection with no peer identity is refused the act, the preview and the
// listing, `UNAUTHORIZED_CLIENT`, and nothing is restored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_with_no_peer_identity_is_refused_undo() {
    use oath_protocol::transport::{FrameReader, FrameWriter, Listener};
    let harness = Harness::start_with_undo(&making()).await;
    let made = harness.workspace().join("made.txt");
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    prompt(&client, session_id, "make it").await.unwrap();
    let turn = listing(&client, session_id).await.turns[0].turn_id;
    let plan = preview(&client, undo(session_id, UndoTarget::Turn(turn))).await;

    let (client_side, host_side) = tokio::io::duplex(64 * 1024);
    let (host_read, host_write) = tokio::io::split(host_side);
    let listener = Listener::Stdio(std::sync::Mutex::new(Some((
        FrameReader::new(Box::new(host_read) as Box<dyn tokio::io::AsyncRead + Send + Unpin>),
        FrameWriter::new(Box::new(host_write) as Box<dyn tokio::io::AsyncWrite + Send + Unpin>),
    ))));
    let daemon = Arc::clone(&harness.daemon);
    let stop = oath_daemon::Shutdown::new();
    let stopping = stop.clone();
    let served = tokio::spawn(async move { daemon.serve_on(listener, stopping).await });
    let (client_read, client_write) = tokio::io::split(client_side);
    let mut reader = FrameReader::new(client_read);
    let mut writer = FrameWriter::new(client_write);
    let frame = |id: &str, method: &str, params: serde_json::Value| {
        json!({
            "protocol": oath_protocol::envelope::ProtocolVersion::CURRENT.major,
            "id": id, "method": method, "params": params,
        })
    };
    writer
        .write(&frame(
            "hello",
            "connection.hello",
            json!({
                "protocol": oath_protocol::envelope::ProtocolVersion::CURRENT,
                "client_name": "stdio", "capabilities": [],
            }),
        ))
        .await
        .unwrap();
    assert!(answer(&mut reader, "hello").await["error"].is_null());
    for (id, method, params) in [
        (
            "act",
            "session.undo",
            json!({ "session_id": session_id, "target": { "turn": turn },
                    "plan": plan.digest }),
        ),
        (
            "preview",
            "session.undo",
            json!({ "session_id": session_id, "target": { "turn": turn } }),
        ),
        (
            "listing",
            "session.restore_points",
            json!({ "session_id": session_id }),
        ),
    ] {
        writer.write(&frame(id, method, params)).await.unwrap();
        let refused = answer(&mut reader, id).await;
        assert_eq!(
            refused["error"]["code"], "UNAUTHORIZED_CLIENT",
            "{id}: {refused}"
        );
    }
    assert_eq!(read(&made).as_deref(), Some("made\n"), "nothing restored");
    assert_eq!(journals(&harness), 0);
    stop.trigger();
    drop(writer);
    let _ = tokio::time::timeout(Duration::from_secs(10), served).await;
    harness.stop().await;
}

/// The answer to the request `id` on a raw connection.
async fn answer<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut oath_protocol::transport::FrameReader<R>,
    id: &str,
) -> serde_json::Value {
    loop {
        let value: serde_json::Value = reader.read().await.unwrap().expect("a frame");
        if value["id"] == id {
            return value;
        }
    }
}

// Notes: a plan walks the folder and a restore scans, plans and writes it on
// the calling thread, so the daemon runs each on a blocking thread. Held at the
// folder's lock, which the test takes, neither keeps a single-threaded daemon
// from answering another request at once; run on the executor, either would
// hold it until the lock is let go.
#[tokio::test(flavor = "current_thread")]
async fn a_plan_and_a_restore_never_hold_the_daemons_executor() {
    let harness = Harness::start_with_undo(&making()).await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    prompt(&client, session_id, "make it").await.unwrap();
    let turn = listing(&client, session_id).await.turns[0].turn_id;
    let plan = preview(&client, undo(session_id, UndoTarget::Turn(turn))).await;
    let folder = oath_store::repository::workspace::of_session(
        &common::database(&harness).reader().unwrap(),
        session_id,
    )
    .unwrap()
    .unwrap()
    .id;
    let lock_path = harness
        .data_dir()
        .join("publish-locks")
        .join(format!("{folder}.lock"));
    let client = Arc::new(client);
    for plan in [None, Some(plan.digest.clone())] {
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .unwrap();
        // `flock` on Linux, the lock the host takes.
        lock.lock().unwrap();
        // Let go from another thread, so an executor the daemon held would
        // be freed in time for the test to say so rather than hang.
        let held_for = Duration::from_secs(4);
        let letting_go = std::thread::spawn(move || {
            std::thread::sleep(held_for);
            drop(lock);
        });
        let asking = Arc::clone(&client);
        let params = SessionUndoParams {
            plan,
            ..undo(session_id, UndoTarget::Turn(turn))
        };
        // Timed from before the request: an executor the request held
        // would hold this test's own thread too, until the lock is let go.
        let started = Instant::now();
        let held = tokio::spawn(async move { ask(&asking, params).await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        let Response::SessionList(_) = client
            .call(Request::SessionList(SessionListParams::default()))
            .await
            .unwrap()
        else {
            panic!()
        };
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "another request waited {:?} behind the folder's lock",
            started.elapsed()
        );
        held.await.unwrap().expect("answered once the lock went");
        letting_go.join().unwrap();
    }
    harness.stop().await;
}

// And the daemon's `AFTER_TURN_WAIT`: a restore asked while the session's
// worker still holds work of a turn that has ended, as its curator's and its
// checkpoint's after the turn's end, waits for the worker to let it go, nothing
// restored meanwhile, and is then made; its preview, a read, is answered while
// the worker holds it. Before the wait, an editor's undo asked as a turn ended
// was refused as busy on CI (commits).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_asked_as_its_ended_turn_is_still_held_waits_and_is_made_once_let_go() {
    let harness = Harness::start_with_undo(&making()).await;
    let made = harness.workspace().join("made.txt");
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    prompt(&client, session_id, "make it").await.unwrap();
    let turn = listing(&client, session_id).await.turns[0].turn_id;
    // What the ended turn's worker still does, held here.
    let _held = harness.daemon.registry().worker_for(session_id);
    let plan = preview(&client, undo(session_id, UndoTarget::Turn(turn))).await;
    let act = SessionUndoParams {
        plan: Some(plan.digest),
        ..undo(session_id, UndoTarget::Turn(turn))
    };
    let asked = tokio::spawn(async move {
        let answer = ask(&client, act).await;
        (client, answer)
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !asked.is_finished(),
        "the act waits while the worker holds it"
    );
    assert!(made.exists(), "nothing restored while it waits");
    harness.daemon.registry().release(session_id);
    let (_client, answer) = asked.await.unwrap();
    let SessionUndoResult::Restored(outcome) = answer.expect("restored") else {
        panic!("not restored")
    };
    assert_eq!(outcome.status, RestoreState::Completed);
    assert!(!made.exists());
    harness.stop().await;
}

// The daemon's `AFTER_TURN_WAIT` is for a turn that has ended: a session
// whose worker holds it with no root turn ended, as when its first prompt
// has not yet begun its turn, is refused its restore at once, as busy,
// nothing waited for and nothing restored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_of_a_session_held_with_no_ended_turn_is_refused_at_once() {
    let harness = Harness::start_with_undo(&making()).await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    let _held = harness.daemon.registry().worker_for(session_id);
    let act = SessionUndoParams {
        plan: Some("a digest no plan has".to_owned()),
        ..undo(
            session_id,
            UndoTarget::Turn(oath_core::ids::TurnId::generate()),
        )
    };
    let asked = Instant::now();
    let (refused, why) = code(ask(&client, act).await.unwrap_err());
    assert_eq!(refused, ProtocolErrorCode::Conflict, "{why}");
    assert!(why.contains("busy"), "{why}");
    assert!(
        asked.elapsed() < Duration::from_secs(5),
        "refused at once, not after the wait: {:?}",
        asked.elapsed()
    );
    assert_eq!(journals(&harness), 0, "nothing restored");
    harness.stop().await;
}
