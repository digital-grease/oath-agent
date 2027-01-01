//! Approvals and tool calls as an editor sees them, over the real socket.
//!
//! A question reaches the session's clients as it is raised, naming the tool
//! call it stalls, and its end reaches them however it ends. A client may say
//! it presented a question, which changes nothing about it, and an answer
//! records the client that gave it, by the name it gave at connection, which
//! authorizes nothing. A patch's diff can be fetched from its operation's
//! ending.

use crate::common;

use std::path::{Path, PathBuf};

use common::{Harness, wait_for};
use oath_core::ids::{ApprovalRequestId, ArtifactId, SessionId};
use oath_protocol::client::{Client, ClientError, EventStream};
use oath_protocol::command::{
    ApprovalPresentParams, ApprovalResolveParams, ArtifactGetParams, Request, Response,
    SessionAttachParams, SessionCancelParams, SessionCreateParams, SessionPromptParams,
};
use oath_protocol::dto::ApprovalAnswer;
use oath_protocol::envelope::EventFrame;
use oath_protocol::error::ProtocolErrorCode;
use oath_store::{EventQuery, EventStore as _};

/// The name the editor adapter gives itself.
const EDITOR: &str = "oath acp";

/// Reads `notes.txt` once per prompt, then answers.
fn reads_notes(prompts: usize) -> String {
    let mut turns = Vec::new();
    for _ in 0..prompts {
        turns.push(serde_json::json!({
            "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                        "arguments": "{\"path\":\"notes.txt\"}" }],
        }));
        turns.push(serde_json::json!({
            "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": "read it" }],
        }));
    }
    serde_json::json!({ "turns": turns }).to_string()
}

/// A folder beside the daemon's own, holding `notes.txt`, whose project
/// policy makes every read ask first.
fn asking_folder(harness: &Harness, name: &str) -> PathBuf {
    let dir = harness
        .data_dir()
        .parent()
        .expect("the harness's directory")
        .join(name);
    std::fs::create_dir_all(dir.join(".oath/policies")).unwrap();
    std::fs::write(dir.join("notes.txt"), "hello\n").unwrap();
    std::fs::write(
        dir.join(".oath/policies/ask.toml"),
        "schema_version = 1\n[[rule]]\neffect = \"require_approval\"\n\
         capability = \"filesystem.read\"\n",
    )
    .unwrap();
    dir
}

async fn editor(harness: &Harness) -> (Client, EventStream) {
    Client::connect(&harness.endpoint, EDITOR, Vec::new())
        .await
        .expect("connect as the editor adapter")
}

/// Trust `folder`, as its person does, so its project's rule that reads ask
/// first is heard.
async fn trust(client: &Client, folder: &Path) {
    let trusted = client
        .call(Request::WorkspaceTrust(
            oath_protocol::command::WorkspaceTrustParams {
                path: folder.to_str().unwrap().to_owned(),
            },
        ))
        .await
        .unwrap();
    assert!(matches!(trusted, Response::WorkspaceTrust(_)));
}

async fn open_in(client: &Client, workspace: &Path) -> SessionId {
    let Response::SessionCreate(created) = client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "work on the open folder".into(),
            workspace: Some(workspace.to_str().unwrap().to_owned()),
        }))
        .await
        .unwrap()
    else {
        panic!("not a session")
    };
    let session_id = created.session.session_id;
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .unwrap();
    session_id
}

async fn prompt(client: &Client, session_id: SessionId, text: &str) {
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: text.into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .expect("the prompt is answered");
}

async fn next(events: &mut EventStream, session_id: SessionId, event: &str) -> EventFrame {
    wait_for(events, |frame| {
        frame.session_id == Some(session_id) && frame.event.as_str() == event
    })
    .await
}

fn approval_of(frame: &EventFrame) -> ApprovalRequestId {
    serde_json::from_value(frame.data["approval_id"].clone()).expect("an approval id")
}

fn code(error: ClientError) -> ProtocolErrorCode {
    match error {
        ClientError::Server(error) => error.code,
        other => panic!("not a protocol error: {other:?}"),
    }
}

// A question whose time passed before its person answered takes no answer, and the turn that waited for it goes on
// without one rather than wait for good. A snapshot says which of the two a turn does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_comes_too_late_lets_its_turn_go_on() {
    let harness = Harness::start_reading_projects(&reads_notes(1)).await;
    let folder = asking_folder(&harness, "late");
    let (client, mut events) = editor(&harness).await;
    trust(&client, &folder).await;
    let session = open_in(&client, &folder).await;
    prompt(&client, session, "read notes.txt").await;
    let asked = next(&mut events, session, "approval.requested").await;
    let (watcher, _frames) = editor(&harness).await;
    let waits = async || {
        let Response::SessionAttach(attached) = watcher
            .call(Request::SessionAttach(SessionAttachParams {
                session_id: session,
                cursor: None,
            }))
            .await
            .unwrap()
        else {
            panic!("a snapshot");
        };
        attached.snapshot.turn_waits
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while waits().await != Some(true) {
        assert!(std::time::Instant::now() < deadline, "it never waited");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let changed = rusqlite::Connection::open(oath_store::paths::database_path(&harness.data_dir()))
        .unwrap()
        .execute(
            "UPDATE approval_requests SET expires_at = '2000-01-01T00:00:00Z' WHERE status = 'PENDING'",
            [],
        )
        .unwrap();
    assert_eq!(changed, 1);
    let refused = client
        .call(Request::ApprovalResolve(ApprovalResolveParams {
            approval_id: approval_of(&asked),
            answer: ApprovalAnswer::AllowedOnce,
        }))
        .await
        .unwrap_err();
    assert!(
        refused.to_string().contains("no longer pending"),
        "{refused}"
    );
    next(&mut events, session, "approval.expired").await;
    loop {
        let ended = next(&mut events, session, "turn.completed").await;
        if ended.data["outcome"] != "WAITING" {
            break;
        }
    }
    assert_eq!(waits().await, None, "none is at work");
    harness.stop().await;
}

fn store(harness: &Harness) -> std::sync::Arc<oath_store::Database> {
    std::sync::Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(
            oath_store::paths::database_path(&harness.data_dir()),
        ))
        .unwrap(),
    )
}

fn recorded(harness: &Harness, session_id: SessionId) -> Vec<oath_core::event::EventEnvelope> {
    oath_store::SqliteEventStore::new(store(harness), std::sync::Arc::default())
        .read(&EventQuery::for_session(session_id))
        .unwrap()
}

// An editor learns a question from `approval.requested`, which names the tool
// call it stalls; saying it presented the question changes nothing about it;
// and an answer through the editor records the editor as the client that gave
// it, on the request and on the frame every client of the session is sent. The
// name is a record, not authority.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_question_reaches_the_editor_and_its_answer_records_the_editor() {
    let harness = Harness::start_reading_projects(&reads_notes(1)).await;
    let folder = asking_folder(&harness, "asking");
    let (client, mut events) = editor(&harness).await;
    trust(&client, &folder).await;
    let session_id = open_in(&client, &folder).await;
    prompt(&client, session_id, "read notes.txt").await;

    let call = next(&mut events, session_id, "tool.call.requested").await;
    let asked = next(&mut events, session_id, "approval.requested").await;
    assert_eq!(
        asked.data["operation_id"], call.data["operation_id"],
        "{asked:?}"
    );
    assert_eq!(asked.data["capability"], "filesystem.read");
    assert!(
        asked.data["resource"]
            .as_str()
            .unwrap()
            .starts_with("workspace ")
    );
    assert!(!asked.data["reason"].as_str().unwrap().is_empty());
    assert!(asked.data["risk"].is_string());
    assert!(asked.data["expires_at"].is_string());
    // What a person is shown, and never whose authority or which host path.
    for withheld in ["principal_id", "resource_scope", "grant_id"] {
        assert!(asked.data.get(withheld).is_none(), "{withheld}: {asked:?}");
    }
    let approval_id = approval_of(&asked);

    let presented = client
        .call(Request::ApprovalPresent(ApprovalPresentParams {
            approval_id,
        }))
        .await
        .unwrap();
    assert!(matches!(presented, Response::ApprovalPresent));
    let request =
        oath_store::repository::approval::get(&store(&harness).reader().unwrap(), approval_id)
            .unwrap()
            .unwrap();
    assert_eq!(
        request.status,
        oath_core::capability::ApprovalStatus::Pending,
        "presenting answers nothing"
    );

    client
        .call(Request::ApprovalResolve(ApprovalResolveParams {
            approval_id,
            answer: ApprovalAnswer::AllowedTask,
        }))
        .await
        .unwrap();
    let granted = next(&mut events, session_id, "approval.granted").await;
    assert_eq!(approval_of(&granted), approval_id);
    assert_eq!(granted.data["resolution"], "ALLOWED_TASK");
    assert_eq!(granted.data["resolved_via"], EDITOR);
    // The call it stalled runs once answered.
    let done = next(&mut events, session_id, "operation.completed").await;
    assert_eq!(done.data["operation_id"], call.data["operation_id"]);

    let request =
        oath_store::repository::approval::get(&store(&harness).reader().unwrap(), approval_id)
            .unwrap()
            .unwrap();
    assert_eq!(request.resolved_via.as_deref(), Some(EDITOR));
    let presentations: Vec<_> = recorded(&harness, session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            oath_core::event::DomainEvent::ApprovalPresented(p) => Some(p),
            _ => None,
        })
        .collect();
    assert_eq!(presentations.len(), 1);
    assert_eq!(presentations[0].approval_id, approval_id);
    assert_eq!(presentations[0].presented_via.as_deref(), Some(EDITOR));
    // A client's account of itself is not sent to other clients.
    assert!(
        common::drain(&mut events)
            .iter()
            .all(|frame| frame.event.as_str() != "approval.presented")
    );

    // A question no longer pending is not presented.
    let late = client
        .call(Request::ApprovalPresent(ApprovalPresentParams {
            approval_id,
        }))
        .await
        .unwrap_err();
    assert_eq!(code(late), ProtocolErrorCode::Conflict);
    harness.stop().await;
}

// A question that ends without a yes still reaches the session's clients, so an
// editor takes it down: refused, with the client that refused it, or withdrawn
// when the turn waiting on it is cancelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_question_that_ends_without_a_yes_reaches_the_editor_too() {
    let harness = Harness::start_reading_projects(&reads_notes(2)).await;
    let folder = asking_folder(&harness, "asking");
    let (client, mut events) = editor(&harness).await;
    trust(&client, &folder).await;

    let refused = open_in(&client, &folder).await;
    prompt(&client, refused, "read notes.txt").await;
    let asked = next(&mut events, refused, "approval.requested").await;
    client
        .call(Request::ApprovalResolve(ApprovalResolveParams {
            approval_id: approval_of(&asked),
            answer: ApprovalAnswer::Denied,
        }))
        .await
        .unwrap();
    let denied = next(&mut events, refused, "approval.denied").await;
    assert_eq!(approval_of(&denied), approval_of(&asked));
    assert_eq!(denied.data["resolved_via"], EDITOR);
    // The denied turn goes on in the background and takes the script's next
    // answer; it ends before another session asks the same scripted model
    // for one, or under load the second session could take it and never ask
    // (found).
    next(&mut events, refused, "turn.completed").await;

    let withdrawn = open_in(&client, &folder).await;
    prompt(&client, withdrawn, "read notes.txt").await;
    let asked = next(&mut events, withdrawn, "approval.requested").await;
    client
        .call(Request::SessionCancel(SessionCancelParams {
            session_id: withdrawn,
            reason: None,
            turn_id: None,
            message: None,
        }))
        .await
        .unwrap();
    let cancelled = next(&mut events, withdrawn, "approval.cancelled").await;
    assert_eq!(approval_of(&cancelled), approval_of(&asked));
    harness.stop().await;
}

// A patch shows as a diff, which a client fetches from the artifacts its
// operation's ending names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_patch_names_its_diff_for_the_editor_to_show() {
    let script = serde_json::json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
          "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "patch",
                      "arguments": serde_json::json!({
                          "path": "notes.txt",
                          "operations": [{ "op": "REPLACE_RANGE", "first_line": 1,
                                           "last_line": 1, "content": "goodbye\n" }]
                      }).to_string() }] },
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "changed it" }] }
    ]})
    .to_string();
    let harness = Harness::start_with(&script).await;
    std::fs::write(harness.workspace().join("notes.txt"), "hello\n").unwrap();
    let (client, mut events) = editor(&harness).await;
    let Response::SessionCreate(created) = client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "edit".into(),
            workspace: None,
        }))
        .await
        .unwrap()
    else {
        panic!("not a session")
    };
    let session_id = created.session.session_id;
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .unwrap();
    prompt(&client, session_id, "say goodbye").await;

    let done = next(&mut events, session_id, "operation.completed").await;
    let artifacts: Vec<ArtifactId> =
        serde_json::from_value(done.data["artifacts"].clone()).expect("the operation's artifacts");
    let mut diffs = Vec::new();
    for artifact_id in artifacts {
        let Response::ArtifactGet(got) = client
            .call(Request::ArtifactGet(ArtifactGetParams {
                artifact_id,
                line_range: Some((1, 20)),
                byte_range: None,
            }))
            .await
            .unwrap()
        else {
            panic!("not an artifact")
        };
        if got.artifact.mime_type == "text/x-diff" {
            diffs.push(got.lines.join("\n"));
        }
    }
    let [diff] = diffs.as_slice() else {
        panic!("one diff: {diffs:?}")
    };
    assert!(
        diff.contains("-hello") && diff.contains("+goodbye"),
        "{diff}"
    );
    harness.stop().await;
}

// A client's name is recorded with what it answers, so one the host could not
// record as given is refused when the client connects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_name_the_host_could_not_record_is_refused() {
    let harness = Harness::start().await;
    for name in ["oath\nacp".to_owned(), "x".repeat(129)] {
        let refused = Client::connect(&harness.endpoint, &name, Vec::new())
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(code(refused), ProtocolErrorCode::InvalidRequest, "{name:?}");
    }
    Client::connect(&harness.endpoint, &"x".repeat(128), Vec::new())
        .await
        .expect("a long name within the bound");
    harness.stop().await;
}
