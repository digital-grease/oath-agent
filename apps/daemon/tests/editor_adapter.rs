//! What the editor adapter reads from the host, over the real socket.
//!
//! An attach's replay ends with a frame saying so, before anything live; a
//! frame names the agent whose work it records; a waiting question names the
//! call it stalls in the snapshot as in its event; and the models a session
//! may be pinned to are listed by name.

use crate::common;

use std::path::PathBuf;

use common::{Harness, wait_for};
use oath_core::ids::SessionId;
use oath_protocol::client::{Client, EventStream};
use oath_protocol::command::{
    ModelListParams, Request, Response, SessionAttachParams, SessionCreateParams,
    SessionPromptParams, WorkspaceTrustParams,
};
use oath_protocol::cursor::EventCursor;
use oath_protocol::dto::SessionSnapshot;
use oath_protocol::envelope::EventFrame;

async fn session(client: &Client, workspace: Option<&PathBuf>) -> SessionId {
    let Response::SessionCreate(created) = client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "work in the editor".into(),
            workspace: workspace.map(|w| w.to_str().unwrap().to_owned()),
        }))
        .await
        .unwrap()
    else {
        panic!("not a session")
    };
    created.session.session_id
}

async fn attach(
    client: &Client,
    session_id: SessionId,
    cursor: Option<EventCursor>,
) -> SessionSnapshot {
    let Response::SessionAttach(attached) = client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor,
        }))
        .await
        .unwrap()
    else {
        panic!("not attached")
    };
    attached.snapshot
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
        .unwrap();
}

/// Every frame up to and including `session.caught_up` for `session_id`.
async fn replayed(events: &mut EventStream, session_id: SessionId) -> Vec<EventFrame> {
    let mut frames = Vec::new();
    loop {
        let frame = wait_for(events, |frame| frame.session_id == Some(session_id)).await;
        let done = frame.event.as_str() == "session.caught_up";
        frames.push(frame);
        if done {
            return frames;
        }
    }
}

// `session/load` must replay the whole conversation before it answers, so the
// replay's end is said, after the last replayed frame and before anything live,
// with no cursor of its own; and each frame names the agent whose work it is,
// the root's for the person's message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attach_says_when_its_replay_is_all_sent_and_each_frame_names_its_agent() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client, None).await;
    attach(&client, session_id, None).await;
    prompt(&client, session_id, "hello").await;

    let (reader, mut events) = harness.client().await;
    let snapshot = attach(&reader, session_id, Some(EventCursor::BEGINNING)).await;
    let frames = replayed(&mut events, session_id).await;
    let (marker, history) = frames.split_last().unwrap();
    assert!(
        marker.cursor.is_none(),
        "the marker is no position: {marker:?}"
    );
    assert_eq!(marker.data, serde_json::json!({}));
    let names: Vec<&str> = history.iter().map(|f| f.event.as_str()).collect();
    for expected in [
        "session.user_message.received",
        "turn.started",
        "session.assistant_message.completed",
        "turn.completed",
    ] {
        assert!(
            names.contains(&expected),
            "{expected} replayed before the end: {names:?}"
        );
    }
    assert!(history.iter().all(|frame| frame.cursor.is_some()));

    let root = snapshot
        .agents
        .iter()
        .find(|agent| agent.parent_agent_id.is_none())
        .expect("the root agent")
        .agent_id;
    let message = history
        .iter()
        .find(|f| f.event.as_str() == "session.user_message.received")
        .unwrap();
    assert_eq!(message.agent_id, Some(root));
    let wire = serde_json::to_value(message).unwrap();
    assert_eq!(wire["agent_id"], serde_json::json!(root));

    // An attach with nothing to replay says so at once.
    let (fresh, mut fresh_events) = harness.client().await;
    attach(&fresh, session_id, None).await;
    let frames = replayed(&mut fresh_events, session_id).await;
    assert_eq!(frames.len(), 1, "{frames:?}");

    // What comes after the marker is live.
    prompt(&client, session_id, "again").await;
    let live = wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id)
            && frame.event.as_str() == "session.user_message.received"
    })
    .await;
    assert_eq!(live.agent_id, Some(root));
    harness.stop().await;
}

// A question still waiting is shown in the snapshot against the call it stalls
// and the agent it is for, as `approval.requested` shows it, so an editor that
// opens the session later can show it in place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_question_names_its_call_in_the_snapshot() {
    let script = serde_json::json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
          "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                      "arguments": "{\"path\":\"notes.txt\"}" }] },
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "read it" }] }
    ]})
    .to_string();
    let harness = Harness::start_reading_projects(&script).await;
    let folder = harness.data_dir().parent().unwrap().join("asking");
    std::fs::create_dir_all(folder.join(".oath/policies")).unwrap();
    std::fs::write(folder.join("notes.txt"), "hello\n").unwrap();
    std::fs::write(
        folder.join(".oath/policies/ask.toml"),
        "schema_version = 1\n[[rule]]\neffect = \"require_approval\"\n\
         capability = \"filesystem.read\"\n",
    )
    .unwrap();
    let (client, mut events) = harness.client().await;
    client
        .call(Request::WorkspaceTrust(WorkspaceTrustParams {
            path: folder.to_str().unwrap().to_owned(),
        }))
        .await
        .unwrap();
    let session_id = session(&client, Some(&folder)).await;
    attach(&client, session_id, None).await;
    prompt(&client, session_id, "read notes.txt").await;
    let asked = wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id) && frame.event.as_str() == "approval.requested"
    })
    .await;

    let (later, _later_events) = harness.client().await;
    let snapshot = attach(&later, session_id, None).await;
    let [waiting] = snapshot.pending_approvals.as_slice() else {
        panic!("{:?}", snapshot.pending_approvals)
    };
    assert_eq!(
        serde_json::json!(waiting.operation_id),
        asked.data["operation_id"]
    );
    assert_eq!(serde_json::json!(waiting.agent_id), asked.data["agent_id"]);
    // The snapshot's question and its frame each say what its call sends,
    // joined by its operation; and `approval.inspect` reads it whole, the
    // question as the snapshot shows it.
    let recorded = "{\"path\":\"notes.txt\"}";
    assert_eq!(
        waiting.arguments,
        Some(oath_protocol::dto::ApprovalArguments::Inline {
            text: recorded.to_owned()
        })
    );
    assert_eq!(
        asked.data["arguments"],
        serde_json::json!({ "text": recorded })
    );
    let Response::ApprovalInspect(inspected) = later
        .call(Request::ApprovalInspect(
            oath_protocol::command::ApprovalInspectParams {
                approval_id: waiting.approval_id,
            },
        ))
        .await
        .unwrap()
    else {
        panic!("not an inspection")
    };
    assert!(inspected.pending);
    assert_eq!(&inspected.approval, waiting);
    let sends = inspected.sends.expect("what its call sends");
    assert_eq!(sends.text, recorded);
    assert_eq!(sends.size, recorded.len() as u64);
    assert_eq!(sends.omitted, 0);
    // One the host does not hold is answered as not found.
    let unknown = later
        .call(Request::ApprovalInspect(
            oath_protocol::command::ApprovalInspectParams {
                approval_id: oath_core::ids::ApprovalRequestId::generate(),
            },
        ))
        .await
        .unwrap_err();
    assert!(
        matches!(&unknown, oath_protocol::client::ClientError::Server(e)
            if e.code == oath_protocol::ProtocolErrorCode::NotFound),
        "{unknown:?}"
    );
    harness.stop().await;
}

// The models a person may pin a session to, by the name a pin names, and
// nothing of where they are deployed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_models_a_session_may_be_pinned_to_are_listed_by_name() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let Response::ModelList(listed) = client
        .call(Request::ModelList(ModelListParams {}))
        .await
        .unwrap()
    else {
        panic!("not a listing")
    };
    let names: Vec<&str> = listed.models.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["scripted"], "{listed:?}");
    let wire = serde_json::to_value(&listed.models[0]).unwrap();
    let keys: Vec<&str> = wire
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    // What it takes, and whose it is, beside its name; a speed only where it has more than one.
    assert_eq!(
        keys,
        ["name", "family", "version", "reasoning", "providers"]
    );
    assert_eq!(wire["reasoning"][0], "OFF", "lowest first: {wire}");
    assert_eq!(wire["providers"], serde_json::json!(["SCRIPTED"]));
    harness.stop().await;
}

// A call whose arguments were too large to record inline is asked about by its
// artifact and preview, on the frame and in the snapshot alike, and
// `approval.inspect` reads it whole from the artifact; a question of another
// principal's is answered as one the host does not hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_calls_question_names_its_artifact_and_is_read_whole() {
    let content = "x".repeat(oath_core::event::MAX_INLINE_CONTENT_BYTES + 100);
    let arguments = serde_json::json!({
        "path": "big.txt",
        "operations": [{ "op": "CREATE_FILE", "content": content }]
    })
    .to_string();
    let script = serde_json::json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
          "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "patch",
                      "arguments": arguments }] },
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "wrote it" }] }
    ]})
    .to_string();
    let harness = Harness::start_reading_projects(&script).await;
    let folder = harness.data_dir().parent().unwrap().join("asking");
    std::fs::create_dir_all(folder.join(".oath/policies")).unwrap();
    std::fs::write(
        folder.join(".oath/policies/ask.toml"),
        "schema_version = 1\n[[rule]]\neffect = \"require_approval\"\n\
         capability = \"filesystem.create\"\n",
    )
    .unwrap();
    let (client, mut events) = harness.client().await;
    client
        .call(Request::WorkspaceTrust(WorkspaceTrustParams {
            path: folder.to_str().unwrap().to_owned(),
        }))
        .await
        .unwrap();
    let session_id = session(&client, Some(&folder)).await;
    attach(&client, session_id, None).await;
    prompt(&client, session_id, "write big.txt").await;
    let asked = wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id) && frame.event.as_str() == "approval.requested"
    })
    .await;
    let artifact = asked.data["arguments"]["artifact_id"].clone();
    assert!(artifact.is_string(), "{:?}", asked.data);
    assert!(asked.data["arguments"]["preview"].is_string());

    let (later, _later_events) = harness.client().await;
    let snapshot = attach(&later, session_id, None).await;
    let [waiting] = snapshot.pending_approvals.as_slice() else {
        panic!("{:?}", snapshot.pending_approvals)
    };
    let Some(oath_protocol::dto::ApprovalArguments::Stored { artifact_id, .. }) =
        &waiting.arguments
    else {
        panic!("{:?}", waiting.arguments)
    };
    assert_eq!(serde_json::json!(artifact_id), artifact);
    let Response::ApprovalInspect(inspected) = later
        .call(Request::ApprovalInspect(
            oath_protocol::command::ApprovalInspectParams {
                approval_id: waiting.approval_id,
            },
        ))
        .await
        .unwrap()
    else {
        panic!("not an inspection")
    };
    let sends = inspected.sends.expect("what its call sends");
    assert_eq!(sends.text, arguments, "read whole from its artifact");
    assert_eq!(sends.size, arguments.len() as u64);
    assert_eq!(sends.omitted, 0);
    assert_eq!(sends.artifact_id, Some(*artifact_id));
    // And what it would do, before it does it.
    let change = inspected.change.expect("what it would change");
    assert_eq!(change.path, "big.txt");
    assert!(change.creates && !change.deletes);
    assert!(change.diff.contains("+++ b/big.txt"), "{}", change.diff);
    assert_eq!(sends.tool.as_deref(), Some("patch"));
    assert!(!folder.join("big.txt").exists());

    // Another principal's question is answered as one the host does not
    // hold, by the function the socket and the command line share.
    let db = std::sync::Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(
            oath_store::paths::database_path(&harness.data_dir()),
        ))
        .unwrap(),
    );
    let ledger = oath_store::SqliteEventStore::new(
        std::sync::Arc::clone(&db),
        std::sync::Arc::new(oath_core::event::UpcasterRegistry::builtin()),
    );
    let artifacts = oath_store::artifact::LocalCasArtifactStore::open(
        oath_store::paths::artifact_root(&harness.data_dir()),
        std::sync::Arc::clone(&db),
        std::sync::Arc::new(oath_core::time::SystemClock),
    )
    .unwrap();
    let theirs = oath_daemon::inspect::approval(
        &db,
        &ledger,
        &artifacts,
        Some(&harness.data_dir()),
        oath_core::ids::PrincipalId::generate(),
        waiting.approval_id,
    );
    assert!(
        matches!(
            theirs,
            Err(oath_daemon::DaemonError::Store(
                oath_store::StoreError::NotFound { .. }
            ))
        ),
        "{theirs:?}"
    );
    let mine = oath_daemon::inspect::approval(
        &db,
        &ledger,
        &artifacts,
        Some(&harness.data_dir()),
        oath_core::principal::LOCAL_USER,
        waiting.approval_id,
    )
    .unwrap();
    assert_eq!(mine.sends.unwrap().text, arguments);
    harness.stop().await;
}
