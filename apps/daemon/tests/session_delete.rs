//! Deleting a session over the real socket.
//!
//! The identified person's act on their own session. A request that does
//! not confirm removes nothing and says what would go; one that does
//! deletes the session through its worker, tells a client following it,
//! and the daemon holds nothing of it afterwards: it is not listed, not
//! attached, and its turn is not resumed at the daemon's next start.

use crate::common;

use common::Harness;
use oath_core::ids::SessionId;
use oath_protocol::client::{Client, ClientError};
use oath_protocol::command::{
    Request, Response, SessionAttachParams, SessionCreateParams, SessionDeleteParams,
    SessionDeleteResult, SessionListParams, SessionPromptParams,
};
use oath_protocol::error::ProtocolErrorCode;

async fn session(client: &Client) -> SessionId {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "to be deleted".into(),
            workspace: None,
        }))
        .await
        .expect("create")
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    }
}

async fn delete(client: &Client, session_id: SessionId, confirm: bool) -> SessionDeleteResult {
    match client
        .call(Request::SessionDelete(SessionDeleteParams {
            session_id,
            confirm,
        }))
        .await
        .expect("delete")
    {
        Response::SessionDelete(result) => *result,
        other => panic!("{other:?}"),
    }
}

async fn listed(client: &Client) -> Vec<SessionId> {
    match client
        .call(Request::SessionList(SessionListParams {
            archived: true,
            ..SessionListParams::default()
        }))
        .await
        .expect("list")
    {
        Response::SessionList(result) => result.sessions.iter().map(|s| s.session_id).collect(),
        other => panic!("{other:?}"),
    }
}

// Without `confirm` nothing is removed, and the answer says what would be; with
// it the session is gone, a client following it is told by `session.deleted`,
// and the daemon lists, attaches and resumes nothing of it, a restart included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_session_is_gone_from_the_daemon_and_its_follower_is_told() {
    let harness = Harness::start().await;
    let (client, mut events) = harness.client().await;
    let session_id = session(&client).await;
    let survivor = session(&client).await;
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "hello".into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .expect("prompt");

    let preview = delete(&client, session_id, false).await;
    assert!(!preview.deleted);
    assert!(preview.removed.events > 0);
    assert!(
        listed(&client).await.contains(&session_id),
        "nothing was removed"
    );

    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
    let deleted = delete(&client, session_id, true).await;
    assert!(deleted.deleted);
    assert_eq!(deleted.removed.turns, preview.removed.turns);
    let told = common::wait_for(&mut events, |frame| {
        frame.event.as_str() == "session.deleted"
    })
    .await;
    assert_eq!(told.session_id, Some(session_id));
    assert_eq!(told.data["session_id"], serde_json::json!(session_id));

    assert_eq!(listed(&client).await, vec![survivor]);
    match client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
    {
        Err(ClientError::Server(error)) => assert_eq!(error.code, ProtocolErrorCode::NotFound),
        other => panic!("attached to a deleted session: {other:?}"),
    }
    drop(events);
    client.close().await;

    let harness = harness.restart_with(common::ANSWERS).await;
    let (client, _events) = harness.client().await;
    assert_eq!(listed(&client).await, vec![survivor]);
    match client
        .call(Request::SessionDelete(SessionDeleteParams {
            session_id,
            confirm: true,
        }))
        .await
    {
        Err(ClientError::Server(error)) => assert_eq!(error.code, ProtocolErrorCode::NotFound),
        other => panic!("deleted twice: {other:?}"),
    }
}
