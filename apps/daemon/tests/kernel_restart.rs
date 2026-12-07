//! Restarting a session's Python kernel over the real socket.
//!
//! The identified person's act on their own session, answered at once. This
//! daemon runs no Python, so no kernel is ever running: a plain restart
//! answers that none is, and a clean one sets aside what is saved, which
//! here is nothing. An unknown session is not found, and an archived or a
//! deleted one, which has no kernel, is refused as a conflict. A connection
//! with no peer identity is refused with every other act on authority
//! (`authority_methods`), and the restart of a running kernel is the
//! runtime's (`oath-runtime`'s `kernel_restart`) and the command line's.

use crate::common;

use common::Harness;
use oath_core::ids::SessionId;
use oath_protocol::client::{Client, ClientError};
use oath_protocol::command::{
    KernelRestartParams, KernelRestartResult, Request, Response, SessionArchiveParams,
    SessionCreateParams, SessionDeleteParams, SessionPromptParams,
};
use oath_protocol::error::ProtocolErrorCode;

async fn session(client: &Client) -> SessionId {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "a kernel to restart".into(),
            workspace: None,
        }))
        .await
        .expect("create")
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    }
}

async fn restart(
    client: &Client,
    session_id: SessionId,
    clean: bool,
) -> Result<KernelRestartResult, ClientError> {
    client
        .call(Request::KernelRestart(KernelRestartParams {
            session_id,
            clean,
        }))
        .await
        .map(|response| match response {
            Response::KernelRestart(result) => result,
            other => panic!("{other:?}"),
        })
}

fn code(error: ClientError) -> (ProtocolErrorCode, String) {
    match error {
        ClientError::Server(error) => (error.code, error.message),
        other => panic!("not a protocol error: {other:?}"),
    }
}

// With no kernel running, a plain restart answers that none is and a clean one
// that nothing was saved to set aside; neither records an event, and the
// session takes its next prompt as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_with_no_kernel_running_answers_that_none_is() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    for clean in [false, true] {
        let answered = restart(&client, session_id, clean).await.unwrap();
        assert_eq!(
            answered,
            KernelRestartResult {
                kernel_id: None,
                saved: false,
                kept: 0,
                skipped: 0,
                stopped: false,
                discarded: false,
                discarded_snapshot_id: None,
                interrupted_operation_id: None,
            }
        );
    }
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "hello".into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .expect("the session goes on");
    harness.stop().await;
}

// An unknown session is `NOT_FOUND`; an archived one and a deleted one have no
// kernel and are refused as conflicts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_of_an_unknown_archived_or_deleted_session_is_refused() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let (unknown, _) = code(
        restart(&client, SessionId::generate(), false)
            .await
            .unwrap_err(),
    );
    assert_eq!(unknown, ProtocolErrorCode::NotFound);

    let session_id = session(&client).await;
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "hello".into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .expect("a turn, so it can be archived");
    client
        .call(Request::SessionArchive(SessionArchiveParams { session_id }))
        .await
        .expect("archive");
    let (archived, says) = code(restart(&client, session_id, false).await.unwrap_err());
    assert_eq!(archived, ProtocolErrorCode::Conflict);
    assert!(says.contains("archived"), "{says}");

    let doomed = session(&client).await;
    client
        .call(Request::SessionDelete(SessionDeleteParams {
            session_id: doomed,
            confirm: true,
        }))
        .await
        .expect("delete");
    let (deleted, says) = code(restart(&client, doomed, true).await.unwrap_err());
    assert_eq!(deleted, ProtocolErrorCode::Conflict);
    assert!(says.contains("deleted"), "{says}");
    harness.stop().await;
}
