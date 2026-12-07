//! Pausing, archiving and unarchiving a session over the real socket.
//!
//! Each is the identified person's act on their own session. A pause is
//! answered at once, outlives the daemon, and holds the session until the
//! person's `session.resume`; no daemon resumes it at its start. An archive
//! hides the session from the person's listing while its snapshot still
//! reads, and an unarchive restores what it was. Every lifecycle event
//! reaches a client that follows the session.

use crate::common;

use common::Harness;
use oath_core::ids::SessionId;
use oath_protocol::client::{Client, ClientError};
use oath_protocol::command::{
    Request, Response, SessionArchiveParams, SessionAttachParams, SessionCreateParams,
    SessionDetachParams, SessionListParams, SessionPauseParams, SessionPromptParams,
    SessionResumeParams, SessionUnarchiveParams,
};
use oath_protocol::dto::{SessionSnapshot, SessionState};
use oath_protocol::error::ProtocolErrorCode;

async fn session(client: &Client) -> SessionId {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "the lifecycle".into(),
            workspace: None,
        }))
        .await
        .expect("create")
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    }
}

async fn snapshot(client: &Client, session_id: SessionId) -> SessionSnapshot {
    let attached = client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
    client
        .call(Request::SessionDetach(SessionDetachParams { session_id }))
        .await
        .expect("detach");
    match attached {
        Response::SessionAttach(result) => result.snapshot,
        other => panic!("{other:?}"),
    }
}

async fn listed(client: &Client, archived: bool) -> Vec<SessionId> {
    match client
        .call(Request::SessionList(SessionListParams {
            archived,
            ..SessionListParams::default()
        }))
        .await
        .expect("list")
    {
        Response::SessionList(result) => result.sessions.iter().map(|s| s.session_id).collect(),
        other => panic!("{other:?}"),
    }
}

async fn prompt(client: &Client, session_id: SessionId) -> Result<Response, ClientError> {
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "hello".into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
}

fn refused(error: ClientError, says: &str) {
    match error {
        ClientError::Server(error) => {
            assert_eq!(error.code, ProtocolErrorCode::Conflict);
            assert!(error.message.contains(says), "{}", error.message);
        }
        other => panic!("not a protocol error: {other:?}"),
    }
}

// A pause over the socket is answered with the session's status and reaches a
// client following it; a prompt is refused while it holds, a restarted daemon
// resumes nothing of it, and the person's `session.resume` makes it active
// again, after which it takes a turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pause_holds_the_session_across_a_restart_until_the_persons_resume() {
    let harness = Harness::start().await;
    let (client, mut events) = harness.client().await;
    let session_id = session(&client).await;
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");

    let Response::SessionPause(paused) = client
        .call(Request::SessionPause(SessionPauseParams { session_id }))
        .await
        .expect("pause")
    else {
        panic!("not a pause's answer");
    };
    assert_eq!(paused.status, SessionState::Paused);
    common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id) && frame.event.as_str() == "session.paused"
    })
    .await;
    refused(prompt(&client, session_id).await.unwrap_err(), "paused");
    refused(
        client
            .call(Request::SessionPause(SessionPauseParams { session_id }))
            .await
            .unwrap_err(),
        "only an active session is paused",
    );
    drop(events);
    client.close().await;

    let harness = harness.restart_with(common::ANSWERS).await;
    let (client, _events) = harness.client().await;
    assert_eq!(
        snapshot(&client, session_id).await.session.status,
        SessionState::Paused,
        "the pause outlived its daemon, which resumed nothing of it"
    );

    let Response::SessionResume = client
        .call(Request::SessionResume(SessionResumeParams {
            session_id,
            intent: None,
        }))
        .await
        .expect("resume")
    else {
        panic!("not a resume's answer");
    };
    assert_eq!(
        snapshot(&client, session_id).await.session.status,
        SessionState::Active
    );
    prompt(&client, session_id)
        .await
        .expect("an active session takes a prompt");
    harness.stop().await;
}

// An archive over the socket names what the session was; the person's listing
// hides it unless asked, its snapshot still reads, it takes no prompt, and an
// unarchive restores it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_archive_hides_the_session_and_an_unarchive_restores_it() {
    let harness = Harness::start().await;
    let (client, mut events) = harness.client().await;
    let kept = session(&client).await;
    let session_id = session(&client).await;
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
    prompt(&client, session_id).await.expect("prompt");
    common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id) && frame.event.as_str() == "turn.completed"
    })
    .await;

    let Response::SessionArchive(archived) = client
        .call(Request::SessionArchive(SessionArchiveParams { session_id }))
        .await
        .expect("archive")
    else {
        panic!("not an archive's answer");
    };
    assert_eq!(archived.archived_from, SessionState::Active);
    common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id) && frame.event.as_str() == "session.archived"
    })
    .await;
    assert_eq!(listed(&client, false).await, vec![kept]);
    let all = listed(&client, true).await;
    assert!(all.contains(&session_id) && all.contains(&kept), "{all:?}");
    let read = snapshot(&client, session_id).await;
    assert_eq!(read.session.status, SessionState::Archived);
    assert!(read.root_task.is_some(), "it stays inspectable");
    // Reading the snapshot detached; follow the session again.
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach again");
    refused(prompt(&client, session_id).await.unwrap_err(), "archived");
    refused(
        client
            .call(Request::SessionArchive(SessionArchiveParams { session_id }))
            .await
            .unwrap_err(),
        "archived already",
    );

    let Response::SessionUnarchive(unarchived) = client
        .call(Request::SessionUnarchive(SessionUnarchiveParams {
            session_id,
        }))
        .await
        .expect("unarchive")
    else {
        panic!("not an unarchive's answer");
    };
    assert_eq!(unarchived.status, SessionState::Active);
    common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id) && frame.event.as_str() == "session.unarchived"
    })
    .await;
    let mut listed_again = listed(&client, false).await;
    listed_again.sort();
    let mut both = vec![kept, session_id];
    both.sort();
    assert_eq!(listed_again, both);
    refused(
        client
            .call(Request::SessionUnarchive(SessionUnarchiveParams {
                session_id,
            }))
            .await
            .unwrap_err(),
        "only an archived session is unarchived",
    );
    harness.stop().await;
}

// An unknown session is not found, for each of the three.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lifecycle_act_on_an_unknown_session_is_not_found() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = SessionId::generate();
    for request in [
        Request::SessionPause(SessionPauseParams { session_id }),
        Request::SessionArchive(SessionArchiveParams { session_id }),
        Request::SessionUnarchive(SessionUnarchiveParams { session_id }),
    ] {
        match client.call(request).await.unwrap_err() {
            ClientError::Server(error) => assert_eq!(error.code, ProtocolErrorCode::NotFound),
            other => panic!("not a protocol error: {other:?}"),
        }
    }
    harness.stop().await;
}
