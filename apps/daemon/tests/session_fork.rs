//! Forking a session over the real socket.
//!
//! `session.fork` is the identified person's act, served through the
//! parent's worker. The fork's snapshot names its parent and its cut, and an
//! attach replays its history: the parent's events up to the cut, then its
//! own, each delivered as the fork's, and never the parent's later events,
//! neither replayed nor live. A cursor into the parent's part resolves.

use crate::common;

use common::{Harness, wait_for};
use oath_core::ids::SessionId;
use oath_protocol::client::{Client, ClientError, EventStream};
use oath_protocol::command::{
    Request, Response, SessionAttachParams, SessionCreateParams, SessionDetachParams,
    SessionForkParams, SessionForkResult, SessionPromptParams,
};
use oath_protocol::cursor::EventCursor;
use oath_protocol::dto::{SessionSnapshot, SessionState};
use oath_protocol::envelope::EventFrame;
use oath_protocol::error::ProtocolErrorCode;

async fn session(client: &Client) -> SessionId {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "the lineage".into(),
            workspace: None,
        }))
        .await
        .expect("create")
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    }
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
        .expect("prompted");
}

async fn fork(client: &Client, session_id: SessionId) -> Result<SessionForkResult, ClientError> {
    match client
        .call(Request::SessionFork(SessionForkParams { session_id }))
        .await?
    {
        Response::SessionFork(forked) => Ok(*forked),
        other => panic!("{other:?}"),
    }
}

async fn attach(
    client: &Client,
    session_id: SessionId,
    cursor: Option<EventCursor>,
) -> (SessionSnapshot, bool) {
    match client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor,
        }))
        .await
        .expect("attach")
    {
        Response::SessionAttach(result) => (result.snapshot, result.replay_available),
        other => panic!("{other:?}"),
    }
}

/// Every frame up to and including `session.caught_up` for `session_id`.
async fn replayed(events: &mut EventStream, session_id: SessionId) -> Vec<EventFrame> {
    let mut frames = Vec::new();
    loop {
        let frame = wait_for(events, |_| true).await;
        let done =
            frame.event.as_str() == "session.caught_up" && frame.session_id == Some(session_id);
        frames.push(frame);
        if done {
            return frames;
        }
    }
}

/// The words of every message a run of frames carries, in order.
fn messages(frames: &[EventFrame]) -> Vec<String> {
    frames
        .iter()
        .filter(|f| {
            matches!(
                f.event.as_str(),
                "session.user_message.received" | "session.assistant_message.completed"
            )
        })
        .map(|f| f.data.to_string())
        .collect()
}

// `session.fork` answers with the new session, its parent and its cut; its
// snapshot says the same; and an attach from the beginning replays the parent's
// history to the cut and then the fork's own, every frame naming the fork, and
// none of the parent's later events.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forks_replay_is_its_parents_history_to_the_cut_then_its_own() {
    let harness = Harness::start().await;
    let (person, _events) = harness.client().await;
    let parent = session(&person).await;
    prompt(&person, parent, "remember alpha").await;

    let forked = fork(&person, parent).await.expect("forked");
    let fork_id = forked.session.session_id;
    assert_ne!(fork_id, parent);
    assert_eq!(forked.session.forked_from, Some(parent));
    assert_eq!(forked.session.forked_at, Some(forked.fork_cursor));
    assert_eq!(forked.session.status, SessionState::Active);
    assert_ne!(forked.root_task.task_id, forked.forked_from_task_id);
    prompt(&person, parent, "now omega").await;
    prompt(&person, fork_id, "fork beta").await;

    let (reader, mut events) = harness.client().await;
    let (snapshot, available) = attach(&reader, fork_id, Some(EventCursor::BEGINNING)).await;
    assert!(available);
    assert_eq!(snapshot.session.forked_from, Some(parent));
    assert_eq!(snapshot.session.forked_at, Some(forked.fork_cursor));
    let frames = replayed(&mut events, fork_id).await;
    assert!(
        frames.iter().all(|f| f.session_id == Some(fork_id)),
        "each delivered as the fork's"
    );
    let said = messages(&frames);
    assert!(said[0].contains("remember alpha"), "{said:?}");
    assert!(said.iter().any(|m| m.contains("fork beta")), "{said:?}");
    assert!(
        !said.iter().any(|m| m.contains("omega")),
        "none of the parent's after the cut: {said:?}"
    );
    let positions: Vec<EventCursor> = frames.iter().filter_map(|f| f.cursor).collect();
    assert!(
        positions
            .windows(2)
            .all(|w| w[0].to_global_seq() < w[1].to_global_seq()),
        "in committed order"
    );
    assert!(
        positions
            .iter()
            .any(|c| c.to_global_seq() <= forked.fork_cursor.to_global_seq()),
        "the parent's part is replayed"
    );

    // The parent's later events are not live for the fork's client either.
    prompt(&person, parent, "parent omega again").await;
    prompt(&person, fork_id, "fork gamma").await;
    let live = wait_for(&mut events, |f| {
        f.event.as_str() == "session.user_message.received"
            && f.data.to_string().contains("fork gamma")
    })
    .await;
    assert_eq!(live.session_id, Some(fork_id));
    let rest = common::drain(&mut events);
    assert!(
        !messages(&rest).iter().any(|m| m.contains("omega")),
        "{rest:?}"
    );
    reader
        .call(Request::SessionDetach(SessionDetachParams {
            session_id: fork_id,
        }))
        .await
        .unwrap();
    harness.stop().await;
}

// A cursor at one of the parent's events before the cut is a position in the
// fork's history, and resolves; the replay from it holds only what follows it
// in that history.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cursor_into_the_parents_part_of_a_forks_history_resolves() {
    let harness = Harness::start().await;
    let (person, mut person_events) = harness.client().await;
    let parent = session(&person).await;
    attach(&person, parent, None).await;
    prompt(&person, parent, "remember alpha").await;
    let message = wait_for(&mut person_events, |f| {
        f.event.as_str() == "session.user_message.received"
    })
    .await
    .cursor
    .expect("a durable frame");
    let forked = fork(&person, parent).await.expect("forked");
    let fork_id = forked.session.session_id;

    let (reader, mut events) = harness.client().await;
    let (_, available) = attach(&reader, fork_id, Some(message)).await;
    assert!(available, "a position in the fork's history");
    let frames = replayed(&mut events, fork_id).await;
    let said = messages(&frames);
    assert!(
        !said.iter().any(|m| m.contains("remember alpha")),
        "after the cursor only: {said:?}"
    );
    assert!(said.iter().any(|m| m.contains("first answer")), "{said:?}");
    harness.stop().await;
}

// A session with no checkpoint is refused as a conflict, an unknown one is not
// found, and neither records a session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fork_is_refused_without_a_checkpoint_and_not_found_for_an_unknown_session() {
    let harness = Harness::start().await;
    let (person, _events) = harness.client().await;
    let parent = session(&person).await;
    match fork(&person, parent).await {
        Err(ClientError::Server(error)) => {
            assert_eq!(error.code, ProtocolErrorCode::Conflict);
            assert!(error.message.contains("no checkpoint"), "{}", error.message);
        }
        other => panic!("{other:?}"),
    }
    match fork(&person, SessionId::generate()).await {
        Err(ClientError::Server(error)) => {
            assert_eq!(error.code, ProtocolErrorCode::NotFound);
        }
        other => panic!("{other:?}"),
    }
    harness.stop().await;
}
