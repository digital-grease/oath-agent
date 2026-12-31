//! A person's pin of a session's routing, over the real socket, and the
//! route a client is shown.
//!
//! The pin is set and removed by the principal the socket identified, on a
//! session of theirs, and only to a model the host has recorded or to a
//! provider. A snapshot shows it, and the route the root holds by its
//! model's configured name and its provider, never by its deployment.
//! Neither the pin's events nor routing's reach a client: each is withheld.
//!
//! So is the reasoning level a person sets for a session's turns, which a
//! snapshot shows and which needs no record the host has made.

use crate::common;

use common::Harness;
use oath_core::ids::SessionId;
use oath_core::principal::LOCAL_USER;
use oath_protocol::client::{Client, ClientError};
use oath_protocol::command::{
    Request, Response, SessionAttachParams, SessionCreateParams, SessionDetachParams,
    SessionPinRouteParams, SessionPromptParams, SessionSetReasoningParams, SessionUnpinRouteParams,
};
use oath_protocol::dto::{
    CurrentRoute, ReasoningEffort, ReasoningSource, RouteProvider, RouteTarget, SessionSnapshot,
};
use oath_protocol::error::ProtocolErrorCode;

async fn session(client: &Client) -> SessionId {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "routing".into(),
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

async fn pin(
    client: &Client,
    session_id: SessionId,
    target: RouteTarget,
) -> Result<Response, ClientError> {
    client
        .call(Request::SessionPinRoute(SessionPinRouteParams {
            session_id,
            target,
        }))
        .await
}

fn code(error: ClientError) -> ProtocolErrorCode {
    match error {
        ClientError::Server(error) => error.code,
        other => panic!("not a protocol error: {other:?}"),
    }
}

// A pin set over the socket is the identified person's, shown in the snapshot
// with the route the root then holds; the same pin again changes nothing, and
// an unpin removes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pin_set_over_the_socket_is_the_persons_and_the_snapshot_shows_it_and_the_route() {
    let harness = Harness::start().await;
    let (client, mut events) = harness.client().await;
    let session_id = session(&client).await;

    let before = snapshot(&client, session_id).await;
    assert_eq!(before.route, None, "no route is held before a turn");
    assert_eq!(before.route_pin, None);

    // The host's scripted deployment's model is recorded as `scripted`.
    let to_scripted = RouteTarget::Model {
        name: "scripted".into(),
    };
    let Response::SessionPinRoute(pinned) = pin(&client, session_id, to_scripted.clone())
        .await
        .expect("pin")
    else {
        panic!("not a pin's answer");
    };
    assert!(pinned.changed);
    assert_eq!(pinned.pin.target, to_scripted);
    assert_eq!(pinned.pin.set_by, LOCAL_USER, "the socket's person");
    let Response::SessionPinRoute(again) = pin(&client, session_id, to_scripted.clone())
        .await
        .expect("pin again")
    else {
        panic!("not a pin's answer");
    };
    assert!(!again.changed);
    assert_eq!(again.pin, pinned.pin);

    // A turn routes within the pin, and the snapshot says where it went.
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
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
    common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id) && frame.event.as_str() == "turn.completed"
    })
    .await;
    let during = snapshot(&client, session_id).await;
    assert_eq!(
        during.route,
        Some(CurrentRoute {
            model: "scripted".into(),
            provider: RouteProvider::Scripted,
        })
    );
    assert_eq!(during.route_pin, Some(pinned.pin.clone()));
    // What was decided reaches the snapshot, not the stream.
    for frame in common::drain(&mut events) {
        let name = frame.event.as_str();
        assert!(
            !name.starts_with("inference.") && !name.starts_with("session.route."),
            "{name} reached a client"
        );
    }

    let Response::SessionUnpinRoute(unpinned) = client
        .call(Request::SessionUnpinRoute(SessionUnpinRouteParams {
            session_id,
        }))
        .await
        .expect("unpin")
    else {
        panic!("not an unpin's answer");
    };
    assert_eq!(unpinned.unpinned, Some(pinned.pin));
    let Response::SessionUnpinRoute(nothing) = client
        .call(Request::SessionUnpinRoute(SessionUnpinRouteParams {
            session_id,
        }))
        .await
        .expect("unpin again")
    else {
        panic!("not an unpin's answer");
    };
    assert_eq!(nothing.unpinned, None);
    assert_eq!(snapshot(&client, session_id).await.route_pin, None);
    harness.stop().await;
}

// A model the host has never recorded is not found, rather than left to block
// every turn; a name no configuration could give is an invalid request; an
// unknown session is not found.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pin_to_nothing_the_host_has_recorded_is_refused() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    let unknown = pin(
        &client,
        session_id,
        RouteTarget::Model {
            name: "opus".into(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(code(unknown), ProtocolErrorCode::NotFound);
    let malformed = pin(
        &client,
        session_id,
        RouteTarget::Model {
            name: "../Opus".into(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(code(malformed), ProtocolErrorCode::InvalidRequest);
    let nowhere = pin(
        &client,
        SessionId::generate(),
        RouteTarget::Provider {
            provider: RouteProvider::Openai,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(code(nowhere), ProtocolErrorCode::NotFound);
    assert_eq!(snapshot(&client, session_id).await.route_pin, None);
    harness.stop().await;
}

async fn set_reasoning(
    client: &Client,
    session_id: SessionId,
    level: Option<ReasoningEffort>,
) -> Result<Response, ClientError> {
    client
        .call(Request::SessionSetReasoning(SessionSetReasoningParams {
            session_id,
            level,
        }))
        .await
}

// A level set over the socket is the identified person's, shown in the snapshot
// and in the answer; the same level again changes nothing; none returns the
// session to the host's default, which this host, built with none, does not
// have; an unknown session is not found; and the level's event never reaches a
// client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reasoning_level_set_over_the_socket_is_the_persons_and_the_snapshot_shows_it() {
    let harness = Harness::start().await;
    let (client, mut events) = harness.client().await;
    let session_id = session(&client).await;
    assert_eq!(
        snapshot(&client, session_id).await.reasoning,
        None,
        "a host built with no default, and no level of the session's"
    );

    let Response::SessionSetReasoning(set) =
        set_reasoning(&client, session_id, Some(ReasoningEffort::High))
            .await
            .expect("set")
    else {
        panic!("not the answer of a level set");
    };
    assert!(set.changed);
    let shown = set.reasoning.expect("the session's own");
    assert_eq!(shown.level, ReasoningEffort::High);
    assert_eq!(shown.source, ReasoningSource::Session);
    assert_eq!(shown.set_by, Some(LOCAL_USER), "the socket's person");
    let Response::SessionSetReasoning(again) =
        set_reasoning(&client, session_id, Some(ReasoningEffort::High))
            .await
            .expect("set again")
    else {
        panic!("not the answer of a level set");
    };
    assert!(!again.changed);
    assert_eq!(again.reasoning, Some(shown));
    assert_eq!(snapshot(&client, session_id).await.reasoning, Some(shown));

    let Response::SessionSetReasoning(back) = set_reasoning(&client, session_id, None)
        .await
        .expect("back to the default")
    else {
        panic!("not the answer of a level set");
    };
    assert!(back.changed);
    assert_eq!(back.reasoning, None);
    assert_eq!(snapshot(&client, session_id).await.reasoning, None);

    let nowhere = set_reasoning(&client, SessionId::generate(), Some(ReasoningEffort::Low))
        .await
        .unwrap_err();
    assert_eq!(code(nowhere), ProtocolErrorCode::NotFound);
    for frame in common::drain(&mut events) {
        assert_ne!(
            frame.event.as_str(),
            "session.reasoning.set",
            "reached a client"
        );
    }
    harness.stop().await;
}

// A session's speed set over the socket is shown in its snapshot until it is returned to
// each deployment's own, and its event never reaches a client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_speed_set_over_the_socket_is_shown_in_the_snapshot() {
    use oath_protocol::command::SessionSetSpeedParams;
    use oath_protocol::dto::CallSpeed;
    let harness = Harness::start().await;
    let (client, mut events) = harness.client().await;
    let session_id = session(&client).await;
    for (speed, changed) in [
        (Some(CallSpeed::Fast), true),
        (Some(CallSpeed::Fast), false),
        (None, true),
    ] {
        let Response::SessionSetSpeed(set) = client
            .call(Request::SessionSetSpeed(SessionSetSpeedParams {
                session_id,
                speed,
            }))
            .await
            .expect("set")
        else {
            panic!("not the answer of a speed set");
        };
        assert_eq!((set.speed, set.changed), (speed, changed));
        assert_eq!(snapshot(&client, session_id).await.speed, speed);
    }
    for frame in common::drain(&mut events) {
        assert_ne!(frame.event.as_str(), "session.speed.set");
    }
    harness.stop().await;
}
