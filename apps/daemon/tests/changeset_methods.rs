//! `changeset.inspect`, `changeset.publish`, `changeset.reject` and the
//! snapshot's change sets over the socket.
//!
//! What each act does is proved through the runtime, where identities are
//! seeded and a session can be scripted through an implementer and a
//! verifier (`crates/runtime/tests/write_isolated_children.rs`); here, that
//! each method is shaped, answered by the daemon and refused as it should be.

use crate::common;

use common::Harness;
use oath_core::ids::{ChangeSetId, SessionId};
use oath_protocol::command::{
    ChangesetInspectParams, ChangesetPublishParams, ChangesetRejectParams, Request, Response,
    SessionAttachParams, SessionCreateParams,
};

async fn session(client: &oath_protocol::client::Client) -> SessionId {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "understand add".into(),
            workspace: None,
        }))
        .await
        .unwrap()
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    }
}

// A change set no agent of the session made is not disclosed, published or
// rejected, and the snapshot lists the change sets in play.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_change_set_methods_answer_for_the_sessions_own_change_sets_only() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    let stranger = ChangeSetId::generate();

    let inspected = client
        .call(Request::ChangesetInspect(ChangesetInspectParams {
            session_id,
            changeset_id: stranger,
        }))
        .await;
    assert!(inspected.is_err(), "{inspected:?}");

    let published = client
        .call(Request::ChangesetPublish(ChangesetPublishParams {
            session_id,
            changeset_id: stranger,
        }))
        .await;
    let refusal = format!("{published:?}");
    assert!(refusal.contains("no change set"), "{refusal}");

    let rejected = client
        .call(Request::ChangesetReject(ChangesetRejectParams {
            session_id,
            changeset_id: stranger,
            reason: Some("not wanted".into()),
        }))
        .await;
    assert!(
        format!("{rejected:?}").contains("no change set"),
        "{rejected:?}"
    );

    match client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .unwrap()
    {
        Response::SessionAttach(attached) => assert!(attached.snapshot.changesets.is_empty()),
        other => panic!("{other:?}"),
    }
    harness.stop().await;
}

// The methods are declared with a typed shape, so the daemon answers them
// rather than saying they are not implemented.
#[test]
fn the_change_set_methods_have_their_shape() {
    for method in [
        oath_protocol::Method::ChangesetInspect,
        oath_protocol::Method::ChangesetPublish,
        oath_protocol::Method::ChangesetReject,
    ] {
        assert!(method.has_typed_shape(), "{}", method.as_str());
    }
}
