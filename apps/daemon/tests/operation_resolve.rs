//! What the host could not confirm, in front of a person, over the real
//! socket.
//!
//! A session's snapshot lists its `UNKNOWN` operations, each named by its
//! tool and target, and `operation.resolve` is the person's settlement of
//! one, recorded with the principal the socket identified. A settled one
//! leaves the list and is not settled again.

use crate::common;

use std::sync::Arc;

use common::Harness;
use oath_core::event::{
    ContentRef, DomainEvent, NewEvent, OperationUnknown, StreamRef, ToolCallRequested,
};
use oath_core::ids::{OperationId, SessionId};
use oath_core::operation::{Operation, OperationStatus, RecoveryStrategy};
use oath_core::principal::LOCAL_USER;
use oath_core::time::{Clock, SystemClock};
use oath_protocol::client::{Client, ClientError};
use oath_protocol::command::{
    OperationResolveParams, Request, Response, SessionAttachParams, SessionCreateParams,
    SessionDetachParams,
};
use oath_protocol::dto::{OperationResolution, OperationState, SessionSnapshot};
use oath_store::{Database, DatabaseConfig, EventWriter, StateMutation};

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

/// An exec of `session_id`'s whose outcome is unknown, recorded as a call's
/// request and its ending are.
fn unknown_exec(harness: &Harness, session_id: SessionId) -> OperationId {
    let db =
        Arc::new(Database::open(DatabaseConfig::new(harness.data_dir().join("state.db"))).unwrap());
    let clock = Arc::new(SystemClock);
    let writer = EventWriter::new(Arc::clone(&db), clock.clone(), 16);
    let operation_id: OperationId = writer.ids().next();
    let now = clock.now();
    let reason = "exec (git push) may have taken effect before its host stopped. The host \
                  could not confirm the result, so it did not retry it.";
    writer
        .commit_all(vec![
            (
                NewEvent::builder(
                    StreamRef::operation(operation_id),
                    now,
                    DomainEvent::ToolCallRequested(ToolCallRequested {
                        operation_id,
                        tool_name: "exec".to_owned(),
                        arguments: ContentRef::inline(
                            serde_json::json!({ "program": "git", "args": ["push"] }).to_string(),
                        )
                        .unwrap(),
                        place: None,
                    }),
                )
                .principal(LOCAL_USER)
                .session(session_id)
                .build(),
                vec![StateMutation::InsertOperation(Box::new(Operation {
                    id: operation_id,
                    kind: "exec".to_owned(),
                    principal_id: LOCAL_USER,
                    agent_id: None,
                    task_id: None,
                    status: OperationStatus::Unknown,
                    idempotency_key: None,
                    recovery_strategy: RecoveryStrategy::NonIdempotentAmbiguous,
                    input_ref: None,
                    output_ref: None,
                    requested_at: now,
                    started_at: Some(now),
                    dispatched_at: Some(now),
                    finished_at: None,
                    error: Some(reason.to_owned()),
                    resolution: None,
                    resolved_by: None,
                    resolved_at: None,
                }))],
            ),
            (
                NewEvent::builder(
                    StreamRef::operation(operation_id),
                    now,
                    DomainEvent::OperationUnknown(OperationUnknown {
                        operation_id,
                        reason: reason.to_owned(),
                    }),
                )
                .principal(LOCAL_USER)
                .session(session_id)
                .build(),
                Vec::new(),
            ),
        ])
        .unwrap();
    operation_id
}

#[tokio::test]
async fn a_person_sees_an_unknown_operation_in_the_snapshot_and_settles_it() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "push the release".into(),
            workspace: None,
        }))
        .await
        .unwrap()
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    };
    assert!(
        snapshot(&client, session_id)
            .await
            .unknown_operations
            .is_empty()
    );
    let operation_id = unknown_exec(&harness, session_id);

    let listed = snapshot(&client, session_id).await.unknown_operations;
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].operation_id, operation_id);
    assert_eq!(listed[0].tool.as_deref(), Some("exec"));
    assert_eq!(listed[0].target.as_deref(), Some("git push"));
    assert!(listed[0].started_at.is_some());

    let Response::OperationResolve(resolved) = client
        .call(Request::OperationResolve(OperationResolveParams {
            operation_id,
            resolution: OperationResolution::Happened,
        }))
        .await
        .unwrap()
    else {
        panic!("a resolution answers with the operation's status");
    };
    assert_eq!(resolved.operation_id, operation_id);
    assert_eq!(resolved.status, OperationState::Completed);
    assert!(
        snapshot(&client, session_id)
            .await
            .unknown_operations
            .is_empty(),
        "a resolved operation leaves the list"
    );

    let again = client
        .call(Request::OperationResolve(OperationResolveParams {
            operation_id,
            resolution: OperationResolution::DidNotHappen,
        }))
        .await;
    assert!(
        matches!(again, Err(ClientError::Server(_))),
        "a settled operation is not settled again: {again:?}"
    );
    harness.stop().await;
}
