//! An operation's authority is decided once, before its effect, and a refusal
//! names the operation it refused.
//!
//! The capability SDK splits a call into an authorization and an effect so the
//! runtime can journal `operation.authorized` between them. These tests pin the
//! two properties that split must not lose: a one-use grant is spent exactly
//! once however the call is made, and a denial is attributable to its
//! operation by causation rather than by order.

use crate::common;

use std::sync::Arc;

use common::World;
use oath_core::capability::{GrantIssuer, GrantLifetime};
use oath_core::event::{DomainEvent, EventEnvelope, GlobalSeq};
use oath_core::ids::{EventId, OperationId};
use oath_execution::capability::filesystem::{FilesystemCapability, ReadRequest};
use oath_execution::{
    CapabilityContext, CapabilityError, LocalFilesystem, OperationBinding, Unjournaled,
    WorkspaceRoot,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{EventQuery, EventStore, SqliteEventStore};

fn filesystem(w: &World) -> LocalFilesystem {
    let workspace = w.dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(workspace.join("notes.txt"), "one\ntwo\n").unwrap();
    let artifacts: Arc<dyn ArtifactStore> = Arc::new(
        LocalCasArtifactStore::open(
            w.dir.path().join("artifacts"),
            Arc::clone(&w.db),
            w.clock.clone(),
        )
        .unwrap(),
    );
    LocalFilesystem::new(
        WorkspaceRoot::open(&workspace).unwrap(),
        Arc::new(w.broker(Vec::new())),
        artifacts,
    )
}

fn context(w: &World, operation: Option<OperationBinding>) -> CapabilityContext {
    CapabilityContext {
        principal_id: w.principal_id,
        agent_id: w.agent_id,
        task_id: w.task_id,
        session_id: w.session_id,
        workspace_id: w.workspace_id,
        operation,
    }
}

fn events(w: &World) -> Vec<EventEnvelope> {
    SqliteEventStore::from_writer(&w.writer)
        .read(&EventQuery::after(GlobalSeq::new(0)))
        .unwrap()
}

fn read() -> ReadRequest {
    serde_json::from_value(serde_json::json!({ "path": "notes.txt" })).unwrap()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn a_one_use_grant_is_spent_once_and_a_second_operation_is_refused() {
    // Authorizing in a preflight and again at the effect would spend a one-use
    // grant twice and refuse what was just allowed. The effect consumes the
    // authorization instead of repeating it. That the token cannot drive a
    // second effect is a property of its type, not of this test: it is not
    // `Clone` and every effect takes it by value, which the `compile_fail`
    // example on `Authorization` pins. What this test pins is the runtime half:
    // the grant is spent once, and the next operation is refused.
    let w = World::new();
    let grant = w.grant(
        "filesystem.read",
        GrantLifetime::OneUse,
        GrantIssuer::Policy {
            rule_id: w.ids.next_id(),
        },
    );
    w.store_grant(&grant);
    let fs = filesystem(&w);

    let authorization = fs.authorize_read(&context(&w, None)).expect("authorized");
    assert_eq!(authorization.grant_ids(), vec![grant.id]);
    let content = runtime()
        .block_on(fs.read_authorized(authorization, &read()))
        .expect("the effect runs under the authorization it was given");
    assert_eq!(content.total_lines, 2);

    let consumed = events(&w)
        .iter()
        .filter(|e| matches!(e.payload, DomainEvent::CapabilityGrantConsumed(_)))
        .count();
    assert_eq!(consumed, 1, "spent once, by the one authorization");
    assert!(
        matches!(
            fs.authorize_read(&context(&w, None)),
            Err(CapabilityError::Denied { .. })
        ),
        "and a second operation is not authorized by it"
    );
}

#[test]
fn an_effect_refuses_an_authorization_that_does_not_cover_it() {
    // The token is proof of a specific decision. A read's authorization does
    // not reach a patch.
    let w = World::new();
    w.store_grant(&w.host_grant("filesystem.read"));
    let fs = filesystem(&w);
    let authorization = fs.authorize_read(&context(&w, None)).expect("authorized");
    let patch = serde_json::from_value(serde_json::json!({
        "path": "notes.txt",
        "operations": [{ "op": "DELETE_FILE" }]
    }))
    .unwrap();
    let refused = runtime()
        .block_on(fs.patch_authorized(authorization, &patch, &mut Unjournaled))
        .unwrap_err();
    assert!(matches!(refused, CapabilityError::NotAuthorized { .. }));
    assert!(
        w.dir.path().join("workspace/notes.txt").exists(),
        "and nothing was touched"
    );
}

#[test]
fn a_denial_names_the_operation_it_refused_and_is_caused_by_its_request() {
    // Attributable by causation, never by order.
    let w = World::new();
    let fs = filesystem(&w);
    let operation_id: OperationId = w.ids.next_id();
    let requested_by: EventId = w.ids.next_id();
    let binding = OperationBinding {
        operation_id,
        requested_by,
    };

    let refused = fs.authorize_read(&context(&w, Some(binding))).unwrap_err();
    assert!(matches!(refused, CapabilityError::Denied { .. }));

    let denial = events(&w)
        .into_iter()
        .find(|e| matches!(e.payload, DomainEvent::CapabilityDenied(_)))
        .expect("the refusal is recorded");
    let DomainEvent::CapabilityDenied(payload) = &denial.payload else {
        unreachable!()
    };
    assert_eq!(payload.operation_id, Some(operation_id));
    assert_eq!(denial.causation_id, Some(requested_by));
    assert_eq!(denial.principal_id, Some(w.principal_id));
    assert_eq!(payload.capability.to_string(), "filesystem.read");
}

#[test]
fn a_check_that_belongs_to_no_operation_names_none() {
    let w = World::new();
    let fs = filesystem(&w);
    let _ = fs.authorize_read(&context(&w, None));
    let denial = events(&w)
        .into_iter()
        .find(|e| matches!(e.payload, DomainEvent::CapabilityDenied(_)))
        .expect("the refusal is recorded");
    let DomainEvent::CapabilityDenied(payload) = &denial.payload else {
        unreachable!()
    };
    assert_eq!(payload.operation_id, None);
    assert_eq!(denial.causation_id, None);
}
