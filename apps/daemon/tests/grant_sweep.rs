//! A serving daemon sweeps the stored grants periodically, beside the sweep
//! its recovery runs at start.

use crate::common;

use std::sync::Arc;

use common::Harness;
use oath_core::capability::{
    CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime, GrantStatus,
    GrantSubject, HOST_CONFIGURATION_RULE, ResourceScope,
};
use oath_core::event::{CapabilityGrantIssued, DomainEvent, NewEvent, StreamRef};
use oath_core::ids::{AgentId, GrantId};
use oath_core::principal::LOCAL_USER;
use oath_core::time::{Clock, SystemClock, Timestamp};
use oath_protocol::command::{Request, Response, SessionCreateParams};
use oath_store::repository::grant as grant_repo;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

// A grant whose time passes while a daemon serves is marked `EXPIRED` by the
// periodic sweep, with no principal and no cause, since no recovery is running;
// one whose time has not passed is left.
#[tokio::test]
async fn a_grant_whose_time_passes_while_a_daemon_serves_is_marked_expired() {
    let harness = Harness::start_with_grant_sweep(std::time::Duration::from_millis(50)).await;
    let (client, _events) = harness.client().await;
    // A session, so that the local person is recorded as a principal.
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "hold a grant".into(),
            workspace: None,
        }))
        .await
        .unwrap()
    {
        Response::SessionCreate(_) => {}
        other => panic!("{other:?}"),
    }

    let db =
        Arc::new(Database::open(DatabaseConfig::new(harness.data_dir().join("state.db"))).unwrap());
    let clock = Arc::new(SystemClock);
    let writer = EventWriter::new(Arc::clone(&db), clock.clone(), 16);
    let now = clock.now();
    let soon = Timestamp::from_unix_nanos(now.unix_nanos() + 200_000_000).unwrap();
    let much_later = Timestamp::from_unix_nanos(now.unix_nanos() + 3_600_000_000_000).unwrap();
    let lapsing = issue(&writer, now, soon);
    let lasting = issue(&writer, now, much_later);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while grant_repo::get(&db.reader().unwrap(), lapsing)
        .unwrap()
        .unwrap()
        .status
        == GrantStatus::Active
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the serving daemon never swept the lapsed grant"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(
        grant_repo::get(&db.reader().unwrap(), lapsing)
            .unwrap()
            .unwrap()
            .status,
        GrantStatus::Expired
    );
    assert_eq!(
        grant_repo::get(&db.reader().unwrap(), lasting)
            .unwrap()
            .unwrap()
            .status,
        GrantStatus::Active
    );
    let expired = oath_store::SqliteEventStore::from_writer(&writer)
        .read(&EventQuery::for_stream(StreamRef::capability(lapsing)))
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(expired.event_type.as_str(), "capability.grant.expired");
    assert_eq!(expired.principal_id, None);
    assert_eq!(
        expired.causation_id, None,
        "no recovery causes a periodic sweep"
    );
    harness.stop().await;
}

fn issue(writer: &EventWriter, now: Timestamp, expires_at: Timestamp) -> GrantId {
    let grant = CapabilityGrant {
        id: writer.ids().next(),
        principal_id: LOCAL_USER,
        subject: GrantSubject::Agent(AgentId::generate()),
        capability: "filesystem.read".parse().unwrap(),
        resource_scope: ResourceScope::Nothing,
        constraints: GrantConstraints::default(),
        issued_by: GrantIssuer::Policy {
            rule_id: HOST_CONFIGURATION_RULE,
        },
        reason: "a test".to_owned(),
        parent_grant_id: None,
        lifetime: GrantLifetime::TimeLease,
        delegation_policy: DelegationPolicy {
            allowed: false,
            max_depth: 0,
        },
        created_at: now,
        expires_at: Some(expires_at),
        consumed_at: None,
        held_for_operation_id: None,
        status: GrantStatus::Active,
    };
    let id = grant.id;
    writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(id),
                now,
                DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&grant)),
            )
            .principal(LOCAL_USER)
            .build(),
            vec![StateMutation::InsertCapabilityGrant(Box::new(grant))],
        )
        .unwrap();
    id
}
