//! What a denial records, and what a person's "no" holds back.
//!
//! "Equivalent repeated attempts SHOULD be suppressed after explicit denial
//! unless the user or policy changes the constraint.", say which denials count,
//! what each records, and what "equivalent" means to the broker: the same
//! capability over the same resource in the same task.

use crate::common;

use common::World;
use oath_core::authority::EvidenceAuthority;
use oath_core::capability::{
    ApprovalResolution, ApprovalRisk, DenialReason, PolicyEffect, PolicyLayer, ResourceScope,
};
use oath_core::event::{DomainEvent, EventEnvelope, StreamRef};
use oath_core::ids::TaskId;
use oath_core::task::{TaskConstraintKind, TaskConstraintStatus};
use oath_execution::{ApprovalDesk, AuthorizationDecision, CapabilityBroker};
use oath_store::repository::constraint;
use oath_store::{EventQuery, EventStore, SqliteEventStore};

fn task_events(w: &World, task_id: TaskId) -> Vec<EventEnvelope> {
    SqliteEventStore::from_writer(&w.writer)
        .read(&EventQuery::for_stream(StreamRef::task(task_id)))
        .unwrap()
}

fn denials(w: &World) -> Vec<DenialReason> {
    task_events(w, w.task_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::CapabilityDenied(d) => Some(d.reason),
            _ => None,
        })
        .collect()
}

fn desk(w: &World) -> ApprovalDesk {
    ApprovalDesk::new(
        w.db.clone(),
        w.writer.clone(),
        w.clock.clone() as std::sync::Arc<dyn oath_core::time::Clock>,
    )
}

#[test]
fn an_absence_is_recorded_as_a_denial_and_not_as_a_constraint() {
    // No grant is not "forbidden". A constraint saying otherwise would teach
    // the agent a prohibition nobody decided.
    let w = World::new();
    let decision = w
        .broker(Vec::new())
        .authorize(&w.request("filesystem.write"));
    assert_eq!(
        decision,
        AuthorizationDecision::Denied {
            reason: DenialReason::NoMatchingGrant
        }
    );
    assert_eq!(denials(&w), vec![DenialReason::NoMatchingGrant]);
    assert!(
        constraint::list_for_task(&w.db.reader().unwrap(), w.task_id)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_rule_that_says_no_establishes_one_constraint_however_often_it_is_asked() {
    let w = World::new();
    let deny = w.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::Deny,
        true,
    );
    let broker = w.broker(Vec::new());
    for _ in 0..3 {
        assert!(
            !broker
                .authorize(&w.request("filesystem.write"))
                .is_allowed()
        );
    }
    assert_eq!(
        denials(&w),
        vec![DenialReason::PolicyDenied { rule_id: deny.id }; 3],
        "every refusal is in the ledger"
    );
    let recorded = constraint::list_for_task(&w.db.reader().unwrap(), w.task_id).unwrap();
    assert_eq!(
        recorded.len(),
        1,
        "one constraint per effect, not per attempt"
    );
    let only = &recorded[0];
    assert_eq!(only.kind, TaskConstraintKind::Prohibition);
    assert_eq!(only.status, TaskConstraintStatus::Active);
    assert_eq!(only.authority, EvidenceAuthority::ToolDirectObservation);
    assert!(only.content.contains(&deny.id.to_string()));
    // Its source is the denial that established it.
    let source = task_events(&w, w.task_id)
        .into_iter()
        .find(|e| e.id == only.source_event_id)
        .expect("the source event is on the task's stream");
    assert!(matches!(source.payload, DomainEvent::CapabilityDenied(_)));
}

#[test]
fn asking_is_recorded_with_the_rule_that_asked() {
    let w = World::new();
    let asks = w.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::RequireApproval,
        true,
    );
    w.broker(Vec::new())
        .authorize(&w.request("filesystem.write"));
    let asked: Vec<_> = task_events(&w, w.task_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::CapabilityApprovalRequired(a) => Some(a.rule_id),
            _ => None,
        })
        .collect();
    assert_eq!(asked, vec![asks.id]);
}

#[test]
fn after_a_person_says_no_the_broker_stops_asking_for_the_same_thing() {
    // Through every surface, since all of them converge on the broker. The
    // person's constraint is recorded once, by the answer.
    let w = World::new();
    w.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::RequireApproval,
        true,
    );
    let broker = w.broker(Vec::new());
    let desk = desk(&w);
    let raised = desk
        .raise(
            &w.request("filesystem.write"),
            None,
            "patch wants to rewrite src/lib.rs",
            ApprovalRisk::Medium,
        )
        .unwrap();
    desk.resolve(raised.id, ApprovalResolution::Denied, w.principal_id)
        .unwrap();

    let recorded = constraint::list_for_task(&w.db.reader().unwrap(), w.task_id).unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].authority, EvidenceAuthority::UserExplicit);
    assert!(
        recorded[0]
            .content
            .contains("patch wants to rewrite src/lib.rs")
    );

    for _ in 0..2 {
        assert_eq!(
            broker.authorize(&w.request("filesystem.write")),
            AuthorizationDecision::Denied {
                reason: DenialReason::ApprovalDenied {
                    approval_id: raised.id
                }
            }
        );
    }
    assert_eq!(
        constraint::list_for_task(&w.db.reader().unwrap(), w.task_id)
            .unwrap()
            .len(),
        1,
        "the repeats add no constraint"
    );
}

#[test]
fn a_person_s_no_is_about_that_resource_and_that_task() {
    let w = World::new();
    w.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::RequireApproval,
        true,
    );
    let broker = w.broker(Vec::new());
    let desk = desk(&w);
    let raised = desk
        .raise(
            &w.request("filesystem.write"),
            None,
            "write",
            ApprovalRisk::Low,
        )
        .unwrap();
    desk.resolve(raised.id, ApprovalResolution::Denied, w.principal_id)
        .unwrap();

    let mut elsewhere = w.request("filesystem.write");
    elsewhere.resource_scope = ResourceScope::Task { task_id: w.task_id };
    assert_eq!(
        broker.authorize(&elsewhere),
        AuthorizationDecision::ApprovalRequired,
        "a different resource is a different question"
    );

    let mut another_task = w.request("filesystem.write");
    another_task.task_id = TaskId::generate();
    assert_eq!(
        broker.authorize(&another_task),
        AuthorizationDecision::ApprovalRequired,
        "and a different task is asked afresh"
    );
}

#[test]
fn an_unsupported_capability_records_nothing() {
    // `UNSUPPORTED` is an outcome, not a denial.
    let w = World::new();
    assert_eq!(
        w.broker(Vec::new())
            .authorize(&w.request("network.connect")),
        AuthorizationDecision::Unsupported
    );
    assert!(denials(&w).is_empty());
}
