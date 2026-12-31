//! The approval flow, end to end through the broker.
//!
//! An approval creates a scoped grant: allow once
//! mints a one-use grant, allow for task a task grant, and a persistent choice
//! creates policy rather than an immortal grant. Each test starts from the
//! broker answering `APPROVAL_REQUIRED` and checks what the broker answers
//! after the decision, because that is the only thing an approval is for.

use crate::common;

use common::{World, authorized};
use oath_core::capability::{
    ApprovalResolution, ApprovalRisk, ApprovalStatus, GrantIssuer, GrantLifetime, PolicyEffect,
    PolicyLayer, PolicyMatcher, PolicyScope, ResourceMatch,
};
use oath_core::event::{DomainEvent, StreamRef};
use oath_execution::{
    ApprovalDesk, ApprovalError, ApprovalOutcome, AuthorizationDecision, CapabilityBroker,
    PolicyBroker,
};
use oath_store::repository::{approval, policy};
use oath_store::{EventQuery, EventStore, SqliteEventStore};

fn desk(w: &World) -> ApprovalDesk {
    ApprovalDesk::new(
        w.db.clone(),
        w.writer.clone(),
        w.clock.clone() as std::sync::Arc<dyn oath_core::time::Clock>,
    )
}

/// A user rule that asks, a broker that therefore asks, and a raised request.
fn asked(
    w: &World,
) -> (
    PolicyBroker,
    ApprovalDesk,
    oath_core::ids::ApprovalRequestId,
) {
    w.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::RequireApproval,
        true,
    );
    let broker = w.broker(Vec::new());
    assert_eq!(
        broker.authorize(&w.request("filesystem.write")),
        AuthorizationDecision::ApprovalRequired
    );
    let desk = desk(w);
    let raised = desk
        .raise(
            &w.request("filesystem.write"),
            None,
            "patch wants to write src/lib.rs for this task",
            ApprovalRisk::Medium,
        )
        .expect("raised");
    assert_eq!(raised.status, ApprovalStatus::Pending);
    (broker, desk, raised.id)
}

#[test]
fn allow_once_authorizes_exactly_one_request() {
    let w = World::new();
    let (broker, desk, id) = asked(&w);
    let ApprovalOutcome::Granted { grant } = desk
        .resolve(id, ApprovalResolution::AllowedOnce, w.principal_id)
        .unwrap()
    else {
        panic!("a grant");
    };
    assert_eq!(grant.lifetime, GrantLifetime::OneUse);
    assert_eq!(grant.issued_by, GrantIssuer::Approval { approval_id: id });
    assert_eq!(
        grant.resource_scope,
        w.request("filesystem.write").resource_scope,
        "narrow: exactly what was asked about"
    );
    assert!(!grant.delegation_policy.allowed);

    assert_eq!(
        authorized(&broker.authorize(&w.request("filesystem.write"))),
        grant.id
    );
    assert_eq!(
        broker.authorize(&w.request("filesystem.write")),
        AuthorizationDecision::ApprovalRequired,
        "and then it asks again"
    );
}

/// A call journaled as a turn journals one, `REQUESTED`, and the binding a
/// request made for it carries.
fn an_operation(w: &World) -> oath_execution::OperationBinding {
    let operation_id: oath_core::ids::OperationId = w.ids.next_id();
    let requested = w
        .writer
        .commit(
            oath_core::event::NewEvent::builder(
                StreamRef::operation(operation_id),
                w.now(),
                DomainEvent::ToolCallRequested(oath_core::event::ToolCallRequested {
                    operation_id,
                    tool_name: "patch".into(),
                    arguments: oath_core::event::ContentRef::inline("{}").unwrap(),
                    place: None,
                }),
            )
            .principal(w.principal_id)
            .build(),
            vec![oath_store::StateMutation::InsertOperation(Box::new(
                oath_core::operation::Operation {
                    id: operation_id,
                    kind: "patch".into(),
                    principal_id: w.principal_id,
                    agent_id: Some(w.agent_id),
                    task_id: Some(w.task_id),
                    status: oath_core::operation::OperationStatus::Requested,
                    idempotency_key: None,
                    recovery_strategy: oath_core::operation::RecoveryStrategy::JournalReconcile,
                    input_ref: None,
                    output_ref: None,
                    requested_at: w.now(),
                    started_at: None,
                    dispatched_at: None,
                    finished_at: None,
                    error: None,
                    resolution: None,
                    resolved_by: None,
                    resolved_at: None,
                },
            ))],
        )
        .unwrap();
    oath_execution::OperationBinding {
        operation_id,
        requested_by: requested.id,
    }
}

fn for_operation(
    w: &World,
    binding: oath_execution::OperationBinding,
) -> oath_execution::CapabilityRequest {
    oath_execution::CapabilityRequest {
        operation: Some(binding),
        process: None,
        ..w.request("filesystem.write")
    }
}

// An answer given once is held for the call its question was raised for and
// answers no other, so two calls cannot share one answer; it answers that call
// as often as the call asks, and is not spent by being asked, since it is spent
// when the call is dispatched.
#[test]
fn allow_once_is_held_for_the_call_that_asked_and_answers_no_other() {
    let w = World::new();
    w.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::RequireApproval,
        true,
    );
    let broker = w.broker(Vec::new());
    let (asking, other) = (an_operation(&w), an_operation(&w));
    let raised = desk(&w)
        .raise(
            &for_operation(&w, asking),
            Some(asking.operation_id),
            "patch wants to write src/lib.rs",
            ApprovalRisk::Medium,
        )
        .unwrap();
    let ApprovalOutcome::Granted { grant } = desk(&w)
        .resolve(raised.id, ApprovalResolution::AllowedOnce, w.principal_id)
        .unwrap()
    else {
        panic!("a grant");
    };
    assert_eq!(grant.held_for_operation_id, Some(asking.operation_id));

    assert_eq!(
        broker.authorize(&for_operation(&w, other)),
        AuthorizationDecision::ApprovalRequired,
        "another call is asked, not answered by this one's answer"
    );
    assert_eq!(broker.preview(&for_operation(&w, other)), Some(false));
    assert_eq!(
        broker.authorize(&w.request("filesystem.write")),
        AuthorizationDecision::ApprovalRequired,
        "nor a request made for no call"
    );
    for _ in 0..2 {
        assert_eq!(
            authorized(&broker.authorize(&for_operation(&w, asking))),
            grant.id
        );
    }
    assert_eq!(
        w.stored_grant(grant.id).status,
        oath_core::capability::GrantStatus::Active,
        "authorized, not spent: its dispatch spends it"
    );
}

// An answer held for none, as one a question raised for no call mints, is held
// by the first call that uses it, recorded with `capability.grant.held`, and
// answers no second call.
#[test]
fn an_answer_held_for_none_is_held_by_the_first_call_that_uses_it() {
    let w = World::new();
    let (broker, desk, id) = asked(&w);
    let ApprovalOutcome::Granted { grant } = desk
        .resolve(id, ApprovalResolution::AllowedOnce, w.principal_id)
        .unwrap()
    else {
        panic!("a grant");
    };
    assert_eq!(grant.held_for_operation_id, None);
    let (first, second) = (an_operation(&w), an_operation(&w));

    assert_eq!(
        authorized(&broker.authorize(&for_operation(&w, first))),
        grant.id
    );
    assert_eq!(
        w.stored_grant(grant.id).held_for_operation_id,
        Some(first.operation_id)
    );
    assert!(
        SqliteEventStore::from_writer(&w.writer)
            .read(&EventQuery::for_stream(StreamRef::capability(grant.id)))
            .unwrap()
            .iter()
            .any(|e| matches!(&e.payload,
                DomainEvent::CapabilityGrantHeld(held)
                    if held.operation_id == first.operation_id))
    );
    assert_eq!(
        broker.authorize(&for_operation(&w, second)),
        AuthorizationDecision::ApprovalRequired
    );
}

#[test]
fn a_minted_grant_and_its_issuance_event_share_one_instant() {
    // `capability.grant.issued` omits `created_at` because the event's own
    // time is it; a ledger reader must be able to recover the row's value.
    let w = World::new();
    let (_, desk, id) = asked(&w);
    let ApprovalOutcome::Granted { grant } = desk
        .resolve(id, ApprovalResolution::AllowedSession, w.principal_id)
        .unwrap()
    else {
        panic!("a grant");
    };
    let issued = oath_store::SqliteEventStore::from_writer(&w.writer)
        .read(&oath_store::EventQuery::after(oath_core::event::GlobalSeq::new(0)))
        .unwrap()
        .into_iter()
        .find(|e| matches!(&e.payload, DomainEvent::CapabilityGrantIssued(g) if g.grant_id == grant.id))
        .unwrap();
    assert_eq!(issued.occurred_at, grant.created_at);
}

#[test]
fn allow_once_does_not_carry_past_the_task_that_asked() {
    // The one use answers the request it was raised for or the equivalent next
    // execution. Answered after its task ended, it authorizes nothing, and is
    // not spent trying.
    let w = World::new();
    let (broker, desk, id) = asked(&w);
    let ApprovalOutcome::Granted { grant } = desk
        .resolve(id, ApprovalResolution::AllowedOnce, w.principal_id)
        .unwrap()
    else {
        panic!("a grant");
    };
    w.finish_task();
    assert!(
        !broker
            .authorize(&w.request("filesystem.write"))
            .is_allowed()
    );
    assert_eq!(
        w.stored_grant(grant.id).status,
        oath_core::capability::GrantStatus::Active,
        "not spent by a request it does not answer"
    );
}

#[test]
fn allow_for_the_task_lasts_until_the_task_ends() {
    let w = World::new();
    let (broker, desk, id) = asked(&w);
    desk.resolve(id, ApprovalResolution::AllowedTask, w.principal_id)
        .unwrap();
    for _ in 0..3 {
        assert!(
            broker
                .authorize(&w.request("filesystem.write"))
                .is_allowed()
        );
    }
    w.finish_task();
    assert_eq!(
        broker.authorize(&w.request("filesystem.write")),
        AuthorizationDecision::ApprovalRequired
    );
}

#[test]
fn allow_for_the_session_outlasts_the_task() {
    let w = World::new();
    let (broker, desk, id) = asked(&w);
    desk.resolve(id, ApprovalResolution::AllowedSession, w.principal_id)
        .unwrap();
    w.finish_task();
    assert!(
        broker
            .authorize(&w.request("filesystem.write"))
            .is_allowed()
    );
}

#[test]
fn allow_from_now_on_creates_a_standing_rule_and_stops_the_asking() {
    // Policy, not an immortal grant. The rule records its approval, which is
    // what lets it answer the rule that asked.
    let w = World::new();
    let (broker, desk, id) = asked(&w);
    let ApprovalOutcome::RuleCreated { rule } = desk
        .resolve(id, ApprovalResolution::AllowedPolicy, w.principal_id)
        .unwrap()
    else {
        panic!("a rule");
    };
    assert_eq!(rule.effect, PolicyEffect::Allow);
    assert_eq!(rule.approved_by, Some(id));
    assert_eq!(rule.source, PolicyLayer::User);
    assert_eq!(
        rule.scope,
        PolicyScope::Principal {
            principal_id: w.principal_id
        }
    );
    assert_eq!(
        rule.matcher,
        PolicyMatcher::Capability {
            capability: "filesystem.write".parse().unwrap(),
            resource: ResourceMatch::Scope {
                resource_scope: w.request("filesystem.write").resource_scope
            },
        },
        "narrow: the resource asked about, not any"
    );
    assert!(
        w.stored_grants().is_empty(),
        "no grant was minted by the answer"
    );
    assert_eq!(
        policy::get(&w.db.reader().unwrap(), rule.id).unwrap(),
        Some(*rule.clone())
    );

    let first = authorized(&broker.authorize(&w.request("filesystem.write")));
    let second = authorized(&broker.authorize(&w.request("filesystem.write")));
    assert_eq!(first, second, "one policy-minted grant, reused");
    assert_eq!(
        w.stored_grant(first).issued_by,
        GrantIssuer::Policy { rule_id: rule.id }
    );
}

#[test]
fn a_standing_user_approval_does_not_waive_an_administrator_s_question() {
    // First example, through the whole flow.
    let w = World::new();
    w.rule(
        "filesystem.write",
        PolicyLayer::System,
        PolicyEffect::RequireApproval,
        true,
    );
    let (broker, desk, id) = asked(&w);
    desk.resolve(id, ApprovalResolution::AllowedPolicy, w.principal_id)
        .unwrap();
    assert_eq!(
        broker.authorize(&w.request("filesystem.write")),
        AuthorizationDecision::ApprovalRequired
    );
}

#[test]
fn a_denial_mints_nothing() {
    let w = World::new();
    let (broker, desk, id) = asked(&w);
    assert_eq!(
        desk.resolve(id, ApprovalResolution::Denied, w.principal_id)
            .unwrap(),
        ApprovalOutcome::Denied
    );
    assert!(w.stored_grants().is_empty());
    assert!(
        !broker
            .authorize(&w.request("filesystem.write"))
            .is_allowed()
    );
    let answered = approval::get(&w.db.reader().unwrap(), id).unwrap().unwrap();
    assert_eq!(answered.resolution, Some(ApprovalResolution::Denied));
}

#[test]
fn a_question_is_answered_once() {
    // The first answer may already have minted authority. A second, even a
    // different one, is refused and mints nothing.
    let w = World::new();
    let (_, desk, id) = asked(&w);
    desk.resolve(id, ApprovalResolution::AllowedOnce, w.principal_id)
        .unwrap();
    for second in [
        ApprovalResolution::AllowedOnce,
        ApprovalResolution::AllowedSession,
        ApprovalResolution::Denied,
    ] {
        assert!(matches!(
            desk.resolve(id, second, w.principal_id).unwrap_err(),
            ApprovalError::NotPending { .. }
        ));
    }
    assert_eq!(w.stored_grants().len(), 1);
}

#[test]
fn an_expired_or_cancelled_question_cannot_be_answered_afterwards() {
    let w = World::new();
    let (_, desk, expiring) = asked(&w);
    desk.expire(expiring).unwrap();
    let cancelling = desk
        .raise(
            &w.request("filesystem.write"),
            None,
            "again",
            ApprovalRisk::Low,
        )
        .unwrap()
        .id;
    desk.cancel(cancelling).unwrap();
    let reader = w.db.reader().unwrap();
    assert_eq!(
        approval::get(&reader, expiring).unwrap().unwrap().status,
        ApprovalStatus::Expired
    );
    assert_eq!(
        approval::get(&reader, cancelling).unwrap().unwrap().status,
        ApprovalStatus::Cancelled
    );
    for id in [expiring, cancelling] {
        assert!(matches!(
            desk.resolve(id, ApprovalResolution::AllowedOnce, w.principal_id)
                .unwrap_err(),
            ApprovalError::NotPending { .. }
        ));
    }
    assert!(w.stored_grants().is_empty());
}

#[test]
fn an_unknown_question_is_not_found() {
    let w = World::new();
    let desk = desk(&w);
    let nobody = oath_core::ids::ApprovalRequestId::generate();
    assert!(matches!(
        desk.resolve(nobody, ApprovalResolution::AllowedOnce, w.principal_id)
            .unwrap_err(),
        ApprovalError::NotFound(_)
    ));
    assert!(matches!(
        desk.expire(nobody).unwrap_err(),
        ApprovalError::NotFound(_)
    ));
}

#[test]
fn what_an_answer_minted_names_the_answer_as_its_cause() {
    // Approval events link to the grants they produced. The grant names the
    // approval as its issuer, and its issuance event names the answer as its
    // cause, appended after it in the same commit, so authority never stands
    // without its decision and the answer is never seen without its mint.
    let w = World::new();
    let (_, desk, id) = asked(&w);
    let ApprovalOutcome::Granted { grant } = desk
        .resolve(id, ApprovalResolution::AllowedTask, w.principal_id)
        .unwrap()
    else {
        panic!("a grant");
    };
    let events = SqliteEventStore::from_writer(&w.writer);
    let answer = events
        .read(&EventQuery::for_stream(StreamRef::task(w.task_id)))
        .unwrap()
        .into_iter()
        .find(|e| matches!(e.payload, DomainEvent::ApprovalGranted(_)))
        .expect("approval.granted on the task's stream");
    let issued = events
        .read(&EventQuery::for_stream(StreamRef::capability(grant.id)))
        .unwrap()
        .into_iter()
        .next()
        .expect("capability.grant.issued on the grant's stream");
    assert!(matches!(
        issued.payload,
        DomainEvent::CapabilityGrantIssued(_)
    ));
    assert_eq!(issued.causation_id, Some(answer.id));
    assert!(issued.global_seq > answer.global_seq, "answer first");
}
