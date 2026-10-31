//! The capability broker, decided against real stored policy and grants.
//!
//! The broker evaluates a request "against current grants and policy". Every
//! test here runs [`PolicyBroker`] over a real database, with rules, grants and
//! approvals committed through the event writer, because the properties that
//! matter are the ones that cross the store: a one-use grant spent once, a task
//! grant that dies with its task, a denial that overrides a grant already held,
//! a grant minted under an allow and reused rather than minted again.
//!
//! Capability changes need attenuation and authorization tests; these are the
//! authorization half.

use crate::common;

use common::{World, authorized};
use oath_core::capability::{
    DelegationPolicy, GrantIssuer, GrantLifetime, GrantStatus, PolicyEffect, PolicyLayer,
};
use oath_core::ids::{PolicyRuleId, TaskId};
use oath_execution::{AuthorizationDecision, CapabilityBroker, DenialReason};

// ── Supported, and silence ─────────────────────────────────────────────────

#[test]
fn a_capability_this_build_cannot_enforce_is_unsupported_whatever_else_is_true() {
    // Invariant 8: an unsupported platform capability does not become
    // implicitly allowed, not by a grant and not by a rule.
    let w = World::new();
    w.rule(
        "network.connect",
        PolicyLayer::User,
        PolicyEffect::Allow,
        true,
    );
    let broker = w.broker(vec![w.host_grant("network.connect")]);
    assert_eq!(
        broker.authorize(&w.request("network.connect")),
        AuthorizationDecision::Unsupported
    );
}

#[test]
fn no_rule_and_no_grant_is_a_denial() {
    let w = World::new();
    assert_eq!(
        w.broker(Vec::new())
            .authorize(&w.request("filesystem.write")),
        AuthorizationDecision::Denied {
            reason: DenialReason::NoMatchingGrant
        }
    );
}

#[test]
fn a_host_grant_authorizes_where_no_rule_speaks() {
    let w = World::new();
    let host = w.host_grant("filesystem.read");
    assert_eq!(
        authorized(
            &w.broker(vec![host.clone()])
                .authorize(&w.request("filesystem.read"))
        ),
        host.id
    );
}

// ── Policy over grants ─────────────────────────────────────────────────────

#[test]
fn a_denying_rule_overrides_a_grant_already_held() {
    // Authority is checked against current policy at use time. A grant is not a
    // standing exemption from a rule that says no.
    let w = World::new();
    let deny = w.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::Deny,
        true,
    );
    let stored = w.grant(
        "filesystem.write",
        GrantLifetime::Session,
        GrantIssuer::Policy {
            rule_id: w.ids.next_id(),
        },
    );
    w.store_grant(&stored);
    let decision = w
        .broker(vec![w.host_grant("filesystem.write")])
        .authorize(&w.request("filesystem.write"));
    assert_eq!(
        decision,
        AuthorizationDecision::Denied {
            reason: DenialReason::PolicyDenied { rule_id: deny.id }
        }
    );
}

#[test]
fn an_untrusted_project_cannot_grant_itself_a_capability() {
    // Roadmap: "project cannot self-grant". The design discounts the allow, so
    // nothing is minted and nothing authorizes.
    let w = World::new();
    w.rule(
        "filesystem.write",
        PolicyLayer::Workspace,
        PolicyEffect::Allow,
        false,
    );
    let decision = w
        .broker(Vec::new())
        .authorize(&w.request("filesystem.write"));
    assert!(!decision.is_allowed(), "{decision:?}");
    assert!(w.stored_grants().is_empty(), "and no grant was minted");
}

#[test]
fn an_allow_mints_one_narrow_grant_and_reuses_it() {
    // A persistent choice lets future requests mint ordinary grants. The grant
    // covers exactly what was asked (invariant 3), is not delegable, names the
    // rule, and is minted once rather than per request.
    let w = World::new();
    let allow = w.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::Allow,
        true,
    );
    let broker = w.broker(Vec::new());

    let first = authorized(&broker.authorize(&w.request("filesystem.write")));
    let minted = w.stored_grant(first);
    assert_eq!(minted.lifetime, GrantLifetime::PersistentPolicyDerived);
    assert_eq!(minted.issued_by, GrantIssuer::Policy { rule_id: allow.id });
    assert_eq!(
        minted.resource_scope,
        w.request("filesystem.write").resource_scope
    );
    assert_eq!(minted.delegation_policy, DelegationPolicy::default());
    assert!(!minted.reason.is_empty(), "a grant says why");

    let second = authorized(&broker.authorize(&w.request("filesystem.write")));
    assert_eq!(second, first, "reused, not minted again");
    assert_eq!(w.stored_grants().len(), 1);
}

#[test]
fn an_allow_carrying_a_bound_this_build_cannot_enforce_mints_nothing() {
    // A grant minted with `max_operations` could never be used. Refusing up
    // front says why; storing it would leave a grant that says nothing true.
    let w = World::new();
    let mut allow = w.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::Allow,
        true,
    );
    allow.id = w.ids.next_id::<PolicyRuleId>();
    allow.constraints.max_operations = Some(5);
    w.store_rule(&allow);
    let decision = w
        .broker(Vec::new())
        .authorize(&w.request("filesystem.write"));
    assert!(matches!(
        decision,
        AuthorizationDecision::Denied {
            reason: DenialReason::UnenforceableConstraint { .. }
        }
    ));
    assert!(w.stored_grants().is_empty());
}

#[test]
fn a_held_grant_answers_only_within_the_bounds_current_policy_sets() {
    // Authority is checked against current policy at use time. An unconstrained
    // grant held before a bounded ALLOW was written must not answer past that
    // bound, or the same request would be refused or allowed depending only on
    // whether a grant predated the rule. Neither may the sandbox's view
    // (`holds`) widen past it.
    let w = World::new();
    let mut allow = w.rule(
        "filesystem.write",
        PolicyLayer::System,
        PolicyEffect::Allow,
        true,
    );
    allow.id = w.ids.next_id::<PolicyRuleId>();
    allow.constraints.max_operations = Some(100);
    w.store_rule(&allow);
    let broker = w.broker(vec![w.host_grant("filesystem.write")]);
    let request = w.request("filesystem.write");
    assert!(matches!(
        broker.authorize(&request),
        AuthorizationDecision::Denied {
            reason: DenialReason::UnenforceableConstraint { .. }
        }
    ));
    assert!(!broker.holds(&request));
}

#[test]
fn a_policy_minted_grant_does_not_outlive_the_allow_that_justified_it() {
    // With no rule speaking any more, a grant that existed only because a rule
    // said yes has nothing behind it.
    let w = World::new();
    let orphan = w.grant(
        "filesystem.write",
        GrantLifetime::PersistentPolicyDerived,
        GrantIssuer::Policy {
            rule_id: w.ids.next_id(),
        },
    );
    w.store_grant(&orphan);
    assert!(
        !w.broker(Vec::new())
            .authorize(&w.request("filesystem.write"))
            .is_allowed()
    );
}

// ── Approval ───────────────────────────────────────────────────────────────

#[test]
fn a_rule_that_asks_for_approval_is_not_satisfied_by_authority_obtained_without_asking() {
    // A host grant, or one policy minted, is not an approval. Letting either
    // answer a rule that says "ask" would make the rule decorative.
    let w = World::new();
    w.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::RequireApproval,
        true,
    );
    let decision = w
        .broker(vec![w.host_grant("filesystem.write")])
        .authorize(&w.request("filesystem.write"));
    assert_eq!(decision, AuthorizationDecision::ApprovalRequired);
}

#[test]
fn an_allow_once_is_spent_by_its_first_use() {
    // "Allow once" creates a one-use grant, sixth invariant is that it cannot
    // be reused. The second request goes back to asking.
    let w = World::new();
    w.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::RequireApproval,
        true,
    );
    let once = w.approved_grant("filesystem.write", GrantLifetime::OneUse, w.task_id);
    let broker = w.broker(Vec::new());

    assert_eq!(
        authorized(&broker.authorize(&w.request("filesystem.write"))),
        once.id
    );
    let spent = w.stored_grant(once.id);
    assert_eq!(spent.status, GrantStatus::Consumed);
    assert!(spent.consumed_at.is_some());

    assert_eq!(
        broker.authorize(&w.request("filesystem.write")),
        AuthorizationDecision::ApprovalRequired
    );
}

#[test]
fn a_standing_grant_is_used_before_a_one_use_grant_is_spent() {
    let w = World::new();
    let once = w.approved_grant("filesystem.write", GrantLifetime::OneUse, w.task_id);
    let host = w.host_grant("filesystem.write");
    assert_eq!(
        authorized(
            &w.broker(vec![host.clone()])
                .authorize(&w.request("filesystem.write"))
        ),
        host.id
    );
    assert_eq!(
        w.stored_grant(once.id).status,
        GrantStatus::Active,
        "not spent"
    );
}

#[test]
fn two_brokers_cannot_both_spend_one_allow_once() {
    // Two session workers over one database. The store's conditional update
    // decides the race; the loser does not get to use a spent grant.
    let w = World::new();
    w.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::RequireApproval,
        true,
    );
    let once = w.approved_grant("filesystem.write", GrantLifetime::OneUse, w.task_id);
    let a = w.broker(Vec::new());
    let b = w.broker(Vec::new());
    let first = a.authorize(&w.request("filesystem.write"));
    let second = b.authorize(&w.request("filesystem.write"));
    assert_eq!(authorized(&first), once.id);
    assert_eq!(second, AuthorizationDecision::ApprovalRequired);
}

#[test]
fn an_allow_for_the_task_ends_with_the_task() {
    // Task completion invalidates a task grant.
    let w = World::new();
    w.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::RequireApproval,
        true,
    );
    let for_task = w.approved_grant("filesystem.write", GrantLifetime::Task, w.task_id);
    let broker = w.broker(Vec::new());
    assert_eq!(
        authorized(&broker.authorize(&w.request("filesystem.write"))),
        for_task.id
    );
    assert_eq!(
        authorized(&broker.authorize(&w.request("filesystem.write"))),
        for_task.id,
        "and it is not spent by being used"
    );
    w.finish_task();
    assert_eq!(
        broker.authorize(&w.request("filesystem.write")),
        AuthorizationDecision::ApprovalRequired
    );
}

#[test]
fn an_allow_for_one_task_does_not_carry_to_another() {
    let w = World::new();
    w.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::RequireApproval,
        true,
    );
    let other_task = TaskId::generate();
    let mut request = w.request("filesystem.write");
    // Approved for this world's task; asked for under a different one.
    w.approved_grant("filesystem.write", GrantLifetime::Task, w.task_id);
    request.task_id = other_task;
    assert_eq!(
        w.broker(Vec::new()).authorize(&request),
        AuthorizationDecision::ApprovalRequired
    );
}

#[test]
fn an_allow_for_the_session_survives_the_task() {
    // ALLOWED_SESSION is the only allowing resolution that outlives the task
    // that asked for it.
    let w = World::new();
    w.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::RequireApproval,
        true,
    );
    let for_session = w.approved_grant("filesystem.write", GrantLifetime::Session, w.task_id);
    w.finish_task();
    assert_eq!(
        authorized(
            &w.broker(Vec::new())
                .authorize(&w.request("filesystem.write"))
        ),
        for_session.id
    );
}

// A grant delegated to a child lives for the child's task, read from the
// child's own record, and answers only that task's requests while it is live.
#[test]
fn a_delegated_task_grant_answers_its_holders_task_only_while_it_is_live() {
    use oath_core::capability::{GrantSubject, ResourceScope};
    let w = World::new();
    let parent = w.host_grant("filesystem.read");
    w.store_grant(&parent);
    let child = w.child_of(w.agent_id);
    let mut delegated = w.grant(
        "filesystem.read",
        GrantLifetime::Task,
        GrantIssuer::Delegation {
            parent_grant_id: parent.id,
        },
    );
    delegated.subject = GrantSubject::Agent(child);
    delegated.parent_grant_id = Some(parent.id);
    delegated.resource_scope = ResourceScope::Workspace {
        workspace_id: w.workspace_id,
    };
    w.store_grant(&delegated);
    let broker = w.broker(Vec::new());
    let mut request = w.request("filesystem.read");
    request.agent_id = child;
    assert_eq!(authorized(&broker.authorize(&request)), delegated.id);

    let mut elsewhere = request.clone();
    elsewhere.task_id = TaskId::generate();
    assert!(
        !matches!(
            broker.authorize(&elsewhere),
            AuthorizationDecision::Authorized { .. }
        ),
        "not under another task"
    );

    w.finish_task();
    assert!(
        !matches!(
            broker.authorize(&request),
            AuthorizationDecision::Authorized { .. }
        ),
        "and not once its task has ended"
    );
}

// ("One rule for a grant's chain"): a delegated grant is refused once an
// ancestor is revoked or has lapsed, its own record still ACTIVE and unexpired,
// by every one of the broker's three checks: a decision, what a view is derived
// from (`holds`), and a preview.
#[test]
fn a_delegated_grant_is_refused_once_an_ancestor_is_revoked_or_lapsed() {
    use oath_core::capability::{CapabilityGrant, GrantSubject, ResourceScope};
    use oath_core::event::{CapabilityGrantRevoked, DomainEvent, NewEvent, StreamRef};
    use oath_execution::CapabilityRequest;
    use oath_store::StateMutation;

    fn delegated_from(w: &World, parent: &CapabilityGrant) -> CapabilityRequest {
        let child = w.child_of(w.agent_id);
        let mut delegated = w.grant(
            "filesystem.read",
            GrantLifetime::Task,
            GrantIssuer::Delegation {
                parent_grant_id: parent.id,
            },
        );
        delegated.subject = GrantSubject::Agent(child);
        delegated.parent_grant_id = Some(parent.id);
        delegated.resource_scope = ResourceScope::Workspace {
            workspace_id: w.workspace_id,
        };
        w.store_grant(&delegated);
        let mut request = w.request("filesystem.read");
        request.agent_id = child;
        request
    }
    fn answers(w: &World, request: &CapabilityRequest) -> [bool; 3] {
        let broker = w.broker(Vec::new());
        [
            matches!(
                broker.authorize(request),
                AuthorizationDecision::Authorized { .. }
            ),
            broker.holds(request),
            broker.preview(request) == Some(true),
        ]
    }

    // Revoked.
    let w = World::new();
    let parent = w.host_grant("filesystem.read");
    w.store_grant(&parent);
    let request = delegated_from(&w, &parent);
    assert_eq!(answers(&w, &request), [true; 3], "before the revocation");
    w.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(parent.id),
                w.now(),
                DomainEvent::CapabilityGrantRevoked(CapabilityGrantRevoked {
                    grant_id: parent.id,
                    reason: "a person withdrew it".into(),
                }),
            )
            .build(),
            vec![StateMutation::RevokeCapabilityGrant {
                grant_id: parent.id,
            }],
        )
        .unwrap();
    assert_eq!(answers(&w, &request), [false; 3], "the parent revoked");

    // Lapsed: nothing marks it, its time alone ends it.
    let w = World::new();
    let mut parent = w.grant(
        "filesystem.read",
        GrantLifetime::TimeLease,
        GrantIssuer::Policy {
            rule_id: w.ids.next_id(),
        },
    );
    parent.expires_at = Some(
        w.now()
            .saturating_add(std::time::Duration::from_secs(3_600)),
    );
    w.store_grant(&parent);
    let request = delegated_from(&w, &parent);
    assert_eq!(answers(&w, &request), [true; 3], "before the lease lapses");
    w.clock.advance(std::time::Duration::from_secs(7_200));
    assert_eq!(
        answers(&w, &request),
        [false; 3],
        "the parent's lease lapsed"
    );
}

// ── Failing closed ─────────────────────────────────────────────────────────

#[test]
fn a_one_use_grant_held_only_in_memory_is_refused_rather_than_honoured_forever() {
    let w = World::new();
    let once = w.grant(
        "filesystem.write",
        GrantLifetime::OneUse,
        GrantIssuer::Policy {
            rule_id: w.ids.next_id(),
        },
    );
    assert_eq!(
        w.broker(vec![once])
            .authorize(&w.request("filesystem.write")),
        AuthorizationDecision::Denied {
            reason: DenialReason::unenforceable("lifetime")
        }
    );
}

#[test]
fn a_broker_that_cannot_read_its_rules_refuses() {
    // No store, no basis for yes. Answering as though no rule existed would
    // let a denial vanish with the database.
    let w = World::new();
    let broker = w.broker(vec![w.host_grant("filesystem.read")]);
    std::fs::remove_file(w.dir.path().join("state.db")).unwrap();
    assert_eq!(
        broker.authorize(&w.request("filesystem.read")),
        AuthorizationDecision::Denied {
            reason: DenialReason::StoreUnavailable
        }
    );
}
