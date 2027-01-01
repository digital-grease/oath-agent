//! The grant, policy rule, and approval stores (–, migration 0003).
//!
//! Every write here goes through [`EventWriter::commit`] with the event the
//! catalog gives it, because that is the only way a write reaches these tables.
//! The tests that matter most are the refusals: a one-use grant spent twice, an
//! approval answered twice, a lease with no end. Each of those is an authority
//! bug if storage lets it through, and each is checked with the event that
//! tried to accompany it, because a refused transition must take its event down
//! with it.

use crate::common;

use common::{Bootstrap, Harness};
use oath_core::capability::{
    ApprovalRequest, ApprovalResolution, ApprovalRisk, ApprovalStatus, CapabilityGrant,
    DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime, GrantStatus, GrantSubject,
    PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope, ResourceMatch,
    ResourceScope,
};
use oath_core::event::{
    ApprovalCancelled, ApprovalDenied, ApprovalExpired, ApprovalGranted, ApprovalRequested,
    CapabilityGrantConsumed, CapabilityGrantExpired, CapabilityGrantHeld,
    CapabilityGrantInvalidated, CapabilityGrantIssued, CapabilityGrantReleased,
    CapabilityGrantRevoked, DomainEvent, NewEvent, PolicyRuleCreated, StreamRef,
    WorkspaceTrustGranted, WorkspaceTrustRevoked,
};
use oath_core::ids::{
    AgentId, ApprovalRequestId, GrantId, OperationId, PolicyRuleId, ProcessId, SessionId, TaskId,
    WorkspaceId, WorkspaceTrustId,
};
use oath_core::workspace::{WorkspaceTrust, WorkspaceTrustSubject};
use oath_store::repository::{approval, grant, policy, trust};
use oath_store::{StateMutation, StoreError};

// ── Fixtures ───────────────────────────────────────────────────────────────

fn a_grant(h: &Harness, b: &Bootstrap, lifetime: GrantLifetime) -> CapabilityGrant {
    CapabilityGrant {
        id: h.world.next_id(),
        principal_id: b.principal_id,
        subject: GrantSubject::Agent(b.agent_id),
        capability: "filesystem.read".parse().unwrap(),
        resource_scope: ResourceScope::Task { task_id: b.task_id },
        constraints: GrantConstraints::default(),
        issued_by: GrantIssuer::Policy {
            rule_id: h.world.next_id(),
        },
        reason: "the user allowed reading this task's files".into(),
        parent_grant_id: None,
        lifetime,
        delegation_policy: DelegationPolicy::default(),
        created_at: h.now(),
        expires_at: None,
        consumed_at: None,
        held_for_operation_id: None,
        status: GrantStatus::Active,
    }
}

fn issue(h: &Harness, grant: &CapabilityGrant) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(grant.id),
                h.now(),
                DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(grant)),
            )
            .id(h.world.next_id())
            .principal(grant.principal_id)
            .build(),
            vec![StateMutation::InsertCapabilityGrant(Box::new(
                grant.clone(),
            ))],
        )
        .map(|_| ())
}

fn consume(h: &Harness, grant_id: GrantId) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(grant_id),
                h.now(),
                DomainEvent::CapabilityGrantConsumed(CapabilityGrantConsumed { grant_id }),
            )
            .id(h.world.next_id())
            .build(),
            vec![StateMutation::ConsumeCapabilityGrant { grant_id }],
        )
        .map(|_| ())
}

fn revoke(h: &Harness, grant_id: GrantId) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(grant_id),
                h.now(),
                DomainEvent::CapabilityGrantRevoked(CapabilityGrantRevoked {
                    grant_id,
                    reason: "task cancelled".into(),
                }),
            )
            .id(h.world.next_id())
            .build(),
            vec![StateMutation::RevokeCapabilityGrant { grant_id }],
        )
        .map(|_| ())
}

/// The grant sweep's two endings, each on the grant's own stream as every grant
/// event is.
fn expire(h: &Harness, grant_id: GrantId) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(grant_id),
                h.now(),
                DomainEvent::CapabilityGrantExpired(CapabilityGrantExpired { grant_id }),
            )
            .id(h.world.next_id())
            .build(),
            vec![StateMutation::ExpireCapabilityGrant { grant_id }],
        )
        .map(|_| ())
}

fn invalidate(h: &Harness, grant_id: GrantId) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(grant_id),
                h.now(),
                DomainEvent::CapabilityGrantInvalidated(CapabilityGrantInvalidated {
                    grant_id,
                    reason: "its task has ended".into(),
                }),
            )
            .id(h.world.next_id())
            .build(),
            vec![StateMutation::InvalidateCapabilityGrant { grant_id }],
        )
        .map(|_| ())
}

fn a_rule(h: &Harness, scope: PolicyScope, effect: PolicyEffect) -> PolicyRule {
    PolicyRule {
        id: h.world.next_id(),
        scope,
        effect,
        matcher: PolicyMatcher::Capability {
            capability: "network.connect".parse().unwrap(),
            resource: ResourceMatch::Any,
        },
        constraints: GrantConstraints::default(),
        source: PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: None,
        created_at: h.now(),
        revoked_at: None,
    }
}

fn create_rule(h: &Harness, rule: &PolicyRule) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                h.now(),
                DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(rule)),
            )
            .id(h.world.next_id())
            .build(),
            vec![StateMutation::InsertPolicyRule(Box::new(rule.clone()))],
        )
        .map(|_| ())
}

fn an_approval(h: &Harness, b: &Bootstrap) -> ApprovalRequest {
    ApprovalRequest {
        id: h.world.next_id(),
        principal_id: b.principal_id,
        requesting_agent_id: b.agent_id,
        task_id: b.task_id,
        operation_id: None,
        capability: "network.connect".parse().unwrap(),
        resource_scope: ResourceScope::Task { task_id: b.task_id },
        reason: "cargo fetch wants outbound HTTPS to crates.io".into(),
        risk: ApprovalRisk::Medium,
        status: ApprovalStatus::Pending,
        created_at: h.now(),
        expires_at: None,
        resolved_at: None,
        resolution: None,
        resolved_by: None,
        extension_id: None,
        resolved_via: None,
        taint: None,
        change: None,
    }
}

fn request_approval(h: &Harness, request: &ApprovalRequest) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::task(request.task_id),
                h.now(),
                DomainEvent::ApprovalRequested(ApprovalRequested::from(request)),
            )
            .id(h.world.next_id())
            .principal(request.principal_id)
            .task(request.task_id)
            .build(),
            vec![StateMutation::InsertApprovalRequest(Box::new(
                request.clone(),
            ))],
        )
        .map(|_| ())
}

fn answer(
    h: &Harness,
    task_id: TaskId,
    approval_id: ApprovalRequestId,
    resolution: ApprovalResolution,
) -> Result<(), StoreError> {
    // The principal the request was raised for answers it, which is a
    // principal the store already holds (`resolved_by` references one).
    let decider = approval::get(&h.db.reader().unwrap(), approval_id)
        .unwrap()
        .map(|request| request.principal_id);
    let payload = if resolution == ApprovalResolution::Denied {
        DomainEvent::ApprovalDenied(ApprovalDenied {
            approval_id,
            resolved_by: decider,
            resolved_via: Some("oath".to_owned()),
        })
    } else {
        DomainEvent::ApprovalGranted(ApprovalGranted {
            approval_id,
            resolution,
            resolved_by: decider,
            resolved_via: Some("oath".to_owned()),
        })
    };
    h.writer
        .commit(
            NewEvent::builder(StreamRef::task(task_id), h.now(), payload)
                .id(h.world.next_id())
                .task(task_id)
                .build(),
            vec![StateMutation::ResolveApprovalRequest {
                approval_id,
                resolution,
                resolved_by: decider,
                // The client that answered.
                resolved_via: Some("oath".to_owned()),
            }],
        )
        .map(|_| ())
}

fn event_count(h: &Harness) -> i64 {
    h.db.reader()
        .unwrap()
        .query_row("SELECT count(*) FROM events", [], |row| row.get(0))
        .unwrap()
}

// ── Grants ─────────────────────────────────────────────────────────────────

#[test]
fn a_grant_survives_a_storage_round_trip_field_for_field() {
    // Every field, with the sum types in their non-default variants and every
    // bound set, so a column that is written and not read back, or read into
    // the wrong field, fails here rather than in the broker.
    let h = Harness::new();
    let b = h.bootstrap();
    let mut parent = a_grant(&h, &b, GrantLifetime::Session);
    parent.delegation_policy = DelegationPolicy {
        allowed: true,
        max_depth: 2,
    };
    issue(&h, &parent).unwrap();

    let process: ProcessId = h.world.next_id();
    let child = CapabilityGrant {
        id: h.world.next_id(),
        principal_id: b.principal_id,
        subject: GrantSubject::Process(process),
        capability: "process.exec".parse().unwrap(),
        resource_scope: ResourceScope::Workspace {
            workspace_id: h.world.next_id::<WorkspaceId>(),
        },
        constraints: GrantConstraints {
            max_bytes: Some(4096),
            max_operations: Some(3),
            read_only: true,
            rate_limit_per_minute: Some(10),
        },
        issued_by: GrantIssuer::Delegation {
            parent_grant_id: parent.id,
        },
        reason: "attenuated for the build step".into(),
        parent_grant_id: Some(parent.id),
        lifetime: GrantLifetime::TimeLease,
        delegation_policy: DelegationPolicy {
            allowed: true,
            max_depth: 1,
        },
        created_at: h.now(),
        expires_at: Some(h.now()),
        consumed_at: None,
        held_for_operation_id: None,
        status: GrantStatus::Active,
    };
    issue(&h, &child).unwrap();

    let connection = h.db.reader().unwrap();
    assert_eq!(
        grant::get(&connection, child.id).unwrap(),
        Some(child.clone())
    );
    assert_eq!(
        grant::get(&connection, parent.id).unwrap(),
        Some(parent.clone())
    );
    assert_eq!(
        grant::list_children(&connection, parent.id).unwrap(),
        vec![child]
    );
}

#[test]
fn a_one_use_grant_can_be_spent_exactly_once() {
    // Sixth invariant, held by storage. The second spend changes no row, is
    // refused, and takes its event down with it: a ledger saying a grant was
    // consumed twice would be an audit record of a use that the state tables
    // say never happened.
    let h = Harness::new();
    let b = h.bootstrap();
    let once = a_grant(&h, &b, GrantLifetime::OneUse);
    issue(&h, &once).unwrap();

    consume(&h, once.id).unwrap();
    let spent = grant::get(&h.db.reader().unwrap(), once.id)
        .unwrap()
        .unwrap();
    assert_eq!(spent.status, GrantStatus::Consumed);
    assert!(spent.consumed_at.is_some(), "a spent grant says when");

    let before = event_count(&h);
    let err = consume(&h, once.id).unwrap_err();
    assert!(
        matches!(err, StoreError::InvalidTransition { ref actual, target: "CONSUMED", .. } if actual == "CONSUMED"),
        "{err:?}"
    );
    assert_eq!(
        event_count(&h),
        before,
        "the refused spend left no event behind"
    );
}

fn hold_or_release(
    h: &Harness,
    grant_id: GrantId,
    operation_id: OperationId,
    hold: bool,
) -> Result<(), StoreError> {
    let (payload, mutation) = if hold {
        (
            DomainEvent::CapabilityGrantHeld(CapabilityGrantHeld {
                grant_id,
                operation_id,
            }),
            StateMutation::HoldCapabilityGrant {
                grant_id,
                operation_id,
            },
        )
    } else {
        (
            DomainEvent::CapabilityGrantReleased(CapabilityGrantReleased {
                grant_id,
                operation_id,
            }),
            StateMutation::ReleaseCapabilityGrant {
                grant_id,
                operation_id,
            },
        )
    };
    h.writer
        .commit(
            NewEvent::builder(StreamRef::capability(grant_id), h.now(), payload)
                .id(h.world.next_id())
                .build(),
            vec![mutation],
        )
        .map(|_| ())
}

// "two calls, one answer" is a fact storage refuses. A one-use grant held for
// none is held by the first operation that asks, and a second is refused with
// its event; only the operation holding it releases it; and what it is held for
// survives the round trip.
#[test]
fn a_one_use_grant_is_held_by_one_operation_and_released_only_by_it() {
    let h = Harness::new();
    let b = h.bootstrap();
    let once = a_grant(&h, &b, GrantLifetime::OneUse);
    issue(&h, &once).unwrap();
    let (first, second): (OperationId, OperationId) = (h.world.next_id(), h.world.next_id());

    hold_or_release(&h, once.id, first, true).unwrap();
    let held = grant::get(&h.db.reader().unwrap(), once.id)
        .unwrap()
        .unwrap();
    assert_eq!(held.held_for_operation_id, Some(first));
    assert_eq!(held.status, GrantStatus::Active, "held, not spent");
    assert_eq!(
        grant::list_held_for(&h.db.reader().unwrap(), first).unwrap(),
        vec![held]
    );

    let before = event_count(&h);
    let err = hold_or_release(&h, once.id, second, true).unwrap_err();
    assert!(
        matches!(err, StoreError::InvalidTransition { target: "HELD", .. }),
        "{err:?}"
    );
    let err = hold_or_release(&h, once.id, second, false).unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::InvalidTransition {
                target: "RELEASED",
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(event_count(&h), before, "neither refusal left an event");

    hold_or_release(&h, once.id, first, false).unwrap();
    hold_or_release(&h, once.id, second, true).unwrap();
    assert_eq!(
        grant::get(&h.db.reader().unwrap(), once.id)
            .unwrap()
            .unwrap()
            .held_for_operation_id,
        Some(second),
        "released, it is the next operation's to hold"
    );

    // A grant for longer is never held: it answers every request it covers.
    let standing = a_grant(&h, &b, GrantLifetime::Session);
    issue(&h, &standing).unwrap();
    assert!(hold_or_release(&h, standing.id, first, true).is_err());

    // Minted held, as an answer given once is, and read back so.
    let mut minted = a_grant(&h, &b, GrantLifetime::OneUse);
    minted.held_for_operation_id = Some(first);
    issue(&h, &minted).unwrap();
    assert_eq!(
        grant::get(&h.db.reader().unwrap(), minted.id).unwrap(),
        Some(minted)
    );
}

#[test]
fn only_a_one_use_grant_can_be_consumed() {
    // Consuming a task grant would quietly revoke it under a status that
    // claims it was spent. The refusal names the lifetime, so the caller learns
    // it was never spendable rather than that someone got there first.
    let h = Harness::new();
    let b = h.bootstrap();
    let task_grant = a_grant(&h, &b, GrantLifetime::Task);
    issue(&h, &task_grant).unwrap();

    let err = consume(&h, task_grant.id).unwrap_err();
    assert!(
        matches!(err, StoreError::InvalidTransition { ref actual, .. } if actual.contains("TASK")),
        "{err:?}"
    );
    let unchanged = grant::get(&h.db.reader().unwrap(), task_grant.id)
        .unwrap()
        .unwrap();
    assert_eq!(unchanged.status, GrantStatus::Active);
}

#[test]
fn spending_or_revoking_an_unrecorded_grant_is_not_found() {
    let h = Harness::new();
    h.bootstrap();
    let nobody: GrantId = h.world.next_id();
    assert!(matches!(
        consume(&h, nobody).unwrap_err(),
        StoreError::NotFound { .. }
    ));
    assert!(matches!(
        revoke(&h, nobody).unwrap_err(),
        StoreError::NotFound { .. }
    ));
}

#[test]
fn a_spent_grant_cannot_be_revoked_after_the_fact() {
    // Revocation is a withdrawal of authority that still stands. Writing it
    // over a consumption would replace the record of a use with the record of
    // a withdrawal that never took effect.
    let h = Harness::new();
    let b = h.bootstrap();
    let once = a_grant(&h, &b, GrantLifetime::OneUse);
    issue(&h, &once).unwrap();
    consume(&h, once.id).unwrap();
    assert!(matches!(
        revoke(&h, once.id).unwrap_err(),
        StoreError::InvalidTransition {
            target: "REVOKED",
            ..
        }
    ));

    let standing = a_grant(&h, &b, GrantLifetime::Session);
    issue(&h, &standing).unwrap();
    revoke(&h, standing.id).unwrap();
    assert_eq!(
        grant::get(&h.db.reader().unwrap(), standing.id)
            .unwrap()
            .unwrap()
            .status,
        GrantStatus::Revoked
    );
    assert!(
        revoke(&h, standing.id).is_err(),
        "and a revocation is not repeatable"
    );
}

#[test]
fn the_sweep_ends_only_an_active_grant_and_never_rewrites_an_ending() {
    // The sweep makes the ledger say what is true of a grant whose time or
    // bound has passed. It must not write over a record that already says what
    // happened to a grant, a use or a withdrawal, nor end one twice.
    let h = Harness::new();
    let b = h.bootstrap();
    let status = |id: GrantId| {
        grant::get(&h.db.reader().unwrap(), id)
            .unwrap()
            .unwrap()
            .status
    };

    let lapsed = a_grant(&h, &b, GrantLifetime::Session);
    issue(&h, &lapsed).unwrap();
    expire(&h, lapsed.id).unwrap();
    assert_eq!(status(lapsed.id), GrantStatus::Expired);

    let bound = a_grant(&h, &b, GrantLifetime::Task);
    issue(&h, &bound).unwrap();
    invalidate(&h, bound.id).unwrap();
    assert_eq!(status(bound.id), GrantStatus::Invalid);

    for ended in [lapsed.id, bound.id] {
        assert!(matches!(
            expire(&h, ended).unwrap_err(),
            StoreError::InvalidTransition { .. }
        ));
        assert!(matches!(
            invalidate(&h, ended).unwrap_err(),
            StoreError::InvalidTransition { .. }
        ));
    }

    let spent = a_grant(&h, &b, GrantLifetime::OneUse);
    issue(&h, &spent).unwrap();
    consume(&h, spent.id).unwrap();
    assert!(matches!(
        invalidate(&h, spent.id).unwrap_err(),
        StoreError::InvalidTransition {
            target: "INVALID",
            ..
        }
    ));
    assert_eq!(
        status(spent.id),
        GrantStatus::Consumed,
        "the use stays recorded"
    );

    let withdrawn = a_grant(&h, &b, GrantLifetime::Session);
    issue(&h, &withdrawn).unwrap();
    revoke(&h, withdrawn.id).unwrap();
    assert!(matches!(
        expire(&h, withdrawn.id).unwrap_err(),
        StoreError::InvalidTransition {
            target: "EXPIRED",
            ..
        }
    ));
    assert_eq!(status(withdrawn.id), GrantStatus::Revoked);

    let nobody: GrantId = h.world.next_id();
    assert!(matches!(
        expire(&h, nobody).unwrap_err(),
        StoreError::NotFound { .. }
    ));
}

#[test]
fn a_time_lease_with_no_end_is_refused_by_storage() {
    // A lease nobody bounded is the immortal grant out, and it must not become
    // one by reaching the table.
    let h = Harness::new();
    let b = h.bootstrap();
    let mut lease = a_grant(&h, &b, GrantLifetime::TimeLease);
    lease.expires_at = None;
    assert!(issue(&h, &lease).is_err());
    assert_eq!(grant::get(&h.db.reader().unwrap(), lease.id).unwrap(), None);
}

#[test]
fn a_delegated_grant_must_name_its_issuer_as_its_parent() {
    // `GrantIssuer::Delegation` and `parent_grant_id` state one fact twice. A
    // row where they disagree has two parents and no answer to which revocation
    // should propagate from.
    let h = Harness::new();
    let b = h.bootstrap();
    let real_parent = a_grant(&h, &b, GrantLifetime::Session);
    let other_parent = a_grant(&h, &b, GrantLifetime::Session);
    issue(&h, &real_parent).unwrap();
    issue(&h, &other_parent).unwrap();

    let mut child = a_grant(&h, &b, GrantLifetime::Session);
    child.parent_grant_id = Some(real_parent.id);
    child.issued_by = GrantIssuer::Delegation {
        parent_grant_id: other_parent.id,
    };
    assert!(issue(&h, &child).is_err());
}

#[test]
fn a_grant_for_an_unknown_principal_is_a_missing_reference() {
    let h = Harness::new();
    let b = h.bootstrap();
    let mut orphan = a_grant(&h, &b, GrantLifetime::Session);
    orphan.principal_id = h.world.next_id();
    assert!(matches!(
        issue(&h, &orphan).unwrap_err(),
        StoreError::MissingReference { .. }
    ));
}

#[test]
fn the_active_grants_of_a_subject_are_its_own_and_only_the_active_ones() {
    let h = Harness::new();
    let b = h.bootstrap();
    let first = a_grant(&h, &b, GrantLifetime::Session);
    let revoked = a_grant(&h, &b, GrantLifetime::Session);
    let second = a_grant(&h, &b, GrantLifetime::Task);
    let mut someone_else = a_grant(&h, &b, GrantLifetime::Session);
    someone_else.subject = GrantSubject::Agent(h.world.next_id::<AgentId>());
    for g in [&first, &revoked, &second, &someone_else] {
        issue(&h, g).unwrap();
    }
    revoke(&h, revoked.id).unwrap();

    let connection = h.db.reader().unwrap();
    let held = grant::list_active_for_subject(&connection, GrantSubject::Agent(b.agent_id))
        .unwrap()
        .into_iter()
        .map(|g| g.id)
        .collect::<Vec<_>>();
    assert_eq!(held, vec![first.id, second.id], "mint order, active only");

    let everyone = grant::list_active(&connection)
        .unwrap()
        .into_iter()
        .map(|g| g.id)
        .collect::<Vec<_>>();
    assert_eq!(everyone, vec![first.id, second.id, someone_else.id]);
}

// ── Policy rules ───────────────────────────────────────────────────────────

#[test]
fn a_policy_rule_survives_a_storage_round_trip_in_every_scope() {
    let h = Harness::new();
    let b = h.bootstrap();
    let scopes = [
        PolicyScope::Global,
        PolicyScope::Principal {
            principal_id: b.principal_id,
        },
        PolicyScope::Workspace {
            workspace_id: h.world.next_id(),
        },
        PolicyScope::Task { task_id: b.task_id },
        PolicyScope::Session {
            session_id: h.world.next_id::<SessionId>(),
        },
    ];
    let connection = h.db.reader().unwrap();
    for (i, scope) in scopes.into_iter().enumerate() {
        let mut rule = a_rule(&h, scope, PolicyEffect::RequireApproval);
        rule.priority = -3 + i32::try_from(i).unwrap();
        rule.source = PolicyLayer::Workspace;
        rule.trusted = i % 2 == 0;
        rule.constraints = GrantConstraints {
            max_bytes: None,
            max_operations: Some(1),
            read_only: true,
            rate_limit_per_minute: None,
        };
        rule.matcher = PolicyMatcher::Capability {
            capability: rule.matcher.capability().unwrap().clone(),
            resource: ResourceMatch::Scope {
                resource_scope: ResourceScope::Task { task_id: b.task_id },
            },
        };
        create_rule(&h, &rule).unwrap();
        assert_eq!(policy::get(&connection, rule.id).unwrap(), Some(rule));
    }
}

#[test]
fn rules_are_listed_by_capability_including_the_untrusted_ones() {
    // Explain has to be able to say a rule matched and was discounted, so the
    // store hands back untrusted rules along with the rest and leaves
    // discounting to the merge.
    let h = Harness::new();
    h.bootstrap();
    let trusted = a_rule(&h, PolicyScope::Global, PolicyEffect::Deny);
    let mut untrusted = a_rule(&h, PolicyScope::Global, PolicyEffect::Allow);
    untrusted.trusted = false;
    untrusted.source = PolicyLayer::Workspace;
    let mut other = a_rule(&h, PolicyScope::Global, PolicyEffect::Allow);
    other.matcher = PolicyMatcher::Capability {
        capability: "filesystem.read".parse().unwrap(),
        resource: ResourceMatch::Any,
    };
    for rule in [&trusted, &untrusted, &other] {
        create_rule(&h, rule).unwrap();
    }

    let connection = h.db.reader().unwrap();
    let found = policy::list_for_capability(&connection, &"network.connect".parse().unwrap())
        .unwrap()
        .into_iter()
        .map(|r| r.id)
        .collect::<Vec<PolicyRuleId>>();
    assert_eq!(found, vec![trusted.id, untrusted.id]);
}

// ── Approvals ──────────────────────────────────────────────────────────────

// The client that answered is recorded with the answer, so a question nobody
// has answered names no client, and the store refuses one that does.
#[test]
fn a_question_not_yet_answered_names_no_client_that_answered_it() {
    let h = Harness::new();
    let b = h.bootstrap();
    let request = ApprovalRequest {
        resolved_via: Some("oath acp".into()),
        ..an_approval(&h, &b)
    };
    let before = event_count(&h);
    request_approval(&h, &request).unwrap_err();
    assert_eq!(event_count(&h), before);
    assert_eq!(
        approval::get(&h.db.reader().unwrap(), request.id).unwrap(),
        None
    );
}

#[test]
fn an_approval_is_answered_once_and_its_answer_is_kept() {
    let h = Harness::new();
    let b = h.bootstrap();
    let request = an_approval(&h, &b);
    request_approval(&h, &request).unwrap();

    let connection = h.db.reader().unwrap();
    assert_eq!(
        approval::get(&connection, request.id).unwrap(),
        Some(request.clone())
    );
    assert_eq!(
        approval::list_pending(&connection).unwrap(),
        vec![request.clone()]
    );

    answer(&h, b.task_id, request.id, ApprovalResolution::AllowedOnce).unwrap();
    let answered = approval::get(&connection, request.id).unwrap().unwrap();
    assert_eq!(answered.status, ApprovalStatus::Resolved);
    assert_eq!(answered.resolution, Some(ApprovalResolution::AllowedOnce));
    assert!(
        answered.resolved_at.is_some(),
        "set together with the resolution"
    );
    assert_eq!(answered.resolved_via.as_deref(), Some("oath"));
    assert!(approval::list_pending(&connection).unwrap().is_empty());

    // A second answer may be a different one, and the first may already have
    // minted a grant. Overwriting it would leave that grant with an issuer
    // whose recorded decision no longer says what authorized it.
    let before = event_count(&h);
    let err = answer(&h, b.task_id, request.id, ApprovalResolution::Denied).unwrap_err();
    assert!(
        matches!(err, StoreError::InvalidTransition { ref actual, target: "RESOLVED", .. } if actual == "RESOLVED"),
        "{err:?}"
    );
    assert_eq!(event_count(&h), before);
    assert_eq!(
        approval::get(&connection, request.id)
            .unwrap()
            .unwrap()
            .resolution,
        Some(ApprovalResolution::AllowedOnce),
        "the first answer stands"
    );
    assert_eq!(
        approval::list_for_task(&connection, b.task_id)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn storage_refuses_a_resolution_without_a_resolved_status() {
    // `resolution?` and `resolved_at?` are set together and only when RESOLVED.
    // A pending request carrying an answer would read as undecided to one
    // caller and decided to another.
    let h = Harness::new();
    let b = h.bootstrap();

    let mut answered_but_pending = an_approval(&h, &b);
    answered_but_pending.resolution = Some(ApprovalResolution::AllowedTask);
    answered_but_pending.resolved_at = Some(h.now());
    assert!(request_approval(&h, &answered_but_pending).is_err());

    let mut resolved_without_a_time = an_approval(&h, &b);
    resolved_without_a_time.status = ApprovalStatus::Resolved;
    resolved_without_a_time.resolution = Some(ApprovalResolution::Denied);
    assert!(request_approval(&h, &resolved_without_a_time).is_err());

    // An expiry carries no answer at all, and is not refused.
    let mut expired = an_approval(&h, &b);
    expired.status = ApprovalStatus::Expired;
    request_approval(&h, &expired).unwrap();
    assert!(matches!(
        answer(&h, b.task_id, expired.id, ApprovalResolution::AllowedOnce).unwrap_err(),
        StoreError::InvalidTransition { .. }
    ));
}

#[test]
fn an_approval_for_an_unknown_agent_is_a_missing_reference() {
    let h = Harness::new();
    let b = h.bootstrap();
    let mut request = an_approval(&h, &b);
    request.requesting_agent_id = h.world.next_id();
    assert!(matches!(
        request_approval(&h, &request).unwrap_err(),
        StoreError::MissingReference { .. }
    ));
}

fn end_unanswered(
    h: &Harness,
    task_id: TaskId,
    approval_id: ApprovalRequestId,
    expire: bool,
) -> Result<(), StoreError> {
    let (payload, mutation) = if expire {
        (
            DomainEvent::ApprovalExpired(ApprovalExpired { approval_id }),
            StateMutation::ExpireApprovalRequest { approval_id },
        )
    } else {
        (
            DomainEvent::ApprovalCancelled(ApprovalCancelled { approval_id }),
            StateMutation::CancelApprovalRequest { approval_id },
        )
    };
    h.writer
        .commit(
            NewEvent::builder(StreamRef::task(task_id), h.now(), payload)
                .id(h.world.next_id())
                .task(task_id)
                .build(),
            vec![mutation],
        )
        .map(|_| ())
}

#[test]
fn an_unanswered_request_ends_without_acquiring_an_answer() {
    // An expiry and a cancellation carry no resolution and never acquire one.
    // Both leave the request's resolution and resolved_at empty, which is what
    // keeps "nobody answered" distinct from "somebody said no".
    let h = Harness::new();
    let b = h.bootstrap();
    let connection = h.db.reader().unwrap();
    for (expire, status) in [
        (true, ApprovalStatus::Expired),
        (false, ApprovalStatus::Cancelled),
    ] {
        let request = an_approval(&h, &b);
        request_approval(&h, &request).unwrap();
        end_unanswered(&h, b.task_id, request.id, expire).unwrap();
        let ended = approval::get(&connection, request.id).unwrap().unwrap();
        assert_eq!(ended.status, status);
        assert_eq!(ended.resolution, None);
        assert_eq!(ended.resolved_at, None);

        // And nobody can answer it afterwards.
        assert!(matches!(
            answer(&h, b.task_id, request.id, ApprovalResolution::AllowedOnce).unwrap_err(),
            StoreError::InvalidTransition { .. }
        ));
    }
}

#[test]
fn an_answered_request_cannot_expire_afterwards() {
    // The answer may already have minted a grant. An expiry written over it
    // would leave that grant's issuer saying nobody decided.
    let h = Harness::new();
    let b = h.bootstrap();
    let request = an_approval(&h, &b);
    request_approval(&h, &request).unwrap();
    answer(&h, b.task_id, request.id, ApprovalResolution::AllowedTask).unwrap();

    let before = event_count(&h);
    for expire in [true, false] {
        assert!(matches!(
            end_unanswered(&h, b.task_id, request.id, expire).unwrap_err(),
            StoreError::InvalidTransition { ref actual, .. } if actual == "RESOLVED"
        ));
    }
    assert_eq!(event_count(&h), before);
    let nobody: ApprovalRequestId = h.world.next_id();
    assert!(matches!(
        end_unanswered(&h, b.task_id, nobody, true).unwrap_err(),
        StoreError::NotFound { .. }
    ));
}

// ── Workspace trust ────────────────────────────────────────────────────────

fn a_trust(h: &Harness, b: &Bootstrap, subject: WorkspaceTrustSubject) -> WorkspaceTrust {
    WorkspaceTrust {
        id: h.world.next_id(),
        subject,
        granted_by: b.principal_id,
        granted_at: h.now(),
        revoked_at: None,
    }
}

fn grant_trust(h: &Harness, record: &WorkspaceTrust) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                h.now(),
                DomainEvent::WorkspaceTrustGranted(WorkspaceTrustGranted::from(record)),
            )
            .id(h.world.next_id())
            .principal(record.granted_by)
            .build(),
            vec![StateMutation::InsertWorkspaceTrust(Box::new(
                record.clone(),
            ))],
        )
        .map(|_| ())
}

fn revoke_trust(h: &Harness, trust_id: WorkspaceTrustId) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                h.now(),
                DomainEvent::WorkspaceTrustRevoked(WorkspaceTrustRevoked { trust_id }),
            )
            .id(h.world.next_id())
            .build(),
            vec![StateMutation::RevokeWorkspaceTrust { trust_id }],
        )
        .map(|_| ())
}

#[test]
fn an_untrusted_repository_is_one_with_no_record_in_force() {
    // Absence is untrusted, not undecided.
    let h = Harness::new();
    h.bootstrap();
    let connection = h.db.reader().unwrap();
    let subject = WorkspaceTrustSubject::repository_path("/home/user/project").unwrap();
    assert_eq!(trust::find_in_force(&connection, &subject).unwrap(), None);
}

#[test]
fn trust_survives_a_storage_round_trip_for_every_subject_kind() {
    let h = Harness::new();
    let b = h.bootstrap();
    let connection = h.db.reader().unwrap();
    for subject in [
        WorkspaceTrustSubject::repository_path("/home/user/project").unwrap(),
        WorkspaceTrustSubject::repository_identity("forge.example/team/project").unwrap(),
        WorkspaceTrustSubject::repository_revision("0123abcd").unwrap(),
    ] {
        let record = a_trust(&h, &b, subject.clone());
        grant_trust(&h, &record).unwrap();
        assert_eq!(
            trust::get(&connection, record.id).unwrap(),
            Some(record.clone())
        );
        assert_eq!(
            trust::find_in_force(&connection, &subject).unwrap(),
            Some(record)
        );
    }
}

#[test]
fn a_repository_is_trusted_once_at_a_time_and_its_history_is_kept() {
    let h = Harness::new();
    let b = h.bootstrap();
    let connection = h.db.reader().unwrap();
    let subject = WorkspaceTrustSubject::repository_identity("forge.example/team/project").unwrap();

    let first = a_trust(&h, &b, subject.clone());
    grant_trust(&h, &first).unwrap();
    let duplicate = a_trust(&h, &b, subject.clone());
    assert!(matches!(
        grant_trust(&h, &duplicate).unwrap_err(),
        StoreError::AlreadyExists { .. }
    ));

    revoke_trust(&h, first.id).unwrap();
    assert_eq!(trust::find_in_force(&connection, &subject).unwrap(), None);
    let revoked = trust::get(&connection, first.id).unwrap().unwrap();
    assert!(revoked.revoked_at.is_some(), "kept, with the date it ended");

    // A second revocation would overwrite the date trust actually ended.
    assert!(matches!(
        revoke_trust(&h, first.id).unwrap_err(),
        StoreError::InvalidTransition { .. }
    ));

    let again = a_trust(&h, &b, subject.clone());
    grant_trust(&h, &again).unwrap();
    assert_eq!(
        trust::find_in_force(&connection, &subject)
            .unwrap()
            .map(|t| t.id),
        Some(again.id)
    );
    assert_eq!(
        trust::history(&connection, &subject)
            .unwrap()
            .into_iter()
            .map(|t| t.id)
            .collect::<Vec<_>>(),
        vec![first.id, again.id]
    );

    let nobody: WorkspaceTrustId = h.world.next_id();
    assert!(matches!(
        revoke_trust(&h, nobody).unwrap_err(),
        StoreError::NotFound { .. }
    ));
}

#[test]
fn trust_in_one_revision_is_not_trust_in_another() {
    // A revision trust names one revision and does not carry to a later one,
    // which is the point of offering it.
    let h = Harness::new();
    let b = h.bootstrap();
    grant_trust(
        &h,
        &a_trust(
            &h,
            &b,
            WorkspaceTrustSubject::repository_revision("aaaa").unwrap(),
        ),
    )
    .unwrap();
    let connection = h.db.reader().unwrap();
    assert_eq!(
        trust::find_in_force(
            &connection,
            &WorkspaceTrustSubject::repository_revision("bbbb").unwrap()
        )
        .unwrap(),
        None
    );
}

#[test]
fn a_standing_rule_keeps_the_approval_that_created_it() {
    // `approved_by?`, and the foreign key behind it: a rule claiming an
    // approval that does not exist would be a standing answer to a question
    // nobody asked.
    let h = Harness::new();
    let b = h.bootstrap();
    let request = an_approval(&h, &b);
    request_approval(&h, &request).unwrap();

    let mut answered = a_rule(&h, PolicyScope::Global, PolicyEffect::Allow);
    answered.approved_by = Some(request.id);
    create_rule(&h, &answered).unwrap();
    assert_eq!(
        policy::get(&h.db.reader().unwrap(), answered.id).unwrap(),
        Some(answered)
    );

    let mut invented = a_rule(&h, PolicyScope::Global, PolicyEffect::Allow);
    invented.approved_by = Some(h.world.next_id());
    assert!(matches!(
        create_rule(&h, &invented).unwrap_err(),
        StoreError::MissingReference { .. }
    ));
}

// ── Task constraints ───────────────────────────────────────────────────────

#[test]
fn a_task_constraint_survives_a_storage_round_trip_and_needs_its_task() {
    // After a restart, `active_constraint_ids` is resolved against these rows,
    // so a row must read back as what was written.
    use oath_core::authority::EvidenceAuthority;
    use oath_core::task::{TaskConstraint, TaskConstraintKind, TaskConstraintStatus};
    use oath_store::repository::constraint;

    let h = Harness::new();
    let b = h.bootstrap();
    let record = |task_id: TaskId| TaskConstraint {
        id: h.world.next_id(),
        task_id,
        kind: TaskConstraintKind::Prohibition,
        content: "filesystem.write on the workspace was denied by the user.".into(),
        source_event_id: h.world.next_id(),
        authority: EvidenceAuthority::UserExplicit,
        status: TaskConstraintStatus::Active,
        created_at: h.now(),
        expires_at: None,
    };
    let commit = |c: &TaskConstraint| {
        h.writer.commit(
            NewEvent::builder(
                StreamRef::task(c.task_id),
                h.now(),
                DomainEvent::ApprovalDenied(ApprovalDenied {
                    approval_id: h.world.next_id(),
                    resolved_by: None,
                    resolved_via: None,
                }),
            )
            .id(c.source_event_id)
            .build(),
            vec![StateMutation::InsertTaskConstraint(Box::new(c.clone()))],
        )
    };

    let kept = record(b.task_id);
    commit(&kept).unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(
        constraint::get(&reader, kept.id).unwrap(),
        Some(kept.clone())
    );
    assert_eq!(
        constraint::list_for_task(&reader, b.task_id).unwrap(),
        vec![kept]
    );

    assert!(matches!(
        commit(&record(h.world.next_id())).unwrap_err(),
        StoreError::MissingReference { .. }
    ));
}

// A `USER_EXPLICIT` constraint stands at the person's own standing, so the
// repository refuses one whose source is not a person's `approval.denied` on
// its own task's stream: a grant, another task's denial, or an event the ledger
// does not hold. A policy's refusal, `TOOL_DIRECT_OBSERVATION`, is recorded
// from any source, as the broker records one.
#[test]
fn a_persons_refusal_is_recorded_only_from_the_persons_answer_on_its_own_task() {
    use oath_core::authority::EvidenceAuthority;
    use oath_core::task::{TaskConstraint, TaskConstraintKind, TaskConstraintStatus};
    use oath_store::repository::constraint;

    let h = Harness::new();
    let b = h.bootstrap();
    let record = |authority, source_event_id| TaskConstraint {
        id: h.world.next_id(),
        task_id: b.task_id,
        kind: TaskConstraintKind::Prohibition,
        content: "filesystem.write on the workspace was refused.".into(),
        source_event_id,
        authority,
        status: TaskConstraintStatus::Active,
        created_at: h.now(),
        expires_at: None,
    };
    // `c`, committed with `answer` on `stream` as its source, named `id`.
    let commit = |c: &TaskConstraint,
                  stream: StreamRef,
                  answer: DomainEvent,
                  id: oath_core::ids::EventId| {
        h.writer.commit(
            NewEvent::builder(stream, h.now(), answer).id(id).build(),
            vec![StateMutation::InsertTaskConstraint(Box::new(c.clone()))],
        )
    };
    let denied = || {
        DomainEvent::ApprovalDenied(ApprovalDenied {
            approval_id: h.world.next_id(),
            resolved_by: None,
            resolved_via: None,
        })
    };
    let granted = || {
        DomainEvent::ApprovalGranted(ApprovalGranted {
            approval_id: h.world.next_id(),
            resolution: ApprovalResolution::AllowedOnce,
            resolved_by: None,
            resolved_via: None,
        })
    };
    let refused = |result: Result<_, StoreError>| {
        assert!(
            matches!(
                result,
                Err(StoreError::Domain(
                    oath_core::error::DomainError::Malformed { .. }
                ))
            ),
            "{result:?}"
        );
    };

    // A grant on its own task's stream.
    let source: oath_core::ids::EventId = h.world.next_id();
    refused(commit(
        &record(EvidenceAuthority::UserExplicit, source),
        StreamRef::task(b.task_id),
        granted(),
        source,
    ));
    // Another task's denial.
    let source: oath_core::ids::EventId = h.world.next_id();
    let other: TaskId = h.world.next_id();
    refused(commit(
        &record(EvidenceAuthority::UserExplicit, source),
        StreamRef::task(other),
        denied(),
        source,
    ));
    // A source the ledger does not hold, beside a denial of its own task.
    refused(commit(
        &record(EvidenceAuthority::UserExplicit, h.world.next_id()),
        StreamRef::task(b.task_id),
        denied(),
        h.world.next_id(),
    ));
    let reader = h.db.reader().unwrap();
    assert!(
        constraint::list_for_task(&reader, b.task_id)
            .unwrap()
            .is_empty(),
        "nothing refused was recorded"
    );
    drop(reader);

    // The person's answer on its own task's stream is recorded.
    let source: oath_core::ids::EventId = h.world.next_id();
    let persons = record(EvidenceAuthority::UserExplicit, source);
    commit(&persons, StreamRef::task(b.task_id), denied(), source).unwrap();
    // A policy's refusal, from whatever event the broker named.
    let policys = record(EvidenceAuthority::ToolDirectObservation, h.world.next_id());
    commit(
        &policys,
        StreamRef::task(b.task_id),
        granted(),
        h.world.next_id(),
    )
    .unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(
        constraint::list_for_task(&reader, b.task_id).unwrap(),
        vec![persons, policys]
    );
}

// ── Policy settings (migration 0009) ───────────────────────────

fn a_setting_rule(h: &Harness) -> PolicyRule {
    let mut rule = a_rule(h, PolicyScope::Global, PolicyEffect::Allow);
    rule.matcher = PolicyMatcher::Setting {
        setting: oath_core::capability::PolicySetting::StructuredOutputFallbackParsing,
    };
    rule
}

#[test]
fn a_setting_rule_round_trips_and_is_found_by_its_setting_alone() {
    // A setting is its own subject. A rule about it is not a rule about any
    // capability, and a capability rule is not about it.
    let h = Harness::new();
    h.bootstrap();
    let setting = a_setting_rule(&h);
    let capability = a_rule(&h, PolicyScope::Global, PolicyEffect::Allow);
    create_rule(&h, &setting).unwrap();
    create_rule(&h, &capability).unwrap();

    let connection = h.db.reader().unwrap();
    assert_eq!(
        policy::get(&connection, setting.id).unwrap(),
        Some(setting.clone())
    );
    assert_eq!(
        policy::list_for_setting(
            &connection,
            oath_core::capability::PolicySetting::StructuredOutputFallbackParsing
        )
        .unwrap(),
        vec![setting.clone()]
    );
    let by_capability =
        policy::list_for_capability(&connection, &"network.connect".parse().unwrap()).unwrap();
    assert_eq!(by_capability, vec![capability]);
}

#[test]
fn storage_refuses_a_setting_rule_with_a_resource_and_a_capability_rule_without_one() {
    // Migration 0009's CHECK: a setting has no resource, and a capability
    // matcher cannot lose the one it needs.
    let h = Harness::new();
    h.bootstrap();
    create_rule(&h, &a_setting_rule(&h)).unwrap();
    create_rule(&h, &a_rule(&h, PolicyScope::Global, PolicyEffect::Deny)).unwrap();
    let connection = h.db.reader().unwrap();
    let rows: Vec<(String, String)> = connection
        .prepare("SELECT subject_kind, resource_match FROM policy_rules ORDER BY subject_kind")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rows[0].0, "CAPABILITY");
    assert_ne!(rows[0].1, "null");
    assert_eq!(rows[1], ("SETTING".to_owned(), "null".to_owned()));

    // Written past the repository, straight into the migrated table, a
    // mismatched row is refused. Copies of a stored rule with only the kind
    // changed, so nothing but the pairing is wrong.
    let raw = rusqlite::Connection::open(h.dir.path().join("state.db")).unwrap();
    raw.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
    for (kind, from_kind) in [("SETTING", "CAPABILITY"), ("CAPABILITY", "SETTING")] {
        let copied = raw.execute(
            &format!(
                "INSERT INTO policy_rules
                 (id, scope_kind, scope_id, effect, subject, resource_match, max_bytes, max_operations, read_only, rate_limit_per_minute, source, priority, trusted, created_at, approved_by, subject_kind)
                 SELECT 'copy-{kind}', scope_kind, scope_id, effect, subject, resource_match,
                        max_bytes, max_operations, read_only, rate_limit_per_minute, source,
                        priority, trusted, created_at, approved_by, '{kind}'
                 FROM policy_rules WHERE subject_kind = '{from_kind}'"
            ),
            [],
        );
        assert!(
            copied.is_err(),
            "a {kind} row with a {from_kind} resource was stored"
        );
    }
    // The control: the same copy with the kind left alone is stored, so the
    // refusals above are the pairing and nothing else about the statement.
    let control = raw.execute(
        "INSERT INTO policy_rules
         (id, scope_kind, scope_id, effect, subject, resource_match, max_bytes, max_operations, read_only, rate_limit_per_minute, source, priority, trusted, created_at, approved_by, subject_kind)
         SELECT 'copy-control', scope_kind, scope_id, effect, subject, resource_match,
                max_bytes, max_operations, read_only, rate_limit_per_minute, source,
                priority, trusted, created_at, approved_by, subject_kind
         FROM policy_rules WHERE subject_kind = 'SETTING'",
        [],
    );
    assert_eq!(control.unwrap(), 1);
}
