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

use std::sync::Arc;

use oath_core::agent::{
    AgentInstance, AgentLineage, AgentProfile, AgentStatus, CapabilityCeiling, EpistemicRole,
    ProfileStatus,
};
use oath_core::capability::{
    ApprovalRequest, ApprovalRisk, ApprovalStatus, Capability, CapabilityGrant, DelegationPolicy,
    GrantConstraints, GrantIssuer, GrantLifetime, GrantStatus, GrantSubject, PolicyEffect,
    PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope, ResourceMatch, ResourceScope,
};
use oath_core::event::{
    ApprovalRequested, CapabilityGrantIssued, DomainEvent, NewEvent, PolicyRuleCreated,
    SessionCreated, StreamRef, TaskStateUpdated,
};
use oath_core::ids::{
    AgentId, AgentProfileId, ApprovalRequestId, GrantId, PolicyRuleId, PrincipalId, SessionId,
    TaskId, WorkspaceId,
};
use oath_core::inference::InferenceRequirements;
use oath_core::principal::{Principal, PrincipalKind, PrincipalStatus};
use oath_core::session::{Session, SessionLifecycle, SessionStatus};
use oath_core::task::{Task, TaskState, TaskStateField, TaskStatus};
use oath_core::testing::DeterministicWorld;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::{
    AuthorizationDecision, CapabilityBroker, CapabilityRequest, DenialReason, PolicyBroker,
    SupportedCapabilities,
};
use oath_store::repository::grant as grant_repo;
use oath_store::{Database, DatabaseConfig, EventWriter, StateMutation};

// ── Fixture ────────────────────────────────────────────────────────────────

struct World {
    dir: tempfile::TempDir,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<FixedClock>,
    ids: DeterministicWorld,
    principal_id: PrincipalId,
    session_id: SessionId,
    task_id: TaskId,
    agent_id: AgentId,
    workspace_id: WorkspaceId,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let db = Arc::new(
            Database::open(DatabaseConfig::new(dir.path().join("state.db"))).expect("open db"),
        );
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(
            Arc::clone(&db),
            clock.clone() as Arc<dyn Clock>,
            16,
        ));
        let ids = DeterministicWorld::new(23);
        let world = Self {
            principal_id: ids.next_id(),
            session_id: ids.next_id(),
            task_id: ids.next_id(),
            agent_id: ids.next_id(),
            workspace_id: ids.next_id(),
            dir,
            db,
            writer,
            clock,
            ids,
        };
        world.bootstrap();
        world
    }

    fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// The principal, session, task, profile and agent, all committed, because
    /// grants and approvals reference them.
    fn bootstrap(&self) {
        let now = self.now();
        let profile_id: AgentProfileId = self.ids.next_id();
        let mutations = vec![
            StateMutation::InsertPrincipal(Box::new(Principal {
                id: self.principal_id,
                kind: PrincipalKind::User,
                display_name: None,
                tenant_scope: None,
                status: PrincipalStatus::Active,
                created_at: now,
            })),
            StateMutation::InsertSession(Box::new(Session {
                id: self.session_id,
                principal_id: self.principal_id,
                root_agent_id: None,
                status: SessionStatus::Active,
                lifecycle: SessionLifecycle::HostOwned,
                parent_session_id: None,
                fork_cursor: None,
                current_task_id: Some(self.task_id),
                active_worker_id: None,
                created_at: now,
                updated_at: now,
                version: 1,
            })),
            StateMutation::InsertTask(Box::new(Task {
                id: self.task_id,
                session_id: self.session_id,
                parent_task_id: None,
                assigned_agent_id: None,
                objective: "fetch dependencies".into(),
                deliverable: None,
                success_criteria: vec!["it builds".into()],
                initial_constraints: Vec::new(),
                budget_id: None,
                result_schema: None,
                contract_version: 1,
                created_at: now,
                amended_at: None,
            })),
            StateMutation::InsertTaskState(Box::new(TaskState::initial(self.task_id, now))),
            StateMutation::InsertAgentProfile(Box::new(AgentProfile {
                id: profile_id,
                name: "root".into(),
                version: 1,
                role: "root agent".into(),
                epistemic_role: EpistemicRole::Implementer,
                inference_requirements: InferenceRequirements::default(),
                capability_ceiling: CapabilityCeiling::default(),
                status: ProfileStatus::Active,
                created_at: now,
            })),
            StateMutation::InsertAgent(Box::new(AgentInstance {
                id: self.agent_id,
                profile_id,
                principal_id: self.principal_id,
                session_id: self.session_id,
                task_id: self.task_id,
                lineage: AgentLineage::root(self.agent_id),
                status: AgentStatus::Running,
                effective_grant_id: None,
                budget_id: None,
                workspace_id: Some(self.workspace_id),
                created_at: now,
                completed_at: None,
            })),
        ];
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(self.session_id),
                    now,
                    DomainEvent::SessionCreated(SessionCreated {
                        session_id: self.session_id,
                        principal_id: self.principal_id,
                        parent_session_id: None,
                        fork_cursor: None,
                    }),
                )
                .build(),
                mutations,
            )
            .expect("bootstrap");
    }

    fn broker(&self, host_grants: Vec<CapabilityGrant>) -> PolicyBroker {
        PolicyBroker::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn Clock>,
            host_grants,
            SupportedCapabilities::this_build(),
        )
    }

    fn request(&self, capability: &str) -> CapabilityRequest {
        CapabilityRequest {
            principal_id: self.principal_id,
            agent_id: self.agent_id,
            task_id: self.task_id,
            session_id: Some(self.session_id),
            workspace_id: Some(self.workspace_id),
            capability: capability.parse().unwrap(),
            resource_scope: ResourceScope::Workspace {
                workspace_id: self.workspace_id,
            },
        }
    }

    fn grant(
        &self,
        capability: &str,
        lifetime: GrantLifetime,
        issued_by: GrantIssuer,
    ) -> CapabilityGrant {
        CapabilityGrant {
            id: self.ids.next_id(),
            principal_id: self.principal_id,
            subject: GrantSubject::Agent(self.agent_id),
            capability: capability.parse::<Capability>().unwrap(),
            resource_scope: ResourceScope::Workspace {
                workspace_id: self.workspace_id,
            },
            constraints: GrantConstraints::default(),
            issued_by,
            reason: "a test fixture".into(),
            parent_grant_id: None,
            lifetime,
            delegation_policy: DelegationPolicy::default(),
            created_at: self.now(),
            expires_at: None,
            consumed_at: None,
            status: GrantStatus::Active,
        }
    }

    fn host_grant(&self, capability: &str) -> CapabilityGrant {
        self.grant(
            capability,
            GrantLifetime::Session,
            GrantIssuer::Policy {
                rule_id: self.ids.next_id(),
            },
        )
    }

    fn store_grant(&self, grant: &CapabilityGrant) {
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::capability(grant.id),
                    self.now(),
                    DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(grant)),
                )
                .build(),
                vec![StateMutation::InsertCapabilityGrant(Box::new(
                    grant.clone(),
                ))],
            )
            .expect("store grant");
    }

    fn rule(
        &self,
        capability: &str,
        source: PolicyLayer,
        effect: PolicyEffect,
        trusted: bool,
    ) -> PolicyRule {
        let rule = PolicyRule {
            id: self.ids.next_id(),
            scope: PolicyScope::Global,
            effect,
            matcher: PolicyMatcher {
                capability: capability.parse().unwrap(),
                resource: ResourceMatch::Any,
            },
            constraints: GrantConstraints::default(),
            source,
            priority: 0,
            trusted,
            created_at: self.now(),
        };
        self.store_rule(&rule);
        rule
    }

    fn store_rule(&self, rule: &PolicyRule) {
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    self.now(),
                    DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(rule)),
                )
                .build(),
                vec![StateMutation::InsertPolicyRule(Box::new(rule.clone()))],
            )
            .expect("store rule");
    }

    /// An approval raised for `task_id`, and the grant it minted with `lifetime`.
    fn approved_grant(
        &self,
        capability: &str,
        lifetime: GrantLifetime,
        task_id: TaskId,
    ) -> CapabilityGrant {
        let approval_id: ApprovalRequestId = self.ids.next_id();
        let request = ApprovalRequest {
            id: approval_id,
            principal_id: self.principal_id,
            requesting_agent_id: self.agent_id,
            task_id,
            operation_id: None,
            capability: capability.parse().unwrap(),
            resource_scope: ResourceScope::Workspace {
                workspace_id: self.workspace_id,
            },
            reason: "the agent asked".into(),
            risk: ApprovalRisk::Medium,
            status: ApprovalStatus::Pending,
            created_at: self.now(),
            resolved_at: None,
            resolution: None,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::task(task_id),
                    self.now(),
                    DomainEvent::ApprovalRequested(ApprovalRequested::from(&request)),
                )
                .build(),
                vec![StateMutation::InsertApprovalRequest(Box::new(request))],
            )
            .expect("store approval");
        let grant = self.grant(capability, lifetime, GrantIssuer::Approval { approval_id });
        self.store_grant(&grant);
        grant
    }

    fn finish_task(&self) {
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::task(self.task_id),
                    self.now(),
                    DomainEvent::TaskStateUpdated(TaskStateUpdated {
                        task_id: self.task_id,
                        status: TaskStatus::Completed,
                        version: 2,
                        changed: vec![TaskStateField::Status],
                    }),
                )
                .build(),
                vec![StateMutation::SetTaskStatus {
                    task_id: self.task_id,
                    status: TaskStatus::Completed,
                    expected_version: 1,
                }],
            )
            .expect("finish task");
    }

    fn stored_grants(&self) -> Vec<CapabilityGrant> {
        grant_repo::list_active_for_subject(
            &self.db.reader().unwrap(),
            GrantSubject::Agent(self.agent_id),
        )
        .unwrap()
    }

    fn stored_grant(&self, grant_id: GrantId) -> CapabilityGrant {
        grant_repo::get(&self.db.reader().unwrap(), grant_id)
            .unwrap()
            .expect("stored")
    }
}

fn authorized(decision: &AuthorizationDecision) -> GrantId {
    match decision {
        AuthorizationDecision::Authorized { grant_id } => *grant_id,
        other => panic!("expected authorization, got {other:?}"),
    }
}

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
    assert!(matches!(
        w.broker(vec![once])
            .authorize(&w.request("filesystem.write")),
        AuthorizationDecision::Denied {
            reason: DenialReason::UnenforceableConstraint {
                constraint: "lifetime"
            }
        }
    ));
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
