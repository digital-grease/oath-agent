//! Six properties, over generated grant trees.
//!
//! "Generated grant trees SHOULD verify that authority never amplifies
//! downward." lists what to prove:
//!
//! ```text
//! child scope ⊆ parent delegated scope          derivation, pure
//! child lifetime ≤ parent effective lifetime    derivation, pure
//! child constraints not weaker than parent      derivation, pure
//! revoked parent invalidates child              the broker, over a store
//! deny overrides allow                          the broker, over a store
//! one-use grant cannot be reused                the broker, over a store
//! ```
//!
//! Generated, but deterministic: every tree comes from a seeded generator, so a
//! failure names a seed and reproduces exactly. The first three run over
//! thousands of trees because derivation is a pure function; the last three
//! commit trees to a real database and ask the real broker, so they run over
//! fewer.

use crate::common;

use std::collections::BTreeSet;

use common::World;
use oath_core::agent::CapabilityCeiling;
use oath_core::capability::{
    Capability, CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime,
    GrantStatus, GrantSubject, PolicyEffect, PolicyLayer, ResourceScope,
};
use oath_core::event::{CapabilityGrantRevoked, DomainEvent, NewEvent, StreamRef};
use oath_core::ids::{AgentId, GrantId, PrincipalId, ProgramTaskId, TaskId, WorkspaceId};
use oath_core::time::Timestamp;
use oath_core::workspace::{Workspace, WorkspaceBackendKind, WorkspaceMode, WorkspaceStatus};
use oath_execution::delegation::{Delegate, view_only};
use oath_execution::{
    AuthorizationDecision, CapabilityBroker, CapabilityRequest, ChildGrantRequest, GrantDelegator,
    derive_child_grant, may_delegate_lifetime,
};
use oath_store::StateMutation;

/// The agent a view made for `delegate` belongs to.
fn owner_of(delegate: Delegate) -> AgentId {
    match delegate {
        Delegate::Child(agent_id) => agent_id,
        Delegate::Program { delegated_by, .. } => delegated_by,
    }
}

/// SplitMix64: small, seedable, and the same on every platform.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }
    fn pick<T: Clone>(&mut self, items: &[T]) -> T {
        items[usize::try_from(self.below(items.len() as u64)).unwrap()].clone()
    }
    fn bound(&mut self) -> Option<u64> {
        (!self.chance(2)).then(|| 1 + self.below(100))
    }
}

const CAPABILITIES: &[&str] = &["filesystem.read", "filesystem.write", "process.exec"];
const LIFETIMES: &[GrantLifetime] = &[
    GrantLifetime::OneUse,
    GrantLifetime::Operation,
    GrantLifetime::Turn,
    GrantLifetime::Task,
    GrantLifetime::Session,
    GrantLifetime::TimeLease,
    GrantLifetime::PersistentPolicyDerived,
];

fn at(seconds: u64) -> Timestamp {
    Timestamp::from_unix_nanos(i128::from(seconds) * 1_000_000_000).unwrap()
}

/// Everything a generated tree draws its identities from.
struct Universe {
    principal: PrincipalId,
    workspaces: [WorkspaceId; 2],
    task: TaskId,
}

impl Universe {
    fn new() -> Self {
        Self {
            principal: PrincipalId::generate(),
            workspaces: [WorkspaceId::generate(), WorkspaceId::generate()],
            task: TaskId::generate(),
        }
    }

    fn scope(&self, rng: &mut Rng) -> ResourceScope {
        match rng.below(3) {
            0 => ResourceScope::Workspace {
                workspace_id: self.workspaces[0],
            },
            1 => ResourceScope::Workspace {
                workspace_id: self.workspaces[1],
            },
            _ => ResourceScope::Task { task_id: self.task },
        }
    }

    fn constraints(rng: &mut Rng) -> GrantConstraints {
        GrantConstraints {
            max_bytes: rng.bound(),
            max_operations: rng.bound(),
            read_only: rng.chance(3),
            rate_limit_per_minute: rng.bound().map(|v| u32::try_from(v).unwrap()),
        }
    }

    fn delegation(rng: &mut Rng) -> DelegationPolicy {
        DelegationPolicy {
            allowed: !rng.chance(5),
            max_depth: u32::try_from(rng.below(6)).unwrap(),
        }
    }

    fn root(&self, rng: &mut Rng) -> CapabilityGrant {
        CapabilityGrant {
            id: GrantId::generate(),
            principal_id: self.principal,
            subject: GrantSubject::Agent(AgentId::generate()),
            capability: rng.pick(CAPABILITIES).parse().unwrap(),
            resource_scope: self.scope(rng),
            constraints: Self::constraints(rng),
            issued_by: GrantIssuer::Policy {
                rule_id: oath_core::ids::PolicyRuleId::generate(),
            },
            reason: "generated root".into(),
            parent_grant_id: None,
            lifetime: if rng.chance(5) {
                rng.pick(LIFETIMES)
            } else {
                rng.pick(&[
                    GrantLifetime::Session,
                    GrantLifetime::Task,
                    GrantLifetime::TimeLease,
                    GrantLifetime::PersistentPolicyDerived,
                ])
            },
            delegation_policy: Self::delegation(rng),
            created_at: at(0),
            expires_at: (!rng.chance(2)).then(|| at(1_000 + rng.below(1_000))),
            consumed_at: None,
            held_for_operation_id: None,
            status: if rng.chance(10) {
                GrantStatus::Revoked
            } else {
                GrantStatus::Active
            },
        }
    }

    fn request(&self, parent: &CapabilityGrant, rng: &mut Rng) -> ChildGrantRequest {
        let mut request = self.plain_request(parent, rng);
        // Mostly, a child is given what writes or runs over a view of its
        // parent's workspace, as a host gives it; sometimes over a view of
        // another workspace, owned by someone else, or ended, and sometimes
        // over no view at all, to test the refusals.
        if rng.chance(4) {
            return request;
        }
        let parent_workspace = match parent.resource_scope {
            ResourceScope::Workspace { workspace_id } if !rng.chance(6) => workspace_id,
            _ => self.workspaces[usize::from(rng.chance(2))],
        };
        let view = Workspace {
            id: WorkspaceId::generate(),
            backend: WorkspaceBackendKind::Copy,
            host_path: None,
            base_ref: None,
            base_manifest_artifact_id: None,
            parent_workspace_id: Some(parent_workspace),
            mode: WorkspaceMode::OverlayRw,
            owner_agent_id: Some(if rng.chance(8) {
                AgentId::generate()
            } else {
                owner_of(request.delegate)
            }),
            status: if rng.chance(8) {
                WorkspaceStatus::Discarded
            } else {
                WorkspaceStatus::Ready
            },
            created_at: at(0),
            ended_at: None,
        };
        request.resource_scope = ResourceScope::Workspace {
            workspace_id: view.id,
        };
        request.view = Some(view);
        request
    }

    fn plain_request(&self, parent: &CapabilityGrant, rng: &mut Rng) -> ChildGrantRequest {
        ChildGrantRequest {
            // A child agent of this host's, or as often a task given to an
            // agent program: what either may be given is one rule.
            delegate: if rng.chance(2) {
                Delegate::Child(AgentId::generate())
            } else {
                Delegate::Program {
                    program_task_id: ProgramTaskId::generate(),
                    delegated_by: AgentId::generate(),
                }
            },
            // Mostly the parent's own capability and scope, sometimes another:
            // a generator that only ever asked for what was held would never
            // test the refusal.
            capability: if rng.chance(5) {
                rng.pick(CAPABILITIES).parse().unwrap()
            } else {
                parent.capability.clone()
            },
            resource_scope: if rng.chance(5) {
                self.scope(rng)
            } else {
                parent.resource_scope.clone()
            },
            view: None,
            // Mostly a lifetime the parent may delegate, sometimes any: a
            // generator drawing uniformly would be refused nearly every time
            // and prove little about the derivations that succeed.
            lifetime: {
                let permitted: Vec<_> = LIFETIMES
                    .iter()
                    .copied()
                    .filter(|l| may_delegate_lifetime(parent.lifetime, *l))
                    .collect();
                if permitted.is_empty() || rng.chance(4) {
                    rng.pick(LIFETIMES)
                } else {
                    rng.pick(&permitted)
                }
            },
            constraints: Self::constraints(rng),
            expires_at: (!rng.chance(2)).then(|| at(500 + rng.below(2_000))),
            delegation: Self::delegation(rng),
            reason: "generated child".into(),
        }
    }

    fn ceiling(rng: &mut Rng) -> CapabilityCeiling {
        CapabilityCeiling {
            allowed: CAPABILITIES
                .iter()
                .filter(|_| !rng.chance(5))
                .map(|c| c.parse().unwrap())
                .collect(),
            delegation: Universe::delegation(rng),
        }
    }
}

/// Table, transcribed from the document. Independent of `may_delegate_lifetime`
/// on purpose: checking the code against itself would let a wrong table pass.
fn table_permits(parent: GrantLifetime, child: GrantLifetime) -> bool {
    use GrantLifetime::{OneUse, PersistentPolicyDerived, Session, Task, TimeLease};
    let allowed: &[GrantLifetime] = match parent {
        Session | PersistentPolicyDerived => &[Session, Task, OneUse],
        Task => &[Task, OneUse],
        TimeLease => &[TimeLease, OneUse],
        _ => &[],
    };
    allowed.contains(&child)
}

fn tighter(parent: Option<u64>, child: Option<u64>) -> bool {
    match (parent, child) {
        (Some(p), Some(c)) => c <= p,
        (Some(_), None) => false,
        (None, _) => true,
    }
}

/// Check the three derivation properties for one parent and child.
fn check_derivation(
    parent: &CapabilityGrant,
    request: &ChildGrantRequest,
    child: &CapabilityGrant,
) {
    // Scope: the parent's capability, over a resource the parent covers: the
    // parent's own, or a ready view of the parent's workspace owned by the
    // child. What writes or runs is never delegated over the parent's workspace
    // itself (`VIEW_ONLY`).
    assert_eq!(child.capability, parent.capability);
    match &request.view {
        Some(view) => {
            assert_eq!(
                child.resource_scope,
                ResourceScope::Workspace {
                    workspace_id: view.id
                }
            );
            let ResourceScope::Workspace { workspace_id } = parent.resource_scope else {
                panic!("a view was delegated from a grant over no workspace");
            };
            assert_eq!(view.parent_workspace_id, Some(workspace_id));
            assert_eq!(owner_of(request.delegate), view.owner_agent_id.unwrap());
            assert_eq!(view.status, WorkspaceStatus::Ready);
        }
        None => {
            assert_eq!(child.resource_scope, parent.resource_scope);
            assert!(
                !view_only(&child.capability),
                "{} was delegated over a workspace rather than a view",
                child.capability
            );
        }
    }
    assert_eq!(child.principal_id, parent.principal_id);
    assert_eq!(child.parent_grant_id, Some(parent.id));
    assert_eq!(
        child.issued_by,
        GrantIssuer::Delegation {
            parent_grant_id: parent.id
        }
    );

    // Lifetime: permitted table, written out here rather than taken from the
    // code under test, and never expiring after the parent.
    assert!(
        table_permits(parent.lifetime, child.lifetime),
        "{:?} delegated {:?}",
        parent.lifetime,
        child.lifetime
    );
    if let Some(parent_expiry) = parent.expires_at {
        assert!(child.expires_at.is_some_and(|c| c <= parent_expiry));
    }

    // Constraints: every bound the parent has, the child has at least as tight,
    // and nothing asked for is loosened either.
    let (p, c, r) = (parent.constraints, child.constraints, request.constraints);
    assert!(tighter(p.max_bytes, c.max_bytes) && tighter(r.max_bytes, c.max_bytes));
    assert!(tighter(p.max_operations, c.max_operations));
    assert!(tighter(r.max_operations, c.max_operations));
    assert!(tighter(
        p.rate_limit_per_minute.map(u64::from),
        c.rate_limit_per_minute.map(u64::from)
    ));
    assert!(!p.read_only || c.read_only);
    assert!(!r.read_only || c.read_only);

    // Delegation: one level spent, and never more than was asked for.
    assert!(child.delegation_policy.max_depth < parent.delegation_policy.max_depth);
    assert!(!child.delegation_policy.allowed || request.delegation.allowed);
}

#[test]
fn authority_never_amplifies_downward_in_any_generated_tree() {
    // Properties 1-3, over 4,000 trees up to five levels deep.
    let mut derived = 0usize;
    let mut refused = 0usize;
    for seed in 0..4_000u64 {
        let mut rng = Rng(seed);
        let universe = Universe::new();
        let mut frontier = vec![universe.root(&mut rng)];
        for _level in 0..5 {
            let mut next = Vec::new();
            for parent in &frontier {
                for _ in 0..=rng.below(3) {
                    let request = universe.request(parent, &mut rng);
                    let ceiling = Universe::ceiling(&mut rng);
                    match derive_child_grant(
                        parent,
                        &request,
                        &ceiling,
                        GrantId::generate(),
                        at(10),
                    ) {
                        Ok(child) => {
                            check_derivation(parent, &request, &child);
                            derived += 1;
                            next.push(child);
                        }
                        Err(_) => refused += 1,
                    }
                }
            }
            frontier = next;
        }
    }
    // A generator that never succeeded, or never failed, would prove nothing.
    assert!(derived > 1_000, "only {derived} derivations succeeded");
    assert!(refused > 1_000, "only {refused} derivations were refused");
}

#[test]
fn a_child_asks_for_what_it_likes_and_gets_no_more_than_the_parent_holds() {
    // The refusals, named: each one is the term that said no.
    use oath_core::capability::DenialReason;
    let mut rng = Rng(7);
    let universe = Universe::new();
    let mut parent = universe.root(&mut rng);
    parent.status = GrantStatus::Active;
    parent.expires_at = None;
    parent.lifetime = GrantLifetime::Session;
    parent.delegation_policy = DelegationPolicy {
        allowed: true,
        max_depth: 2,
    };
    let ceiling = CapabilityCeiling {
        allowed: vec![parent.capability.clone()],
        delegation: DelegationPolicy {
            allowed: true,
            max_depth: 5,
        },
    };
    let ok = || ChildGrantRequest {
        delegate: Delegate::Child(AgentId::generate()),
        capability: parent.capability.clone(),
        resource_scope: parent.resource_scope.clone(),
        view: None,
        lifetime: GrantLifetime::Task,
        constraints: GrantConstraints::default(),
        expires_at: None,
        delegation: DelegationPolicy::default(),
        reason: "x".into(),
    };
    assert!(derive_child_grant(&parent, &ok(), &ceiling, GrantId::generate(), at(1)).is_ok());

    let other: Capability = CAPABILITIES
        .iter()
        .map(|c| c.parse::<Capability>().unwrap())
        .find(|c| *c != parent.capability)
        .unwrap();
    let wider = ChildGrantRequest {
        capability: other,
        ..ok()
    };
    assert_eq!(
        derive_child_grant(&parent, &wider, &ceiling, GrantId::generate(), at(1)),
        Err(DenialReason::NoMatchingGrant)
    );
    let longer = ChildGrantRequest {
        lifetime: GrantLifetime::PersistentPolicyDerived,
        ..ok()
    };
    assert_eq!(
        derive_child_grant(&parent, &longer, &ceiling, GrantId::generate(), at(1)),
        Err(DenialReason::NotDelegable)
    );
    let capped = CapabilityCeiling {
        allowed: Vec::new(),
        ..ceiling.clone()
    };
    assert_eq!(
        derive_child_grant(&parent, &ok(), &capped, GrantId::generate(), at(1)),
        Err(DenialReason::AboveProfileCeiling)
    );
    let mut sealed = parent.clone();
    sealed.delegation_policy = DelegationPolicy::default();
    assert_eq!(
        derive_child_grant(&sealed, &ok(), &ceiling, GrantId::generate(), at(1)),
        Err(DenialReason::NotDelegable),
        "holding it is not permission to pass it on"
    );
}

// ── Over a store, through the broker ───────────────────────────────────────

/// A stored tree: every grant's subject is its own agent.
struct StoredTree {
    grants: Vec<CapabilityGrant>,
}

impl StoredTree {
    fn descendants_of(&self, id: GrantId) -> BTreeSet<GrantId> {
        let mut out = BTreeSet::new();
        let mut changed = true;
        while changed {
            changed = false;
            for g in &self.grants {
                if let Some(parent) = g.parent_grant_id
                    && (parent == id || out.contains(&parent))
                    && out.insert(g.id)
                {
                    changed = true;
                }
            }
        }
        out
    }
}

fn delegable_ceiling() -> CapabilityCeiling {
    CapabilityCeiling {
        allowed: vec!["filesystem.read".parse().unwrap()],
        delegation: DelegationPolicy {
            allowed: true,
            max_depth: 8,
        },
    }
}

/// A root session grant held by the world's agent, and a random tree of
/// session-lifetime descendants beneath it, all committed.
fn stored_tree(w: &World, rng: &mut Rng, leaf: GrantLifetime) -> StoredTree {
    let mut root = w.grant(
        "filesystem.read",
        GrantLifetime::Session,
        GrantIssuer::Policy {
            rule_id: w.ids.next_id(),
        },
    );
    root.delegation_policy = DelegationPolicy {
        allowed: true,
        max_depth: 4,
    };
    w.store_grant(&root);
    let delegator = GrantDelegator::new(
        w.db.clone(),
        w.writer.clone(),
        w.clock.clone() as std::sync::Arc<dyn oath_core::time::Clock>,
    );
    let mut grants = vec![root.clone()];
    let mut frontier = vec![root];
    for level in 0..3 {
        let mut next = Vec::new();
        for parent in &frontier {
            for _ in 0..=rng.below(2) {
                let last = level == 2;
                let child = delegator
                    .delegate(
                        parent.id,
                        &ChildGrantRequest {
                            delegate: Delegate::Child(w.child_of(holder(parent))),
                            capability: parent.capability.clone(),
                            resource_scope: parent.resource_scope.clone(),
                            view: None,
                            lifetime: if last { leaf } else { GrantLifetime::Session },
                            constraints: GrantConstraints::default(),
                            expires_at: None,
                            delegation: DelegationPolicy {
                                allowed: !last,
                                max_depth: 4,
                            },
                            reason: "generated".into(),
                        },
                        &delegable_ceiling(),
                    )
                    .expect("a delegable parent delegates");
                grants.push(child.clone());
                next.push(child);
            }
        }
        frontier = next;
    }
    StoredTree { grants }
}

fn holder(grant: &CapabilityGrant) -> AgentId {
    match grant.subject {
        GrantSubject::Agent(agent_id) => agent_id,
        other => panic!("generated trees hold grants by agents, not {other:?}"),
    }
}

fn request_by(w: &World, agent_id: AgentId) -> CapabilityRequest {
    CapabilityRequest {
        agent_id,
        ..w.request("filesystem.read")
    }
}

fn revoke(w: &World, grant_id: GrantId) {
    w.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(grant_id),
                w.now(),
                DomainEvent::CapabilityGrantRevoked(CapabilityGrantRevoked {
                    grant_id,
                    reason: "generated revocation".into(),
                }),
            )
            .build(),
            vec![StateMutation::RevokeCapabilityGrant { grant_id }],
        )
        .expect("revoke");
}

#[test]
fn revoking_any_grant_disables_exactly_its_descendants() {
    // Property 4. Nothing marks the descendants revoked; the broker's chain
    // check is what disables them. Everything outside the revoked subtree keeps
    // working, so the check is not merely "deny more".
    for seed in 0..24u64 {
        let mut rng = Rng(1_000 + seed);
        let w = World::new();
        let tree = stored_tree(&w, &mut rng, GrantLifetime::Session);
        let broker = w.broker(Vec::new());
        for g in &tree.grants {
            assert!(
                broker.authorize(&request_by(&w, holder(g))).is_allowed(),
                "seed {seed}: every grant works before the revocation"
            );
        }
        let victim = tree.grants[usize::try_from(rng.below(tree.grants.len() as u64)).unwrap()].id;
        revoke(&w, victim);
        let disabled = tree.descendants_of(victim);
        for g in &tree.grants {
            let allowed = broker.authorize(&request_by(&w, holder(g))).is_allowed();
            let should = g.id != victim && !disabled.contains(&g.id);
            assert_eq!(
                allowed, should,
                "seed {seed}: grant {} after revoking {victim}",
                g.id
            );
        }
    }
}

#[test]
fn a_denying_rule_overrides_every_grant_in_a_tree() {
    // Property 5: deny overrides allow, whatever was delegated.
    for seed in 0..8u64 {
        let mut rng = Rng(2_000 + seed);
        let w = World::new();
        let tree = stored_tree(&w, &mut rng, GrantLifetime::Session);
        w.rule(
            "filesystem.read",
            PolicyLayer::SessionOverride,
            PolicyEffect::Deny,
            true,
        );
        let broker = w.broker(Vec::new());
        for g in &tree.grants {
            assert!(
                matches!(
                    broker.authorize(&request_by(&w, holder(g))),
                    AuthorizationDecision::Denied { .. }
                ),
                "seed {seed}"
            );
        }
    }
}

#[test]
fn every_one_use_leaf_authorizes_exactly_once() {
    // Property 6: a one-use grant cannot be reused, however it was minted.
    for seed in 0..8u64 {
        let mut rng = Rng(3_000 + seed);
        let w = World::new();
        let tree = stored_tree(&w, &mut rng, GrantLifetime::OneUse);
        let broker = w.broker(Vec::new());
        let leaves: Vec<_> = tree
            .grants
            .iter()
            .filter(|g| g.lifetime == GrantLifetime::OneUse)
            .collect();
        assert!(!leaves.is_empty());
        for leaf in leaves {
            let request = request_by(&w, holder(leaf));
            assert!(
                broker.authorize(&request).is_allowed(),
                "seed {seed}: first use"
            );
            assert!(
                !broker.authorize(&request).is_allowed(),
                "seed {seed}: second use"
            );
        }
    }
}

// No agent may claim unrelated lineage, so a grant passes only to its holder's
// own children. Carried this forward as R5-5; closes it.
#[test]
fn a_grant_passes_only_to_its_holders_own_child() {
    use oath_execution::delegation::DelegationError;
    let w = World::new();
    let mut root = w.grant(
        "filesystem.read",
        GrantLifetime::Session,
        GrantIssuer::Policy {
            rule_id: w.ids.next_id(),
        },
    );
    root.delegation_policy = DelegationPolicy {
        allowed: true,
        max_depth: 4,
    };
    w.store_grant(&root);
    let delegator = GrantDelegator::new(
        w.db.clone(),
        w.writer.clone(),
        w.clock.clone() as std::sync::Arc<dyn oath_core::time::Clock>,
    );
    let request = |child| ChildGrantRequest {
        delegate: Delegate::Child(child),
        capability: root.capability.clone(),
        resource_scope: root.resource_scope.clone(),
        view: None,
        lifetime: GrantLifetime::Session,
        constraints: GrantConstraints::default(),
        expires_at: None,
        delegation: DelegationPolicy::default(),
        reason: "to a child".into(),
    };

    // An agent nobody recorded, and a grandchild: neither is the holder's child.
    let stranger: AgentId = w.ids.next_id();
    let child = w.child_of(w.agent_id);
    let grandchild = w.child_of(child);
    for receiver in [stranger, grandchild] {
        assert!(matches!(
            delegator.delegate(root.id, &request(receiver), &delegable_ceiling()),
            Err(DelegationError::NotTheHoldersChild { .. })
        ));
    }
    let granted = delegator
        .delegate(root.id, &request(child), &delegable_ceiling())
        .expect("its own child receives it");
    assert_eq!(granted.subject, GrantSubject::Agent(child));
}
