//! Authorization against a set of host-minted grants.
//!
//! "Capability grants instantiate authority." the broker one job — evaluate a
//! request against current grants and policy — an authorization returns the exact
//! grant used, so the audit record can point at it.
//!
//! # What this is, and what it is not
//!
//! This is the *grant* half and nothing else. There is no policy engine here, no
//! approval path, no delegation or attenuation, no grant persistence, and no
//! revalidation across restart. The design places all of those, and building them
//! early would decide questions that milestone exists to decide.
//!
//! What it is *not* is a permissive stub. [`DenyAllBroker`](crate::DenyAllBroker)
//! remains the default, an empty grant set authorizes nothing, and every bound a
//! grant carries that this build cannot enforce is a **denial** rather than a
//! silently ignored field. The design puts denial above allowance, and an
//! unenforced bound is an allowance nobody asked for.
//!
//! # Where grants come from
//!
//! From the host, at session start, from explicit configuration. No project file,
//! skill, prompt, model output, MCP resource, or agent message can produce a
//! [`CapabilityGrant`], and nothing in this module reads any of those. The design
//! says the same thing from the other side: a model may construct a *request* and
//! cannot manufacture an accepted grant.

use std::sync::Arc;

use oath_core::capability::{
    CapabilityGrant, GrantLifetime, GrantStatus, GrantSubject, ResourceScope,
};
use oath_core::time::Clock;

use crate::broker::{AuthorizationDecision, CapabilityBroker, CapabilityRequest, DenialReason};

/// Capabilities a read-only grant may still authorize.
///
/// **Provisional.** [`oath_core::capability::GrantConstraints::read_only`] is
/// "the grant permits observation only", and deciding which of an open-ended
/// action vocabulary counts as observation is a judgement the design suite does
/// not make. An allowlist is the fail-closed reading: an action nobody has
/// classified is refused rather than assumed harmless. The design replaces this
/// with policy.
const READ_ONLY_CAPABILITIES: &[&str] =
    &["filesystem.read", "filesystem.metadata", "artifact.read"];

/// A broker that authorizes against an explicit set of grants.
///
/// Grants are matched in the order they were supplied and the first match wins,
/// so a decision is reproducible from the same inputs.
#[derive(Debug)]
pub struct GrantSetBroker {
    grants: Vec<CapabilityGrant>,
    clock: Arc<dyn Clock>,
}

impl GrantSetBroker {
    /// A broker over `grants`.
    #[must_use]
    pub fn new(grants: Vec<CapabilityGrant>, clock: Arc<dyn Clock>) -> Self {
        Self { grants, clock }
    }

    /// The grants this broker will consider.
    #[must_use]
    pub fn grants(&self) -> &[CapabilityGrant] {
        &self.grants
    }

    /// Why `grant` cannot authorize `request`, or `None` if it can.
    fn mismatch(
        &self,
        grant: &CapabilityGrant,
        request: &CapabilityRequest,
    ) -> Option<DenialReason> {
        if grant.status != GrantStatus::Active {
            return Some(DenialReason::NoMatchingGrant);
        }
        if let Some(expires_at) = grant.expires_at
            && expires_at <= self.clock.now()
        {
            return Some(DenialReason::NoMatchingGrant);
        }
        if grant.principal_id != request.principal_id {
            return Some(DenialReason::NoMatchingGrant);
        }
        match grant.subject {
            GrantSubject::Agent(agent_id) if agent_id == request.agent_id => {}
            // A grant issued to a process authorizes that process, not the agent
            // that supervises it. The design mints no process grants; one
            // appearing here is not this agent's authority either way.
            _ => return Some(DenialReason::NoMatchingGrant),
        }
        if grant.capability != request.capability {
            return Some(DenialReason::NoMatchingGrant);
        }
        if !scope_covers(&grant.resource_scope, &request.resource_scope) {
            return Some(DenialReason::NoMatchingGrant);
        }
        if grant.constraints.read_only
            && !READ_ONLY_CAPABILITIES.contains(&request.capability.to_string().as_str())
        {
            return Some(DenialReason::NoMatchingGrant);
        }
        // Quantitative bounds need consumption bookkeeping, which is
        // (`capability.grant.consumed` has no catalog row before then). Refusing
        // is the only honest answer: honouring a grant while ignoring the bound
        // it carries would authorize more than the issuer wrote.
        if grant.constraints.max_operations.is_some() {
            return Some(DenialReason::UnenforceableConstraint {
                constraint: "max_operations",
            });
        }
        if grant.constraints.max_bytes.is_some() {
            return Some(DenialReason::UnenforceableConstraint {
                constraint: "max_bytes",
            });
        }
        if grant.constraints.rate_limit_per_minute.is_some() {
            return Some(DenialReason::UnenforceableConstraint {
                constraint: "rate_limit_per_minute",
            });
        }
        // A lifetime is the same kind of bound as the three above, and this
        // build can enforce only one of them. `TimeLease` is covered, because
        // `expires_at` is checked; `Session` is what a host mints and lasts as long
        // as the broker does. The rest — `OneUse`, `Operation`, `Turn`, `Task`,
        // `PersistentPolicyDerived` — need consumption bookkeeping or a scope this
        // grant does not carry: a `Turn` grant names no turn, and nothing writes
        // `consumed_at`.
        //
        // Honouring one of those forever is the fail-open this module says it
        // never does. It matters because approval path mints exactly `OneUse` and
        // `Task` grants (`ApprovalResolution::minted_lifetime`), sixth invariant is
        // that a one-use grant cannot be reused.
        if !matches!(
            grant.lifetime,
            GrantLifetime::Session | GrantLifetime::TimeLease
        ) {
            return Some(DenialReason::UnenforceableConstraint {
                constraint: "lifetime",
            });
        }
        None
    }
}

/// Whether a grant scoped to `grant_scope` covers a request for `requested`.
///
/// The design wants capability-specific typed matchers. Defined the two shapes
/// with settled semantics — workspace and task — and left the rest to the
/// milestones that enforce them, so containment here is equality on those two
/// and nothing else.
///
/// [`ResourceScope::Nothing`] covers nothing and is covered by nothing. It is
/// the default, which is what makes a half-built grant authorize nothing rather
/// than everything.
fn scope_covers(grant_scope: &ResourceScope, requested: &ResourceScope) -> bool {
    match (grant_scope, requested) {
        (ResourceScope::Nothing, _) | (_, ResourceScope::Nothing) => false,
        (
            ResourceScope::Workspace {
                workspace_id: granted,
            },
            ResourceScope::Workspace {
                workspace_id: asked,
            },
        ) => granted == asked,
        (ResourceScope::Task { task_id: granted }, ResourceScope::Task { task_id: asked }) => {
            granted == asked
        }
        _ => false,
    }
}

impl CapabilityBroker for GrantSetBroker {
    fn authorize(&self, request: &CapabilityRequest) -> AuthorizationDecision {
        let mut reason = DenialReason::NoMatchingGrant;
        for grant in &self.grants {
            match self.mismatch(grant, request) {
                None => return AuthorizationDecision::Authorized { grant_id: grant.id },
                // An unenforceable bound is more specific than "nothing matched"
                // and is worth surfacing: it means a grant *would* have applied.
                Some(specific @ DenialReason::UnenforceableConstraint { .. }) => reason = specific,
                Some(_) => {}
            }
        }
        AuthorizationDecision::Denied { reason }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::capability::{
        Capability, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime,
    };
    use oath_core::ids::{AgentId, PolicyRuleId, PrincipalId, TaskId, WorkspaceId};
    use oath_core::time::{FixedClock, Timestamp};

    struct World {
        principal_id: PrincipalId,
        agent_id: AgentId,
        task_id: TaskId,
        workspace_id: WorkspaceId,
        clock: Arc<FixedClock>,
    }

    impl World {
        fn new() -> Self {
            Self {
                principal_id: PrincipalId::generate(),
                agent_id: AgentId::generate(),
                task_id: TaskId::generate(),
                workspace_id: WorkspaceId::generate(),
                clock: Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 0)),
            }
        }

        fn grant(&self, capability: &str) -> CapabilityGrant {
            CapabilityGrant {
                id: oath_core::ids::GrantId::generate(),
                principal_id: self.principal_id,
                subject: GrantSubject::Agent(self.agent_id),
                capability: capability.parse::<Capability>().unwrap(),
                resource_scope: ResourceScope::Workspace {
                    workspace_id: self.workspace_id,
                },
                constraints: GrantConstraints::default(),
                issued_by: GrantIssuer::Policy {
                    rule_id: PolicyRuleId::generate(),
                },
                reason: Some("milestone 1 session bootstrap".into()),
                parent_grant_id: None,
                lifetime: GrantLifetime::Session,
                delegation_policy: DelegationPolicy::default(),
                created_at: Timestamp::UNIX_EPOCH,
                expires_at: None,
                consumed_at: None,
                status: GrantStatus::Active,
            }
        }

        fn request(&self, capability: &str) -> CapabilityRequest {
            CapabilityRequest {
                principal_id: self.principal_id,
                agent_id: self.agent_id,
                task_id: self.task_id,
                capability: capability.parse().unwrap(),
                resource_scope: ResourceScope::Workspace {
                    workspace_id: self.workspace_id,
                },
            }
        }

        fn broker(&self, grants: Vec<CapabilityGrant>) -> GrantSetBroker {
            GrantSetBroker::new(grants, self.clock.clone())
        }
    }

    #[test]
    fn an_empty_grant_set_authorizes_nothing() {
        // Denial dominates. The broker's answer with nothing configured must be
        // the same as DenyAllBroker's.
        let w = World::new();
        let broker = w.broker(Vec::new());
        for capability in ["filesystem.read", "filesystem.write", "process.exec"] {
            assert!(!broker.authorize(&w.request(capability)).is_allowed());
        }
    }

    #[test]
    fn a_matching_grant_authorizes_and_names_itself() {
        // 30: authorization returns the exact grant used, so the operation's
        // audit record can point at it rather than at "something allowed this".
        let w = World::new();
        let grant = w.grant("filesystem.read");
        let expected = grant.id;
        let broker = w.broker(vec![grant]);
        assert_eq!(
            broker.authorize(&w.request("filesystem.read")),
            AuthorizationDecision::Authorized { grant_id: expected }
        );
    }

    #[test]
    fn a_grant_authorizes_only_the_capability_it_names() {
        // No implicit widening: read does not imply write, and the twelve
        // namespaces are not interchangeable.
        let w = World::new();
        let broker = w.broker(vec![w.grant("filesystem.read")]);
        for other in [
            "filesystem.write",
            "filesystem.delete",
            "process.exec",
            "network.connect",
        ] {
            assert!(
                !broker.authorize(&w.request(other)).is_allowed(),
                "{other} must not follow from filesystem.read"
            );
        }
    }

    #[test]
    fn a_grant_for_another_workspace_does_not_apply() {
        let w = World::new();
        let broker = w.broker(vec![w.grant("filesystem.read")]);
        let mut elsewhere = w.request("filesystem.read");
        elsewhere.resource_scope = ResourceScope::Workspace {
            workspace_id: WorkspaceId::generate(),
        };
        assert!(!broker.authorize(&elsewhere).is_allowed());
    }

    #[test]
    fn an_unscoped_request_matches_nothing() {
        // ResourceScope::Nothing is the default, so a half-built request must
        // not become a broad one by omission.
        let w = World::new();
        let mut unscoped_grant = w.grant("filesystem.read");
        unscoped_grant.resource_scope = ResourceScope::Nothing;
        assert!(
            !w.broker(vec![unscoped_grant])
                .authorize(&w.request("filesystem.read"))
                .is_allowed(),
            "a grant scoped to nothing authorizes nothing"
        );

        let mut unscoped_request = w.request("filesystem.read");
        unscoped_request.resource_scope = ResourceScope::Nothing;
        assert!(
            !w.broker(vec![w.grant("filesystem.read")])
                .authorize(&unscoped_request)
                .is_allowed(),
            "and nothing is covered by a scoped grant either"
        );
    }

    #[test]
    fn another_agent_cannot_use_this_agent_s_grant() {
        // Subject identity is not a formality. Possession of the request shape
        // is not possession of the authority.
        let w = World::new();
        let broker = w.broker(vec![w.grant("filesystem.read")]);
        let mut impostor = w.request("filesystem.read");
        impostor.agent_id = AgentId::generate();
        assert!(!broker.authorize(&impostor).is_allowed());
    }

    #[test]
    fn another_principal_cannot_use_this_principal_s_grant() {
        let w = World::new();
        let broker = w.broker(vec![w.grant("filesystem.read")]);
        let mut impostor = w.request("filesystem.read");
        impostor.principal_id = PrincipalId::generate();
        assert!(!broker.authorize(&impostor).is_allowed());
    }

    #[test]
    fn a_process_subject_grant_is_not_the_agent_s_authority() {
        // 30: a capability granted to one subject is not granted to every
        // subject it can reach.
        let w = World::new();
        let mut process_grant = w.grant("process.exec");
        process_grant.subject = GrantSubject::Process(oath_core::ids::ProcessId::generate());
        assert!(
            !w.broker(vec![process_grant])
                .authorize(&w.request("process.exec"))
                .is_allowed()
        );
    }

    #[test]
    fn a_revoked_or_expired_grant_authorizes_nothing() {
        let w = World::new();
        for status in [
            GrantStatus::Revoked,
            GrantStatus::Expired,
            GrantStatus::Consumed,
            GrantStatus::Invalid,
        ] {
            let mut grant = w.grant("filesystem.read");
            grant.status = status;
            assert!(
                !w.broker(vec![grant])
                    .authorize(&w.request("filesystem.read"))
                    .is_allowed(),
                "{status:?} must not authorize"
            );
        }

        let mut lapsed = w.grant("filesystem.read");
        lapsed.lifetime = GrantLifetime::TimeLease;
        lapsed.expires_at = Some(Timestamp::UNIX_EPOCH);
        assert!(
            !w.broker(vec![lapsed])
                .authorize(&w.request("filesystem.read"))
                .is_allowed(),
            "a lease that expired at the current instant is over"
        );
    }

    #[test]
    fn a_read_only_grant_does_not_authorize_a_write() {
        let w = World::new();
        let mut read_only = w.grant("filesystem.write");
        read_only.constraints.read_only = true;
        assert!(
            !w.broker(vec![read_only])
                .authorize(&w.request("filesystem.write"))
                .is_allowed()
        );

        let mut observing = w.grant("filesystem.read");
        observing.constraints.read_only = true;
        assert!(
            w.broker(vec![observing])
                .authorize(&w.request("filesystem.read"))
                .is_allowed(),
            "and still authorizes observation"
        );
    }

    #[test]
    fn a_bound_this_build_cannot_enforce_is_a_denial() {
        // Honouring a grant while ignoring the ceiling it carries would
        // authorize more than the issuer wrote. The design makes that the wrong
        // way to fail.
        let w = World::new();
        for mutate in [
            (|g: &mut CapabilityGrant| g.constraints.max_operations = Some(3)) as fn(&mut _),
            |g: &mut CapabilityGrant| g.constraints.max_bytes = Some(1024),
            |g: &mut CapabilityGrant| g.constraints.rate_limit_per_minute = Some(10),
        ] {
            let mut bounded = w.grant("filesystem.read");
            mutate(&mut bounded);
            let decision = w
                .broker(vec![bounded])
                .authorize(&w.request("filesystem.read"));
            assert!(!decision.is_allowed());
            assert!(
                matches!(
                    decision,
                    AuthorizationDecision::Denied {
                        reason: DenialReason::UnenforceableConstraint { .. }
                    }
                ),
                "and says why, rather than looking like an absent grant: {decision:?}"
            );
        }
    }

    #[test]
    fn the_first_matching_grant_wins_reproducibly() {
        let w = World::new();
        let first = w.grant("filesystem.read");
        let second = w.grant("filesystem.read");
        let expected = first.id;
        assert_ne!(first.id, second.id);
        let broker = w.broker(vec![first, second]);
        for _ in 0..4 {
            assert_eq!(
                broker.authorize(&w.request("filesystem.read")),
                AuthorizationDecision::Authorized { grant_id: expected }
            );
        }
    }
}
