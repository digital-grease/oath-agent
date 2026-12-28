//! Whether one grant covers one request.
//!
//! "Capability grants instantiate authority." This module answers the narrow
//! question underneath every authorization: could *this* grant authorize *this*
//! request, leaving aside how long it lasts. Lifetime is the broker's question,
//! because answering it for a one-use or a task grant needs the store
//! ([`crate::authority`]).
//!
//! It replaced `GrantSetBroker`, broker over an in-memory grant set. That
//! broker's matching rules are all here, unchanged; what went is a second broker
//! that never consulted policy, which is the kind of alternate authority path
//! exists to rule out.
//!
//! Every bound a grant carries that this build cannot enforce is a **refusal**
//! rather than a silently ignored field. The design puts denial above allowance,
//! and an unenforced bound is an allowance nobody asked for.

use oath_core::capability::{CapabilityGrant, GrantStatus, GrantSubject, ResourceScope};
use oath_core::time::Timestamp;

use crate::broker::{CapabilityRequest, DenialReason};

/// Capabilities a read-only grant may still authorize.
///
/// **Provisional.** [`oath_core::capability::GrantConstraints::read_only`] is
/// "the grant permits observation only", and deciding which of an open-ended
/// action vocabulary counts as observation is not settled. An allowlist is the
/// fail-closed reading: an action nobody has
/// classified is refused rather than assumed harmless.
const READ_ONLY_CAPABILITIES: &[&str] =
    &["filesystem.read", "filesystem.metadata", "artifact.read"];

/// Why `grant` cannot authorize `request` at `now`, lifetime aside, or `None`.
///
/// [`DenialReason::UnenforceableConstraint`] means the grant would otherwise
/// have applied, which is worth telling a caller; every other mismatch is
/// [`DenialReason::NoMatchingGrant`]. `holder` is whose request it is
/// ([`crate::holder::holder_of`]).
pub(crate) fn mismatch(
    grant: &CapabilityGrant,
    holder: GrantSubject,
    request: &CapabilityRequest,
    now: Timestamp,
) -> Option<DenialReason> {
    if grant.status != GrantStatus::Active {
        return Some(DenialReason::NoMatchingGrant);
    }
    if let Some(expires_at) = grant.expires_at
        && expires_at <= now
    {
        return Some(DenialReason::NoMatchingGrant);
    }
    if grant.principal_id != request.principal_id {
        return Some(DenialReason::NoMatchingGrant);
    }
    match grant.subject {
        subject if subject == holder => {}
        // A grant issued to a process authorizes that process, not the agent
        // that supervises it, and only for a request made for it.
        GrantSubject::Process(process_id) if request.process == Some(process_id) => {}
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
    // Quantitative bounds need usage accounting nothing keeps yet. Honouring a
    // grant while ignoring the bound it carries would authorize more than the
    // issuer wrote.
    if grant.constraints.max_operations.is_some() {
        return Some(DenialReason::unenforceable("max_operations"));
    }
    if grant.constraints.max_bytes.is_some() {
        return Some(DenialReason::unenforceable("max_bytes"));
    }
    if grant.constraints.rate_limit_per_minute.is_some() {
        return Some(DenialReason::unenforceable("rate_limit_per_minute"));
    }
    None
}

/// Whether a grant scoped to `grant_scope` covers a request for `requested`:
/// [`ResourceScope::contains`], the domain's typed containment, shared with
/// policy rules so a grant and a rule never disagree about what a scope
/// covers.
///
/// [`ResourceScope::Nothing`] covers nothing and is covered by nothing. It is
/// the default, which is what makes a half-built grant authorize nothing rather
/// than everything.
pub(crate) fn scope_covers(grant_scope: &ResourceScope, requested: &ResourceScope) -> bool {
    grant_scope.contains(requested)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::capability::{
        Capability, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime,
    };
    use oath_core::ids::{AgentId, GrantId, PolicyRuleId, PrincipalId, TaskId, WorkspaceId};

    struct World {
        principal_id: PrincipalId,
        agent_id: AgentId,
        task_id: TaskId,
        workspace_id: WorkspaceId,
    }

    impl World {
        fn new() -> Self {
            Self {
                principal_id: PrincipalId::generate(),
                agent_id: AgentId::generate(),
                task_id: TaskId::generate(),
                workspace_id: WorkspaceId::generate(),
            }
        }

        fn grant(&self, capability: &str) -> CapabilityGrant {
            CapabilityGrant {
                id: GrantId::generate(),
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
                reason: "granted by the host at session start".into(),
                parent_grant_id: None,
                lifetime: GrantLifetime::Session,
                delegation_policy: DelegationPolicy::default(),
                created_at: Timestamp::UNIX_EPOCH,
                expires_at: None,
                consumed_at: None,
                held_for_operation_id: None,
                status: GrantStatus::Active,
            }
        }

        fn request(&self, capability: &str) -> CapabilityRequest {
            CapabilityRequest {
                principal_id: self.principal_id,
                agent_id: self.agent_id,
                task_id: self.task_id,
                session_id: None,
                workspace_id: Some(self.workspace_id),
                capability: capability.parse().unwrap(),
                resource_scope: ResourceScope::Workspace {
                    workspace_id: self.workspace_id,
                },
                operation: None,
                process: None,
                launching: None,
                publishing: None,
            }
        }
    }

    fn covers(grant: &CapabilityGrant, request: &CapabilityRequest) -> bool {
        mismatch(
            grant,
            GrantSubject::Agent(request.agent_id),
            request,
            Timestamp::UNIX_EPOCH,
        )
        .is_none()
    }

    #[test]
    fn a_matching_grant_covers_its_request() {
        let w = World::new();
        assert!(covers(
            &w.grant("filesystem.read"),
            &w.request("filesystem.read")
        ));
    }

    #[test]
    fn a_grant_covers_only_the_capability_it_names() {
        // No implicit widening: read does not imply write, and the namespaces
        // are not interchangeable.
        let w = World::new();
        let read = w.grant("filesystem.read");
        for other in [
            "filesystem.write",
            "filesystem.delete",
            "process.exec",
            "network.connect",
        ] {
            assert!(!covers(&read, &w.request(other)), "{other}");
        }
    }

    #[test]
    fn a_grant_for_another_workspace_does_not_apply() {
        let w = World::new();
        let mut elsewhere = w.request("filesystem.read");
        elsewhere.resource_scope = ResourceScope::Workspace {
            workspace_id: WorkspaceId::generate(),
        };
        assert!(!covers(&w.grant("filesystem.read"), &elsewhere));
    }

    #[test]
    fn nothing_covers_or_is_covered_by_an_empty_scope() {
        let w = World::new();
        let mut unscoped_grant = w.grant("filesystem.read");
        unscoped_grant.resource_scope = ResourceScope::Nothing;
        assert!(!covers(&unscoped_grant, &w.request("filesystem.read")));

        let mut unscoped_request = w.request("filesystem.read");
        unscoped_request.resource_scope = ResourceScope::Nothing;
        assert!(!covers(&w.grant("filesystem.read"), &unscoped_request));
    }

    #[test]
    fn another_agent_or_principal_cannot_use_this_grant() {
        // Subject identity is not a formality.
        let w = World::new();
        let grant = w.grant("filesystem.read");
        let mut impostor = w.request("filesystem.read");
        impostor.agent_id = AgentId::generate();
        assert!(!covers(&grant, &impostor));
        let mut stranger = w.request("filesystem.read");
        stranger.principal_id = PrincipalId::generate();
        assert!(!covers(&grant, &stranger));
    }

    #[test]
    fn a_process_subject_grant_is_not_the_agent_s_authority() {
        // A capability granted to one subject is not granted to every subject
        // it can reach.
        let w = World::new();
        let mut process_grant = w.grant("process.exec");
        let process = oath_core::ids::ProcessId::generate();
        process_grant.subject = GrantSubject::Process(process);
        assert!(!covers(&process_grant, &w.request("process.exec")));
        // It covers a request made for its own process, and for no other.
        let mut for_it = w.request("process.exec");
        for_it.process = Some(process);
        assert!(covers(&process_grant, &for_it));
        let mut for_another = w.request("process.exec");
        for_another.process = Some(oath_core::ids::ProcessId::generate());
        assert!(!covers(&process_grant, &for_another));
    }

    #[test]
    fn an_inactive_or_lapsed_grant_covers_nothing() {
        let w = World::new();
        for status in [
            GrantStatus::Revoked,
            GrantStatus::Expired,
            GrantStatus::Consumed,
            GrantStatus::Invalid,
        ] {
            let mut grant = w.grant("filesystem.read");
            grant.status = status;
            assert!(!covers(&grant, &w.request("filesystem.read")), "{status:?}");
        }
        let mut lapsed = w.grant("filesystem.read");
        lapsed.expires_at = Some(Timestamp::UNIX_EPOCH);
        assert!(
            !covers(&lapsed, &w.request("filesystem.read")),
            "a lease that expired at the current instant is over"
        );
    }

    #[test]
    fn a_read_only_grant_does_not_authorize_a_write() {
        let w = World::new();
        let mut read_only = w.grant("filesystem.write");
        read_only.constraints.read_only = true;
        assert!(!covers(&read_only, &w.request("filesystem.write")));
        let mut observing = w.grant("filesystem.read");
        observing.constraints.read_only = true;
        assert!(covers(&observing, &w.request("filesystem.read")));
    }

    #[test]
    fn a_bound_this_build_cannot_enforce_is_a_refusal_that_says_so() {
        let w = World::new();
        for mutate in [
            (|g: &mut CapabilityGrant| g.constraints.max_operations = Some(3)) as fn(&mut _),
            |g: &mut CapabilityGrant| g.constraints.max_bytes = Some(1024),
            |g: &mut CapabilityGrant| g.constraints.rate_limit_per_minute = Some(10),
        ] {
            let mut bounded = w.grant("filesystem.read");
            mutate(&mut bounded);
            assert!(matches!(
                mismatch(
                    &bounded,
                    GrantSubject::Agent(w.agent_id),
                    &w.request("filesystem.read"),
                    Timestamp::UNIX_EPOCH
                ),
                Some(DenialReason::UnenforceableConstraint { .. })
            ));
        }
    }
}
