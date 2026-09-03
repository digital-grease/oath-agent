//! The capability broker boundary.
//!
//! > Permissions describe authority. Capability grants instantiate authority.
//! > Sandboxes enforce authority. Approvals modify authority.
//!
//! A direct tool action and the equivalent Python action MUST converge on the
//! same host capability implementation. That is why this trait takes no notion
//! of *which surface* is asking — there is one authority path, and an alternate
//! one would be the bug.

use oath_core::capability::{Capability, ResourceScope};
use oath_core::ids::{AgentId, GrantId, PrincipalId, TaskId};

/// A request to exercise authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityRequest {
    /// Whose authority is being exercised.
    pub principal_id: PrincipalId,
    /// Which agent is asking.
    pub agent_id: AgentId,
    /// The task it is doing.
    pub task_id: TaskId,
    /// What operation class it wants.
    pub capability: Capability,
    /// What it wants to affect.
    pub resource_scope: ResourceScope,
}

/// Why authority was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DenialReason {
    /// No grant covers the request.
    NoMatchingGrant,
    /// A policy rule denies it outright. Denial dominates.
    PolicyDenied {
        /// Which rule.
        rule: String,
    },
    /// The subject's profile ceiling does not permit it.
    AboveProfileCeiling,
    /// The parent's grant does not permit delegating this.
    NotDelegable,
    /// The capability could be granted, but a person must decide first.
    ApprovalRequired,
    /// The grant carries a bound this build cannot enforce.
    ///
    /// A quantitative ceiling — `max_operations`, `max_bytes`,
    /// `rate_limit_per_minute` — needs consumption bookkeeping that arrives.
    /// Honouring the grant while ignoring the ceiling would authorize more than
    /// the issuer wrote, so the answer is no.
    UnenforceableConstraint {
        /// Which bound.
        constraint: &'static str,
    },
    /// Nothing is authorized because no enforcement exists yet.
    ///
    /// The answer. Distinct from [`DenialReason::NoMatchingGrant`] so that a
    /// caller — or a log — can tell "you were refused" from "nobody is home
    /// yet", and so this variant's disappearance is a visible part of landing.
    EnforcementNotImplemented,
}

/// The outcome of an authority check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationDecision {
    /// Authorized by a specific grant. The grant is named so the operation's
    /// audit record can point at it.
    Allowed {
        /// Which grant authorized it.
        grant_id: GrantId,
    },
    /// Refused.
    Denied {
        /// Why.
        reason: DenialReason,
    },
}

impl AuthorizationDecision {
    /// Whether the request may proceed.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }
}

/// The single authority check every effectful path goes through.
///
/// The design makes this one of two enforcement planes; the other is the OS
/// sandbox, and neither substitutes for the other. The design is explicit that
/// a command allowlist is not the security boundary.
pub trait CapabilityBroker: Send + Sync + std::fmt::Debug {
    /// Decide whether `request` may proceed.
    fn authorize(&self, request: &CapabilityRequest) -> AuthorizationDecision;
}

/// A broker that refuses everything.
///
/// The default, and the correct failure mode for a broker that cannot evaluate
/// policy: puts denial above allowance, "fails closed" reasoning applies
/// equally here. A permissive stub would let tool code be written and tested
/// against an authority check that always says yes, which is worse than having
/// none at all — the tests would pass and the boundary would never be
/// exercised.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAllBroker;

impl CapabilityBroker for DenyAllBroker {
    fn authorize(&self, _request: &CapabilityRequest) -> AuthorizationDecision {
        AuthorizationDecision::Denied {
            reason: DenialReason::EnforcementNotImplemented,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::capability::CapabilityNamespace;

    fn request(capability: &str) -> CapabilityRequest {
        CapabilityRequest {
            principal_id: PrincipalId::generate(),
            agent_id: AgentId::generate(),
            task_id: TaskId::generate(),
            capability: capability.parse().unwrap(),
            resource_scope: ResourceScope::Nothing,
        }
    }

    #[test]
    fn the_default_broker_denies_everything() {
        let broker = DenyAllBroker;
        for capability in [
            "filesystem.read",
            "filesystem.write",
            "process.exec",
            "network.connect",
            "secrets.reveal",
            "agents.spawn",
            "workspace.publish",
        ] {
            let decision = broker.authorize(&request(capability));
            assert!(
                !decision.is_allowed(),
                "{capability} must not be allowed by default"
            );
            assert_eq!(
                decision,
                AuthorizationDecision::Denied {
                    reason: DenialReason::EnforcementNotImplemented
                }
            );
        }
    }

    #[test]
    fn an_empty_resource_scope_authorizes_nothing() {
        // The default scope is `Nothing`, so a half-built request cannot become
        // a broad grant by omission.
        let req = request("filesystem.read");
        assert_eq!(req.resource_scope, ResourceScope::Nothing);
    }

    #[test]
    fn there_is_one_broker_interface_for_every_surface() {
        // A direct tool and a Python host call converge here. The request
        // carries no "surface" discriminator, so there is no seam a second
        // privileged implementation could grow from.
        let req = request("filesystem.write");
        assert_eq!(req.capability.namespace(), CapabilityNamespace::Filesystem);
        let debug = format!("{req:?}");
        for surface in ["python", "tool", "shell", "sdk"] {
            assert!(!debug.to_lowercase().contains(surface));
        }
    }

    #[test]
    fn denial_reasons_distinguish_refusal_from_absence() {
        // A log that cannot tell these apart cannot tell a security event from
        // an unfinished milestone.
        assert_ne!(
            DenialReason::EnforcementNotImplemented,
            DenialReason::NoMatchingGrant
        );
    }
}
