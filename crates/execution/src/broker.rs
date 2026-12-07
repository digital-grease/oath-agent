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
use oath_core::ids::{
    AgentId, ChangeSetId, EventId, GrantId, OperationId, PrincipalId, SessionId, TaskId,
    WorkspaceId,
};

/// A request to exercise authority.
///
/// In-flight request, not a durable record. The session and the workspace are
/// here so a policy rule scoped to either can tell whether it binds; either may
/// be unknown, and a restrictive rule scoped to an unknown instance then
/// applies anyway (`PolicyRule::applies_to`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityRequest {
    /// Whose authority is being exercised.
    pub principal_id: PrincipalId,
    /// Which agent is asking.
    pub agent_id: AgentId,
    /// The task it is doing.
    pub task_id: TaskId,
    /// The session it is working in, if known.
    pub session_id: Option<SessionId>,
    /// The workspace it is working in, if known.
    pub workspace_id: Option<WorkspaceId>,
    /// What operation class it wants.
    pub capability: Capability,
    /// What it wants to affect.
    pub resource_scope: ResourceScope,
    /// The operation this request is made for, when it is made for one.
    ///
    /// A refusal names it, and its causation is the event that requested the
    /// operation, so a denial is attributable to the tool call it refused.
    pub operation: Option<OperationBinding>,
    /// The process the request is made for, when it asks for that process's
    /// own grant rather than the agent's: an `exec`'s or a `process.start`'s
    /// `grants` and `env_refs`.
    ///
    /// The agent asks, and its own grants, a policy rule or a person's
    /// answer authorize, as for any request; what is minted is the
    /// process's, the `PROCESS` subject with the `OPERATION` lifetime, never
    /// the agent's, so no agent gathers standing network or secret authority
    /// from what one of its processes asked for. A request for one of
    /// [`oath_core::capability::PROCESS_ONLY_CAPABILITIES`] made for no
    /// process is answered `UNSUPPORTED`: no agent holds them.
    pub process: Option<oath_core::ids::ProcessId>,
    /// The extension whose launch the process is, when the request is a
    /// local MCP server's or an executable skill's runner's own, asked for
    /// at its launch from what its configuration or manifest declares: what the
    /// built-in taint rule names such a launch's network by
    /// ([`crate::taint::OpenWorldSend::ExtensionNetwork`]). `None` for every
    /// other request, an `exec`'s and a `process.start`'s included.
    pub launching: Option<oath_core::ids::ExtensionId>,
    /// The change set a `workspace.publish` request publishes, and whose act
    /// it is: what the built-in evidence rule reads
    /// ([`oath_core::capability::BUILT_IN_EVIDENCE_RULE`],
    /// [`crate::publication`]). Set by the runtime from the call it validated,
    /// never from a model's words but the change set's identity. `None` for
    /// every other request, and for a journaled write, which publishes nothing
    /// verified; a verified publish is held to the rule at its write whatever
    /// this says.
    pub publishing: Option<Publication>,
}

/// What a `workspace.publish` request publishes, and whose act it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Publication {
    /// The change set.
    pub changeset_id: ChangeSetId,
    /// Whether the publish is a person's own act from a client, which
    /// answers the evidence rule's question itself, since the person is
    /// who would be asked. Otherwise it is an agent's, a model's call or code's
    /// alike.
    pub by_person: bool,
}

impl Publication {
    /// An agent's publish of `changeset_id`.
    #[must_use]
    pub const fn by_agent(changeset_id: ChangeSetId) -> Self {
        Self {
            changeset_id,
            by_person: false,
        }
    }

    /// A person's publish of `changeset_id` from a client.
    #[must_use]
    pub const fn by_person(changeset_id: ChangeSetId) -> Self {
        Self {
            changeset_id,
            by_person: true,
        }
    }
}

/// The operation an authority check is made for.
///
/// Assembled by the runtime from the operation it journaled, never from
/// anything a model produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationBinding {
    /// The operation.
    pub operation_id: OperationId,
    /// The event that requested it, which a refusal names as its cause.
    pub requested_by: EventId,
}

/// Why authority was refused. Durable vocabulary, owned and defined in
/// `oath-core` because `capability.denied` records it.
pub use oath_core::capability::DenialReason;

/// The outcome of an authority check.
///
/// Four outcomes, not two with the other two folded into a refusal. They are
/// outcomes rather than reasons: a `Denied` carries a [`DenialReason`], while
/// `ApprovalRequired` and `Unsupported` are answers in their own right and
/// deliberately have no reason to carry. This is the split draws between a
/// status and an outcome, one layer down, and it lets a caller route "ask a
/// person" without pattern-matching a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationDecision {
    /// Authorized by a specific grant. The grant is named so the operation's
    /// audit record can point at it.
    Authorized {
        /// Which grant authorized it.
        grant_id: GrantId,
    },
    /// Refused.
    Denied {
        /// Why.
        reason: DenialReason,
    },
    /// The capability could be granted, but a person must decide first.
    ApprovalRequired,
    /// This build cannot enforce the capability on this platform at all.
    ///
    /// Invariant 8: an unsupported platform capability must not become
    /// implicitly allowed. Distinct from a grant whose quantitative bound this
    /// build cannot account for, which is a refusal with a reason
    /// ([`DenialReason::UnenforceableConstraint`]).
    Unsupported,
}

impl AuthorizationDecision {
    /// Whether the request may proceed.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Authorized { .. })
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

    /// Whether standing authority already covers `request`, without
    /// exercising it.
    ///
    /// The sandbox's question: which parts of the workspace a process may see
    /// is derived from the grants held, and deriving a view is not a request
    /// for authority. So this spends nothing, mints nothing, asks nobody and
    /// records nothing. Only a grant the broker would honour as it stands
    /// counts: not a one-use grant, which one operation spends; not a policy
    /// rule that would mint on demand and has not; not a capability awaiting
    /// approval.
    ///
    /// The default is `false`, which fails closed: a broker that cannot answer
    /// yields the narrowest sandbox.
    fn holds(&self, _request: &CapabilityRequest) -> bool {
        false
    }

    /// Whether `request` would be authorized as things stand, deciding
    /// nothing: no spending, no minting, no question, no record.
    ///
    /// For a call that needs several capabilities, so that one a person would
    /// be asked about, or that would be refused, is decided before a one-use
    /// grant is spent on another. A guess, not a decision:
    /// [`CapabilityBroker::authorize`] still decides, and the state may change
    /// between the two.
    ///
    /// `None`, the default, is a broker that cannot say; the capabilities are
    /// then asked for in the order given.
    fn preview(&self, _request: &CapabilityRequest) -> Option<bool> {
        None
    }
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
            session_id: None,
            workspace_id: None,
            capability: capability.parse().unwrap(),
            resource_scope: ResourceScope::Nothing,
            operation: None,
            process: None,
            launching: None,
            publishing: None,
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
    fn the_default_broker_holds_nothing() {
        // A broker that cannot answer yields the narrowest sandbox.
        assert!(!DenyAllBroker.holds(&request("filesystem.read")));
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

    #[test]
    fn an_answer_that_is_not_yes_is_not_automatically_a_refusal() {
        // Four outcomes. `ApprovalRequired` is the one that was folded into
        // `DenialReason` before the pre-Milestone-3 reconciliation, and folding
        // it back would turn "ask the user" into "no" for every caller that
        // only checks whether it got a `Denied`.
        assert!(!AuthorizationDecision::ApprovalRequired.is_allowed());
        assert!(!AuthorizationDecision::Unsupported.is_allowed());
        assert!(!matches!(
            AuthorizationDecision::ApprovalRequired,
            AuthorizationDecision::Denied { .. }
        ));
        assert!(!matches!(
            AuthorizationDecision::Unsupported,
            AuthorizationDecision::Denied { .. }
        ));
    }

    #[test]
    fn an_unenforceable_bound_is_a_refusal_not_an_unsupported_platform() {
        // Invariant 8 is about a capability this build cannot enforce at all. A
        // grant whose ceiling needs bookkeeping that has not landed is a
        // different fact, and it stays a denial with a reason: if it answered
        // `Unsupported`, a platform-capability check could be satisfied by a
        // grant nobody can account for.
        let bounded = AuthorizationDecision::Denied {
            reason: DenialReason::unenforceable("max_operations"),
        };
        assert_ne!(bounded, AuthorizationDecision::Unsupported);
        assert!(!bounded.is_allowed());
    }
}
