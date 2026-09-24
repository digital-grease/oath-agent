//! Capability-based authority (–).
//!
//! > Permissions describe authority. Capability grants instantiate authority.
//! > Sandboxes enforce authority. Approvals modify authority.
//!
//! `core` owns the *vocabulary* of authority. Evaluation and enforcement live in
//! `oath-execution`; nothing in this module decides anything. The design requires two
//! enforcement planes, and this is neither of them.
//!
//! Instructions are not authority. No project file, skill, prompt, model output, MCP
//! resource, or agent message can produce a [`CapabilityGrant`].

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::ids::{
    AgentId, ApprovalRequestId, GrantId, OperationId, PolicyRuleId, PrincipalId, ProcessId, TaskId,
    WorkspaceId,
};
use crate::time::Timestamp;

/// A capability namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum CapabilityNamespace {
    /// Reading and writing files.
    Filesystem,
    /// Spawning and signalling processes.
    Process,
    /// Outbound and inbound network access.
    Network,
    /// Using or revealing credential material.
    Secrets,
    /// Brokered external integrations.
    Integration,
    /// Reading, proposing, and curating memory.
    Memory,
    /// Spawning and controlling child agents.
    Agents,
    /// Workspace views and publishing.
    Workspace,
    /// Reading and exporting artifacts.
    Artifact,
    /// Host-level runtime control.
    Host,
    /// Physical device access.
    Device,
    /// Resource ceilings expressed as authority.
    Resource,
}

impl CapabilityNamespace {
    /// The stable storage/wire label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::Process => "process",
            Self::Network => "network",
            Self::Secrets => "secrets",
            Self::Integration => "integration",
            Self::Memory => "memory",
            Self::Agents => "agents",
            Self::Workspace => "workspace",
            Self::Artifact => "artifact",
            Self::Host => "host",
            Self::Device => "device",
            Self::Resource => "resource",
        }
    }

    /// Every namespace.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Filesystem,
            Self::Process,
            Self::Network,
            Self::Secrets,
            Self::Integration,
            Self::Memory,
            Self::Agents,
            Self::Workspace,
            Self::Artifact,
            Self::Host,
            Self::Device,
            Self::Resource,
        ]
    }
}

impl fmt::Display for CapabilityNamespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// A typed operation class over a resource, such as `filesystem.read`.
///
/// The namespace is typed so that a capability can never be minted outside the
/// locked vocabulary; the action is free-form because capability granularity is
/// expected to evolve ("exact granularity may evolve").
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Capability {
    namespace: CapabilityNamespace,
    action: String,
}

impl Capability {
    /// Build a capability.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Empty`] when the action is empty, and
    /// [`DomainError::UnknownVariant`] when it is not a dot-separated lowercase
    /// identifier.
    pub fn new(
        namespace: CapabilityNamespace,
        action: impl Into<String>,
    ) -> Result<Self, DomainError> {
        let action = action.into();
        if action.is_empty() {
            return Err(DomainError::Empty {
                field: "capability.action",
            });
        }
        let valid = action.split('.').all(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        });
        if !valid {
            return Err(DomainError::UnknownVariant {
                kind: "Capability",
                value: action,
            });
        }
        Ok(Self { namespace, action })
    }

    /// The namespace.
    #[must_use]
    pub const fn namespace(&self) -> CapabilityNamespace {
        self.namespace
    }

    /// The action within the namespace.
    #[must_use]
    pub fn action(&self) -> &str {
        &self.action
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.namespace.label(), self.action)
    }
}

impl fmt::Debug for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Capability({self})")
    }
}

impl FromStr for Capability {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (ns, action) = s
            .split_once('.')
            .ok_or_else(|| DomainError::UnknownVariant {
                kind: "Capability",
                value: s.to_owned(),
            })?;
        let namespace = CapabilityNamespace::all()
            .iter()
            .copied()
            .find(|n| n.label() == ns)
            .ok_or_else(|| DomainError::UnknownVariant {
                kind: "CapabilityNamespace",
                value: ns.to_owned(),
            })?;
        Self::new(namespace, action)
    }
}

impl Serialize for Capability {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Capability {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "schemars")]
impl schemars::JsonSchema for Capability {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Capability")
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "description": "A capability as `<namespace>.<action>`, e.g. `filesystem.read`.",
        })
    }
}

/// What a grant applies to.
///
/// The design is explicit that resource scopes are capability-specific typed
/// matchers "not one universal string pattern if avoidable". The design defines
/// the two shapes with settled semantics and leaves the rest to the milestones
/// that implement their enforcement.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
#[non_exhaustive]
pub enum ResourceScope {
    /// Applies to nothing. The default for an unpopulated grant, so a partially
    /// constructed grant authorizes nothing rather than everything.
    #[default]
    Nothing,
    /// Applies to a specific workspace.
    Workspace {
        /// The workspace.
        workspace_id: WorkspaceId,
    },
    /// Applies to a specific task.
    Task {
        /// The task.
        task_id: TaskId,
    },
}

/// How long a grant remains usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum GrantLifetime {
    /// Valid for exactly one use.
    OneUse,
    /// Valid for one operation.
    Operation,
    /// Valid for one turn.
    Turn,
    /// Valid for the task's lifetime.
    Task,
    /// Valid for the session's lifetime.
    Session,
    /// Valid until an expiry instant.
    TimeLease,
    /// Minted from a standing policy rule. Still a finite runtime grant, never
    /// an immortal authority object.
    PersistentPolicyDerived,
}

/// Whether and how far a grant may be passed to children.
///
/// Possessing a capability does not automatically permit delegating it. The
/// default is therefore non-delegable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct DelegationPolicy {
    /// Whether the grant may be delegated at all.
    pub allowed: bool,
    /// How many levels of delegation are permitted.
    pub max_depth: u32,
}

impl Default for DelegationPolicy {
    /// Non-delegable.
    fn default() -> Self {
        Self {
            allowed: false,
            max_depth: 0,
        }
    }
}

/// What a grant is issued.
///
/// A capability granted to an agent is not automatically granted to every
/// plugin or integration it can invoke.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind", content = "id")]
#[non_exhaustive]
pub enum GrantSubject {
    /// One reasoning worker.
    Agent(AgentId),
    /// One supervised process.
    Process(ProcessId),
}

/// Who issued a grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
#[non_exhaustive]
pub enum GrantIssuer {
    /// Compiled-in or administrator policy.
    Policy {
        /// The rule that authorized issuance.
        rule_id: PolicyRuleId,
    },
    /// A user approval decision.
    Approval {
        /// The approval that authorized issuance.
        approval_id: ApprovalRequestId,
    },
    /// Attenuated delegation from a parent grant.
    Delegation {
        /// The parent grant.
        parent_grant_id: GrantId,
    },
}

/// Whether a grant may currently be exercised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GrantStatus {
    /// Usable, subject to policy at use time.
    Active,
    /// Past its lifetime.
    Expired,
    /// Withdrawn.
    Revoked,
    /// A one-use grant that has been spent.
    Consumed,
    /// Failed revalidation after restart.
    Invalid,
}

/// Bounds on how much a grant may be exercised.
///
/// The design lists constraints as part of a grant, enumerates them. Several of
/// that list are already expressed elsewhere on the grant and are deliberately
/// not duplicated here: *specific path*, *specific workspace*, *specific task*,
/// *specific command*, *specific network host*, and *specific integration
/// method* are all [`ResourceScope`], and *time expiry* is
/// [`CapabilityGrant::expires_at`]. What remains are the quantitative bounds,
/// which have nowhere else to live.
///
/// Every field is `None`/`false` by default, and an absent bound means
/// unbounded *at this level* — it never widens a parent's bound, because
/// [`GrantConstraints::intersect`] keeps the tighter of the two
/// ("denial dominates allowance").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct GrantConstraints {
    /// Total bytes this grant may read or write.
    pub max_bytes: Option<u64>,
    /// How many times the capability may be exercised.
    pub max_operations: Option<u64>,
    /// Whether the grant permits observation only.
    pub read_only: bool,
    /// How many exercises are permitted per minute.
    pub rate_limit_per_minute: Option<u32>,
}

impl GrantConstraints {
    /// The restrictive intersection of two constraint sets.
    #[must_use]
    pub fn intersect(self, other: Self) -> Self {
        fn tighter(a: Option<u64>, b: Option<u64>) -> Option<u64> {
            match (a, b) {
                (Some(x), Some(y)) => Some(x.min(y)),
                (Some(x), None) | (None, Some(x)) => Some(x),
                (None, None) => None,
            }
        }
        Self {
            max_bytes: tighter(self.max_bytes, other.max_bytes),
            max_operations: tighter(self.max_operations, other.max_operations),
            // Read-only is a restriction, so either side asserting it wins.
            read_only: self.read_only || other.read_only,
            rate_limit_per_minute: tighter(
                self.rate_limit_per_minute.map(u64::from),
                other.rate_limit_per_minute.map(u64::from),
            )
            .and_then(|v| u32::try_from(v).ok()),
        }
    }
}

/// Concrete runtime authority.
///
/// Persisted grants are not trusted merely because they existed before a crash;
/// they are revalidated against current policy at startup and at use time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CapabilityGrant {
    /// Stable identity.
    pub id: GrantId,
    /// Whose authority this instantiates.
    pub principal_id: PrincipalId,
    /// Who may exercise it.
    pub subject: GrantSubject,
    /// What operation class it authorizes.
    pub capability: Capability,
    /// What it applies to.
    pub resource_scope: ResourceScope,
    /// How much it may be exercised.
    pub constraints: GrantConstraints,
    /// Who issued it.
    pub issued_by: GrantIssuer,
    /// Why it was issued. Audit only; never consulted for authorization.
    ///
    /// Required, not optional. The design lists a reason among what a grant
    /// includes, unqualified and beside the issuer. The minting authority knows
    /// why it is minting; making the field optional would let that be dropped
    /// at the one moment it is free to record, and leave an audit with a grant
    /// that says nothing for itself.
    pub reason: String,
    /// The grant it was attenuated from, if any.
    pub parent_grant_id: Option<GrantId>,
    /// How long it lasts.
    pub lifetime: GrantLifetime,
    /// Whether it may be passed on.
    pub delegation_policy: DelegationPolicy,
    /// When it was issued.
    pub created_at: Timestamp,
    /// When it expires, for time-leased grants.
    pub expires_at: Option<Timestamp>,
    /// When a one-use grant was spent.
    pub consumed_at: Option<Timestamp>,
    /// Lifecycle state.
    pub status: GrantStatus,
}

/// What a policy rule does when it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyEffect {
    /// Permit grant issuance.
    Allow,
    /// Refuse. Denial dominates allowance.
    Deny,
    /// Escalate to the user.
    RequireApproval,
}

/// Which authority layer a policy rule speaks.
///
/// The order is the precedence the restrictive merge applies, strongest first,
/// which is why the vocabulary is both closed and ordered: a weaker layer
/// cannot override a hard deny from a stronger one, and `Ord` here is what lets
/// that be checked rather than asserted.
///
/// Read the derived `Ord` carefully: declaration order is strongest to
/// weakest, so the STRONGEST layer is the SMALLEST value and
/// `CompiledSafety < SessionOverride`. Comparing layers with `>` to mean
/// "wins" is backwards. [`PolicyLayer::outranks`] says it in the direction
/// the documents use.
///
/// Not to be confused with configuration provenance, which records where a
/// setting was read from and includes rungs that carry no authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyLayer {
    /// Compiled hard safety constraints. Nothing overrides these.
    CompiledSafety,
    /// System or administrator policy.
    System,
    /// The user's own policy.
    User,
    /// Workspace or project policy.
    Workspace,
    /// Profile policy.
    Profile,
    /// Task policy.
    Task,
    /// A session override, the weakest layer.
    SessionOverride,
}

impl PolicyLayer {
    /// Whether `self` speaks with more authority than `other`.
    ///
    /// Exists so callers never have to remember which way the derived `Ord`
    /// points: orders the vocabulary strongest first, so the comparison that
    /// reads correctly is the reverse of the numeric one.
    #[must_use]
    pub fn outranks(self, other: Self) -> bool {
        self < other
    }
}

/// How an approval request was resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApprovalResolution {
    /// Refused.
    Denied,
    /// Mints a [`GrantLifetime::OneUse`] grant.
    AllowedOnce,
    /// Mints a [`GrantLifetime::Task`] grant.
    AllowedTask,
    /// Mints a [`GrantLifetime::Session`] grant.
    ///
    /// The widest choice that is still a grant, and the only one that outlives
    /// the task that asked for it: cancelling the task leaves it standing. The
    /// design names the one-use and task cases; this one is `SESSION` lifetime
    /// reached through an approval rather than through host configuration.
    AllowedSession,
    /// Creates a reusable policy rule.
    AllowedPolicy,
}

impl ApprovalResolution {
    /// The grant lifetime this resolution mints, if it mints one directly.
    ///
    /// Approval mints scoped authority and MUST NOT be implemented by disabling
    /// the sandbox. A persistent choice creates *policy*, not an immortal grant
    /// — hence [`ApprovalResolution::AllowedPolicy`] mints nothing here.
    #[must_use]
    pub const fn minted_lifetime(self) -> Option<GrantLifetime> {
        match self {
            Self::Denied | Self::AllowedPolicy => None,
            Self::AllowedOnce => Some(GrantLifetime::OneUse),
            Self::AllowedTask => Some(GrantLifetime::Task),
            Self::AllowedSession => Some(GrantLifetime::Session),
        }
    }
}

/// How much is at stake in an approval.
///
/// this list is closed. Risk is explanatory and policy input **only**: it does
/// not mint authority and does not replace capability or policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApprovalRisk {
    /// Little consequence if wrong.
    Low,
    /// Ordinary consequence.
    Medium,
    /// Serious or hard-to-reverse consequence.
    High,
    /// Irreversible, or reaching outside the workspace in a way that cannot be
    /// undone.
    Critical,
    /// Not classified. Never treated as low.
    Unknown,
}

/// Where a request got to.
///
/// Distinct from [`ApprovalResolution`], which is what a decider decided. An
/// approval that expired unanswered, or that was cancelled with its task, is
/// not the same fact as one a person denied, and deriving the three from an
/// absent resolution would lose that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApprovalStatus {
    /// Raised, nobody has answered.
    Pending,
    /// A decider answered. The resolution is present.
    Resolved,
    /// Nobody answered in time.
    Expired,
    /// Withdrawn before an answer, normally because its task ended.
    Cancelled,
}

/// A request to escalate authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ApprovalRequest {
    /// Stable identity.
    pub id: ApprovalRequestId,
    /// Whose authority is being asked for.
    pub principal_id: PrincipalId,
    /// The agent that hit the missing capability.
    pub requesting_agent_id: AgentId,
    /// The task being performed.
    pub task_id: TaskId,
    /// The operation that stalled, if any.
    pub operation_id: Option<OperationId>,
    /// The capability being requested.
    pub capability: Capability,
    /// What it would apply to.
    pub resource_scope: ResourceScope,
    /// Why it is being requested.
    pub reason: String,
    /// How much is at stake, for presentation and policy.
    pub risk: ApprovalRisk,
    /// Where the request got to.
    pub status: ApprovalStatus,
    /// When it was raised.
    pub created_at: Timestamp,
    /// When it was decided. Set with `resolution`, and only when
    /// [`ApprovalStatus::Resolved`].
    pub resolved_at: Option<Timestamp>,
    /// The decision, once made.
    pub resolution: Option<ApprovalResolution>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_round_trips_through_its_textual_form() {
        let cap = Capability::new(CapabilityNamespace::Filesystem, "read").unwrap();
        assert_eq!(cap.to_string(), "filesystem.read");
        assert_eq!("filesystem.read".parse::<Capability>().unwrap(), cap);
        let nested = "integration.github.issue.create"
            .parse::<Capability>()
            .unwrap();
        assert_eq!(nested.namespace(), CapabilityNamespace::Integration);
        assert_eq!(nested.action(), "github.issue.create");
    }

    #[test]
    fn capability_rejects_an_unknown_namespace() {
        assert!("nonsense.read".parse::<Capability>().is_err());
        assert!("filesystem".parse::<Capability>().is_err());
        assert!(Capability::new(CapabilityNamespace::Filesystem, "").is_err());
        assert!(Capability::new(CapabilityNamespace::Filesystem, "Read").is_err());
    }

    #[test]
    fn defaults_fail_closed() {
        // A partially constructed grant must authorize nothing and delegate
        // nothing.
        assert_eq!(ResourceScope::default(), ResourceScope::Nothing);
        assert_eq!(
            DelegationPolicy::default(),
            DelegationPolicy {
                allowed: false,
                max_depth: 0
            }
        );
    }

    #[test]
    fn constraints_default_to_unbounded_but_never_widen_a_parent() {
        // An absent bound means "not constrained at this level", which is not the
        // same as permission to exceed a parent's bound.
        let parent = GrantConstraints {
            max_operations: Some(10),
            ..Default::default()
        };
        let child = GrantConstraints {
            max_operations: Some(3),
            max_bytes: Some(1024),
            ..Default::default()
        };
        let effective = parent.intersect(child);
        assert_eq!(effective.max_operations, Some(3));
        assert_eq!(effective.max_bytes, Some(1024));

        let greedy = GrantConstraints {
            max_operations: Some(500),
            ..Default::default()
        };
        assert_eq!(parent.intersect(greedy).max_operations, Some(10));
    }

    #[test]
    fn read_only_is_a_restriction_so_either_side_can_impose_it() {
        let permissive = GrantConstraints::default();
        let restricted = GrantConstraints {
            read_only: true,
            ..Default::default()
        };
        assert!(permissive.intersect(restricted).read_only);
        assert!(restricted.intersect(permissive).read_only);
        assert!(!permissive.intersect(permissive).read_only);
    }

    #[test]
    fn a_persistent_approval_creates_policy_rather_than_an_immortal_grant() {
        assert_eq!(ApprovalResolution::AllowedPolicy.minted_lifetime(), None);
        assert_eq!(
            ApprovalResolution::AllowedOnce.minted_lifetime(),
            Some(GrantLifetime::OneUse)
        );
        assert_eq!(
            ApprovalResolution::AllowedTask.minted_lifetime(),
            Some(GrantLifetime::Task)
        );
        assert_eq!(ApprovalResolution::Denied.minted_lifetime(), None);
    }

    #[test]
    fn a_session_approval_outlives_the_task_that_asked() {
        // In the second round of the pre-Milestone-3 reconciliation. The point
        // of the variant is that it is NOT the task lifetime: if this ever
        // mints `Task`, the widest non-policy choice silently becomes the
        // middle one and a decider who chose "for this session" gets something
        // narrower than they were shown.
        assert_eq!(
            ApprovalResolution::AllowedSession.minted_lifetime(),
            Some(GrantLifetime::Session)
        );
        assert_ne!(
            ApprovalResolution::AllowedSession.minted_lifetime(),
            ApprovalResolution::AllowedTask.minted_lifetime()
        );
        // Still not policy: is about standing rules, and a session grant
        // expires with the session.
        assert!(
            ApprovalResolution::AllowedSession
                .minted_lifetime()
                .is_some()
        );
    }

    #[test]
    fn the_strongest_policy_layer_is_the_smallest_value() {
        // Orders the vocabulary strongest first, so the derived `Ord` runs
        // opposite to intuition. Pinned here because a later `#[derive]`
        // reshuffle or an alphabetised enum would invert which layer wins a
        // restrictive merge, and nothing else in the type would complain.
        assert!(PolicyLayer::CompiledSafety < PolicyLayer::System);
        assert!(PolicyLayer::System < PolicyLayer::User);
        assert!(PolicyLayer::User < PolicyLayer::Workspace);
        assert!(PolicyLayer::Workspace < PolicyLayer::Profile);
        assert!(PolicyLayer::Profile < PolicyLayer::Task);
        assert!(PolicyLayer::Task < PolicyLayer::SessionOverride);

        assert!(PolicyLayer::CompiledSafety.outranks(PolicyLayer::SessionOverride));
        assert!(!PolicyLayer::SessionOverride.outranks(PolicyLayer::CompiledSafety));
        assert!(!PolicyLayer::User.outranks(PolicyLayer::User));
    }

    #[test]
    fn an_unanswered_approval_is_not_a_denial() {
        // The reason `status` exists at all. Before it, all three of these were
        // "resolution is None" and a caller could only read that as undecided,
        // so an expiry and a cancellation were indistinguishable from a request
        // still waiting for a person.
        for status in [
            ApprovalStatus::Pending,
            ApprovalStatus::Expired,
            ApprovalStatus::Cancelled,
        ] {
            assert_ne!(status, ApprovalStatus::Resolved);
        }
        assert_ne!(ApprovalStatus::Expired, ApprovalStatus::Cancelled);
    }

    #[test]
    fn the_approval_vocabularies_keep_their_documented_spelling() {
        // Converts durable vocabularies at the boundary, so the
        // SCREAMING_SNAKE_CASE spelling is part of the record rather than a
        // serde default nobody chose.
        let json = serde_json::to_string(&ApprovalStatus::Cancelled).expect("serializes");
        assert_eq!(json, "\"CANCELLED\"");
        let back: ApprovalStatus = serde_json::from_str(&json).expect("round trips");
        assert_eq!(back, ApprovalStatus::Cancelled);

        let json = serde_json::to_string(&PolicyLayer::CompiledSafety).expect("serializes");
        assert_eq!(json, "\"COMPILED_SAFETY\"");
    }
}
