//! Agent profiles, instances, and lineage (–).
//!
//! Principal, profile, instance, task, session, grant, and lineage are separate
//! identity dimensions and must not be collapsed. The root agent is an ordinary
//! [`AgentInstance`]; it differs by lineage and grant scope, not by having a
//! separate runtime implementation.
//!
//! Profiles request inference *capabilities*, never current model names. The
//! design rejects hardcoding a model into a reusable profile, so
//! [`AgentProfile`] carries [`crate::inference::InferenceRequirements`] and no
//! model identity at all.

use serde::{Deserialize, Serialize};

use crate::capability::{Capability, DelegationPolicy};
use crate::ids::{
    AgentId, AgentProfileId, BudgetId, GrantId, PrincipalId, SessionId, TaskId, WorkspaceId,
};
use crate::inference::InferenceRequirements;
use crate::time::Timestamp;

/// What information behaviour an agent is playing.
///
/// These define information and task behaviour, not fictional personas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum EpistemicRole {
    /// Gathers information without changing anything.
    Explorer,
    /// Makes changes.
    Implementer,
    /// Assesses work against requirements.
    Reviewer,
    /// Independently establishes whether a claim holds.
    Verifier,
    /// Combines independent conclusions.
    Synthesizer,
    /// Decomposes and coordinates.
    Orchestrator,
}

/// Whether a profile version may be used to create new instances.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProfileStatus {
    /// Usable.
    Active,
    /// Superseded by a later version; existing instances keep running.
    Deprecated,
    /// Must not be used.
    Withdrawn,
}

/// The maximum authority any instance of a profile may hold.
///
/// A ceiling is not a grant. It bounds what the effective-grant intersection can
/// produce and cannot itself authorize anything.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CapabilityCeiling {
    /// The capabilities an instance may hold at most. Empty means none.
    pub allowed: Vec<Capability>,
    /// Whether and how far instances may delegate.
    pub delegation: DelegationPolicy,
}

/// A reusable, versioned agent behavioural definition.
///
/// Profiles are immutable once used in a run; a change creates a new version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentProfile {
    /// Stable identity of this profile *version*.
    pub id: AgentProfileId,
    /// Stable name shared across versions, e.g. `security-reviewer`.
    pub name: String,
    /// Monotonic version within `name`.
    pub version: u32,
    /// What the profile is for, in prose. Never consulted for authorization.
    pub role: String,
    /// The information behaviour instances play.
    pub epistemic_role: EpistemicRole,
    /// What inference the profile needs, expressed as capabilities.
    pub inference_requirements: InferenceRequirements,
    /// The most authority any instance may hold.
    pub capability_ceiling: CapabilityCeiling,
    /// Whether the profile may be used.
    pub status: ProfileStatus,
    /// When this version was recorded.
    pub created_at: Timestamp,
    // Domain model also gives a profile `instruction_refs`, `skill_refs`,
    // `delegation_policy`, `memory_policy`, and `context_policy`. Each waits on
    // the milestone that defines what it points at: project instructions and
    // skills in M10, memory policy in M6, context policy in M7. Delegation is
    // already expressed, inside `capability_ceiling`, because delegability is an
    // authority question rather than a behavioural one.
    //
    // All are absent rather than stubbed, so no code can start depending on a
    // guess about their shape.
}

impl AgentProfile {
    /// The versioned display form, e.g. `security-reviewer@3`.
    #[must_use]
    pub fn qualified_name(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }
}

/// Lifecycle of an agent instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgentStatus {
    /// Recorded but not yet admitted by the scheduler.
    Created,
    /// Admitted; resources reserved.
    Admitted,
    /// Starting up.
    Starting,
    /// Actively reasoning or acting.
    Running,
    /// Awaiting an external result.
    Waiting,
    /// Cannot progress.
    Blocked,
    /// Finished successfully.
    Completed,
    /// Finished unsuccessfully.
    Failed,
    /// Stopped by request.
    Cancelled,
    /// The runtime can no longer confirm the worker's state after a crash or
    /// remote failure. Distinct from `Failed`: nothing is known, so nothing may
    /// be assumed.
    Lost,
}

impl AgentStatus {
    /// Whether the agent has reached a state it will not leave on its own.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

/// Where an agent sits in its tree.
///
/// Lineage drives capability attenuation, budget inheritance, cancellation,
/// provenance, context policy, and audit. No child may claim unrelated lineage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentLineage {
    /// The root of this agent's tree.
    pub root_agent_id: AgentId,
    /// The immediate parent. `None` only for the root itself.
    pub parent_agent_id: Option<AgentId>,
    /// Distance from the root. Zero for the root (defaults the maximum to one).
    pub depth: u32,
}

impl AgentLineage {
    /// Lineage for a root agent.
    #[must_use]
    pub const fn root(agent_id: AgentId) -> Self {
        Self {
            root_agent_id: agent_id,
            parent_agent_id: None,
            depth: 0,
        }
    }

    /// Lineage for a direct child of `self`.
    #[must_use]
    pub const fn child_of(&self, parent_agent_id: AgentId) -> Self {
        Self {
            root_agent_id: self.root_agent_id,
            parent_agent_id: Some(parent_agent_id),
            depth: self.depth + 1,
        }
    }

    /// Whether this is a root agent.
    #[must_use]
    pub const fn is_root(&self) -> bool {
        self.parent_agent_id.is_none()
    }
}

/// One concrete reasoning worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentInstance {
    /// Stable identity.
    pub id: AgentId,
    /// The profile version this instance was created from.
    pub profile_id: AgentProfileId,
    /// Whose authority it exercises.
    pub principal_id: PrincipalId,
    /// The session it belongs to.
    pub session_id: SessionId,
    /// The task it is responsible for.
    pub task_id: TaskId,
    /// Where it sits in its tree.
    pub lineage: AgentLineage,
    /// Lifecycle state.
    pub status: AgentStatus,
    /// The grant it actually holds, after intersection.
    pub effective_grant_id: Option<GrantId>,
    /// Its resource allocation.
    pub budget_id: Option<BudgetId>,
    /// The workspace view it operates against.
    pub workspace_id: Option<WorkspaceId>,
    /// When it was created.
    pub created_at: Timestamp,
    /// When it finished, if it has.
    pub completed_at: Option<Timestamp>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lineage_depth_increases_downward_only() {
        let root_id = AgentId::generate();
        let root = AgentLineage::root(root_id);
        assert!(root.is_root());
        assert_eq!(root.depth, 0);

        let child = root.child_of(root_id);
        assert!(!child.is_root());
        assert_eq!(child.depth, 1);
        assert_eq!(child.root_agent_id, root_id, "a child keeps its root");

        let grandchild_parent = AgentId::generate();
        let grandchild = child.child_of(grandchild_parent);
        assert_eq!(grandchild.depth, 2);
        assert_eq!(grandchild.root_agent_id, root_id);
        assert_eq!(grandchild.parent_agent_id, Some(grandchild_parent));
    }

    #[test]
    fn an_empty_ceiling_permits_nothing() {
        let ceiling = CapabilityCeiling::default();
        assert!(ceiling.allowed.is_empty());
        assert!(!ceiling.delegation.allowed);
    }

    #[test]
    fn profiles_are_versioned_by_name() {
        let profile = AgentProfile {
            id: AgentProfileId::generate(),
            name: "security-reviewer".into(),
            version: 3,
            role: "Reviews authentication changes".into(),
            epistemic_role: EpistemicRole::Reviewer,
            inference_requirements: InferenceRequirements::default(),
            capability_ceiling: CapabilityCeiling::default(),
            status: ProfileStatus::Active,
            created_at: Timestamp::UNIX_EPOCH,
        };
        assert_eq!(profile.qualified_name(), "security-reviewer@3");

        let json = serde_json::to_string(&profile).unwrap();
        assert!(
            !json.contains("gpt") && !json.contains("claude"),
            "a profile must not carry a model name"
        );
    }
}
