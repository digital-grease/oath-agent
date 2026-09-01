//! Workspaces and change sets.
//!
//! The design fixes the four workspace modes. A write-enabled isolated child
//! returns a [`WorkspaceChangeSet`]; changes are never silently written into the
//! parent workspace. Parallel children must not casually share one writable
//! workspace.

use serde::{Deserialize, Serialize};

use crate::ids::{AgentId, ArtifactId, ChangeSetId, WorkspaceId};
use crate::time::Timestamp;

/// How a workspace view relates to the underlying files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WorkspaceMode {
    /// A read-only point-in-time view. The default for reviewers and explorers.
    SnapshotRo,
    /// A private writable overlay. The default for implementers.
    OverlayRw,
    /// Direct writes to the underlying workspace.
    LiveRw,
    /// A scratch view discarded when the owner finishes.
    Ephemeral,
}

impl WorkspaceMode {
    /// Whether the mode permits writes at all.
    #[must_use]
    pub const fn is_writable(self) -> bool {
        matches!(self, Self::OverlayRw | Self::LiveRw | Self::Ephemeral)
    }

    /// Whether writes made in this mode reach the parent workspace directly.
    ///
    /// Only [`WorkspaceMode::LiveRw`] does; everything else produces a
    /// [`WorkspaceChangeSet`] that must be explicitly published.
    #[must_use]
    pub const fn writes_reach_parent_directly(self) -> bool {
        matches!(self, Self::LiveRw)
    }
}

/// Whether a workspace view is usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WorkspaceStatus {
    /// Recorded but not yet materialized.
    Created,
    /// Materialized and available.
    Ready,
    /// In use.
    Active,
    /// Changes are being written to a target.
    Publishing,
    /// Changes have been written.
    Published,
    /// Discarded.
    Discarded,
    /// Could not be materialized or published.
    Failed,
    /// The backend can no longer confirm its state.
    Lost,
    /// Present but not trustworthy.
    Corrupt,
}

/// A runtime view of files and related source-control state.
///
/// A workspace is not necessarily a Git worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Workspace {
    /// Stable identity.
    pub id: WorkspaceId,
    /// Which backend implements the view.
    pub backend: String,
    /// The revision the view is based on.
    pub base_ref: Option<String>,
    /// The workspace this one was derived from.
    pub parent_workspace_id: Option<WorkspaceId>,
    /// How the view relates to the underlying files.
    pub mode: WorkspaceMode,
    /// The agent that owns the view, for isolated child workspaces.
    pub owner_agent_id: Option<AgentId>,
    /// Whether the view is usable.
    pub status: WorkspaceStatus,
    /// When it was created.
    pub created_at: Timestamp,
}

/// What happened to one file in a change set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FileChangeKind {
    /// The file did not exist before.
    Added,
    /// The file existed and its content changed.
    Modified,
    /// The file existed and no longer does.
    Deleted,
}

/// One file's change, with the hashes that make conflict detection possible.
///
/// Multi-file publishing uses base and target hashes so partial writes can be
/// detected and safely completed, rolled back, or reported as conflicted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct FileChange {
    /// Workspace-relative path.
    pub path: String,
    /// What happened.
    pub kind: FileChangeKind,
    /// Content hash the change was made against. `None` for an addition.
    pub base_hash: Option<String>,
    /// Content hash after the change. `None` for a deletion.
    pub target_hash: Option<String>,
}

/// Lifecycle of a change set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ChangeSetStatus {
    /// Produced but not yet examined.
    Created,
    /// Examined and accepted for publication.
    Reviewed,
    /// Being written to the target workspace.
    Publishing,
    /// Written.
    Published,
    /// The target moved under it; needs resolution.
    Conflicted,
    /// Declined.
    Rejected,
}

/// A reviewable set of mutations produced from an isolated workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkspaceChangeSet {
    /// Stable identity.
    pub id: ChangeSetId,
    /// Where the changes were made.
    pub source_workspace_id: WorkspaceId,
    /// Where they would be published.
    pub target_workspace_id: WorkspaceId,
    /// The revision the changes were made against.
    pub base_ref: Option<String>,
    /// The per-file changes.
    pub file_changes: Vec<FileChange>,
    /// The full diff, held as an artifact.
    pub diff_artifact_id: Option<ArtifactId>,
    /// Supporting test output, held as artifacts.
    pub test_artifact_ids: Vec<ArtifactId>,
    /// Lifecycle state.
    pub status: ChangeSetStatus,
    /// When the change set was produced.
    pub created_at: Timestamp,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_live_rw_writes_straight_to_the_parent() {
        assert!(WorkspaceMode::LiveRw.writes_reach_parent_directly());
        assert!(!WorkspaceMode::OverlayRw.writes_reach_parent_directly());
        assert!(!WorkspaceMode::Ephemeral.writes_reach_parent_directly());
        assert!(!WorkspaceMode::SnapshotRo.writes_reach_parent_directly());
    }

    #[test]
    fn snapshot_ro_is_the_only_non_writable_mode() {
        assert!(!WorkspaceMode::SnapshotRo.is_writable());
        assert!(WorkspaceMode::OverlayRw.is_writable());
        assert!(WorkspaceMode::LiveRw.is_writable());
        assert!(WorkspaceMode::Ephemeral.is_writable());
    }

    #[test]
    fn a_file_change_carries_both_hashes_for_conflict_detection() {
        let change = FileChange {
            path: "src/main.rs".into(),
            kind: FileChangeKind::Modified,
            base_hash: Some("aaa".into()),
            target_hash: Some("bbb".into()),
        };
        assert_ne!(change.base_hash, change.target_hash);
    }
}
