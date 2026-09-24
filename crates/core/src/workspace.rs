//! Workspaces and change sets.
//!
//! The design fixes the four workspace modes. A write-enabled isolated child
//! returns a [`WorkspaceChangeSet`]; changes are never silently written into the
//! parent workspace. Parallel children must not casually share one writable
//! workspace.

use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::ids::{AgentId, ArtifactId, ChangeSetId, PrincipalId, WorkspaceId, WorkspaceTrustId};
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

/// What a [`WorkspaceTrust`] is granted.
///
/// Closes this list: they are three scopings. Each carries the value it is
/// spelled after, so a revision trust names one revision and does not carry to
/// a later one, which is the point of offering it.
///
/// Deserialization goes through [`WorkspaceTrustSubject::validate`], so a
/// stored or transmitted subject the constructors would have refused is refused
/// on the way in too, rather than becoming trust in something nobody named.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    rename_all = "SCREAMING_SNAKE_CASE",
    tag = "kind",
    try_from = "UncheckedTrustSubject"
)]
pub enum WorkspaceTrustSubject {
    /// A repository at one location on this host.
    ///
    /// The path is absolute. Resolving it to a canonical form (symlinks,
    /// `..`) is the job of whoever records the trust, because only the host
    /// can see the filesystem; this type refuses the form that could never
    /// name one place, a path relative to wherever the reader happens to be.
    RepositoryPath {
        /// The repository's absolute location.
        path: String,
    },
    /// A repository by identity, wherever it is checked out.
    RepositoryIdentity {
        /// The repository's identity, such as its canonical remote.
        identity: String,
    },
    /// One revision of a repository, and no other.
    RepositoryRevision {
        /// The revision trusted.
        revision: String,
    },
}

impl WorkspaceTrustSubject {
    /// Trust a repository at an absolute path.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Empty`] for an empty path and
    /// [`DomainError::Malformed`] for a relative one.
    pub fn repository_path(path: impl Into<String>) -> Result<Self, DomainError> {
        Self::RepositoryPath { path: path.into() }.validate()
    }

    /// Trust a repository by identity.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Empty`] for an empty identity.
    pub fn repository_identity(identity: impl Into<String>) -> Result<Self, DomainError> {
        Self::RepositoryIdentity {
            identity: identity.into(),
        }
        .validate()
    }

    /// Trust one revision.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Empty`] for an empty revision.
    pub fn repository_revision(revision: impl Into<String>) -> Result<Self, DomainError> {
        Self::RepositoryRevision {
            revision: revision.into(),
        }
        .validate()
    }

    /// Refuse a subject that could not name what it claims to.
    ///
    /// An empty value would match nothing at best and, compared carelessly,
    /// everything at worst; trust is the wrong place to find out which.
    ///
    /// # Errors
    ///
    /// As for the constructors.
    pub fn validate(self) -> Result<Self, DomainError> {
        let (field, value) = match &self {
            Self::RepositoryPath { path } => ("workspace_trust.subject.path", path),
            Self::RepositoryIdentity { identity } => ("workspace_trust.subject.identity", identity),
            Self::RepositoryRevision { revision } => ("workspace_trust.subject.revision", revision),
        };
        if value.trim().is_empty() {
            return Err(DomainError::Empty { field });
        }
        if let Self::RepositoryPath { path } = &self
            && !std::path::Path::new(path).is_absolute()
        {
            return Err(DomainError::Malformed {
                field,
                reason: "a trusted repository path must be absolute",
            });
        }
        Ok(self)
    }
}

/// The wire shape of [`WorkspaceTrustSubject`] before validation.
///
/// The shared prefix is spelling, and this mirror has to deserialize exactly what
/// the public type serializes.
#[allow(clippy::enum_variant_names)]
#[derive(Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
enum UncheckedTrustSubject {
    RepositoryPath { path: String },
    RepositoryIdentity { identity: String },
    RepositoryRevision { revision: String },
}

impl TryFrom<UncheckedTrustSubject> for WorkspaceTrustSubject {
    type Error = DomainError;

    fn try_from(raw: UncheckedTrustSubject) -> Result<Self, Self::Error> {
        match raw {
            UncheckedTrustSubject::RepositoryPath { path } => Self::RepositoryPath { path },
            UncheckedTrustSubject::RepositoryIdentity { identity } => {
                Self::RepositoryIdentity { identity }
            }
            UncheckedTrustSubject::RepositoryRevision { revision } => {
                Self::RepositoryRevision { revision }
            }
        }
        .validate()
    }
}

/// Explicit user or administrator trust in a repository.
///
/// Its own record rather than a field on [`Workspace`], because a workspace is a
/// per-session view of files while trust is granted to a repository and
/// outlives any view of it.
///
/// **Absence is untrusted.** The design governs that case: a repository with no
/// record here is not one awaiting a decision, it is one whose `ALLOW` is
/// ignored and whose `DENY` is honoured. Trusting a repository lets its
/// configuration take part in authorization within higher-level ceilings; it
/// grants no authority by itself.
///
/// A revoked record is kept with [`WorkspaceTrust::revoked_at`] set rather than
/// deleted, because who trusted what and when is the audit question this record
/// exists to answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkspaceTrust {
    /// Stable identity.
    pub id: WorkspaceTrustId,
    /// What is trusted.
    pub subject: WorkspaceTrustSubject,
    /// Who trusted it.
    ///
    /// **Provisional.** The field without typing it, trust is explicit user or
    /// administrator state. A principal is the domain's name for whoever
    /// authority is exercised on behalf, and an administrator acting as one is
    /// a `SYSTEM` principal, so this is the reading that invents nothing.
    pub granted_by: PrincipalId,
    /// When it was trusted.
    pub granted_at: Timestamp,
    /// When trust was withdrawn, if it has been.
    pub revoked_at: Option<Timestamp>,
}

impl WorkspaceTrust {
    /// Whether this record currently trusts its subject.
    ///
    /// A revocation dated in the future has not happened yet. Nothing mints
    /// one today; the comparison is written against the clock rather than
    /// against `is_none` so that a scheduled withdrawal cannot read as having
    /// already taken effect, or as never taking effect.
    #[must_use]
    pub fn is_in_force(&self, now: Timestamp) -> bool {
        self.revoked_at.is_none_or(|revoked_at| revoked_at > now)
    }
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
    fn a_trust_subject_that_names_nothing_is_refused() {
        assert!(WorkspaceTrustSubject::repository_path("").is_err());
        assert!(WorkspaceTrustSubject::repository_identity("   ").is_err());
        assert!(WorkspaceTrustSubject::repository_revision("").is_err());
    }

    #[test]
    fn a_relative_repository_path_cannot_be_trusted() {
        // A relative path names wherever the reader happens to be standing,
        // which is a different repository for every reader.
        assert!(matches!(
            WorkspaceTrustSubject::repository_path("src/project"),
            Err(DomainError::Malformed { .. })
        ));
        assert!(WorkspaceTrustSubject::repository_path("/home/user/project").is_ok());
    }

    #[test]
    fn a_trust_subject_is_validated_on_the_way_in_as_well() {
        // A stored row or a wire value that the constructors would refuse must
        // not become trust by skipping them.
        let relative = serde_json::json!({ "kind": "REPOSITORY_PATH", "path": "relative" });
        assert!(serde_json::from_value::<WorkspaceTrustSubject>(relative).is_err());
        let empty = serde_json::json!({ "kind": "REPOSITORY_REVISION", "revision": "" });
        assert!(serde_json::from_value::<WorkspaceTrustSubject>(empty).is_err());

        let good = WorkspaceTrustSubject::repository_revision("abc123").unwrap();
        let json = serde_json::to_value(&good).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "kind": "REPOSITORY_REVISION", "revision": "abc123" })
        );
        assert_eq!(
            serde_json::from_value::<WorkspaceTrustSubject>(json).unwrap(),
            good
        );
    }

    #[test]
    fn revoked_trust_stops_binding_at_its_revocation_and_not_before() {
        let at = |s: i128| Timestamp::from_unix_nanos(s * 1_000_000_000).unwrap();
        let mut trust = WorkspaceTrust {
            id: WorkspaceTrustId::generate(),
            subject: WorkspaceTrustSubject::repository_path("/repo").unwrap(),
            granted_by: PrincipalId::generate(),
            granted_at: at(0),
            revoked_at: None,
        };
        assert!(trust.is_in_force(at(100)));
        trust.revoked_at = Some(at(50));
        assert!(trust.is_in_force(at(49)));
        assert!(!trust.is_in_force(at(50)));
        assert!(!trust.is_in_force(at(100)));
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
