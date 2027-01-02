//! Workspaces and change sets.
//!
//! The design fixes the four workspace modes. A write-enabled isolated child
//! returns a [`WorkspaceChangeSet`]; changes are never silently written into the
//! parent workspace. Parallel children must not casually share one writable
//! workspace.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::artifact::ContentDigest;
use crate::error::DomainError;
use crate::ids::{
    AgentId, AgentResultId, ArtifactId, ChangeSetId, ChangeSetVerificationId, OperationId,
    PrincipalId, ProcessId, PublishJournalId, WorkspaceId, WorkspaceTrustId,
};
use crate::process::{Process, ProcessStatus};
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

/// Which mechanism provides a workspace. Closed.
///
/// A root is the host directory itself; a view is a copy or a Git worktree of
/// its parent, chosen by whether the root is a Git repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WorkspaceBackendKind {
    /// A root: the host directory itself.
    HostDirectory,
    /// A view copied from its parent, reflinked where the filesystem allows.
    Copy,
    /// A view registered as a Git worktree of its parent's repository.
    GitWorktree,
}

impl WorkspaceStatus {
    /// Whether the workspace can change state again.
    ///
    /// `DISCARDED`, `FAILED`, `LOST` and `CORRUPT` end a view. `PUBLISHED` is
    /// listed as a state a workspace may reach, and it is terminal too, though
    /// no view enters it: a change set carries publishing state, not its view.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Published | Self::Discarded | Self::Failed | Self::Lost | Self::Corrupt
        )
    }
}

/// A runtime view of files and related source-control state.
///
/// Two kinds. A **root** is the `LIVE_RW` view of one host directory: one
/// record per canonical directory, reused by every session on it, carrying the
/// directory as [`Workspace::host_path`]. A **view** is an isolated workspace
/// derived from a root or another view, which it names as
/// [`Workspace::parent_workspace_id`]; its directory is derived from the host's
/// state directory and its id, so it records none.
///
/// A workspace is not necessarily a Git worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Workspace {
    /// Stable identity.
    pub id: WorkspaceId,
    /// Which mechanism provides it.
    pub backend: WorkspaceBackendKind,
    /// A root's canonical host directory, unique among roots. Absent on a view.
    pub host_path: Option<String>,
    /// A view's base revision: a commit for a worktree, the base manifest's
    /// digest for a copy. Absent on a root.
    pub base_ref: Option<String>,
    /// The content manifest recorded when a view was created, against which
    /// its change sets' conflicts are judged. Absent on a root.
    pub base_manifest_artifact_id: Option<ArtifactId>,
    /// The workspace a view was derived from. Absent on a root.
    pub parent_workspace_id: Option<WorkspaceId>,
    /// How the view relates to the underlying files.
    pub mode: WorkspaceMode,
    /// The agent that owns a view, for isolated child workspaces.
    pub owner_agent_id: Option<AgentId>,
    /// Whether the view is usable.
    pub status: WorkspaceStatus,
    /// When it was created.
    pub created_at: Timestamp,
    /// When it reached a terminal status.
    pub ended_at: Option<Timestamp>,
}

impl Workspace {
    /// Whether this is a root rather than a view.
    #[must_use]
    pub const fn is_root(&self) -> bool {
        self.parent_workspace_id.is_none()
    }

    /// Refuse a record whose fields contradict its kind.
    ///
    /// A root is a `LIVE_RW` host directory with an absolute path and no
    /// parent or base; a view has a parent, a base manifest and no host path,
    /// and is never provided by the host directory itself.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] naming the first contradiction.
    pub fn validate(&self) -> Result<(), DomainError> {
        let fail = |reason| {
            Err(DomainError::Malformed {
                field: "workspace",
                reason,
            })
        };
        if self.is_root() {
            if self.backend != WorkspaceBackendKind::HostDirectory {
                return fail("a root is provided by its host directory");
            }
            if self.mode != WorkspaceMode::LiveRw {
                return fail("a root is LIVE_RW");
            }
            match &self.host_path {
                Some(path) if std::path::Path::new(path).is_absolute() => {}
                _ => return fail("a root names its absolute host directory"),
            }
            if self.base_ref.is_some() || self.base_manifest_artifact_id.is_some() {
                return fail("a root has no base");
            }
        } else {
            if self.backend == WorkspaceBackendKind::HostDirectory {
                return fail("a view is a copy or a worktree, not the host directory");
            }
            if self.mode == WorkspaceMode::LiveRw {
                return fail("a view is isolated, never LIVE_RW");
            }
            if self.host_path.is_some() {
                return fail("a view's directory is derived, never recorded");
            }
            if self.base_manifest_artifact_id.is_none() {
                return fail("a view records its base manifest");
            }
        }
        if self.status.is_terminal() != self.ended_at.is_some() {
            return fail("ended_at is set exactly when the status is terminal");
        }
        Ok(())
    }
}

/// Whether `name`, one path component, is Git's metadata directory.
///
/// Matched without regard to ASCII case, and with its 8.3 short form
/// (`GIT~1`), because a root on a filesystem that folds case resolves `.GIT`
/// to the real `.git`.
#[must_use]
pub fn is_git_name(name: &str) -> bool {
    name.eq_ignore_ascii_case(".git") || is_short_form(name, "git~")
}

/// Whether `name`, one path component, is the project configuration directory
/// that holds a root's policy files.
///
/// Matched as [`is_git_name`] matches `.git`. `.oath` is protected as `.git`
/// is: a view never carries it into a change set, because a policy file an
/// agent could publish would be repository text granting authority.
#[must_use]
pub fn is_oath_name(name: &str) -> bool {
    name.eq_ignore_ascii_case(".oath") || is_short_form(name, "oath~")
}

/// Whether `name` is a protected directory's name: [`is_git_name`] or
/// [`is_oath_name`].
#[must_use]
pub fn is_protected_name(name: &str) -> bool {
    is_git_name(name) || is_oath_name(name)
}

/// `stem` followed by one or more digits, ignoring ASCII case: an 8.3 short
/// name such as `GIT~1`.
fn is_short_form(name: &str, stem: &str) -> bool {
    name.len() > stem.len()
        && name.is_char_boundary(stem.len())
        && name[..stem.len()].eq_ignore_ascii_case(stem)
        && name[stem.len()..].bytes().all(|b| b.is_ascii_digit())
}

/// Check that `path` can name a file in a change set or a manifest.
///
/// Relative to the workspace root, written with `/`, with no empty, `.` or
/// `..` component, no NUL, and nothing under `.git` or `.oath` at any depth,
/// in any case: changes to Git metadata are never part of a change set, and
/// neither are a root's policy files ([`is_oath_name`]).
///
/// # Errors
///
/// Returns [`DomainError::Malformed`] for a path that is not one.
pub fn check_workspace_path(path: &str) -> Result<(), DomainError> {
    let fail = |reason| {
        Err(DomainError::Malformed {
            field: "workspace_path",
            reason,
        })
    };
    if path.is_empty() {
        return fail("empty");
    }
    if path.contains('\0') {
        return fail("contains NUL");
    }
    if path.starts_with('/') {
        return fail("absolute");
    }
    for component in path.split('/') {
        match component {
            "" | "." | ".." => return fail("an empty, `.` or `..` component"),
            name if is_git_name(name) => return fail("under .git"),
            name if is_oath_name(name) => return fail("under .oath"),
            _ => {}
        }
    }
    Ok(())
}

/// One regular file in a [`WorkspaceManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ManifestEntry {
    /// Its content hash.
    pub hash: ContentDigest,
    /// Whether it is executable.
    pub executable: bool,
}

/// Every regular file in a workspace: path, content hash and executable bit,
/// and the paths of entries that are neither regular files nor directories.
///
/// The other entries carry no content: a change set carries regular files
/// only, and they are listed so that one which adds, removes or replaces a
/// symbolic link is refused rather than silently missed.
///
/// A view's base manifest is stored as an artifact when the view is created,
/// and a workspace's revision is the digest of its current manifest. The map is
/// ordered, so the canonical form, and therefore the digest, does not depend on
/// the order files were found in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkspaceManifest {
    /// Files by workspace-relative path.
    pub files: BTreeMap<String, ManifestEntry>,
    /// Paths of entries that are neither regular files nor directories.
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub others: std::collections::BTreeSet<String>,
}

impl WorkspaceManifest {
    /// The canonical bytes: the manifest as compact JSON, keys in order.
    ///
    /// # Panics
    ///
    /// Never: the map and its entries serialize infallibly.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a manifest always serializes")
    }

    /// Refuse a manifest naming a path no change set could carry.
    ///
    /// # Errors
    ///
    /// As [`check_workspace_path`].
    pub fn validate(&self) -> Result<(), DomainError> {
        self.files
            .keys()
            .chain(&self.others)
            .try_for_each(|path| check_workspace_path(path))
    }
}

/// What happened to one file in a change set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FileChangeKind {
    /// The file did not exist before.
    Added,
    /// The file existed and its content or executable bit changed.
    Modified,
    /// The file existed and no longer does.
    Deleted,
}

/// One file's change, with the hashes that make conflict detection possible.
///
/// Multi-file publishing uses base and target hashes so partial writes can be
/// detected and safely completed, rolled back, or reported as conflicted. The
/// target content is stored as an artifact when the change set is created, so
/// the change set survives its view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct FileChange {
    /// Workspace-relative path, never under `.git`.
    pub path: String,
    /// What happened.
    pub kind: FileChangeKind,
    /// Content hash the change was made against. Absent for an addition.
    pub base_hash: Option<ContentDigest>,
    /// Content hash after the change. Absent for a deletion.
    pub target_hash: Option<ContentDigest>,
    /// The target's executable bit. Absent for a deletion.
    pub executable: Option<bool>,
    /// The target content. Absent for a deletion.
    pub content_artifact_id: Option<ArtifactId>,
}

impl FileChange {
    /// Refuse a change whose fields contradict its kind.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] for a bad path or an inconsistent
    /// change.
    pub fn validate(&self) -> Result<(), DomainError> {
        check_workspace_path(&self.path)?;
        let target = (
            self.target_hash.is_some(),
            self.executable.is_some(),
            self.content_artifact_id.is_some(),
        );
        let consistent = match self.kind {
            FileChangeKind::Added => self.base_hash.is_none() && target == (true, true, true),
            FileChangeKind::Modified => self.base_hash.is_some() && target == (true, true, true),
            FileChangeKind::Deleted => self.base_hash.is_some() && target == (false, false, false),
        };
        if consistent {
            Ok(())
        } else {
            Err(DomainError::Malformed {
                field: "file_change",
                reason: "an addition has no base, a deletion no target, and a target is a hash, a mode and content together",
            })
        }
    }
}

/// Lifecycle of a change set. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ChangeSetStatus {
    /// Produced but not yet examined.
    Created,
    /// A verifier child passed it, against the target revision its
    /// `reviewed_revision?` names; the only status that publishes.
    Reviewed,
    /// Being written to the target workspace.
    Publishing,
    /// Written.
    Published,
    /// The target moved under it. Nothing of it is applied.
    Conflicted,
    /// Declined.
    Rejected,
}

impl ChangeSetStatus {
    /// Whether the change set can change state again.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Published | Self::Conflicted | Self::Rejected)
    }
}

/// A reviewable set of mutations produced from an isolated workspace.
///
/// Immutable once created, except for its status and `reviewed_revision?`,
/// which each passing verdict sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkspaceChangeSet {
    /// Stable identity.
    pub id: ChangeSetId,
    /// Where the changes were made.
    pub source_workspace_id: WorkspaceId,
    /// Where they would be published.
    pub target_workspace_id: WorkspaceId,
    /// The revision the changes were made against: the source view's base.
    pub base_ref: String,
    /// The per-file changes, one per path.
    pub file_changes: Vec<FileChange>,
    /// The full diff, held as an artifact.
    pub diff_artifact_id: ArtifactId,
    /// Supporting test output, held as artifacts.
    pub test_artifact_ids: Vec<ArtifactId>,
    /// Lifecycle state.
    pub status: ChangeSetStatus,
    /// The target's revision its last passing verdict was verified against: a
    /// publish onto a target whose revision differs is refused until a verifier
    /// passes it again.
    pub reviewed_revision: Option<String>,
    /// The paths of its source view that Git ignores and does not track,
    /// left out of it. Empty for a view Git was not asked about.
    pub excluded_paths: Vec<String>,
    /// When the change set was produced.
    pub created_at: Timestamp,
}

impl WorkspaceChangeSet {
    /// Refuse a change set that names a path twice or holds a bad change,
    /// that would be published where it was made, that excludes a bad path or
    /// one it also changes, or whose reviewed revision contradicts its status.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`].
    pub fn validate(&self) -> Result<(), DomainError> {
        let mut seen = std::collections::BTreeSet::new();
        for change in &self.file_changes {
            change.validate()?;
            if !seen.insert(change.path.as_str()) {
                return Err(DomainError::Malformed {
                    field: "workspace_changeset.file_changes",
                    reason: "a path appears twice",
                });
            }
        }
        if self.source_workspace_id == self.target_workspace_id {
            return Err(DomainError::Malformed {
                field: "workspace_changeset",
                reason: "a change set is published somewhere other than where it was made",
            });
        }
        let mut excluded = std::collections::BTreeSet::new();
        for path in &self.excluded_paths {
            check_workspace_path(path)?;
            if seen.contains(path.as_str()) || !excluded.insert(path.as_str()) {
                return Err(DomainError::Malformed {
                    field: "workspace_changeset.excluded_paths",
                    reason: "an excluded path appears twice, or is also a change",
                });
            }
        }
        // A pass sets the revision and moves a change set to `REVIEWED`, and
        // nothing returns one to `CREATED`; a later status keeps whatever it
        // had.
        let consistent = match self.status {
            ChangeSetStatus::Created => self.reviewed_revision.is_none(),
            ChangeSetStatus::Reviewed => self.reviewed_revision.is_some(),
            _ => true,
        };
        if !consistent {
            return Err(DomainError::Malformed {
                field: "workspace_changeset.reviewed_revision",
                reason: "a REVIEWED change set names the revision it was verified against, and a CREATED one names none",
            });
        }
        Ok(())
    }
}

/// A verifier's verdict on a change set. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    /// The change set does what its requirement asks, on the target as it
    /// was verified. Moves it to `REVIEWED`.
    Pass,
    /// It does not. Changes no status, and a change set whose latest verdict
    /// is a fail is not published.
    Fail,
}

/// What one of a verifier's checks found. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckOutcome {
    /// It showed what was required.
    Passed,
    /// It showed otherwise.
    Failed,
    /// It could not be run or read.
    NotRun,
}

/// One check a verifier made: what it ran or read, and what that showed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct VerificationCheck {
    /// A command or a path.
    pub subject: String,
    /// What it found.
    pub outcome: CheckOutcome,
    /// What it showed, briefly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The `details` a verifier's result carries, in a schema the host sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct VerifierDetails {
    /// The verdict.
    pub verdict: Verdict,
    /// What was checked.
    pub checks: Vec<VerificationCheck>,
}

impl VerifierDetails {
    /// Whether the verdict rests on the checks it reports: a `PASS` on at least
    /// one check that `PASSED` and on none that `FAILED`. A `FAIL` needs no
    /// check, since it publishes nothing.
    ///
    /// A pass is what a person's standing answer lets publish without being
    /// asked, so one that names no check it passed, or a check it failed, must
    /// not review a change set: the person who would have read its checks is
    /// not there to.
    ///
    /// **Provisional**, as the rule: a check `NOT_RUN` beside one `PASSED`
    /// still allows a pass, since a verifier may meet a check it cannot run
    /// and judge from the rest; one `FAILED` does not, since a pass beside a
    /// failure is exactly what a person should read before it publishes.
    #[must_use]
    pub fn rests_on_its_checks(&self) -> bool {
        match self.verdict {
            Verdict::Fail => true,
            Verdict::Pass => {
                self.checks
                    .iter()
                    .any(|check| check.outcome == CheckOutcome::Passed)
                    && self
                        .checks
                        .iter()
                        .all(|check| check.outcome != CheckOutcome::Failed)
            }
        }
    }

    /// The evidence the host finds for this verdict's checks among `runs`,
    /// the processes run on the verifier's task, in the order they started.
    ///
    /// A `PASSED` check is evidenced by the latest of `runs` its subject
    /// names ([`crate::process::CommandLine::is_named_by`]) that is the
    /// verifier's own, in its view `view`, run by an operation and ended:
    /// when that one exited 0. A run by another agent or in another view,
    /// still running, or ended otherwise than by exiting 0 is not evidence,
    /// and neither is a check that `FAILED` or was `NOT_RUN`. A `FAIL` has
    /// none, since it publishes nothing. Only the subjects are the
    /// verifier's words; everything recorded is the host's.
    #[must_use]
    pub fn evidence(
        &self,
        verifier: AgentId,
        view: WorkspaceId,
        runs: &[Process],
    ) -> Vec<VerificationEvidence> {
        if self.verdict != Verdict::Pass {
            return Vec::new();
        }
        let own = own_runs(verifier, view, runs);
        let mut found = Vec::new();
        for (index, check) in self.checks.iter().enumerate() {
            if check.outcome != CheckOutcome::Passed {
                continue;
            }
            // The last of those it names, since `runs` is in the order they
            // started: a command run again after a failure decides.
            let Some((run, operation_id)) = latest_named(&own, &check.subject) else {
                continue;
            };
            if run.status != ProcessStatus::Exited || run.exit_code != Some(0) {
                continue;
            }
            let Ok(check) = u32::try_from(index) else {
                break;
            };
            found.push(VerificationEvidence {
                check,
                operation_id,
                process_id: run.id,
                exit_code: 0,
                stdout_artifact_id: run.stdout_artifact_id,
                stderr_artifact_id: run.stderr_artifact_id,
            });
        }
        found
    }
}

/// What the host found of one of a verifier's checks: a `PASSED` check whose
/// subject names a command the verifier ran in its view, which exited 0.
///
/// Computed by the host in the commit that records the verdict, from the
/// verifier's processes as they were then ([`VerifierDetails::evidence`]).
/// A person's standing answer publishes only a pass with some.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct VerificationEvidence {
    /// The check's position in the verifier's `checks[]`, from 0.
    pub check: u32,
    /// The operation that ran the command.
    pub operation_id: OperationId,
    /// The process it ran as.
    pub process_id: ProcessId,
    /// How it exited: 0 for every record while only an exit of 0 is
    /// evidence, kept so the record says what the host saw.
    pub exit_code: i32,
    /// What it wrote to stdout, when the run stored it as an artifact, as it
    /// stores output past the inline bound; output smaller than that is carried
    /// inline by the run's result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_artifact_id: Option<ArtifactId>,
    /// What it wrote to stderr, stored as its stdout is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_artifact_id: Option<ArtifactId>,
}

impl VerificationEvidence {
    /// The artifacts the evidence names, which a publish on it verifies.
    pub fn artifacts(&self) -> impl Iterator<Item = ArtifactId> + '_ {
        self.stdout_artifact_id
            .into_iter()
            .chain(self.stderr_artifact_id)
    }
}

/// One verifier's verdict on one change set.
///
/// Recorded when the verifier's task completes, with its result and
/// `changeset.verified`; a verifier that ends any other way gave no verdict
/// and has none recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ChangeSetVerification {
    /// Stable identity.
    pub id: ChangeSetVerificationId,
    /// What was verified.
    pub changeset_id: ChangeSetId,
    /// The verifier child; for a verdict a program gave, the agent that
    /// delegated its task, in whose name the host ran the program's checks.
    pub verifier_agent_id: AgentId,
    /// The program's task that gave it, where a program was the verifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_task_id: Option<crate::ids::ProgramTaskId>,
    /// Its result.
    pub result_id: AgentResultId,
    /// What it found.
    pub verdict: Verdict,
    /// The target's revision its view was made from.
    pub target_revision: String,
    /// What the host found of its checks: for each `PASSED` check whose
    /// subject names a command the verifier ran in its view that exited 0,
    /// that run. Empty for a `FAIL`, for a pass no check of which the host
    /// could bind, and for every verdict recorded before evidence was, which is
    /// never upgraded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<VerificationEvidence>,
    /// When it was recorded.
    pub created_at: Timestamp,
}

impl ChangeSetVerification {
    /// Whether a person's standing answer may publish on this verdict: a pass
    /// the host bound to at least one command its verifier ran.
    #[must_use]
    pub fn is_evidenced(&self) -> bool {
        self.verdict == Verdict::Pass && !self.evidence.is_empty()
    }

    /// What the host found of the latest run `subject` names among `runs`,
    /// the processes run on the verifier's task in the order they started,
    /// read as [`VerifierDetails::evidence`] reads a check's subject
    /// ([`latest_run`]): none; one that is an entry of this pass's evidence;
    /// or one that is not, with how it ended. For a publish question to say
    /// what the host found of a check and of a required one.
    #[must_use]
    pub fn found(&self, view: WorkspaceId, runs: &[Process], subject: &str) -> RunFound {
        let Some(run) = latest_run(self.verifier_agent_id, view, runs, subject) else {
            return RunFound::NotFound;
        };
        let entry = (self.verdict == Verdict::Pass)
            .then(|| {
                self.evidence
                    .iter()
                    .find(|entry| entry.process_id == run.id)
            })
            .flatten();
        match entry {
            Some(entry) => RunFound::Evidenced(entry.clone()),
            None => RunFound::Unevidenced {
                exit_code: run.exit_code,
            },
        }
    }

    /// What the host found of each of `required`, the checks a person's
    /// configuration requires of a pass in this change set's folder before
    /// a standing answer publishes it: for each, in order, what [`Self::found`]
    /// finds of it, which meets it only when its latest run is an entry of the
    /// evidence ([`RunFound::is_met`]).
    ///
    /// The latest run the check names decides, as a check's subject's does
    /// ([`VerifierDetails::evidence`]): of `runs`, the processes run on the
    /// verifier's task in the order they started, the verifier's own, in
    /// its view `view`, run by an operation and ended, the latest the check
    /// names ([`crate::process::CommandLine::is_named_by`], the same forms
    /// and the same line-break rule). The check is met only when that run
    /// is the process of an entry of this pass's evidence, so it was listed
    /// as a `PASSED` check and exited 0. A latest run that failed, or that
    /// the verifier never listed, leaves it lacking, whatever an earlier
    /// run of it showed, and so does a check it never ran. A `FAIL` has no
    /// evidence and meets none.
    #[must_use]
    pub fn required_found<'r>(
        &self,
        view: WorkspaceId,
        runs: &[Process],
        required: &'r [String],
    ) -> Vec<(&'r str, RunFound)> {
        required
            .iter()
            .map(|check| (check.as_str(), self.found(view, runs, check)))
            .collect()
    }

    /// The checks of `required` this pass's evidence has no latest run of:
    /// what it lacks before a standing answer may publish it, as
    /// [`Self::required_found`] finds them. Empty where nothing is required.
    #[must_use]
    pub fn lacking<'r>(
        &self,
        view: WorkspaceId,
        runs: &[Process],
        required: &'r [String],
    ) -> Vec<&'r str> {
        self.required_found(view, runs, required)
            .into_iter()
            .filter(|(_, found)| !found.is_met())
            .map(|(check, _)| check)
            .collect()
    }
}

/// What the host found of the latest run a check names
/// ([`ChangeSetVerification::found`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunFound {
    /// No run of the verifier's own in its view that the check names.
    NotFound,
    /// Its latest run, an entry of the pass's evidence: listed as a
    /// `PASSED` check, and exited 0.
    Evidenced(VerificationEvidence),
    /// Its latest run, no entry of the evidence: it exited otherwise than
    /// 0, ended without exiting, or exited 0 and was not listed as a
    /// `PASSED` check by a subject naming it.
    Unevidenced {
        /// How it exited, where it did.
        exit_code: Option<i32>,
    },
}

impl RunFound {
    /// Whether it meets a check required of the pass: its latest run is an
    /// entry of the evidence.
    #[must_use]
    pub const fn is_met(&self) -> bool {
        matches!(self, Self::Evidenced(_))
    }
}

/// The latest of `runs`, the processes run on a verifier's task in the
/// order they started, that `subject` names
/// ([`crate::process::CommandLine::is_named_by`]) and that is `verifier`'s
/// own, in its view `view`, run by an operation and ended: the run a
/// check's subject is read against ([`VerifierDetails::evidence`]), and a
/// required check. The latest run the subject names decides.
#[must_use]
pub fn latest_run<'p>(
    verifier: AgentId,
    view: WorkspaceId,
    runs: &'p [Process],
    subject: &str,
) -> Option<&'p Process> {
    latest_named(&own_runs(verifier, view, runs), subject).map(|(run, _)| run)
}

/// The last of `own`, in start order, that `subject` names.
fn latest_named<'p>(
    own: &[(&'p Process, OperationId)],
    subject: &str,
) -> Option<(&'p Process, OperationId)> {
    own.iter()
        .rev()
        .find(|(run, _)| run.command.is_named_by(subject))
        .copied()
}

/// Of `runs`, the processes run on a verifier's task in the order they
/// started, those that are `verifier`'s own, in its view `view`, run by an
/// operation and ended, each with its operation, in the same order: the
/// runs a check's subject, or a required check, is read against.
fn own_runs(
    verifier: AgentId,
    view: WorkspaceId,
    runs: &[Process],
) -> Vec<(&Process, OperationId)> {
    runs.iter()
        .filter(|run| {
            run.owner_agent_id == Some(verifier)
                && run.workspace_id == Some(view)
                && run.status.is_terminal()
        })
        .filter_map(|run| run.operation_id.map(|operation| (run, operation)))
        .collect()
}

/// The target's content before a publish overwrote one path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PublishBackup {
    /// Workspace-relative path.
    pub path: String,
    /// What was there. Absent for a file the change set adds.
    pub backup_artifact_id: Option<ArtifactId>,
    /// The permission bits of what was there, so that a rollback restores the
    /// file as it was and not only its content. Absent with
    /// `backup_artifact_id`.
    pub mode: Option<u32>,
}

/// Where a publish got. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PublishJournalStatus {
    /// Files may be changing.
    Open,
    /// Every file was written.
    Completed,
    /// Every written file was restored from its backup.
    RolledBack,
}

/// What publishing a change set needs in order to be completed or undone
/// after an interruption.
///
/// Base and desired hashes are the change set's own, and whether a file has
/// been written is read from the file itself, so the journal holds only what
/// cannot be recovered any other way: what was there before. It is written,
/// every backup stored, before the first file changes, and nothing is written
/// to it per file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PublishJournal {
    /// Stable identity.
    pub id: PublishJournalId,
    /// The change set being published.
    pub changeset_id: ChangeSetId,
    /// Where it is being published.
    pub target_workspace_id: WorkspaceId,
    /// The operation that authorized the publish.
    pub operation_id: OperationId,
    /// One per path the change set touches.
    pub backups: Vec<PublishBackup>,
    /// Where it got to.
    pub status: PublishJournalStatus,
    /// When it was opened.
    pub started_at: Timestamp,
    /// When it was closed.
    pub ended_at: Option<Timestamp>,
}

/// What a [`WorkspaceTrust`] is granted.
///
/// Closed: three scopings. Each carries the value it is spelled after, so a
/// revision trust names one revision and does not carry to a later one, which
/// is the point of offering it.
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
/// Its own record rather than a field on [`Workspace`], because trust is
/// granted to a repository by a person and outlives any view of it.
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
    /// **Provisional** in its type: trust is explicit user or administrator
    /// state, and a principal is the domain's name for whoever authority is
    /// exercised on behalf of. An administrator acting as one is a `SYSTEM`
    /// principal, so this is the reading that invents nothing.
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

/// A project instruction file in a trusted folder, as the host last read it.
///
/// One per folder and path. Accepted when it was read while no agent of this
/// host could have written it since the last accepted read, or when a person
/// accepted its digest; until then it is compiled as evidence, marked as
/// changed by an agent, and never followed. Nothing is recorded for an
/// untrusted folder, whose files are not compiled at all. Grants nothing
/// either way: it decides only whose words a fragment carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct InstructionFile {
    /// The folder, by its root workspace, so every session working in it reads
    /// the same record.
    pub workspace_id: WorkspaceId,
    /// The file, relative to the folder, as [`check_workspace_path`] allows
    /// it: never within `.git` or `.oath`.
    pub path: String,
    /// The digest of the content last read.
    pub digest: ContentDigest,
    /// Whether that content is accepted, and so followed.
    pub accepted: bool,
    /// The person who accepted it, when a person did; absent when the host
    /// accepted it on reading it, and while it is not accepted.
    pub accepted_by: Option<PrincipalId>,
    /// When it was accepted; present exactly when it is.
    pub accepted_at: Option<Timestamp>,
    /// When it was last read.
    pub read_at: Timestamp,
    /// The content as last read, kept as an artifact whenever a read finds
    /// it changed, so `oath instructions show` prints what a person accepts,
    /// never the file as it might be by then. Absent on a record written
    /// before this field existed, whose content was not kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_artifact_id: Option<crate::ids::ArtifactId>,
    /// The content last accepted, by a person or by the host on reading it,
    /// copied from [`Self::read_artifact_id`] by the acceptance: what a held
    /// back file's difference is shown against. Absent while nothing accepted
    /// was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_artifact_id: Option<crate::ids::ArtifactId>,
}

/// What of this host could have written a folder's instruction file since it
/// was last accepted, when a read finds it changed: the first found, in this
/// order. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InstructionWriter {
    /// A change set holding the path was published into the folder, a
    /// child's work or a person's publish of it.
    ChangeSet,
    /// A process ran with the folder mounted writable: an `exec`, a
    /// background process, a kernel, a local server or a skill. Coarse, and
    /// failing closed: the host cannot tell whether it wrote this file.
    Process,
    /// A root agent's file tool, `patch`, from the model or from code, wrote
    /// the file, in the folder or in one that holds it: its dispatch mark
    /// names the file as a target, resolved through the links in its folder
    /// before it wrote, since the path it names does not tell which file it
    /// wrote; or its mark names no target, as one written before marks named
    /// their targets does, or it is started and not yet marked, each failing
    /// closed.
    FileTool,
    /// A session of this host was deleted, and with it the record of what
    /// its agents did, so whether one wrote the file can no longer be told.
    /// Failing closed, as for a process: the tombstone names no folder.
    DeletedSession,
    /// A person's restore wrote the path since the file's last acceptance:
    /// its journal's paths name it. A restored file whose content is the one
    /// last accepted is followed whatever wrote it since, which the runtime's
    /// judgment decides; one whose content was never accepted is held back, as
    /// an agent's write is. Found by the store's judgment.
    Restore,
}

impl InstructionWriter {
    /// How a person is told what could have written the file.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::ChangeSet => "a change set holding it was published",
            Self::Process => "a process ran with the folder writable",
            Self::FileTool => "an agent's file tool wrote where it could reach it",
            Self::DeletedSession => {
                "a session was deleted, and what its agents wrote can no longer be told"
            }
            Self::Restore => "a person's restore of the folder wrote it",
        }
    }
}

impl InstructionFile {
    /// Refuse a record that does not hold together: a path the folder could
    /// not hold an instruction file at, an acceptance with no time or a time
    /// with none, or a person named for content not accepted.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), DomainError> {
        check_workspace_path(&self.path)?;
        if self.accepted != self.accepted_at.is_some() {
            return Err(DomainError::Malformed {
                field: "instruction_file.accepted_at",
                reason: "present exactly when the content is accepted",
            });
        }
        if self.accepted_by.is_some() && !self.accepted {
            return Err(DomainError::Malformed {
                field: "instruction_file.accepted_by",
                reason: "names a person only for content accepted",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn details(verdict: Verdict, outcomes: &[CheckOutcome]) -> VerifierDetails {
        VerifierDetails {
            verdict,
            checks: outcomes
                .iter()
                .map(|outcome| VerificationCheck {
                    subject: "cat notes.txt".to_owned(),
                    outcome: *outcome,
                    detail: None,
                })
                .collect(),
        }
    }

    // A pass reviews a change set only on a check it passed and none it failed,
    // since a standing answer publishes it unread; a fail needs no check, since
    // it publishes nothing.
    #[test]
    fn a_pass_rests_on_a_passed_check_and_no_failed_one() {
        use CheckOutcome::{Failed, NotRun, Passed};
        for (outcomes, holds) in [
            (&[][..], false),
            (&[NotRun][..], false),
            (&[Passed][..], true),
            (&[Passed, NotRun][..], true),
            (&[Passed, Failed][..], false),
            (&[Failed][..], false),
        ] {
            assert_eq!(
                details(Verdict::Pass, outcomes).rests_on_its_checks(),
                holds,
                "PASS over {outcomes:?}"
            );
            assert!(
                details(Verdict::Fail, outcomes).rests_on_its_checks(),
                "FAIL over {outcomes:?}"
            );
        }
    }

    /// One of a verifier's ended runs, for [`VerifierDetails::evidence`].
    fn run(
        verifier: AgentId,
        view: WorkspaceId,
        argv: &[&str],
        status: crate::process::ProcessStatus,
        exit_code: Option<i32>,
    ) -> Process {
        Process {
            id: ProcessId::generate(),
            owner_agent_id: Some(verifier),
            task_id: Some(crate::ids::TaskId::generate()),
            workspace_id: Some(view),
            plugin_instance_id: None,
            sandbox_id: crate::ids::SandboxId::generate(),
            operation_id: Some(OperationId::generate()),
            command: crate::process::CommandLine {
                program: argv[0].to_owned(),
                args: argv[1..].iter().map(|a| (*a).to_owned()).collect(),
            },
            lifecycle_class: crate::process::ProcessLifecycleClass::Attached,
            supervisor_backend: None,
            supervisor_identity: None,
            status,
            started_at: Timestamp::UNIX_EPOCH,
            ended_at: Some(Timestamp::UNIX_EPOCH),
            stdout_artifact_id: Some(ArtifactId::generate()),
            stderr_artifact_id: None,
            exit_code,
            limit_reached: None,
            by_person: false,
            applied_syscall_filter: None,
        }
    }

    fn checked(verdict: Verdict, checks: &[(&str, CheckOutcome)]) -> VerifierDetails {
        VerifierDetails {
            verdict,
            checks: checks
                .iter()
                .map(|(subject, outcome)| VerificationCheck {
                    subject: (*subject).to_owned(),
                    outcome: *outcome,
                    detail: None,
                })
                .collect(),
        }
    }

    // A passed check is evidenced by the verifier's own run of the command it
    // names, in its view, ended with exit 0; the record is the host's: the
    // run's operation, process, exit and output.
    #[test]
    fn a_passed_check_is_evidenced_by_the_verifiers_own_run_that_exited_zero() {
        use crate::process::ProcessStatus::Exited;
        let (verifier, view) = (AgentId::generate(), WorkspaceId::generate());
        let ran = run(
            verifier,
            view,
            &["/bin/sh", "-c", "cargo test"],
            Exited,
            Some(0),
        );
        let details = checked(
            Verdict::Pass,
            &[
                ("README.md", CheckOutcome::Passed),
                ("cargo test", CheckOutcome::Passed),
                ("cargo clippy", CheckOutcome::NotRun),
            ],
        );
        let evidence = details.evidence(verifier, view, std::slice::from_ref(&ran));
        assert_eq!(
            evidence,
            [VerificationEvidence {
                check: 1,
                operation_id: ran.operation_id.unwrap(),
                process_id: ran.id,
                exit_code: 0,
                stdout_artifact_id: ran.stdout_artifact_id,
                stderr_artifact_id: None,
            }]
        );
        assert_eq!(
            evidence[0].artifacts().collect::<Vec<_>>(),
            [ran.stdout_artifact_id.unwrap()]
        );
        // A fail has none: it publishes nothing.
        let failed = checked(Verdict::Fail, &[("cargo test", CheckOutcome::Passed)]);
        assert!(failed.evidence(verifier, view, &[ran]).is_empty());
    }

    // A run by another agent or in another view, one not run by an operation,
    // one still running, one that failed or exited otherwise, evidences
    // nothing; nor does a check that failed or was not run; and of a command
    // run twice, the later run decides.
    #[test]
    fn nothing_but_the_verifiers_own_last_clean_run_is_evidence() {
        use crate::process::ProcessStatus::{Cancelled, Exited, Failed, Running};
        let (verifier, view) = (AgentId::generate(), WorkspaceId::generate());
        let passed = checked(Verdict::Pass, &[("make check", CheckOutcome::Passed)]);
        let argv = ["make", "check"];
        let mut not_an_operation = run(verifier, view, &argv, Exited, Some(0));
        not_an_operation.operation_id = None;
        for runs in [
            vec![run(AgentId::generate(), view, &argv, Exited, Some(0))],
            vec![run(
                verifier,
                WorkspaceId::generate(),
                &argv,
                Exited,
                Some(0),
            )],
            vec![not_an_operation],
            vec![run(verifier, view, &argv, Running, None)],
            vec![run(verifier, view, &argv, Exited, Some(2))],
            vec![run(verifier, view, &argv, Failed, None)],
            vec![run(verifier, view, &argv, Cancelled, None)],
            vec![run(verifier, view, &["make", "test"], Exited, Some(0))],
            vec![
                run(verifier, view, &argv, Exited, Some(0)),
                run(verifier, view, &argv, Exited, Some(1)),
            ],
        ] {
            assert!(
                passed.evidence(verifier, view, &runs).is_empty(),
                "{runs:?}"
            );
        }
        let again = [
            run(verifier, view, &argv, Exited, Some(1)),
            run(verifier, view, &argv, Exited, Some(0)),
        ];
        let evidence = passed.evidence(verifier, view, &again);
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].process_id, again[1].id);
        for outcome in [CheckOutcome::Failed, CheckOutcome::NotRun] {
            let unclaimed = checked(Verdict::Pass, &[("make check", outcome)]);
            assert!(unclaimed.evidence(verifier, view, &again).is_empty());
        }
    }

    // A standing answer publishes a pass with evidence, and nothing else: not a
    // fail, and not a pass without any.
    #[test]
    fn only_a_pass_with_evidence_is_evidenced() {
        let mut verdict = ChangeSetVerification {
            id: ChangeSetVerificationId::generate(),
            changeset_id: ChangeSetId::generate(),
            verifier_agent_id: AgentId::generate(),
            program_task_id: None,
            result_id: AgentResultId::generate(),
            verdict: Verdict::Pass,
            target_revision: "blake3:00".to_owned(),
            evidence: Vec::new(),
            created_at: Timestamp::UNIX_EPOCH,
        };
        assert!(!verdict.is_evidenced());
        verdict.evidence.push(VerificationEvidence {
            check: 0,
            operation_id: OperationId::generate(),
            process_id: ProcessId::generate(),
            exit_code: 0,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
        });
        assert!(verdict.is_evidenced());
        verdict.verdict = Verdict::Fail;
        assert!(!verdict.is_evidenced());
        // A verdict recorded before evidence was reads with none, and is never
        // upgraded.
        let legacy = serde_json::json!({
            "id": verdict.id, "changeset_id": verdict.changeset_id,
            "verifier_agent_id": verdict.verifier_agent_id, "result_id": verdict.result_id,
            "verdict": "PASS", "target_revision": "blake3:00",
            "created_at": verdict.created_at,
        });
        let read: ChangeSetVerification = serde_json::from_value(legacy).unwrap();
        assert!(read.evidence.is_empty() && !read.is_evidenced());
    }

    /// `details`' verdict over `runs`, its evidence the host's.
    fn recorded(
        details: &VerifierDetails,
        verifier: AgentId,
        view: WorkspaceId,
        runs: &[Process],
    ) -> ChangeSetVerification {
        ChangeSetVerification {
            id: ChangeSetVerificationId::generate(),
            changeset_id: ChangeSetId::generate(),
            verifier_agent_id: verifier,
            program_task_id: None,
            result_id: AgentResultId::generate(),
            verdict: details.verdict,
            target_revision: "blake3:00".to_owned(),
            evidence: details.evidence(verifier, view, runs),
            created_at: Timestamp::UNIX_EPOCH,
        }
    }

    // A required check is met only when the latest of the verifier's own runs
    // it names, in any of `is_named_by`'s forms, is an entry of the pass's
    // evidence: the latest run the check names decides, as a check's subject's
    // does. One whose latest run exited non-zero, one the verifier ran and
    // never listed, one never run, and any of a fail's, are not met; nor one
    // whose clean listed run a later run it names, in another form and never
    // listed, followed, clean or failing; a failing run first and the listed
    // clean run last is.
    #[test]
    fn a_required_check_is_evidenced_only_by_a_listed_clean_latest_run_it_names() {
        use crate::process::ProcessStatus::Exited;
        let (verifier, view) = (AgentId::generate(), WorkspaceId::generate());
        let required = [
            "cargo test --workspace".to_owned(),
            "cargo clippy".to_owned(),
            "cargo fmt --check".to_owned(),
            "make docs".to_owned(),
        ];
        let runs = [
            // Run through a shell, listed by its program and arguments.
            run(
                verifier,
                view,
                &["/bin/sh", "-c", "cargo test --workspace"],
                Exited,
                Some(0),
            ),
            // Ran clean, and never listed.
            run(verifier, view, &["cargo", "clippy"], Exited, Some(0)),
            // Listed, its latest run failing after a clean one.
            run(
                verifier,
                view,
                &["cargo", "fmt", "--check"],
                Exited,
                Some(0),
            ),
            run(
                verifier,
                view,
                &["cargo", "fmt", "--check"],
                Exited,
                Some(1),
            ),
            // Another agent's, and another view's, decide nothing.
            run(
                AgentId::generate(),
                view,
                &["cargo", "test", "--workspace"],
                Exited,
                Some(1),
            ),
            run(
                verifier,
                WorkspaceId::generate(),
                &["cargo", "test", "--workspace"],
                Exited,
                Some(1),
            ),
        ];
        let details = checked(
            Verdict::Pass,
            &[
                ("cargo test --workspace", CheckOutcome::Passed),
                ("cargo fmt --check", CheckOutcome::Passed),
                ("make docs", CheckOutcome::NotRun),
            ],
        );
        let verdict = recorded(&details, verifier, view, &runs);
        assert!(verdict.is_evidenced(), "{:?}", verdict.evidence);
        let found = verdict.required_found(view, &runs, &required);
        assert_eq!(found[0].0, "cargo test --workspace");
        assert!(
            matches!(&found[0].1, RunFound::Evidenced(e) if e.process_id == runs[0].id),
            "its listed clean run: {:?}",
            found[0].1
        );
        // What was found of the rest: a clean run never listed, a latest run
        // that failed, and none.
        assert_eq!(found[1].1, RunFound::Unevidenced { exit_code: Some(0) });
        assert_eq!(found[2].1, RunFound::Unevidenced { exit_code: Some(1) });
        assert_eq!(found[3].1, RunFound::NotFound);
        assert_eq!(
            verdict.lacking(view, &runs, &required),
            ["cargo clippy", "cargo fmt --check", "make docs"],
            "never listed, its latest run failing, never run"
        );
        // A run the store no longer holds is none of its runs.
        assert_eq!(
            verdict.lacking(view, &[], &required[..1]),
            ["cargo test --workspace"]
        );
        // Nothing required, nothing lacking.
        assert!(verdict.lacking(view, &runs, &[]).is_empty());
        // A fail lacks every check, whatever it ran.
        let failed = checked(
            Verdict::Fail,
            &[("cargo test --workspace", CheckOutcome::Passed)],
        );
        let verdict = recorded(&failed, verifier, view, &runs);
        assert_eq!(
            verdict.lacking(view, &runs, &required[..1]),
            ["cargo test --workspace"]
        );

        // The latest run the required check names decides, in whatever form
        // the verifier listed an earlier one.
        let required = ["cargo test".to_owned()];
        let listed = checked(
            Verdict::Pass,
            &[("/usr/bin/cargo test", CheckOutcome::Passed)],
        );
        let clean_listed = || run(verifier, view, &["/usr/bin/cargo", "test"], Exited, Some(0));
        for (later, why) in [
            (Some(101), "a later unlisted run that failed"),
            (Some(0), "a later unlisted run, clean"),
        ] {
            let runs = [
                clean_listed(),
                run(verifier, view, &["cargo", "test"], Exited, later),
            ];
            let verdict = recorded(&listed, verifier, view, &runs);
            assert_eq!(
                verdict
                    .evidence
                    .iter()
                    .map(|e| e.process_id)
                    .collect::<Vec<_>>(),
                [runs[0].id],
                "{why}: the listed run is evidence"
            );
            assert_eq!(
                verdict.lacking(view, &runs, &required),
                ["cargo test"],
                "{why}"
            );
        }
        // A failing run first, the listed clean run last: met by it.
        let runs = [
            run(verifier, view, &["cargo", "test"], Exited, Some(101)),
            clean_listed(),
        ];
        let verdict = recorded(&listed, verifier, view, &runs);
        let found = verdict.required_found(view, &runs, &required);
        assert!(
            matches!(&found[0].1, RunFound::Evidenced(e) if e.process_id == runs[1].id),
            "the latest run, listed and clean: {:?}",
            found[0].1
        );
        assert!(verdict.lacking(view, &runs, &required).is_empty());
    }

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

    fn hash(byte: u8) -> ContentDigest {
        ContentDigest::new(crate::artifact::DigestAlgorithm::Blake3, vec![byte; 32]).unwrap()
    }

    fn modified(path: &str) -> FileChange {
        FileChange {
            path: path.into(),
            kind: FileChangeKind::Modified,
            base_hash: Some(hash(1)),
            target_hash: Some(hash(2)),
            executable: Some(false),
            content_artifact_id: Some(ArtifactId::generate()),
        }
    }

    #[test]
    fn a_change_set_never_carries_git_metadata_at_any_depth() {
        // Source write authority does not imply `.git` mutation, so a change
        // set that could carry one would be a way round it.
        for path in [".git/hooks/pre-commit", "vendor/lib/.git/config", ".git"] {
            assert!(modified(path).validate().is_err(), "{path}");
        }
        assert!(modified("src/.gitignore").validate().is_ok());
        assert!(modified("src/git/main.rs").validate().is_ok());
    }

    #[test]
    fn a_change_set_path_cannot_leave_its_workspace() {
        for path in [
            "/etc/passwd",
            "../outside",
            "a/../../b",
            "a//b",
            "./a",
            "",
            "a\0b",
        ] {
            assert!(check_workspace_path(path).is_err(), "{path:?}");
        }
        assert!(check_workspace_path("a/b/c.rs").is_ok());
    }

    #[test]
    fn git_and_oath_are_protected_in_any_case_and_in_their_short_forms() {
        // On a root that folds case, `.GIT` is the real `.git`, and `GIT~1` is
        // its 8.3 name; `.oath` holds the root's policy files and is protected
        // alike.
        for path in [
            ".git/config",
            ".GIT/hooks/post-checkout",
            "a/.Git/config",
            "git~1/config",
            "GIT~12/HEAD",
            ".oath/policies/allow.toml",
            "nested/.OATH/policies/x.toml",
            "OATH~1/policies/x.toml",
        ] {
            assert!(check_workspace_path(path).is_err(), "{path:?}");
        }
        for path in [
            "git/main.rs",
            "a/.gitignore",
            "git~/x",
            "git~1a/x",
            "oath/x",
            ".oathrc",
        ] {
            assert!(check_workspace_path(path).is_ok(), "{path:?}");
        }
        assert!(is_git_name(".GiT") && !is_git_name(".gitx"));
        assert!(is_oath_name("Oath~3") && !is_oath_name("oath~"));
    }

    #[test]
    fn a_file_change_carries_exactly_what_its_kind_needs() {
        // An addition has no base, a deletion has no target, and a target is a
        // hash, a mode and stored content together: a publish that found one
        // without the others could not write the file or recognise it written.
        assert!(modified("a").validate().is_ok());
        let mut added = modified("a");
        added.kind = FileChangeKind::Added;
        assert!(added.validate().is_err());
        added.base_hash = None;
        assert!(added.validate().is_ok());
        let mut deleted = modified("a");
        deleted.kind = FileChangeKind::Deleted;
        assert!(deleted.validate().is_err());
        deleted.target_hash = None;
        deleted.executable = None;
        deleted.content_artifact_id = None;
        assert!(deleted.validate().is_ok());
        let mut no_content = modified("a");
        no_content.content_artifact_id = None;
        assert!(no_content.validate().is_err());
    }

    #[test]
    fn a_change_set_names_each_path_once_and_publishes_elsewhere() {
        let workspace = WorkspaceId::generate();
        let mut changeset = WorkspaceChangeSet {
            id: ChangeSetId::generate(),
            source_workspace_id: WorkspaceId::generate(),
            target_workspace_id: workspace,
            base_ref: "blake3:00".into(),
            file_changes: vec![modified("a"), modified("b")],
            diff_artifact_id: ArtifactId::generate(),
            test_artifact_ids: Vec::new(),
            status: ChangeSetStatus::Created,
            reviewed_revision: None,
            excluded_paths: Vec::new(),
            created_at: Timestamp::from_unix_nanos(0).unwrap(),
        };
        assert!(changeset.validate().is_ok());
        changeset.file_changes.push(modified("a"));
        assert!(changeset.validate().is_err());
        changeset.file_changes.pop();
        changeset.source_workspace_id = workspace;
        assert!(changeset.validate().is_err());
    }

    fn changeset() -> WorkspaceChangeSet {
        WorkspaceChangeSet {
            id: ChangeSetId::generate(),
            source_workspace_id: WorkspaceId::generate(),
            target_workspace_id: WorkspaceId::generate(),
            base_ref: "blake3:00".into(),
            file_changes: vec![modified("src/lib.rs")],
            diff_artifact_id: ArtifactId::generate(),
            test_artifact_ids: Vec::new(),
            status: ChangeSetStatus::Created,
            reviewed_revision: None,
            excluded_paths: Vec::new(),
            created_at: Timestamp::from_unix_nanos(0).unwrap(),
        }
    }

    #[test]
    fn a_reviewed_change_set_names_the_revision_it_was_verified_against() {
        // A pass is pinned to the target's revision, so a REVIEWED change set
        // without one could publish onto a target nobody tested, and a CREATED
        // one with one claims a pass it never had.
        let mut reviewed = changeset();
        reviewed.status = ChangeSetStatus::Reviewed;
        assert!(reviewed.validate().is_err());
        reviewed.reviewed_revision = Some("blake3:01".into());
        assert!(reviewed.validate().is_ok());
        let mut created = changeset();
        created.reviewed_revision = Some("blake3:01".into());
        assert!(created.validate().is_err());
        // A published or rejected change set keeps whatever it had.
        reviewed.status = ChangeSetStatus::Published;
        assert!(reviewed.validate().is_ok());
    }

    #[test]
    fn an_excluded_path_is_a_workspace_path_listed_once_and_never_a_change() {
        // What Git ignores is left out of the change set, so a path both
        // excluded and changed would be published while the person was told it
        // was not.
        let mut changeset = changeset();
        changeset.excluded_paths = vec!["target/debug/app".into()];
        assert!(changeset.validate().is_ok());
        changeset.excluded_paths.push("target/debug/app".into());
        assert!(changeset.validate().is_err());
        changeset.excluded_paths = vec!["src/lib.rs".into()];
        assert!(changeset.validate().is_err());
        changeset.excluded_paths = vec!["../outside".into()];
        assert!(changeset.validate().is_err());
    }

    fn root() -> Workspace {
        Workspace {
            id: WorkspaceId::generate(),
            backend: WorkspaceBackendKind::HostDirectory,
            host_path: Some("/home/user/project".into()),
            base_ref: None,
            base_manifest_artifact_id: None,
            parent_workspace_id: None,
            mode: WorkspaceMode::LiveRw,
            owner_agent_id: None,
            status: WorkspaceStatus::Ready,
            created_at: Timestamp::from_unix_nanos(0).unwrap(),
            ended_at: None,
        }
    }

    #[test]
    fn a_root_is_a_live_host_directory_and_a_view_is_isolated() {
        // A rule about a directory binds every session on it only if the
        // directory has exactly one kind of record.
        assert!(root().validate().is_ok());
        let mut relative = root();
        relative.host_path = Some("project".into());
        assert!(relative.validate().is_err());
        let mut copy_root = root();
        copy_root.backend = WorkspaceBackendKind::Copy;
        assert!(copy_root.validate().is_err());

        let view = Workspace {
            backend: WorkspaceBackendKind::Copy,
            host_path: None,
            base_ref: Some("blake3:00".into()),
            base_manifest_artifact_id: Some(ArtifactId::generate()),
            parent_workspace_id: Some(root().id),
            mode: WorkspaceMode::OverlayRw,
            ..root()
        };
        assert!(view.validate().is_ok());
        let mut live_view = view.clone();
        live_view.mode = WorkspaceMode::LiveRw;
        assert!(live_view.validate().is_err());
        let mut located = view.clone();
        located.host_path = Some("/tmp/view".into());
        assert!(located.validate().is_err());
        let mut ended = view;
        ended.status = WorkspaceStatus::Discarded;
        assert!(
            ended.validate().is_err(),
            "a terminal status needs ended_at"
        );
        ended.ended_at = Some(Timestamp::from_unix_nanos(1).unwrap());
        assert!(ended.validate().is_ok());
    }

    #[test]
    fn a_manifest_digest_does_not_depend_on_discovery_order() {
        let entry = |b| ManifestEntry {
            hash: hash(b),
            executable: false,
        };
        let mut first = WorkspaceManifest::default();
        first.files.insert("b".into(), entry(2));
        first.files.insert("a".into(), entry(1));
        let mut second = WorkspaceManifest::default();
        second.files.insert("a".into(), entry(1));
        second.files.insert("b".into(), entry(2));
        assert_eq!(first.canonical_bytes(), second.canonical_bytes());
        assert!(first.validate().is_ok());
        first.files.insert(".git/config".into(), entry(3));
        assert!(first.validate().is_err());
    }

    // An instruction file's acceptance has a time exactly when it holds, names
    // a person only when one accepted it, and its path is never within `.git`
    // or `.oath`.
    #[test]
    fn an_instruction_files_acceptance_is_timed_and_names_only_a_person() {
        let digest =
            ContentDigest::new(crate::artifact::DigestAlgorithm::Blake3, vec![7; 32]).unwrap();
        let read = InstructionFile {
            workspace_id: WorkspaceId::generate(),
            path: "AGENTS.md".into(),
            digest,
            accepted: true,
            accepted_by: None,
            accepted_at: Some(Timestamp::UNIX_EPOCH),
            read_at: Timestamp::UNIX_EPOCH,
            read_artifact_id: None,
            accepted_artifact_id: None,
        };
        assert!(read.validate().is_ok(), "accepted by the host on reading");
        let by_person = InstructionFile {
            accepted_by: Some(crate::principal::LOCAL_USER),
            ..read.clone()
        };
        assert!(by_person.validate().is_ok());
        let changed = InstructionFile {
            accepted: false,
            accepted_at: None,
            ..read.clone()
        };
        assert!(
            changed.validate().is_ok(),
            "changed by an agent, not accepted"
        );
        for refused in [
            InstructionFile {
                accepted_at: None,
                ..read.clone()
            },
            InstructionFile {
                accepted: false,
                ..read.clone()
            },
            InstructionFile {
                accepted_by: Some(crate::principal::LOCAL_USER),
                ..changed.clone()
            },
            InstructionFile {
                path: ".git/AGENTS.md".into(),
                ..read.clone()
            },
            InstructionFile {
                path: "docs/../AGENTS.md".into(),
                ..read.clone()
            },
            InstructionFile {
                path: "/etc/AGENTS.md".into(),
                ..read.clone()
            },
        ] {
            assert!(refused.validate().is_err(), "{refused:?}");
        }
    }
}
