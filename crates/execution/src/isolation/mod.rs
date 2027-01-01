//! Workspace isolation: roots, views, change sets, publishing and recovery.
//!
//! # Roots and views
//!
//! A **root** is the `LIVE_RW` view of one host directory, one record per
//! canonical directory, reused by every session on it
//! ([`WorkspaceService::open_root`]). A **view** is an isolated copy of a root
//! or of another view ([`WorkspaceService::create_view`]) as it is, what its
//! person has not committed with it. Of a Git repository with a commit, where
//! host Git is installed, it is registered as a worktree, so that the ignore
//! rules answer for it, and holds nothing Git ignores and does not track, none
//! of which is walked: a folder's build output is often larger than all it is
//! built from. A view is made, its content manifest stored, and only then
//! recorded, so a record never names a directory that does not exist. A copy is
//! made in a staging directory; a worktree is made at its final path, where Git
//! registers it, and recovery removes the registration of one no record owns.
//!
//! A `SNAPSHOT_RO` view is read-only on disk: its files and directories lose
//! their write bits once it is materialized, and it is never finalized.
//!
//! # Change sets
//!
//! [`WorkspaceService::finalize`] compares a writable view with the manifest it
//! started from and records the difference, every file's new content stored
//! as an artifact, so a change set is immutable and outlives its view. Only
//! regular files are carried: a change touching a link or anything else that is
//! not a regular file is refused, because what a published link would point at
//! is a question protected paths have not answered.
//!
//! # Publishing is all-or-nothing
//!
//! [`WorkspaceService::publish`] needs an [`Authorization`] for
//! `workspace.publish`, bound to an operation, and the `operation.authorized`
//! that journaled it, and then:
//!
//! 1. judges every path against the target as it is now: a path still at its
//!    base is safe, one already at its desired content is applied, and anything
//!    else is a conflict. A conflict now publishes nothing and records
//!    `changeset.conflicted`;
//! 2. stores what is there, content and permissions, and writes the journal
//!    with those backups before any file changes (`changeset.publish.started`);
//! 3. removes what the change set deletes, then writes each file through a
//!    temporary file and a rename, so a file is always either old or new;
//! 4. records `changeset.published`.
//!
//! Every event of one publish carries the same correlation, made from its
//! journal's identity, and names the target as its workspace, so a publish is
//! found from its target.
//!
//! Deletions come first so that a change set may turn a directory into a file
//! or a file into a directory: a directory the change set's own deletions
//! empty is where a file may go, and a file it deletes is where a directory
//! may. A written file keeps the permissions its target had, and changes only
//! its executable bit, and only when the change set changed it.
//!
//! A write that fails part way is undone at once: what was written is restored
//! from the backups and the change set is recorded `CONFLICTED`. A crash
//! between 2 and 4 is reconciled by [`WorkspaceService::recover`]: completed if
//! every file not yet written still matches its base, and otherwise undone
//! the same way. Whether a file was written is read from the file, so nothing
//! is recorded per file. Only a journal that can be neither completed nor
//! undone stops a recovery.
//!
//! A path in the target is followed only through real directories. A link or
//! a file standing where the change set needs a directory makes that path a
//! conflict, so a publish never writes through a link the target gained after
//! the view was made and before it was judged. Every read and write of a
//! publish goes through directory handles, each directory on the way opened
//! without following a link, so a link swapped in after the judgement is
//! refused rather than followed; and each target is looked at again
//! immediately before its rename or removal, so a path changed since the
//! judgement is not overwritten and the publish is undone as a conflict.
//! Publishes into one target take its lock, from the verification check to
//! the last write, so two never interleave. A change set is made reading each
//! of its view's files from one handle, and what it holds in memory while it
//! is made is bounded ([`MAX_CHANGESET_BYTES`])
//! (carried forward).

mod copy;
pub mod diff;
pub mod git;
pub(crate) mod handles;
pub use handles::Bounded;
pub mod manifest;
pub mod program;
pub mod restore;
pub mod walk;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::artifact::{ArtifactKind, ContentDigest};
use oath_core::capability::Capability;
use oath_core::event::{
    ChangeSetConflicted, ChangeSetCreated, ChangeSetPublishStarted, ChangeSetPublished,
    ChangeSetRejected, DomainEvent, NewEvent, NewEventBuilder, StreamRef, WorkspaceCreated,
    WorkspaceEnded,
};
use oath_core::ids::{
    AgentId, ArtifactId, ChangeSetId, CorrelationId, EventId, PrincipalId, PublishJournalId,
    SessionId, TaskId, WorkspaceId,
};
use oath_core::sensitivity::RetentionClass;
use oath_core::time::Clock;
use oath_core::workspace::{
    ChangeSetStatus, FileChange, FileChangeKind, PublishBackup, PublishJournal,
    PublishJournalStatus, Workspace, WorkspaceBackendKind, WorkspaceChangeSet, WorkspaceManifest,
    WorkspaceMode, WorkspaceStatus,
};
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::{changeset as changeset_repo, operation, workspace as workspace_repo};
use oath_store::{Database, DeferredCause, EventWriter, StateMutation, StoreError};

use crate::broker::CapabilityBroker;
use crate::capability::{Authorization, CapabilityContext};
use crate::error::{CapabilityError, CapabilityResult};
use git::Git;
use handles::Reached;
use manifest::FileState;

/// Who a workspace act is done for, recorded on its event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attribution {
    /// Whose authority.
    pub principal_id: PrincipalId,
    /// The session, when there is one.
    pub session_id: Option<SessionId>,
    /// The task, when there is one.
    pub task_id: Option<TaskId>,
    /// The agent, when there is one.
    pub agent_id: Option<AgentId>,
}

/// Why a workspace act did not happen.
#[derive(Debug, thiserror::Error)]
pub enum WorkspaceError {
    /// No such workspace or change set.
    #[error("no {what} {id}")]
    NotFound {
        /// What was looked for.
        what: &'static str,
        /// Its identity.
        id: String,
    },
    /// The act is not one the record allows: a root discarded, a read-only
    /// view finalized, a change set published twice.
    #[error("refused: {reason}")]
    Refused {
        /// Why, naming no host path.
        reason: String,
    },
    /// The view's changes include something a change set cannot carry.
    #[error("the change set cannot be made: {reason}")]
    Unpublishable {
        /// Why.
        reason: String,
    },
    /// The authorization does not cover publishing.
    #[error(transparent)]
    Capability(#[from] CapabilityError),
    /// The store refused or failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The filesystem failed.
    #[error("filesystem: {0}")]
    Io(#[from] std::io::Error),
    /// Host Git failed.
    #[error(transparent)]
    Git(#[from] git::GitError),
}

/// A result of this module.
pub type WorkspaceResult<T> = Result<T, WorkspaceError>;

/// How a publish ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishOutcome {
    /// Every file was written.
    Published,
    /// The target moved under the change set; nothing of it is applied.
    Conflicted {
        /// The paths that conflicted.
        paths: Vec<String>,
    },
    /// Stopped after a given number of files, with the journal left open, as
    /// a crash would leave it. Only [`WorkspaceService::publish_interrupted`]
    /// returns this, for fault injection.
    Interrupted,
}

/// What [`WorkspaceService::recover`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Interrupted publishes completed.
    pub completed: Vec<ChangeSetId>,
    /// Interrupted publishes undone and reported conflicted.
    pub rolled_back: Vec<ChangeSetId>,
    /// Views whose directory was gone.
    pub lost: Vec<WorkspaceId>,
    /// Views whose base manifest is missing or does not decode.
    pub corrupt: Vec<WorkspaceId>,
    /// Views whose base manifest could not be read this time, for a reason
    /// that says nothing about the manifest itself, such as a permission or
    /// an I/O error. Left as they are for the next start.
    pub unverified: Vec<WorkspaceId>,
    /// Directories removed because no live view owns them.
    pub removed_directories: usize,
}

/// The longest reason recorded on a workspace event.
///
/// **Provisional.** A reason is a person's account of why, not a log; a
/// kilobyte is far more than one needs and a small fraction of an event's
/// bound.
pub const MAX_REASON_BYTES: usize = 1024;

/// The capability publishing needs.
pub(crate) fn publish_capability() -> Capability {
    "workspace.publish"
        .parse()
        .expect("workspace.publish is a valid capability")
}

/// Roots, views, change sets and publishing, over one store.
#[derive(Debug)]
pub struct WorkspaceService {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<dyn Clock>,
    views: PathBuf,
    /// Where each target's publish lock lives.
    locks: PathBuf,
    git: Option<Git>,
    /// Each root's classified paths, which no change set publishes.
    classifications: Option<Arc<dyn crate::protected::Classifications>>,
    /// The bounds of its walks of a folder a process can write: a copy
    /// view, a verifier's copy, a scan and a snapshot's modes.
    bounds: walk::Bounds,
    /// The restore store a restore point's scan stores the folder's content
    /// in, where the host keeps one.
    restore: Option<Arc<oath_store::restore::RestoreStore>>,
    /// Where the host keeps its cache of what each file of a folder was: never
    /// authoritative.
    restore_cache: PathBuf,
    /// The checks a person's configuration requires of a pass before a
    /// standing answer publishes it, which the write holds; `None` for a
    /// service given none, which reads none.
    required: Option<Arc<dyn crate::publication::RequiredChecks>>,
}

impl WorkspaceService {
    /// A service keeping its views under `state_dir`, using host Git if it is
    /// installed.
    ///
    /// # Errors
    ///
    /// Returns the I/O error if the views directory cannot be created.
    pub fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        artifacts: Arc<dyn ArtifactStore>,
        clock: Arc<dyn Clock>,
        state_dir: &Path,
    ) -> std::io::Result<Self> {
        let views = state_dir.join("workspaces");
        std::fs::create_dir_all(views.join(STAGING))?;
        let locks = state_dir.join("publish-locks");
        std::fs::create_dir_all(&locks)?;
        Ok(Self {
            db,
            writer,
            artifacts,
            clock,
            views,
            locks,
            git: Git::find(),
            classifications: None,
            bounds: walk::Bounds::HOST,
            restore: None,
            restore_cache: state_dir.join("restore-cache"),
            required: None,
        })
    }

    /// The same service, refusing at the write a standing publish of a pass
    /// lacking a check `required` says the change set's folder requires,
    /// the latest run the check names deciding, as a check's subject's does, as
    /// [`Self::with_classifications`] gives it the protected paths. The runtime
    /// gives it to every service it builds.
    #[must_use]
    pub fn with_required_checks(
        mut self,
        required: Arc<dyn crate::publication::RequiredChecks>,
    ) -> Self {
        self.required = Some(required);
        self
    }

    /// The same service, storing a restore point's scan of a folder in
    /// `store`. A service with none refuses to scan.
    #[must_use]
    pub fn with_restore_store(mut self, store: Arc<oath_store::restore::RestoreStore>) -> Self {
        self.restore = Some(store);
        self
    }

    /// Take the locks a scan or a restore of the folder whose root
    /// workspace is `workspace_id` holds: its own and those of every
    /// recorded folder overlapping it, in their one order, waiting on each
    /// ([`restore::FolderLocks`]).
    ///
    /// # Errors
    ///
    /// Returns the store's error reading the folders, and the I/O error
    /// taking a lock.
    pub fn lock_folder(&self, workspace_id: WorkspaceId) -> WorkspaceResult<restore::FolderLocks> {
        let mut folders = oath_store::repository::instruction::overlapping_folders(
            &self.db.reader()?,
            workspace_id,
        )?;
        folders.push(workspace_id);
        Ok(restore::lock_folders(&self.locks, &folders)?)
    }

    /// Whether `target`'s publish lock is held now, so a publish into it
    /// would wait: by a scan of a turn's span, a restore, or another
    /// publish, each of which holds it for as long as it reads or writes the
    /// folder, a scan at most its bound. Judged without waiting: the lock is
    /// taken and let go at once where it is free. Only what a person is told:
    /// the publish itself waits on the lock as before, whatever this said.
    ///
    /// # Errors
    ///
    /// Returns the I/O error opening or judging the lock's file.
    pub fn target_held(&self, target: WorkspaceId) -> WorkspaceResult<bool> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.locks.join(format!("{target}.lock")))?;
        match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(false),
            Err(rustix::io::Errno::WOULDBLOCK) => Ok(true),
            Err(error) => Err(std::io::Error::from(error).into()),
        }
    }

    /// A restore point's scan of the folder `request` names, under the folder's
    /// locks, which the scan holds until it is dropped or released: its caller
    /// commits it first.
    ///
    /// # Errors
    ///
    /// As [`Self::scan_folder_holding`], and as [`Self::lock_folder`].
    pub fn scan_folder(
        &self,
        request: &restore::ScanRequest,
    ) -> WorkspaceResult<restore::RestoreScan> {
        let locks = self.lock_folder(request.workspace_id)?;
        self.scan_folder_holding(locks, request)
    }

    /// As [`Self::scan_folder`], under `locks` already held: for a restore,
    /// which takes its own restore point holding the locks it took first.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::Refused`] for a workspace that is no
    /// folder's root, for locks that are not the folder's, and for a
    /// service with no restore store; the walk's I/O error that stopped it;
    /// and the store's that refused its content.
    pub fn scan_folder_holding(
        &self,
        locks: restore::FolderLocks,
        request: &restore::ScanRequest,
    ) -> WorkspaceResult<restore::RestoreScan> {
        let store = self
            .restore
            .as_ref()
            .ok_or_else(|| refused("this host keeps no restore store"))?;
        if !locks.folders().contains(&request.workspace_id) {
            return Err(refused("a scan holds its own folder's locks"));
        }
        let workspace = self.live(request.workspace_id)?;
        // A restore point is taken in a root's folder alone.
        let folder = match (&workspace.parent_workspace_id, &workspace.host_path) {
            (None, Some(path)) => PathBuf::from(path),
            _ => return Err(refused("a restore point is taken in a folder's root alone")),
        };
        let host = restore::Host {
            db: &self.db,
            store,
            git: self.git.as_ref(),
            secrets: self.secrets_of(&workspace)?,
            cache_dir: &self.restore_cache,
        };
        // Every staging directory of the folder's restores, and of every
        // recorded folder overlapping it, that may still stand: nothing at
        // or under one is recorded as the folder's own.
        let pass_by = self.staging_passed_by(request.workspace_id, &folder)?;
        restore::run(
            &host,
            &folder,
            Some(locks),
            request,
            restore::Walking::Store,
            &pass_by,
        )
    }

    /// As [`Self::scan_folder_holding`], under `locks` the caller goes on
    /// holding, the scan holding none of its own: for a restore's own
    /// restore point and the one around its rollback, taken under the
    /// locks the restore holds for its whole length.
    ///
    /// # Errors
    ///
    /// As [`Self::scan_folder_holding`].
    pub fn scan_folder_under(
        &self,
        locks: &restore::FolderLocks,
        request: &restore::ScanRequest,
    ) -> WorkspaceResult<restore::RestoreScan> {
        let store = self
            .restore
            .as_ref()
            .ok_or_else(|| refused("this host keeps no restore store"))?;
        if !locks.folders().contains(&request.workspace_id) {
            return Err(refused("a scan holds its own folder's locks"));
        }
        let workspace = self.live(request.workspace_id)?;
        let folder = match (&workspace.parent_workspace_id, &workspace.host_path) {
            (None, Some(path)) => PathBuf::from(path),
            _ => return Err(refused("a restore point is taken in a folder's root alone")),
        };
        let host = restore::Host {
            db: &self.db,
            store,
            git: self.git.as_ref(),
            secrets: self.secrets_of(&workspace)?,
            cache_dir: &self.restore_cache,
        };
        let pass_by = self.staging_passed_by(request.workspace_id, &folder)?;
        restore::run(
            &host,
            &folder,
            None,
            request,
            restore::Walking::Store,
            &pass_by,
        )
    }

    /// The staging directories a scan or a plan's walk of the folder at
    /// `folder`, whose root workspace is `workspace_id`, passes by, each by
    /// its path in the folder: every one a journal of the folder, or of a
    /// recorded folder overlapping it, records that stands, the journal
    /// unsettled or the directory not yet cleaned. By record, never by name: a
    /// directory merely named like one is recorded as any.
    pub(crate) fn staging_passed_by(
        &self,
        workspace_id: WorkspaceId,
        folder: &Path,
    ) -> WorkspaceResult<BTreeSet<String>> {
        let reader = self.db.reader()?;
        let mut folders =
            oath_store::repository::instruction::overlapping_folders(&reader, workspace_id)?;
        folders.push(workspace_id);
        let mut out = BTreeSet::new();
        let mut tree: Option<handles::Tree> = None;
        for journal in oath_store::repository::restore::journals_in(&reader, &folders)? {
            if journal.staging.is_empty() {
                continue;
            }
            let Some(root) = workspace_repo::get(&reader, journal.workspace_id)?
                .and_then(|workspace| workspace.host_path)
            else {
                continue;
            };
            for staging in &journal.staging {
                let at = Path::new(&root).join(staging);
                let Ok(relative) = at.strip_prefix(folder) else {
                    continue;
                };
                let relative = manifest::written(relative);
                if relative.is_empty() {
                    continue;
                }
                // What stands is passed by, whatever the journal's state:
                // an unsettled journal's not yet made is nothing to pass.
                if tree.is_none() {
                    tree = Some(handles::Tree::open(folder)?);
                }
                let stands = matches!(
                    tree.as_ref()
                        .map(|tree| tree.held_directory(&relative))
                        .transpose()?,
                    Some(handles::Way::Held(_))
                );
                if stands {
                    out.insert(relative);
                }
            }
        }
        Ok(out)
    }

    /// Tell the host's cache of what each file of a folder was that `scan`
    /// was recorded as `recorded`, once its caller has committed it: the next
    /// scan of the folder then trusts the identities it recorded. A scan
    /// recorded with no state sets the cache aside.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::Refused`] for a record of another folder,
    /// and the I/O error writing the cache; the next scan then reads every
    /// file once.
    pub fn remember_scan(
        &self,
        scan: &restore::RestoreScan,
        recorded: &oath_core::restore::WorkspaceScan,
    ) -> WorkspaceResult<()> {
        if recorded.workspace_id != scan.workspace_id {
            return Err(refused("a scan is remembered for its own folder"));
        }
        if recorded.state_digest.is_none() {
            restore::forget(&self.restore_cache, scan.workspace_id);
            return Ok(());
        }
        Ok(restore::remember(&self.restore_cache, scan, recorded)?)
    }

    /// Set the host's cache of what each file of a folder was aside: a folder
    /// no restore point needs keeps nothing, and its next scan, a first again,
    /// reads every file.
    pub fn forget_scans(&self, workspace_id: WorkspaceId) {
        restore::forget(&self.restore_cache, workspace_id);
    }

    /// The same service, its walks bounded by `bounds` rather than
    /// [`walk::Bounds::HOST`]: for a test that shows a copy or a scan past its
    /// bounds refused without making a folder of the host's size.
    #[must_use]
    pub const fn with_walk_bounds(mut self, bounds: walk::Bounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// The manifest of the folder at `dir`, whole within this service's
    /// bounds, or refused past them, leaving out what `secrets` takes for a
    /// secret path.
    fn scan(
        &self,
        dir: &Path,
        secrets: &std::sync::Arc<crate::secret_paths::SecretRules>,
    ) -> std::io::Result<WorkspaceManifest> {
        let scanned = manifest::scan_with(dir, self.bounds, secrets)?;
        match scanned.partial {
            None => Ok(scanned.manifest),
            Some(partial) => Err(walk::TooLarge(partial).into_io()),
        }
    }

    /// The same service, refusing to publish a change set that names a path
    /// `classifications` says its target's root classifies as protected.
    #[must_use]
    pub fn with_classifications(
        mut self,
        classifications: Arc<dyn crate::protected::Classifications>,
    ) -> Self {
        self.classifications = Some(classifications);
        self
    }

    /// What makes a path secret in `workspace`: its root's policy files' as
    /// `classifications` holds them, a view's root the root it was made
    /// from, or the built-in list where the service is given none. Refused
    /// where the root's policy files cannot be read, so no scan, plan or
    /// publish reads the folder by less than they say.
    fn secrets_of(
        &self,
        workspace: &Workspace,
    ) -> WorkspaceResult<std::sync::Arc<crate::secret_paths::SecretRules>> {
        let Some(classifications) = &self.classifications else {
            return Ok(std::sync::Arc::default());
        };
        let mut root = workspace.clone();
        while let Some(parent) = root.parent_workspace_id {
            root = self.get(parent)?;
        }
        let classified =
            classifications
                .classified_or_why(root.id)
                .map_err(|why| WorkspaceError::Refused {
                    reason: format!(
                        "what the folder's policy files make secret cannot be read, so the \
                         folder is not read for undo or a publish until they can: {why}"
                    ),
                })?;
        Ok(classified.secrets().rules())
    }

    /// The paths `changeset` names that its target's root takes for secret
    /// paths, which no change set carries.
    fn secret_paths(&self, changeset: &WorkspaceChangeSet) -> WorkspaceResult<Vec<String>> {
        let secrets = self.secrets_of(&self.get(changeset.target_workspace_id)?)?;
        Ok(changeset
            .file_changes
            .iter()
            .filter(|change| secrets.is_secret(&change.path))
            .map(|change| change.path.clone())
            .collect())
    }

    /// The paths `changeset` names that its target's root classifies as
    /// protected, and whether the first is one the person's configuration is a
    /// link to. A view's root is the root it was made from.
    fn classified_paths(
        &self,
        changeset: &WorkspaceChangeSet,
    ) -> WorkspaceResult<(Vec<String>, bool)> {
        let Some(classifications) = &self.classifications else {
            return Ok((Vec::new(), false));
        };
        let mut root = self.get(changeset.target_workspace_id)?;
        while let Some(parent) = root.parent_workspace_id {
            root = self.get(parent)?;
        }
        let classified = classifications.classified(root.id);
        let mut paths: Vec<String> = changeset
            .file_changes
            .iter()
            .filter(|change| classified.classifies(&change.path))
            .map(|change| change.path.clone())
            .collect();
        paths.sort_by_key(|path| !classified.is_configuration(path));
        let configuration = (paths.first()).is_some_and(|path| classified.is_configuration(path));
        Ok((paths, configuration))
    }

    /// The same service without host Git, so every view is a copy.
    #[must_use]
    pub fn without_git(mut self) -> Self {
        self.git = None;
        self
    }

    /// The same service, its host Git saying what it ignores within
    /// `bounds` rather than [`git::IgnoreBounds::HOST`]: for a test that
    /// shows a view's change set refused when Git stops answering, without
    /// waiting the host's bounds out.
    #[must_use]
    pub fn with_ignore_bounds(mut self, bounds: git::IgnoreBounds) -> Self {
        self.git = self.git.map(|git| git.with_ignore_bounds(bounds));
        self
    }

    /// One workspace.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::NotFound`] for an unknown workspace.
    pub fn get(&self, workspace_id: WorkspaceId) -> WorkspaceResult<Workspace> {
        workspace_repo::get(&self.db.reader()?, workspace_id)?.ok_or_else(|| {
            WorkspaceError::NotFound {
                what: "workspace",
                id: workspace_id.to_string(),
            }
        })
    }

    /// Where a workspace's files are.
    #[must_use]
    pub fn directory(&self, workspace: &Workspace) -> PathBuf {
        directory_in(&self.views, workspace)
    }

    // ── Roots ─────────────────────────────────────────────────────────────

    /// The root for the directory at `dir`; see [`open_root`].
    ///
    /// # Errors
    ///
    /// As [`open_root`].
    pub fn open_root(&self, dir: &Path, by: Option<&Attribution>) -> WorkspaceResult<Workspace> {
        open_root(&self.db, &self.writer, self.clock.as_ref(), dir, by)
    }

    // ── Views ─────────────────────────────────────────────────────────────

    /// An isolated view of `parent`, in `mode`.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::Refused`] for `LIVE_RW`, which only a root
    /// is, or a parent that has ended, and the error that stopped the view
    /// being made.
    pub fn create_view(
        &self,
        parent_id: WorkspaceId,
        mode: WorkspaceMode,
        owner_agent_id: Option<AgentId>,
        by: &Attribution,
    ) -> WorkspaceResult<Workspace> {
        self.create_view_holding(parent_id, mode, owner_agent_id, &[], by)
    }

    /// As [`Self::create_view`], with `changesets` written in, in their order:
    /// for work that goes on from another's. What they changed is changed in
    /// the view, so a change set made of it holds theirs and its own.
    ///
    /// # Errors
    ///
    /// As [`Self::create_view`], and [`WorkspaceError::Refused`] for a change
    /// set of another folder, or one that does not apply to it, naming the
    /// paths that differ from both its base and its desired content.
    pub fn create_view_holding(
        &self,
        parent_id: WorkspaceId,
        mode: WorkspaceMode,
        owner_agent_id: Option<AgentId>,
        changesets: &[ChangeSetId],
        by: &Attribution,
    ) -> WorkspaceResult<Workspace> {
        let laid = changesets
            .iter()
            .map(|id| self.changeset(*id))
            .collect::<WorkspaceResult<Vec<_>>>()?;
        if laid.iter().any(|c| c.target_workspace_id != parent_id) {
            return Err(refused("a change set is laid in a view of its own target"));
        }
        if mode == WorkspaceMode::LiveRw {
            return Err(refused("only a root is LIVE_RW"));
        }
        let parent = self.live(parent_id)?;
        let source = self.directory(&parent);
        let id: WorkspaceId = self.writer.ids().next();
        let dir = self.views.join(id.to_string());
        let secrets = self.secrets_of(&parent)?;

        let worktree = self
            .git
            .as_ref()
            .filter(|_| parent.is_root())
            .and_then(|git| git.head(&source).map(|commit| (git, commit)));
        let (backend, commit) = match worktree {
            Some((git, commit)) => {
                // A worktree is registered at its final path, so it is made
                // there; a failure forgets that registration and removes it.
                // What is in it is the folder as it is, whatever of it is not
                // committed with it, less what Git ignores and does not track.
                let made = git
                    .register(&source, &dir, &commit)
                    .map_err(WorkspaceError::from)
                    .and_then(|()| self.copy_unignored(git, &source, &dir, &secrets));
                if let Err(error) = made {
                    if let Err(forget) = git.forget_worktree(&source, &dir) {
                        tracing::warn!(%forget, "a worktree registration could not be removed");
                    }
                    remove_dir(&dir);
                    return Err(error);
                }
                (WorkspaceBackendKind::GitWorktree, Some(commit))
            }
            None => {
                let staging = self.views.join(STAGING).join(id.to_string());
                std::fs::create_dir(&staging)?;
                if let Err(error) = copy::copy_within(
                    &source,
                    &staging,
                    copy::Leaving::Nothing,
                    self.bounds,
                    &secrets,
                ) {
                    remove_dir(&staging);
                    return Err(walked(error, "copy"));
                }
                std::fs::rename(&staging, &dir)?;
                (WorkspaceBackendKind::Copy, None)
            }
        };

        let recorded = (|| {
            // Its base is what it was before anything was laid in it, so that
            // what was laid is among its changes.
            let manifest = self
                .scan(&dir, &secrets)
                .map_err(|error| walked(error, "scan"))?;
            for changeset in &laid {
                self.lay(&dir, changeset)?;
            }
            // "no writes" is enforced on disk, before anything is recorded, so
            // no view is ever recorded writable by mistake.
            if mode == WorkspaceMode::SnapshotRo {
                make_read_only(&dir, self.bounds)
                    .map_err(|error| walked(error, "make read-only"))?;
            }
            manifest.validate().map_err(StoreError::from)?;
            let manifest_id = self.store_durable(
                &manifest.canonical_bytes(),
                ArtifactKind::WorkspaceSnapshot,
                "application/json",
            )?;
            let view = Workspace {
                id,
                backend,
                host_path: None,
                base_ref: Some(commit.unwrap_or_else(|| manifest::revision(&manifest).to_string())),
                base_manifest_artifact_id: Some(manifest_id),
                parent_workspace_id: Some(parent.id),
                mode,
                owner_agent_id,
                status: WorkspaceStatus::Ready,
                created_at: self.clock.now(),
                ended_at: None,
            };
            self.commit(
                self.event(StreamRef::workspace(id), created(&view), by, None),
                vec![StateMutation::InsertWorkspace(Box::new(view.clone()))],
            )?;
            Ok(view)
        })();
        if recorded.is_err() {
            self.remove_view_dir(&dir, backend, &parent);
        }
        recorded
    }

    /// Write a change set of the same folder into a view that can be written
    /// and nothing works in now, for work there that goes on from another's.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::Refused`] for a view that is not
    /// `OVERLAY_RW`, a change set of another folder, or one that does not apply
    /// to what the view holds, naming the paths.
    pub fn lay_in_view(
        &self,
        view_id: WorkspaceId,
        changeset_id: ChangeSetId,
    ) -> WorkspaceResult<()> {
        let view = self.live(view_id)?;
        let changeset = self.changeset(changeset_id)?;
        if view.mode != WorkspaceMode::OverlayRw
            || view.parent_workspace_id != Some(changeset.target_workspace_id)
        {
            return Err(refused("a change set is laid in a view of its own target"));
        }
        self.lay(&self.directory(&view), &changeset)
    }

    /// Write `changeset`'s contents into `dir`, a view's directory still being
    /// made, or refuse one that does not apply to what is there.
    fn lay(&self, dir: &Path, changeset: &WorkspaceChangeSet) -> WorkspaceResult<()> {
        let executable_changes = self.executable_changes(changeset)?;
        let tree = handles::Tree::open(dir)?;
        let dispositions = dispositions(&tree, changeset, &executable_changes, self.bounds)?;
        let foreign = foreign_paths(changeset, &dispositions);
        if !foreign.is_empty() {
            return Err(WorkspaceError::Refused {
                reason: format!(
                    "the change set no longer applies to its target; these paths differ \
                     from both its base and its change: {}",
                    foreign
                        .iter()
                        .take(ChangeSetConflicted::LISTED_PATHS)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            });
        }
        for ((change, disposition), executable_changed) in changeset
            .file_changes
            .iter()
            .zip(&dispositions)
            .zip(&executable_changes)
        {
            if *disposition == Disposition::Unwritten {
                self.apply(&tree, change, *executable_changed)?;
            }
        }
        Ok(())
    }

    /// The workspace `target` as a verifier judges it and a publish checks
    /// it: its manifest less what Git ignores and does not track, when it is
    /// a Git root with a commit, and those paths. A parent's own build output
    /// therefore moves neither the revision a pass pins nor what a verifier is
    /// given.
    fn judged_manifest(
        &self,
        target: &Workspace,
    ) -> WorkspaceResult<(oath_core::workspace::WorkspaceManifest, BTreeSet<String>)> {
        let dir = self.directory(target);
        let secrets = self.secrets_of(target)?;
        let asked = match (target.is_root(), &self.git) {
            (true, Some(git)) => git.left_out_of(&dir).map_err(|e| WorkspaceError::Refused {
                reason: format!("what Git tracks could not be read: {e}"),
            })?,
            _ => None,
        };
        let Some(mut asked) = asked else {
            let whole = self
                .scan(&dir, &secrets)
                .map_err(|error| walked(error, "scan"))?;
            return Ok((whole, BTreeSet::new()));
        };
        let scanned = manifest::scan_leaving(&dir, self.bounds, &secrets, Some(&mut asked));
        let left_out = asked.finish().map_err(unanswered)?;
        let scanned = scanned.map_err(|error| walked(error, "scan"))?;
        match scanned.partial {
            None => Ok((scanned.manifest, left_out)),
            Some(partial) => Err(walked(walk::TooLarge(partial).into_io(), "scan")),
        }
    }

    /// Copy the folder at `source`, a repository's top, into `dir`, without
    /// what Git ignores there and does not track.
    fn copy_unignored(
        &self,
        git: &git::Git,
        source: &Path,
        dir: &Path,
        secrets: &std::sync::Arc<crate::secret_paths::SecretRules>,
    ) -> WorkspaceResult<()> {
        let mut asked = git.left_out_of(source)?;
        let copied = copy::copy_within(
            source,
            dir,
            match &mut asked {
                Some(asked) => copy::Leaving::Ignored(asked),
                None => copy::Leaving::Nothing,
            },
            self.bounds,
            secrets,
        );
        if let Some(asked) = asked {
            asked.finish().map_err(unanswered)?;
        }
        copied.map_err(|error| walked(error, "copy"))
    }

    /// The revision of `target` as a verifier judges it and a publish checks
    /// it, its manifest less what Git ignores and does not track: what a
    /// passing verdict pins and what a publish compares with the pin.
    ///
    /// # Errors
    ///
    /// Returns the error that stopped the scan, or Git's.
    pub fn judged_revision(&self, target_id: WorkspaceId) -> WorkspaceResult<String> {
        let target = self.live(target_id)?;
        Ok(manifest::revision(&self.judged_manifest(&target)?.0).to_string())
    }

    /// A verifier's view of `changeset`: an `EPHEMERAL` copy of the change
    /// set's target as it is now, whether or not the target is a Git root,
    /// without `.git`, `.oath` or what Git ignores and does not track, with the
    /// change set's contents written in. Its `base_ref` is the target's
    /// revision it was made from, which a passing verdict pins.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::Refused`] for a change set not `CREATED` or
    /// `REVIEWED`, or one that no longer applies to its target, naming the
    /// paths that differ from both its base and its desired content, and the
    /// error that stopped the view being made.
    pub fn create_verification_view(
        &self,
        changeset_id: ChangeSetId,
        owner_agent_id: AgentId,
        by: &Attribution,
    ) -> WorkspaceResult<Workspace> {
        let changeset = self.changeset(changeset_id)?;
        if !matches!(
            changeset.status,
            ChangeSetStatus::Created | ChangeSetStatus::Reviewed
        ) {
            return Err(refused(
                "only a change set that is CREATED or REVIEWED is verified",
            ));
        }
        let target = self.live(changeset.target_workspace_id)?;
        let (judged, left_out) = self.judged_manifest(&target)?;
        let revision = manifest::revision(&judged).to_string();
        let id: WorkspaceId = self.writer.ids().next();
        let staging = self.views.join(STAGING).join(id.to_string());
        std::fs::create_dir(&staging)?;
        let made = (|| {
            copy::copy_within(
                &self.directory(&target),
                &staging,
                copy::Leaving::These(&left_out),
                self.bounds,
                &self.secrets_of(&target)?,
            )
            .map_err(|error| walked(error, "copy"))?;
            self.lay(&staging, &changeset)?;
            Ok(())
        })();
        if let Err(error) = made {
            remove_dir(&staging);
            return Err(error);
        }
        let dir = self.views.join(id.to_string());
        std::fs::rename(&staging, &dir)?;
        let recorded = (|| {
            let manifest_id = self.store_durable(
                &judged.canonical_bytes(),
                ArtifactKind::WorkspaceSnapshot,
                "application/json",
            )?;
            let view = Workspace {
                id,
                backend: WorkspaceBackendKind::Copy,
                host_path: None,
                base_ref: Some(revision.clone()),
                base_manifest_artifact_id: Some(manifest_id),
                parent_workspace_id: Some(target.id),
                mode: WorkspaceMode::Ephemeral,
                owner_agent_id: Some(owner_agent_id),
                status: WorkspaceStatus::Ready,
                created_at: self.clock.now(),
                ended_at: None,
            };
            self.commit(
                self.event(StreamRef::workspace(id), created(&view), by, None),
                vec![StateMutation::InsertWorkspace(Box::new(view.clone()))],
            )?;
            Ok(view)
        })();
        if recorded.is_err() {
            remove_dir(&dir);
        }
        recorded
    }

    /// Discard a view: record it ended, then remove its directory.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::Refused`] for a root or a view already ended.
    pub fn discard(
        &self,
        view_id: WorkspaceId,
        reason: &str,
        by: &Attribution,
    ) -> WorkspaceResult<()> {
        self.discard_caused(view_id, reason, by, None)
    }

    /// As [`Self::discard`], its end caused by `caused_by`: a host's
    /// recovery discarding a view its predecessor left.
    ///
    /// # Errors
    ///
    /// As [`Self::discard`].
    pub fn discard_caused(
        &self,
        view_id: WorkspaceId,
        reason: &str,
        by: &Attribution,
        caused_by: Option<EventId>,
    ) -> WorkspaceResult<()> {
        let view = self.live(view_id)?;
        if view.is_root() {
            return Err(refused("a root is not discarded"));
        }
        self.end(&view, WorkspaceStatus::Discarded, reason, by, caused_by)?;
        let parent = self.root_of(&view)?;
        self.remove_view_dir(&self.directory(&view), view.backend, &parent);
        Ok(())
    }

    /// A workspace's revision: the digest of its content manifest now.
    ///
    /// # Errors
    ///
    /// Returns the error that stopped the scan.
    pub fn revision(&self, workspace_id: WorkspaceId) -> WorkspaceResult<ContentDigest> {
        let workspace = self.get(workspace_id)?;
        Ok(manifest::revision(
            &self
                .scan(&self.directory(&workspace), &self.secrets_of(&workspace)?)
                .map_err(|error| walked(error, "scan"))?,
        ))
    }

    // ── Change sets ───────────────────────────────────────────────────────

    /// Record the changes made in a writable view as a change set to publish
    /// to its parent.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::Refused`] for a view that is not
    /// `OVERLAY_RW` (a snapshot is read-only, and an ephemeral view is not published),
    /// [`WorkspaceError::Unpublishable`] when nothing changed or a change touches
    /// something that is not a regular file, and the error that stopped it being
    /// recorded.
    pub fn finalize(
        &self,
        view_id: WorkspaceId,
        test_artifact_ids: Vec<ArtifactId>,
        by: &Attribution,
    ) -> WorkspaceResult<WorkspaceChangeSet> {
        let changeset = self
            .prepare_changeset(view_id, test_artifact_ids)?
            .ok_or_else(|| WorkspaceError::Unpublishable {
                reason: "nothing changed".to_owned(),
            })?;
        let (event, mutations) = self.changeset_created(&changeset, by, None);
        self.commit(event, mutations)?;
        Ok(changeset)
    }

    /// What `changeset` is recorded with: `changeset.created`, on the stream
    /// of the view it was made in, and its row. For a caller that commits it
    /// with something else, as a child's completion does.
    #[must_use]
    pub fn changeset_created(
        &self,
        changeset: &WorkspaceChangeSet,
        by: &Attribution,
        caused_by: Option<EventId>,
    ) -> (NewEvent, Vec<StateMutation>) {
        (
            self.event(
                StreamRef::workspace(changeset.source_workspace_id),
                DomainEvent::ChangeSetCreated(ChangeSetCreated::from(changeset)),
                by,
                caused_by,
            ),
            vec![StateMutation::InsertChangeSet(Box::new(changeset.clone()))],
        )
    }

    /// Make the changes in a writable view into a change set, its contents
    /// stored and nothing recorded, or `None` when nothing changed.
    ///
    /// In a view made from a Git worktree, the paths its ignore rules ignore
    /// and its base did not hold are left out and listed in `excluded_paths`:
    /// build output is not a change, and a path the base held is tracked
    /// whatever the rules say. A copy view has no Git to ask, and keeps every
    /// file.
    ///
    /// # Errors
    ///
    /// As [`WorkspaceService::finalize`], except that nothing changing is not
    /// an error.
    pub fn prepare_changeset(
        &self,
        view_id: WorkspaceId,
        test_artifact_ids: Vec<ArtifactId>,
    ) -> WorkspaceResult<Option<WorkspaceChangeSet>> {
        self.prepare_changeset_inner(view_id, test_artifact_ids, None)
    }

    /// [`WorkspaceService::prepare_changeset`], calling `meddle` with each
    /// path of the view just before its content is read, as a process still
    /// running in the view would. For fault injection: it proves a file swapped
    /// for a link after the scan is not followed; nothing else calls it.
    ///
    /// # Errors
    ///
    /// As for [`WorkspaceService::prepare_changeset`].
    #[doc(hidden)]
    pub fn prepare_changeset_meddled(
        &self,
        view_id: WorkspaceId,
        meddle: &dyn Fn(&str),
    ) -> WorkspaceResult<Option<WorkspaceChangeSet>> {
        self.prepare_changeset_inner(view_id, Vec::new(), Some(meddle))
    }

    fn prepare_changeset_inner(
        &self,
        view_id: WorkspaceId,
        test_artifact_ids: Vec<ArtifactId>,
        meddle: Option<&dyn Fn(&str)>,
    ) -> WorkspaceResult<Option<WorkspaceChangeSet>> {
        let view = self.live(view_id)?;
        if view.mode == WorkspaceMode::SnapshotRo {
            return Err(refused(
                "a SNAPSHOT_RO view is read-only and is never made into a change set",
            ));
        }
        if view.mode != WorkspaceMode::OverlayRw {
            return Err(refused(
                "only an OVERLAY_RW view is made into a change set: a snapshot is read-only \
                 and an ephemeral view is not published",
            ));
        }
        let parent_id = view
            .parent_workspace_id
            .ok_or_else(|| refused("a root has nothing to publish to"))?;
        let parent = self.get(parent_id)?;
        let secrets = self.secrets_of(&view)?;
        let mut base = self.base_manifest(&view)?;
        // A path secret now is in neither side, whatever it was when the
        // view was made, so a change set never carries one, nor a deletion
        // of one the base held.
        base.files.retain(|path, _| !secrets.is_secret(path));
        let dir = self.directory(&view);
        // A path its agent made unreadable is the agent's to fix, not the
        // host's failure.
        let mut current = self.scan(&dir, &secrets).map_err(|error| {
            if let Some(too_large) = walk::TooLarge::of(&error) {
                WorkspaceError::Unpublishable {
                    reason: format!(
                        "{}; make it smaller, and keep build output out of it",
                        too_large.0
                    ),
                }
            } else if error.kind() == std::io::ErrorKind::PermissionDenied {
                WorkspaceError::Unpublishable {
                    reason: format!("a path in the view cannot be read: {error}"),
                }
            } else {
                error.into()
            }
        })?;
        let excluded = self.leave_out_ignored(&view, &dir, &base, &mut current)?;
        if current.others != base.others {
            let paths: Vec<&String> = current
                .others
                .symmetric_difference(&base.others)
                .take(ChangeSetConflicted::LISTED_PATHS)
                .collect();
            return Err(WorkspaceError::Unpublishable {
                reason: format!(
                    "a change involves something that is not a regular file, such as a \
                     symbolic link, or is under .git or .oath: {}",
                    paths
                        .iter()
                        .map(|p| p.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            });
        }

        let paths: BTreeSet<&String> = base.files.keys().chain(current.files.keys()).collect();
        let parent_dir = self.directory(&parent);
        // Each file is read from one handle, never through a link, so a
        // process still running in the view cannot swap one in after the
        // scan; and what the change set holds while it is made is bounded.
        let view_tree = handles::Tree::open(&dir)?;
        let parent_tree = handles::Tree::open(&parent_dir)?;
        let mut held: usize = 0;
        let mut hold = |bytes: &[u8]| -> WorkspaceResult<()> {
            held = held.saturating_add(bytes.len());
            if held > MAX_CHANGESET_BYTES {
                return Err(WorkspaceError::Unpublishable {
                    reason: format!(
                        "the change set holds more than {} MiB; make it smaller, and keep \
                         build output out of it",
                        MAX_CHANGESET_BYTES / (1024 * 1024)
                    ),
                });
            }
            Ok(())
        };
        let mut changes = Vec::new();
        let mut befores = Vec::new();
        let mut afters = Vec::new();
        for path in paths {
            let before = base.files.get(path);
            let after = current.files.get(path);
            let kind = match (before, after) {
                (None, Some(_)) => FileChangeKind::Added,
                (Some(_), None) => FileChangeKind::Deleted,
                (Some(b), Some(a)) if b != a => FileChangeKind::Modified,
                _ => continue,
            };
            // The content is read once, and its hash taken from what was read,
            // so the stored content and the recorded hash cannot disagree.
            let (target_hash, executable, content_artifact_id, after_bytes) = match after {
                None => (None, None, None, None),
                Some(entry) => {
                    if let Some(meddle) = meddle {
                        meddle(path);
                    }
                    let bytes = match view_tree.read(path, MAX_CHANGESET_BYTES as u64) {
                        Ok(Some((bytes, _))) => bytes,
                        Ok(None) | Err(_) => {
                            return Err(WorkspaceError::Unpublishable {
                                reason: format!(
                                    "{path} changed while the change set was made, or is not \
                                     a regular file"
                                ),
                            });
                        }
                    };
                    hold(&bytes)?;
                    let id =
                        self.store_durable(&bytes, ArtifactKind::Blob, "application/octet-stream")?;
                    (
                        Some(manifest::hash_bytes(&bytes)),
                        Some(entry.executable),
                        Some(id),
                        Some(bytes),
                    )
                }
            };
            // The diff shows the base where the parent still holds it; a base
            // the parent has since changed is not kept anywhere to show.
            let before_bytes = before.and_then(|entry| {
                let (bytes, _) = parent_tree.read(path, MAX_CHANGESET_BYTES as u64).ok()??;
                (manifest::hash_bytes(&bytes) == entry.hash).then_some(bytes)
            });
            if let Some(bytes) = &before_bytes {
                hold(bytes)?;
            }
            changes.push(FileChange {
                path: path.clone(),
                kind,
                base_hash: before.map(|entry| entry.hash.clone()),
                target_hash,
                executable,
                content_artifact_id,
            });
            befores.push(before_bytes);
            afters.push(after_bytes);
        }
        if changes.is_empty() {
            return Ok(None);
        }
        let inputs: Vec<diff::DiffInput<'_>> = changes
            .iter()
            .zip(befores.iter().zip(afters.iter()))
            .map(|(change, (before, after))| diff::DiffInput {
                change,
                before: before.as_deref(),
                after: after.as_deref(),
            })
            .collect();
        let diff_artifact_id = self.store_durable(
            diff::unified(&inputs).as_bytes(),
            ArtifactKind::Diff,
            "text/x-diff",
        )?;
        let changeset = WorkspaceChangeSet {
            id: self.writer.ids().next(),
            source_workspace_id: view.id,
            target_workspace_id: parent.id,
            base_ref: view
                .base_ref
                .clone()
                .ok_or_else(|| refused("a view records its base"))?,
            file_changes: changes,
            diff_artifact_id,
            test_artifact_ids,
            status: ChangeSetStatus::Created,
            reviewed_revision: None,
            excluded_paths: excluded,
            created_at: self.clock.now(),
        };
        Ok(Some(changeset))
    }

    /// Remove from `current` the paths a Git worktree view's ignore rules
    /// ignore and its base did not hold, and return them sorted. Nothing for a
    /// copy view, or on a host without Git. A Git that cannot be asked or does
    /// not answer, an ignore file that is not a regular file or is too large,
    /// no `timeout` to bound it, or no answer within its deadline, refuses the
    /// change set as a Git failure does, rather than holding it.
    fn leave_out_ignored(
        &self,
        view: &Workspace,
        dir: &Path,
        base: &oath_core::workspace::WorkspaceManifest,
        current: &mut oath_core::workspace::WorkspaceManifest,
    ) -> WorkspaceResult<Vec<String>> {
        let (WorkspaceBackendKind::GitWorktree, Some(git)) = (view.backend, &self.git) else {
            return Ok(Vec::new());
        };
        let candidates: Vec<&str> = current
            .files
            .keys()
            .filter(|path| !base.files.contains_key(*path))
            .chain(
                current
                    .others
                    .iter()
                    .filter(|path| !base.others.contains(*path)),
            )
            .map(String::as_str)
            .collect();
        let ignored = git
            .ignored(dir, &candidates)
            .map_err(|e| WorkspaceError::Unpublishable {
                reason: format!("what Git ignores could not be read: {e}"),
            })?;
        current.files.retain(|path, _| !ignored.contains(path));
        current.others.retain(|path| !ignored.contains(path));
        Ok(ignored.into_iter().collect())
    }

    /// One change set.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::NotFound`] for an unknown change set.
    pub fn changeset(&self, changeset_id: ChangeSetId) -> WorkspaceResult<WorkspaceChangeSet> {
        changeset_repo::get(&self.db.reader()?, changeset_id)?.ok_or_else(|| {
            WorkspaceError::NotFound {
                what: "change set",
                id: changeset_id.to_string(),
            }
        })
    }

    /// Decline a change set. It will never be published.
    ///
    /// # Errors
    ///
    /// Returns the store's refusal for one already publishing or ended.
    pub fn reject(
        &self,
        changeset_id: ChangeSetId,
        reason: &str,
        by: &Attribution,
    ) -> WorkspaceResult<()> {
        let changeset = self.changeset(changeset_id)?;
        let (event, mutations) = self.changeset_rejected(&changeset, reason, by, None);
        self.commit(event, mutations)?;
        Ok(())
    }

    /// The event and the records of `changeset`'s rejection, to be committed
    /// with what replaces it.
    #[must_use]
    pub fn changeset_rejected(
        &self,
        changeset: &WorkspaceChangeSet,
        reason: &str,
        by: &Attribution,
        caused_by: Option<EventId>,
    ) -> (NewEvent, Vec<StateMutation>) {
        (
            self.event(
                StreamRef::workspace(changeset.source_workspace_id),
                DomainEvent::ChangeSetRejected(ChangeSetRejected {
                    changeset_id: changeset.id,
                    reason: bounded(reason),
                }),
                by,
                caused_by,
            ),
            vec![StateMutation::RejectChangeSet {
                changeset_id: changeset.id,
            }],
        )
    }

    // ── Publishing ────────────────────────────────────────────────────────

    /// Authorize publishing for `context`, which must be bound to an
    /// operation and name the target workspace as its `workspace_id`: the
    /// authority asked for is over what is written into.
    ///
    /// # Errors
    ///
    /// Returns the broker's refusal.
    pub fn authorize_publish(
        &self,
        broker: &dyn CapabilityBroker,
        context: &CapabilityContext,
    ) -> CapabilityResult<Authorization> {
        context.authorize_all(broker, &[publish_capability()])
    }

    /// As [`Self::authorize_publish`], for a publish of a verified change
    /// set, naming it and whose act the publish is, so the built-in evidence
    /// rule can ask its person about a pass without evidence.
    ///
    /// # Errors
    ///
    /// Returns the broker's refusal.
    pub fn authorize_publication(
        &self,
        broker: &dyn CapabilityBroker,
        context: &CapabilityContext,
        publication: crate::broker::Publication,
    ) -> CapabilityResult<Authorization> {
        context.authorize_publication(broker, publication)
    }

    /// Publish a change set into its target, all or nothing (module
    /// documentation).
    ///
    /// `caused_by` is the `operation.authorized` the caller journaled for the
    /// publish, which `changeset.publish.started` names as its cause.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] if `authorization` does not
    /// cover `workspace.publish`, [`WorkspaceError::Refused`] if it is bound to
    /// no operation or the change set cannot be published from where it is,
    /// and the error that stopped it. A write that failed part way has
    /// already been undone when this returns, and is reported as
    /// [`PublishOutcome::Conflicted`].
    pub fn publish(
        &self,
        authorization: Authorization,
        changeset_id: ChangeSetId,
        caused_by: EventId,
    ) -> WorkspaceResult<PublishOutcome> {
        let _lock = self.lock_changeset_target(changeset_id)?;
        self.publish_inner(authorization, changeset_id, caused_by, None, None)
    }

    /// Publish a change set a verifier passed, onto the target it verified: the
    /// one way a host publishes, whoever asks. [`WorkspaceService::publish`] is
    /// the journaled write this gates.
    ///
    /// Checked when the publish runs, after any approval and immediately
    /// before the journal is written: the change set is `REVIEWED`, its
    /// latest verdict is a pass, and the target's judged revision is the one
    /// that pass pinned, so what is published is exactly what was verified.
    /// And, for an agent's publish, what authorized it answers for what the
    /// pass rests on: a person answered for this very publish, or the pass has
    /// evidence whose artifacts still verify ([`Self::check_standing`]).
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::Refused`] saying which check failed, and
    /// otherwise as for [`WorkspaceService::publish`].
    pub fn publish_verified(
        &self,
        authorization: Authorization,
        changeset_id: ChangeSetId,
        caused_by: EventId,
        publication: crate::broker::Publication,
    ) -> WorkspaceResult<PublishOutcome> {
        // Held from the check to the last write, so nothing publishes into
        // the target between them.
        let _lock = self.lock_changeset_target(changeset_id)?;
        self.check_verified(changeset_id)?;
        if publication.changeset_id != changeset_id {
            return Err(refused(
                "the publish names another change set than the one it was authorized for",
            ));
        }
        self.check_standing(&authorization, publication)?;
        self.publish_inner(authorization, changeset_id, caused_by, None, None)
    }

    /// Whether `authorization` may publish `publication` as it rests: always
    /// for a person's own publish, their act; for an agent's, when its person
    /// answered, allowing, a question asked for this publish's own operation
    /// ([`crate::publication::answered_for`]), or when the change set's latest
    /// verdict is a pass with evidence, the latest run its verifier made of
    /// each check the person's configuration requires of its folder an entry of
    /// that evidence, as a check's subject's latest run decides (read as
    /// [`Self::with_required_checks`] gives them, whatever the request named),
    /// and every artifact the evidence names verifies
    /// ([`ArtifactStore::verify`], not `get`). The broker's evidence question
    /// makes this refusal unreachable in ordinary use; it stands against a
    /// verdict that lands between the authorization and the write, and evidence
    /// purged or changed since.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::Refused`] saying what is missing, naming
    /// each required check no run was found of.
    pub fn check_standing(
        &self,
        authorization: &Authorization,
        publication: crate::broker::Publication,
    ) -> WorkspaceResult<()> {
        if publication.by_person {
            return Ok(());
        }
        let operation = authorization.context().operation.map(|o| o.operation_id);
        if crate::publication::answered_for(&self.db, operation)? {
            return Ok(());
        }
        let latest = crate::publication::latest(&self.db, publication.changeset_id)?;
        // Each check the person's configuration requires of the folder,
        // read now, so a check added after the pass applies to it, each the
        // person's words quoted after the host's.
        let named = |checks: &[String]| -> String {
            checks
                .iter()
                .map(|check| format!("`{}`", oath_core::text::quotable(check)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let Some(latest) = latest.filter(oath_core::workspace::ChangeSetVerification::is_evidenced)
        else {
            // Refused whatever the folder requires; where it requires any,
            // the refusal names them, all lacking a run.
            let required = crate::publication::required_of(
                &self.db,
                publication.changeset_id,
                self.required.as_deref(),
            )
            .unwrap_or_default();
            return Err(refused(&if required.is_empty() {
                "the change set's pass rests on no command its verifier ran, and no person \
                 answered for this publish: ask the person, or verify it again"
                    .to_owned()
            } else {
                format!(
                    "the change set's pass rests on no command its verifier ran, and no person \
                     answered for this publish: ask the person, or verify it again, running \
                     and listing each check the person's configuration requires of this \
                     folder: {}",
                    named(&required)
                )
            }));
        };
        // One no entry of the evidence names refuses.
        let lacking = crate::publication::lacking(&self.db, &latest, self.required.as_deref())?;
        if !lacking.is_empty() {
            return Err(refused(&format!(
                "the change set's pass has no listed clean run of a check the person's configuration \
                 requires of this folder: {}; no person answered for this publish: ask the \
                 person, or verify it again, running and listing each one as a check by the \
                 command run",
                named(&lacking)
            )));
        }
        for artifact_id in latest
            .evidence
            .iter()
            .flat_map(oath_core::workspace::VerificationEvidence::artifacts)
        {
            if self.artifacts.verify(artifact_id).is_err() {
                return Err(refused(
                    "the output the change set's pass rests on no longer verifies: verify it \
                     again, or ask the person",
                ));
            }
        }
        Ok(())
    }

    /// Why `changeset_id` may not be published as verified, if it may not.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::Refused`] naming the check that failed.
    pub fn check_verified(&self, changeset_id: ChangeSetId) -> WorkspaceResult<()> {
        let changeset = self.changeset(changeset_id)?;
        if changeset.status != ChangeSetStatus::Reviewed {
            return Err(refused(
                "only a change set a verifier has passed is published: verify it first",
            ));
        }
        let verdicts =
            oath_store::repository::changeset::verifications(&self.db.reader()?, changeset_id)?;
        if verdicts.last().map(|v| v.verdict) != Some(oath_core::workspace::Verdict::Pass) {
            return Err(refused(
                "the change set's latest verdict is a fail: a later verifier found it wanting",
            ));
        }
        let now = self.judged_revision(changeset.target_workspace_id)?;
        if changeset.reviewed_revision.as_deref() != Some(now.as_str()) {
            return Err(refused(
                "the workspace has changed since the change set was verified: verify it again",
            ));
        }
        Ok(())
    }

    /// [`WorkspaceService::publish`], stopping after `files` files with the
    /// journal left open, as a crash would leave it. For fault injection
    /// (recovery changes need it); nothing else calls it.
    ///
    /// # Errors
    ///
    /// As for [`WorkspaceService::publish`].
    #[doc(hidden)]
    pub fn publish_interrupted(
        &self,
        authorization: Authorization,
        changeset_id: ChangeSetId,
        caused_by: EventId,
        files: usize,
    ) -> WorkspaceResult<PublishOutcome> {
        let _lock = self.lock_changeset_target(changeset_id)?;
        self.publish_inner(authorization, changeset_id, caused_by, Some(files), None)
    }

    /// [`WorkspaceService::publish`], calling `meddle` with each path just
    /// before it is written, as a person or a process editing the target
    /// mid-publish would. For fault injection: it proves a path changed after
    /// it was judged is not overwritten; nothing else calls it.
    ///
    /// # Errors
    ///
    /// As for [`WorkspaceService::publish`].
    #[doc(hidden)]
    pub fn publish_meddled(
        &self,
        authorization: Authorization,
        changeset_id: ChangeSetId,
        caused_by: EventId,
        meddle: &dyn Fn(&str),
    ) -> WorkspaceResult<PublishOutcome> {
        let _lock = self.lock_changeset_target(changeset_id)?;
        self.publish_inner(authorization, changeset_id, caused_by, None, Some(meddle))
    }

    /// Hold `changeset_id`'s target's publish lock until the returned guard
    /// drops.
    fn lock_changeset_target(&self, changeset_id: ChangeSetId) -> WorkspaceResult<PublishLock> {
        let changeset = self.changeset(changeset_id)?;
        self.lock_target(changeset.target_workspace_id)
    }

    /// Hold `target`'s publish lock until the returned guard drops, waiting
    /// for one another publish holds. Two sessions over one project share one root,
    /// and a person's publish and an agent's can run at once: without it, two
    /// change sets made from one base could both be judged before either writes,
    /// and the later write would overwrite the earlier. An advisory lock on a file
    /// in the host's state, so every publish of this host's, and of any host
    /// sharing its state directory, takes it; the operating system releases it with
    /// the process that held it, so a crash leaves nothing locked.
    fn lock_target(&self, target: WorkspaceId) -> WorkspaceResult<PublishLock> {
        let file = lock_file(&self.locks.join(format!("{target}.lock")))?;
        Ok(PublishLock { _held: file })
    }

    fn publish_inner(
        &self,
        authorization: Authorization,
        changeset_id: ChangeSetId,
        caused_by: EventId,
        stop_after: Option<usize>,
        meddle: Option<&dyn Fn(&str)>,
    ) -> WorkspaceResult<PublishOutcome> {
        authorization.require(&[publish_capability()])?;
        let context = *authorization.context();
        let binding = context
            .operation
            .ok_or_else(|| refused("a publish belongs to an operation"))?;
        let by = Attribution {
            principal_id: context.principal_id,
            session_id: Some(context.session_id),
            task_id: Some(context.task_id),
            agent_id: Some(context.agent_id),
        };

        let changeset = self.changeset(changeset_id)?;
        if !matches!(
            changeset.status,
            ChangeSetStatus::Created | ChangeSetStatus::Reviewed
        ) {
            return Err(refused("the change set is not waiting to be published"));
        }
        let target = self.live(changeset.target_workspace_id)?;
        // Authority to publish is authority over the workspace written into:
        // a grant scoped to one workspace must not publish into another.
        if context.workspace_id != target.id {
            return Err(refused(
                "the authorization is for a different workspace than the change set's target",
            ));
        }
        // A change set never carries a protected path into its target: a
        // `.git` or a `.oath` is no change set's path at all
        // (`check_workspace_path`), and a path the target's policy classifies
        // is refused here, as classified when the publish runs. It reaches a
        // root only through the file tools, under
        // `workspace.protected_path_write`. And a secret path, which no change
        // set carries: one named by a change set made before the path was
        // secret.
        let secret = self.secret_paths(&changeset)?;
        if let Some(first) = secret.first() {
            return Err(refused(&format!(
                "the change set changes {first}{}, which the workspace takes for a secret path; \
                 a change set never carries a secret path, which a person writes",
                if secret.len() > 1 {
                    format!(" and {} more", secret.len() - 1)
                } else {
                    String::new()
                }
            )));
        }
        // Nor an editor's settings, the fourth fixed kind, whatever the
        // target's policy files say: they run on the person's machine when
        // the folder is opened, and reach a root only through the file
        // tools, under `workspace.protected_path_write`.
        let editors: Vec<&str> = changeset
            .file_changes
            .iter()
            .map(|change| change.path.as_str())
            .filter(|path| crate::protected::editor_configuration(path).is_some())
            .collect();
        if let Some(first) = editors.first() {
            return Err(refused(&format!(
                "the change set changes {first}{}, an editor's settings, which run on the \
                 person's machine when the folder is opened; a change set never publishes one, \
                 which is written through the file tools under workspace.protected_path_write",
                if editors.len() > 1 {
                    format!(" and {} more", editors.len() - 1)
                } else {
                    String::new()
                }
            )));
        }
        let (classified, configuration) = self.classified_paths(&changeset)?;
        if let Some(first) = classified.first()
            && configuration
        {
            return Err(refused(&format!(
                "the change set changes {first}, part of the person's own oath configuration, \
                 which no agent writes and no change set carries; they change it themselves"
            )));
        }
        if let Some(first) = classified.first() {
            return Err(refused(&format!(
                "the change set changes {first}{}, which the workspace's policy classifies as \
                 protected; a change set never publishes a protected path, which is written \
                 through the file tools under workspace.protected_path_write",
                if classified.len() > 1 {
                    format!(" and {} more", classified.len() - 1)
                } else {
                    String::new()
                }
            )));
        }
        let dir = self.directory(&target);
        // Nor does one change, or complete, a directory git takes as a
        // repository without any `.git`, whose `config` git runs when a
        // person types a git command there: git metadata whatever it is
        // named.
        if let Some(repository) = crate::protected::repository_written(
            &dir,
            changeset
                .file_changes
                .iter()
                .map(|change| change.path.as_str()),
        ) {
            return Err(refused(&format!(
                "the change set changes {repository}, which git takes as a repository, or \
                 makes it one; a change set never publishes git metadata"
            )));
        }
        // The journal's identity is chosen first: the publish's correlation is
        // made from it, and a conflict found before any journal is written is
        // still one publish's event.
        let journal_id: PublishJournalId = self.writer.ids().next();
        let publish = PublishTag::new(journal_id, target.id);

        let executable_changes = self.executable_changes(&changeset)?;
        let dispositions = dispositions(
            &handles::Tree::open(&dir)?,
            &changeset,
            &executable_changes,
            self.bounds,
        )?;
        let foreign = foreign_paths(&changeset, &dispositions);
        if !foreign.is_empty() {
            self.commit(
                publish.event(self.event_builder(
                    StreamRef::workspace(changeset.source_workspace_id),
                    DomainEvent::ChangeSetConflicted(ChangeSetConflicted::new(
                        changeset_id,
                        None,
                        &foreign,
                    )),
                    &by,
                    Some(caused_by),
                )),
                vec![StateMutation::ConflictChangeSet {
                    changeset_id,
                    journal_id: None,
                }],
            )?;
            return Ok(PublishOutcome::Conflicted { paths: foreign });
        }

        // What is there now, kept before anything changes, each file read
        // from one handle, never through a link.
        let tree = handles::Tree::open(&dir)?;
        let mut backups = Vec::with_capacity(changeset.file_changes.len());
        for change in &changeset.file_changes {
            let (backup_artifact_id, mode) = match tree.reach(&change.path)? {
                Reached::Real(FileState::File { .. }) => {
                    match tree.read(&change.path, MAX_CHANGESET_BYTES as u64)? {
                        Some((bytes, mode)) => (
                            Some(self.store_durable(
                                &bytes,
                                ArtifactKind::Blob,
                                "application/octet-stream",
                            )?),
                            Some(mode & MODE_BITS),
                        ),
                        None => (None, None),
                    }
                }
                _ => (None, None),
            };
            backups.push(PublishBackup {
                path: change.path.clone(),
                backup_artifact_id,
                mode,
            });
        }
        let journal = PublishJournal {
            id: journal_id,
            changeset_id,
            target_workspace_id: target.id,
            operation_id: binding.operation_id,
            backups,
            status: PublishJournalStatus::Open,
            started_at: self.clock.now(),
            ended_at: None,
        };
        self.commit(
            publish.event(self.event_builder(
                StreamRef::workspace(changeset.source_workspace_id),
                DomainEvent::ChangeSetPublishStarted(ChangeSetPublishStarted {
                    changeset_id,
                    journal_id: journal.id,
                    operation_id: binding.operation_id,
                }),
                &by,
                Some(caused_by),
            )),
            vec![StateMutation::StartPublish(Box::new(journal.clone()))],
        )?;
        let order = application_order(&changeset);
        // The journal open, and no file written; a full disk here is the
        // first write's, undone as one is below.
        if let Err(error) = journal_opened() {
            tracing::warn!(%error, "a publish could not begin writing; undoing the publish");
            let first = order
                .first()
                .map(|index| changeset.file_changes[*index].path.clone());
            return self.write_failed(&changeset, &journal, &by, first, error);
        }

        let mut written = 0;
        for index in order {
            if dispositions[index] != Disposition::Unwritten {
                continue;
            }
            if stop_after == Some(written) {
                return Ok(PublishOutcome::Interrupted);
            }
            let change = &changeset.file_changes[index];
            if let Some(meddle) = meddle {
                meddle(&change.path);
            }
            if let Err(error) = self.apply(&tree, change, executable_changes[index]) {
                // Undone here, where it failed, rather than left for a recovery
                // that would meet the same failure.
                tracing::warn!(%error, "a publish write failed; undoing the publish");
                return self.write_failed(
                    &changeset,
                    &journal,
                    &by,
                    Some(change.path.clone()),
                    error,
                );
            }
            written += 1;
            // A file written, the journal still open: `#n` is after the nth.
            oath_core::failpoint!("publish.file_written");
        }
        self.complete(&changeset, &journal, &by, None)?;
        Ok(PublishOutcome::Published)
    }

    /// A publish whose write of `path` failed with `error`, undone where it
    /// failed: reported as a conflict at that path, or, where the disk had no
    /// room, as the disk's own error, the change set undone either way.
    fn write_failed(
        &self,
        changeset: &WorkspaceChangeSet,
        journal: &PublishJournal,
        by: &Attribution,
        path: Option<String>,
        error: WorkspaceError,
    ) -> WorkspaceResult<PublishOutcome> {
        let undone = self.undo(changeset, journal, by, path.into_iter().collect(), None)?;
        if is_full_disk(&error) {
            return Err(error);
        }
        Ok(undone)
    }

    /// Finish or undo an interrupted publish, its ending caused by `caused_by`,
    /// the host's recovery.
    fn reconcile(
        &self,
        journal: &PublishJournal,
        by: &Attribution,
        caused_by: Option<EventId>,
    ) -> WorkspaceResult<PublishOutcome> {
        let changeset = self.changeset(journal.changeset_id)?;
        let target = self.get(journal.target_workspace_id)?;
        let dir = self.directory(&target);
        let tree = handles::Tree::open(&dir)?;
        tree.remove_temporaries(changeset.file_changes.iter().map(|c| c.path.as_str()));
        // A source whose base cannot be read leaves the executable bits as
        // the target has them; it does not leave the journal open.
        let executable_changes = self.executable_changes(&changeset).unwrap_or_else(|error| {
            tracing::warn!(%error, "a change set's base cannot be read; keeping target modes");
            vec![false; changeset.file_changes.len()]
        });
        let dispositions = dispositions(
            &handles::Tree::open(&dir)?,
            &changeset,
            &executable_changes,
            self.bounds,
        )?;
        let mut foreign = foreign_paths(&changeset, &dispositions);

        if foreign.is_empty() {
            let mut failed = None;
            for index in application_order(&changeset) {
                if dispositions[index] != Disposition::Unwritten {
                    continue;
                }
                let change = &changeset.file_changes[index];
                if let Err(error) = self.apply(&tree, change, executable_changes[index]) {
                    tracing::warn!(%error, "an interrupted publish cannot be completed; undoing it");
                    failed = Some(change.path.clone());
                    break;
                }
            }
            match failed {
                None => {
                    self.complete(&changeset, journal, by, caused_by)?;
                    return Ok(PublishOutcome::Published);
                }
                Some(path) => foreign.push(path),
            }
        }
        self.undo(&changeset, journal, by, foreign, caused_by)
    }

    /// Restore what this publish wrote, and nothing else, then record the
    /// change set `CONFLICTED` over `paths` and close the journal.
    ///
    /// A path that matches neither side is someone else's, and is left as
    /// they left it. Files written are restored before files deleted, so that
    /// a file standing where a directory was is gone before the directory's
    /// files come back.
    fn undo(
        &self,
        changeset: &WorkspaceChangeSet,
        journal: &PublishJournal,
        by: &Attribution,
        paths: Vec<String>,
        caused_by: Option<EventId>,
    ) -> WorkspaceResult<PublishOutcome> {
        let target = self.get(journal.target_workspace_id)?;
        let dir = self.directory(&target);
        let unchanged = vec![false; changeset.file_changes.len()];
        let dispositions = dispositions(
            &handles::Tree::open(&dir)?,
            changeset,
            &unchanged,
            self.bounds,
        )?;
        let backup_of = |path: &str| journal.backups.iter().find(|b| b.path == path);
        let written: Vec<&FileChange> = changeset
            .file_changes
            .iter()
            .zip(&dispositions)
            .filter(|(_, d)| **d == Disposition::Written)
            .map(|(c, _)| c)
            .collect();

        // Restored through handles too: what this publish wrote goes back,
        // and nothing is restored through a link.
        let tree = handles::Tree::open(&dir)?;
        for change in written.iter().filter(|c| c.kind != FileChangeKind::Deleted) {
            match backup_of(&change.path).and_then(|b| b.backup_artifact_id.map(|id| (id, b.mode)))
            {
                Some((artifact_id, mode)) => {
                    let content = self.artifacts.get(artifact_id)?;
                    let mode = restored_mode(mode);
                    tree.write_replacing(&change.path, &content, |c| mode.bits(c), |_| Ok(()))?;
                }
                None => tree.remove_file(&change.path, |_| Ok(()))?,
            }
        }
        for change in written.iter().filter(|c| c.kind == FileChangeKind::Deleted) {
            let Some((artifact_id, mode)) =
                backup_of(&change.path).and_then(|b| b.backup_artifact_id.map(|id| (id, b.mode)))
            else {
                // It was already gone when the publish began.
                continue;
            };
            let content = self.artifacts.get(artifact_id)?;
            let mode = restored_mode(mode);
            tree.write_replacing(&change.path, &content, |c| mode.bits(c), |_| Ok(()))?;
        }

        let publish = PublishTag::new(journal.id, journal.target_workspace_id);
        self.commit(
            publish.event(self.event_builder(
                StreamRef::workspace(changeset.source_workspace_id),
                DomainEvent::ChangeSetConflicted(ChangeSetConflicted::new(
                    changeset.id,
                    Some(journal.id),
                    &paths,
                )),
                by,
                caused_by,
            )),
            vec![StateMutation::ConflictChangeSet {
                changeset_id: changeset.id,
                journal_id: Some(journal.id),
            }],
        )?;
        Ok(PublishOutcome::Conflicted { paths })
    }

    fn complete(
        &self,
        changeset: &WorkspaceChangeSet,
        journal: &PublishJournal,
        by: &Attribution,
        caused_by: Option<EventId>,
    ) -> WorkspaceResult<()> {
        let publish = PublishTag::new(journal.id, journal.target_workspace_id);
        self.commit(
            publish.event(self.event_builder(
                StreamRef::workspace(changeset.source_workspace_id),
                DomainEvent::ChangeSetPublished(ChangeSetPublished {
                    changeset_id: changeset.id,
                    journal_id: journal.id,
                }),
                by,
                caused_by,
            )),
            vec![StateMutation::CompletePublish {
                changeset_id: changeset.id,
                journal_id: journal.id,
            }],
        )?;
        Ok(())
    }

    /// For each change, whether it changes the file's executable bit from its
    /// base, read from the source view's base manifest. An addition always
    /// sets it, and a deletion has none.
    fn executable_changes(&self, changeset: &WorkspaceChangeSet) -> WorkspaceResult<Vec<bool>> {
        let source = self.get(changeset.source_workspace_id)?;
        let base = self.base_manifest(&source)?;
        Ok(changeset
            .file_changes
            .iter()
            .map(|change| match change.kind {
                FileChangeKind::Added => true,
                FileChangeKind::Deleted => false,
                FileChangeKind::Modified => base
                    .files
                    .get(&change.path)
                    .is_none_or(|entry| Some(entry.executable) != change.executable),
            })
            .collect())
    }

    /// Write one change into the target, through handles, looking again at
    /// what is there immediately before the rename or removal that changes
    /// it: a path changed since the publish judged it is not overwritten, and
    /// the publish is undone as a conflict.
    ///
    /// A deletion removes the file. A write replaces it through a temporary
    /// file, first removing a directory the change set's deletions emptied:
    /// one with anything else in it fails the write, which the caller undoes.
    fn apply(
        &self,
        tree: &handles::Tree,
        change: &FileChange,
        executable_changed: bool,
    ) -> WorkspaceResult<()> {
        let at_base = |found: &handles::Found| match found {
            handles::Found::File { hash, .. } if Some(hash) == change.base_hash.as_ref() => Ok(()),
            _ => Err(handles::changed(&change.path)),
        };
        if change.kind == FileChangeKind::Deleted {
            return Ok(tree.remove_file(&change.path, at_base)?);
        }
        let artifact_id = change
            .content_artifact_id
            .ok_or_else(|| refused("a change with a target carries its content"))?;
        let content = self.artifacts.get(artifact_id)?;
        // The stored content is checked against the hash the change set was
        // made with, so a damaged artifact is never published.
        if Some(manifest::hash_bytes(&content)) != change.target_hash {
            return Err(refused("stored content no longer matches its change set"));
        }
        let executable = change.executable == Some(true);
        let mode = match tree.find(&change.path)? {
            handles::Found::Directory => {
                tree.remove_empty_dirs(&change.path)?;
                NewMode::Default { executable }
            }
            // The person's permissions stay; only an executable bit the
            // change set changed is changed.
            handles::Found::File { mode, .. } => NewMode::Exact(if executable_changed {
                with_executable(mode & MODE_BITS, executable)
            } else {
                mode & MODE_BITS
            }),
            _ => NewMode::Default { executable },
        };
        let expected = |found: &handles::Found| match change.kind {
            FileChangeKind::Added if *found == handles::Found::Absent => Ok(()),
            FileChangeKind::Added => Err(handles::changed(&change.path)),
            _ => at_base(found),
        };
        tree.write_replacing(&change.path, &content, |c| mode.bits(c), expected)?;
        Ok(())
    }

    // ── Recovery ──────────────────────────────────────────────────────────

    /// Validate every view, reconcile every interrupted publish, and remove
    /// directories no view owns. Run at host start, each change it records
    /// caused by `cause`, the host's recovery.
    ///
    /// A view is ended `LOST` when its directory is gone, and `CORRUPT` only
    /// when its base manifest is definitely missing or does not decode; a
    /// failure to read it is not evidence, and the view is left for the next
    /// start. Recovery never deletes a view's directory: a `CORRUPT` view's
    /// files stay for a person to inspect.
    ///
    /// # Errors
    ///
    /// Returns the first error that stopped it. A journal that could be
    /// neither completed nor undone stays open for the next run.
    pub fn recover(&self, cause: &DeferredCause) -> WorkspaceResult<RecoveryReport> {
        let mut report = RecoveryReport::default();
        for journal in changeset_repo::list_open_journals(&self.db.reader()?)? {
            let principal_id = operation::get(&self.db.reader()?, journal.operation_id)?
                .map(|op| op.principal_id)
                .ok_or_else(|| refused("a journal names an operation that is not stored"))?;
            let by = Attribution {
                principal_id,
                session_id: None,
                task_id: None,
                agent_id: None,
            };
            match self.reconcile(&journal, &by, cause.id()?)? {
                PublishOutcome::Published => report.completed.push(journal.changeset_id),
                _ => report.rolled_back.push(journal.changeset_id),
            }
        }

        let mut owned = BTreeSet::new();
        for view in workspace_repo::list_live_views(&self.db.reader()?)? {
            let dir = self.directory(&view);
            if !dir.is_dir() {
                self.end_recovered(
                    &view,
                    WorkspaceStatus::Lost,
                    "its directory is gone",
                    cause.id()?,
                )?;
                report.lost.push(view.id);
                // Its registration names a directory that will never return.
                self.forget_registration(&view, &dir);
                continue;
            }
            owned.insert(view.id.to_string());
            match self.base_manifest(&view) {
                Ok(_) => {}
                Err(error) if definitely_unreadable(&error) => {
                    self.end_recovered(
                        &view,
                        WorkspaceStatus::Corrupt,
                        "its base manifest is missing or does not decode",
                        cause.id()?,
                    )?;
                    report.corrupt.push(view.id);
                }
                Err(error) => {
                    tracing::warn!(
                        %error,
                        workspace = %view.id,
                        "a view's base manifest could not be read; leaving it for the next start"
                    );
                    report.unverified.push(view.id);
                }
            }
        }
        // A corrupt view's directory is kept, at this start and every later
        // one, until a person removes it.
        for view in
            workspace_repo::list_views_ended_as(&self.db.reader()?, WorkspaceStatus::Corrupt)?
        {
            owned.insert(view.id.to_string());
        }

        for entry in std::fs::read_dir(self.views.join(STAGING))? {
            remove_dir(&entry?.path());
            report.removed_directories += 1;
        }
        for entry in std::fs::read_dir(&self.views)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name != STAGING && !owned.contains(&name) {
                // A worktree view made at its final path by a host that
                // stopped before recording it: its registration goes with it.
                if let Err(error) = git::forget_by_pointer(&entry.path()) {
                    tracing::warn!(%error, "an orphaned worktree registration could not be removed");
                }
                remove_dir(&entry.path());
                report.removed_directories += 1;
            }
        }
        Ok(report)
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    fn live(&self, workspace_id: WorkspaceId) -> WorkspaceResult<Workspace> {
        let workspace = self.get(workspace_id)?;
        if workspace.status.is_terminal() {
            return Err(refused("the workspace has ended"));
        }
        Ok(workspace)
    }

    fn root_of(&self, workspace: &Workspace) -> WorkspaceResult<Workspace> {
        let mut current = workspace.clone();
        while let Some(parent) = current.parent_workspace_id {
            current = self.get(parent)?;
        }
        Ok(current)
    }

    fn base_manifest(&self, view: &Workspace) -> WorkspaceResult<WorkspaceManifest> {
        let artifact_id = view
            .base_manifest_artifact_id
            .ok_or_else(|| refused("a view records its base manifest"))?;
        let bytes = self.artifacts.get(artifact_id)?;
        let manifest: WorkspaceManifest = serde_json::from_slice(&bytes)
            .map_err(|_| refused("the base manifest does not decode"))?;
        manifest.validate().map_err(StoreError::from)?;
        Ok(manifest)
    }

    fn end(
        &self,
        view: &Workspace,
        status: WorkspaceStatus,
        reason: &str,
        by: &Attribution,
        caused_by: Option<EventId>,
    ) -> WorkspaceResult<()> {
        let payload = DomainEvent::WorkspaceEnded(WorkspaceEnded {
            workspace_id: view.id,
            status,
            reason: bounded(reason),
        });
        let event = self.event(StreamRef::workspace(view.id), payload, by, caused_by);
        self.commit(
            event,
            vec![StateMutation::EndWorkspace {
                workspace_id: view.id,
                status,
            }],
        )?;
        Ok(())
    }

    /// End a view a host found broken at start, with no principal, caused by
    /// the host's recovery.
    fn end_recovered(
        &self,
        view: &Workspace,
        status: WorkspaceStatus,
        reason: &str,
        caused_by: Option<EventId>,
    ) -> WorkspaceResult<()> {
        let payload = DomainEvent::WorkspaceEnded(WorkspaceEnded {
            workspace_id: view.id,
            status,
            reason: bounded(reason),
        });
        let mut event = NewEvent::builder(StreamRef::workspace(view.id), self.clock.now(), payload)
            .workspace(view.id);
        if let Some(cause) = caused_by {
            event = event.caused_by(cause);
        }
        let event = event.build();
        self.commit(
            event,
            vec![StateMutation::EndWorkspace {
                workspace_id: view.id,
                status,
            }],
        )?;
        Ok(())
    }

    /// Remove a view's directory, and its worktree registration first, while
    /// its pointer is still there to name it.
    fn remove_view_dir(&self, dir: &Path, backend: WorkspaceBackendKind, root: &Workspace) {
        if backend == WorkspaceBackendKind::GitWorktree
            && let Some(git) = &self.git
            && let Err(error) = git.forget_worktree(&self.directory(root), dir)
        {
            tracing::warn!(%error, "a worktree registration could not be removed");
        }
        remove_dir(dir);
    }

    /// Remove the worktree registration of a view whose directory is gone.
    fn forget_registration(&self, view: &Workspace, dir: &Path) {
        if view.backend != WorkspaceBackendKind::GitWorktree {
            return;
        }
        let Some(git) = &self.git else {
            return;
        };
        let forgotten = self
            .root_of(view)
            .map_err(|e| e.to_string())
            .and_then(|root| {
                git.forget_worktree(&self.directory(&root), dir)
                    .map_err(|e| e.to_string())
            });
        if let Err(error) = forgotten {
            tracing::warn!(%error, "a lost view's worktree registration could not be removed");
        }
    }

    fn store_durable(
        &self,
        bytes: &[u8],
        kind: ArtifactKind,
        mime_type: &str,
    ) -> WorkspaceResult<ArtifactId> {
        // Durable: a change set's content, a view's base and a journal's
        // backups are what a publish writes or undoes, so ordinary retention
        // must not take them while the records that name them are kept.
        let mut request = PutRequest::new(kind, mime_type);
        request.retention_class = RetentionClass::Durable;
        Ok(self.artifacts.put(bytes, request)?.id)
    }

    fn event(
        &self,
        stream: StreamRef,
        payload: DomainEvent,
        by: &Attribution,
        caused_by: Option<EventId>,
    ) -> NewEvent {
        self.event_builder(stream, payload, by, caused_by).build()
    }

    fn event_builder(
        &self,
        stream: StreamRef,
        payload: DomainEvent,
        by: &Attribution,
        caused_by: Option<EventId>,
    ) -> NewEventBuilder {
        let mut event =
            NewEvent::builder(stream, self.clock.now(), payload).principal(by.principal_id);
        if let Some(session_id) = by.session_id {
            event = event.session(session_id);
        }
        if let Some(task_id) = by.task_id {
            event = event.task(task_id);
        }
        if let Some(agent_id) = by.agent_id {
            event = event.agent(agent_id);
        }
        if let Some(cause) = caused_by {
            event = event.caused_by(cause);
        }
        event
    }

    fn commit(&self, event: NewEvent, mutations: Vec<StateMutation>) -> WorkspaceResult<EventId> {
        Ok(self.writer.commit(event, mutations)?.id)
    }
}

/// Where a host whose state directory is `state_dir` keeps `workspace`'s
/// files: its own directory for a project, its view under the state
/// directory otherwise. What [`WorkspaceService::directory`] answers, for a
/// reader that builds no service, `oath doctor`, which must create nothing.
#[must_use]
pub fn workspace_directory(state_dir: &Path, workspace: &Workspace) -> PathBuf {
    directory_in(&state_dir.join("workspaces"), workspace)
}

fn directory_in(views: &Path, workspace: &Workspace) -> PathBuf {
    workspace
        .host_path
        .as_ref()
        .map_or_else(|| views.join(workspace.id.to_string()), PathBuf::from)
}

/// The temporary files an interrupted publish into the workspace at `dir`
/// left beside the paths its change set writes, by their paths under `dir`,
/// changing nothing. Recovery removes them when it finishes or undoes the
/// publish.
///
/// # Errors
///
/// Returns the error opening `dir`.
pub fn publish_temporaries<'p>(
    dir: &Path,
    paths: impl Iterator<Item = &'p str>,
) -> std::io::Result<Vec<String>> {
    Ok(handles::Tree::open(dir)?.temporaries(paths))
}

/// Write `content` to `relative` within the project at `root`, through
/// directory handles: each directory on the way opened without following a
/// link and made where missing, and the file written to a temporary beside
/// it and renamed over it, so a link at the path is replaced, never written
/// through. For a file the host writes into a project for a person to read, as
/// `.oath/extensions.lock` is.
///
/// # Errors
///
/// Returns the I/O error that stopped it: a link on the way, or a directory
/// that could not be made or written.
pub fn write_project_file(root: &Path, relative: &str, content: &[u8]) -> std::io::Result<()> {
    handles::Tree::open(root)?.write_replacing(relative, content, |_| 0o644, |_| Ok(()))
}

/// The regular file at `relative` in the folder at `root`, read through
/// no-follow directory handles, at most `limit` bytes of it: what a
/// project's instruction file is read. Each directory on the way is opened
/// without following a link, from the handle of the one before, and the file
/// itself is opened without following one, so a link anywhere is refused, never
/// followed, as a publish's paths are.
///
/// # Errors
///
/// Returns the I/O error that stopped it other than one of those, such as
/// a folder that cannot be opened or a file that cannot be read.
pub fn read_project_file(
    root: &Path,
    relative: &str,
    limit: u64,
) -> std::io::Result<handles::Bounded> {
    handles::Tree::open(root)?.read_bounded(relative, limit)
}

/// What a project's directory holds, read through handles
/// ([`list_project_dir`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectDirectory {
    /// It, or a directory on the way, does not exist.
    Absent,
    /// It, or a directory on the way, is a link or a file: nothing is
    /// reached through it.
    NotADirectory,
    /// The names of its entries, whatever each is: a caller reads each
    /// through [`read_project_file`], which judges it.
    Entries(Vec<std::ffi::OsString>),
}

/// The entries of the directory at `relative` in the folder at `root`,
/// through no-follow directory handles, as [`read_project_file`] reads a
/// file: each directory on the way, and it, opened without following a
/// link from the handle of the one before. What a project's policy files
/// are listed.
///
/// # Errors
///
/// Returns the I/O error that stopped it, other than one of those.
pub fn list_project_dir(root: &Path, relative: &str) -> std::io::Result<ProjectDirectory> {
    use std::os::unix::ffi::OsStrExt as _;
    let tree = handles::Tree::open(root)?;
    let mut current = rustix::fs::openat(
        tree.root(),
        c".",
        handles::DIRECTORY,
        rustix::fs::Mode::empty(),
    )?;
    for name in relative.split('/').filter(|name| !name.is_empty()) {
        current = match rustix::fs::openat(
            &current,
            name,
            handles::DIRECTORY,
            rustix::fs::Mode::empty(),
        ) {
            Ok(next) => next,
            Err(rustix::io::Errno::NOENT) => return Ok(ProjectDirectory::Absent),
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                return Ok(ProjectDirectory::NotADirectory);
            }
            Err(errno) => return Err(errno.into()),
        };
    }
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(&current)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        names.push(std::ffi::OsStr::from_bytes(name.to_bytes()).to_owned());
    }
    Ok(ProjectDirectory::Entries(names))
}

/// The root for the directory at `dir`, recorded the first time any session
/// opens it (one root per canonical directory).
///
/// A free function because recording a root needs no view directory: a
/// session runtime calls it with the store alone. `by` is absent when nobody
/// can be named yet, as when the session that opens the directory is creating
/// the store's first principal in the same breath.
///
/// # Errors
///
/// Returns [`WorkspaceError::Refused`] for a path that is not a directory or
/// not UTF-8 once made canonical.
pub fn open_root(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    dir: &Path,
    by: Option<&Attribution>,
) -> WorkspaceResult<Workspace> {
    let canonical = std::fs::canonicalize(dir)?;
    if !canonical.is_dir() {
        return Err(refused("a workspace root is a directory"));
    }
    let host_path = canonical
        .to_str()
        .ok_or_else(|| refused("a workspace root's path must be UTF-8"))?
        .to_owned();
    if let Some(root) = workspace_repo::find_root(&db.reader()?, &host_path)? {
        return Ok(root);
    }
    let root = Workspace {
        id: writer.ids().next(),
        backend: WorkspaceBackendKind::HostDirectory,
        host_path: Some(host_path.clone()),
        base_ref: None,
        base_manifest_artifact_id: None,
        parent_workspace_id: None,
        mode: WorkspaceMode::LiveRw,
        owner_agent_id: None,
        status: WorkspaceStatus::Ready,
        created_at: clock.now(),
        ended_at: None,
    };
    let mut event = NewEvent::builder(StreamRef::workspace(root.id), clock.now(), created(&root))
        .workspace(root.id);
    if let Some(by) = by {
        event = event.principal(by.principal_id);
        if let Some(session_id) = by.session_id {
            event = event.session(session_id);
        }
    }
    match writer.commit(
        event.build(),
        vec![StateMutation::InsertWorkspace(Box::new(root.clone()))],
    ) {
        Ok(_) => Ok(root),
        // Another session opened the same directory first; its root is this
        // directory's root.
        Err(StoreError::AlreadyExists { .. }) => {
            workspace_repo::find_root(&db.reader()?, &host_path)?
                .ok_or_else(|| refused("the root was recorded and then could not be read"))
        }
        Err(error) => Err(error.into()),
    }
}

/// Where views are staged before they are moved into place.
const STAGING: &str = ".staging";

fn created(workspace: &Workspace) -> DomainEvent {
    DomainEvent::WorkspaceCreated(WorkspaceCreated::from(workspace))
}

/// A walk's error as a workspace error: one past its bounds refused, saying
/// which bound it passed and that the folder is too large to `what` whole,
/// never taken for a whole copy or manifest; any other the I/O error it is.
fn walked(error: std::io::Error, what: &str) -> WorkspaceError {
    match walk::TooLarge::of(&error) {
        Some(too_large) => WorkspaceError::Refused {
            reason: format!("the folder is too large to {what} whole: {}", too_large.0),
        },
        None => error.into(),
    }
}

/// Git did not say what it ignores, so nothing is taken for whole.
fn unanswered(error: git::GitError) -> WorkspaceError {
    WorkspaceError::Refused {
        reason: format!("what Git ignores could not be read: {error}"),
    }
}

/// An advisory lock on the file at `path`, made if absent, taken
/// exclusively and waited on: a publish's lock on its target, and a scan's
/// and a restore's on each folder they hold.
pub(crate) fn lock_file(path: &Path) -> std::io::Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
        .map_err(std::io::Error::from)?;
    Ok(file)
}

fn refused(reason: &str) -> WorkspaceError {
    WorkspaceError::Refused {
        reason: reason.to_owned(),
    }
}

fn bounded(reason: &str) -> String {
    crate::capability::truncate_on_char_boundary(reason, MAX_REASON_BYTES).to_owned()
}

/// Remove a workspace directory. A read-only snapshot's directories are made
/// writable again first, since a directory without its write bit cannot have
/// its entries removed.
fn remove_dir(dir: &Path) {
    if let Err(error) = remove_whole(dir) {
        tracing::warn!(%error, "a workspace directory could not be removed");
    }
}

/// Remove `dir` and all in it, a folder a process could write: one it left
/// unwritable is made writable first ([`make_removable`]). One already gone is
/// removed.
///
/// # Errors
///
/// Returns the I/O error that stopped it.
pub fn remove_whole(dir: &Path) -> std::io::Result<()> {
    let removed = match std::fs::remove_dir_all(dir) {
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            make_writable(dir);
            std::fs::remove_dir_all(dir)
        }
        other => other,
    };
    match removed {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Take the write bits from every file and directory under `dir`, and from
/// `dir`, following no link: walked as the host walks any tree a process can
/// write ([`walk`]), each file's mode changed through a handle that names it
/// and no link put there since, and each directory's through its own handle
/// once its entries are done. A walk past its bounds fails, so no view is
/// recorded read-only that is not.
fn make_read_only(dir: &Path, bounds: walk::Bounds) -> std::io::Result<()> {
    let tree = handles::Tree::open(dir)?;
    let start = rustix::fs::openat(
        tree.root(),
        c".",
        handles::DIRECTORY,
        rustix::fs::Mode::empty(),
    )?;
    let mut budget = walk::Budget::new(bounds);
    walk::walk(
        "read-only",
        &tree,
        start,
        PathBuf::new(),
        PathBuf::new(),
        false,
        &mut budget,
        &mut ReadOnly,
    )?;
    match budget.stopped() {
        None => Ok(()),
        Some(partial) => Err(walk::TooLarge(partial).into_io()),
    }
}

/// A walk taking the write bits away.
struct ReadOnly;

impl walk::Visitor for ReadOnly {
    fn left(&mut self, shown: &Path, dir: &std::os::fd::OwnedFd) -> std::io::Result<()> {
        let mode = rustix::fs::fstat(dir)?.st_mode & MODE_BITS;
        rustix::fs::fchmod(dir, rustix::fs::Mode::from_raw_mode(mode & !0o222))
            .map_err(|errno| walk::at(shown, errno.into()))
    }

    fn file(
        &mut self,
        dir: &std::os::fd::OwnedFd,
        name: &std::ffi::OsStr,
        shown: &Path,
        _budget: &mut walk::Budget,
    ) -> std::io::Result<()> {
        // A file swapped for anything else since it was judged is left as
        // it is: its mode is not the host's to change.
        if let Some((handle, mode)) =
            walk::path_handle(dir, name, rustix::fs::FileType::RegularFile)
                .map_err(|e| walk::at(shown, e))?
        {
            walk::chmod_held(&handle, mode & !0o222).map_err(|e| walk::at(shown, e))?;
        }
        Ok(())
    }

    fn other(&mut self, _shown: &Path) -> std::io::Result<()> {
        Ok(())
    }
}

/// Give every directory under `dir`, and `dir`, back its owner's bits, so it
/// can be emptied. Best effort: what cannot be changed is left for the
/// removal to report.
fn make_writable(dir: &Path) {
    if let Err(error) = make_removable(dir) {
        tracing::warn!(%error, "a workspace directory could not be made writable to remove it");
    }
}

/// Copy the folder at `from` into `to`, a directory this makes and which
/// must not exist yet, as a copy view is made of its parent (`copy`), within
/// the host's bounds ([`walk::Bounds::HOST`]): for a command the host runs
/// for itself over a copy of a folder a process could write, an evaluation's
/// command-exit oracle.
///
/// What is copied is what a view receives. Directories, and regular files
/// with their modes, each file opened from its directory's handle without
/// following a link and without blocking, judged a regular file on that
/// handle, and copied at most to its size when opened. A link is copied as a
/// link to the same target, never followed, so a link pointing out of the
/// folder copies nothing of the host's, and inside a sandbox it points at
/// whatever the sandbox shows there. A FIFO, a socket or a device is not
/// copied, and is neither opened nor waited on, so one swapped in while the
/// copy runs is passed by. Anything named `.git` or `.oath`, at any depth, is
/// left out, as a view has none, and a secret path of the built-in list is
/// carried as an empty file, as a sandbox masks one for an agent's process.
///
/// # Errors
///
/// [`walk::TooLarge`] as an I/O error ([`walk::TooLarge::of`]) past the
/// host's bounds, and otherwise the I/O error that stopped the copy, naming
/// the entry: a directory or file the host cannot open, among them. A
/// partial copy is left for the caller to remove.
pub fn copy_folder(from: &Path, to: &Path) -> std::io::Result<()> {
    copy_folder_within(from, to, walk::Bounds::HOST)
}

/// [`copy_folder`] within `bounds`.
fn copy_folder_within(from: &Path, to: &Path, bounds: walk::Bounds) -> std::io::Result<()> {
    std::fs::create_dir(to)?;
    copy::copy_within(
        from,
        to,
        copy::Leaving::Nothing,
        bounds,
        &Arc::new(crate::secret_paths::SecretRules::built_in()),
    )
}

/// Give every directory under `dir`, and `dir`, back its owner's bits, so
/// the tree can be removed: a view's removal does this first, and so does
/// a test's fixture before its temporary directory is removed, since a
/// read-only snapshot ([`WorkspaceService::create_view`] under
/// `SNAPSHOT_RO`) or a directory a process made unreadable cannot have its
/// entries removed, and a removal that cannot enter one fails silently.
///
/// Walked as the host walks any tree a process can write ([`walk`]): each
/// directory opened from its parent's handle without following a link, and its
/// mode changed through a handle that names it, never by a name a link could
/// have been put at, so a link in the tree, or one swapped in while it is
/// walked, gives nothing outside it its bits. A file's mode is not changed:
/// removing a file needs only its directory's write bit. Bounded as every such
/// walk is ([`walk::Bounds::HOST`]).
///
/// # Errors
///
/// When `dir` or a directory under it cannot be opened or have its mode
/// changed, or the walk stopped at its bounds.
pub fn make_removable(dir: &Path) -> std::io::Result<()> {
    let parent = dir.parent().unwrap_or(dir);
    let name = dir.file_name().unwrap_or_default();
    let parent = rustix::fs::open(
        parent,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    let Some(start) = walk::Visitor::unreadable(&mut Writable, &parent, name, Path::new(""))?
    else {
        return Ok(());
    };
    let tree = handles::Tree::open(dir)?;
    let mut budget = walk::Budget::new(walk::Bounds::HOST);
    walk::walk(
        "writable",
        &tree,
        start,
        PathBuf::new(),
        PathBuf::new(),
        false,
        &mut budget,
        &mut Writable,
    )?;
    match budget.stopped() {
        None => Ok(()),
        Some(partial) => Err(walk::TooLarge(partial).into_io()),
    }
}

/// A walk giving each directory its owner's bits back.
struct Writable;

impl walk::Visitor for Writable {
    fn entered(&mut self, shown: &Path, dir: &std::os::fd::OwnedFd) -> std::io::Result<()> {
        let mode = rustix::fs::fstat(dir)?.st_mode & MODE_BITS;
        if mode & 0o700 != 0o700 {
            rustix::fs::fchmod(dir, rustix::fs::Mode::from_raw_mode(mode | 0o700))
                .map_err(|errno| walk::at(shown, errno.into()))?;
        }
        Ok(())
    }

    fn unreadable(
        &mut self,
        parent: &std::os::fd::OwnedFd,
        name: &std::ffi::OsStr,
        shown: &Path,
    ) -> std::io::Result<Option<std::os::fd::OwnedFd>> {
        let Some((handle, mode)) = walk::path_handle(parent, name, rustix::fs::FileType::Directory)
            .map_err(|e| walk::at(shown, e))?
        else {
            return Ok(None);
        };
        walk::chmod_held(&handle, mode | 0o700).map_err(|e| walk::at(shown, e))?;
        // Opened again through the handle itself, so it is the directory
        // whose bits were given and no other put at its name since.
        rustix::fs::openat(&handle, c".", handles::DIRECTORY, rustix::fs::Mode::empty())
            .map(Some)
            .map_err(|errno| walk::at(shown, errno.into()))
    }

    fn file(
        &mut self,
        _dir: &std::os::fd::OwnedFd,
        _name: &std::ffi::OsStr,
        _shown: &Path,
        _budget: &mut walk::Budget,
    ) -> std::io::Result<()> {
        Ok(())
    }

    fn other(&mut self, _shown: &Path) -> std::io::Result<()> {
        Ok(())
    }
}

/// Whether a failure to read a view's base manifest says the manifest itself
/// is gone or damaged, which is what makes a view `CORRUPT`. A permission or an
/// I/O failure says nothing about the manifest, and is not evidence.
fn definitely_unreadable(error: &WorkspaceError) -> bool {
    match error {
        // No manifest recorded, or one that does not decode.
        WorkspaceError::Refused { .. } | WorkspaceError::Unpublishable { .. } => true,
        WorkspaceError::Store(store) => match store {
            StoreError::NotFound { .. }
            | StoreError::ArtifactCorrupt { .. }
            | StoreError::ArtifactPurged { .. }
            | StoreError::Domain(_) => true,
            StoreError::Io { source, .. } => source.kind() == std::io::ErrorKind::NotFound,
            _ => false,
        },
        _ => false,
    }
}

/// The most a change set holds in memory while it is made: its files' new
/// contents and the bases its diff is shown against, together. **Provisional**:
/// far above a change a person reviews, far below what would trouble a host; a
/// change set over it is refused as unpublishable, saying so, rather than read
/// whole.
pub const MAX_CHANGESET_BYTES: usize = 64 * 1024 * 1024;

/// The permission bits a publish reads and writes: the file mode without its
/// type.
const MODE_BITS: u32 = 0o7777;

/// One publish's tag on its events: the correlation every one of them carries,
/// made from the journal's identity, and the target as the workspace they
/// concern.
#[derive(Debug, Clone, Copy)]
struct PublishTag {
    correlation: CorrelationId,
    target: WorkspaceId,
}

impl PublishTag {
    const fn new(journal_id: PublishJournalId, target: WorkspaceId) -> Self {
        Self {
            correlation: CorrelationId::from_uuid(journal_id.as_uuid()),
            target,
        }
    }

    fn event(self, builder: NewEventBuilder) -> NewEvent {
        builder
            .correlated_with(self.correlation)
            .workspace(self.target)
            .build()
    }
}

/// Where one path of a change set stands in the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Disposition {
    /// Still at its base: safe to write.
    Unwritten,
    /// Already at its desired content.
    Written,
    /// At neither: someone else's change, a conflict.
    Foreign,
}

/// Every change's disposition. Deletions are judged first, because what they
/// remove is what the other changes may stand on: a file the change set
/// deletes may be where a directory goes, and a directory its deletions empty
/// may be where a file goes.
///
/// `executable_changes` says, per change, whether the change set changed the
/// file's executable bit; one it did not change is not part of whether the
/// file is already written, because a publish keeps the target's own.
fn dispositions(
    tree: &handles::Tree,
    changeset: &WorkspaceChangeSet,
    executable_changes: &[bool],
    bounds: walk::Bounds,
) -> std::io::Result<Vec<Disposition>> {
    let changes = &changeset.file_changes;
    let mut out = vec![Disposition::Foreign; changes.len()];
    let mut removed = BTreeSet::new();
    for (index, change) in changes.iter().enumerate() {
        if change.kind != FileChangeKind::Deleted {
            continue;
        }
        out[index] = match tree.reach(&change.path)? {
            Reached::ThroughOther => Disposition::Foreign,
            // Nothing can be at a path whose parent is a file.
            Reached::ThroughFile(_) | Reached::Real(FileState::Absent) => Disposition::Written,
            Reached::Real(FileState::File { hash, .. })
                if Some(&hash) == change.base_hash.as_ref() =>
            {
                Disposition::Unwritten
            }
            Reached::Real(_) => Disposition::Foreign,
        };
        if out[index] != Disposition::Foreign {
            removed.insert(change.path.clone());
        }
    }
    for (index, change) in changes.iter().enumerate() {
        if change.kind == FileChangeKind::Deleted {
            continue;
        }
        let state = match tree.reach(&change.path)? {
            Reached::Real(state) => state,
            Reached::ThroughFile(file) if removed.contains(&file) => FileState::Absent,
            Reached::ThroughFile(_) | Reached::ThroughOther => {
                out[index] = Disposition::Foreign;
                continue;
            }
        };
        out[index] = match state {
            FileState::File { hash, executable }
                if Some(&hash) == change.target_hash.as_ref()
                    && (!executable_changes[index] || Some(executable) == change.executable) =>
            {
                Disposition::Written
            }
            FileState::File { hash, .. }
                if change.kind == FileChangeKind::Modified
                    && Some(&hash) == change.base_hash.as_ref() =>
            {
                Disposition::Unwritten
            }
            FileState::Absent if change.kind == FileChangeKind::Added => Disposition::Unwritten,
            FileState::Directory
                if change.kind == FileChangeKind::Added
                    && vacated(tree, &change.path, &removed, bounds)? =>
            {
                Disposition::Unwritten
            }
            _ => Disposition::Foreign,
        };
    }
    Ok(out)
}

/// Whether the directory at `relative` holds nothing but directories and
/// files in `removed`, so the change set's own deletions leave it empty:
/// walked as the host walks any tree a process can write, through handles
/// and within its bounds ([`walk`]), a link, anything that is not a regular
/// file, a name that is not UTF-8, and a walk that could not finish each
/// leaving it not vacated.
fn vacated(
    tree: &handles::Tree,
    relative: &str,
    removed: &BTreeSet<String>,
    bounds: walk::Bounds,
) -> std::io::Result<bool> {
    let Some(start) = tree.directory(relative)? else {
        return Ok(false);
    };
    let mut vacating = Vacating {
        removed,
        kept: false,
    };
    let mut budget = walk::Budget::new(bounds);
    walk::walk(
        "vacated",
        tree,
        start,
        PathBuf::from(relative),
        PathBuf::from(relative),
        false,
        &mut budget,
        &mut vacating,
    )?;
    Ok(!vacating.kept && budget.stopped().is_none())
}

/// A walk finding whether a directory's every file is removed.
struct Vacating<'a> {
    removed: &'a BTreeSet<String>,
    kept: bool,
}

impl walk::Visitor for Vacating<'_> {
    fn admit(&mut self, name: &std::ffi::OsStr, _shown: &Path) -> walk::Admit {
        if name.to_str().is_none() {
            walk::Admit::Other
        } else {
            walk::Admit::Judge
        }
    }

    fn file(
        &mut self,
        _dir: &std::os::fd::OwnedFd,
        _name: &std::ffi::OsStr,
        shown: &Path,
        _budget: &mut walk::Budget,
    ) -> std::io::Result<()> {
        if !self.removed.contains(&manifest::written(shown)) {
            self.kept = true;
        }
        Ok(())
    }

    fn other(&mut self, _shown: &Path) -> std::io::Result<()> {
        self.kept = true;
        Ok(())
    }

    fn done(&self) -> bool {
        self.kept
    }
}

/// The point after a publish's journal opened and before its first file
/// is written (`publish.journal_opened`): an abort, or a full disk, which
/// refuses the publish as a full disk at its first write would.
fn journal_opened() -> WorkspaceResult<()> {
    oath_core::failpoint!(
        "publish.journal_opened",
        |injected: oath_core::failpoint::Injected| {
            WorkspaceError::Io(injected.io_error("publish.journal_opened"))
        }
    );
    Ok(())
}

/// Whether `error` is a disk with no room, which a publish says as itself
/// rather than as a conflict.
fn is_full_disk(error: &WorkspaceError) -> bool {
    let kind = match error {
        WorkspaceError::Io(io) => io.kind(),
        WorkspaceError::Store(oath_store::StoreError::Io { source, .. }) => source.kind(),
        _ => return false,
    };
    matches!(
        kind,
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
    )
}

/// The order changes are applied in: every deletion, then every write, each in
/// path order.
fn application_order(changeset: &WorkspaceChangeSet) -> Vec<usize> {
    let changes = &changeset.file_changes;
    let deletions = (0..changes.len()).filter(|i| changes[*i].kind == FileChangeKind::Deleted);
    let writes = (0..changes.len()).filter(|i| changes[*i].kind != FileChangeKind::Deleted);
    deletions.chain(writes).collect()
}

fn foreign_paths(changeset: &WorkspaceChangeSet, dispositions: &[Disposition]) -> Vec<String> {
    changeset
        .file_changes
        .iter()
        .zip(dispositions)
        .filter(|(_, d)| **d == Disposition::Foreign)
        .map(|(c, _)| c.path.clone())
        .collect()
}

/// The permissions a file is written with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NewMode {
    /// Exactly these permission bits.
    Exact(u32),
    /// What the host gives a new file, executable where it can be read if
    /// `executable`.
    Default {
        /// Whether to set the executable bits.
        executable: bool,
    },
}

impl NewMode {
    /// The permission bits to give a file the host created with `created`.
    const fn bits(self, created: u32) -> u32 {
        match self {
            Self::Exact(bits) => bits,
            Self::Default { executable: true } => with_executable(created, true),
            Self::Default { executable: false } => created,
        }
    }
}

/// A target's publish lock, held until it drops.
#[derive(Debug)]
struct PublishLock {
    _held: std::fs::File,
}

/// The mode a rollback restores: the one recorded with the backup, or, for a
/// journal written before modes were recorded, the host's default.
const fn restored_mode(mode: Option<u32>) -> NewMode {
    match mode {
        Some(mode) => NewMode::Exact(mode),
        None => NewMode::Default { executable: false },
    }
}

/// `mode` with its executable bits set where it can be read, or cleared.
const fn with_executable(mode: u32, executable: bool) -> u32 {
    if executable {
        mode | ((mode & 0o444) >> 2)
    } else {
        mode & !0o111
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A publish judges a directory its change set's own deletions empty by a
    // walk through real directories within its bounds: one holding a link, one
    // reached through a link, and one past the bounds are none of them taken
    // for empty.
    #[test]
    fn a_directory_is_vacated_only_by_a_whole_walk_through_real_directories() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("gone/sub")).unwrap();
        std::fs::write(root.join("gone/a"), "x").unwrap();
        std::fs::write(root.join("gone/sub/b"), "x").unwrap();
        let tree = handles::Tree::open(root).unwrap();
        let removed: BTreeSet<String> = ["gone/a", "gone/sub/b"].map(String::from).into();
        let host = walk::Bounds::HOST;
        assert!(vacated(&tree, "gone", &removed, host).unwrap());
        let small = walk::Bounds {
            entries: 2,
            ..walk::Bounds::HOST
        };
        assert!(!vacated(&tree, "gone", &removed, small).unwrap());
        std::os::unix::fs::symlink(root.join("gone"), root.join("alias")).unwrap();
        assert!(!vacated(&tree, "alias", &removed, host).unwrap());
        std::os::unix::fs::symlink(outside.path(), root.join("gone/link")).unwrap();
        assert!(!vacated(&tree, "gone", &removed, host).unwrap());
    }

    fn fifo(at: &Path) {
        rustix::fs::mknodat(
            rustix::fs::CWD,
            at,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o644),
            0,
        )
        .unwrap();
    }

    // The copy an evaluator's command runs over copies a link pointing out of
    // the folder as a link, never what it points at, and passes a FIFO by
    // without opening it, so it neither holds a host file nor hangs.
    #[test]
    fn a_command_s_copy_takes_nothing_of_the_host_through_a_link_and_never_waits_on_a_fifo() {
        let from = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let to = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("host-secret"), "the host's").unwrap();
        std::fs::write(from.path().join("lib.rs"), "pub fn one() {}").unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("host-secret"),
            from.path().join("absolute"),
        )
        .unwrap();
        std::os::unix::fs::symlink("../../../host-secret", from.path().join("relative")).unwrap();
        fifo(&from.path().join("pipe"));
        let copy = to.path().join("copy");
        let (from_path, copy_path) = (from.path().to_path_buf(), copy.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(copy_folder(&from_path, &copy_path).map_err(|e| e.to_string()));
        });
        let copied = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the copy never waits on a FIFO");
        copied.unwrap();
        assert_eq!(
            std::fs::read_to_string(copy.join("lib.rs")).unwrap(),
            "pub fn one() {}"
        );
        for (name, target) in [
            ("absolute", outside.path().join("host-secret")),
            ("relative", PathBuf::from("../../../host-secret")),
        ] {
            let link = copy.join(name);
            assert!(
                std::fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "{name} is copied as a link"
            );
            assert_eq!(std::fs::read_link(&link).unwrap(), target);
        }
        assert!(std::fs::symlink_metadata(copy.join("pipe")).is_err());
        let mut held = Vec::new();
        for entry in std::fs::read_dir(&copy).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_file() {
                held.push(std::fs::read_to_string(entry.path()).unwrap());
            }
        }
        assert!(!held.iter().any(|text| text.contains("the host's")));
    }

    // A folder whose entry the host cannot read, or one past the copy's bounds,
    // is refused rather than copied in part, the bound said as one
    // (`walk::TooLarge`), so its caller can tell the folder's own state from a
    // failure of its sandbox.
    #[test]
    fn a_command_s_copy_is_refused_past_its_bounds_or_at_an_unreadable_entry() {
        use std::os::unix::fs::PermissionsExt as _;
        let from = tempfile::tempdir().unwrap();
        let to = tempfile::tempdir().unwrap();
        std::fs::write(from.path().join("a"), "four").unwrap();
        std::fs::write(from.path().join("b"), "five!").unwrap();
        let tight = walk::Bounds {
            bytes: 6,
            ..walk::Bounds::HOST
        };
        let past = copy_folder_within(from.path(), &to.path().join("past"), tight).unwrap_err();
        assert!(walk::TooLarge::of(&past).is_some(), "{past}");

        std::fs::create_dir(from.path().join("locked")).unwrap();
        std::fs::set_permissions(
            from.path().join("locked"),
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        let unreadable = copy_folder(from.path(), &to.path().join("locked")).unwrap_err();
        std::fs::set_permissions(
            from.path().join("locked"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert!(walk::TooLarge::of(&unreadable).is_none(), "{unreadable}");
        assert_eq!(
            unreadable.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{unreadable}"
        );
        // A copy is made only into a directory that is not there yet.
        assert!(copy_folder(from.path(), to.path()).is_err());
    }
}
