//! Workspace isolation: roots, views, change sets, publishing and recovery.
//!
//! # Roots and views
//!
//! A **root** is the `LIVE_RW` view of one host directory, one record per
//! canonical directory, reused by every session on it
//! ([`WorkspaceService::open_root`]). A **view** is an isolated copy of a root
//! or of another view ([`WorkspaceService::create_view`]): a Git worktree when
//! its parent is a Git repository with a commit and host Git is installed, and
//! a copy otherwise (as amended). A view is materialized, its content manifest
//! stored, and only then recorded, so a record never names a directory that
//! does not exist.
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
//! `workspace.publish`, bound to an operation, and then:
//!
//! 1. judges every path against the target as it is now: a path still at its
//!    base is safe, one already at its desired content is applied, and anything
//!    else is a conflict. A conflict now publishes nothing and records
//!    `changeset.conflicted`;
//! 2. stores what is there, and writes the journal with those backups before
//!    any file changes (`changeset.publish.started`);
//! 3. writes each file through a temporary file and a rename, so a file is
//!    always either old or new;
//! 4. records `changeset.published`.
//!
//! An interruption between 2 and 4, a crash or a write that failed, is
//! reconciled by [`WorkspaceService::recover`] (or at once, for a failed
//! write): completed if every file not yet written still matches its base,
//! and otherwise undone from the backups and recorded `CONFLICTED`. Whether a
//! file was written is read from the file, so nothing is recorded per file.
//!
//! A path in the target is followed only through real directories. A link or
//! a file standing where the change set needs a directory makes that path a
//! conflict, so a publish never writes through a link the target gained after
//! the view was made.

mod copy;
pub mod diff;
pub mod git;
pub mod manifest;

use std::collections::BTreeSet;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::artifact::{ArtifactKind, ContentDigest};
use oath_core::capability::Capability;
use oath_core::event::{
    ChangeSetConflicted, ChangeSetCreated, ChangeSetPublishStarted, ChangeSetPublished,
    ChangeSetRejected, DomainEvent, NewEvent, StreamRef, WorkspaceCreated, WorkspaceEnded,
};
use oath_core::ids::{
    AgentId, ArtifactId, ChangeSetId, EventId, PrincipalId, SessionId, TaskId, WorkspaceId,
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
use oath_store::{Database, EventWriter, StateMutation, StoreError};

use crate::broker::CapabilityBroker;
use crate::capability::{Authorization, CapabilityContext};
use crate::error::{CapabilityError, CapabilityResult};
use git::Git;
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
    /// Views whose base manifest could not be read.
    pub corrupt: Vec<WorkspaceId>,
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
fn publish_capability() -> Capability {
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
    git: Option<Git>,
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
        Ok(Self {
            db,
            writer,
            artifacts,
            clock,
            views,
            git: Git::find(),
        })
    }

    /// The same service without host Git, so every view is a copy.
    #[must_use]
    pub fn without_git(mut self) -> Self {
        self.git = None;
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
        workspace
            .host_path
            .as_ref()
            .map_or_else(|| self.views.join(workspace.id.to_string()), PathBuf::from)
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
        if mode == WorkspaceMode::LiveRw {
            return Err(refused("only a root is LIVE_RW"));
        }
        let parent = self.live(parent_id)?;
        let source = self.directory(&parent);
        let id: WorkspaceId = self.writer.ids().next();
        let dir = self.views.join(id.to_string());

        let worktree = self
            .git
            .as_ref()
            .filter(|_| parent.is_root())
            .and_then(|git| git.head(&source).map(|commit| (git, commit)));
        let (backend, commit) = match worktree {
            Some((git, commit)) => {
                // A worktree is registered at its final path, so it is made
                // there; a failure removes it and forgets the registration.
                if let Err(error) = git.materialize(&source, &dir, &commit) {
                    remove_dir(&dir);
                    let _ = git.prune(&source);
                    return Err(error.into());
                }
                (WorkspaceBackendKind::GitWorktree, Some(commit))
            }
            None => {
                let staging = self.views.join(STAGING).join(id.to_string());
                std::fs::create_dir(&staging)?;
                if let Err(error) = copy::copy_tree(&source, &staging) {
                    remove_dir(&staging);
                    return Err(error.into());
                }
                std::fs::rename(&staging, &dir)?;
                (WorkspaceBackendKind::Copy, None)
            }
        };

        let recorded = (|| {
            let manifest = manifest::scan(&dir)?;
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
        let view = self.live(view_id)?;
        if view.is_root() {
            return Err(refused("a root is not discarded"));
        }
        self.end(&view, WorkspaceStatus::Discarded, reason, Some(by))?;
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
        Ok(manifest::revision(&manifest::scan(
            &self.directory(&workspace),
        )?))
    }

    // ── Change sets ───────────────────────────────────────────────────────

    /// Record the changes made in a writable view as a change set to publish
    /// to its parent.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::Refused`] for a view that is not
    /// `OVERLAY_RW` (a snapshot is read-only, and an ephemeral view is not
    /// published), [`WorkspaceError::Unpublishable`] when nothing changed or a
    /// change touches something that is not a regular file, and the error that
    /// stopped it being recorded.
    pub fn finalize(
        &self,
        view_id: WorkspaceId,
        test_artifact_ids: Vec<ArtifactId>,
        by: &Attribution,
    ) -> WorkspaceResult<WorkspaceChangeSet> {
        let view = self.live(view_id)?;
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
        let base = self.base_manifest(&view)?;
        let dir = self.directory(&view);
        let current = manifest::scan(&dir)?;
        if current.others != base.others {
            return Err(WorkspaceError::Unpublishable {
                reason: "a change involves something that is not a regular file, such as a \
                         symbolic link"
                    .to_owned(),
            });
        }

        let paths: BTreeSet<&String> = base.files.keys().chain(current.files.keys()).collect();
        let parent_dir = self.directory(&parent);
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
                    let bytes = std::fs::read(dir.join(path))?;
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
                let bytes = std::fs::read(parent_dir.join(path)).ok()?;
                (manifest::hash_bytes(&bytes) == entry.hash).then_some(bytes)
            });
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
            return Err(WorkspaceError::Unpublishable {
                reason: "nothing changed".to_owned(),
            });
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
            created_at: self.clock.now(),
        };
        self.commit(
            self.event(
                StreamRef::workspace(view.id),
                DomainEvent::ChangeSetCreated(ChangeSetCreated::from(&changeset)),
                by,
                None,
            ),
            vec![StateMutation::InsertChangeSet(Box::new(changeset.clone()))],
        )?;
        Ok(changeset)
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
        self.commit(
            self.event(
                StreamRef::workspace(changeset.source_workspace_id),
                DomainEvent::ChangeSetRejected(ChangeSetRejected {
                    changeset_id,
                    reason: bounded(reason),
                }),
                by,
                None,
            ),
            vec![StateMutation::RejectChangeSet { changeset_id }],
        )?;
        Ok(())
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

    /// Publish a change set into its target, all or nothing (module
    /// documentation).
    ///
    /// `caused_by` is the event the publish follows, normally the
    /// `operation.authorized` the caller journaled for it.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] if `authorization` does not
    /// cover `workspace.publish`, [`WorkspaceError::Refused`] if it is bound to
    /// no operation or the change set cannot be published from where it is,
    /// and the error that stopped it. A write that failed part way has
    /// already been reconciled when this returns.
    pub fn publish(
        &self,
        authorization: Authorization,
        changeset_id: ChangeSetId,
        caused_by: Option<EventId>,
    ) -> WorkspaceResult<PublishOutcome> {
        self.publish_inner(authorization, changeset_id, caused_by, None)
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
        files: usize,
    ) -> WorkspaceResult<PublishOutcome> {
        self.publish_inner(authorization, changeset_id, None, Some(files))
    }

    fn publish_inner(
        &self,
        authorization: Authorization,
        changeset_id: ChangeSetId,
        caused_by: Option<EventId>,
        stop_after: Option<usize>,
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
        let cause = caused_by.unwrap_or(binding.requested_by);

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
        let dir = self.directory(&target);

        let dispositions = changeset
            .file_changes
            .iter()
            .map(|change| disposition(&dir, change))
            .collect::<std::io::Result<Vec<_>>>()?;
        let foreign = foreign_paths(&changeset, &dispositions);
        if !foreign.is_empty() {
            self.commit(
                self.event(
                    StreamRef::workspace(changeset.source_workspace_id),
                    DomainEvent::ChangeSetConflicted(ChangeSetConflicted::new(
                        changeset_id,
                        None,
                        &foreign,
                    )),
                    &by,
                    Some(cause),
                ),
                vec![StateMutation::ConflictChangeSet {
                    changeset_id,
                    journal_id: None,
                }],
            )?;
            return Ok(PublishOutcome::Conflicted { paths: foreign });
        }

        // What is there now, kept before anything changes.
        let mut backups = Vec::with_capacity(changeset.file_changes.len());
        for change in &changeset.file_changes {
            let path = dir.join(&change.path);
            let backup_artifact_id = match manifest::file_state(&path)? {
                FileState::File { .. } => Some(self.store_durable(
                    &std::fs::read(&path)?,
                    ArtifactKind::Blob,
                    "application/octet-stream",
                )?),
                FileState::Absent | FileState::Other => None,
            };
            backups.push(PublishBackup {
                path: change.path.clone(),
                backup_artifact_id,
            });
        }
        let journal = PublishJournal {
            id: self.writer.ids().next(),
            changeset_id,
            target_workspace_id: target.id,
            operation_id: binding.operation_id,
            backups,
            status: PublishJournalStatus::Open,
            started_at: self.clock.now(),
            ended_at: None,
        };
        self.commit(
            self.event(
                StreamRef::workspace(changeset.source_workspace_id),
                DomainEvent::ChangeSetPublishStarted(ChangeSetPublishStarted {
                    changeset_id,
                    journal_id: journal.id,
                    operation_id: binding.operation_id,
                }),
                &by,
                Some(cause),
            ),
            vec![StateMutation::StartPublish(Box::new(journal.clone()))],
        )?;

        let mut written = 0;
        for (change, disposition) in changeset.file_changes.iter().zip(&dispositions) {
            if *disposition != Disposition::Unwritten {
                continue;
            }
            if stop_after == Some(written) {
                return Ok(PublishOutcome::Interrupted);
            }
            if let Err(error) = self.apply(&dir, change) {
                tracing::warn!(%error, "a publish write failed; reconciling");
                return self.reconcile(&journal, &by);
            }
            written += 1;
        }
        self.complete(&changeset, &journal, &by)?;
        Ok(PublishOutcome::Published)
    }

    /// Finish or undo an interrupted publish.
    fn reconcile(
        &self,
        journal: &PublishJournal,
        by: &Attribution,
    ) -> WorkspaceResult<PublishOutcome> {
        let changeset = self.changeset(journal.changeset_id)?;
        let target = self.get(journal.target_workspace_id)?;
        let dir = self.directory(&target);
        let dispositions = changeset
            .file_changes
            .iter()
            .map(|change| disposition(&dir, change))
            .collect::<std::io::Result<Vec<_>>>()?;
        let foreign = foreign_paths(&changeset, &dispositions);

        if foreign.is_empty() {
            for (change, disposition) in changeset.file_changes.iter().zip(&dispositions) {
                if *disposition == Disposition::Unwritten {
                    self.apply(&dir, change)?;
                }
            }
            self.complete(&changeset, journal, by)?;
            return Ok(PublishOutcome::Published);
        }

        // Undo what this publish wrote, and nothing else: a path that matches
        // neither side is someone else's, and is left as they left it.
        let source = self.get(changeset.source_workspace_id)?;
        let base = self.base_manifest(&source)?;
        for (change, disposition) in changeset.file_changes.iter().zip(&dispositions) {
            if *disposition != Disposition::Written {
                continue;
            }
            let backup = journal
                .backups
                .iter()
                .find(|b| b.path == change.path)
                .and_then(|b| b.backup_artifact_id);
            let path = dir.join(&change.path);
            match backup {
                Some(artifact_id) => {
                    let content = self.artifacts.get(artifact_id)?;
                    let executable = base.files.get(&change.path).is_some_and(|e| e.executable);
                    write_replacing(&path, &content, executable)?;
                }
                None => match std::fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                },
            }
        }
        self.commit(
            self.event(
                StreamRef::workspace(changeset.source_workspace_id),
                DomainEvent::ChangeSetConflicted(ChangeSetConflicted::new(
                    changeset.id,
                    Some(journal.id),
                    &foreign,
                )),
                by,
                None,
            ),
            vec![StateMutation::ConflictChangeSet {
                changeset_id: changeset.id,
                journal_id: Some(journal.id),
            }],
        )?;
        Ok(PublishOutcome::Conflicted { paths: foreign })
    }

    fn complete(
        &self,
        changeset: &WorkspaceChangeSet,
        journal: &PublishJournal,
        by: &Attribution,
    ) -> WorkspaceResult<()> {
        self.commit(
            self.event(
                StreamRef::workspace(changeset.source_workspace_id),
                DomainEvent::ChangeSetPublished(ChangeSetPublished {
                    changeset_id: changeset.id,
                    journal_id: journal.id,
                }),
                by,
                None,
            ),
            vec![StateMutation::CompletePublish {
                changeset_id: changeset.id,
                journal_id: journal.id,
            }],
        )?;
        Ok(())
    }

    /// Write one change into the target.
    fn apply(&self, dir: &Path, change: &FileChange) -> WorkspaceResult<()> {
        let path = dir.join(&change.path);
        if change.kind == FileChangeKind::Deleted {
            return match std::fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error.into()),
            };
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
        if let Some(parent) = path.parent() {
            create_real_dirs(dir, parent)?;
        }
        write_replacing(&path, &content, change.executable == Some(true))?;
        Ok(())
    }

    // ── Recovery ──────────────────────────────────────────────────────────

    /// Validate every view, reconcile every interrupted publish, and remove
    /// directories no live view owns. Run at host start.
    ///
    /// # Errors
    ///
    /// Returns the first error that stopped it. A journal it could not
    /// reconcile stays open for the next run.
    pub fn recover(&self) -> WorkspaceResult<RecoveryReport> {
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
            match self.reconcile(&journal, &by)? {
                PublishOutcome::Published => report.completed.push(journal.changeset_id),
                _ => report.rolled_back.push(journal.changeset_id),
            }
        }

        let mut live = BTreeSet::new();
        for view in workspace_repo::list_live_views(&self.db.reader()?)? {
            let dir = self.directory(&view);
            if !dir.is_dir() {
                self.end(&view, WorkspaceStatus::Lost, "its directory is gone", None)?;
                report.lost.push(view.id);
            } else if self.base_manifest(&view).is_err() {
                self.end(
                    &view,
                    WorkspaceStatus::Corrupt,
                    "its base manifest cannot be read",
                    None,
                )?;
                report.corrupt.push(view.id);
                let parent = self.root_of(&view)?;
                self.remove_view_dir(&dir, view.backend, &parent);
            } else {
                live.insert(view.id.to_string());
            }
        }

        for entry in std::fs::read_dir(self.views.join(STAGING))? {
            remove_dir(&entry?.path());
            report.removed_directories += 1;
        }
        for entry in std::fs::read_dir(&self.views)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name != STAGING && !live.contains(&name) {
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
        by: Option<&Attribution>,
    ) -> WorkspaceResult<()> {
        let payload = DomainEvent::WorkspaceEnded(WorkspaceEnded {
            workspace_id: view.id,
            status,
            reason: bounded(reason),
        });
        let event = match by {
            Some(by) => self.event(StreamRef::workspace(view.id), payload, by, None),
            None => NewEvent::builder(StreamRef::workspace(view.id), self.clock.now(), payload)
                .workspace(view.id)
                .build(),
        };
        self.commit(
            event,
            vec![StateMutation::EndWorkspace {
                workspace_id: view.id,
                status,
            }],
        )?;
        Ok(())
    }

    fn remove_view_dir(&self, dir: &Path, backend: WorkspaceBackendKind, root: &Workspace) {
        remove_dir(dir);
        if backend == WorkspaceBackendKind::GitWorktree
            && let Some(git) = &self.git
        {
            let _ = git.prune(&self.directory(root));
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
        event.build()
    }

    fn commit(&self, event: NewEvent, mutations: Vec<StateMutation>) -> WorkspaceResult<EventId> {
        Ok(self.writer.commit(event, mutations)?.id)
    }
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

fn refused(reason: &str) -> WorkspaceError {
    WorkspaceError::Refused {
        reason: reason.to_owned(),
    }
}

fn bounded(reason: &str) -> String {
    crate::capability::truncate_on_char_boundary(reason, MAX_REASON_BYTES).to_owned()
}

fn remove_dir(dir: &Path) {
    if let Err(error) = std::fs::remove_dir_all(dir)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(%error, "a workspace directory could not be removed");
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

fn disposition(dir: &Path, change: &FileChange) -> std::io::Result<Disposition> {
    if !through_real_dirs(dir, &change.path)? {
        return Ok(Disposition::Foreign);
    }
    let state = manifest::file_state(&dir.join(&change.path))?;
    let desired = match change.kind {
        FileChangeKind::Deleted => matches!(state, FileState::Absent),
        _ => matches!(
            &state,
            FileState::File { hash, executable }
                if Some(hash) == change.target_hash.as_ref()
                    && Some(*executable) == change.executable
        ),
    };
    if desired {
        return Ok(Disposition::Written);
    }
    let base = match change.kind {
        FileChangeKind::Added => matches!(state, FileState::Absent),
        _ => {
            matches!(&state, FileState::File { hash, .. } if Some(hash) == change.base_hash.as_ref())
        }
    };
    Ok(if base {
        Disposition::Unwritten
    } else {
        Disposition::Foreign
    })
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

/// Whether every existing directory component of `path` below `dir` is a
/// real directory. A link or a file where a directory is needed is a target
/// that moved under the change set.
fn through_real_dirs(dir: &Path, path: &str) -> std::io::Result<bool> {
    let mut current = dir.to_path_buf();
    let mut components: Vec<&str> = path.split('/').collect();
    components.pop();
    for component in components {
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(_) => return Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

/// Create `path` and its parents below `root` as real directories.
fn create_real_dirs(root: &Path, path: &Path) -> WorkspaceResult<()> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| refused("a path outside the workspace"))?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(_) => return Err(refused("a path through something that is not a directory")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&current)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Replace the file at `path` with `content`, through a temporary file in the
/// same directory and a rename, so the file is always either old or new.
fn write_replacing(path: &Path, content: &[u8], executable: bool) -> std::io::Result<()> {
    let directory = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let temporary = directory.join(format!(".oath-publish.{name}.{}", std::process::id()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(content)?;
        file.sync_all()?;
        let mode = if executable { 0o755 } else { 0o644 };
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}
