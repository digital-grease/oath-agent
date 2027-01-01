//! A person's restore of their session's folder: the act, made only at the
//! digest of the plan the person was shown.
//!
//! 1. **Refused** while a turn of the session runs or waits, while a turn of
//!    any session runs in the folder or a recorded folder overlapping it,
//!    while another restore of any of them is unsettled or being made, and
//!    for an archived session; each saying how to go on. Asked just after
//!    a root turn ended, it first waits, as a plan does, for this host to
//!    close the turn's span (`super::restore_plan`, "Asked as a turn
//!    ends").
//! 2. **The locks**: the folder's scan lock and publish lock and every
//!    overlapping folder's, held from here to the end and by reference, so
//!    no scan of the restore asks for them again.
//! 3. **The plan verified** from a walk that stores nothing, under those
//!    locks: a digest other than the one given refuses the restore, nothing
//!    recorded and nothing archived.
//! 4. **The journal**, `OPEN`, with `workspace.restore.started`, the plan
//!    stored whole as an artifact, and the paths it may write.
//! 5. **Its staging directories**, each recorded before it is made and
//!    probed; a filesystem that refuses `RENAME_NOREPLACE` rolls it back.
//! 6. **The archive** of the session undone, learning nothing
//!    (`InProcessSessionRuntime::archive_for_restore`); one that fails rolls
//!    it back.
//! 7. **Its own restore point**, its identity on the journal in the point's
//!    own commit, then **the plan verified once more** from a look under the
//!    held locks with the stored plan's inputs: a process that wrote a
//!    planned path as the archive ended it rolls the restore back.
//! 8. **The writes**, through the folder's held handles
//!    (`WorkspaceService::complete_restore`), its own point held to keep
//!    what every path it writes holds now.
//! 9. **Its end**: its own point closed, its writes booked to it, and the
//!    completion; or, on any stop, `ROLLING_BACK` first, the rollback, and
//!    `workspace.restore.rolled_back` with the session unarchived.
//!
//! An undo's completion commits its fork, from the checkpoint the journal
//! names and under the identity it chose (`crate::restores`). A redo is the
//! same act on a restore's own span, asked of the session the undo
//! continued in: its journal is the original's, the session whose line holds
//! the span and which its completion brings back, and the session it
//! archives at step 6 is the fork that undo made ("Which fork").
//!
//! The act runs its folder's work on the calling thread: a client that
//! must not block calls it on a blocking thread, as a plan's walk is.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};

use oath_core::artifact::{ArtifactKind, ContentDigest};
use oath_core::event::{DomainEvent, NewEvent, RestoreStarted, StreamRef};
use oath_core::ids::{PrincipalId, RestoreId, SessionId, WorkspaceId};
use oath_core::restore::{
    FolderOutcome, RestoreJournal, RestoreJournalStatus, RestorePlan, RestorePointClosedBy,
    RestorePointStatus, RestoreTarget,
};
use oath_core::session::TurnStatus;
use oath_execution::isolation::restore::FolderLocks;
use oath_execution::isolation::restore::engine::{
    Completion, RestoreFolder, RestoreSpans as _, Staging, restore_paths,
};
use oath_store::StateMutation;
use oath_store::artifact::PutRequest;
use oath_store::repository::{
    restore as restore_rows, session as session_repo, workspace as workspace_repo,
};

use super::{InProcessSessionRuntime, RestoreAsk};
use crate::error::{RuntimeError, RuntimeResult};
use crate::restores::{Ends, JournalSpans, RestoreEnd, archived_session, stored_plan};
use crate::turn::Cancellation;

/// What a person's restore came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreMade {
    /// The restore, by its journal.
    pub restore_id: RestoreId,
    /// Its journal's state as the act left it: `COMPLETED`, `ROLLED_BACK`,
    /// or unsettled, waiting.
    pub status: RestoreJournalStatus,
    /// Its folder's outcome, where one is recorded.
    pub folder_outcome: Option<FolderOutcome>,
    /// How it ended, and why where it did not complete.
    pub end: RestoreEnd,
    /// The plan it was made at.
    pub plan: RestorePlan,
}

/// The folders a restore is being made in by this process, each with every
/// recorded folder overlapping it: no prompt of a session
/// working in one starts, and no second restore of one is made, while one is
/// there.
#[derive(Debug, Default)]
pub(crate) struct Restoring(Mutex<BTreeSet<WorkspaceId>>);

impl Restoring {
    /// Whether any of `folders` is being restored now.
    fn any(&self, folders: &[WorkspaceId]) -> bool {
        let held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        folders.iter().any(|folder| held.contains(folder))
    }

    /// Enter `folders`, or refuse where any is being restored already.
    fn enter(&self, folders: Vec<WorkspaceId>) -> RuntimeResult<Entered<'_>> {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if folders.iter().any(|folder| held.contains(folder)) {
            return Err(RuntimeError::Refused(
                "another restore of the folder is being made; wait for it to end, then look \
                 again"
                    .to_owned(),
            ));
        }
        held.extend(folders.iter().copied());
        Ok(Entered {
            restoring: self,
            folders,
        })
    }
}

/// Folders entered for one restore, left when it ends however it ends.
struct Entered<'a> {
    restoring: &'a Restoring,
    folders: Vec<WorkspaceId>,
}

impl Drop for Entered<'_> {
    fn drop(&mut self) {
        let mut held = self
            .restoring
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for folder in &self.folders {
            held.remove(folder);
        }
    }
}

/// A restore under way, from its journal's commit.
struct Act<'a> {
    by: PrincipalId,
    journal: RestoreJournal,
    plan: RestorePlan,
    paths: Vec<String>,
    locks: &'a FolderLocks,
    /// Its `workspace.restore.started`, which every change of it is caused
    /// by.
    started: oath_core::ids::EventId,
}

impl Act<'_> {
    fn folder<'b>(&'b self, own: Option<&'b oath_store::restore::ScanState>) -> RestoreFolder<'b> {
        RestoreFolder {
            journal: &self.journal,
            plan: &self.plan,
            paths: &self.paths,
            own,
        }
    }
}

/// The reason a stop gives, the disk's where it was full.
fn disk_or(path: &str, why: &str, full_disk: bool) -> String {
    if full_disk {
        format!("the disk is full: {path}: {why}")
    } else {
        format!("{path}: {why}")
    }
}

/// The restore's journal committed, its session not archived, nothing
/// written: a full disk here rolls the restore back with the disk's reason.
fn journal_opened() -> Result<(), std::io::Error> {
    oath_core::failpoint!(
        "restore.journal_opened",
        |injected: oath_core::failpoint::Injected| injected.io_error("restore.journal_opened")
    );
    Ok(())
}

impl InProcessSessionRuntime {
    /// Refuse a turn or a prompt of `session_id` while its folder, or a
    /// recorded folder overlapping it, is being restored by this host or
    /// holds a restore journal still unsettled: saying a restore of the folder
    /// awaits settling and pointing at `oath doctor`.
    pub(crate) fn refuse_while_restoring(&self, session_id: SessionId) -> RuntimeResult<()> {
        let reader = self.db.reader()?;
        let Some(folder) = workspace_repo::of_session(&reader, session_id)? else {
            return Ok(());
        };
        let mut folders =
            oath_store::repository::instruction::overlapping_folders(&reader, folder.id)?;
        folders.push(folder.id);
        if self.restoring.any(&folders) {
            return Err(RuntimeError::Refused(
                "the session's folder is being restored; wait for the restore to end".to_owned(),
            ));
        }
        if let Some(journal) = restore_rows::unsettled_journal_of(&reader, folder.id)? {
            return Err(RuntimeError::Refused(format!(
                "a restore of the session's folder awaits settling (restore {}): a host's start \
                 completes or rolls it back, and `oath doctor` says what it waits for",
                journal.id
            )));
        }
        Ok(())
    }

    /// Make the restore of `session_id`'s folder that `ask` names, as `by`,
    /// at `plan_digest`, the digest of the plan they were shown (module
    /// documentation).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session or
    /// one that is not `by`'s; [`RuntimeError::Refused`] for each refusal and
    /// of its plan (a redo once its fork has started a turn among them), and a
    /// folder that changed since the plan, nothing recorded or archived; and
    /// the store's or the folder's error before the journal is opened. Once it
    /// is, a failure rolls the restore back, and the answer says so; one after
    /// every path is written and its own point closed leaves its completion
    /// waiting, its folder recorded `WRITTEN`, for a host's start.
    #[allow(clippy::too_many_lines)]
    pub async fn restore(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        ask: &RestoreAsk,
        plan_digest: &ContentDigest,
    ) -> RuntimeResult<RestoreMade> {
        let points = self.restore_points().ok_or_else(|| {
            RuntimeError::Refused(
                "this host keeps no restore points, so nothing can be undone".to_owned(),
            )
        })?;
        session_repo::get(&self.db.reader()?, session_id)?
            .filter(|session| session.principal_id == by)
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        // Nothing is made a memory of what is about to be taken back.
        self.passes.end(session_id).await;
        // Asked just after a root turn ended, the turn's span closed by this
        // host first, as a plan waits for it, and before any lock is taken,
        // since the close's scan takes the folder's (`super::restore_plan`,
        // "Asked as a turn ends"); on a blocking thread, so a caller on an
        // executor's own thread never holds back the turn that closes it.
        if let Some(turn) = self.ended_root_turn(by, session_id) {
            let live = Arc::clone(points.live());
            let wait = points.close_wait();
            let _ = tokio::task::spawn_blocking(move || live.wait_for(turn, wait)).await;
        }
        // An archived session is refused by its plan, under the locks.
        let folder =
            workspace_repo::of_session(&self.db.reader()?, session_id)?.ok_or_else(|| {
                RuntimeError::Refused("the session works in no folder to put back".to_owned())
            })?;
        let mut folders = oath_store::repository::instruction::overlapping_folders(
            &self.db.reader()?,
            folder.id,
        )?;
        folders.push(folder.id);
        let _entered = self.restoring.enter(folders)?;
        // Step 1: the locks, held to the end and by reference.
        let locks = points.workspaces().lock_folder(folder.id)?;
        self.refuse_restore_under_locks(session_id, folder.id)?;
        // Step 2: the plan verified, under the held locks, before anything
        // changes. The difference is kept with the stored plan, for the
        // completion's record, and covers no digest.
        let plan = self.plan_restore_holding(
            by,
            session_id,
            &RestoreAsk {
                diff: true,
                ..ask.clone()
            },
            Some(&locks),
        )?;
        if &plan.digest != plan_digest {
            return Err(RuntimeError::Refused(
                "the folder changed since the plan was shown, or this is not the plan shown: \
                 nothing was restored; look again"
                    .to_owned(),
            ));
        }
        // Step 3: the journal, the plan stored whole and the paths it may
        // write, with `workspace.restore.started`.
        let restore_id: RestoreId = self.writer.ids().next();
        // An undo's journal is the session's, its fork's identity chosen now;
        // a redo's is the original's, the session whose line holds the span
        // it reverses and which it brings back, naming no fork of its own.
        let (of_session, fork_session_id, unarchive_session_id) = match plan.target {
            RestoreTarget::Restore { restore_id: undone } => {
                let original = restore_rows::journal(&self.db.reader()?, undone)?
                    .ok_or_else(|| {
                        RuntimeError::Refused(format!("there is no restore {undone} to redo"))
                    })?
                    .session_id;
                (original, None, Some(original))
            }
            RestoreTarget::Turn { .. } | RestoreTarget::Before { .. } => {
                (session_id, Some(self.writer.ids().next()), None)
            }
        };
        let plan_artifact_id = self
            .artifacts
            .put(
                &serde_json::to_vec(&plan).map_err(|error| {
                    RuntimeError::Refused(format!("the plan cannot be stored: {error}"))
                })?,
                PutRequest::new(ArtifactKind::Blob, "application/json"),
            )?
            .id;
        let paths = restore_paths(&plan);
        let journal = RestoreJournal {
            id: restore_id,
            session_id: of_session,
            workspace_id: folder.id,
            requested_by: by,
            target: plan.target,
            plan_digest: plan.digest.clone(),
            plan_artifact_id,
            point_ids: plan.point_ids.clone(),
            own_point_id: None,
            folder_outcome: None,
            staging: Vec::new(),
            rollback_reason: None,
            rollback_point_id: None,
            checkpoint_id: plan.checkpoint_id,
            fork_session_id,
            unarchive_session_id,
            status: RestoreJournalStatus::Open,
            started_at: self.clock.now(),
            ended_at: None,
        };
        // The session the restore archives: the session undone, or for a
        // redo the fork its target made, never the original ("the session a
        // journal archives"), which the plan holds to be the session asked of,
        // refusing a redo asked of any other.
        let archives = match archived_session(&self.db, &journal)? {
            Some(archived) => session_repo::get(&self.db.reader()?, archived)?,
            None => None,
        }
        .ok_or_else(|| {
            RuntimeError::Refused(
                "the session this restore would archive is gone: redo from the session the \
                 undo continued in"
                    .to_owned(),
            )
        })?;
        let restores = paths.len() as u64;
        let leaves = plan.entries.len() as u64 - restores;
        let started = self.writer.commit(
            NewEvent::builder(
                StreamRef::session(of_session),
                self.clock.now(),
                DomainEvent::RestoreStarted(RestoreStarted::new(
                    restore_id,
                    plan.target,
                    plan.digest.clone(),
                    plan_artifact_id,
                    &plan.point_ids,
                    plan.checkpoint_id,
                    fork_session_id,
                    (restores, leaves),
                    by,
                )),
            )
            .principal(by)
            .session(of_session)
            .workspace(folder.id)
            .build(),
            vec![StateMutation::InsertRestoreJournal {
                journal: Box::new(journal.clone()),
                paths: paths.clone(),
            }],
        )?;
        let act = Act {
            by,
            journal,
            plan,
            paths,
            locks: &locks,
            started: started.id,
        };
        let end = match self.act(&act, &archives, &points).await {
            Ok(end) => end,
            // A failure once the journal is open rolls the restore back, or
            // leaves its completion waiting, where it can; one it cannot is
            // left to a host's start.
            Err(error) => match self.act_failed(&act, &points, &error) {
                Ok(end) => end,
                Err(_) => return Err(error),
            },
        };
        let stored = restore_rows::journal(&self.db.reader()?, restore_id)?
            .ok_or_else(|| RuntimeError::NotFound(format!("restore {restore_id}")))?;
        let made = RestoreMade {
            restore_id,
            status: stored.status,
            folder_outcome: stored.folder_outcome,
            end,
            plan: act.plan,
        };
        // The restore's own point closed and the folder's locks let go: the
        // folder's expiry pass, as after any restore point's close, caused by
        // the restore's start. A journal left unsettled keeps every restore
        // point it names.
        drop(locks);
        points.expire(folder.id, Some(started.id));
        Ok(made)
    }

    /// The design refusals that hold under the folder's locks: a turn of the
    /// session running or waiting, a turn of any session running in the folder
    /// or a folder overlapping it, and another restore of any of them
    /// unsettled.
    fn refuse_restore_under_locks(
        &self,
        session_id: SessionId,
        folder: WorkspaceId,
    ) -> RuntimeResult<()> {
        let reader = self.db.reader()?;
        if session_repo::list_turns(&reader, session_id)?
            .iter()
            .any(|turn| matches!(turn.status, TurnStatus::Running | TurnStatus::Waiting))
        {
            return Err(RuntimeError::Refused(
                "a turn of the session is running or waiting; cancel or finish it first".to_owned(),
            ));
        }
        if let Some((other, turn)) = restore_rows::turn_running_in(&reader, folder)? {
            return Err(RuntimeError::Refused(format!(
                "turn {turn} of session {other} is running in the folder and its agent may be \
                 writing; wait for it to end"
            )));
        }
        if let Some(journal) = restore_rows::unsettled_journal_of(&reader, folder)? {
            return Err(RuntimeError::Refused(format!(
                "restore {} of the folder is not settled; a host's start completes or rolls it \
                 back, and `oath doctor` says what it waits for",
                journal.id
            )));
        }
        Ok(())
    }

    /// Steps 4 to 12, the journal open (module documentation), `archives`
    /// the session the restore archives.
    async fn act(
        &self,
        act: &Act<'_>,
        archives: &oath_core::session::Session,
        points: &crate::restore_points::RestorePoints,
    ) -> RuntimeResult<RestoreEnd> {
        let workspaces = points.workspaces();
        let mut spans = JournalSpans::new(
            points,
            act.by,
            Some(act.started),
            RestorePointClosedBy::Ended,
        );
        if let Err(error) = journal_opened() {
            let reason = disk_or(
                "the restore's journal",
                &error.to_string(),
                error.kind() == std::io::ErrorKind::StorageFull,
            );
            return self.act_rolls_back(act, points, &mut spans, None, &reason, None);
        }
        // Step 4: the staging directories, each recorded, made and probed.
        if let Staging::Refused { reason } =
            workspaces.stage_restore(act.locks, act.folder(None))?
        {
            return self.act_rolls_back(act, points, &mut spans, None, &reason, None);
        }
        // Step 5: the archive, learning nothing, so the session's processes
        // end before the folder is read for the restore: for a redo, the
        // fork's.
        if let Err(error) = self
            .archive_for_restore(
                act.by,
                archives,
                act.journal.id,
                act.started,
                &Cancellation::new(),
            )
            .await
        {
            let reason = format!("the session could not be archived: {error}");
            return self.act_rolls_back(act, points, &mut spans, None, &reason, None);
        }
        // Step 6: its own restore point, named by the journal in its own
        // commit, then the plan verified once more from a look.
        let own = match spans.take_own(&act.journal, act.locks)? {
            Ok(own) => own,
            Err(why) => return self.act_rolls_back(act, points, &mut spans, None, &why, None),
        };
        let again = self.replan(&act.plan, act.locks)?;
        if again.digest != act.plan.digest {
            return self.act_rolls_back(
                act,
                points,
                &mut spans,
                Some(&own),
                "ending the session's processes changed the folder since the plan, as the plan \
                 said it might: nothing was written; look again",
                None,
            );
        }
        // Steps 7 and 8: the writes.
        match workspaces.complete_restore(act.locks, act.folder(Some(&own)))? {
            Completion::Written => {}
            Completion::Stopped(stopped) => {
                let reason = disk_or(&stopped.path, &stopped.why, stopped.full_disk);
                return self.act_rolls_back(
                    act,
                    points,
                    &mut spans,
                    Some(&own),
                    &reason,
                    Some(&stopped.path),
                );
            }
            Completion::Refused { reason } => {
                return self.act_rolls_back(act, points, &mut spans, Some(&own), &reason, None);
            }
            Completion::Unsettled { why, .. } => return Ok(RestoreEnd::Waiting { why }),
        }
        // Step 11: its staging directories removed, empty.
        if !workspaces.remove_restore_staging(act.locks, &act.journal)? {
            return Ok(RestoreEnd::Waiting {
                why: "a staging directory of the restore could not be emptied".to_owned(),
            });
        }
        // Step 12: its own point closed, what it wrote booked to it, and the
        // completion.
        let stored = restore_rows::journal(&self.db.reader()?, act.journal.id)?
            .ok_or_else(|| RuntimeError::NotFound(format!("restore {}", act.journal.id)))?;
        if let Some(own_id) = stored.own_point_id {
            spans.close(
                &stored,
                own_id,
                &act.folder(Some(&own)).written(),
                act.locks,
            )?;
        }
        // Every path written and its own point closed, the completion and
        // the fork not committed: a host killed here leaves the journal open
        // with no outcome, which the next start's folder half judges again.
        oath_core::failpoint!("restore.forking");
        self.ends().written(&stored, &act.plan, Some(act.started))
    }

    /// A failure of the act once its journal is open, `error`, judged from
    /// what the store holds of the restore and never from the act's own copy
    /// of its journal, which does not learn its own point's identity. A restore
    /// whose own point is closed wrote every path, and only its completion
    /// failed: its folder is recorded `WRITTEN` and it waits, the folder held
    /// and its session archived, for a host's start to complete it
    /// (`finish_restores`), never rolled back over a folder it wrote. Any other
    /// is rolled back, every path it wrote put back from its own restore point
    /// where one was taken.
    ///
    /// # Errors
    ///
    /// The store's error, its own point's state that cannot be read, and a
    /// journal settled already, each leaving the journal as it stands for a
    /// host's start; the caller answers with `error`.
    fn act_failed(
        &self,
        act: &Act<'_>,
        points: &crate::restore_points::RestorePoints,
        error: &RuntimeError,
    ) -> RuntimeResult<RestoreEnd> {
        let reason = format!("the restore could not be made: {error}");
        let stored = restore_rows::journal(&self.db.reader()?, act.journal.id)?
            .ok_or_else(|| RuntimeError::NotFound(format!("restore {}", act.journal.id)))?;
        if !stored.status.unsettled() {
            return Err(RuntimeError::Refused(format!(
                "restore {} is settled",
                stored.id
            )));
        }
        let own_closed = match stored.own_point_id {
            Some(own_id) => restore_rows::point(&self.db.reader()?, own_id)?
                .is_some_and(|point| point.status != RestorePointStatus::Open),
            None => false,
        };
        if stored.folder_outcome == Some(FolderOutcome::Written)
            || (stored.status == RestoreJournalStatus::Open && own_closed)
        {
            return self.ends().waits(
                &stored,
                &format!(
                    "every path is written; {reason}, so a host's start completes it, and `oath \
                     doctor` says what it waits for"
                ),
            );
        }
        let own = points.workspaces().own_state(&stored)?;
        let mut spans = JournalSpans::new(
            points,
            act.by,
            Some(act.started),
            RestorePointClosedBy::Ended,
        );
        self.act_rolls_back(act, points, &mut spans, own.as_ref(), &reason, None)
    }

    /// A stop of the act rolled back: `ROLLING_BACK` with `reason` first, in a
    /// commit of its own; every path it wrote put back from its own restore
    /// point; its staging directories removed and its own point closed, the
    /// rollback's writes booked to it; and the journal `ROLLED_BACK`, the
    /// session unarchived where it archived it. One that cannot finish leaves
    /// the journal `ROLLING_BACK`, waiting.
    fn act_rolls_back(
        &self,
        act: &Act<'_>,
        points: &crate::restore_points::RestorePoints,
        spans: &mut JournalSpans<'_>,
        own: Option<&oath_store::restore::ScanState>,
        reason: &str,
        path: Option<&str>,
    ) -> RuntimeResult<RestoreEnd> {
        let workspaces = points.workspaces();
        let journal = workspaces.begin_restore_rollback(&act.journal, reason)?;
        let rollback = workspaces.roll_back_restore(act.locks, act.folder(own))?;
        if !rollback.settled() {
            let why = rollback
                .held
                .first()
                .map(|held| held.why.clone())
                .or_else(|| {
                    rollback
                        .failed
                        .first()
                        .map(|failed| format!("{}: {}", failed.path, failed.why))
                })
                .unwrap_or_default();
            return Ok(RestoreEnd::Waiting { why });
        }
        if !workspaces.remove_restore_staging(act.locks, &journal)? {
            return Ok(RestoreEnd::Waiting {
                why: "a staging directory of the restore could not be emptied".to_owned(),
            });
        }
        let stored = restore_rows::journal(&self.db.reader()?, journal.id)?
            .ok_or_else(|| RuntimeError::NotFound(format!("restore {}", journal.id)))?;
        if let Some(own_id) = stored.own_point_id
            && restore_rows::point(&self.db.reader()?, own_id)?
                .is_some_and(|point| point.status == RestorePointStatus::Open)
        {
            spans.close(&stored, own_id, &act.folder(own).put_back(), act.locks)?;
        }
        let first = path
            .map(str::to_owned)
            .or_else(|| rollback.left.first().map(|left| left.path.clone()));
        self.ends()
            .rolled_back(&stored, first.as_deref(), reason, Some(act.started))
    }

    /// The commits that end a restore, over this host's store.
    pub(crate) fn ends(&self) -> Ends<'_> {
        Ends {
            runtime: self,
            db: &self.db,
            writer: &self.writer,
            artifacts: self.artifacts.as_ref(),
            clock: self.clock.as_ref(),
        }
    }

    /// Recovery's second half of each restore a dead host left, in a host's
    /// `finish` before its step 8: every unsettled journal whose folder half
    /// recorded its outcome ended as it says, the archive committed first where
    /// it was not; `WRITTEN`, the completion, and `PUT_BACK`, the journal
    /// `ROLLED_BACK` with the session unarchived where the restore archived it.
    /// Calls no model. A journal whose folder half has not run, or waits, is
    /// passed by. Returns how many ended.
    ///
    /// # Errors
    ///
    /// The store's error, which stops the host.
    pub(crate) fn finish_restores(
        &self,
        cause: &oath_store::DeferredCause,
    ) -> RuntimeResult<usize> {
        let unsettled = restore_rows::unsettled_journals(&self.db.reader()?)?;
        let mut ended = 0;
        for journal in unsettled {
            let Some(outcome) = journal.folder_outcome else {
                continue;
            };
            let caused_by = cause.id()?;
            let end = match outcome {
                FolderOutcome::Written => {
                    let plan = match stored_plan(&self.db, self.artifacts.as_ref(), &journal) {
                        Ok((plan, _)) => plan,
                        Err(RuntimeError::Store(error)) => return Err(RuntimeError::Store(error)),
                        Err(error) => {
                            tracing::warn!(%error, restore = %journal.id,
                                "a restore's stored plan cannot be read; it is left unsettled");
                            continue;
                        }
                    };
                    self.ends().written(&journal, &plan, caused_by)?
                }
                FolderOutcome::PutBack => {
                    let reason = journal
                        .rollback_reason
                        .clone()
                        .unwrap_or_else(|| "the restore was rolled back".to_owned());
                    self.ends()
                        .rolled_back(&journal, None, &reason, caused_by)?
                }
            };
            if !matches!(end, RestoreEnd::Waiting { .. }) {
                ended += 1;
            }
        }
        Ok(ended)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // While a restore of a folder is being made by this host, a second of it or
    // of any folder of its set is refused, and a prompt in any of them is
    // (`refuse_while_restoring`); once the restore ends, however it ends, the
    // folders are free again.
    #[test]
    fn a_folder_being_restored_is_held_until_its_restore_ends() {
        let ids = oath_core::testing::DeterministicWorld::new(8);
        let (folder, within, apart): (WorkspaceId, WorkspaceId, WorkspaceId) =
            (ids.next_id(), ids.next_id(), ids.next_id());
        let restoring = Restoring::default();
        let entered = restoring.enter(vec![within, folder]).unwrap();
        assert!(restoring.any(&[folder]));
        assert!(restoring.any(&[apart, within]), "any folder of its set");
        assert!(!restoring.any(&[apart]));
        assert!(
            matches!(restoring.enter(vec![folder]), Err(RuntimeError::Refused(_))),
            "a second restore of it"
        );
        assert!(restoring.enter(vec![apart]).is_ok(), "another folder's");
        drop(entered);
        assert!(!restoring.any(&[folder, within]), "its end lets them go");
        assert!(restoring.enter(vec![folder]).is_ok());
    }
}
