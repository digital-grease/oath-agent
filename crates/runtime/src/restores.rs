//! A person's restore of their folder in the runtime, the parts a host's
//! start and the act share.
//!
//! # The restore's own restore points
//!
//! A restore takes a restore point of its own before it writes, and a
//! second around a rollback that follows that point's close, each under the
//! folder's locks the restore holds from its first step to its last
//! (`JournalSpans`, over `RestorePoints::take_under` and
//! `RestorePoints::close_under`): no scan of a restore asks for a lock it
//! already holds, which is the one way a `flock` held by an open file waits
//! for ever in its own process. Each point's journal naming commits in the
//! point's own commit.
//!
//! # Recovery's two halves
//!
//! The folder half runs at the end of a host's step 4, once every sandbox a
//! dead host left is ended, with the store and the execution layer alone
//! (`settle_folders`): each unsettled journal's temporaries judged, then
//! its paths, and the restore completed or rolled back in its folder, its
//! outcome recorded on the journal. The rest commits in
//! `HostRecovery::finish`, before its step 8: the archive if it was not, and
//! the completion or the rollback's end (`Ends`). A host killed between
//! the halves leaves the outcome recorded, which the next start's folder
//! half passes by and its `finish` ends.
//!
//! # The fork
//!
//! An undo's completion commits the fork the conversation continues in
//! with the journal `COMPLETED` and `workspace.restored`, in one commit: built
//! from the checkpoint the journal names, under the identity it chose at its
//! start (`Ends::undo_fork`), at the act and in a host's `finish` alike. A fork
//! that cannot be built, its checkpoint gone or one whose folder the restore
//! does not put back, leaves the journal unsettled, its folder's outcome
//! recorded `WRITTEN` and the folder held, the original archived, said: never
//! `COMPLETED` naming a session that does not exist. A redo's completion forks
//! nothing: it archives the fork its target made and brings the original back.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use oath_core::artifact::ArtifactKind;
use oath_core::event::{
    DomainEvent, NewEvent, RestoreRolledBack, SessionArchived, SessionUnarchived, StreamRef,
    WorkspaceRestored,
};
use oath_core::ids::{EventId, PrincipalId, RestorePointId, SessionId};
use oath_core::restore::{
    EntryState, FolderOutcome, RestoreJournal, RestoreJournalStatus, RestorePlan,
    RestorePointClosedBy, RestoreTarget,
};
use oath_core::session::SessionStatus;
use oath_core::time::Clock;
use oath_execution::isolation::restore::FolderLocks;
use oath_execution::isolation::restore::engine::{RestoreFolder, RestoreSpans, Settled};
use oath_execution::isolation::{WorkspaceError, WorkspaceResult, WorkspaceService};
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::restore::{self as rows, JournalChange};
use oath_store::repository::session as session_repo;
use oath_store::{Database, DeferredCause, EventWriter, StateMutation};

use crate::error::{RuntimeError, RuntimeResult};
use crate::restore_points::{Opened, RestorePoints, SpanOf, UndoSettings};

/// The restore points a restore takes and closes of its own, under the
/// locks it holds: the host's [`RestorePoints`], what each point's event is
/// caused by, the restore's `workspace.restore.started` at the act or
/// `recovery.started` at a host's start, and how a close is recorded, `ENDED`
/// or `RECOVERY`.
pub(crate) struct JournalSpans<'a> {
    points: &'a RestorePoints,
    principal_id: PrincipalId,
    caused_by: Option<EventId>,
    closed_by: RestorePointClosedBy,
    /// Each point taken here, still open: its opening state is in memory,
    /// and a close need not read it from the sequence.
    opened: BTreeMap<RestorePointId, Opened>,
}

impl<'a> JournalSpans<'a> {
    /// A restore's points, its events attributed to `principal_id`, the
    /// person who asked, and caused by `caused_by`.
    pub(crate) fn new(
        points: &'a RestorePoints,
        principal_id: PrincipalId,
        caused_by: Option<EventId>,
        closed_by: RestorePointClosedBy,
    ) -> Self {
        Self {
            points,
            principal_id,
            caused_by,
            closed_by,
            opened: BTreeMap::new(),
        }
    }

    fn take(
        &mut self,
        journal: &RestoreJournal,
        locks: &FolderLocks,
        change: fn(RestorePointId) -> JournalChange,
    ) -> Option<Opened> {
        let taking = self.points.taking(
            journal.session_id,
            self.principal_id,
            journal.workspace_id,
            SpanOf::Restore {
                restore_id: journal.id,
            },
            self.caused_by,
            false,
        );
        let opened = self.points.take_under(&taking, locks, change)?;
        self.opened.insert(opened.point_id, opened.clone());
        Some(opened)
    }
}

impl RestoreSpans for JournalSpans<'_> {
    fn take_own(
        &mut self,
        journal: &RestoreJournal,
        locks: &FolderLocks,
    ) -> WorkspaceResult<Result<oath_store::restore::ScanState, String>> {
        Ok(match self.take(journal, locks, JournalChange::OwnPoint) {
            None => Err(
                "its own restore point could not be recorded, so nothing it would write \
                         could be put back"
                    .to_owned(),
            ),
            Some(opened) => match opened.state {
                Some(state) => Ok((*state).clone()),
                None => Err(
                    "its own restore point holds nothing (recorded with coverage \
                             NONE), so nothing it would write could be put back"
                        .to_owned(),
                ),
            },
        })
    }

    fn take_around_rollback(
        &mut self,
        journal: &RestoreJournal,
        locks: &FolderLocks,
    ) -> WorkspaceResult<()> {
        // A point recorded with nothing still records the rollback's span;
        // one that could not be recorded at all leaves the journal
        // unsettled, for a later start.
        match self.take(journal, locks, JournalChange::RollbackPoint) {
            Some(_) => Ok(()),
            None => Err(WorkspaceError::Refused {
                reason: "the restore point around the rollback could not be recorded".to_owned(),
            }),
        }
    }

    fn close(
        &mut self,
        _journal: &RestoreJournal,
        point_id: RestorePointId,
        restored: &BTreeMap<String, Option<EntryState>>,
        locks: &FolderLocks,
    ) -> WorkspaceResult<()> {
        let opened = match self.opened.remove(&point_id) {
            Some(opened) => opened,
            None => match self.points.opened(point_id) {
                Ok(Some(opened)) => opened,
                Ok(None) => return Ok(()),
                Err(error) => {
                    return Err(WorkspaceError::Refused {
                        reason: format!(
                            "the restore's own restore point could not be read: {error}"
                        ),
                    });
                }
            },
        };
        let closing = self.points.closing(self.closed_by, self.caused_by);
        if self.points.close_under(&opened, &closing, restored, locks) {
            Ok(())
        } else {
            Err(WorkspaceError::Refused {
                reason: "the restore's own restore point could not be closed".to_owned(),
            })
        }
    }
}

/// The plan a journal names, stored whole as an artifact at its start, and the
/// paths it may write, as recorded with it.
///
/// # Errors
///
/// The store's error reading either, and a plan that is not the one the
/// journal was made at.
pub(crate) fn stored_plan(
    db: &Database,
    artifacts: &dyn ArtifactStore,
    journal: &RestoreJournal,
) -> RuntimeResult<(RestorePlan, Vec<String>)> {
    let bytes = artifacts.get(journal.plan_artifact_id)?;
    let plan: RestorePlan = serde_json::from_slice(&bytes).map_err(|error| {
        RuntimeError::Refused(format!(
            "restore {}'s stored plan cannot be read: {error}",
            journal.id
        ))
    })?;
    if plan.digest != journal.plan_digest {
        return Err(RuntimeError::Refused(format!(
            "restore {}'s stored plan is not the one its journal was made at",
            journal.id
        )));
    }
    let paths = rows::journal_paths(&db.reader()?, journal.id)?;
    Ok((plan, paths))
}

/// The session a journal archives: an undo's own; a redo's, which names the
/// original and no fork of its own, the fork its target's journal made. `None`
/// for a redo whose target names none.
///
/// # Errors
///
/// The store's error.
pub(crate) fn archived_session(
    db: &Database,
    journal: &RestoreJournal,
) -> RuntimeResult<Option<SessionId>> {
    Ok(match journal.target {
        RestoreTarget::Restore { restore_id } => {
            rows::journal(&db.reader()?, restore_id)?.and_then(|target| target.fork_session_id)
        }
        RestoreTarget::Turn { .. } | RestoreTarget::Before { .. } => Some(journal.session_id),
    })
}

/// How a restore ended, as its act or a host's start tells the person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreEnd {
    /// `COMPLETED`: the folder written, the conversation continuing in
    /// `continued_in`.
    Completed {
        /// The session the conversation continues in.
        continued_in: SessionId,
    },
    /// `ROLLED_BACK`: every path it wrote put back but those left, and the
    /// session it archived unarchived.
    RolledBack {
        /// The first path found changed, where one was.
        path: Option<String>,
        /// Why.
        reason: String,
    },
    /// Unsettled, the folder held: its folder written and its completion
    /// waiting (an undo's fork that could not be built), or a temporary that
    /// is someone's, or a rollback that could not finish, each said.
    Waiting {
        /// What it waits for.
        why: String,
    },
}

/// The commits that end a restore, at the act and in a host's
/// `finish` alike: the archive committed alone where a killed act did not
/// commit it, the completion, the rollback's end with the session unarchived
/// where the restore archived it.
pub(crate) struct Ends<'a> {
    /// The runtime that builds an undo's fork (`fork.rs`).
    pub(crate) runtime: &'a crate::InProcessSessionRuntime,
    pub(crate) db: &'a Database,
    pub(crate) writer: &'a EventWriter,
    pub(crate) artifacts: &'a dyn ArtifactStore,
    pub(crate) clock: &'a dyn Clock,
}

impl Ends<'_> {
    /// An event of the restore's on `session_id`'s stream, attributed to
    /// the person who asked.
    fn event(
        &self,
        journal: &RestoreJournal,
        session_id: SessionId,
        payload: DomainEvent,
        caused_by: Option<EventId>,
    ) -> oath_core::event::NewEventBuilder {
        let builder = NewEvent::builder(StreamRef::session(session_id), self.clock.now(), payload)
            .principal(journal.requested_by)
            .session(session_id)
            .workspace(journal.workspace_id);
        match caused_by {
            Some(cause) => builder.caused_by(cause),
            None => builder,
        }
    }

    /// The archive a killed act did not commit: the status and its
    /// `session.archived` naming the restore, alone, with no ending run by the
    /// restore, what a dead host's session held being ended as any stopped
    /// host's is, its processes recorded `LOST` and its grants and leases swept
    /// at this start. No second archive where the session is archived already.
    /// Every grant still serving it ends in the completion's own commit
    /// ([`Self::written`]), not here. Calls no model.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub(crate) fn archive_alone(
        &self,
        journal: &RestoreJournal,
        caused_by: Option<EventId>,
    ) -> RuntimeResult<()> {
        let Some(session_id) = archived_session(self.db, journal)? else {
            return Ok(());
        };
        let Some(session) = session_repo::get(&self.db.reader()?, session_id)? else {
            return Ok(());
        };
        if session.status.may_be_archived() {
            self.archive_committed_alone(journal, &session, caused_by)?;
        }
        Ok(())
    }

    /// The archive's commit alone, the status and its `session.archived`
    /// naming the restore.
    fn archive_committed_alone(
        &self,
        journal: &RestoreJournal,
        session: &oath_core::session::Session,
        caused_by: Option<EventId>,
    ) -> RuntimeResult<()> {
        let session_id = session.id;
        let archived_from = session.status;
        self.writer.commit(
            self.event(
                journal,
                session_id,
                DomainEvent::SessionArchived(SessionArchived {
                    session_id,
                    archived_from,
                    archived_by: journal.requested_by,
                    restore_id: Some(journal.id),
                }),
                caused_by,
            )
            .build(),
            vec![StateMutation::ArchiveSession {
                session_id,
                archived_from,
            }],
        )?;
        Ok(())
    }

    /// The session unarchived, its `session.unarchived` caused by
    /// `caused_by`, where `session_id`'s latest archive is this restore's.
    fn unarchive(
        &self,
        journal: &RestoreJournal,
        session_id: SessionId,
        caused_by: EventId,
    ) -> RuntimeResult<Option<(NewEvent, Vec<StateMutation>)>> {
        let reader = self.db.reader()?;
        let Some(session) = session_repo::get(&reader, session_id)? else {
            return Ok(None);
        };
        let (SessionStatus::Archived, Some(restored)) = (session.status, session.archived_from)
        else {
            return Ok(None);
        };
        if rows::archived_by(&reader, session_id)? != Some(journal.id) {
            return Ok(None);
        }
        Ok(Some((
            self.event(
                journal,
                session_id,
                DomainEvent::SessionUnarchived(SessionUnarchived {
                    session_id,
                    restored,
                    unarchived_by: journal.requested_by,
                }),
                Some(caused_by),
            )
            .build(),
            vec![StateMutation::UnarchiveSession {
                session_id,
                restored,
            }],
        )))
    }

    /// A rolled-back restore's end: the journal `ROLLED_BACK` with
    /// `workspace.restore.rolled_back` naming the first path left, or none, and
    /// why, caused by `caused_by`; and, in the same commit, the session it
    /// archived unarchived, caused by the rollback, where this restore archived
    /// it. No fork is made.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub(crate) fn rolled_back(
        &self,
        journal: &RestoreJournal,
        path: Option<&str>,
        reason: &str,
        caused_by: Option<EventId>,
    ) -> RuntimeResult<RestoreEnd> {
        let event_id = self.writer.ids().next();
        let mut batch = vec![(
            self.event(
                journal,
                journal.session_id,
                DomainEvent::RestoreRolledBack(RestoreRolledBack::new(
                    journal.id,
                    path,
                    reason,
                    journal.requested_by,
                )),
                caused_by,
            )
            .id(event_id)
            .build(),
            vec![StateMutation::ChangeRestoreJournal {
                restore_id: journal.id,
                change: JournalChange::Settled {
                    status: RestoreJournalStatus::RolledBack,
                    ended_at: self.clock.now(),
                },
            }],
        )];
        if let Some(session_id) = archived_session(self.db, journal)?
            && let Some(unarchive) = self.unarchive(journal, session_id, event_id)?
        {
            batch.push(unarchive);
        }
        self.writer.commit_all(batch)?;
        Ok(RestoreEnd::RolledBack {
            path: path.map(str::to_owned),
            reason: reason.to_owned(),
        })
    }

    /// A written restore's end: its archive committed alone first where it was
    /// not, then, in one commit, the journal `COMPLETED`, `workspace.restored`
    /// with the difference of the text files it wrote, every grant still
    /// serving the session it archived ended, and, for a redo, the original
    /// unarchived, no fork; for an undo, the fork's records
    /// ([`Self::undo_fork`]). Where the fork cannot be built yet, the folder's
    /// outcome is recorded `WRITTEN` and the journal waits, unsettled.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub(crate) fn written(
        &self,
        journal: &RestoreJournal,
        plan: &RestorePlan,
        caused_by: Option<EventId>,
    ) -> RuntimeResult<RestoreEnd> {
        self.archive_alone(journal, caused_by)?;
        let event_id = self.writer.ids().next();
        let (continued_in, mut fork) = match journal.target {
            RestoreTarget::Restore { .. } => {
                let Some(original) = journal.unarchive_session_id else {
                    return self.waits(journal, "a redo names no session to bring back");
                };
                let more = self
                    .unarchive_original(journal, original, event_id)?
                    .into_iter()
                    .collect::<Vec<_>>();
                (original, Forking::Brought(more))
            }
            RestoreTarget::Turn { .. } | RestoreTarget::Before { .. } => {
                match self.undo_fork(journal, caused_by)? {
                    Ok(records) => records,
                    Err(why) => return self.waits(journal, &why),
                }
            }
        };
        let diff = match plan.diff.as_deref().filter(|text| !text.is_empty()) {
            Some(text) => Some(
                self.artifacts
                    .put(
                        text.as_bytes(),
                        PutRequest::new(ArtifactKind::Diff, "text/x-diff; charset=utf-8"),
                    )?
                    .id,
            ),
            None => None,
        };
        let instruction_files: Vec<String> = plan
            .instruction_files()
            .into_iter()
            .map(str::to_owned)
            .collect();
        // The fork's records first, so the session `workspace.restored`
        // names exists in the commit that names it; for a redo, the
        // original brought back after it.
        let mut batch = match &mut fork {
            Forking::Fork(records) => records.take_batch(),
            Forking::Brought(_) => Vec::new(),
        };
        batch.push((
            self.event(
                journal,
                journal.session_id,
                DomainEvent::WorkspaceRestored(WorkspaceRestored::new(
                    journal.id,
                    plan.counts(),
                    &instruction_files,
                    diff,
                    continued_in,
                    journal.requested_by,
                )),
                caused_by,
            )
            .id(event_id)
            .build(),
            vec![StateMutation::ChangeRestoreJournal {
                restore_id: journal.id,
                change: JournalChange::Settled {
                    status: RestoreJournalStatus::Completed,
                    ended_at: self.clock.now(),
                },
            }],
        ));
        if let Forking::Brought(more) = &mut fork {
            batch.append(more);
        }
        // Its grants end with the archive, those its task's bound would keep
        // among them, in the completion's own commit, at the act and at a
        // host's start alike: a completion that fails ends none, so a rollback,
        // which unarchives the session, leaves what the sweep left. A grant
        // something else ended between their read and the commit refuses it;
        // they are read again.
        let archived = archived_session(self.db, journal)?;
        let mut attempt = 1;
        loop {
            let mut all = batch.clone();
            if let Some(session_id) = archived {
                all.extend(crate::grant_sweep::session_grant_ends(
                    self.db, self.clock, session_id, caused_by,
                )?);
            }
            match self.writer.commit_all(all) {
                Ok(_) => break,
                Err(oath_store::StoreError::InvalidTransition {
                    entity: "capability grant",
                    ..
                }) if attempt < GRANT_RACE_ATTEMPTS => attempt += 1,
                Err(error) => return Err(error.into()),
            }
        }
        // The fork's root grants, made from this host's configuration as any
        // new session's are, once it is committed: one that cannot be made now
        // is made at its first turn, as after a host stopped between a fork and
        // its grants, and never undoes the completion.
        if let Forking::Fork(records) = &fork
            && let Err(error) = self.runtime.fork_grants(records)
        {
            tracing::warn!(%error, restore = %journal.id,
                "an undo's fork is made; its grants are made at its first turn");
        }
        Ok(RestoreEnd::Completed { continued_in })
    }

    /// A redo's original brought back, caused by its `workspace.restored`
    /// (redo): unarchived where it is archived, as an unarchive restores it.
    fn unarchive_original(
        &self,
        journal: &RestoreJournal,
        original: SessionId,
        caused_by: EventId,
    ) -> RuntimeResult<Option<(NewEvent, Vec<StateMutation>)>> {
        let Some(session) = session_repo::get(&self.db.reader()?, original)? else {
            return Ok(None);
        };
        let (SessionStatus::Archived, Some(restored)) = (session.status, session.archived_from)
        else {
            return Ok(None);
        };
        Ok(Some((
            self.event(
                journal,
                original,
                DomainEvent::SessionUnarchived(SessionUnarchived {
                    session_id: original,
                    restored,
                    unarchived_by: journal.requested_by,
                }),
                Some(caused_by),
            )
            .build(),
            vec![StateMutation::UnarchiveSession {
                session_id: original,
                restored,
            }],
        )))
    }

    /// The fork an undo's completion commits: the session it continues in,
    /// under the identity its journal chose, and the fork's records, built
    /// from the checkpoint the journal names and committed in the
    /// completion's commit (`InProcessSessionRuntime::fork_for_restore`). `Err`
    /// with why where the fork cannot be built, which leaves the completion
    /// waiting.
    ///
    /// # Errors
    ///
    /// The store's error.
    fn undo_fork(
        &self,
        journal: &RestoreJournal,
        caused_by: Option<EventId>,
    ) -> RuntimeResult<Result<(SessionId, Forking), String>> {
        match self.runtime.fork_for_restore(journal, caused_by) {
            Ok(records) => Ok(Ok((records.forked.session_id, Forking::Fork(records)))),
            Err(RuntimeError::Store(error)) => Err(RuntimeError::Store(error)),
            Err(error) => Ok(Err(format!(
                "the folder is put back; the conversation's fork could not be made ({error}), \
                 so the undo is not completed and its session stays archived"
            ))),
        }
    }

    /// A written restore whose completion waits: its folder's outcome
    /// recorded `WRITTEN` where it was not, so no start judges the folder
    /// again, and the journal unsettled.
    pub(crate) fn waits(&self, journal: &RestoreJournal, why: &str) -> RuntimeResult<RestoreEnd> {
        let stored = rows::journal(&self.db.reader()?, journal.id)?;
        if stored.is_some_and(|stored| stored.folder_outcome.is_none()) {
            rows::change_journal_alone(
                self.writer,
                journal.id,
                &JournalChange::FolderOutcome(FolderOutcome::Written),
            )?;
        }
        tracing::warn!(restore = %journal.id, why, "a restore's completion waits");
        Ok(RestoreEnd::Waiting {
            why: why.to_owned(),
        })
    }
}

/// How many times a restore's completion is committed again when a grant
/// it ends was ended by something else between its read and the commit, a
/// person's revocation or a daemon's sweep (**Provisional**: each race needs
/// a second grant ended in the moment between a read and a commit, so three
/// is ample; one lost after them leaves the completion to a host's start,
/// its folder recorded `WRITTEN`).
const GRANT_RACE_ATTEMPTS: u32 = 3;

/// How many paths the restore notice names, the rest counted
/// (**Provisional**, 20): enough for the model to look again where it matters,
/// bounded so a restore of a formatter's run does not fill its context.
pub(crate) const NOTICE_PATHS_NAMED: usize = 20;

/// Why a path a restore left is left, in the notice's words.
fn left_because(entry: &oath_core::restore::PlanEntry) -> String {
    use oath_core::restore::RestoreDisposition as D;
    let why = match entry.disposition {
        D::ChangedSince => "changed since the undone turns left it",
        D::NotTheAgents => "changed by someone other than this session's agent",
        D::Protected => "a protected path, left unless the person named it",
        D::Repository => "within a nested repository, never written",
        D::NotKept => "its earlier content was not kept",
        D::NotRedoable => "its present content could not be kept, so it was left",
        D::Left => "the person asked for it to be left",
        D::NotEmptied => "a directory holding something the restore does not remove",
        D::Restore | D::Already => "put back",
    };
    match &entry.note {
        Some(note) => format!("{why} ({note})"),
        None => why.to_owned(),
    }
}

/// The words of the notice an undo's fork's first root turn begins with,
/// beside the fork notice, with the restore it tells of: `None` for a session
/// no completed undo forked. That the person undid what came after the cut and
/// the folder was put back; what was left as it is and why, at most 20 paths
/// named (`NOTICE_PATHS_NAMED`) and the rest counted; and each instruction file
/// it put back that is held back, its content not the one last accepted, as an
/// agent's write is. The paths left matter most: they hold changes the fork's
/// history never mentions. Read from the ledger and the restore's stored plan,
/// so it is the same in every compilation of the turn; a plan that cannot be
/// read is logged and tells nothing.
///
/// # Errors
///
/// The store's error.
pub fn fork_notice_text(
    db: &Database,
    artifacts: &dyn ArtifactStore,
    session_id: SessionId,
) -> RuntimeResult<Option<(oath_core::ids::RestoreId, String)>> {
    let reader = db.reader()?;
    let Some(journal) = rows::forked_by(&reader, session_id)? else {
        return Ok(None);
    };
    let plan: RestorePlan = match serde_json::from_slice(&artifacts.get(journal.plan_artifact_id)?)
    {
        Ok(plan) => plan,
        Err(error) => {
            tracing::warn!(%error, restore = %journal.id,
                "a restore's stored plan cannot be read for its fork's notice");
            return Ok(None);
        }
    };
    let mut held_back = Vec::new();
    for entry in plan
        .entries
        .iter()
        .filter(|entry| entry.instruction && entry.written())
    {
        // A removal puts back no content to follow or hold back.
        let Some(becomes) = &entry.becomes else {
            continue;
        };
        let restored = becomes.digest.as_ref().map(ToString::to_string);
        let accepted = match oath_store::repository::instruction::get(
            &reader,
            journal.workspace_id,
            &entry.path,
        )?
        .and_then(|record| record.accepted_artifact_id)
        {
            Some(id) => oath_store::repository::instruction::accepted_digest(&reader, id)?,
            None => None,
        };
        if restored.is_none() || restored != accepted {
            held_back.push(entry.path.clone());
        }
    }
    Ok(Some((
        journal.id,
        notice_words(journal.id, &plan.entries, &held_back),
    )))
}

/// The notice's words for `restore_id`, over its plan's `entries`, with the
/// instruction files it put back that are held back.
fn notice_words(
    restore_id: oath_core::ids::RestoreId,
    entries: &[oath_core::restore::PlanEntry],
    held_back: &[String],
) -> String {
    use oath_core::restore::RestoreDisposition as D;
    let put_back = entries
        .iter()
        .filter(|entry| matches!(entry.disposition, D::Restore | D::Already))
        .count();
    let left: Vec<&oath_core::restore::PlanEntry> = entries
        .iter()
        .filter(|entry| !matches!(entry.disposition, D::Restore | D::Already))
        .collect();
    let mut text = format!(
        "The person undid everything after the point this session was forked at (restore {}): \
         the conversation went back to before the undone turns, and the folder was put back as \
         it was then, {put_back} path(s) restored. What the earlier history says of a file \
         after that point no longer holds.",
        restore_id
    );
    if left.is_empty() {
        text.push_str(" Nothing it covered was left as it is.");
    } else {
        text.push_str(
            " These were left as they are, holding changes this session's history never \
             mentions, so look at them before relying on them:",
        );
        for entry in left.iter().take(NOTICE_PATHS_NAMED) {
            text.push_str(&format!("\n- {}: {}", entry.path, left_because(entry)));
        }
        if left.len() > NOTICE_PATHS_NAMED {
            text.push_str(&format!(
                "\n- and {} more left as they are",
                left.len() - NOTICE_PATHS_NAMED
            ));
        }
    }
    if !held_back.is_empty() {
        text.push_str(&format!(
            "\nInstruction files it put back that are not followed until the person accepts \
             them: {}.",
            held_back.join(", ")
        ));
    }
    text
}

/// The restore notice as a fragment: kind and role `TASK_STATE`, standing
/// `ACTIVE_TASK_STATE`, priority `ANCHORS`, as the protected-path notice is.
pub(crate) fn restore_notice(
    session_id: SessionId,
    restore_id: oath_core::ids::RestoreId,
    text: String,
) -> oath_cognition::context::FragmentSource {
    use oath_core::context::{ContextAuthority, ContextPriority, FragmentKind, SemanticRole};
    oath_cognition::context::FragmentSource::full(
        FragmentKind::TaskState,
        SemanticRole::TaskState,
        ContextAuthority::ActiveTaskState,
        ContextPriority::Anchors,
        format!("session:{session_id}/restore/{restore_id}"),
        text,
    )
    .stable()
}

/// The session `session_id`'s conversation continues in, for a session a
/// completed restore archived (`continued_in?`): followed through the line's
/// journals, and `None` for a session continued by nothing, and past a deleted
/// session, where it is not known.
///
/// # Errors
///
/// The store's error.
pub fn continues_in(db: &Database, session_id: SessionId) -> RuntimeResult<Option<SessionId>> {
    Ok(match rows::continued_in(&db.reader()?, session_id)? {
        Some(rows::Continuation::In(continues)) => Some(continues),
        Some(rows::Continuation::Deleted(_)) | None => None,
    })
}

/// What a written restore's completion commits beside its own records: an
/// undo's fork, or a redo's original brought back.
enum Forking {
    /// An undo's fork, its records uncommitted.
    Fork(crate::session::ForkRecords),
    /// A redo's original unarchived, where it was archived.
    Brought(Vec<(NewEvent, Vec<StateMutation>)>),
}

/// Recovery's folder half of every unsettled restore journal, at the end of a
/// host's step 4 with the store and the execution layer alone: each journal's
/// folder settled by the engine's judgment
/// ([`WorkspaceService::settle_restore`]), its outcome recorded on the journal,
/// which `HostRecovery::finish` ends. Where step 4's sweep could not end every
/// sandbox a dead host left (`every_sandbox_ended` false), every journal is
/// left unsettled for the next start, since a sandbox still running may write
/// its folder. A folder that cannot be reached, or a temporary that is
/// someone's, leaves its journal unsettled and logged, the host starting; only
/// the store's refusal stops the start, as a publish journal's does.
///
/// Each folder is scanned by what `policy`'s files classify of its root,
/// the paths a person's policy makes secret secret here as in the host's
/// own scans and those it exempts not; a journal whose root's files cannot
/// be read is left unsettled and logged, never scanned by the built-in
/// list alone.
///
/// # Errors
///
/// The store's error, which stops the host.
#[allow(clippy::too_many_arguments)]
pub(crate) fn settle_folders(
    db: &Arc<Database>,
    writer: &Arc<EventWriter>,
    artifacts: &Arc<dyn ArtifactStore>,
    clock: &Arc<dyn Clock>,
    state_dir: &Path,
    undo: &UndoSettings,
    policy: &crate::policy_files::PolicyDirectories,
    cause: &DeferredCause,
    every_sandbox_ended: bool,
    required: &crate::required_checks::VerifySettings,
) -> RuntimeResult<usize> {
    let unsettled = rows::unsettled_journals(&db.reader()?)?;
    let waiting: Vec<RestoreJournal> = unsettled
        .into_iter()
        .filter(|journal| journal.folder_outcome.is_none())
        .collect();
    if waiting.is_empty() {
        return Ok(0);
    }
    if !every_sandbox_ended {
        tracing::warn!(
            count = waiting.len(),
            "a dead host's sandbox could not be ended, so no restore it may write under is settled \
             at this start; `oath doctor` names each"
        );
        return Ok(0);
    }
    // What each journal's root's policy files classify, read as the host
    // reads a root it has not opened; a root whose files cannot be read
    // waits for a later start, never scanned by the built-in list alone.
    // Read for what is secret: what may be written was judged as each
    // journal's restore was planned, so the configuration is not looked for.
    let classified = crate::roots::RootDirectories::reading(
        Arc::clone(db),
        Arc::clone(clock),
        policy.clone(),
        oath_execution::held::Held::default(),
    );
    let waiting: Vec<RestoreJournal> = waiting
        .into_iter()
        .filter(
            |journal| match classified.classified_or_why(journal.workspace_id) {
                Ok(_) => true,
                Err(why) => {
                    tracing::warn!(why, restore = %journal.id,
                        "a restore's folder is not scanned while its policy files cannot be read; \
                         it is left for a later start and `oath doctor` names it");
                    false
                }
            },
        )
        .collect();
    let store = Arc::new(oath_store::restore::RestoreStore::open(
        oath_store::paths::restore_root(state_dir),
        Arc::clone(db),
        Arc::clone(clock),
    )?);
    let workspaces = Arc::new(
        crate::required_checks::workspace_service(
            db, writer, artifacts, clock, state_dir, required,
        )
        .map_err(WorkspaceError::from)?
        .with_classifications(Arc::new(classified))
        .with_restore_store(Arc::clone(&store)),
    );
    let points = RestorePoints::new(
        Arc::clone(db),
        Arc::clone(writer),
        Arc::clone(&workspaces),
        store,
        Arc::clone(clock),
        undo.clone(),
    )?;
    let mut settled = 0;
    for journal in waiting {
        match settle_one(
            db,
            artifacts.as_ref(),
            &workspaces,
            &points,
            &journal,
            cause,
        ) {
            Ok(Some(outcome)) => {
                settled += 1;
                tracing::info!(restore = %journal.id, ?outcome, "settled a restore's folder a dead host left");
                // Recovery's folder half done and its outcome recorded, its
                // end not committed.
                oath_core::failpoint!("restore.folder_settled");
            }
            Ok(None) => {}
            Err(RuntimeError::Store(error)) => return Err(RuntimeError::Store(error)),
            Err(RuntimeError::Workspace(WorkspaceError::Store(error))) => {
                return Err(RuntimeError::Store(error));
            }
            Err(error) => {
                tracing::warn!(%error, restore = %journal.id,
                    "a restore's folder could not be settled; it is left for a later start and \
                     `oath doctor` names it");
            }
        }
    }
    Ok(settled)
}

/// Settle one journal's folder: its outcome, or `None` where it waits.
fn settle_one(
    db: &Database,
    artifacts: &dyn ArtifactStore,
    workspaces: &WorkspaceService,
    points: &RestorePoints,
    journal: &RestoreJournal,
    cause: &DeferredCause,
) -> RuntimeResult<Option<FolderOutcome>> {
    let (plan, paths) = stored_plan(db, artifacts, journal)?;
    let locks = workspaces.lock_folder(journal.workspace_id)?;
    let caused_by = cause.id()?;
    let mut spans = JournalSpans::new(
        points,
        journal.requested_by,
        caused_by,
        RestorePointClosedBy::Recovery,
    );
    let folder = RestoreFolder {
        journal,
        plan: &plan,
        paths: &paths,
        own: None,
    };
    Ok(
        match workspaces.settle_restore(&locks, folder, &mut spans)? {
            Settled::Written => Some(FolderOutcome::Written),
            Settled::PutBack { .. } => Some(FolderOutcome::PutBack),
            Settled::Unsettled { held, why } => {
                tracing::warn!(restore = %journal.id, why, held = held.len(),
                    "a restore waits for its person; `oath doctor` names what waits");
                None
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::restore::{PlanEntry, RestoreDisposition};

    fn entry(path: String, disposition: RestoreDisposition) -> PlanEntry {
        PlanEntry {
            path,
            disposition,
            writer: None,
            now: None,
            becomes: None,
            not_kept: None,
            instruction: false,
            note: None,
        }
    }

    // The restore notice names at most twenty of the paths the restore left as
    // they are, each with why, and counts the rest; a path put back is counted,
    // never named as left; and each instruction file held back is named.
    #[test]
    fn the_restore_notice_names_what_was_left_within_its_bound() {
        let restore_id = oath_core::testing::DeterministicWorld::new(9).next_id();
        let mut entries: Vec<PlanEntry> = (0..25)
            .map(|n| entry(format!("left/{n:02}.txt"), RestoreDisposition::ChangedSince))
            .collect();
        entries.push(entry("back.txt".to_owned(), RestoreDisposition::Restore));
        let words = notice_words(restore_id, &entries, &["AGENTS.md".to_owned()]);
        assert!(words.contains(&restore_id.to_string()));
        assert!(words.contains("1 path(s) restored"), "{words}");
        let named = words.matches("\n- left/").count();
        assert_eq!(named, NOTICE_PATHS_NAMED, "{words}");
        assert!(words.contains("left/19.txt: changed since"), "{words}");
        assert!(!words.contains("left/20.txt"), "{words}");
        assert!(words.contains("and 5 more left as they are"), "{words}");
        assert!(!words.contains("back.txt"), "{words}");
        assert!(words.contains("accepts them: AGENTS.md."), "{words}");
        let none = notice_words(restore_id, &entries[25..], &[]);
        assert!(none.contains("Nothing it covered was left"), "{none}");
        assert!(!none.contains("accepts them"), "{none}");
    }
}
