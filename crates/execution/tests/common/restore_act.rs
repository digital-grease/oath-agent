//! A restore's fixture: a span of a turn recorded over a change of the lab's
//! folder, the plan that undoes it, its journal opened, its own restore point
//! taken, and the act and recovery's settling made as the milestone's will make
//! them, over the engine this unit builds. Shared by `restore_engine` and
//! `handle_races`, whose kill tests run the act in a process of their own and
//! judge what a host killed at a failpoint leaves.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::restore_lab::{Lab, bounds};
use oath_core::artifact::ArtifactKind;
use oath_core::checkpoint::{LedgerCursor, RuntimeCheckpoint};
use oath_core::event::{
    ContentRef, DomainEvent, NewEvent, RestorePointTaken, RuntimeCheckpointCreated, StreamRef,
    TurnStarted, UserMessageReceived,
};
use oath_core::ids::{CheckpointId, RestorePointId, TurnId};
use oath_core::restore::{
    ChangeCounts, ChangeListEntry, ChangeWriter, EntryState, PlanNames, RestoreCoverage,
    RestoreJournal, RestoreJournalStatus, RestorePlan, RestorePoint, RestorePointClosedBy,
    RestorePointReason, RestorePointStatus, RestoreTarget, WorkspaceScan, WorkspaceScanStatus,
};
use oath_core::session::{Turn, TurnStatus};
use oath_execution::isolation::WorkspaceResult;
use oath_execution::isolation::restore::engine::{
    Completion, RestoreFolder, RestoreSpans, Rollback, Settled, Staging, restore_paths,
};
use oath_execution::isolation::restore::plan::{FolderPlanRequest, PlanSpan, plan_digest};
use oath_execution::isolation::restore::{
    FolderLocks, RestoreScan, ScanBounds, ScanRequest, UndoPaths, reached,
};
use oath_store::StateMutation;
use oath_store::artifact::PutRequest;
use oath_store::repository::restore::{self as rows, JournalChange, RestorePointClose};
use oath_store::restore::{ScanState, state};

/// A span of a turn of the lab's session, recorded: its restore point and
/// the change list a close would compute, each change's writer the test's.
pub(crate) struct Span {
    pub(crate) point_id: RestorePointId,
    pub(crate) turn_id: TurnId,
    pub(crate) plan: PlanSpan,
}

/// A restore of a span, its journal opened.
#[derive(Debug, Clone)]
pub(crate) struct Undo {
    pub(crate) journal: RestoreJournal,
    pub(crate) plan: RestorePlan,
    pub(crate) paths: Vec<String>,
}

impl Undo {
    pub(crate) fn folder<'a>(&'a self, own: Option<&'a ScanState>) -> RestoreFolder<'a> {
        RestoreFolder {
            journal: &self.journal,
            plan: &self.plan,
            paths: &self.paths,
            own,
        }
    }

    /// Path `n` of the journal's paths.
    pub(crate) fn n(&self, path: &str) -> usize {
        self.paths
            .iter()
            .position(|p| p == path)
            .unwrap_or_else(|| panic!("{path} is not written: {:?}", self.paths))
    }

    /// The staging directory at the folder's root, relative to it.
    pub(crate) fn staging(&self) -> String {
        oath_core::restore::staging_name(self.journal.id)
    }
}

/// An event of the lab's session, saying `what`.
pub(crate) fn said(lab: &Lab, what: &str) -> NewEvent {
    NewEvent::builder(
        StreamRef::session(lab.world.session_id),
        lab.world.now(),
        DomainEvent::UserMessageReceived(UserMessageReceived {
            integration_prompt: None,
            integration_prompt_answer: None,
            content: ContentRef::inline(what).unwrap(),
            attachments: Vec::new(),
        }),
    )
    .id(lab.world.ids.next_id())
    .session(lab.world.session_id)
    .build()
}

/// A scan's row and the mutations that record it, as the fifth unit records
/// one: its state stored whole or as a difference, what the folder holds
/// moved.
fn scan_record(lab: &Lab, scan: &RestoreScan) -> (WorkspaceScan, Vec<StateMutation>) {
    let latest = scan.latest.as_ref();
    let (whole, bytes) = state::next_blob(latest, &scan.state);
    let (digest, _) = lab.store.put(&bytes).unwrap();
    let seq = rows::latest_scan(&lab.world.db.reader().unwrap(), lab.root)
        .unwrap()
        .map_or(1, |latest| latest.seq + 1);
    let row = WorkspaceScan {
        id: lab.world.ids.next_id(),
        workspace_id: lab.root,
        seq,
        whole,
        state_digest: Some(digest),
        status: WorkspaceScanStatus::Kept,
        coverage: scan.coverage,
        not_kept: scan.not_kept.clone(),
        entries: scan.state.len() as u64,
        stored_bytes: scan.stored_bytes,
        taken_at: lab.world.now(),
    };
    let before = latest.map_or_else(ScanState::new, |latest| (*latest.state).clone());
    let changes = before.holder_changes(&scan.state);
    let mutations = vec![
        StateMutation::InsertWorkspaceScan(Box::new(row.clone())),
        StateMutation::HoldRestoreContents {
            workspace_id: lab.root,
            seq,
            changes,
        },
    ];
    (row, mutations)
}

/// Commit `scan` with `more`, beside `event`, through the restore store's
/// last commit, which checks again every content it reused.
fn commit_scan(
    lab: &Lab,
    scan: &RestoreScan,
    event: NewEvent,
    more: Vec<StateMutation>,
) -> WorkspaceScan {
    let (row, mut mutations) = scan_record(lab, scan);
    mutations.extend(more);
    lab.store
        .commit_naming(
            &lab.world.writer,
            &scan.reused,
            &mut |digest| scan.restage(digest),
            &mut || vec![(event.clone(), mutations.clone())],
        )
        .unwrap();
    lab.service.remember_scan(scan, &row).unwrap();
    row
}

/// A running turn of the lab's session.
fn turn(lab: &Lab) -> TurnId {
    let turn = Turn {
        agent_id: Some(lab.world.agent_id),
        id: lab.world.ids.next_id(),
        session_id: lab.world.session_id,
        task_id: None,
        root_agent_id: lab.world.agent_id,
        status: TurnStatus::Running,
        trigger_event_id: lab.world.ids.next_id(),
        intent: None,
        budget_id: None,
        started_at: lab.world.now(),
        completed_at: None,
    };
    lab.world
        .writer
        .commit(
            NewEvent::builder(
                StreamRef::session(turn.session_id),
                lab.world.now(),
                DomainEvent::TurnStarted(TurnStarted {
                    turn_id: turn.id,
                    trigger_event_id: turn.trigger_event_id,
                    intent: None,
                    budget_id: None,
                }),
            )
            .id(lab.world.ids.next_id())
            .session(turn.session_id)
            .turn(turn.id)
            .build(),
            vec![StateMutation::InsertTurn(Box::new(turn.clone()))],
        )
        .unwrap();
    turn.id
}

/// A runtime checkpoint of the lab's session, at a message of its own.
fn checkpoint(lab: &Lab) -> CheckpointId {
    let said = lab
        .world
        .writer
        .commit(said(lab, "before the turn"), Vec::new())
        .unwrap();
    let checkpoint = RuntimeCheckpoint {
        id: lab.world.ids.next_id(),
        session_id: lab.world.session_id,
        at_cursor: LedgerCursor::new(said.id, said.global_seq),
        task_state_version: None,
        context_checkpoint_id: None,
        workspace_snapshot_ref: None,
        memory_watermark: None,
        child_registry_watermark: None,
        kernel_snapshot_artifact: None,
        task_state_artifact: None,
        created_at: lab.world.now(),
    };
    lab.world
        .writer
        .commit(
            NewEvent::builder(
                StreamRef::session(lab.world.session_id),
                lab.world.now(),
                DomainEvent::RuntimeCheckpointCreated(RuntimeCheckpointCreated {
                    checkpoint_id: checkpoint.id,
                    session_id: lab.world.session_id,
                    at_event_id: said.id,
                    task_state_artifact: None,
                }),
            )
            .id(lab.world.ids.next_id())
            .session(lab.world.session_id)
            .build(),
            vec![StateMutation::InsertRuntimeCheckpoint(Box::new(
                checkpoint.clone(),
            ))],
        )
        .unwrap();
    checkpoint.id
}

/// The scan of the lab's folder a span records, within the lab's bounds.
fn scan(lab: &Lab) -> RestoreScan {
    lab.service
        .scan_folder(&ScanRequest {
            workspace_id: lab.root,
            bounds: bounds(),
            resumed: false,
            undo: UndoPaths::none(),
        })
        .unwrap()
}

/// A span of a turn over `change`: the folder scanned and its restore point
/// recorded, `change` made, the folder scanned again, and its change list
/// each path both scans reached whose entry differs, its writer the
/// session's agent's file tools unless `writer` says otherwise.
pub(crate) fn span(lab: &Lab, change: impl FnOnce(&Path)) -> Span {
    span_by(lab, change, &|_| ChangeWriter::FileTool)
}

pub(crate) fn span_by(
    lab: &Lab,
    change: impl FnOnce(&Path),
    writer: &dyn Fn(&str) -> ChangeWriter,
) -> Span {
    let turn_id = turn(lab);
    let mut found = scan(lab);
    let point_id: RestorePointId = lab.world.ids.next_id();
    let (row, mut mutations) = scan_record(lab, &found);
    let scan_id = row.id;
    let point = RestorePoint {
        id: point_id,
        workspace_id: lab.root,
        session_id: lab.world.session_id,
        turn_id: Some(turn_id),
        restore_id: None,
        reason: RestorePointReason::TurnResumed,
        status: RestorePointStatus::Open,
        coverage: found.coverage,
        opened_scan_id: scan_id,
        closed_scan_id: None,
        closed_by: None,
        checkpoint_id: None,
        changes: None,
        changes_digest: None,
        left_out: Vec::new(),
        overlapped_session_ids: Vec::new(),
        taken_at: lab.world.now(),
        closed_at: None,
    };
    mutations.push(StateMutation::InsertRestorePoint(Box::new(point)));
    let event = taken(lab, point_id, Some(turn_id), None, scan_id);
    lab.store
        .commit_naming(
            &lab.world.writer,
            &found.reused,
            &mut |digest| found.restage(digest),
            &mut || vec![(event.clone(), mutations.clone())],
        )
        .unwrap();
    lab.service.remember_scan(&found, &row).unwrap();
    let before = std::mem::take(&mut found.state);
    let before_cut = found.cut();
    drop(found.release());
    change(&lab.folder);
    let left = scan(lab);
    let after = left.state.clone();
    let after_cut = left.cut();
    commit_scan(lab, &left, said(lab, "the span closes"), Vec::new());
    drop(left);
    let paths: BTreeSet<&str> = before
        .iter()
        .map(|(path, _)| path)
        .chain(after.iter().map(|(path, _)| path))
        .collect();
    let mut changes = Vec::new();
    for path in paths {
        if !reached(&before, before_cut, path) || !reached(&after, after_cut, path) {
            continue;
        }
        let (was, now) = (before.get(path), after.get(path));
        let differs = match (was, now) {
            (Some(was), Some(now)) => !was.same_as(now),
            (None, None) => false,
            _ => true,
        };
        if differs {
            changes.push(ChangeListEntry {
                path: path.to_owned(),
                found: was.cloned(),
                left: now.cloned(),
                writer: writer(path),
            });
        }
    }
    Span {
        point_id,
        turn_id,
        plan: PlanSpan {
            point_id,
            label: "the turn".to_owned(),
            changes,
        },
    }
}

/// `workspace.restore_point.taken`, as a taking commits it.
fn taken(
    lab: &Lab,
    point_id: RestorePointId,
    turn_id: Option<TurnId>,
    restore_id: Option<oath_core::ids::RestoreId>,
    scan_id: oath_core::ids::WorkspaceScanId,
) -> NewEvent {
    NewEvent::builder(
        StreamRef::session(lab.world.session_id),
        lab.world.now(),
        DomainEvent::RestorePointTaken(RestorePointTaken {
            restore_point_id: point_id,
            workspace_id: lab.root,
            turn_id,
            restore_id,
            reason: if restore_id.is_some() {
                RestorePointReason::Restore
            } else {
                RestorePointReason::TurnResumed
            },
            scan_id,
            coverage: RestoreCoverage::Whole,
            kept: 0,
            not_kept: BTreeMap::new(),
            left_out: 0,
        }),
    )
    .id(lab.world.ids.next_id())
    .session(lab.world.session_id)
    .build()
}

/// The plan of undoing `span`, with `names`, as the eighth unit stores one:
/// the folder's walk now and each path's disposition, its digest over its
/// canonical form.
pub(crate) fn plan(lab: &Lab, span: &Span, names: PlanNames) -> RestorePlan {
    plan_within(lab, span, names, bounds())
}

/// As [`plan`], its walk of the folder within `within`.
pub(crate) fn plan_within(
    lab: &Lab,
    span: &Span,
    names: PlanNames,
    within: ScanBounds,
) -> RestorePlan {
    let planned = lab
        .service
        .plan_folder(
            &FolderPlanRequest {
                look: ScanRequest {
                    workspace_id: lab.root,
                    bounds: within,
                    resumed: false,
                    undo: UndoPaths::none(),
                },
                pass_by: Vec::new(),
                spans: vec![span.plan.clone()],
                names: names.clone(),
                instruction_names: vec!["AGENTS.md".to_owned()],
                diff: false,
            },
            None,
        )
        .unwrap();
    let mut plan = RestorePlan {
        session_id: lab.world.session_id,
        workspace_id: lab.root,
        target: RestoreTarget::Turn {
            turn_id: span.turn_id,
        },
        point_ids: vec![span.point_id],
        checkpoint_id: None,
        forks_from: None,
        returns_before: Some(span.turn_id),
        names,
        entries: planned.entries,
        cannot_undo: Vec::new(),
        cannot_undo_unnamed: 0,
        ending: Vec::new(),
        processes: Vec::new(),
        overlapped: Vec::new(),
        filesystem: planned.filesystem,
        may_be_refused: planned.may_be_refused,
        notes: planned.notes,
        diff: None,
        diff_omitted: 0,
        digest: oath_core::artifact::ContentDigest::new(
            oath_core::artifact::DigestAlgorithm::Blake3,
            vec![0; 32],
        )
        .unwrap(),
    };
    plan.digest = plan_digest(&plan);
    plan
}

/// Open the journal of undoing `span` by `plan`, as the eighth unit opens
/// one at the act's step 3: the plan stored whole, the journal `OPEN` with
/// the paths it may write.
pub(crate) fn open(lab: &Lab, span: &Span, plan: RestorePlan) -> Undo {
    open_forged(lab, span, plan, |_, _| {})
}

/// [`open`], the plan first changed by `forge` given its journal's staging
/// directory's name, and stored at its own digest: a plan no planner makes,
/// for the engine's own checks to refuse.
pub(crate) fn open_forged(
    lab: &Lab,
    span: &Span,
    mut plan: RestorePlan,
    forge: impl FnOnce(&mut RestorePlan, &str),
) -> Undo {
    let checkpoint_id = checkpoint(lab);
    let id = lab.world.ids.next_id();
    forge(&mut plan, &oath_core::restore::staging_name(id));
    plan.checkpoint_id = Some(checkpoint_id);
    plan.forks_from = Some(lab.world.session_id);
    plan.digest = plan_digest(&plan);
    let plan_artifact_id = lab
        .artifacts
        .put(
            &serde_json::to_vec(&plan).unwrap(),
            PutRequest::new(ArtifactKind::Blob, "application/json"),
        )
        .unwrap()
        .id;
    let paths = restore_paths(&plan);
    let journal = RestoreJournal {
        id,
        session_id: lab.world.session_id,
        workspace_id: lab.root,
        requested_by: lab.world.principal_id,
        target: plan.target,
        plan_digest: plan.digest.clone(),
        plan_artifact_id,
        point_ids: vec![span.point_id],
        own_point_id: None,
        folder_outcome: None,
        staging: Vec::new(),
        rollback_reason: None,
        rollback_point_id: None,
        checkpoint_id: Some(checkpoint_id),
        fork_session_id: Some(lab.world.ids.next_id()),
        unarchive_session_id: None,
        status: RestoreJournalStatus::Open,
        started_at: lab.world.now(),
        ended_at: None,
    };
    lab.world
        .writer
        .commit(
            said(lab, "undo it"),
            vec![StateMutation::InsertRestoreJournal {
                journal: Box::new(journal.clone()),
                paths: paths.clone(),
            }],
        )
        .unwrap();
    Undo {
        journal,
        plan,
        paths,
    }
}

/// A span over `change`, and its undo planned with `names` and opened.
pub(crate) fn undo_of(lab: &Lab, change: impl FnOnce(&Path), names: PlanNames) -> Undo {
    let span = span(lab, change);
    let plan = plan(lab, &span, names);
    open(lab, &span, plan)
}

/// The journal as it stands in the store.
pub(crate) fn journal(lab: &Lab, undo: &Undo) -> RestoreJournal {
    rows::journal(&lab.world.db.reader().unwrap(), undo.journal.id)
        .unwrap()
        .unwrap()
}

/// The restore points of a restore, as the eighth unit takes them: a scan
/// under the locks the restore holds, its row, the point and the journal's
/// change in the point's own commit; and its close by a scan.
pub(crate) struct Spans<'l> {
    pub(crate) lab: &'l Lab,
    /// The bounds its scans are taken within.
    pub(crate) bounds: ScanBounds,
    /// Each point taken, the own first.
    pub(crate) taken: Vec<RestorePointId>,
    /// Each point closed.
    pub(crate) closed: Vec<RestorePointId>,
}

impl<'l> Spans<'l> {
    pub(crate) fn new(lab: &'l Lab) -> Self {
        Self::within(lab, bounds())
    }

    pub(crate) fn within(lab: &'l Lab, within: ScanBounds) -> Self {
        Self {
            lab,
            bounds: within,
            taken: Vec::new(),
            closed: Vec::new(),
        }
    }

    fn take(
        &mut self,
        journal: &RestoreJournal,
        locks: &FolderLocks,
        change: fn(RestorePointId) -> JournalChange,
    ) -> ScanState {
        let lab = self.lab;
        let scan = lab
            .service
            .scan_folder_under(
                locks,
                &ScanRequest {
                    workspace_id: lab.root,
                    bounds: self.bounds,
                    resumed: false,
                    undo: UndoPaths::none(),
                },
            )
            .unwrap();
        let point_id: RestorePointId = lab.world.ids.next_id();
        let (row, mut mutations) = scan_record(lab, &scan);
        let point = RestorePoint {
            id: point_id,
            workspace_id: lab.root,
            session_id: journal.session_id,
            turn_id: None,
            restore_id: Some(journal.id),
            reason: RestorePointReason::Restore,
            status: RestorePointStatus::Open,
            coverage: scan.coverage,
            opened_scan_id: row.id,
            closed_scan_id: None,
            closed_by: None,
            checkpoint_id: None,
            changes: None,
            changes_digest: None,
            left_out: Vec::new(),
            overlapped_session_ids: Vec::new(),
            taken_at: lab.world.now(),
            closed_at: None,
        };
        // The point's own commit carries the journal's change, so no kill
        // leaves a restore's point its journal does not name (amends `take`).
        mutations.push(StateMutation::InsertRestorePoint(Box::new(point)));
        mutations.push(StateMutation::ChangeRestoreJournal {
            restore_id: journal.id,
            change: change(point_id),
        });
        let event = taken(lab, point_id, None, Some(journal.id), row.id);
        lab.store
            .commit_naming(
                &lab.world.writer,
                &scan.reused,
                &mut |digest| scan.restage(digest),
                &mut || vec![(event.clone(), mutations.clone())],
            )
            .unwrap();
        lab.service.remember_scan(&scan, &row).unwrap();
        self.taken.push(point_id);
        scan.state
    }
}

impl RestoreSpans for Spans<'_> {
    fn take_own(
        &mut self,
        journal: &RestoreJournal,
        locks: &FolderLocks,
    ) -> WorkspaceResult<Result<ScanState, String>> {
        Ok(Ok(self.take(journal, locks, JournalChange::OwnPoint)))
    }

    fn take_around_rollback(
        &mut self,
        journal: &RestoreJournal,
        locks: &FolderLocks,
    ) -> WorkspaceResult<()> {
        self.take(journal, locks, JournalChange::RollbackPoint);
        Ok(())
    }

    fn close(
        &mut self,
        _journal: &RestoreJournal,
        point_id: RestorePointId,
        _restored: &BTreeMap<String, Option<EntryState>>,
        locks: &FolderLocks,
    ) -> WorkspaceResult<()> {
        let lab = self.lab;
        let scan = lab
            .service
            .scan_folder_under(
                locks,
                &ScanRequest {
                    workspace_id: lab.root,
                    bounds: self.bounds,
                    resumed: false,
                    undo: UndoPaths::none(),
                },
            )
            .unwrap();
        let (row, mut mutations) = scan_record(lab, &scan);
        mutations.push(StateMutation::CloseRestorePoint(Box::new(
            RestorePointClose {
                point_id,
                closed_scan_id: row.id,
                closed_by: RestorePointClosedBy::Ended,
                closed_at: lab.world.now(),
                coverage: scan.coverage,
                changes: ChangeCounts::default(),
                changes_digest: None,
                needs: Vec::new(),
                overlapped_session_ids: Vec::new(),
            },
        )));
        let event = said(lab, "the restore's point closes");
        lab.store
            .commit_naming(
                &lab.world.writer,
                &scan.reused,
                &mut |digest| scan.restage(digest),
                &mut || vec![(event.clone(), mutations.clone())],
            )
            .unwrap();
        lab.service.remember_scan(&scan, &row).unwrap();
        self.closed.push(point_id);
        Ok(())
    }
}

/// What the act came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Acted {
    /// Every path written, the staging directories removed.
    Written,
    /// Rolled back, why, and what the rollback left or held.
    RolledBack(String, Rollback),
    /// Neither, why.
    Unsettled(String),
}

/// The act, makes it: the folder's locks, the staging directories, the own
/// restore point, the writes; a stop recorded `ROLLING_BACK` and rolled back;
/// the staging directories removed once it settles. The archive and the fork
/// are ', and nothing here makes them.
pub(crate) fn act(lab: &Lab, undo: &Undo) -> Acted {
    act_within(lab, undo, bounds())
}

/// As [`act`], its own restore point taken within `within`.
pub(crate) fn act_within(lab: &Lab, undo: &Undo, within: ScanBounds) -> Acted {
    let locks = lab.service.lock_folder(lab.root).unwrap();
    let folder = undo.folder(None);
    let reason = match lab.service.stage_restore(&locks, folder).unwrap() {
        Staging::Ready => {
            let mut spans = Spans::within(lab, within);
            let own = spans.take_own(&undo.journal, &locks).unwrap().unwrap();
            match lab
                .service
                .complete_restore(&locks, undo.folder(Some(&own)))
                .unwrap()
            {
                Completion::Written => {
                    assert!(
                        lab.service
                            .remove_restore_staging(&locks, &undo.journal)
                            .unwrap()
                    );
                    return Acted::Written;
                }
                Completion::Stopped(stopped) => {
                    let reason = if stopped.full_disk {
                        format!("the disk is full: {}", stopped.why)
                    } else {
                        format!("{} {}", stopped.path, stopped.why)
                    };
                    return roll_back(lab, undo, &locks, Some(&own), &reason);
                }
                Completion::Refused { reason } => {
                    return roll_back(lab, undo, &locks, Some(&own), &reason);
                }
                Completion::Unsettled { why, .. } => return Acted::Unsettled(why),
            }
        }
        Staging::Refused { reason } => reason,
    };
    roll_back(lab, undo, &locks, None, &reason)
}

fn roll_back(
    lab: &Lab,
    undo: &Undo,
    locks: &FolderLocks,
    own: Option<&ScanState>,
    reason: &str,
) -> Acted {
    lab.service
        .begin_restore_rollback(&undo.journal, reason)
        .unwrap();
    let rollback = lab
        .service
        .roll_back_restore(locks, undo.folder(own))
        .unwrap();
    if rollback.settled() {
        lab.service
            .remove_restore_staging(locks, &undo.journal)
            .unwrap();
    }
    Acted::RolledBack(reason.to_owned(), rollback)
}

/// Settle the restore as a host's start settles it, with the lab's restore
/// points.
pub(crate) fn settle(lab: &Lab, undo: &Undo) -> Settled {
    settle_within(lab, undo, bounds())
}

/// As [`settle`], its restore points taken within `within`.
pub(crate) fn settle_within(lab: &Lab, undo: &Undo, within: ScanBounds) -> Settled {
    let locks = lab.service.lock_folder(lab.root).unwrap();
    let mut spans = Spans::within(lab, within);
    lab.service
        .settle_restore(&locks, undo.folder(None), &mut spans)
        .unwrap()
}

/// Every entry of the folder by path, as a person sees it: a directory with
/// its bits, a file with its bits and content, a link with its target;
/// nothing under a staging directory, which is no part of the folder.
pub(crate) fn tree(folder: &Path) -> BTreeMap<String, String> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut out = BTreeMap::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(relative) = stack.pop() {
        let dir = folder.join(&relative);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = relative.join(&name);
            let shown = path.display().to_string();
            let meta = std::fs::symlink_metadata(folder.join(&path)).unwrap();
            let mode = meta.permissions().mode() & 0o7777;
            if meta.file_type().is_symlink() {
                let target = std::fs::read_link(folder.join(&path)).unwrap();
                out.insert(shown, format!("link {}", target.display()));
            } else if meta.is_dir() {
                out.insert(shown, format!("dir {mode:o}"));
                if mode & 0o500 == 0o500 {
                    stack.push(path);
                }
            } else if meta.is_file() {
                let content = std::fs::read(folder.join(&path))
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                    .unwrap_or_else(|_| "<unreadable>".into());
                out.insert(shown, format!("file {mode:o} {content}"));
            } else {
                out.insert(shown, "other".into());
            }
        }
    }
    out
}

/// The folder as a person sees it, a restore's staging directories left
/// out.
pub(crate) fn person(folder: &Path) -> BTreeMap<String, String> {
    tree(folder)
        .into_iter()
        .filter(|(path, _)| {
            !path
                .split('/')
                .any(|name| name.starts_with(oath_core::restore::STAGING_PREFIX))
        })
        .collect()
}

/// Every entry of the staging directories at the folder's root.
pub(crate) fn staged(folder: &Path, undo: &Undo) -> Vec<String> {
    let dir = folder.join(undo.staging());
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}
