//! Undo's records in the store.
//!
//! A folder's scan, a restore point and a restore's journal, with the
//! restore points it undoes and the paths it may write, commit with an
//! event and read back whole; each record's rules hold in the repository
//! and in the table, a vocabulary's value outside its closed list never
//! stored; a restore's plan is kept by the one reference walk; and a
//! session's deletion removes its restore records and what of the restore
//! store only they named, refused while a restore of it is open or another
//! session's restore names its undo history.

use crate::common;

use common::{Bootstrap, Harness, another};
use oath_core::artifact::{ArtifactKind, ContentDigest, DigestAlgorithm};
use oath_core::checkpoint::{LedgerCursor, RuntimeCheckpoint};
use oath_core::event::{
    DomainEvent, EventEnvelope, NewEvent, RestorePointTaken, RuntimeCheckpointCreated, StreamRef,
    TurnStarted, WorkspaceCreated,
};
use oath_core::ids::{ArtifactId, CheckpointId, PrincipalId, SessionId, TurnId};
use oath_core::memory::UnitInterval;
use oath_core::restore::{
    ChangeCounts, ChangeWriter, EntryKind, LeftOutDirectory, NotKept, RestoreCoverage,
    RestoreJournal, RestoreJournalStatus, RestorePoint, RestorePointClosedBy, RestorePointReason,
    RestorePointStatus, RestoreTarget, WorkspaceScan, WorkspaceScanStatus,
};
use oath_core::session::{Turn, TurnStatus};
use oath_core::workspace::{Workspace, WorkspaceBackendKind, WorkspaceMode, WorkspaceStatus};
use oath_store::artifact::{ArtifactStore as _, PutRequest, references};
use oath_store::repository::restore;
use oath_store::{StateMutation, StoreError};
use rusqlite::Connection;

pub(crate) fn unit(
    _: oath_core::authority::EvidenceAuthority,
    _: &[oath_core::memory::MemoryEvidence],
    _: bool,
) -> UnitInterval {
    UnitInterval::new(0.5).unwrap()
}

fn commit(
    h: &Harness,
    stream: StreamRef,
    payload: DomainEvent,
    mutations: Vec<StateMutation>,
) -> Result<EventEnvelope, StoreError> {
    h.writer.commit(
        NewEvent::builder(stream, h.now(), payload)
            .id(h.world.next_id())
            .build(),
        mutations,
    )
}

/// A folder's root workspace.
pub(crate) fn folder(h: &Harness) -> Workspace {
    let workspace = Workspace {
        id: h.world.next_id(),
        backend: WorkspaceBackendKind::HostDirectory,
        host_path: Some(format!(
            "/home/user/project-{}",
            h.world.next_id::<TurnId>()
        )),
        base_ref: None,
        base_manifest_artifact_id: None,
        parent_workspace_id: None,
        mode: WorkspaceMode::LiveRw,
        owner_agent_id: None,
        status: WorkspaceStatus::Ready,
        created_at: h.now(),
        ended_at: None,
    };
    commit(
        h,
        StreamRef::workspace(workspace.id),
        DomainEvent::WorkspaceCreated(WorkspaceCreated::from(&workspace)),
        vec![StateMutation::InsertWorkspace(Box::new(workspace.clone()))],
    )
    .unwrap();
    workspace
}

/// A running turn of `b`'s session.
pub(crate) fn turn(h: &Harness, b: &Bootstrap) -> TurnId {
    let turn = Turn {
        agent_id: None,
        id: h.world.next_id(),
        session_id: b.session_id,
        task_id: None,
        root_agent_id: b.agent_id,
        status: TurnStatus::Running,
        trigger_event_id: h.world.next_id(),
        intent: None,
        budget_id: None,
        started_at: h.now(),
        completed_at: None,
    };
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(turn.session_id),
                h.now(),
                DomainEvent::TurnStarted(TurnStarted {
                    turn_id: turn.id,
                    trigger_event_id: turn.trigger_event_id,
                    intent: None,
                    budget_id: None,
                }),
            )
            .id(h.world.next_id())
            .session(turn.session_id)
            .turn(turn.id)
            .build(),
            vec![StateMutation::InsertTurn(Box::new(turn.clone()))],
        )
        .unwrap();
    turn.id
}

/// A runtime checkpoint of `b`'s session at a message of its own.
pub(crate) fn checkpoint(h: &Harness, b: &Bootstrap) -> CheckpointId {
    let said = h
        .writer
        .commit(h.user_message(b.session_id, "before the turn"), Vec::new())
        .unwrap();
    let checkpoint = RuntimeCheckpoint {
        id: h.world.next_id(),
        session_id: b.session_id,
        at_cursor: LedgerCursor::new(said.id, said.global_seq),
        task_state_version: None,
        context_checkpoint_id: None,
        workspace_snapshot_ref: None,
        memory_watermark: None,
        child_registry_watermark: None,
        kernel_snapshot_artifact: None,
        task_state_artifact: None,
        created_at: h.now(),
    };
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(b.session_id),
                h.now(),
                DomainEvent::RuntimeCheckpointCreated(RuntimeCheckpointCreated {
                    checkpoint_id: checkpoint.id,
                    session_id: b.session_id,
                    at_event_id: said.id,
                    task_state_artifact: None,
                }),
            )
            .id(h.world.next_id())
            .session(b.session_id)
            .build(),
            vec![StateMutation::InsertRuntimeCheckpoint(Box::new(
                checkpoint.clone(),
            ))],
        )
        .unwrap();
    checkpoint.id
}

fn a_scan(h: &Harness, folder: &Workspace, seq: u64) -> WorkspaceScan {
    WorkspaceScan {
        id: h.world.next_id(),
        workspace_id: folder.id,
        seq,
        whole: seq == 1,
        state_digest: None,
        status: WorkspaceScanStatus::Kept,
        coverage: RestoreCoverage::None,
        not_kept: [(NotKept::DiskFloor, 4)].into(),
        entries: 4,
        stored_bytes: 0,
        taken_at: h.now(),
    }
}

/// Record `scan`, as the scan that takes a restore point will.
fn record_scan(h: &Harness, b: &Bootstrap, scan: &WorkspaceScan) -> Result<(), StoreError> {
    h.writer
        .commit(
            h.user_message(b.session_id, "a scan"),
            vec![StateMutation::InsertWorkspaceScan(Box::new(scan.clone()))],
        )
        .map(|_| ())
}

fn a_point(
    h: &Harness,
    session: SessionId,
    folder: &Workspace,
    turn: TurnId,
    scan: &WorkspaceScan,
) -> RestorePoint {
    RestorePoint {
        id: h.world.next_id(),
        workspace_id: folder.id,
        session_id: session,
        turn_id: Some(turn),
        restore_id: None,
        reason: RestorePointReason::TurnResumed,
        status: RestorePointStatus::Open,
        coverage: RestoreCoverage::None,
        opened_scan_id: scan.id,
        closed_scan_id: None,
        closed_by: None,
        checkpoint_id: None,
        changes: None,
        changes_digest: None,
        left_out: vec![LeftOutDirectory {
            path: ".toolstate".into(),
            why: NotKept::Ignored,
            entries: 2_001,
            bytes: 142_500_000,
        }],
        overlapped_session_ids: Vec::new(),
        taken_at: h.now(),
        closed_at: None,
    }
}

/// Record `point` with its `workspace.restore_point.taken`.
fn take(h: &Harness, point: &RestorePoint) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(point.session_id),
                h.now(),
                DomainEvent::RestorePointTaken(RestorePointTaken {
                    restore_point_id: point.id,
                    workspace_id: point.workspace_id,
                    turn_id: point.turn_id,
                    restore_id: point.restore_id,
                    reason: point.reason,
                    scan_id: point.opened_scan_id,
                    coverage: point.coverage,
                    kept: 0,
                    not_kept: [(NotKept::DiskFloor, 4)].into(),
                    left_out: 1,
                }),
            )
            .id(h.world.next_id())
            .session(point.session_id)
            .build(),
            vec![StateMutation::InsertRestorePoint(Box::new(point.clone()))],
        )
        .map(|_| ())
}

fn plan(h: &Harness) -> ArtifactId {
    h.artifacts
        .put(
            b"{\"plan\":\"every path\"}",
            PutRequest::new(ArtifactKind::Blob, "application/json"),
        )
        .unwrap()
        .id
}

pub(crate) fn a_journal(
    h: &Harness,
    (session, by): (SessionId, PrincipalId),
    folder: &Workspace,
    target: TurnId,
    checkpoint: CheckpointId,
    points: Vec<oath_core::ids::RestorePointId>,
) -> RestoreJournal {
    RestoreJournal {
        id: h.world.next_id(),
        session_id: session,
        workspace_id: folder.id,
        requested_by: by,
        target: RestoreTarget::Turn { turn_id: target },
        plan_digest: ContentDigest::new(DigestAlgorithm::Blake3, vec![5; 32]).unwrap(),
        plan_artifact_id: plan(h),
        point_ids: points,
        own_point_id: None,
        folder_outcome: None,
        staging: Vec::new(),
        rollback_reason: None,
        rollback_point_id: None,
        checkpoint_id: Some(checkpoint),
        fork_session_id: Some(h.world.next_id()),
        unarchive_session_id: None,
        status: RestoreJournalStatus::Open,
        started_at: h.now(),
        ended_at: None,
    }
}

/// Record `journal` with `paths`, committed beside an event that names no
/// artifact, so what keeps its plan is the journal alone.
pub(crate) fn open(
    h: &Harness,
    journal: &RestoreJournal,
    paths: &[&str],
) -> Result<(), StoreError> {
    h.writer
        .commit(
            h.user_message(journal.session_id, "undo it"),
            vec![StateMutation::InsertRestoreJournal {
                journal: Box::new(journal.clone()),
                paths: paths.iter().map(|p| (*p).to_owned()).collect(),
            }],
        )
        .map(|_| ())
}

/// A connection to the harness's store that stores nothing of its own
/// accord: foreign keys off, so one row's values are judged by its table's
/// checks alone.
pub(crate) fn raw(h: &Harness) -> Connection {
    let c = Connection::open(h.dir.path().join("state.db")).unwrap();
    c.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
    c.pragma_update(None, "foreign_keys", "OFF").unwrap();
    c
}

/// End every turn of the store, as a deletion requires.
pub(crate) fn end_turns(h: &Harness) {
    raw(h)
        .execute(
            "UPDATE turns SET status = 'COMPLETED', completed_at = started_at",
            [],
        )
        .unwrap();
}

// A scan, a restore point and a journal, its points in their order and its
// paths in theirs, commit with an event and read back as written.
#[test]
fn a_scan_a_restore_point_and_a_journal_read_back_as_written() {
    let h = Harness::new();
    let b = h.bootstrap();
    let folder = folder(&h);
    let turn = turn(&h, &b);
    let checkpoint = checkpoint(&h, &b);
    let opened = a_scan(&h, &folder, 1);
    record_scan(&h, &b, &opened).unwrap();
    let mut point = a_point(&h, b.session_id, &folder, turn, &opened);
    point.reason = RestorePointReason::TurnStarted;
    point.checkpoint_id = Some(checkpoint);
    take(&h, &point).unwrap();
    let closing = a_scan(&h, &folder, 2);
    record_scan(&h, &b, &closing).unwrap();
    let second = RestorePoint {
        id: h.world.next_id(),
        status: RestorePointStatus::Closed,
        closed_scan_id: Some(closing.id),
        closed_by: Some(RestorePointClosedBy::Waited),
        closed_at: Some(h.now()),
        changes: Some(ChangeCounts {
            by_kind: [(EntryKind::File, 2)].into(),
            by_writer: [(ChangeWriter::FileTool, 1), (ChangeWriter::None, 1)].into(),
        }),
        overlapped_session_ids: vec![another(&h, &b).session_id],
        ..a_point(&h, b.session_id, &folder, turn, &opened)
    };
    take(&h, &second).unwrap();
    let journal = a_journal(
        &h,
        (b.session_id, b.principal_id),
        &folder,
        turn,
        checkpoint,
        vec![second.id, point.id],
    );
    open(&h, &journal, &["src/lib.rs", "notes/today.md"]).unwrap();

    let c = h.db.reader().unwrap();
    assert_eq!(restore::scan(&c, opened.id).unwrap(), Some(opened.clone()));
    assert_eq!(restore::scan(&c, closing.id).unwrap(), Some(closing));
    assert_eq!(restore::point(&c, point.id).unwrap(), Some(point.clone()));
    assert_eq!(restore::point(&c, second.id).unwrap(), Some(second.clone()));
    assert_eq!(
        restore::points_for_session(&c, b.session_id).unwrap(),
        vec![point, second]
    );
    assert_eq!(
        restore::journal(&c, journal.id).unwrap(),
        Some(journal.clone())
    );
    assert_eq!(
        restore::journal_paths(&c, journal.id).unwrap(),
        ["src/lib.rs", "notes/today.md"]
    );
    assert_eq!(restore::journal(&c, h.world.next_id()).unwrap(), None);
}

// The repository refuses a record that does not hold together before the table
// sees it, and the table refuses it too; a scan's place in its folder's
// sequence is taken once; a folder holds one open restore at a time; a
// journal's path is one a scan could record, named once; and a view is never a
// folder of undo.
#[test]
fn a_restore_record_that_does_not_hold_together_is_never_stored() {
    let h = Harness::new();
    let b = h.bootstrap();
    let folder = folder(&h);
    let turn = turn(&h, &b);
    let checkpoint = checkpoint(&h, &b);
    let scan = a_scan(&h, &folder, 1);
    record_scan(&h, &b, &scan).unwrap();
    assert!(
        record_scan(
            &h,
            &b,
            &WorkspaceScan {
                id: h.world.next_id(),
                ..scan.clone()
            }
        )
        .is_err(),
        "one scan at each place of a folder's sequence"
    );
    assert!(
        matches!(
            record_scan(
                &h,
                &b,
                &WorkspaceScan {
                    id: h.world.next_id(),
                    seq: 1,
                    whole: false,
                    ..scan.clone()
                }
            ),
            Err(StoreError::Domain(_))
        ),
        "a scan that does not hold together is refused before the table sees it"
    );
    let both = RestorePoint {
        restore_id: Some(h.world.next_id()),
        ..a_point(&h, b.session_id, &folder, turn, &scan)
    };
    assert!(matches!(take(&h, &both), Err(StoreError::Domain(_))));
    let point = a_point(&h, b.session_id, &folder, turn, &scan);
    take(&h, &point).unwrap();

    let journal = a_journal(
        &h,
        (b.session_id, b.principal_id),
        &folder,
        turn,
        checkpoint,
        vec![point.id],
    );
    let empty = RestoreJournal {
        id: h.world.next_id(),
        point_ids: Vec::new(),
        ..journal.clone()
    };
    assert!(
        matches!(open(&h, &empty, &["a"]), Err(StoreError::Domain(_))),
        "a journal that undoes nothing is refused before the table sees it"
    );
    for paths in [&["a", "a"][..], &["../outside"][..], &[".git/config"][..]] {
        assert!(open(&h, &journal, paths).is_err(), "{paths:?}");
    }
    open(&h, &journal, &["a"]).unwrap();
    let second = a_journal(
        &h,
        (b.session_id, b.principal_id),
        &folder,
        turn,
        checkpoint,
        vec![point.id],
    );
    assert!(
        open(&h, &second, &["a"]).is_err(),
        "a folder holds one open restore at a time"
    );

    // A view's records are never undo's: a restore point is a folder's.
    let c = raw(&h);
    let view_id = h.world.next_id::<oath_core::ids::WorkspaceId>().to_string();
    c.execute(
        "INSERT INTO workspaces (id, backend, base_ref, base_manifest_artifact_id,
             parent_workspace_id, mode, status, created_at)
         VALUES (?1, 'COPY', 'blake3:00', 'artifact_x', ?2, 'OVERLAY_RW', 'READY',
                 '2026-11-04T00:00:00Z')",
        [view_id.as_str(), folder.id.to_string().as_str()],
    )
    .unwrap();
    for (table, insert) in [
        (
            "workspace_scans",
            "INSERT INTO workspace_scans (id, workspace_id, seq, whole, status, coverage,
                 entries, stored_bytes, taken_at)
             VALUES ('scan_v', ?1, 1, 1, 'KEPT', 'NONE', 0, 0, 'now')",
        ),
        (
            "restore_points",
            "INSERT INTO restore_points (id, workspace_id, session_id, turn_id, reason, status,
                 coverage, opened_scan_id, taken_at)
             VALUES ('restore_point_v', ?1, 's', 't', 'TURN_RESUMED', 'OPEN', 'NONE', 'scan',
                     'now')",
        ),
        (
            "restore_journals",
            "INSERT INTO restore_journals (id, session_id, workspace_id, requested_by, target,
                 target_turn_id, plan_digest, plan_artifact_id, checkpoint_id,
                 fork_session_id, status, started_at)
             VALUES ('restore_v', 's', ?1, 'p', 'TURN', 't', 'blake3:05', 'a', 'c', 'f',
                     'OPEN', 'now')",
        ),
        (
            "restore_contents",
            "INSERT INTO restore_contents (workspace_id, digest, holders) VALUES (?1, 'd', 1)",
        ),
    ] {
        let refused = c.execute(insert, [view_id.as_str()]);
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.to_string().contains("root workspace")),
            "{table}: {refused:?}"
        );
    }
}

// Every vocabulary the restore tables store is closed by the table closes it,
// each value outside it, or in another case, refused; and the rules a record's
// fields keep with each other are the table's too.
#[test]
fn each_restore_vocabulary_column_refuses_a_value_outside_its_closed_list() {
    let h = Harness::new();
    let b = h.bootstrap();
    let folder = folder(&h);
    let turn = turn(&h, &b);
    let checkpoint = checkpoint(&h, &b);
    let scan = a_scan(&h, &folder, 1);
    record_scan(&h, &b, &scan).unwrap();
    let point = a_point(&h, b.session_id, &folder, turn, &scan);
    take(&h, &point).unwrap();
    let journal = a_journal(
        &h,
        (b.session_id, b.principal_id),
        &folder,
        turn,
        checkpoint,
        vec![point.id],
    );
    open(&h, &journal, &["a"]).unwrap();
    let c = raw(&h);
    let set = |table: &str, column: &str, value: &str, id: &str| {
        c.execute(
            &format!("UPDATE {table} SET {column} = ?1 WHERE id = ?2"),
            [value, id],
        )
    };
    let scan_id = scan.id.to_string();
    let point_id = point.id.to_string();
    let journal_id = journal.id.to_string();
    for (table, column, id, closed) in [
        (
            "workspace_scans",
            "status",
            &scan_id,
            &["KEPT", "EXPIRED"][..],
        ),
        (
            "workspace_scans",
            "coverage",
            &scan_id,
            &["WHOLE", "PARTIAL", "NONE"][..],
        ),
        (
            "restore_points",
            "coverage",
            &point_id,
            &["WHOLE", "PARTIAL", "NONE"][..],
        ),
        (
            "restore_points",
            "reason",
            &point_id,
            &["TURN_STARTED", "TURN_RESUMED"][..],
        ),
        ("restore_journals", "status", &journal_id, &["OPEN"][..]),
        (
            "restore_journals",
            "target",
            &journal_id,
            &["BEFORE", "TURN"][..],
        ),
    ] {
        for value in closed {
            set(table, column, value, id)
                .unwrap_or_else(|e| panic!("{table}.{column} {value}: {e}"));
        }
        for refused in ["UNKNOWN", "", &closed[0].to_ascii_lowercase()] {
            assert!(
                set(table, column, refused, id).is_err(),
                "{table}.{column} took {refused:?}"
            );
        }
    }
    // A close's vocabulary, and the closed restore point it belongs to.
    c.execute(
        "UPDATE restore_points SET status = 'CLOSED', closed_scan_id = 'scan_b',
             closed_by = 'RECOVERY', closed_at = 'later' WHERE id = ?1",
        [&point_id],
    )
    .unwrap();
    for value in ["WAITED", "ENDED", "RECOVERY"] {
        set("restore_points", "closed_by", value, &point_id).unwrap();
    }
    for refused in ["CANCELLED", "waited"] {
        assert!(set("restore_points", "closed_by", refused, &point_id).is_err());
    }
    for value in ["CLOSED", "EXPIRED"] {
        set("restore_points", "status", value, &point_id).unwrap();
    }
    assert!(set("restore_points", "status", "DELETED", &point_id).is_err());
    // A journal's outcomes, and its ending.
    c.execute(
        "UPDATE restore_journals SET status = 'COMPLETED', ended_at = 'later' WHERE id = ?1",
        [&journal_id],
    )
    .unwrap();
    set("restore_journals", "folder_outcome", "WRITTEN", &journal_id).unwrap();
    for refused in ["PUT_BACK", "DONE", "written"] {
        assert!(
            set("restore_journals", "folder_outcome", refused, &journal_id).is_err(),
            "{refused}"
        );
    }
    c.execute(
        "UPDATE restore_journals SET folder_outcome = NULL, status = 'ROLLED_BACK' WHERE id = ?1",
        [&journal_id],
    )
    .unwrap();
    set(
        "restore_journals",
        "folder_outcome",
        "PUT_BACK",
        &journal_id,
    )
    .unwrap();
    assert!(set("restore_journals", "folder_outcome", "WRITTEN", &journal_id).is_err());
    assert!(set("restore_journals", "status", "UNDONE", &journal_id).is_err());

    // The rules a restore point's fields keep with each other.
    for (refused, why) in [
        (
            "UPDATE restore_points SET restore_id = 'restore_x' WHERE id = ?1",
            "a span of a turn and of a restore",
        ),
        (
            "UPDATE restore_points SET restore_id = 'restore_x', reason = 'RESTORE' WHERE id = ?1",
            "a span of a turn and of a restore, taken for the restore",
        ),
        (
            "UPDATE restore_points SET turn_id = NULL WHERE id = ?1",
            "a span of neither",
        ),
        (
            "UPDATE restore_points SET status = 'OPEN' WHERE id = ?1",
            "an open span with a close",
        ),
        (
            "UPDATE restore_points SET closed_scan_id = NULL WHERE id = ?1",
            "a close with no scan",
        ),
        (
            "UPDATE restore_points SET reason = 'RESTORE' WHERE id = ?1",
            "a turn's span taken for a restore",
        ),
        (
            "UPDATE restore_points SET closed_by = NULL WHERE id = ?1",
            "a close half recorded",
        ),
        (
            "UPDATE restore_points SET closed_scan_id = opened_scan_id WHERE id = ?1",
            "closed by the scan that took it",
        ),
        (
            "UPDATE restore_points SET changes_digest = 'blake3:01' WHERE id = ?1",
            "an expired change list kept",
        ),
        (
            "UPDATE restore_points SET status = 'OPEN', closed_scan_id = NULL, closed_by = NULL,
                 closed_at = NULL, changes = '{}' WHERE id = ?1",
            "changes on an open span",
        ),
        (
            "UPDATE restore_points SET checkpoint_id = 'checkpoint_x' WHERE id = ?1",
            "a resumed span naming a checkpoint",
        ),
    ] {
        assert!(c.execute(refused, [&point_id]).is_err(), "{why}");
    }
    // And a journal's: an undo forks from a checkpoint, a redo brings the
    // original back, and an outcome never contradicts the status.
    for (refused, why) in [
        (
            "UPDATE restore_journals SET checkpoint_id = NULL WHERE id = ?1",
            "an undo with no checkpoint",
        ),
        (
            "UPDATE restore_journals SET fork_session_id = NULL WHERE id = ?1",
            "an undo with no fork",
        ),
        (
            "UPDATE restore_journals SET unarchive_session_id = 's' WHERE id = ?1",
            "an undo bringing a session back",
        ),
        (
            "UPDATE restore_journals SET target = 'RESTORE' WHERE id = ?1",
            "a redo naming a turn",
        ),
        (
            "UPDATE restore_journals SET target_restore_id = 'restore_x' WHERE id = ?1",
            "an undo naming a restore",
        ),
        (
            "UPDATE restore_journals SET target_turn_id = NULL WHERE id = ?1",
            "an undo naming no turn",
        ),
        (
            "UPDATE restore_journals SET status = 'OPEN' WHERE id = ?1",
            "an open journal ended",
        ),
        (
            "UPDATE restore_journals SET status = 'COMPLETED', folder_outcome = 'PUT_BACK'
             WHERE id = ?1",
            "a completion that put the folder back",
        ),
    ] {
        assert!(c.execute(refused, [&journal_id]).is_err(), "{why}");
    }
    // A scan's: its first is whole, and an expired one's state is gone.
    assert!(
        c.execute(
            "UPDATE workspace_scans SET whole = 0 WHERE id = ?1",
            [&scan_id]
        )
        .is_err()
    );
    assert!(
        c.execute(
            "UPDATE workspace_scans SET status = 'EXPIRED', state_digest = 'blake3:01'
             WHERE id = ?1",
            [&scan_id]
        )
        .is_err()
    );
}

// `restore_journals.plan_artifact_id` is declared a reference to `artifacts`,
// and the one reference walk reads it, so the collection keeps a restore's plan
// though no event named it.
#[test]
fn a_restores_plan_is_kept_by_the_one_reference_walk() {
    let h = Harness::new();
    let b = h.bootstrap();
    let folder = folder(&h);
    let turn = turn(&h, &b);
    let checkpoint = checkpoint(&h, &b);
    let scan = a_scan(&h, &folder, 1);
    record_scan(&h, &b, &scan).unwrap();
    let point = a_point(&h, b.session_id, &folder, turn, &scan);
    take(&h, &point).unwrap();
    let journal = a_journal(
        &h,
        (b.session_id, b.principal_id),
        &folder,
        turn,
        checkpoint,
        vec![point.id],
    );
    let unnamed = plan(&h);
    open(&h, &journal, &["a"]).unwrap();
    let found = references(
        &h.db.reader().unwrap(),
        &[journal.plan_artifact_id, unnamed],
    )
    .unwrap();
    assert!(
        found.contains(&journal.plan_artifact_id),
        "the plan is kept"
    );
    // A different artifact of the same bytes is its own record, named by
    // nothing.
    assert_ne!(journal.plan_artifact_id, unnamed);
    assert!(!found.contains(&unnamed));
}

// A session's deletion removes its restore points, its restores' journals with
// the restore points they undo and the paths they may write, what its closed
// restore points' change lists need, and each blob of the restore store those
// rows named and no remaining row does, its row in the commit and its file once
// it is unlinked under the writer; the folder's scans, the content the folder's
// latest state still holds, and another session's restore points stay.
#[test]
fn a_sessions_deletion_removes_its_restore_records_and_the_content_no_row_names() {
    let h = Harness::new();
    let a = h.bootstrap();
    let b = another(&h, &a);
    let folder = folder(&h);
    let store = oath_store::restore::RestoreStore::open(
        h.dir.path().join("restore"),
        std::sync::Arc::clone(&h.db),
        h.clock.clone(),
    )
    .unwrap();
    // A content the folder holds, which its scans' states name.
    let (held, _) = store.put(b"a file the folder still holds").unwrap();
    let (state, _) = store.put(b"{\"a state\":1}").unwrap();
    let opened = WorkspaceScan {
        state_digest: Some(state.clone()),
        coverage: RestoreCoverage::Whole,
        ..a_scan(&h, &folder, 1)
    };
    h.writer
        .commit(
            h.user_message(b.session_id, "a scan"),
            vec![
                StateMutation::InsertWorkspaceScan(Box::new(opened.clone())),
                StateMutation::HoldRestoreContents {
                    workspace_id: folder.id,
                    seq: 1,
                    changes: vec![(held.clone(), 1)],
                },
            ],
        )
        .unwrap();
    let closing = a_scan(&h, &folder, 2);
    record_scan(&h, &b, &closing).unwrap();

    let a_turn = turn(&h, &a);
    let a_checkpoint = checkpoint(&h, &a);
    let point = a_point(&h, a.session_id, &folder, a_turn, &opened);
    take(&h, &point).unwrap();
    // Its change list, named by its row alone, and what it needs.
    let (changes, _) = store.put(b"{\"a change list\":1}").unwrap();
    h.writer
        .commit(
            h.user_message(a.session_id, "closed"),
            vec![StateMutation::CloseRestorePoint(Box::new(
                oath_store::repository::restore::RestorePointClose {
                    point_id: point.id,
                    closed_scan_id: closing.id,
                    closed_by: RestorePointClosedBy::Ended,
                    closed_at: h.now(),
                    coverage: RestoreCoverage::Whole,
                    changes: ChangeCounts::default(),
                    changes_digest: Some(changes.clone()),
                    needs: vec![held.clone()],
                    overlapped_session_ids: Vec::new(),
                },
            ))],
        )
        .unwrap();
    let journal = RestoreJournal {
        status: RestoreJournalStatus::Completed,
        ended_at: Some(h.now()),
        ..a_journal(
            &h,
            (a.session_id, a.principal_id),
            &folder,
            a_turn,
            a_checkpoint,
            vec![point.id],
        )
    };
    open(&h, &journal, &["src/lib.rs"]).unwrap();
    // The other session's restore point, which stays.
    let b_turn = turn(&h, &b);
    let kept = a_point(&h, b.session_id, &folder, b_turn, &closing);
    take(&h, &kept).unwrap();
    // A change list the same bytes as another session's, one blob for both:
    // it stays for the other.
    let (shared, _) = store.put(b"{\"the same change list\":1}").unwrap();
    let close_with = |point: &RestorePoint, digest: &ContentDigest| {
        h.writer
            .commit(
                h.user_message(point.session_id, "closed"),
                vec![StateMutation::CloseRestorePoint(Box::new(
                    oath_store::repository::restore::RestorePointClose {
                        point_id: point.id,
                        closed_scan_id: closing.id,
                        closed_by: RestorePointClosedBy::Ended,
                        closed_at: h.now(),
                        coverage: RestoreCoverage::Whole,
                        changes: ChangeCounts::default(),
                        changes_digest: Some(digest.clone()),
                        needs: Vec::new(),
                        overlapped_session_ids: Vec::new(),
                    },
                ))],
            )
            .unwrap();
    };
    let a_shared = a_point(&h, a.session_id, &folder, a_turn, &opened);
    take(&h, &a_shared).unwrap();
    close_with(&a_shared, &shared);
    let b_shared = a_point(&h, b.session_id, &folder, b_turn, &opened);
    take(&h, &b_shared).unwrap();
    close_with(&b_shared, &shared);
    // A restore point naming the session's turn goes with the turn.
    let crossed = a_point(&h, b.session_id, &folder, a_turn, &closing);
    take(&h, &crossed).unwrap();
    end_turns(&h);

    let deleted = h
        .writer
        .delete_session(a.session_id, a.principal_id, &unit)
        .unwrap();
    let c = h.db.reader().unwrap();
    assert_eq!(restore::point(&c, point.id).unwrap(), None);
    assert!(
        restore::points_for_session(&c, a.session_id)
            .unwrap()
            .is_empty()
    );
    assert_eq!(restore::journal(&c, journal.id).unwrap(), None);
    assert!(restore::journal_paths(&c, journal.id).unwrap().is_empty());
    assert!(restore::point_contents(&c, point.id).unwrap().is_empty());
    for table in [
        "restore_journal_points",
        "restore_journal_paths",
        "restore_point_contents",
    ] {
        let left: i64 = c
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 0, "{table}");
    }
    assert_eq!(restore::point(&c, kept.id).unwrap(), Some(kept));
    assert_eq!(restore::point(&c, crossed.id).unwrap(), None);
    assert_eq!(restore::scan(&c, opened.id).unwrap(), Some(opened));
    // The change list's row went in the commit; its file waits for the
    // unlink, which takes only what no row names.
    assert_eq!(deleted.restore_blobs, vec![changes.clone()]);
    assert!(
        restore::blob(&c, &shared).unwrap().is_some(),
        "still the other's"
    );
    assert!(store.read(&shared).is_ok(), "and its file there");
    assert!(restore::blob(&c, &changes).unwrap().is_none());
    assert!(store.blob_path(&changes).exists());
    assert_eq!(
        store
            .unlink_unnamed(&[changes.clone(), held.clone(), state.clone()])
            .unwrap(),
        1
    );
    assert!(!store.blob_path(&changes).exists());
    // What the folder still holds, and its state, stay.
    assert_eq!(store.read(&held).unwrap(), b"a file the folder still holds");
    assert!(store.read(&state).is_ok());
    // The restore's plan, named by nothing surviving, went with it.
    assert!(!h.artifacts.exists(journal.plan_artifact_id).unwrap());
}

// A session's deletion is refused while a restore of it is open, as while any
// effect of it is in flight, and while another session's restore names its undo
// history (a restore point of its among those undone, a restore of its redone,
// the session itself to bring back), naming that session; the restore points
// that are a deleted session's restores' own spans go with them, and nothing
// else of another session's.
#[test]
fn a_deletion_is_refused_while_a_restore_of_it_is_open_or_another_restore_names_it() {
    let h = Harness::new();
    let a = h.bootstrap();
    let c = another(&h, &a);
    let folder = folder(&h);
    let scan = a_scan(&h, &folder, 1);
    record_scan(&h, &a, &scan).unwrap();
    let a_turn = turn(&h, &a);
    let a_checkpoint = checkpoint(&h, &a);
    let point = a_point(&h, a.session_id, &folder, a_turn, &scan);
    take(&h, &point).unwrap();
    let journal = a_journal(
        &h,
        (a.session_id, a.principal_id),
        &folder,
        a_turn,
        a_checkpoint,
        vec![point.id],
    );
    open(&h, &journal, &["a"]).unwrap();
    end_turns(&h);
    let refused = h.writer.delete_session(a.session_id, a.principal_id, &unit);
    assert!(
        matches!(&refused, Err(StoreError::InvalidTransition { actual, .. })
            if actual.contains(&journal.id.to_string())),
        "{refused:?}"
    );
    assert_eq!(
        oath_store::deletion::refusal(&h.db.reader().unwrap(), a.session_id, &[]).unwrap(),
        Some(oath_store::deletion::DeletionRefusal::InFlight(vec![
            journal.id.to_string()
        ]))
    );
    assert!(
        oath_store::repository::session::get(&h.db.reader().unwrap(), a.session_id)
            .unwrap()
            .is_some(),
        "nothing removed"
    );
    let raw = raw(&h);
    raw.execute(
        "UPDATE restore_journals SET status = 'COMPLETED', ended_at = started_at WHERE id = ?1",
        [journal.id.to_string()],
    )
    .unwrap();

    // Another session's restore undoing a restore point of `a`'s.
    let c_turn = turn(&h, &c);
    let c_checkpoint = checkpoint(&h, &c);
    end_turns(&h);
    let undoing = RestoreJournal {
        status: RestoreJournalStatus::Completed,
        ended_at: Some(h.now()),
        ..a_journal(
            &h,
            (c.session_id, c.principal_id),
            &folder,
            c_turn,
            c_checkpoint,
            vec![point.id],
        )
    };
    open(&h, &undoing, &["b"]).unwrap();
    let names = |h: &Harness| {
        oath_store::deletion::refusal(&h.db.reader().unwrap(), a.session_id, &[]).unwrap()
    };
    assert_eq!(
        names(&h),
        Some(oath_store::deletion::DeletionRefusal::Restored(vec![
            c.session_id
        ]))
    );
    assert!(
        h.writer
            .delete_session(a.session_id, a.principal_id, &unit)
            .is_err()
    );
    raw.execute(
        "DELETE FROM restore_journal_points WHERE journal_id = ?1",
        [undoing.id.to_string()],
    )
    .unwrap();
    raw.execute(
        "DELETE FROM restore_journal_paths WHERE journal_id = ?1",
        [undoing.id.to_string()],
    )
    .unwrap();
    raw.execute(
        "DELETE FROM restore_journals WHERE id = ?1",
        [undoing.id.to_string()],
    )
    .unwrap();
    assert_eq!(names(&h), None);

    // Each other way a restore of `c`'s names what deleting `a` removes,
    // one at a time: the session to bring back, a restore of `a`'s to
    // redo, a turn or a checkpoint of `a`'s, a restore point of `a`'s as
    // its own span. Written with the table's references unchecked, so each
    // names that alone.
    let point_id = point.id.to_string();
    let a_journal_id = journal.id.to_string();
    let (a_session, turn_id, checkpoint_id) = (
        a.session_id.to_string(),
        a_turn.to_string(),
        a_checkpoint.to_string(),
    );
    for (why, target, turn, restore_id, checkpoint, fork, unarchive, own) in [
        (
            "bringing it back",
            "RESTORE",
            None,
            Some("restore_x"),
            None,
            None,
            Some(a_session.as_str()),
            None,
        ),
        (
            "redoing its restore",
            "RESTORE",
            None,
            Some(&*a_journal_id),
            None,
            None,
            Some("session_x"),
            None,
        ),
        (
            "undoing its turn",
            "TURN",
            Some(&*turn_id),
            None,
            Some("checkpoint_x"),
            Some("f"),
            None,
            None,
        ),
        (
            "forking from its checkpoint",
            "TURN",
            Some("turn_x"),
            None,
            Some(&*checkpoint_id),
            Some("f"),
            None,
            None,
        ),
        (
            "its restore point as its own span",
            "TURN",
            Some("turn_x"),
            None,
            Some("checkpoint_x"),
            Some("f"),
            None,
            Some(&*point_id),
        ),
    ] {
        raw.execute(
            "INSERT INTO restore_journals (id, session_id, workspace_id, requested_by, target,
                 target_turn_id, target_restore_id, plan_digest, plan_artifact_id,
                 own_point_id, checkpoint_id, fork_session_id, unarchive_session_id, status,
                 started_at, ended_at)
             VALUES ('restore_dependent', ?1, ?2, 'p', ?3, ?4, ?5, 'blake3:07', 'a', ?6, ?7,
                     ?8, ?9, 'COMPLETED', 'now', 'now')",
            rusqlite::params![
                c.session_id.to_string(),
                folder.id.to_string(),
                target,
                turn,
                restore_id,
                own,
                checkpoint,
                fork,
                unarchive
            ],
        )
        .unwrap();
        assert_eq!(
            names(&h),
            Some(oath_store::deletion::DeletionRefusal::Restored(vec![
                c.session_id
            ])),
            "{why}"
        );
        raw.execute(
            "DELETE FROM restore_journals WHERE id = 'restore_dependent'",
            [],
        )
        .unwrap();
        // The same restore point as the one around a rollback (the
        // milestone's).
        if own.is_some() {
            raw.execute(
                "INSERT INTO restore_journals (id, session_id, workspace_id, requested_by,
                     target, target_turn_id, plan_digest, plan_artifact_id, own_point_id,
                     rollback_point_id, checkpoint_id, fork_session_id, status, started_at,
                     ended_at, rollback_reason)
                 VALUES ('restore_dependent', ?1, ?2, 'p', 'TURN', 'turn_x', 'blake3:07', 'a',
                         'point_own', ?3, 'checkpoint_x', 'f', 'ROLLED_BACK', 'now', 'now',
                         'why')",
                rusqlite::params![c.session_id.to_string(), folder.id.to_string(), own],
            )
            .unwrap();
            assert_eq!(
                names(&h),
                Some(oath_store::deletion::DeletionRefusal::Restored(vec![
                    c.session_id
                ])),
                "{why}, as the one around a rollback"
            );
            raw.execute(
                "DELETE FROM restore_journals WHERE id = 'restore_dependent'",
                [],
            )
            .unwrap();
        }
    }
    assert_eq!(names(&h), None);

    // A redo of `c`'s, bringing `a` back and reversing `a`'s restore.
    let own = RestorePoint {
        turn_id: None,
        restore_id: Some(journal.id),
        reason: RestorePointReason::Restore,
        ..a_point(&h, a.session_id, &folder, a_turn, &scan)
    };
    take(&h, &own).unwrap();
    let redo = RestoreJournal {
        id: h.world.next_id(),
        session_id: c.session_id,
        workspace_id: folder.id,
        requested_by: c.principal_id,
        target: RestoreTarget::Restore {
            restore_id: journal.id,
        },
        plan_digest: ContentDigest::new(DigestAlgorithm::Blake3, vec![6; 32]).unwrap(),
        plan_artifact_id: plan(&h),
        point_ids: vec![own.id],
        own_point_id: None,
        folder_outcome: None,
        staging: Vec::new(),
        rollback_reason: None,
        rollback_point_id: None,
        checkpoint_id: None,
        fork_session_id: None,
        unarchive_session_id: Some(a.session_id),
        status: RestoreJournalStatus::Completed,
        started_at: h.now(),
        ended_at: Some(h.now()),
    };
    open(&h, &redo, &["a"]).unwrap();
    assert_eq!(
        names(&h),
        Some(oath_store::deletion::DeletionRefusal::Restored(vec![
            c.session_id
        ]))
    );
    // The redo's own span is in `a`'s line, and names the redo: deleting
    // `c` takes it with the redo, and nothing else of `a`'s.
    let redo_span = RestorePoint {
        turn_id: None,
        restore_id: Some(redo.id),
        reason: RestorePointReason::Restore,
        ..a_point(&h, a.session_id, &folder, a_turn, &scan)
    };
    take(&h, &redo_span).unwrap();
    h.writer
        .delete_session(c.session_id, c.principal_id, &unit)
        .unwrap();
    let r = h.db.reader().unwrap();
    assert_eq!(restore::journal(&r, redo.id).unwrap(), None);
    assert_eq!(restore::point(&r, redo_span.id).unwrap(), None);
    assert_eq!(restore::point(&r, own.id).unwrap(), Some(own));
    assert_eq!(restore::point(&r, point.id).unwrap(), Some(point));
    assert!(restore::journal(&r, journal.id).unwrap().is_some());
    assert_eq!(names(&h), None);
    h.writer
        .delete_session(a.session_id, a.principal_id, &unit)
        .unwrap();
    let r = h.db.reader().unwrap();
    for table in oath_store::restore::RESTORE_TABLES {
        let rows: i64 = r
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        let expected = i64::from(*table == "workspace_scans");
        assert_eq!(rows, expected, "{table}");
    }
}

/// A restore's own span's restore point, recorded with its journal's change
/// in the point's own commit, as the eighth unit's `take` records one.
fn take_for(
    h: &Harness,
    journal: &RestoreJournal,
    folder: &Workspace,
    scan: &WorkspaceScan,
    change: fn(oath_core::ids::RestorePointId) -> restore::JournalChange,
) -> Result<RestorePoint, StoreError> {
    let point = RestorePoint {
        id: h.world.next_id(),
        workspace_id: folder.id,
        session_id: journal.session_id,
        turn_id: None,
        restore_id: Some(journal.id),
        reason: RestorePointReason::Restore,
        status: RestorePointStatus::Open,
        coverage: RestoreCoverage::None,
        opened_scan_id: scan.id,
        closed_scan_id: None,
        closed_by: None,
        checkpoint_id: None,
        changes: None,
        changes_digest: None,
        left_out: Vec::new(),
        overlapped_session_ids: Vec::new(),
        taken_at: h.now(),
        closed_at: None,
    };
    h.writer
        .commit(
            h.user_message(journal.session_id, "the restore's own span"),
            vec![
                StateMutation::InsertRestorePoint(Box::new(point.clone())),
                StateMutation::ChangeRestoreJournal {
                    restore_id: journal.id,
                    change: change(point.id),
                },
            ],
        )
        .map(|_| point)
}

// As the milestone's amends the journal: its staging directories are recorded
// before any is made, each once and named for it; its own point is set once
// from `OPEN` in that point's own commit, and only a point of the restore's own
// span; its rollback is decided once, `ROLLING_BACK` with its reason, from
// `OPEN` alone; a restore point around it from `ROLLING_BACK`, after the own;
// and its folder's outcome once, `WRITTEN` from `OPEN` and `PUT_BACK` from
// `ROLLING_BACK`. A settled journal takes no change.
#[test]
fn a_journal_records_its_staging_its_rollback_and_its_outcome_once_each() {
    let h = Harness::new();
    let b = h.bootstrap();
    let folder = folder(&h);
    let scan = a_scan(&h, &folder, 1);
    record_scan(&h, &b, &scan).unwrap();
    let turn = turn(&h, &b);
    let checkpoint = checkpoint(&h, &b);
    let point = a_point(&h, b.session_id, &folder, turn, &scan);
    take(&h, &point).unwrap();
    let journal = a_journal(
        &h,
        (b.session_id, b.principal_id),
        &folder,
        turn,
        checkpoint,
        vec![point.id],
    );
    open(&h, &journal, &["a"]).unwrap();
    let change = |change: restore::JournalChange| {
        restore::change_journal_alone(&h.writer, journal.id, &change)
    };
    let name = oath_core::restore::staging_name(journal.id);
    let root = change(restore::JournalChange::Staging(vec![name.clone()])).unwrap();
    assert_eq!(root.staging, std::slice::from_ref(&name));
    let both = change(restore::JournalChange::Staging(vec![
        name.clone(),
        format!("mnt/{name}"),
    ]))
    .unwrap();
    assert_eq!(
        both.staging,
        [name.clone(), format!("mnt/{name}")],
        "each once"
    );
    assert!(matches!(
        change(restore::JournalChange::Staging(vec![
            ".oath-restore.restore_x".into()
        ])),
        Err(StoreError::Domain(_))
    ));
    let refused = |result: Result<RestoreJournal, StoreError>| {
        matches!(result, Err(StoreError::InvalidTransition { .. }))
    };
    assert!(refused(change(restore::JournalChange::FolderOutcome(
        oath_core::restore::FolderOutcome::PutBack
    ))));
    assert!(
        matches!(
            change(restore::JournalChange::OwnPoint(point.id)),
            Err(StoreError::Domain(_))
        ),
        "a turn's span is no restore's own"
    );
    let later = self::turn(&h, &b);
    let another = a_point(&h, b.session_id, &folder, later, &scan);
    take(&h, &another).unwrap();
    assert!(
        matches!(
            change(restore::JournalChange::OwnPoint(another.id)),
            Err(StoreError::Domain(_))
        ),
        "a point the journal does not undo is no restore's own either"
    );
    let own = take_for(
        &h,
        &journal,
        &folder,
        &scan,
        restore::JournalChange::OwnPoint,
    )
    .unwrap();
    let stored = restore::journal(&h.db.reader().unwrap(), journal.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.own_point_id,
        Some(own.id),
        "set in the point's own commit"
    );
    assert!(
        take_for(
            &h,
            &journal,
            &folder,
            &scan,
            restore::JournalChange::OwnPoint
        )
        .is_err()
    );
    assert!(
        take_for(
            &h,
            &journal,
            &folder,
            &scan,
            restore::JournalChange::RollbackPoint
        )
        .is_err(),
        "no restore point around a rollback not decided"
    );
    let rolling = change(restore::JournalChange::RollingBack {
        reason: "a.txt changed since the plan".into(),
    })
    .unwrap();
    assert_eq!(rolling.status, RestoreJournalStatus::RollingBack);
    assert_eq!(
        rolling.rollback_reason.as_deref(),
        Some("a.txt changed since the plan")
    );
    assert!(refused(change(restore::JournalChange::RollingBack {
        reason: "again".into()
    })));
    assert!(refused(change(restore::JournalChange::FolderOutcome(
        oath_core::restore::FolderOutcome::Written
    ))));
    assert!(refused(change(restore::JournalChange::OwnPoint(own.id))));
    let around = take_for(
        &h,
        &journal,
        &folder,
        &scan,
        restore::JournalChange::RollbackPoint,
    )
    .unwrap();
    assert!(
        take_for(
            &h,
            &journal,
            &folder,
            &scan,
            restore::JournalChange::RollbackPoint
        )
        .is_err(),
        "once"
    );
    let put_back = change(restore::JournalChange::FolderOutcome(
        oath_core::restore::FolderOutcome::PutBack,
    ))
    .unwrap();
    assert_eq!(put_back.rollback_point_id, Some(around.id));
    assert_eq!(
        put_back.folder_outcome,
        Some(oath_core::restore::FolderOutcome::PutBack)
    );
    assert!(refused(change(restore::JournalChange::FolderOutcome(
        oath_core::restore::FolderOutcome::PutBack
    ))));
    assert_eq!(
        restore::unsettled_journals(&h.db.reader().unwrap())
            .unwrap()
            .iter()
            .map(|j| j.id)
            .collect::<Vec<_>>(),
        [journal.id],
        "ROLLING_BACK is unsettled"
    );
    raw(&h)
        .execute(
            "UPDATE restore_journals SET status = 'ROLLED_BACK', ended_at = started_at
             WHERE id = ?1",
            [journal.id.to_string()],
        )
        .unwrap();
    let settled = change(restore::JournalChange::Staging(vec![name]));
    let shown = format!("{settled:?}");
    assert!(refused(settled), "{shown}");
    assert!(
        restore::unsettled_journals(&h.db.reader().unwrap())
            .unwrap()
            .is_empty()
    );
}

// The table holds the journal's new rules too: an unsettled journal is
// open-ended and a settled one ended; `ROLLING_BACK` carries its reason, which
// `OPEN` and `COMPLETED` never do; `ROLLING_BACK` never stands with its folder
// written, nor `OPEN` with it put back; a restore point around a rollback is a
// rollback's, after the own and another; its staging is an array; and a folder
// has at most one unsettled journal, `OPEN` or `ROLLING_BACK`.
#[test]
fn each_unsettled_journals_rule_is_held_by_the_table_too() {
    let h = Harness::new();
    let b = h.bootstrap();
    let folder = folder(&h);
    let scan = a_scan(&h, &folder, 1);
    record_scan(&h, &b, &scan).unwrap();
    let turn = turn(&h, &b);
    let checkpoint = checkpoint(&h, &b);
    let point = a_point(&h, b.session_id, &folder, turn, &scan);
    take(&h, &point).unwrap();
    let journal = a_journal(
        &h,
        (b.session_id, b.principal_id),
        &folder,
        turn,
        checkpoint,
        vec![point.id],
    );
    open(&h, &journal, &["a"]).unwrap();
    let own = take_for(
        &h,
        &journal,
        &folder,
        &scan,
        restore::JournalChange::OwnPoint,
    )
    .unwrap();
    let id = journal.id.to_string();
    let c = raw(&h);
    let at = |sql: &str| c.execute(sql, [&id]);
    at(
        "UPDATE restore_journals SET status = 'ROLLING_BACK', rollback_reason = 'why'
        WHERE id = ?1",
    )
    .unwrap();
    for (sql, why) in [
        (
            "UPDATE restore_journals SET rollback_reason = NULL WHERE id = ?1",
            "rolling back with no reason",
        ),
        (
            "UPDATE restore_journals SET rollback_reason = '' WHERE id = ?1",
            "an empty reason",
        ),
        (
            "UPDATE restore_journals SET ended_at = 'later' WHERE id = ?1",
            "an unsettled journal ended",
        ),
        (
            "UPDATE restore_journals SET folder_outcome = 'WRITTEN' WHERE id = ?1",
            "rolling back with its folder written",
        ),
        (
            "UPDATE restore_journals SET status = 'OPEN' WHERE id = ?1",
            "open with a reason",
        ),
        (
            "UPDATE restore_journals SET status = 'COMPLETED', ended_at = 'later' WHERE id = ?1",
            "completed with a reason",
        ),
        (
            "UPDATE restore_journals SET staging = '{}' WHERE id = ?1",
            "staging that is no array",
        ),
        (
            "UPDATE restore_journals SET status = 'UNDONE' WHERE id = ?1",
            "a state outside the closed list",
        ),
    ] {
        assert!(at(sql).is_err(), "{why}");
    }
    c.execute(
        "UPDATE restore_journals SET rollback_point_id = ?2 WHERE id = ?1",
        [&id, &own.id.to_string()],
    )
    .expect_err("the own point is never the one around a rollback");
    let around = take_for(
        &h,
        &journal,
        &folder,
        &scan,
        restore::JournalChange::RollbackPoint,
    )
    .unwrap();
    at("UPDATE restore_journals SET status = 'OPEN', rollback_reason = NULL WHERE id = ?1")
        .expect_err("a point around a rollback is a rollback's");
    at(
        "UPDATE restore_journals SET status = 'ROLLED_BACK', ended_at = 'later',
        folder_outcome = 'PUT_BACK' WHERE id = ?1",
    )
    .unwrap();
    let _ = around;
    // At most one unsettled journal per folder, `ROLLING_BACK` among them.
    at(
        "UPDATE restore_journals SET status = 'ROLLING_BACK', ended_at = NULL,
        folder_outcome = NULL WHERE id = ?1",
    )
    .unwrap();
    let second = a_journal(
        &h,
        (b.session_id, b.principal_id),
        &folder,
        turn,
        checkpoint,
        vec![point.id],
    );
    assert!(
        matches!(
            open(&h, &second, &["b"]),
            Err(StoreError::AlreadyExists { .. })
        ),
        "a second unsettled journal in the folder"
    );
    at("UPDATE restore_journals SET status = 'ROLLED_BACK', ended_at = 'later' WHERE id = ?1")
        .unwrap();
    open(&h, &second, &["b"]).unwrap();
    // `OPEN` with its folder put back, before any rollback recorded.
    c.execute(
        "UPDATE restore_journals SET folder_outcome = 'PUT_BACK' WHERE id = ?1",
        [second.id.to_string()],
    )
    .expect_err("a folder put back with no rollback recorded");
}

// Amends the readers of a journal's state: a session's deletion is refused
// while a restore of it is `ROLLING_BACK` as while it is `OPEN`, and a fork's
// while a redo reversing the restore that made it is unsettled, so the redo's
// rollback can still unarchive it; and an instruction file a rolling-back
// restore may write is the restore's to `writers_since`.
#[test]
fn a_rolling_back_restore_is_in_flight_to_every_reader_of_its_state() {
    let h = Harness::new();
    let a = h.bootstrap();
    let fork = another(&h, &a);
    let folder = folder(&h);
    let scan = a_scan(&h, &folder, 1);
    record_scan(&h, &a, &scan).unwrap();
    let a_turn = turn(&h, &a);
    let a_checkpoint = checkpoint(&h, &a);
    let point = a_point(&h, a.session_id, &folder, a_turn, &scan);
    take(&h, &point).unwrap();
    let undo = RestoreJournal {
        fork_session_id: Some(fork.session_id),
        ..a_journal(
            &h,
            (a.session_id, a.principal_id),
            &folder,
            a_turn,
            a_checkpoint,
            vec![point.id],
        )
    };
    open(&h, &undo, &["AGENTS.md"]).unwrap();
    restore::change_journal_alone(
        &h.writer,
        undo.id,
        &restore::JournalChange::RollingBack {
            reason: "a path changed".into(),
        },
    )
    .unwrap();
    end_turns(&h);
    let refusal =
        |session| oath_store::deletion::refusal(&h.db.reader().unwrap(), session, &[]).unwrap();
    assert_eq!(
        refusal(a.session_id),
        Some(oath_store::deletion::DeletionRefusal::InFlight(vec![
            undo.id.to_string()
        ])),
        "ROLLING_BACK is in flight"
    );
    assert_eq!(
        oath_store::repository::instruction::writers_since(
            &h.db.reader().unwrap(),
            folder.id,
            "AGENTS.md",
            Some(oath_core::event::GlobalSeq::new(u64::MAX >> 2)),
        )
        .unwrap(),
        Some(oath_core::workspace::InstructionWriter::Restore),
        "a rolling-back restore may write it"
    );
    raw(&h)
        .execute(
            "UPDATE restore_journals SET status = 'COMPLETED', ended_at = 'later',
                 rollback_reason = NULL WHERE id = ?1",
            [undo.id.to_string()],
        )
        .unwrap();
    // A redo of that undo, in the original's line, unsettled: the fork it
    // archives is in flight.
    let own = RestorePoint {
        turn_id: None,
        restore_id: Some(undo.id),
        reason: RestorePointReason::Restore,
        ..a_point(&h, a.session_id, &folder, a_turn, &scan)
    };
    take(&h, &own).unwrap();
    let redo = RestoreJournal {
        id: h.world.next_id(),
        session_id: a.session_id,
        workspace_id: folder.id,
        requested_by: a.principal_id,
        target: RestoreTarget::Restore {
            restore_id: undo.id,
        },
        plan_digest: ContentDigest::new(DigestAlgorithm::Blake3, vec![6; 32]).unwrap(),
        plan_artifact_id: plan(&h),
        point_ids: vec![own.id],
        own_point_id: None,
        folder_outcome: None,
        staging: Vec::new(),
        rollback_reason: None,
        rollback_point_id: None,
        checkpoint_id: None,
        fork_session_id: None,
        unarchive_session_id: Some(a.session_id),
        status: RestoreJournalStatus::Open,
        started_at: h.now(),
        ended_at: None,
    };
    open(&h, &redo, &["a"]).unwrap();
    for state in ["OPEN", "ROLLING_BACK"] {
        raw(&h)
            .execute(
                "UPDATE restore_journals SET status = ?2,
                     rollback_reason = CASE WHEN ?2 = 'OPEN' THEN NULL ELSE 'why' END
                 WHERE id = ?1",
                [redo.id.to_string(), state.to_owned()],
            )
            .unwrap();
        assert_eq!(
            refusal(fork.session_id),
            Some(oath_store::deletion::DeletionRefusal::InFlight(vec![
                redo.id.to_string()
            ])),
            "a fork under its {state} redo"
        );
    }
    raw(&h)
        .execute(
            "UPDATE restore_journals SET status = 'ROLLED_BACK', ended_at = 'later'
             WHERE id = ?1",
            [redo.id.to_string()],
        )
        .unwrap();
    assert_eq!(refusal(fork.session_id), None, "settled, the fork may go");
}

// A journal settles once, committed with the restore's last event: `COMPLETED`
// from `OPEN` alone, `ROLLED_BACK` from `ROLLING_BACK` alone, its end recorded,
// and nothing changes it after; a folder's unsettled journal is found while it
// is unsettled and not once it settles.
#[test]
fn a_journal_settles_once_from_the_state_its_end_leaves_from() {
    let h = Harness::new();
    let b = h.bootstrap();
    let folder = folder(&h);
    let scan = a_scan(&h, &folder, 1);
    record_scan(&h, &b, &scan).unwrap();
    let turn = turn(&h, &b);
    let checkpoint = checkpoint(&h, &b);
    let point = a_point(&h, b.session_id, &folder, turn, &scan);
    take(&h, &point).unwrap();
    let settle = |journal: &RestoreJournal, status: RestoreJournalStatus| {
        restore::change_journal_alone(
            &h.writer,
            journal.id,
            &restore::JournalChange::Settled {
                status,
                ended_at: h.now(),
            },
        )
    };
    let refused = |result: Result<RestoreJournal, StoreError>| {
        matches!(result, Err(StoreError::InvalidTransition { .. }))
    };
    let first = a_journal(
        &h,
        (b.session_id, b.principal_id),
        &folder,
        turn,
        checkpoint,
        vec![point.id],
    );
    open(&h, &first, &["a"]).unwrap();
    let unsettled = || restore::unsettled_journal_of(&h.db.reader().unwrap(), folder.id).unwrap();
    assert_eq!(unsettled().map(|j| j.id), Some(first.id));
    assert!(
        refused(settle(&first, RestoreJournalStatus::RolledBack)),
        "not from OPEN"
    );
    assert!(refused(settle(&first, RestoreJournalStatus::Open)));
    assert!(refused(settle(&first, RestoreJournalStatus::RollingBack)));
    let completed = settle(&first, RestoreJournalStatus::Completed).unwrap();
    assert_eq!(completed.status, RestoreJournalStatus::Completed);
    assert!(completed.ended_at.is_some(), "its end recorded");
    assert!(
        refused(settle(&first, RestoreJournalStatus::Completed)),
        "once"
    );
    assert!(refused(restore::change_journal_alone(
        &h.writer,
        first.id,
        &restore::JournalChange::RollingBack {
            reason: "after".into()
        },
    )));
    assert_eq!(unsettled(), None, "settled");
    let second = a_journal(
        &h,
        (b.session_id, b.principal_id),
        &folder,
        turn,
        checkpoint,
        vec![point.id],
    );
    open(&h, &second, &["a"]).unwrap();
    restore::change_journal_alone(
        &h.writer,
        second.id,
        &restore::JournalChange::RollingBack {
            reason: "a changed since the plan".into(),
        },
    )
    .unwrap();
    assert_eq!(
        unsettled().map(|j| j.id),
        Some(second.id),
        "ROLLING_BACK is unsettled"
    );
    assert!(
        refused(settle(&second, RestoreJournalStatus::Completed)),
        "never once rolling back"
    );
    let rolled = settle(&second, RestoreJournalStatus::RolledBack).unwrap();
    assert_eq!(rolled.status, RestoreJournalStatus::RolledBack);
    assert_eq!(
        rolled.rollback_reason.as_deref(),
        Some("a changed since the plan")
    );
    assert_eq!(unsettled(), None);
}

// Step 9: the restore a session's latest archive names is read from its
// `session.archived`: none for a session never archived or archived by its
// person, the restore for one an undo archived.
#[test]
fn the_restore_a_sessions_latest_archive_names_is_read_from_its_archive() {
    let h = Harness::new();
    let b = h.bootstrap();
    assert_eq!(
        restore::archived_by(&h.db.reader().unwrap(), b.session_id).unwrap(),
        None
    );
    let archive = |restore_id: Option<oath_core::ids::RestoreId>| {
        h.writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(b.session_id),
                    h.now(),
                    DomainEvent::SessionArchived(oath_core::event::SessionArchived {
                        session_id: b.session_id,
                        archived_from: oath_core::session::SessionStatus::Active,
                        archived_by: b.principal_id,
                        restore_id,
                    }),
                )
                .id(h.world.next_id())
                .session(b.session_id)
                .build(),
                Vec::new(),
            )
            .unwrap();
    };
    archive(None);
    assert_eq!(
        restore::archived_by(&h.db.reader().unwrap(), b.session_id).unwrap(),
        None,
        "the person's archive names none"
    );
    let undo: oath_core::ids::RestoreId = h.world.next_id();
    archive(Some(undo));
    assert_eq!(
        restore::archived_by(&h.db.reader().unwrap(), b.session_id).unwrap(),
        Some(undo)
    );
    archive(None);
    assert_eq!(
        restore::archived_by(&h.db.reader().unwrap(), b.session_id).unwrap(),
        None,
        "the latest archive is read"
    );
}
