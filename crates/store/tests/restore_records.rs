//! Undo's records in the store.
//!
//! A folder's scan, a restore point and a restore's journal, with the
//! restore points it undoes and the paths it may write, commit with an
//! event and read back whole; each record's rules hold in the repository
//! and in the table, a vocabulary's value outside its closed list never
//! stored; a restore's plan is kept by the one reference walk; and a
//! session's deletion that would leave a restore point or a journal naming
//! it fails at its commit, removing nothing.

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

fn unit(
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
fn folder(h: &Harness) -> Workspace {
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
fn turn(h: &Harness, b: &Bootstrap) -> TurnId {
    let turn = Turn {
        agent_id: None,
        id: h.world.next_id(),
        session_id: b.session_id,
        task_id: None,
        root_agent_id: b.agent_id,
        status: TurnStatus::Running,
        trigger_event_id: h.world.next_id(),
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
fn checkpoint(h: &Harness, b: &Bootstrap) -> CheckpointId {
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

fn a_journal(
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
fn open(h: &Harness, journal: &RestoreJournal, paths: &[&str]) -> Result<(), StoreError> {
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
fn raw(h: &Harness) -> Connection {
    let c = Connection::open(h.dir.path().join("state.db")).unwrap();
    c.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
    c.pragma_update(None, "foreign_keys", "OFF").unwrap();
    c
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

// A restore point's and a journal's sessions are declared references to
// `sessions`, so a session's deletion that leaves one naming it fails at its
// commit and removes nothing; the milestone's makes deletion remove them.
#[test]
fn a_deletion_leaving_a_restore_point_or_a_journal_fails_at_its_commit() {
    let h = Harness::new();
    let a = h.bootstrap();
    let b = another(&h, &a);
    let folder = folder(&h);
    // Each record's every other reference is to the other session, so the
    // only one a deletion of `a` breaks is the session it names.
    let b_turn = turn(&h, &b);
    let b_checkpoint = checkpoint(&h, &b);
    let scan = a_scan(&h, &folder, 1);
    record_scan(&h, &b, &scan).unwrap();
    let point = a_point(&h, a.session_id, &folder, b_turn, &scan);
    take(&h, &point).unwrap();
    let held = h.writer.delete_session(a.session_id, a.principal_id, &unit);
    assert!(held.is_err(), "a restore point naming the session");
    let c = h.db.reader().unwrap();
    assert!(
        oath_store::repository::session::get(&c, a.session_id)
            .unwrap()
            .is_some(),
        "nothing removed"
    );
    assert_eq!(restore::point(&c, point.id).unwrap(), Some(point.clone()));

    let c2 = another(&h, &a);
    let b_point = a_point(&h, b.session_id, &folder, b_turn, &scan);
    take(&h, &b_point).unwrap();
    let journal = a_journal(
        &h,
        (c2.session_id, c2.principal_id),
        &folder,
        b_turn,
        b_checkpoint,
        vec![b_point.id],
    );
    open(&h, &journal, &["a"]).unwrap();
    assert!(
        h.writer
            .delete_session(c2.session_id, c2.principal_id, &unit)
            .is_err(),
        "a journal naming the session"
    );
    assert!(
        oath_store::repository::session::get(&h.db.reader().unwrap(), c2.session_id)
            .unwrap()
            .is_some()
    );
}
