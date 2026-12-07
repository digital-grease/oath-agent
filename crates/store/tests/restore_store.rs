//! The restore store.
//!
//! A content written to its temporary before the store's writer is taken,
//! and placed under it; content stored once per folder and digest; a
//! folder's sequence of scans, whole and differences, read back as the
//! states they describe; `holders` and `released_seq?` moved by each scan;
//! a content an open restore point found never removed under it; a removal
//! racing a scan's reuse of the same digest leaving neither a row without
//! its blob nor a blob unlinked under a row; a closed restore point's change
//! list and what it needs; and a backup taking the restore store with the
//! store, or leaving both out together.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use crate::common;

use common::{Bootstrap, Harness};
use oath_core::artifact::ContentDigest;
use oath_core::event::{DomainEvent, NewEvent, StreamRef, TurnStarted, WorkspaceCreated};
use oath_core::ids::{RestorePointId, WorkspaceId};
use oath_core::restore::{
    ChangeListEntry, ChangeWriter, EntryKind, EntryState, RestoreCoverage, RestorePoint,
    RestorePointClosedBy, RestorePointReason, RestorePointStatus, ScanEntry, WorkspaceScan,
    WorkspaceScanStatus,
};
use oath_core::session::{Turn, TurnStatus};
use oath_core::workspace::{Workspace, WorkspaceBackendKind, WorkspaceMode, WorkspaceStatus};
use oath_store::repository::restore::{self as rows, RestorePointClose};
use oath_store::restore::{self, RESTORE_TABLES, RestoreStore, ScanState, StateBlobContent, state};
use oath_store::{StateMutation, StoreError};

/// A harness, its first session, and a restore store beside its artifacts.
pub(crate) struct Lab {
    pub(crate) h: Harness,
    pub(crate) b: Bootstrap,
    pub(crate) store: Arc<RestoreStore>,
}

impl Lab {
    pub(crate) fn new() -> Self {
        let h = Harness::new();
        let b = h.bootstrap();
        let store = Arc::new(
            RestoreStore::open(
                h.dir.path().join("restore"),
                Arc::clone(&h.db),
                h.clock.clone(),
            )
            .unwrap(),
        );
        Self { h, b, store }
    }

    /// A folder's root workspace.
    pub(crate) fn folder(&self, path: &str) -> WorkspaceId {
        let workspace = Workspace {
            id: self.h.world.next_id(),
            backend: WorkspaceBackendKind::HostDirectory,
            host_path: Some(path.to_owned()),
            base_ref: None,
            base_manifest_artifact_id: None,
            parent_workspace_id: None,
            mode: WorkspaceMode::LiveRw,
            owner_agent_id: None,
            status: WorkspaceStatus::Ready,
            created_at: self.h.now(),
            ended_at: None,
        };
        self.h
            .writer
            .commit(
                NewEvent::builder(
                    StreamRef::workspace(workspace.id),
                    self.h.now(),
                    DomainEvent::WorkspaceCreated(WorkspaceCreated::from(&workspace)),
                )
                .id(self.h.world.next_id())
                .build(),
                vec![StateMutation::InsertWorkspace(Box::new(workspace.clone()))],
            )
            .unwrap();
        workspace.id
    }

    pub(crate) fn message(&self) -> NewEvent {
        self.h.user_message(self.b.session_id, "a scan")
    }

    /// Store `bytes` as a scan reading a file would, and give its entry.
    pub(crate) fn file(&self, path: &str, bytes: &[u8]) -> ScanEntry {
        let staged = self.store.stage(bytes).unwrap();
        let digest = staged.digest().clone();
        self.store.store(vec![staged]).unwrap();
        ScanEntry {
            path: path.into(),
            state: EntryState {
                kind: EntryKind::File,
                mode: Some(0o644),
                size: Some(bytes.len() as u64),
                digest: Some(digest),
                link_target: None,
                identity: None,
                not_kept: None,
            },
        }
    }

    pub(crate) fn directory(path: &str) -> ScanEntry {
        ScanEntry {
            path: path.into(),
            state: EntryState {
                kind: EntryKind::Directory,
                mode: Some(0o755),
                size: None,
                digest: None,
                link_target: None,
                identity: None,
                not_kept: None,
            },
        }
    }

    /// Record the folder's next scan, holding `state`: its blob stored,
    /// whole or a difference as the rule gives it, then its row and its
    /// holders committed together.
    pub(crate) fn scan(&self, folder: WorkspaceId, state: &ScanState) -> WorkspaceScan {
        let latest = self.store.latest_state(folder).unwrap();
        let (whole, bytes) = state::next_blob(latest.as_ref(), state);
        let (digest, _) = self.store.put(&bytes).unwrap();
        let before = latest.map_or_else(ScanState::new, |l| (*l.state).clone());
        let scan = WorkspaceScan {
            id: self.h.world.next_id(),
            workspace_id: folder,
            seq: self.next_seq(folder),
            whole,
            state_digest: Some(digest),
            status: WorkspaceScanStatus::Kept,
            coverage: RestoreCoverage::Whole,
            not_kept: BTreeMap::new(),
            entries: state.len() as u64,
            stored_bytes: 0,
            taken_at: self.h.now(),
        };
        self.h
            .writer
            .commit(
                self.message(),
                vec![
                    StateMutation::InsertWorkspaceScan(Box::new(scan.clone())),
                    StateMutation::HoldRestoreContents {
                        workspace_id: folder,
                        seq: scan.seq,
                        changes: before.holder_changes(state),
                    },
                ],
            )
            .unwrap();
        scan
    }

    /// A scan that could store nothing, coverage `NONE`.
    pub(crate) fn unstored(&self, folder: WorkspaceId) -> WorkspaceScan {
        let seq = self.next_seq(folder);
        let scan = WorkspaceScan {
            id: self.h.world.next_id(),
            workspace_id: folder,
            seq,
            whole: seq == 1,
            state_digest: None,
            status: WorkspaceScanStatus::Kept,
            coverage: RestoreCoverage::None,
            not_kept: BTreeMap::new(),
            entries: 0,
            stored_bytes: 0,
            taken_at: self.h.now(),
        };
        self.h
            .writer
            .commit(
                self.message(),
                vec![StateMutation::InsertWorkspaceScan(Box::new(scan.clone()))],
            )
            .unwrap();
        scan
    }

    pub(crate) fn next_seq(&self, folder: WorkspaceId) -> u64 {
        rows::latest_scan(&self.h.db.reader().unwrap(), folder)
            .unwrap()
            .map_or(1, |s| s.seq + 1)
    }

    pub(crate) fn holders(
        &self,
        folder: WorkspaceId,
        digest: &ContentDigest,
    ) -> Option<(u64, Option<u64>)> {
        rows::content(&self.h.db.reader().unwrap(), folder, digest)
            .unwrap()
            .map(|c| (c.holders, c.released_seq))
    }

    pub(crate) fn blob_row(&self, digest: &ContentDigest) -> bool {
        rows::blob(&self.h.db.reader().unwrap(), digest)
            .unwrap()
            .is_some()
    }

    /// A restore point of the session's, taken by `scan`, open.
    pub(crate) fn take(&self, folder: WorkspaceId, scan: &WorkspaceScan) -> RestorePointId {
        self.take_in(&self.b, folder, scan)
    }

    /// A restore point of `b`'s session, a turn of its own, taken by `scan`,
    /// open.
    pub(crate) fn take_in(
        &self,
        b: &Bootstrap,
        folder: WorkspaceId,
        scan: &WorkspaceScan,
    ) -> RestorePointId {
        let turn = Turn {
            agent_id: None,
            id: self.h.world.next_id(),
            session_id: b.session_id,
            task_id: None,
            root_agent_id: b.agent_id,
            status: TurnStatus::Running,
            trigger_event_id: self.h.world.next_id(),
            intent: None,
            budget_id: None,
            started_at: self.h.now(),
            completed_at: None,
        };
        self.h
            .writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(b.session_id),
                    self.h.now(),
                    DomainEvent::TurnStarted(TurnStarted {
                        turn_id: turn.id,
                        trigger_event_id: turn.trigger_event_id,
                        intent: None,
                        budget_id: None,
                    }),
                )
                .session(b.session_id)
                .build(),
                vec![StateMutation::InsertTurn(Box::new(turn.clone()))],
            )
            .unwrap();
        let point = RestorePoint {
            id: self.h.world.next_id(),
            workspace_id: folder,
            session_id: b.session_id,
            turn_id: Some(turn.id),
            restore_id: None,
            reason: RestorePointReason::TurnResumed,
            status: RestorePointStatus::Open,
            coverage: RestoreCoverage::Whole,
            opened_scan_id: scan.id,
            closed_scan_id: None,
            closed_by: None,
            checkpoint_id: None,
            changes: None,
            changes_digest: None,
            left_out: Vec::new(),
            overlapped_session_ids: Vec::new(),
            taken_at: self.h.now(),
            closed_at: None,
        };
        self.h
            .writer
            .commit(
                self.message(),
                vec![StateMutation::InsertRestorePoint(Box::new(point.clone()))],
            )
            .unwrap();
        point.id
    }

    /// Close `point` by `scan`, its change list `changes` stored.
    pub(crate) fn close(
        &self,
        point: RestorePointId,
        scan: &WorkspaceScan,
        changes: &[ChangeListEntry],
    ) -> Result<(), StoreError> {
        let (digest, _) = self
            .store
            .put(&state::encode_change_list(changes).unwrap())
            .unwrap();
        self.h
            .writer
            .commit(
                self.message(),
                vec![StateMutation::CloseRestorePoint(Box::new(
                    RestorePointClose {
                        point_id: point,
                        closed_scan_id: scan.id,
                        closed_by: RestorePointClosedBy::Ended,
                        closed_at: self.h.now(),
                        coverage: RestoreCoverage::Whole,
                        changes: state::change_counts(changes),
                        changes_digest: Some(digest),
                        needs: state::needed(changes),
                        overlapped_session_ids: Vec::new(),
                    },
                ))],
            )
            .map(|_| ())
    }
}

pub(crate) fn state_of(entries: impl IntoIterator<Item = ScanEntry>) -> ScanState {
    ScanState::from_entries(entries).unwrap()
}

// The costly part of storing a content, its hashing, compressing, writing and
// syncing, is done before the store's writer is taken: it finishes while
// another commit holds the writer and its `IMMEDIATE` transaction. Only the
// rename and the row wait for it.
#[test]
fn a_restore_scans_content_is_written_before_the_writer_is_taken() {
    let lab = Lab::new();
    let temporaries = lab.h.dir.path().join("restore/tmp");
    let content = "fn main() {}\n".repeat(1_000).into_bytes();
    let digest = oath_store::artifact::content_digest(&content);
    let (placing_tx, placing_rx) = mpsc::channel();
    let ((), _) = lab
        .h
        .writer
        .commit_deciding(|_| -> Result<((), Vec<_>), StoreError> {
            // The writer and its transaction are held from here.
            let (staged_tx, staged_rx) = mpsc::channel();
            let store = Arc::clone(&lab.store);
            let bytes = content.clone();
            std::thread::spawn(move || staged_tx.send(store.stage(&bytes)));
            let staged = staged_rx
                .recv_timeout(Duration::from_secs(20))
                .expect("staging finishes while another commit holds the writer")
                .unwrap();
            assert_eq!(staged.digest(), &digest);
            assert_eq!(
                std::fs::read_dir(&temporaries).unwrap().count(),
                1,
                "written to its temporary"
            );
            assert!(
                !lab.store.blob_path(&digest).exists(),
                "and not yet in place"
            );
            let store = Arc::clone(&lab.store);
            std::thread::spawn(move || placing_tx.send(store.store(vec![staged])));
            assert!(
                matches!(
                    placing_rx.recv_timeout(Duration::from_millis(300)),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ),
                "placing it waits for the writer"
            );
            assert!(!lab.store.blob_path(&digest).exists());
            Ok(((), Vec::new()))
        })
        .unwrap();
    let stored = placing_rx
        .recv_timeout(Duration::from_secs(20))
        .unwrap()
        .unwrap();
    assert_eq!(stored.stored, vec![digest.clone()]);
    assert!(lab.blob_row(&digest));
    assert!(lab.store.blob_path(&digest).exists());
    assert_eq!(std::fs::read_dir(&temporaries).unwrap().count(), 0);
    assert_eq!(lab.store.read(&digest).unwrap(), content);
}

// A content is one blob however many paths and folders hold it, staged twice
// and placed once, the second reused and its temporary removed; what a folder
// holds of it is one row per folder and digest, counting its paths.
#[test]
fn content_is_stored_once_per_folder_and_digest() {
    let lab = Lab::new();
    let (one, two) = (lab.folder("/one"), lab.folder("/two"));
    let content = b"the same bytes";
    let staged = vec![
        lab.store.stage(content).unwrap(),
        lab.store.stage(content).unwrap(),
    ];
    let stored = lab.store.store(staged).unwrap();
    let digest = oath_store::artifact::content_digest(content);
    assert_eq!(stored.stored, vec![digest.clone()]);
    assert_eq!(stored.reused, vec![digest.clone()]);
    let again = lab
        .store
        .store(vec![lab.store.stage(content).unwrap()])
        .unwrap();
    assert_eq!(again.stored, Vec::<ContentDigest>::new());
    assert_eq!(again.reused, vec![digest.clone()]);
    assert_eq!(
        std::fs::read_dir(lab.h.dir.path().join("restore/tmp"))
            .unwrap()
            .count(),
        0,
        "every temporary placed or removed"
    );

    let a = lab.file("a.txt", content);
    let b = lab.file("copy/b.txt", content);
    lab.scan(
        one,
        &state_of([a.clone(), Lab::directory("copy"), b.clone()]),
    );
    lab.scan(two, &state_of([a]));
    assert_eq!(lab.holders(one, &digest), Some((2, None)));
    assert_eq!(lab.holders(two, &digest), Some((1, None)));
    let c = lab.h.db.reader().unwrap();
    let blobs: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM restore_blobs WHERE digest = ?1",
            [digest.to_string()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(blobs, 1, "one blob for the content");
    let rows_of: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM restore_contents WHERE digest = ?1",
            [digest.to_string()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rows_of, 2, "one row for each folder holding it");
}

// A folder's first scan stores its state whole and each later one what changed
// since the scan before, until the differences since the last whole state hold
// more entries than half of it; any scan's state is read back from the sequence
// as the whole state it describes; a scan that stored nothing makes the next
// whole, and has no state to read; a state read through one expired is gone.
#[test]
fn a_sequence_of_differences_reads_back_as_the_whole_state_it_describes() {
    let lab = Lab::new();
    let folder = lab.folder("/repo");
    let mut entries: Vec<ScanEntry> = (0..10)
        .map(|n| lab.file(&format!("src/f{n:02}.rs"), format!("file {n}").as_bytes()))
        .collect();
    entries.push(Lab::directory("src"));
    let mut states = vec![state_of(entries.clone())];
    // One changed, one added, one removed: each a small difference.
    let mut next = states[0].clone();
    next.insert(lab.file("src/f00.rs", b"changed")).unwrap();
    states.push(next.clone());
    next.insert(lab.file("src/new.rs", b"new")).unwrap();
    states.push(next.clone());
    let mut fewer = state_of(
        next.iter()
            .filter(|(p, _)| *p != "src/f01.rs")
            .map(|(p, e)| ScanEntry {
                path: p.to_owned(),
                state: e.clone(),
            }),
    );
    states.push(fewer.clone());
    // Then most of it at once: past half, whole again.
    for n in 2..10 {
        fewer
            .insert(lab.file(
                &format!("src/f{n:02}.rs"),
                format!("rewritten {n}").as_bytes(),
            ))
            .unwrap();
    }
    states.push(fewer.clone());
    let scans: Vec<WorkspaceScan> = states.iter().map(|s| lab.scan(folder, s)).collect();
    assert_eq!(
        scans.iter().map(|s| s.whole).collect::<Vec<_>>(),
        [true, false, false, false, true]
    );
    for (scan, expected) in scans.iter().zip(&states) {
        let read = lab.store.state_at(folder, scan.seq).unwrap();
        assert_eq!(&*read.state, expected, "scan #{}", scan.seq);
        assert_eq!(read.scan.id, scan.id);
    }
    let latest = lab.store.latest_state(folder).unwrap().unwrap();
    assert_eq!(*latest.state, states[4]);
    assert!(!latest.whole_next);
    // A difference blob is only what changed.
    let StateBlobContent::Difference(difference) = state::decode_state(
        &lab.store
            .read(scans[3].state_digest.as_ref().unwrap())
            .unwrap(),
        &scans[3],
    )
    .unwrap() else {
        panic!("a difference");
    };
    assert!(difference.changed.is_empty());
    assert_eq!(
        difference.removed,
        BTreeSet::from(["src/f01.rs".to_owned()])
    );

    // A scan that stored nothing: its own state is not there, the latest
    // stored one is the one before it, and the next is whole.
    let none = lab.unstored(folder);
    assert!(matches!(
        lab.store.state_at(folder, none.seq),
        Err(StoreError::NotFound { .. })
    ));
    let latest = lab.store.latest_state(folder).unwrap().unwrap();
    assert_eq!(latest.scan.id, scans[4].id);
    assert!(latest.whole_next);
    let mut after_none = states[4].clone();
    after_none
        .insert(lab.file("src/after.rs", b"after"))
        .unwrap();
    let whole = lab.scan(folder, &after_none);
    assert!(whole.whole, "whole after a scan that stored nothing");
    assert_eq!(
        *lab.store.state_at(folder, whole.seq).unwrap().state,
        after_none
    );

    // A difference read through a state that expired is gone.
    let c = rusqlite::Connection::open(lab.h.dir.path().join("state.db")).unwrap();
    c.busy_timeout(Duration::from_secs(5)).unwrap();
    c.execute(
        "UPDATE workspace_scans SET status = 'EXPIRED', state_digest = NULL WHERE id = ?1",
        [scans[2].id.to_string()],
    )
    .unwrap();
    assert!(matches!(
        lab.store.state_at(folder, scans[3].seq),
        Err(StoreError::NotFound { .. })
    ));
    assert_eq!(
        *lab.store.state_at(folder, scans[1].seq).unwrap().state,
        states[1]
    );
    assert_eq!(
        *lab.store.state_at(folder, scans[4].seq).unwrap().state,
        states[4]
    );
}

// `holders` counts the paths of the folder's latest state holding a content,
// moved by each scan: an addition holds it, a copy holds it twice, a removal
// lets one go, and a content no path holds is released at that scan, and held
// again by a revert.
#[test]
fn holders_follow_an_addition_a_copy_a_removal_and_a_revert() {
    let lab = Lab::new();
    let folder = lab.folder("/repo");
    let (first, second) = (b"first version".as_slice(), b"second version".as_slice());
    let (d1, d2) = (
        oath_store::artifact::content_digest(first),
        oath_store::artifact::content_digest(second),
    );
    let a1 = lab.file("a.txt", first);
    lab.scan(folder, &state_of([a1.clone()]));
    assert_eq!(lab.holders(folder, &d1), Some((1, None)), "added");
    lab.scan(folder, &state_of([a1.clone(), lab.file("b.txt", first)]));
    assert_eq!(lab.holders(folder, &d1), Some((2, None)), "copied");
    let removed = lab.scan(folder, &state_of([a1.clone()]));
    assert_eq!(lab.holders(folder, &d1), Some((1, None)), "one removed");
    let changed = lab.scan(folder, &state_of([lab.file("a.txt", second)]));
    assert_eq!(
        lab.holders(folder, &d1),
        Some((0, Some(changed.seq))),
        "released when no path holds it"
    );
    assert_eq!(lab.holders(folder, &d2), Some((1, None)));
    assert!(removed.seq < changed.seq);
    lab.scan(folder, &state_of([a1]));
    assert_eq!(lab.holders(folder, &d1), Some((1, None)), "held again");
    assert_eq!(lab.holders(folder, &d2).map(|h| h.0), Some(0));
    // With no restore point open, what no path holds may go, and what one
    // does may not.
    assert_eq!(
        rows::removable_contents(&lab.h.db.reader().unwrap(), folder, 100).unwrap(),
        vec![d2.clone()]
    );

    // No scan lets a content go more often than its paths held it, nor one
    // the folder never held, and no row says it is released while held.
    for (digest, delta) in [
        (d1.clone(), -2),
        (oath_store::artifact::content_digest(b"never"), -1),
    ] {
        assert!(
            lab.h
                .writer
                .commit(
                    lab.message(),
                    vec![StateMutation::HoldRestoreContents {
                        workspace_id: folder,
                        seq: 99,
                        changes: vec![(digest, delta)],
                    }],
                )
                .is_err()
        );
    }
    let c = rusqlite::Connection::open(lab.h.dir.path().join("state.db")).unwrap();
    c.busy_timeout(Duration::from_secs(5)).unwrap();
    assert!(
        c.execute(
            "UPDATE restore_contents SET released_seq = 3 WHERE digest = ?1",
            [d1.to_string()],
        )
        .is_err(),
        "released while held"
    );
    assert!(
        c.execute(
            "UPDATE restore_contents SET released_seq = NULL WHERE digest = ?1",
            [d2.to_string()],
        )
        .is_err(),
        "held by none and not released"
    );
}

// A content is let go only when no path holds it, no kept restore point needs
// it, and it was released before the oldest restore point still open on the
// folder was taken: a content an open restore point found, released by another
// session's close, is never removed under it; once that point closes, needing
// it, it is kept for the point; once that point expires, it goes, row and then
// blob.
#[test]
fn a_content_an_open_restore_point_found_is_never_removed() {
    let lab = Lab::new();
    let folder = lab.folder("/repo");
    let found = b"what the open span found";
    let digest = oath_store::artifact::content_digest(found);
    let entry = lab.file("notes.md", found);
    let opening = lab.scan(folder, &state_of([entry.clone()]));
    let point = lab.take(folder, &opening);
    // Another session's span closes with the file gone: released at its
    // closing scan, after the open point was taken.
    let released = lab.scan(folder, &ScanState::new());
    assert_eq!(lab.holders(folder, &digest), Some((0, Some(released.seq))));
    let c = lab.h.db.reader().unwrap();
    assert!(
        rows::removable_contents(&c, folder, 100)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        lab.store
            .remove_contents(folder, std::slice::from_ref(&digest))
            .unwrap()
            .contents,
        0
    );
    assert!(lab.blob_row(&digest) && lab.store.blob_path(&digest).exists());

    // A content released at the very scan that took the open point is
    // kept too: the rule's "before" is strict.
    let other = b"released as the point was taken";
    let other_digest = oath_store::artifact::content_digest(other);
    let with_other = lab.scan(folder, &state_of([lab.file("other.md", other)]));
    let at_taking = lab.scan(folder, &ScanState::new());
    let later_point = lab.take(folder, &at_taking);
    assert_eq!(
        lab.holders(folder, &other_digest),
        Some((0, Some(at_taking.seq)))
    );
    assert!(with_other.seq < at_taking.seq);
    assert!(
        rows::removable_contents(&c, folder, 100)
            .unwrap()
            .is_empty()
    );

    // The first open point closes, its change list needing what it found:
    // kept for it. The other, released at the very scan that took the
    // point still open, stays while that point is open.
    lab.close(
        point,
        &at_taking,
        &[ChangeListEntry {
            path: "notes.md".into(),
            found: Some(entry.state.clone()),
            left: None,
            writer: ChangeWriter::FileTool,
        }],
    )
    .unwrap();
    assert!(
        rows::removable_contents(&c, folder, 100)
            .unwrap()
            .is_empty()
    );
    let closing = lab.scan(folder, &ScanState::new());
    lab.close(later_point, &closing, &[]).unwrap();
    assert_eq!(
        rows::removable_contents(&c, folder, 100).unwrap(),
        vec![other_digest.clone()],
        "the other, once no point is open, needed by none"
    );
    assert_eq!(
        lab.store
            .remove_contents(folder, std::slice::from_ref(&digest))
            .unwrap()
            .contents,
        0
    );

    // Expired, the point needs nothing: the content goes, row then blob.
    let raw = rusqlite::Connection::open(lab.h.dir.path().join("state.db")).unwrap();
    raw.busy_timeout(Duration::from_secs(5)).unwrap();
    raw.execute(
        "UPDATE restore_points SET status = 'EXPIRED', changes_digest = NULL WHERE id = ?1",
        [point.to_string()],
    )
    .unwrap();
    // An expired point's needs, until expiry takes them, keep nothing.
    let mut removable = rows::removable_contents(&c, folder, 100).unwrap();
    removable.sort();
    let mut both = vec![digest.clone(), other_digest.clone()];
    both.sort();
    assert_eq!(removable, both);
    raw.execute(
        "DELETE FROM restore_point_contents WHERE restore_point_id = ?1",
        [point.to_string()],
    )
    .unwrap();
    let removed = lab.store.remove_contents(folder, &both).unwrap();
    assert_eq!((removed.contents, removed.blobs), (2, 2));
    assert!(!lab.blob_row(&digest) && !lab.store.blob_path(&digest).exists());
    assert_eq!(lab.holders(folder, &digest), None);
}

// A blob's row goes only when no row names its digest, and its file only after
// that commits: a content two folders hold stays while either does.
#[test]
fn a_blob_is_unlinked_only_after_its_last_row_is_gone() {
    let lab = Lab::new();
    let (one, two) = (lab.folder("/one"), lab.folder("/two"));
    let content = b"held by two folders";
    let digest = oath_store::artifact::content_digest(content);
    for folder in [one, two] {
        lab.scan(folder, &state_of([lab.file("f", content)]));
        lab.scan(folder, &ScanState::new());
    }
    let removed = lab
        .store
        .remove_contents(one, std::slice::from_ref(&digest))
        .unwrap();
    assert_eq!(
        (removed.contents, removed.blobs),
        (1, 0),
        "the other folder names it"
    );
    assert!(lab.blob_row(&digest) && lab.store.blob_path(&digest).exists());
    assert_eq!(lab.store.read(&digest).unwrap(), content);
    let removed = lab
        .store
        .remove_contents(two, std::slice::from_ref(&digest))
        .unwrap();
    assert_eq!((removed.contents, removed.blobs), (1, 1));
    assert!(!lab.blob_row(&digest));
    assert!(!lab.store.blob_path(&digest).exists());

    // A scan's state, too, names its blob.
    let state_digest = lab.scan(one, &ScanState::new()).state_digest.unwrap();
    let c = lab.h.db.reader().unwrap();
    assert!(rows::names_blob(&c, &state_digest).unwrap());
    assert_eq!(
        lab.store
            .unlink_unnamed(std::slice::from_ref(&state_digest))
            .unwrap(),
        0
    );
    assert!(lab.store.blob_path(&state_digest).exists());
}

// A removal racing a scan's reuse of the same digest leaves neither a row
// without its blob nor a blob unlinked under a row: a digest the scan reused is
// checked again in its last transaction, and one a removal took since is stored
// again and the commit made again; content given again that is not the content
// asked for commits nothing.
#[test]
fn a_removal_racing_a_scans_reuse_leaves_no_row_without_its_blob() {
    let lab = Lab::new();
    let (x, y) = (lab.folder("/x"), lab.folder("/y"));
    let content = b"one content, two folders";
    let digest = oath_store::artifact::content_digest(content);
    lab.scan(x, &state_of([lab.file("f", content)]));
    lab.scan(x, &ScanState::new());
    // The scan of `y` finds the row and reuses it, staging nothing.
    assert!(lab.store.contains(&digest).unwrap());
    let reused = BTreeSet::from([digest.clone()]);
    // An expiry of `x` takes it before the scan's last commit.
    assert_eq!(
        lab.store
            .remove_contents(x, std::slice::from_ref(&digest))
            .unwrap()
            .blobs,
        1
    );
    assert!(!lab.store.contains(&digest).unwrap());
    let mut restaged = 0;
    let store = Arc::clone(&lab.store);
    let committed = lab
        .store
        .commit_naming(
            &lab.h.writer,
            &reused,
            &mut |asked| {
                restaged += 1;
                assert_eq!(asked, &digest);
                store.stage(content).map(Some)
            },
            &mut || {
                vec![(
                    lab.message(),
                    vec![StateMutation::HoldRestoreContents {
                        workspace_id: y,
                        seq: 1,
                        changes: vec![(digest.clone(), 1)],
                    }],
                )]
            },
        )
        .unwrap();
    assert_eq!(committed.len(), 1);
    assert_eq!(restaged, 1, "stored again once, and committed");
    assert!(lab.blob_row(&digest));
    assert_eq!(lab.store.read(&digest).unwrap(), content);
    assert_eq!(lab.holders(y, &digest), Some((1, None)));

    // Gone again, and given back as other bytes: refused, nothing named.
    lab.h
        .writer
        .commit(
            lab.message(),
            vec![StateMutation::HoldRestoreContents {
                workspace_id: y,
                seq: 2,
                changes: vec![(digest.clone(), -1)],
            }],
        )
        .unwrap();
    lab.store
        .remove_contents(y, std::slice::from_ref(&digest))
        .unwrap();
    let z = lab.folder("/z");
    let mut asked = 0;
    let refused = lab.store.commit_naming(
        &lab.h.writer,
        &reused,
        &mut |_| {
            asked += 1;
            store.stage(b"other bytes").map(Some)
        },
        &mut || {
            vec![(
                lab.message(),
                vec![StateMutation::HoldRestoreContents {
                    workspace_id: z,
                    seq: 1,
                    changes: vec![(digest.clone(), 1)],
                }],
            )]
        },
    );
    assert!(matches!(
        refused,
        Err(StoreError::RestoreContentGone { .. })
    ));
    assert_eq!(
        asked, 1,
        "refused at once, the other bytes never taken for it"
    );
    assert_eq!(lab.holders(z, &digest), None);
    assert!(!lab.blob_row(&digest));

    // And as a race: a scan storing and naming the content over and over
    // while an expiry removes it whenever it may. After every step of
    // either, a row has its file.
    let content = b"raced content";
    let digest = oath_store::artifact::content_digest(content);
    // Judged under the writer, so no batch or removal is half done.
    let invariant =
        |writer: &oath_store::EventWriter, store: &RestoreStore, digest: &ContentDigest| {
            writer
                .commit_deciding(|c| -> Result<((), Vec<_>), StoreError> {
                    if rows::blob(c, digest)?.is_some() {
                        assert!(store.blob_path(digest).exists(), "a row without its blob");
                    }
                    Ok(((), Vec::new()))
                })
                .unwrap();
        };
    let invariant = &invariant;
    std::thread::scope(|scope| {
        let (lab, digest) = (&lab, &digest);
        let (store, writer) = (&*lab.store, &lab.h.writer);
        let remover = scope.spawn(move || {
            for _ in 0..200 {
                store
                    .remove_contents(y, std::slice::from_ref(digest))
                    .unwrap();
                invariant(writer, store, digest);
            }
        });
        for n in 1..=60u64 {
            let staged = lab.store.stage(content).unwrap();
            let stored = lab.store.store(vec![staged]).unwrap();
            let reused: BTreeSet<ContentDigest> = stored.reused.into_iter().collect();
            lab.store
                .commit_naming(
                    &lab.h.writer,
                    &reused,
                    &mut |_| lab.store.stage(content).map(Some),
                    &mut || {
                        vec![(
                            lab.message(),
                            vec![StateMutation::HoldRestoreContents {
                                workspace_id: y,
                                seq: 2 * n + 1,
                                changes: vec![(digest.clone(), 1)],
                            }],
                        )]
                    },
                )
                .unwrap();
            assert_eq!(lab.store.read(digest).unwrap(), content, "named, and there");
            lab.h
                .writer
                .commit(
                    lab.message(),
                    vec![StateMutation::HoldRestoreContents {
                        workspace_id: y,
                        seq: 2 * n + 2,
                        changes: vec![(digest.clone(), -1)],
                    }],
                )
                .unwrap();
            invariant(&lab.h.writer, &lab.store, digest);
        }
        remover.join().unwrap();
    });
    invariant(&lab.h.writer, &lab.store, &digest);
}

// A content reads back whole, decompressed where it was stored compressed, text
// compressed and anything else not; one whose file was altered, or is gone, is
// refused, never read wrong.
#[test]
fn restore_content_reads_back_whole_and_never_wrong() {
    let lab = Lab::new();
    let text = "a line of source\n".repeat(200).into_bytes();
    let binary: Vec<u8> = (0..=255u8).cycle().take(4_096).collect();
    let (t, _) = lab.store.put(&text).unwrap();
    let (b, _) = lab.store.put(&binary).unwrap();
    let c = lab.h.db.reader().unwrap();
    let (tb, bb) = (
        rows::blob(&c, &t).unwrap().unwrap(),
        rows::blob(&c, &b).unwrap().unwrap(),
    );
    assert_eq!(tb.compression, oath_core::artifact::Compression::Zstd);
    assert!(tb.stored_size < tb.size);
    assert_eq!(bb.compression, oath_core::artifact::Compression::None);
    assert_eq!((bb.size, bb.stored_size), (4_096, 4_096));
    assert_eq!(lab.store.read(&t).unwrap(), text);
    assert_eq!(lab.store.read(&b).unwrap(), binary);
    let hex = b.to_hex();
    assert_eq!(
        lab.store.blob_path(&b),
        lab.h.dir.path().join("restore").join(&hex[..2]).join(&hex)
    );

    let mut altered = binary.clone();
    altered[0] ^= 1;
    std::fs::write(lab.store.blob_path(&b), &altered).unwrap();
    assert!(matches!(
        lab.store.read(&b),
        Err(StoreError::RestoreContentCorrupt { .. })
    ));
    std::fs::remove_file(lab.store.blob_path(&t)).unwrap();
    assert!(matches!(
        lab.store.read(&t),
        Err(StoreError::RestoreContentGone { .. })
    ));
    let never = oath_store::artifact::content_digest(b"never stored");
    assert!(matches!(
        lab.store.read(&never),
        Err(StoreError::RestoreContentGone { .. })
    ));
    // The store's root and its temporaries are its user's alone.
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(lab.store.root())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
}

// A restore point's close records its counts and its change list in the restore
// store, which reads back sorted by path, and what that list needs; it closes
// once, and a close whose list needs content keeps its list.
#[test]
fn a_closed_restore_points_change_list_and_what_it_needs_are_kept_with_it() {
    let lab = Lab::new();
    let folder = lab.folder("/repo");
    let a = lab.file("z.rs", b"what was found");
    let b = lab.file("a.rs", b"also found");
    let opening = lab.scan(folder, &state_of([a.clone(), b.clone()]));
    let point = lab.take(folder, &opening);
    let closing = lab.scan(folder, &state_of([lab.file("z.rs", b"what was left")]));
    let changes = [
        ChangeListEntry {
            path: "z.rs".into(),
            found: Some(a.state.clone()),
            left: Some(lab.file("z.rs", b"what was left").state),
            writer: ChangeWriter::FileTool,
        },
        ChangeListEntry {
            path: "a.rs".into(),
            found: Some(b.state.clone()),
            left: None,
            writer: ChangeWriter::Process,
        },
    ];
    lab.close(point, &closing, &changes).unwrap();
    let c = lab.h.db.reader().unwrap();
    let closed = rows::point(&c, point).unwrap().unwrap();
    assert_eq!(closed.status, RestorePointStatus::Closed);
    assert_eq!(closed.closed_scan_id, Some(closing.id));
    let counts = closed.changes.unwrap();
    assert_eq!(counts.by_kind.get(&EntryKind::File), Some(&2));
    assert_eq!(counts.by_writer.get(&ChangeWriter::FileTool), Some(&1));
    assert_eq!(counts.by_writer.get(&ChangeWriter::Process), Some(&1));
    let list = lab
        .store
        .change_list(closed.changes_digest.as_ref().unwrap())
        .unwrap();
    assert_eq!(
        list.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(),
        ["a.rs", "z.rs"]
    );
    let mut needs = vec![a.state.digest.unwrap(), b.state.digest.unwrap()];
    needs.sort();
    assert_eq!(rows::point_contents(&c, point).unwrap(), needs);
    assert!(matches!(
        lab.close(point, &closing, &changes),
        Err(StoreError::InvalidTransition { .. })
    ));
    // Closed by the scan that took it: refused before the table sees it.
    let fresh = lab.take(folder, &closing);
    assert!(matches!(
        lab.close(fresh, &closing, &changes),
        Err(StoreError::Domain(_))
    ));

    // A list naming a path twice, or no change at all, is never stored.
    assert!(state::encode_change_list(&[changes[0].clone(), changes[0].clone()]).is_err());
    let same = ChangeListEntry {
        left: changes[0].found.clone(),
        ..changes[0].clone()
    };
    assert!(state::encode_change_list(&[same]).is_err());
    // A close needing content with no list to need it for is refused.
    let another = lab.take(folder, &closing);
    let later = lab.scan(folder, &ScanState::new());
    let refused = lab.h.writer.commit(
        lab.message(),
        vec![StateMutation::CloseRestorePoint(Box::new(
            RestorePointClose {
                point_id: another,
                closed_scan_id: later.id,
                closed_by: RestorePointClosedBy::Waited,
                closed_at: lab.h.now(),
                coverage: RestoreCoverage::Whole,
                changes: Default::default(),
                changes_digest: None,
                needs: needs.clone(),
                overlapped_session_ids: Vec::new(),
            },
        ))],
    );
    assert!(matches!(refused, Err(StoreError::Domain(_))));
    assert_eq!(
        rows::point(&c, another).unwrap().unwrap().status,
        RestorePointStatus::Open
    );
}

// A consistent backup takes the restore store with the store, every blob a row
// names, each in place; or leaves out every restore table's row and every
// restore blob together, so the copy names no blob it lacks, its foreign keys
// whole and every other record kept; and refuses to leave it out while a
// restore is open, which recovery settles from its journal and its restore
// points.
#[test]
fn a_backup_takes_the_restore_store_with_the_store_or_leaves_both_out_together() {
    let lab = Lab::new();
    let folder = lab.folder("/repo");
    let entry = lab.file("a.txt", b"kept for undo");
    let opening = lab.scan(folder, &state_of([entry.clone()]));
    let point = lab.take(folder, &opening);
    let closing = lab.scan(folder, &ScanState::new());
    lab.close(
        point,
        &closing,
        &[ChangeListEntry {
            path: "a.txt".into(),
            found: Some(entry.state),
            left: None,
            writer: ChangeWriter::FileTool,
        }],
    )
    .unwrap();

    let c = lab.h.db.reader().unwrap();
    let files = restore::backup_files(&c, lab.store.root()).unwrap();
    let named: i64 = c
        .query_row("SELECT COUNT(*) FROM restore_blobs", [], |r| r.get(0))
        .unwrap();
    assert_eq!(files.len() as i64, named);
    assert!(named >= 4, "a content, two states and a change list");
    for (digest, path) in &files {
        assert!(path.exists(), "{digest} is in place");
        assert!(lab.store.read(digest).is_ok());
    }

    let copy = lab.h.dir.path().join("backup.db");
    c.execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
        .unwrap();
    let count = |c: &rusqlite::Connection, table: &str| -> i64 {
        c.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    };
    let mut backup = rusqlite::Connection::open(&copy).unwrap();
    backup.pragma_update(None, "foreign_keys", "ON").unwrap();
    let kept = ["events", "sessions", "workspaces", "turns"].map(|t| count(&backup, t));
    assert!(RESTORE_TABLES.iter().any(|t| count(&backup, t) > 0));

    // An unsettled restore in the copy, `OPEN` or `ROLLING_BACK` (the
    // milestone's): left out, it could be settled by no one, its staging
    // directories named nowhere.
    backup.pragma_update(None, "foreign_keys", "OFF").unwrap();
    for (status, reason) in [("OPEN", None), ("ROLLING_BACK", Some("a path changed"))] {
        backup
            .execute(
                "INSERT INTO restore_journals (id, session_id, workspace_id, requested_by,
                     target, target_turn_id, plan_digest, plan_artifact_id, checkpoint_id,
                     fork_session_id, status, started_at, staging, rollback_reason)
                 VALUES ('restore_open', 's', ?1, 'p', 'TURN', 't', 'blake3:05', 'a', 'c', 'f',
                         ?2, 'now', '[\".oath-restore.restore_open\"]', ?3)",
                rusqlite::params![folder.to_string(), status, reason],
            )
            .unwrap();
        let before: Vec<i64> = RESTORE_TABLES.iter().map(|t| count(&backup, t)).collect();
        assert!(
            matches!(
                restore::leave_out_of_backup(&mut backup),
                Err(StoreError::InvalidTransition { ref actual, .. }) if actual == status
            ),
            "{status}"
        );
        assert_eq!(
            RESTORE_TABLES
                .iter()
                .map(|t| count(&backup, t))
                .collect::<Vec<_>>(),
            before,
            "refused, nothing removed"
        );
        backup
            .execute("DELETE FROM restore_journals WHERE id = 'restore_open'", [])
            .unwrap();
    }
    backup.pragma_update(None, "foreign_keys", "ON").unwrap();

    let removed = restore::leave_out_of_backup(&mut backup).unwrap();
    assert!(removed > 0);
    for table in RESTORE_TABLES {
        assert_eq!(count(&backup, table), 0, "{table} left out");
    }
    let dangling: i64 = backup
        .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(dangling, 0);
    assert_eq!(
        ["events", "sessions", "workspaces", "turns"].map(|t| count(&backup, t)),
        kept,
        "every other record kept"
    );
    // Every table of the restore store's rows is in the list.
    let tables: BTreeSet<String> = backup
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table'
               AND (name LIKE 'restore%' OR name = 'workspace_scans')",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        tables,
        RESTORE_TABLES
            .iter()
            .map(|t| (*t).to_owned())
            .collect::<BTreeSet<_>>()
    );
}

// A batch that fails under the writer, a rename refused among its blobs,
// removes what it renamed before it lets the writer go, since no row names it,
// and leaves no temporary of its own; the next batch places it.
#[test]
fn a_batch_that_fails_leaves_no_blob_that_no_row_names() {
    let lab = Lab::new();
    let root = lab.h.dir.path().join("restore");
    // Two contents in shards of their own, the second's shard taken by a
    // file, so its rename fails after the first is in place.
    let first = b"placed before the failure".to_vec();
    let d1 = oath_store::artifact::content_digest(&first);
    let second = (0u32..)
        .map(|n| format!("refused content {n}").into_bytes())
        .find(|bytes| oath_store::artifact::content_digest(bytes).to_hex()[..2] != d1.to_hex()[..2])
        .unwrap();
    let d2 = oath_store::artifact::content_digest(&second);
    std::fs::write(root.join(&d2.to_hex()[..2]), b"not a shard").unwrap();
    let staged = vec![
        lab.store.stage(&first).unwrap(),
        lab.store.stage(&second).unwrap(),
    ];
    assert!(lab.store.store(staged).is_err());
    assert!(
        !lab.store.blob_path(&d1).exists(),
        "what it renamed, removed"
    );
    assert!(!lab.blob_row(&d1) && !lab.blob_row(&d2));
    assert_eq!(std::fs::read_dir(root.join("tmp")).unwrap().count(), 0);
    lab.store
        .store(vec![lab.store.stage(&first).unwrap()])
        .unwrap();
    assert_eq!(lab.store.read(&d1).unwrap(), first);
}

/// What a folder's latest state says, compared whole.
fn said(
    latest: Option<restore::FolderState>,
) -> Option<(oath_core::ids::WorkspaceScanId, ScanState, u64, u64, bool)> {
    latest.map(|latest| {
        (
            latest.scan.id,
            (*latest.state).clone(),
            latest.whole_entries,
            latest.since_whole,
            latest.whole_next,
        )
    })
}

// A restore store reads a folder's latest state on from the one it read last,
// applying only the differences committed since, and says exactly what a store
// reading the whole sequence says: through differences, a scan that stored
// nothing, a state whole again, and a state it read made expired under it, the
// sequence broken where it was read.
#[test]
fn a_folders_latest_state_read_on_from_the_last_is_the_sequences() {
    let lab = Lab::new();
    let folder = lab.folder("/repo");
    let fresh = || {
        RestoreStore::open_existing(
            lab.h.dir.path().join("restore"),
            Arc::clone(&lab.h.db),
            lab.h.clock.clone(),
        )
    };
    let same = |what: &str| {
        let kept = lab.store.latest_state(folder);
        let read = fresh().latest_state(folder);
        match (kept, read) {
            (Ok(kept), Ok(read)) => assert_eq!(said(kept), said(read), "{what}"),
            (kept, read) => assert_eq!(kept.is_err(), read.is_err(), "{what}"),
        }
    };
    same("a folder with no scan");
    let mut state = state_of((0..12).map(|n| lab.file(&format!("f{n:02}"), &[n])));
    let mut scans = vec![lab.scan(folder, &state)];
    same("one whole state");
    for n in 0..4u8 {
        state
            .insert(lab.file(&format!("f{n:02}"), &[100 + n]))
            .unwrap();
        scans.push(lab.scan(folder, &state));
        same("read on through a difference");
        same("and read again, unchanged");
    }
    lab.unstored(folder);
    same("a scan that stored nothing after it");
    state.insert(lab.file("g", b"g")).unwrap();
    scans.push(lab.scan(folder, &state));
    same("whole again after it");
    state.insert(lab.file("h", b"h")).unwrap();
    scans.push(lab.scan(folder, &state));
    same("a difference after the whole one");
    // The scan the store read last made expired under it, the sequence
    // broken where it read: read whole, or refused, as the sequence says.
    let c = rusqlite::Connection::open(lab.h.dir.path().join("state.db")).unwrap();
    c.busy_timeout(Duration::from_secs(5)).unwrap();
    let last = scans.last().unwrap().id;
    state.insert(lab.file("i", b"i")).unwrap();
    scans.push(lab.scan(folder, &state));
    c.execute(
        "UPDATE workspace_scans SET status = 'EXPIRED', state_digest = NULL WHERE id = ?1",
        [last.to_string()],
    )
    .unwrap();
    same("a state read last made expired, the sequence broken");
}

// The contents a scan's last commit finds gone, asked in one statement, are
// exactly those with no blob row, in the order given, each as often as it was
// given.
#[test]
fn the_contents_found_gone_at_a_commit_are_those_with_no_blob_row() {
    let lab = Lab::new();
    let kept: Vec<ContentDigest> = (0..5u8)
        .map(|n| lab.file(&format!("f{n}"), &[n, n]).state.digest.unwrap())
        .collect();
    let gone: Vec<ContentDigest> = (0..5u8)
        .map(|n| {
            ContentDigest::new(
                oath_core::artifact::DigestAlgorithm::Blake3,
                vec![200 + n; 32],
            )
            .unwrap()
        })
        .collect();
    let asked = vec![
        gone[0].clone(),
        kept[0].clone(),
        gone[1].clone(),
        kept[1].clone(),
        gone[0].clone(),
        kept[4].clone(),
        gone[4].clone(),
    ];
    let reader = lab.h.db.reader().unwrap();
    assert_eq!(
        rows::missing_blobs(&reader, &asked).unwrap(),
        vec![
            gone[0].clone(),
            gone[1].clone(),
            gone[0].clone(),
            gone[4].clone()
        ]
    );
    assert!(rows::missing_blobs(&reader, &kept).unwrap().is_empty());
    assert!(rows::missing_blobs(&reader, &[]).unwrap().is_empty());
}
