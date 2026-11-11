//! Retention: what undo keeps of a folder, what expires, and the restore
//! store's orphans.
//!
//! Over the restore store's own rows, written as a host's scans and spans
//! write them: each session's latest turns and restores kept, those taken
//! within the days kept, a folder's past versions within their bound, the
//! oldest going first; nothing a kept or open restore point needs removed,
//! nor anything an unsettled journal names; the sequence kept from the whole
//! state at or before the oldest open point's opening scan; a folder no
//! restore point needs keeping nothing; each pass bounded; the orphans a
//! killed scan or a killed pass leaves removed past the grace and never
//! beside a live scan; and doctor's findings of what the restore store holds
//! and lacks.

use std::time::Duration;

use crate::common::{Bootstrap, another};
use crate::restore_records;
use crate::restore_store::{Lab, state_of};

use oath_core::artifact::ContentDigest;
use oath_core::event::DomainEvent;
use oath_core::ids::{RestorePointId, WorkspaceId};
use oath_core::restore::{
    ChangeListEntry, ChangeWriter, LeftOutDirectory, NotKept, RestoreCoverage, RestoreJournal,
    RestoreJournalStatus, RestorePoint, RestorePointReason, RestorePointStatus, WorkspaceScan,
    WorkspaceScanStatus,
};
use oath_store::doctor::{ArtifactDepth, FindingKind, Findings, Repair, RestoreBounds};
use oath_store::repository::restore::{self as rows, JournalChange};
use oath_store::restore::{Expired, PASS_BLOBS, Retention, ScanState};
use oath_store::{EventQuery, EventStore as _, SqliteEventStore, StateMutation};

/// The design bounds: fifty turns, thirty days, 2 GiB.
const KEPT: Retention = Retention {
    keep_turns: 50,
    keep_days: 30,
    keep_bytes: 2 * 1024 * 1024 * 1024,
};

/// Nothing kept by count, by age or by bytes: only what retention never
/// expires stays.
const NOTHING: Retention = Retention {
    keep_turns: 0,
    keep_days: 0,
    keep_bytes: 0,
};

fn expire(lab: &Lab, folder: WorkspaceId, retention: &Retention) -> Expired {
    expire_within(lab, folder, retention, PASS_BLOBS)
}

fn expire_within(lab: &Lab, folder: WorkspaceId, retention: &Retention, budget: usize) -> Expired {
    lab.store
        .expire(
            &lab.h.writer,
            folder,
            retention,
            lab.h.now(),
            budget,
            &|| Ok(None),
        )
        .unwrap()
}

fn point(lab: &Lab, id: RestorePointId) -> RestorePoint {
    rows::point(&lab.h.db.reader().unwrap(), id)
        .unwrap()
        .unwrap()
}

fn scans(lab: &Lab, folder: WorkspaceId) -> Vec<WorkspaceScan> {
    rows::scans_for_folder(&lab.h.db.reader().unwrap(), folder, 1).unwrap()
}

/// Whether the store holds `digest`, its row and its file.
fn holds(lab: &Lab, digest: &ContentDigest) -> bool {
    lab.blob_row(digest) && lab.store.blob_path(digest).exists()
}

/// Every blob file under the store's shards.
fn blob_files(lab: &Lab) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for shard in std::fs::read_dir(lab.store.root()).unwrap().flatten() {
        if shard.file_name() == "tmp" {
            continue;
        }
        for blob in std::fs::read_dir(shard.path()).unwrap().flatten() {
            out.push(blob.path());
        }
    }
    out.sort();
    out
}

fn blob_rows(lab: &Lab) -> i64 {
    lab.h
        .db
        .reader()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM restore_blobs", [], |row| row.get(0))
        .unwrap()
}

/// A folder holding one file at `path` with `bytes`.
fn holding(lab: &Lab, files: &[(&str, &[u8])]) -> ScanState {
    state_of(files.iter().map(|(path, bytes)| lab.file(path, bytes)))
}

/// Each path whose entry differs between `found` and `left`, as the
/// session's own patch.
fn changes(found: &ScanState, left: &ScanState) -> Vec<ChangeListEntry> {
    let mut paths: Vec<&str> = found
        .iter()
        .map(|(path, _)| path)
        .chain(left.iter().map(|(path, _)| path))
        .collect();
    paths.sort_unstable();
    paths.dedup();
    paths
        .into_iter()
        .filter_map(|path| {
            let (was, now) = (found.get(path), left.get(path));
            (was != now).then(|| ChangeListEntry {
                path: path.to_owned(),
                found: was.cloned(),
                left: now.cloned(),
                writer: ChangeWriter::FileTool,
            })
        })
        .collect()
}

/// One span of `b`'s session, a turn of its own: taken by a scan of the
/// folder as it is, closed by a scan holding `left`, its change list the
/// difference.
fn span(lab: &Lab, b: &Bootstrap, folder: WorkspaceId, left: &ScanState) -> RestorePointId {
    let found = lab
        .store
        .latest_state(folder)
        .unwrap()
        .map_or_else(ScanState::new, |latest| (*latest.state).clone());
    let opened = lab.scan(folder, &found);
    let id = lab.take_in(b, folder, &opened);
    let closing = lab.scan(folder, left);
    lab.close(id, &closing, &changes(&found, left)).unwrap();
    id
}

/// A second span of `first`'s turn, a resumption, taken now and closed by
/// a scan holding `left`.
fn resumed(lab: &Lab, first: RestorePointId, left: &ScanState) -> RestorePointId {
    let first = point(lab, first);
    let folder = first.workspace_id;
    let found = (*lab.store.latest_state(folder).unwrap().unwrap().state).clone();
    let opened = lab.scan(folder, &found);
    let again = RestorePoint {
        id: lab.h.world.next_id(),
        reason: RestorePointReason::TurnResumed,
        status: RestorePointStatus::Open,
        coverage: RestoreCoverage::Whole,
        opened_scan_id: opened.id,
        closed_scan_id: None,
        closed_by: None,
        checkpoint_id: None,
        changes: None,
        changes_digest: None,
        left_out: Vec::new(),
        overlapped_session_ids: Vec::new(),
        taken_at: lab.h.now(),
        closed_at: None,
        ..first
    };
    lab.h
        .writer
        .commit(
            lab.message(),
            vec![StateMutation::InsertRestorePoint(Box::new(again.clone()))],
        )
        .unwrap();
    let closing = lab.scan(folder, left);
    lab.close(again.id, &closing, &changes(&found, left))
        .unwrap();
    again.id
}

/// The digest of `bytes`, as the store keeps it.
fn digest(bytes: &[u8]) -> ContentDigest {
    oath_store::artifact::content_digest(bytes)
}

fn version(n: usize) -> Vec<u8> {
    format!("version {n} of the file\n").into_bytes()
}

// Each session's latest fifty turns and restores are kept, counted together:
// its fifty-first turn expires its first, whose row and counts stay `EXPIRED`
// while its change list's blob, its rows in `restore_point_contents` and the
// content only it needed go; every later turn is kept, with the content it
// needs. A pass after that finds nothing to do and records nothing.
#[test]
fn a_sessions_fifty_first_turn_expires_its_first() {
    let lab = Lab::new();
    let folder = lab.folder("/home/user/project");
    let mut ids = Vec::new();
    lab.scan(folder, &holding(&lab, &[("a.txt", &version(0))]));
    for n in 1..=51 {
        ids.push(span(
            &lab,
            &lab.b,
            folder,
            &holding(&lab, &[("a.txt", &version(n))]),
        ));
    }
    let first = point(&lab, ids[0]);
    let list = first.changes_digest.clone().unwrap();
    assert!(holds(&lab, &list));

    let expired = expire(&lab, folder, &KEPT);
    assert_eq!(expired.restore_points, 1, "{expired:?}");
    assert!(expired.event_id.is_some());
    let gone = point(&lab, ids[0]);
    assert_eq!(gone.status, RestorePointStatus::Expired);
    assert_eq!(gone.changes, first.changes, "its counts are kept");
    assert_eq!(gone.changes_digest, None);
    assert!(!holds(&lab, &list), "its change list goes");
    assert!(
        rows::point_contents(&lab.h.db.reader().unwrap(), ids[0])
            .unwrap()
            .is_empty()
    );
    assert!(
        !holds(&lab, &digest(&version(0))),
        "the content only it needed goes"
    );
    for id in &ids[1..] {
        let kept = point(&lab, *id);
        assert_eq!(kept.status, RestorePointStatus::Closed);
        assert!(holds(&lab, kept.changes_digest.as_ref().unwrap()));
    }
    assert!(holds(&lab, &digest(&version(1))), "turn two still needs it");
    assert!(holds(&lab, &digest(&version(51))), "the folder holds it");

    let again = expire(&lab, folder, &KEPT);
    assert_eq!(again, Expired::default(), "nothing more to do");
}

// A turn is kept while it was taken within the days kept, judged by its first
// span: one begun thirty-one days ago expires whole, its span resumed since
// among it, since a plan refuses an expired span and a turn half kept could be
// undone by nobody; a turn begun since is kept.
#[test]
fn a_turn_begun_more_than_the_days_kept_ago_expires_with_every_span() {
    let lab = Lab::new();
    let folder = lab.folder("/home/user/project");
    lab.scan(folder, &holding(&lab, &[("a.txt", &version(0))]));
    let old = span(
        &lab,
        &lab.b,
        folder,
        &holding(&lab, &[("a.txt", &version(1))]),
    );
    lab.h.clock.advance(Duration::from_secs(31 * 24 * 60 * 60));
    let old_resumed = resumed(&lab, old, &holding(&lab, &[("a.txt", &version(2))]));
    let recent = span(
        &lab,
        &lab.b,
        folder,
        &holding(&lab, &[("a.txt", &version(3))]),
    );

    let expired = expire(&lab, folder, &KEPT);
    assert_eq!(expired.restore_points, 2, "{expired:?}");
    assert_eq!(point(&lab, old).status, RestorePointStatus::Expired);
    assert_eq!(point(&lab, old_resumed).status, RestorePointStatus::Expired);
    assert_eq!(point(&lab, recent).status, RestorePointStatus::Closed);
    // Within thirty days, nothing goes.
    let lab = Lab::new();
    let folder = lab.folder("/home/user/project");
    lab.scan(folder, &holding(&lab, &[("a.txt", &version(0))]));
    let kept = span(
        &lab,
        &lab.b,
        folder,
        &holding(&lab, &[("a.txt", &version(1))]),
    );
    lab.h.clock.advance(Duration::from_secs(29 * 24 * 60 * 60));
    assert_eq!(expire(&lab, folder, &KEPT).restore_points, 0);
    assert_eq!(point(&lab, kept).status, RestorePointStatus::Closed);
}

// A turn whose current span is open is never expired, whatever its age: its
// first span, begun past the days kept, is kept with the open one, since the
// open span's close and any undo of the turn need both.
#[test]
fn an_open_restore_points_turn_is_never_expired() {
    let lab = Lab::new();
    let folder = lab.folder("/home/user/project");
    lab.scan(folder, &holding(&lab, &[("a.txt", &version(0))]));
    let first = span(
        &lab,
        &lab.b,
        folder,
        &holding(&lab, &[("a.txt", &version(1))]),
    );
    lab.h.clock.advance(Duration::from_secs(31 * 24 * 60 * 60));
    // Its turn resumed, its span open now.
    let found = (*lab.store.latest_state(folder).unwrap().unwrap().state).clone();
    let opened = lab.scan(folder, &found);
    let open = RestorePoint {
        id: lab.h.world.next_id(),
        reason: RestorePointReason::TurnResumed,
        status: RestorePointStatus::Open,
        opened_scan_id: opened.id,
        closed_scan_id: None,
        closed_by: None,
        checkpoint_id: None,
        changes: None,
        changes_digest: None,
        taken_at: lab.h.now(),
        closed_at: None,
        ..point(&lab, first)
    };
    lab.h
        .writer
        .commit(
            lab.message(),
            vec![StateMutation::InsertRestorePoint(Box::new(open.clone()))],
        )
        .unwrap();
    let expired = expire(&lab, folder, &NOTHING);
    assert_eq!(expired.restore_points, 0, "{expired:?}");
    assert_eq!(point(&lab, first).status, RestorePointStatus::Closed);
    assert_eq!(point(&lab, open.id).status, RestorePointStatus::Open);
    assert!(holds(&lab, &digest(&version(0))), "its first span needs it");
}

// A folder's past versions, the content its kept restore points need that its
// latest state no longer holds, are kept within their bound, the oldest restore
// points expiring first past it, and the folder's present content counts toward
// nothing of it.
#[test]
fn a_folder_keeps_its_past_versions_within_its_bound_oldest_going_first() {
    let lab = Lab::new();
    let folder = lab.folder("/home/user/project");
    let sized = |n: usize| -> Vec<u8> {
        let mut bytes = vec![u8::try_from(n).unwrap(); 1_000];
        bytes[0] = 0xff;
        bytes
    };
    lab.scan(folder, &holding(&lab, &[("big.bin", &sized(0))]));
    let ids: Vec<_> = (1..=5)
        .map(|n| {
            span(
                &lab,
                &lab.b,
                folder,
                &holding(&lab, &[("big.bin", &sized(n))]),
            )
        })
        .collect();
    // Five past versions of 1,000 bytes each, and the present one.
    let bound = Retention {
        keep_bytes: 2_500,
        ..KEPT
    };
    let expired = expire(&lab, folder, &bound);
    assert_eq!(expired.restore_points, 3, "{expired:?}");
    for (n, id) in ids.iter().enumerate() {
        let want = if n < 3 {
            RestorePointStatus::Expired
        } else {
            RestorePointStatus::Closed
        };
        assert_eq!(point(&lab, *id).status, want, "turn {}", n + 1);
        assert_eq!(holds(&lab, &digest(&sized(n))), n >= 3, "version {n}");
    }
    assert!(holds(&lab, &digest(&sized(5))), "the present is never past");
    assert_eq!(expire(&lab, folder, &bound).restore_points, 0);

    // A content a kept span found that the folder holds again is present,
    // never past: a turn reverting another's leaves one past version, and a
    // turn whose only need is held frees nothing past by expiring.
    let lab = Lab::new();
    let folder = lab.folder("/home/user/project");
    lab.scan(
        folder,
        &holding(&lab, &[("a.bin", &sized(0)), ("b.bin", &sized(7))]),
    );
    let away = span(
        &lab,
        &lab.b,
        folder,
        &holding(&lab, &[("a.bin", &sized(1)), ("b.bin", &sized(7))]),
    );
    let back = span(
        &lab,
        &lab.b,
        folder,
        &holding(&lab, &[("a.bin", &sized(0)), ("b.bin", &sized(7))]),
    );
    let other = span(
        &lab,
        &lab.b,
        folder,
        &holding(&lab, &[("a.bin", &sized(0)), ("b.bin", &sized(8))]),
    );
    // Past: version 1 (the revert found it) and 7; version 0, which the
    // first found, is held again.
    let within = Retention {
        keep_bytes: 2_000,
        ..KEPT
    };
    assert_eq!(expire(&lab, folder, &within).restore_points, 0);
    let tighter = Retention {
        keep_bytes: 1_500,
        ..KEPT
    };
    expire(&lab, folder, &tighter);
    assert_eq!(point(&lab, away).status, RestorePointStatus::Expired);
    assert_eq!(
        point(&lab, back).status,
        RestorePointStatus::Expired,
        "the first freed nothing past"
    );
    assert_eq!(point(&lab, other).status, RestorePointStatus::Closed);
    assert!(holds(&lab, &digest(&sized(0))), "held");
}

// Expiry removes nothing a kept or open restore point needs. A content an
// expired span and a kept span both found stays for the kept one. Another
// session's open point's found content, which this session's close let go of,
// stays though no path holds it and no kept point needs it, since it was
// released after that point was taken; and a session's deletion takes only what
// no other session's kept point needs, at the next pass.
#[test]
fn expiry_removes_nothing_a_kept_or_open_restore_point_needs() {
    let one = Retention {
        keep_turns: 1,
        ..KEPT
    };
    // Found by an expired span and by a kept one.
    let lab = Lab::new();
    let folder = lab.folder("/home/user/project");
    let shared = b"the content two spans found".to_vec();
    lab.scan(
        folder,
        &holding(&lab, &[("a.txt", &shared), ("b.txt", &shared)]),
    );
    let first = span(
        &lab,
        &lab.b,
        folder,
        &holding(&lab, &[("a.txt", b"1"), ("b.txt", &shared)]),
    );
    let second = span(
        &lab,
        &lab.b,
        folder,
        &holding(&lab, &[("a.txt", b"1"), ("b.txt", b"2")]),
    );
    expire(&lab, folder, &one);
    assert_eq!(point(&lab, first).status, RestorePointStatus::Expired);
    assert_eq!(point(&lab, second).status, RestorePointStatus::Closed);
    assert!(
        holds(&lab, &digest(&shared)),
        "the kept span still needs it"
    );

    // Two sessions on one folder: the other's span is open from a scan where
    // `c.txt` holds `w`; this session's first turn lets `w` go, its second
    // changes `a.txt`.
    let lab = Lab::new();
    let folder = lab.folder("/home/user/project");
    let other = another(&lab.h, &lab.b);
    lab.scan(
        folder,
        &holding(&lab, &[("a.txt", &version(0)), ("c.txt", b"w")]),
    );
    let found = (*lab.store.latest_state(folder).unwrap().unwrap().state).clone();
    let opened = lab.scan(folder, &found);
    let open = lab.take_in(&other, folder, &opened);
    let lets_go = span(
        &lab,
        &lab.b,
        folder,
        &holding(&lab, &[("a.txt", &version(0)), ("c.txt", b"v")]),
    );
    let kept = span(
        &lab,
        &lab.b,
        folder,
        &holding(&lab, &[("a.txt", &version(1)), ("c.txt", b"v")]),
    );
    expire(&lab, folder, &one);
    assert_eq!(point(&lab, lets_go).status, RestorePointStatus::Expired);
    assert_eq!(point(&lab, kept).status, RestorePointStatus::Closed);
    assert_eq!(point(&lab, open).status, RestorePointStatus::Open);
    assert_eq!(lab.holders(folder, &digest(b"w")).map(|h| h.0), Some(0));
    assert!(
        holds(&lab, &digest(b"w")),
        "the open point found it, and it was let go after that point was taken"
    );
    // The other session's span closes, finding `w` and `version 0`.
    let left = holding(&lab, &[("a.txt", &version(1)), ("c.txt", b"v")]);
    let closing = lab.scan(folder, &left);
    lab.close(open, &closing, &changes(&found, &left)).unwrap();
    // Its session deleted: what only it needed goes at the next pass; what
    // this session's kept span needs stays.
    restore_records::end_turns(&lab.h);
    let deleted = lab
        .h
        .writer
        .delete_session(other.session_id, other.principal_id, &restore_records::unit)
        .unwrap();
    lab.store.unlink_unnamed(&deleted.restore_blobs).unwrap();
    assert!(holds(&lab, &digest(b"w")), "until the next pass");
    expire(&lab, folder, &one);
    assert!(!holds(&lab, &digest(b"w")), "nothing kept or open needs it");
    assert!(
        holds(&lab, &digest(&version(0))),
        "this session's kept span still needs it"
    );
    assert_eq!(point(&lab, kept).status, RestorePointStatus::Closed);
}

// A folder's sequence is kept from the whole state at or before the oldest open
// restore point's opening scan, every difference after it kept, so the open
// point's opening state, a difference, is still read whole after a pass that
// took every state before that whole one, though a later whole state stands;
// and its latest state too. With no point open, what is kept starts at the
// latest whole state.
#[test]
fn the_sequence_is_kept_from_the_whole_state_at_or_before_the_oldest_open_point() {
    let lab = Lab::new();
    let folder = lab.folder("/home/user/project");
    // Ten files, one changed at each scan: a difference of one entry, the
    // state whole again once its differences pass half of it, at the 1st,
    // 7th and 13th scans.
    let mut contents: Vec<Vec<u8>> = (0..10).map(|i| format!("{i}\n").into_bytes()).collect();
    let state_now = |contents: &[Vec<u8>]| -> ScanState {
        state_of(
            contents
                .iter()
                .enumerate()
                .map(|(i, bytes)| lab.file(&format!("f{i}.txt"), bytes)),
        )
    };
    let mut seq = Vec::new();
    for n in 0..16 {
        if n > 0 {
            contents[n % 10] = format!("{} at {n}\n", n % 10).into_bytes();
        }
        seq.push(lab.scan(folder, &state_now(&contents)));
    }
    let wholes: Vec<u64> = seq.iter().filter(|s| s.whole).map(|s| s.seq).collect();
    assert_eq!(wholes, vec![1, 7, 13]);
    // A point opened at the difference after the second whole state, a
    // later whole state after it.
    let at = seq[7].clone();
    assert!(!at.whole);
    let open = lab.take(folder, &at);
    // A later open point, after the third whole state: the oldest's opening
    // is where what is kept starts.
    let later = lab.take(folder, &seq[14]);
    let expired = expire(&lab, folder, &KEPT);
    assert_eq!(expired.scans, 6, "{expired:?}");
    for scan in scans(&lab, folder) {
        let want = if scan.seq < 7 {
            WorkspaceScanStatus::Expired
        } else {
            WorkspaceScanStatus::Kept
        };
        assert_eq!(scan.status, want, "scan {}", scan.seq);
        assert_eq!(
            scan.state_digest.is_some(),
            scan.seq >= 7,
            "scan {}",
            scan.seq
        );
    }
    assert!(
        lab.store.state_at(folder, at.seq).is_ok(),
        "the open point's state reads whole"
    );
    assert!(lab.store.latest_state(folder).unwrap().is_some());
    assert_eq!(point(&lab, open).status, RestorePointStatus::Open);

    // Closed, and no point open: what is kept starts at the latest whole
    // state.
    contents[0] = b"closed\n".to_vec();
    let closing = lab.scan(folder, &state_now(&contents));
    assert!(!closing.whole);
    lab.close(open, &closing, &[]).unwrap();
    contents[1] = b"closed too\n".to_vec();
    let closing = lab.scan(folder, &state_now(&contents));
    lab.close(later, &closing, &[]).unwrap();
    expire(&lab, folder, &KEPT);
    for scan in scans(&lab, folder) {
        assert_eq!(
            scan.state_digest.is_some(),
            scan.seq >= 13,
            "scan {}",
            scan.seq
        );
    }
    assert!(lab.store.latest_state(folder).unwrap().is_some());
}

// An unsettled journal's restore points are never expired, those it reverses
// and its own, nor the states its own point's opening reads, though nothing
// else is kept; once it settles, they expire as any.
#[test]
fn an_unsettled_journals_restore_points_are_never_expired() {
    let lab = Lab::new();
    let workspace = restore_records::folder(&lab.h);
    let folder = workspace.id;
    lab.scan(folder, &holding(&lab, &[("a.txt", &version(0))]));
    let reversed = span(
        &lab,
        &lab.b,
        folder,
        &holding(&lab, &[("a.txt", &version(1))]),
    );
    let unnamed = span(
        &lab,
        &lab.b,
        folder,
        &holding(&lab, &[("a.txt", &version(2))]),
    );
    let turn = point(&lab, reversed).turn_id.unwrap();
    let journal = restore_records::a_journal(
        &lab.h,
        (lab.b.session_id, lab.b.principal_id),
        &workspace,
        turn,
        restore_records::checkpoint(&lab.h, &lab.b),
        vec![reversed],
    );
    restore_records::open(&lab.h, &journal, &["a.txt"]).unwrap();
    // Its own span, opened at a scan of the folder now, then closed.
    let found = (*lab.store.latest_state(folder).unwrap().unwrap().state).clone();
    let opened = lab.scan(folder, &found);
    let own = RestorePoint {
        id: lab.h.world.next_id(),
        turn_id: None,
        restore_id: Some(journal.id),
        reason: RestorePointReason::Restore,
        opened_scan_id: opened.id,
        taken_at: lab.h.now(),
        ..point(&lab, unnamed)
    };
    let own = RestorePoint {
        status: RestorePointStatus::Open,
        closed_scan_id: None,
        closed_by: None,
        closed_at: None,
        changes: None,
        changes_digest: None,
        ..own
    };
    lab.h
        .writer
        .commit(
            lab.message(),
            vec![
                StateMutation::InsertRestorePoint(Box::new(own.clone())),
                StateMutation::ChangeRestoreJournal {
                    restore_id: journal.id,
                    change: JournalChange::OwnPoint(own.id),
                },
            ],
        )
        .unwrap();
    for n in 3..6 {
        lab.scan(folder, &holding(&lab, &[("a.txt", &version(n))]));
    }
    let closing = lab.scan(folder, &holding(&lab, &[("a.txt", &version(6))]));
    lab.close(own.id, &closing, &[]).unwrap();

    expire(&lab, folder, &NOTHING);
    assert_eq!(point(&lab, reversed).status, RestorePointStatus::Closed);
    assert_eq!(point(&lab, own.id).status, RestorePointStatus::Closed);
    assert_eq!(point(&lab, unnamed).status, RestorePointStatus::Expired);
    assert!(holds(&lab, &digest(&version(0))), "what it reverses needs");
    assert!(
        lab.store.state_at(folder, opened.seq).is_ok(),
        "its own point's opening state, which a rollback reads"
    );

    // Settled, they expire as any, and the folder, needed by nothing, keeps
    // nothing.
    for change in [
        JournalChange::FolderOutcome(oath_core::restore::FolderOutcome::Written),
        JournalChange::Settled {
            status: RestoreJournalStatus::Completed,
            ended_at: lab.h.now(),
        },
    ] {
        rows::change_journal_alone(&lab.h.writer, journal.id, &change).unwrap();
    }
    let _: RestoreJournal = rows::journal(&lab.h.db.reader().unwrap(), journal.id)
        .unwrap()
        .unwrap();
    let expired = expire(&lab, folder, &NOTHING);
    assert!(expired.emptied, "{expired:?}");
    assert_eq!(point(&lab, reversed).status, RestorePointStatus::Expired);
    assert_eq!(point(&lab, own.id).status, RestorePointStatus::Expired);
    assert!(
        rows::journal(&lab.h.db.reader().unwrap(), journal.id)
            .unwrap()
            .is_some(),
        "the journal an event names is kept"
    );
}

// A folder no restore point needs, every restore point of it expired, keeps
// nothing: every scan's state, every content and every blob go, the scans' and
// the points' rows staying `EXPIRED`, and its next scan is a first again,
// whole, holding what it finds once.
#[test]
fn a_folder_whose_every_restore_point_expired_keeps_no_copy() {
    let lab = Lab::new();
    let folder = lab.folder("/home/user/project");
    lab.scan(
        folder,
        &holding(&lab, &[("a.txt", &version(0)), ("b.txt", b"b")]),
    );
    let ids: Vec<_> = (1..=3)
        .map(|n| {
            span(
                &lab,
                &lab.b,
                folder,
                &holding(&lab, &[("a.txt", &version(n)), ("b.txt", b"b")]),
            )
        })
        .collect();
    let expired = expire(&lab, folder, &NOTHING);
    assert!(expired.emptied, "{expired:?}");
    assert_eq!(blob_rows(&lab), 0, "no blob of the folder's");
    assert!(blob_files(&lab).is_empty(), "{:?}", blob_files(&lab));
    assert!(
        rows::contents_for_folder(&lab.h.db.reader().unwrap(), folder)
            .unwrap()
            .is_empty()
    );
    for scan in scans(&lab, folder) {
        assert_eq!(scan.status, WorkspaceScanStatus::Expired);
        assert_eq!(scan.state_digest, None);
    }
    for id in &ids {
        assert_eq!(point(&lab, *id).status, RestorePointStatus::Expired);
    }
    assert!(lab.store.latest_state(folder).unwrap().is_none());
    // Nothing more to do, and nothing recorded for it.
    assert_eq!(expire(&lab, folder, &NOTHING), Expired::default());

    let next = lab.scan(folder, &holding(&lab, &[("a.txt", &version(9))]));
    assert!(next.whole, "its next scan is a first again");
    assert_eq!(lab.holders(folder, &digest(&version(9))), Some((1, None)));

    // A folder whose every scan stored nothing, its restore point taken and
    // closed with nothing (`NONE`), keeps no row of it either: its scans
    // stand `EXPIRED` once its point does.
    let nothing = lab.folder("/home/user/nothing");
    let opened = lab.unstored(nothing);
    let taken = lab.take(nothing, &opened);
    let closing = lab.unstored(nothing);
    lab.h
        .writer
        .commit(
            lab.message(),
            vec![StateMutation::CloseRestorePoint(Box::new(
                rows::RestorePointClose {
                    point_id: taken,
                    closed_scan_id: closing.id,
                    closed_by: oath_core::restore::RestorePointClosedBy::Ended,
                    closed_at: lab.h.now(),
                    coverage: RestoreCoverage::None,
                    changes: oath_core::restore::ChangeCounts::default(),
                    changes_digest: None,
                    needs: Vec::new(),
                    overlapped_session_ids: Vec::new(),
                },
            ))],
        )
        .unwrap();
    let expired = expire(&lab, nothing, &NOTHING);
    assert!(expired.emptied, "{expired:?}");
    assert_eq!(point(&lab, taken).status, RestorePointStatus::Expired);
    for scan in scans(&lab, nothing) {
        assert_eq!(
            scan.status,
            WorkspaceScanStatus::Expired,
            "scan {}",
            scan.seq
        );
    }
}

// Each pass removes at most its bound of blobs, and the next goes on from
// there, until the last leaves what one unbounded pass would; the host's bound
// is.
#[test]
fn an_expiry_pass_removes_at_most_its_bound_and_the_next_goes_on() {
    assert_eq!(PASS_BLOBS, 10_000, "Provisional");
    let lab = Lab::new();
    let folder = lab.folder("/home/user/project");
    lab.scan(folder, &holding(&lab, &[("a.txt", &version(0))]));
    for n in 1..=8 {
        span(
            &lab,
            &lab.b,
            folder,
            &holding(&lab, &[("a.txt", &version(n))]),
        );
    }
    let one = Retention {
        keep_turns: 1,
        ..KEPT
    };
    let mut passes = 0;
    let mut blobs = 0;
    loop {
        let expired = expire_within(&lab, folder, &one, 3);
        assert!(expired.blobs <= 3, "{expired:?}");
        blobs += expired.blobs;
        passes += 1;
        if !expired.more {
            break;
        }
        assert!(passes < 50, "the passes end");
    }
    assert!(passes > 2, "{passes} passes");
    let kept: Vec<_> = rows::points_in_folder(&lab.h.db.reader().unwrap(), folder)
        .unwrap()
        .into_iter()
        .filter(|point| point.status != RestorePointStatus::Expired)
        .collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(expire(&lab, folder, &one), Expired::default());
    assert!(
        blobs >= 7 * 2,
        "seven change lists and seven versions: {blobs}"
    );

    // A folder no restore point needs empties within the bound too, its
    // last states going with the release of its contents in one pass that
    // fits them, or in none.
    let mut passes = 0;
    loop {
        let expired = expire_within(&lab, folder, &NOTHING, 1);
        assert!(expired.blobs <= 1, "{expired:?}");
        passes += 1;
        if !expired.more {
            break;
        }
        assert!(passes < 50, "the passes end");
    }
    assert_eq!(blob_rows(&lab), 0);
    assert!(blob_files(&lab).is_empty());
}

// A pass that changes anything records `workspace.restore_point.expired` with
// its counts and bytes on the system stream, committed with the rows it
// changed, caused as its caller says.
#[test]
fn an_expiry_pass_records_what_it_removed() {
    let lab = Lab::new();
    let folder = lab.folder("/home/user/project");
    lab.scan(folder, &holding(&lab, &[("a.txt", &version(0))]));
    let first = span(
        &lab,
        &lab.b,
        folder,
        &holding(&lab, &[("a.txt", &version(1))]),
    );
    span(
        &lab,
        &lab.b,
        folder,
        &holding(&lab, &[("a.txt", &version(2))]),
    );
    let cause = lab.h.writer.commit(lab.message(), Vec::new()).unwrap().id;
    let one = Retention {
        keep_turns: 1,
        ..KEPT
    };
    let expired = lab
        .store
        .expire(
            &lab.h.writer,
            folder,
            &one,
            lab.h.now(),
            PASS_BLOBS,
            &|| Ok(Some(cause)),
        )
        .unwrap();
    assert_eq!(point(&lab, first).status, RestorePointStatus::Expired);
    let events = SqliteEventStore::from_writer(&lab.h.writer)
        .read(&EventQuery::default())
        .unwrap();
    let event = events
        .iter()
        .find(|event| Some(event.id) == expired.event_id)
        .unwrap();
    assert_eq!(event.event_type.as_str(), "workspace.restore_point.expired");
    assert_eq!(event.stream, oath_core::event::StreamRef::system());
    assert_eq!(event.causation_id, Some(cause));
    let DomainEvent::RestorePointsExpired(counts) = &event.payload else {
        panic!("{event:?}");
    };
    assert_eq!(counts.restore_points, expired.restore_points);
    assert_eq!(counts.scans, expired.scans);
    assert_eq!(counts.blobs, expired.blobs);
    assert_eq!(counts.bytes, expired.bytes);
    assert!(counts.blobs > 0 && counts.bytes > 0, "{counts:?}");
}

// `restore_point.stored`: at a host's start the restore store's orphans go,
// every temporary at once and every blob no row names past the grace, a row a
// killed scan's batch left and a file with no row alike; within the grace each
// is kept, since a live scan's batches are named by nothing until its last
// commit.
#[test]
fn the_orphans_a_killed_scan_left_go_past_the_grace() {
    let lab = Lab::new();
    let temporaries = lab.store.root().join("tmp");
    std::fs::write(temporaries.join("left.1.2"), b"a temporary").unwrap();
    // A batch's row and file, named by nothing: its scan was killed before
    // its last commit.
    let staged = lab.store.stage(b"a batch's content").unwrap();
    let batch = staged.digest().clone();
    lab.store.store(vec![staged]).unwrap();
    // A file with no row: killed after the rename and before the batch's
    // commit, or after a pass's commit and before its unlinks.
    let stray = digest(b"a file no row names");
    let stray_path = lab.store.blob_path(&stray);
    std::fs::create_dir_all(stray_path.parent().unwrap()).unwrap();
    std::fs::write(&stray_path, b"a file no row names").unwrap();
    // And a blob a row names, which is no orphan however old.
    let folder = lab.folder("/home/user/project");
    lab.scan(folder, &holding(&lab, &[("a.txt", b"named")]));
    // A file with no row, written now, and an old copy of it under another
    // shard's name: only a file's own time judges it, never another's.
    let fresh = digest(b"a fresh file no row names");
    let fresh_path = lab.store.blob_path(&fresh);
    std::fs::create_dir_all(fresh_path.parent().unwrap()).unwrap();
    std::fs::write(&fresh_path, b"a fresh file no row names").unwrap();
    let elsewhere = lab.store.root().join(if fresh.to_hex().starts_with("00") {
        "ff"
    } else {
        "00"
    });
    std::fs::create_dir_all(&elsewhere).unwrap();
    let copy = elsewhere.join(fresh.to_hex());
    std::fs::write(&copy, b"a fresh file no row names").unwrap();

    let within = lab.store.remove_orphans(lab.h.now()).unwrap();
    assert_eq!(within.temporaries, 1);
    assert!(std::fs::read_dir(&temporaries).unwrap().next().is_none());
    assert_eq!((within.rows, within.files), (0, 0), "{within:?}");
    assert!(holds(&lab, &batch));
    assert!(stray_path.exists());

    // Past the grace, by the host's clock for a row and by the file's own
    // time for a file.
    lab.h.clock.advance(Duration::from_secs(25 * 60 * 60));
    let later = std::time::SystemTime::now() - Duration::from_secs(2 * 24 * 60 * 60);
    // The batch's row is past the grace by the host's clock, its file
    // written just now: the row's age judges it, and its file goes with it.
    for path in [stray_path.clone(), copy.clone()] {
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(later)
            .unwrap();
    }
    let now = oath_core::Timestamp::from_unix_nanos(
        i128::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        )
        .unwrap(),
    )
    .unwrap();
    let past = lab.store.remove_orphans(now).unwrap();
    assert_eq!(past.rows, 1, "{past:?}");
    assert!(!lab.blob_row(&batch));
    assert!(!lab.store.blob_path(&batch).exists());
    assert!(!stray_path.exists());
    assert!(holds(&lab, &digest(b"named")), "a named blob stays");
    assert!(fresh_path.exists(), "an old copy elsewhere never ages it");
}

// (note): the start's removal of what no row names never runs under a live
// scan: a scan whose batch is placed, its rows named by nothing until its last
// commit, keeps its batch through the removal, and its last commit then names
// what it stored.
#[test]
fn no_orphan_is_removed_beside_a_live_scan() {
    let lab = Lab::new();
    let folder = lab.folder("/home/user/project");
    // The live scan's batch, placed and synced, its rows committed and named
    // by nothing yet.
    let content = lab.file("a.txt", b"a live scan's content");
    let stored = content.state.digest.clone().unwrap();
    let removed = lab.store.remove_orphans(lab.h.now()).unwrap();
    assert_eq!((removed.rows, removed.files), (0, 0), "{removed:?}");
    assert!(holds(&lab, &stored));
    // Its last commit names it.
    lab.scan(folder, &state_of([content]));
    assert_eq!(lab.holders(folder, &stored), Some((1, None)));
    assert_eq!(lab.store.read(&stored).unwrap(), b"a live scan's content");
}

/// A folder of one session's turns, each a version of `a.txt`, the last
/// putting version 1 back: past versions 0, 2 and 3, and version 1, which
/// the second turn found, held again.
fn a_folder_of_turns(lab: &Lab) -> (WorkspaceId, Vec<RestorePointId>) {
    let folder = lab.folder("/home/user/project");
    lab.scan(folder, &holding(lab, &[("a.txt", &version(0))]));
    let ids = [1, 2, 3, 1]
        .into_iter()
        .map(|n| {
            span(
                lab,
                &lab.b,
                folder,
                &holding(lab, &[("a.txt", &version(n))]),
            )
        })
        .collect();
    (folder, ids)
}

fn doctor(lab: &Lab, depth: ArtifactDepth) -> Vec<oath_store::doctor::Finding> {
    let mut findings = Findings::default();
    oath_store::doctor::restore_store(
        &lab.h.db,
        lab.store.root(),
        depth,
        &RestoreBounds {
            keep_bytes: 2_000,
            keep_present_bytes: 4_000,
        },
        &mut findings,
    )
    .unwrap();
    findings.into_vec()
}

fn kinds(
    findings: &[oath_store::doctor::Finding],
    kind: FindingKind,
) -> Vec<&oath_store::doctor::Finding> {
    findings
        .iter()
        .filter(|finding| finding.kind == kind)
        .collect()
}

// Doctor names a blob a kept or open restore point needs that the restore store
// lacks, removed by hand, or whose content no longer matches its digest, by its
// content or, at `--quick`, by its size, with the restore points it leaves
// short, as a defect it never repairs; for an open point, its opening state and
// what that state holds; a whole store has none.
#[test]
fn doctor_names_a_content_a_restore_point_needs_and_the_store_lacks() {
    let lab = Lab::new();
    let (folder, ids) = a_folder_of_turns(&lab);
    assert!(
        kinds(
            &doctor(&lab, ArtifactDepth::Rehash),
            FindingKind::RestoreContentMissing
        )
        .is_empty()
    );
    let finding = |findings: &[oath_store::doctor::Finding], digest: &ContentDigest| {
        kinds(findings, FindingKind::RestoreContentMissing)
            .into_iter()
            .find(|finding| finding.subject.contains(&digest.to_string()))
            .cloned()
    };
    // The second turn found version 1; the third found version 2; the
    // fourth, version 3.
    let gone = digest(&version(0));
    std::fs::remove_file(lab.store.blob_path(&gone)).unwrap();
    let corrupt = digest(&version(2));
    let size = std::fs::metadata(lab.store.blob_path(&corrupt))
        .unwrap()
        .len();
    std::fs::write(
        lab.store.blob_path(&corrupt),
        vec![0u8; usize::try_from(size).unwrap()],
    )
    .unwrap();
    let truncated = digest(&version(3));
    std::fs::write(lab.store.blob_path(&truncated), b"short").unwrap();
    let list = point(&lab, ids[1]).changes_digest.unwrap();
    std::fs::remove_file(lab.store.blob_path(&list)).unwrap();
    for depth in [ArtifactDepth::Rehash, ArtifactDepth::Sizes] {
        let findings = doctor(&lab, depth);
        let missing = finding(&findings, &gone).unwrap_or_else(|| panic!("{findings:?}"));
        assert!(
            missing.detail.contains(&ids[0].to_string()),
            "{}",
            missing.detail
        );
        assert!(
            missing.detail.contains("lacks its file"),
            "{}",
            missing.detail
        );
        assert_eq!(missing.repair, None, "never repaired");
        assert_eq!(
            missing.kind.weight(false),
            oath_store::doctor::Weight::Defect
        );
        let short = finding(&findings, &truncated).unwrap_or_else(|| panic!("{findings:?}"));
        assert!(
            short.detail.contains(&ids[3].to_string()),
            "{}",
            short.detail
        );
        let changes = finding(&findings, &list).unwrap_or_else(|| panic!("{findings:?}"));
        assert!(
            changes.detail.contains(&ids[1].to_string()),
            "{}",
            changes.detail
        );
        let wrong = finding(&findings, &corrupt);
        match depth {
            ArtifactDepth::Rehash => {
                let wrong = wrong.unwrap_or_else(|| panic!("{findings:?}"));
                assert!(
                    wrong.detail.contains(&ids[2].to_string()),
                    "{}",
                    wrong.detail
                );
            }
            ArtifactDepth::Sizes => assert!(wrong.is_none(), "its size is right"),
        }
    }

    // An open point needs what its opening state holds, and every state it
    // is read through.
    let lab = Lab::new();
    let folder_open = lab.folder("/home/user/open");
    let held = lab.scan(
        folder_open,
        &holding(&lab, &[("a.txt", b"held by the open point")]),
    );
    let open = lab.take(folder_open, &held);
    let content = digest(b"held by the open point");
    std::fs::remove_file(lab.store.blob_path(&content)).unwrap();
    let findings = doctor(&lab, ArtifactDepth::Rehash);
    let missing = finding(&findings, &content).unwrap_or_else(|| panic!("{findings:?}"));
    assert!(
        missing.detail.contains(&open.to_string()),
        "{}",
        missing.detail
    );
    let state = held.state_digest.clone().unwrap();
    std::fs::remove_file(lab.store.blob_path(&state)).unwrap();
    let findings = doctor(&lab, ArtifactDepth::Rehash);
    let missing = finding(&findings, &state).unwrap_or_else(|| panic!("{findings:?}"));
    assert!(
        missing.detail.contains(&open.to_string()),
        "{}",
        missing.detail
    );
    let _ = folder;
}

// `holders` is a derived count, recomputed by doctor from each folder's latest
// state, a disagreement reported as `index_stale`, which `--repair` rebuilds; a
// content no longer held is released at the folder's latest scan, so no open
// point taken before loses it.
#[test]
fn doctor_finds_holders_set_wrong_and_repair_rebuilds_them() {
    let lab = Lab::new();
    let (folder, _) = a_folder_of_turns(&lab);
    assert!(
        kinds(
            &doctor(&lab, ArtifactDepth::Rehash),
            FindingKind::IndexStale
        )
        .is_empty()
    );
    let present = digest(&version(1));
    let past = digest(&version(2));
    let raw = restore_records::raw(&lab.h);
    raw.execute(
        "UPDATE restore_contents SET holders = 4 WHERE digest = ?1",
        [present.to_string()],
    )
    .unwrap();
    raw.execute(
        "UPDATE restore_contents SET holders = 2, released_seq = NULL WHERE digest = ?1",
        [past.to_string()],
    )
    .unwrap();
    let findings = doctor(&lab, ArtifactDepth::Rehash);
    let stale = kinds(&findings, FindingKind::IndexStale);
    assert_eq!(stale.len(), 1, "{findings:?}");
    assert!(stale[0].subject.contains(&folder.to_string()));
    assert!(
        stale[0].detail.starts_with("2 content(s)"),
        "{}",
        stale[0].detail
    );
    assert_eq!(stale[0].repair, Some(Repair::RebuildIndex));

    let changed = oath_store::doctor::rebuild_restore_holders(&lab.h.db, lab.store.root()).unwrap();
    assert_eq!(changed, 2);
    assert!(
        kinds(
            &doctor(&lab, ArtifactDepth::Rehash),
            FindingKind::IndexStale
        )
        .is_empty()
    );
    assert_eq!(lab.holders(folder, &present), Some((1, None)));
    let latest = rows::latest_scan(&lab.h.db.reader().unwrap(), folder)
        .unwrap()
        .unwrap()
        .seq;
    assert_eq!(lab.holders(folder, &past), Some((0, Some(latest))));
    assert_eq!(
        oath_store::doctor::rebuild_restore_holders(&lab.h.db, lab.store.root()).unwrap(),
        0
    );
    // A row the latest state needs and the store lost is made again.
    raw.execute(
        "DELETE FROM restore_contents WHERE digest = ?1",
        [present.to_string()],
    )
    .unwrap();
    assert_eq!(
        kinds(
            &doctor(&lab, ArtifactDepth::Rehash),
            FindingKind::IndexStale
        )
        .len(),
        1
    );
    assert_eq!(
        oath_store::doctor::rebuild_restore_holders(&lab.h.db, lab.store.root()).unwrap(),
        1
    );
    assert_eq!(lab.holders(folder, &present), Some((1, None)));
}

// Doctor says, for each folder with restore points, how many are kept and of
// how many sessions, the oldest, its past versions against `keep_bytes` and its
// present content against `keep_present_bytes`, and each directory they leave
// out, the largest first, at most ten, each with the `[undo]` line that would
// change it: a large ignored one with its `include` line. Information, never a
// defect.
#[test]
fn doctor_says_what_each_folders_restore_points_hold() {
    let lab = Lab::new();
    let (folder, ids) = a_folder_of_turns(&lab);
    let left: Vec<LeftOutDirectory> = (0..12)
        .map(|i| LeftOutDirectory {
            path: format!("big{i:02}"),
            why: if i == 11 {
                NotKept::FolderBound
            } else {
                NotKept::Ignored
            },
            entries: 2_001,
            bytes: 1_000 * (i + 1),
        })
        .chain([LeftOutDirectory {
            path: ".toolstate".into(),
            why: NotKept::Ignored,
            entries: 5_419,
            bytes: 142_500_000,
        }])
        .collect();
    restore_records::raw(&lab.h)
        .execute(
            "UPDATE restore_points SET left_out = ?2 WHERE id = ?1",
            [
                ids[2].to_string(),
                serde_json::to_string(&left[..10]).unwrap(),
            ],
        )
        .unwrap();
    restore_records::raw(&lab.h)
        .execute(
            "UPDATE restore_points SET left_out = ?2 WHERE id = ?1",
            [
                ids[1].to_string(),
                serde_json::to_string(&left[10..]).unwrap(),
            ],
        )
        .unwrap();
    let findings = doctor(&lab, ArtifactDepth::Rehash);
    let held = kinds(&findings, FindingKind::RestorePointsHeld);
    assert_eq!(held.len(), 1, "{findings:?}");
    let held = held[0];
    assert_eq!(
        held.kind.weight(true),
        oath_store::doctor::Weight::Information
    );
    assert!(held.subject.contains(&folder.to_string()));
    let detail = &held.detail;
    assert!(
        detail.starts_with("4 restore point(s) kept or open, of 1 session(s)"),
        "{detail}"
    );
    let past: u64 = [0, 2, 3].into_iter().map(|n| version(n).len() as u64).sum();
    assert!(
        detail.contains(&format!(
            "{past} byte(s) of past versions against keep_bytes 2000"
        )),
        "{detail}"
    );
    let present = version(1).len();
    assert!(
        detail.contains(&format!(
            "{present} byte(s) of present content against keep_present_bytes 4000"
        )),
        "{detail}"
    );
    assert!(detail.contains(r#"include = [".toolstate/"]"#), "{detail}");
    assert!(detail.contains(r#"exclude = ["big11/"]"#), "{detail}");
    // The largest first, ten named and the rest counted.
    let toolstate = detail.find(".toolstate").unwrap();
    assert!(toolstate < detail.find("big11").unwrap(), "{detail}");
    assert!(
        !detail.contains("big00"),
        "the smallest are counted, not named: {detail}"
    );
    assert!(detail.contains("and 3 more directory(ies)"), "{detail}");
    // A folder whose every point expired holds nothing to say.
    expire(&lab, folder, &NOTHING);
    assert!(
        kinds(
            &doctor(&lab, ArtifactDepth::Rehash),
            FindingKind::RestorePointsHeld
        )
        .is_empty()
    );
}
