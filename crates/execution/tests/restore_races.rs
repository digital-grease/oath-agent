//! A restore's engine against a folder that changes under it, and against a
//! host killed at each of its failpoints: a module of `handle_races`, built
//! with the failpoints.
//!
//! A swap is made at the exact moment a test names, by a function armed at
//! a failpoint with `call`, never by racing a loop against the host, but for
//! the one race for. A kill is the failpoint's own `abort`, in a process of its
//! own: the test binary run again as the helper
//! [`a_restore_killed_at_its_failpoint`], which opens the test's lab again,
//! makes the act or a settling, and ends at the point `OATH_FAILPOINT` names as
//! `kill -9` would; the test then makes what a person might, settles the
//! restore as the next start does, and judges the folder. Each row table "The
//! kill points of a restore" is reached so.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::common::World;
use crate::common::restore_act::{
    Acted, Spans, Undo, act, act_within, journal, open, person, plan_within, settle, settle_within,
    span, staged, undo_of,
};
use crate::common::restore_lab::{Lab, bounds, mode, write};
use oath_core::failpoint::{CallGuard, call_at};
use oath_core::restore::{FolderOutcome, PlanNames, RestoreDisposition, RestoreJournalStatus};
use oath_execution::isolation::restore::ScanBounds;
use oath_execution::isolation::restore::engine::{RestoreSpans, Settled};
use oath_store::repository::restore as rows;

const JOB: &str = "OATH_RESTORE_JOB";

/// What a helper process is asked to do.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Job {
    dir: PathBuf,
    git: bool,
    root: String,
    ids: [String; 5],
    journal: String,
    seed: u64,
    file_bytes: Option<u64>,
    mode: Mode,
    calls: Vec<Call>,
}

/// What the helper makes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
enum Mode {
    /// The act, as the eighth unit makes it.
    Act,
    /// A settling, as a host's start makes it.
    Settle,
}

/// A change a function armed at a failpoint makes when the point is reached
/// for its path, once.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Call {
    point: String,
    path: String,
    change: Change,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum Change {
    /// The path written in place, as an editor that truncates saves.
    Edit(String),
    /// The path replaced, as an editor that writes a new file and renames
    /// it over the old saves: another file at the path.
    Replace(String),
    /// A temporary of the staging directory at the folder's root, by name,
    /// written in place: made someone's.
    EditStaged(String, String),
    /// The path made, holding this.
    Make(String),
    /// Both: a staged temporary made someone's, and its path made again.
    EditStagedAndMake(String, String),
    /// A directory of the folder, by its path, given these bits: someone's
    /// `chmod`.
    Chmod(String, u32),
}

/// The lab's job for a helper process.
fn job(lab: &Lab, undo: &Undo, seed: u64, mode: Mode, calls: Vec<Call>) -> Job {
    Job {
        dir: lab.world.dir.path().to_path_buf(),
        git: false,
        root: lab.root.to_string(),
        ids: lab.world.identities(),
        journal: undo.journal.id.to_string(),
        seed,
        file_bytes: None,
        mode,
        calls,
    }
}

/// Run `job` in a process of its own, `OATH_FAILPOINT` set to `failpoint`,
/// and require it to end there, as a host killed at the point would.
fn killed_at(lab: &Lab, job: &Job, failpoint: &str) {
    let output = run(lab, job, Some(failpoint));
    let name = failpoint.split(['#', '=']).next().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && stderr.contains(&format!("failpoint {name} reached; aborting")),
        "the helper did not end at {failpoint}: {:?}\n{}\n{stderr}",
        output.status,
        String::from_utf8_lossy(&output.stdout)
    );
}

fn run(lab: &Lab, job: &Job, failpoint: Option<&str>) -> std::process::Output {
    let path = lab.world.dir.path().join(format!("job-{}.json", job.seed));
    std::fs::write(&path, serde_json::to_vec(job).unwrap()).unwrap();
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "restore_races::a_restore_killed_at_its_failpoint",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(JOB, &path)
        .env_remove("OATH_FAILPOINT");
    if let Some(failpoint) = failpoint {
        command.env("OATH_FAILPOINT", failpoint);
    }
    command.output().unwrap()
}

/// The undo the journal `id` records, read back as the next start reads it.
fn undo_stored(lab: &Lab, id: oath_core::ids::RestoreId) -> Undo {
    let reader = lab.world.db.reader().unwrap();
    let journal = rows::journal(&reader, id).unwrap().unwrap();
    let paths = rows::journal_paths(&reader, id).unwrap();
    let plan =
        serde_json::from_slice(&lab.artifacts.get(journal.plan_artifact_id).unwrap()).unwrap();
    Undo {
        journal,
        plan,
        paths,
    }
}

/// Arm `call` in this process, acting once, when its point is reached for
/// its path in `lab`'s folder.
fn arm(lab: &Lab, staging: &Path, call: &Call) -> CallGuard {
    // A point that names no subject, as `restore.rolling_back`, is matched
    // by a call whose path is empty.
    let subject = if call.path.is_empty() {
        String::new()
    } else {
        format!("restore {}", lab.folder.join(&call.path).display())
    };
    let at = lab.folder.join(&call.path);
    let folder = lab.folder.clone();
    let staging = staging.to_path_buf();
    let change = call.change.clone();
    let done = Arc::new(AtomicBool::new(false));
    let point: &'static str = Box::leak(call.point.clone().into_boxed_str());
    call_at(point, move |reached| {
        if reached != subject || done.swap(true, Ordering::SeqCst) {
            return;
        }
        match &change {
            Change::Edit(content) => std::fs::write(&at, content).unwrap(),
            Change::Replace(content) => {
                let beside = at.with_extension("replacing");
                std::fs::write(&beside, content).unwrap();
                std::fs::rename(&beside, &at).unwrap();
            }
            Change::EditStaged(name, content) => {
                std::fs::write(staging.join(name), content).unwrap();
            }
            Change::Make(content) => std::fs::write(&at, content).unwrap(),
            Change::EditStagedAndMake(name, content) => {
                std::fs::write(staging.join(name), content).unwrap();
                std::fs::write(&at, content).unwrap();
            }
            Change::Chmod(path, bits) => mode(&folder, path, *bits),
        }
    })
}

// The helper: run in a process of its own by the kill tests, never on its
// own (its job names nothing when it is).
#[test]
#[ignore = "run by the restore kill tests, in a process of their own"]
fn a_restore_killed_at_its_failpoint() {
    let Ok(path) = std::env::var(JOB) else {
        return;
    };
    let job: Job = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let world = World::reopen(&job.dir, job.ids.clone(), job.seed);
    let lab = Lab::reopen(world, job.git, job.root.parse().unwrap());
    let undo = undo_stored(&lab, job.journal.parse().unwrap());
    let staging = lab.folder.join(undo.staging());
    let _armed: Vec<CallGuard> = job.calls.iter().map(|c| arm(&lab, &staging, c)).collect();
    let within = ScanBounds {
        file_bytes: job.file_bytes.unwrap_or(bounds().file_bytes),
        ..bounds()
    };
    let outcome = match job.mode {
        Mode::Act => format!("{:?}", act_within(&lab, &undo, within)),
        Mode::Settle => format!("{:?}", settle_within(&lab, &undo, within)),
    };
    std::fs::write(job.dir.join(format!("returned-{}", job.seed)), outcome).unwrap();
}

/// What the helper's run came to, where it returned.
fn returned(lab: &Lab, seed: u64) -> String {
    std::fs::read_to_string(lab.world.dir.path().join(format!("returned-{seed}"))).unwrap()
}

// ── Scenarios ───────────────────────────────────────────────────────────────

/// A folder of two files, `a.txt` and `b.txt`, a turn that changed both, and
/// its undo opened: `a.txt` is path 0 and `b.txt` path 1.
fn two_files() -> (Lab, Undo, BTreeMap<String, String>) {
    let lab = Lab::with_git(false, |folder| {
        write(folder, "a.txt", "a before\n");
        write(folder, "b.txt", "b before\n");
    });
    let before = person(&lab.folder);
    let undo = undo_of(
        &lab,
        |folder| {
            write(folder, "a.txt", "a after the turn\n");
            write(folder, "b.txt", "b after the turn\n");
        },
        PlanNames::default(),
    );
    assert_eq!(undo.paths, ["a.txt", "b.txt"]);
    (lab, undo, before)
}

fn content(lab: &Lab, path: &str) -> String {
    std::fs::read_to_string(lab.folder.join(path)).unwrap()
}

fn settled_put_back(settled: &Settled) -> Vec<String> {
    match settled {
        Settled::PutBack { left, .. } => left.iter().map(|l| l.path.clone()).collect(),
        other => panic!("not rolled back: {other:?}"),
    }
}

/// Settle it as the next start does, and require its outcome recorded and
/// its staging directories gone.
fn next_start(lab: &Lab, undo: &Undo) -> Settled {
    let settled = settle(lab, undo);
    let journal = journal(lab, undo);
    match settled {
        Settled::Written => assert_eq!(journal.folder_outcome, Some(FolderOutcome::Written)),
        Settled::PutBack { .. } => {
            assert_eq!(journal.folder_outcome, Some(FolderOutcome::PutBack));
            assert_eq!(journal.status, RestoreJournalStatus::RollingBack);
        }
        Settled::Unsettled { .. } => return settled,
    }
    assert!(
        !lab.folder.join(undo.staging()).exists(),
        "a settled restore's staging directory is gone: {:?}",
        staged(&lab.folder, undo)
    );
    settled
}

// ── Kill points 1 to 4: before any write ───────────────────────────────────

// A host killed during the probe, or after the staging directories, or after
// the own point, leaves a restore with nothing written; the next start removes
// the probe and completes it, every path written once. Row 2 through its
// failpoint; rows 3 and 4, whose points are 's archive and none, by the act
// stopped at that step, which leaves the state a kill there leaves.
#[test]
fn a_restore_killed_before_its_first_write_is_completed() {
    let (lab, undo, before) = two_files();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.exchange_probed",
    );
    assert_eq!(staged(&lab.folder, &undo), ["probe.a"], "row 2's probe");
    assert!(journal(&lab, &undo).own_point_id.is_none());
    assert_eq!(next_start(&lab, &undo), Settled::Written);
    assert_eq!(person(&lab.folder), before);
    for own in [false, true] {
        let (lab, undo, before) = two_files();
        let locks = lab.service.lock_folder(lab.root).unwrap();
        lab.service
            .stage_restore(&locks, undo.folder(None))
            .unwrap();
        if own {
            Spans::new(&lab)
                .take_own(&undo.journal, &locks)
                .unwrap()
                .unwrap();
        }
        drop(locks);
        assert!(staged(&lab.folder, &undo).is_empty(), "staged and probed");
        assert_eq!(
            next_start(&lab, &undo),
            Settled::Written,
            "row {}",
            if own { 4 } else { 3 }
        );
        assert_eq!(person(&lab.folder), before);
        let journal = journal(&lab, &undo);
        assert!(journal.own_point_id.is_some());
    }
}

// Its rollback: a path changed while no host ran, a restore with nothing
// written is put back, nothing written, the person's change left and named.
#[test]
fn a_restore_with_nothing_written_and_a_path_changed_rolls_back() {
    let (lab, undo, _) = two_files();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.exchange_probed",
    );
    write(&lab.folder, "b.txt", "the person's\n");
    let settled = next_start(&lab, &undo);
    assert_eq!(settled_put_back(&settled), ["b.txt"]);
    assert_eq!(content(&lab, "a.txt"), "a after the turn\n");
    assert_eq!(content(&lab, "b.txt"), "the person's\n");
}

// ── Kill points 5 to 10 ─────────────────────────────────────────────────────

// Completing: a `new.<n>` at `0000`, or whole and unplaced, its path as
// expected, is removed and the path written again.
#[test]
fn an_unplaced_temporary_is_removed_and_written_again() {
    for point in ["restore.temporary_written", "restore.resolved"] {
        let (lab, undo, before) = two_files();
        killed_at(&lab, &job(&lab, &undo, 1, Mode::Act, Vec::new()), point);
        let names = staged(&lab.folder, &undo);
        assert_eq!(names, ["new.0"], "{point}");
        let bits = std::fs::metadata(lab.folder.join(undo.staging()).join("new.0"))
            .map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o7777)
            .unwrap();
        assert_eq!(
            bits == 0,
            point == "restore.temporary_written",
            "a temporary is at 0000 until it is whole and synced"
        );
        assert_eq!(next_start(&lab, &undo), Settled::Written, "{point}");
        assert_eq!(person(&lab.folder), before);
    }
}

// Rolling back: the same left, another path made foreign before the start: the
// temporary removed, nothing of its path to put back, the foreign one named.
#[test]
fn an_unplaced_temporary_is_removed_by_a_rollback() {
    for point in ["restore.temporary_written", "restore.resolved"] {
        let (lab, undo, _) = two_files();
        killed_at(&lab, &job(&lab, &undo, 1, Mode::Act, Vec::new()), point);
        write(&lab.folder, "b.txt", "the person's\n");
        assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["b.txt"]);
        assert_eq!(content(&lab, "a.txt"), "a after the turn\n");
    }
}

// A file's path moved to `old.<n>`, judged, its new entry not placed:
// completing places it and unlinks `old.<n>`; rolling back renames `old.<n>`
// back with `RENAME_NOREPLACE`.
#[test]
fn a_path_moved_away_and_not_replaced_is_completed_or_put_back() {
    let (lab, undo, before) = two_files();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.moved_away",
    );
    assert!(!lab.folder.join("a.txt").exists());
    assert_eq!(staged(&lab.folder, &undo), ["new.0", "old.0"]);
    assert_eq!(next_start(&lab, &undo), Settled::Written);
    assert_eq!(person(&lab.folder), before);

    let (lab, undo, _) = two_files();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.moved_away",
    );
    write(&lab.folder, "b.txt", "the person's\n");
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["b.txt"]);
    assert_eq!(content(&lab, "a.txt"), "a after the turn\n", "renamed back");
}

// A path moved to `old.<n>` that is not the expected entry, the host killed
// before its rename back: the next start renames it back, the path foreign, and
// the restore rolls back, the person's content at the path.
#[test]
fn a_moved_entry_that_is_not_the_expected_one_left_by_a_kill_is_put_back() {
    let (lab, undo, _) = two_files();
    let calls = vec![Call {
        point: "restore.moved_away".into(),
        path: "a.txt".into(),
        change: Change::EditStaged("old.0".into(), "the person's save\n".into()),
    }];
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, calls),
        "restore.moved_away",
    );
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["a.txt"]);
    assert_eq!(content(&lab, "a.txt"), "the person's save\n");
    assert_eq!(content(&lab, "b.txt"), "b after the turn\n");
}

// A: a path placed, its `old.<n>` not unlinked: completing unlinks it; rolling
// back moves the restore's entry to `undone.<n>`, renames `old.<n>` back and
// unlinks `undone.<n>`; and the path edited in place before the start is
// foreign, its `old.<n>` unlinked, its content the own point's, and the journal
// settles.
#[test]
fn a_path_placed_with_its_moved_entry_kept_is_completed_or_put_back() {
    let (lab, undo, before) = two_files();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.file_written",
    );
    assert_eq!(content(&lab, "a.txt"), "a before\n");
    assert_eq!(staged(&lab.folder, &undo), ["old.0"]);
    assert_eq!(next_start(&lab, &undo), Settled::Written);
    assert_eq!(person(&lab.folder), before);

    let (lab, undo, _) = two_files();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.file_written",
    );
    write(&lab.folder, "b.txt", "the person's\n");
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["b.txt"]);
    assert_eq!(
        content(&lab, "a.txt"),
        "a after the turn\n",
        "row 9's rollback"
    );

    let (lab, undo, _) = two_files();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.file_written",
    );
    write(&lab.folder, "a.txt", "edited in place\n");
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["a.txt"]);
    assert_eq!(content(&lab, "a.txt"), "edited in place\n", "row 9a: left");

    // Row 9a, edited in place to content of the plan's own size and bits:
    // judged by its digest, still foreign.
    let (lab, undo, _) = two_files();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.file_written",
    );
    write(&lab.folder, "a.txt", "a BEFORE\n");
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["a.txt"]);
    assert_eq!(content(&lab, "a.txt"), "a BEFORE\n");
}

// A: a file's removal moved it to `old.<n>`, not yet unlinked: completing
// unlinks it, rolling back renames it back; and the path made again before the
// start is foreign, `old.<n>` unlinked; and a removal written has unlinked its
// `old.<n>` already.
#[test]
fn a_removal_moved_away_is_completed_or_put_back() {
    let make = || {
        let lab = Lab::with_git(false, |folder| write(folder, "keep.txt", "kept\n"));
        let before = person(&lab.folder);
        let undo = undo_of(
            &lab,
            |folder| {
                write(folder, "made.txt", "made by the turn\n");
                write(folder, "keep.txt", "changed by the turn\n");
            },
            PlanNames::default(),
        );
        assert_eq!(undo.paths, ["keep.txt", "made.txt"]);
        (lab, undo, before)
    };
    let (lab, undo, before) = make();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.moved_away",
    );
    assert!(!lab.folder.join("made.txt").exists());
    assert_eq!(staged(&lab.folder, &undo), ["old.1"]);
    assert_eq!(next_start(&lab, &undo), Settled::Written);
    assert_eq!(person(&lab.folder), before);
    assert!(
        !lab.folder.join(undo.staging()).exists(),
        "its moved entry let go, nothing staged"
    );

    // Killed once the removal is written: its moved entry, which the own
    // point stores, is let go at once, never kept to the end.
    let (lab, undo, before) = make();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.file_written#1",
    );
    assert!(!lab.folder.join("made.txt").exists());
    assert_eq!(staged(&lab.folder, &undo), Vec::<String>::new());
    assert_eq!(next_start(&lab, &undo), Settled::Written);
    assert_eq!(person(&lab.folder), before);

    let (lab, undo, _) = make();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.moved_away",
    );
    write(&lab.folder, "keep.txt", "the person's\n");
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["keep.txt"]);
    assert_eq!(
        content(&lab, "made.txt"),
        "made by the turn\n",
        "renamed back"
    );

    let (lab, undo, _) = make();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.moved_away",
    );
    write(&lab.folder, "made.txt", "made again by the person\n");
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["made.txt"]);
    assert_eq!(content(&lab, "made.txt"), "made again by the person\n");
}

// ── Kill points 11 to 12: directories, kinds and modes ─────────────────────

/// A turn that made a directory `d/` holding `d/f.txt`, and changed `z.txt`:
/// its undo removes `d/f.txt` and then `d/` in place, then writes `z.txt`.
fn a_made_directory() -> (Lab, Undo, BTreeMap<String, String>) {
    let lab = Lab::with_git(false, |folder| write(folder, "z.txt", "z before\n"));
    let before = person(&lab.folder);
    let undo = undo_of(
        &lab,
        |folder| {
            write(folder, "d/f.txt", "made by the turn\n");
            write(folder, "z.txt", "z after the turn\n");
        },
        PlanNames::default(),
    );
    assert_eq!(undo.paths, ["d", "d/f.txt", "z.txt"]);
    (lab, undo, before)
}

// And `a_directory_holding_only_what_the_plan_removes_is_never_foreign`: a turn's `d/` and
// `d/f.txt` undone, killed after `d/f.txt`'s removal and before `d/`'s, completing, `d/` taken
// as not yet written; and killed after `d/` is removed in place, the next path not yet
// written, completing; or, another path foreign, `d/` made again from the own point, its mode
// last.
#[test]
fn a_directory_holding_only_what_the_plan_removes_is_never_foreign() {
    for hit in ["restore.file_written#1", "restore.file_written#2"] {
        let (lab, undo, before) = a_made_directory();
        killed_at(&lab, &job(&lab, &undo, 1, Mode::Act, Vec::new()), hit);
        assert!(!lab.folder.join("d/f.txt").exists());
        assert_eq!(lab.folder.join("d").exists(), hit.ends_with("#1"), "{hit}");
        assert_eq!(next_start(&lab, &undo), Settled::Written, "{hit}");
        assert_eq!(person(&lab.folder), before);
    }
    let (lab, undo, _) = a_made_directory();
    let made = person(&lab.folder);
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.file_written#2",
    );
    write(&lab.folder, "z.txt", "the person's\n");
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["z.txt"]);
    let mut expected = made;
    expected.insert("z.txt".into(), "file 644 the person's\n".into());
    assert_eq!(person(&lab.folder), expected.clone(), "row 11's rollback");

    // The same rollback, made by the act and killed once it has made `d/`
    // again at `0700` and put `d/f.txt` back in it: the next start takes the
    // directory it made for its own and gives it its mode.
    let (lab, undo, _) = a_made_directory();
    let calls = vec![Call {
        point: "restore.resolved".into(),
        path: "z.txt".into(),
        change: Change::Edit("the person's\n".into()),
    }];
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, calls),
        "restore.rollback_written#1",
    );
    assert_eq!(
        person(&lab.folder)["d"],
        "dir 700",
        "made again, its mode last"
    );
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["z.txt"]);
    assert_eq!(person(&lab.folder), expected);
}

/// A turn that turned the file `k` into a directory holding `k/x`, the
/// directory `j/` holding `j/y` into a file `j`, and changed `z.txt`: its
/// undo removes `k/x` and `k/` and writes `k` back as a file, removes `j`
/// and makes `j/` again with `j/y`, and writes `z.txt`.
fn kinds_changed() -> (Lab, Undo, BTreeMap<String, String>) {
    let lab = Lab::with_git(false, |folder| {
        write(folder, "k", "a file the turn made a directory\n");
        write(folder, "j/y", "in a directory the turn made a file\n");
        write(folder, "z.txt", "z before\n");
    });
    let before = person(&lab.folder);
    let undo = undo_of(
        &lab,
        |folder| {
            std::fs::remove_file(folder.join("k")).unwrap();
            write(folder, "k/x", "inside\n");
            std::fs::remove_dir_all(folder.join("j")).unwrap();
            write(folder, "j", "now a file\n");
            write(folder, "z.txt", "z after the turn\n");
        },
        PlanNames::default(),
    );
    assert_eq!(undo.paths, ["j", "j/y", "k", "k/x", "z.txt"]);
    (lab, undo, before)
}

// A and 11b: a kill right after a kind change's removal, and while its new
// entry's `new.<n>` is written, a directory with its subtree becoming a file
// and a file becoming a directory, each completed; and each rolled back,
// another path foreign, the absent path taken as the restore's own and put back
// from the own point, a directory with its subtree.
#[test]
fn a_kind_change_between_its_removal_and_its_new_entry_converges() {
    // The writes' order: `k/x` removed and `k/` removed in place
    // (`file_written` hits 1 and 2), `j` moved away and removed (hit 3),
    // `j/` made, `j/y` written (the first `new`, hit 4), `k` written (the
    // second `new`, hit 5), `z.txt` (the third).
    for (point, row) in [
        (
            "restore.file_written#2",
            "11a, a directory removed for a file",
        ),
        (
            "restore.file_written#3",
            "11a, a file removed for a directory",
        ),
        (
            "restore.temporary_written#2",
            "11b, the file's new entry at 0000",
        ),
        (
            "restore.temporary_written#1",
            "11b, under the directory made again",
        ),
    ] {
        let (lab, undo, before) = kinds_changed();
        killed_at(&lab, &job(&lab, &undo, 1, Mode::Act, Vec::new()), point);
        if point == "restore.temporary_written#1" {
            assert_eq!(
                person(&lab.folder)["j"],
                "dir 700",
                "made at its owner's bits until its mode is given last"
            );
        }
        assert_eq!(next_start(&lab, &undo), Settled::Written, "row {row}");
        assert_eq!(person(&lab.folder), before, "row {row}");

        let (lab, undo, _) = kinds_changed();
        let turned = person(&lab.folder);
        killed_at(&lab, &job(&lab, &undo, 2, Mode::Act, Vec::new()), point);
        write(&lab.folder, "z.txt", "the person's\n");
        assert_eq!(
            settled_put_back(&next_start(&lab, &undo)),
            ["z.txt"],
            "row {row}"
        );
        let mut expected = turned;
        expected.insert("z.txt".into(), "file 644 the person's\n".into());
        assert_eq!(person(&lab.folder), expected, "row {row}'s rollback");
    }
}

/// Two directories `x/` and `y/` at `0500` the turn opened to `0555` and
/// wrote in, and `z.txt`: the undo gives each its owner's bits to write in,
/// writes `x/f` and `y/g` back and sets each `0500` last.
fn closed_directories() -> (Lab, Undo, BTreeMap<String, String>) {
    let lab = Lab::with_git(false, |folder| {
        write(folder, "x/f", "f before\n");
        write(folder, "y/g", "g before\n");
        write(folder, "z.txt", "z before\n");
    });
    mode(&lab.folder, "x", 0o500);
    mode(&lab.folder, "y", 0o500);
    let before = person(&lab.folder);
    let undo = undo_of(
        &lab,
        |folder| {
            mode(folder, "x", 0o755);
            mode(folder, "y", 0o755);
            write(folder, "x/f", "f after\n");
            write(folder, "y/g", "g after\n");
            write(folder, "z.txt", "z after\n");
            mode(folder, "x", 0o555);
            mode(folder, "y", 0o555);
        },
        PlanNames::default(),
    );
    assert_eq!(undo.paths, ["x", "x/f", "y", "y/g", "z.txt"]);
    (lab, undo, before)
}

// A kill while the modes are set, last, one directory given its mode and the
// other still at its owner's bits: the next start sets every mode, deepest
// first; and a rollback's modes given back, killed between two: the next start
// gives every one back.
#[test]
fn directories_left_with_their_owners_bits_are_given_their_modes() {
    // `file_written`: `x/f` (1), `y/g` (2), `z.txt` (3), `y`'s mode (4),
    // `x`'s (5).
    let (lab, undo, before) = closed_directories();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.file_written#4",
    );
    assert_eq!(person(&lab.folder)["y"], "dir 500");
    assert_eq!(person(&lab.folder)["x"], "dir 755", "x at its owner's bits");
    assert_eq!(next_start(&lab, &undo), Settled::Written);
    assert_eq!(person(&lab.folder), before);

    // Row 19: the act stopped by `z.txt` changed at its move, its rollback
    // killed after giving `y` its mode back and before `x`'s.
    let (lab, undo, _) = closed_directories();
    let turned = person(&lab.folder);
    let calls = vec![Call {
        point: "restore.resolved".into(),
        path: "z.txt".into(),
        change: Change::Edit("the person's\n".into()),
    }];
    // `rollback_written`: `x/f` (1), `y/g` (2), `y`'s mode (3), `x`'s (4).
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, calls),
        "restore.rollback_written#3",
    );
    assert_eq!(person(&lab.folder)["y"], "dir 555");
    assert_eq!(person(&lab.folder)["x"], "dir 755");
    assert_eq!(
        journal(&lab, &undo).status,
        RestoreJournalStatus::RollingBack
    );
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["z.txt"]);
    let mut expected = turned;
    expected.insert("z.txt".into(), "file 644 the person's\n".into());
    assert_eq!(person(&lab.folder), expected);
}

// ── Kill points 13 and 14: after the own point's close ─────────────────────

/// The act made in this process to its writes' end, its own point closed,
/// nothing recorded of its outcome: what a host killed at the eighth unit's
/// `restore.forking`, after the own point's close and before the completion
/// commit, leaves.
fn written_and_closed(lab: &Lab, undo: &Undo) {
    let locks = lab.service.lock_folder(lab.root).unwrap();
    lab.service
        .stage_restore(&locks, undo.folder(None))
        .unwrap();
    let mut spans = Spans::new(lab);
    let own = spans.take_own(&undo.journal, &locks).unwrap().unwrap();
    assert_eq!(
        lab.service
            .complete_restore(&locks, undo.folder(Some(&own)))
            .unwrap(),
        oath_execution::isolation::restore::engine::Completion::Written
    );
    assert!(
        lab.service
            .remove_restore_staging(&locks, &undo.journal)
            .unwrap()
    );
    let stored = journal(lab, undo);
    spans
        .close(
            &stored,
            stored.own_point_id.unwrap(),
            &undo.folder(None).written(),
            &locks,
        )
        .unwrap();
}

// And rows 21's convergence: every path written and the own point closed, the
// next start records `WRITTEN`, and a start after that reads the outcome and
// judges nothing; with a restored file the person changed before the start, it
// rolls back `ROLLING_BACK` first under a second restore point of the restore,
// opened before its first write and closed after; and a kill during that
// rollback converges on that one restore point.
#[test]
fn a_rollback_after_the_own_points_close_is_recorded_in_a_point_of_its_own() {
    let (lab, undo, before) = two_files();
    written_and_closed(&lab, &undo);
    assert_eq!(next_start(&lab, &undo), Settled::Written, "row 13");
    write(&lab.folder, "a.txt", "changed after the outcome\n");
    assert_eq!(settle(&lab, &undo), Settled::Written, "row 14: passed by");
    let mut expected = before;
    expected.insert(
        "a.txt".into(),
        "file 644 changed after the outcome\n".into(),
    );
    assert_eq!(person(&lab.folder), expected);

    let (lab, undo, _) = two_files();
    let turned_b = content(&lab, "b.txt");
    written_and_closed(&lab, &undo);
    write(&lab.folder, "a.txt", "the person's\n");
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["a.txt"]);
    assert_eq!(
        content(&lab, "b.txt"),
        turned_b,
        "put back as the turn left it"
    );
    let stored = journal(&lab, &undo);
    let around = stored.rollback_point_id.expect("a second restore point");
    let point = rows::point(&lab.world.db.reader().unwrap(), around)
        .unwrap()
        .unwrap();
    assert_eq!(point.restore_id, Some(undo.journal.id));
    assert_eq!(
        point.status,
        oath_core::restore::RestorePointStatus::Closed,
        "closed once the rollback is done"
    );

    // Row 21: the same, the start's rollback killed after its first write:
    // the next reuses that restore point and closes it.
    let (lab, undo, _) = two_files();
    written_and_closed(&lab, &undo);
    write(&lab.folder, "a.txt", "the person's\n");
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Settle, Vec::new()),
        "restore.rollback_written#1",
    );
    let first = journal(&lab, &undo).rollback_point_id.expect("taken first");
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["a.txt"]);
    let stored = journal(&lab, &undo);
    assert_eq!(
        stored.rollback_point_id,
        Some(first),
        "reused, never a third"
    );
    let points =
        rows::points_for_session(&lab.world.db.reader().unwrap(), lab.world.session_id).unwrap();
    let of_restore: Vec<_> = points
        .iter()
        .filter(|p| p.restore_id == Some(undo.journal.id))
        .collect();
    assert_eq!(of_restore.len(), 2, "the own point and the one around");
    assert!(
        of_restore
            .iter()
            .all(|p| p.status == oath_core::restore::RestorePointStatus::Closed)
    );
}

// ── Kill points 15 to 19: a rollback ───────────────────────────────────────

/// A folder of `a.txt` and `b.txt`, a turn that changed both and made
/// `c.txt`: its undo removes `c.txt` (path 2) and writes `a.txt` (path 0)
/// and `b.txt` (path 1) back; a `call` at `b.txt`'s move away that edits it
/// stops the act there, which rolls back: `c.txt` put back, a path the
/// restore removed, and `a.txt`, one it overwrote.
fn a_stopped_act() -> (Lab, Undo, BTreeMap<String, String>, Vec<Call>) {
    let lab = Lab::with_git(false, |folder| {
        write(folder, "a.txt", "a before\n");
        write(folder, "b.txt", "b before\n");
    });
    let undo = undo_of(
        &lab,
        |folder| {
            write(folder, "a.txt", "a after the turn\n");
            write(folder, "b.txt", "b after the turn\n");
            write(folder, "c.txt", "made by the turn\n");
        },
        PlanNames::default(),
    );
    assert_eq!(undo.paths, ["a.txt", "b.txt", "c.txt"]);
    let mut turned = person(&lab.folder);
    turned.insert("b.txt".into(), "file 644 the person's\n".into());
    let calls = vec![Call {
        point: "restore.resolved".into(),
        path: "b.txt".into(),
        change: Change::Edit("the person's\n".into()),
    }];
    (lab, undo, turned, calls)
}

// `ROLLING_BACK` committed and no rollback write made: the next start continues
// the rollback, never completes it.
#[test]
fn a_rollback_recorded_is_only_ever_continued() {
    let (lab, undo, turned, calls) = a_stopped_act();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, calls),
        "restore.rolling_back",
    );
    let stored = journal(&lab, &undo);
    assert_eq!(stored.status, RestoreJournalStatus::RollingBack);
    assert!(stored.rollback_reason.unwrap().contains("b.txt"));
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["b.txt"]);
    assert_eq!(person(&lab.folder), turned);
    let stored = journal(&lab, &undo);
    assert_eq!(
        stored.rollback_point_id, None,
        "its own point still open, no second is taken"
    );
    let own = rows::point(
        &lab.world.db.reader().unwrap(),
        stored.own_point_id.unwrap(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        own.status,
        oath_core::restore::RestorePointStatus::Closed,
        "closed once the rollback is done"
    );
    // Row 14 for a rollback: the outcome read as recorded.
    assert!(matches!(settle(&lab, &undo), Settled::PutBack { .. }));
}

// And `a_rollback_killed_mid_write_is_continued`: a kill while a rollback's
// `back.<n>` is half written, for an overwritten path and for a removed one,
// the next start continuing the rollback, counting each path put back already
// as put back and naming no path the rollback put back itself.
#[test]
fn a_rollback_killed_mid_write_is_continued() {
    // `temporary_written`: `a`'s `new` (1), `b`'s `new` (2), then the
    // rollback's `back` of `a` (3) and of `c` (4).
    for hit in ["restore.temporary_written#3", "restore.temporary_written#4"] {
        let (lab, undo, turned, calls) = a_stopped_act();
        killed_at(&lab, &job(&lab, &undo, 1, Mode::Act, calls), hit);
        let names = staged(&lab.folder, &undo);
        assert!(
            names.contains(&"back.0".to_owned()) || names.contains(&"back.2".to_owned()),
            "{hit}: {names:?}"
        );
        assert_eq!(
            settled_put_back(&next_start(&lab, &undo)),
            ["b.txt"],
            "{hit}: nothing the rollback put back is named"
        );
        assert_eq!(person(&lab.folder), turned, "{hit}");
    }
}

// A and 18: the restore's entry moved to `undone.<n>`, `back.<n>` not placed:
// the next start places the own point's entry again and unlinks `undone.<n>`;
// someone having made the path before the start, `undone.<n>` is unlinked, the
// path left and named, and the journal settles; `back.<n>` placed and
// `undone.<n>` not unlinked, the path counts as put back.
#[test]
fn a_rollbacks_moved_entry_is_finished_or_let_go() {
    let (lab, undo, turned, calls) = a_stopped_act();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, calls.clone()),
        "restore.rollback_moved_away",
    );
    assert!(!lab.folder.join("a.txt").exists());
    assert!(staged(&lab.folder, &undo).contains(&"undone.0".to_owned()));
    assert_eq!(
        settled_put_back(&next_start(&lab, &undo)),
        ["b.txt"],
        "row 17"
    );
    assert_eq!(person(&lab.folder), turned);

    let (lab, undo, _, calls) = a_stopped_act();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, calls.clone()),
        "restore.rollback_moved_away",
    );
    write(&lab.folder, "a.txt", "made again by the person\n");
    assert_eq!(
        settled_put_back(&next_start(&lab, &undo)),
        ["a.txt", "b.txt"],
        "row 17a"
    );
    assert_eq!(content(&lab, "a.txt"), "made again by the person\n");

    let (lab, undo, turned, calls) = a_stopped_act();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, calls),
        "restore.rollback_written#1",
    );
    assert!(staged(&lab.folder, &undo).contains(&"undone.0".to_owned()));
    assert_eq!(
        settled_put_back(&next_start(&lab, &undo)),
        ["b.txt"],
        "row 18"
    );
    assert_eq!(person(&lab.folder), turned);
}

// A start's own writes killed, as the act's would be, leave what the act's
// leave, and the next start goes on from there.
#[test]
fn a_starts_own_writes_killed_are_settled_by_the_next() {
    for point in [
        "restore.temporary_written",
        "restore.moved_away",
        "restore.file_written",
    ] {
        let (lab, undo, before) = two_files();
        killed_at(&lab, &job(&lab, &undo, 1, Mode::Settle, Vec::new()), point);
        assert_eq!(next_start(&lab, &undo), Settled::Written, "{point}");
        assert_eq!(person(&lab.folder), before, "{point}");
    }
}

// ── Rows 22 and 23: what waits for the person ───────────────────────────────

// And `a_refused_rename_back_holds_the_restore_unsettled`: with no kill, the act's
// rename back refused, someone having made the path in that moment: the rest rolled
// back, the journal `ROLLING_BACK` and never `ROLLED_BACK`, the entry in its `old.<n>`,
// the staging directory kept and both named; a start then does nothing more until the
// person moves one, and the next settles it.
#[test]
fn a_refused_rename_back_holds_the_restore_unsettled() {
    let (lab, undo, _) = two_files();
    let staging = lab.folder.join(undo.staging());
    let call = Call {
        point: "restore.moved_away".into(),
        path: "b.txt".into(),
        change: Change::EditStagedAndMake("old.1".into(), "the person's save\n".into()),
    };
    let acted = {
        let _armed = arm(&lab, &staging, &call);
        act(&lab, &undo)
    };
    let Acted::RolledBack(_, rollback) = acted else {
        panic!("{acted:?}");
    };
    assert!(!rollback.settled());
    let held = &rollback.held[0];
    assert_eq!(held.path.as_deref(), Some("b.txt"));
    assert!(held.temporary.ends_with("/old.1"), "{held:?}");
    assert_eq!(
        content(&lab, "a.txt"),
        "a after the turn\n",
        "the rest rolled back"
    );
    assert_eq!(
        journal(&lab, &undo).status,
        RestoreJournalStatus::RollingBack
    );
    assert!(
        staging.join("old.1").exists(),
        "kept in its staging directory"
    );

    // Row 23: a start does nothing more while it waits.
    let Settled::Unsettled { held, .. } = settle(&lab, &undo) else {
        panic!("settled while an entry waits");
    };
    assert_eq!(held[0].path.as_deref(), Some("b.txt"));
    assert!(staging.join("old.1").exists());
    // The person moves it, and the next start settles the journal.
    std::fs::rename(staging.join("old.1"), lab.folder.join("b.saved")).unwrap();
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["b.txt"]);
    assert_eq!(content(&lab, "b.saved"), "the person's save\n");
}

// A temporary that is someone's whose path holds something, nothing foreign:
// neither completed nor rolled back, the folder as it was.
#[test]
fn someones_temporary_beside_an_unwritten_path_waits_for_the_person() {
    let (lab, undo, _) = two_files();
    let locks = lab.service.lock_folder(lab.root).unwrap();
    lab.service
        .stage_restore(&locks, undo.folder(None))
        .unwrap();
    drop(locks);
    write(
        &lab.folder.join(undo.staging()),
        "new.0",
        "a process's own file, under a restore's name\n",
    );
    let turned = person(&lab.folder);
    let Settled::Unsettled { held, .. } = settle(&lab, &undo) else {
        panic!("settled past someone's temporary");
    };
    assert_eq!(held[0].path.as_deref(), Some("a.txt"));
    assert_eq!(person(&lab.folder), turned, "nothing written");
    assert_eq!(journal(&lab, &undo).status, RestoreJournalStatus::Open);
    // Each kind of name, holding what is no temporary of the restore's: a
    // `new.<n>` of the plan's size and bits with other content; a `back.<n>`;
    // and, in a journal not rolling back, an `undone.<n>` holding exactly
    // what the restore would write.
    for (name, holds) in [
        ("new.0", "a before\n".replace('a', "z")),
        ("back.0", "a before\n".to_owned()),
        ("undone.0", "a before\n".to_owned()),
        ("new.9", "a before\n".to_owned()),
    ] {
        let (lab, undo, _) = two_files();
        let locks = lab.service.lock_folder(lab.root).unwrap();
        lab.service
            .stage_restore(&locks, undo.folder(None))
            .unwrap();
        drop(locks);
        let staging = lab.folder.join(undo.staging());
        write(&staging, name, &holds);
        if name == "back.0" {
            mode(&staging, name, 0o600);
        }
        let Settled::Unsettled { held, .. } = settle(&lab, &undo) else {
            panic!("{name} taken for the restore's own");
        };
        let path = (name != "new.9").then_some("a.txt");
        assert_eq!(held[0].path.as_deref(), path, "{name}");
        assert_eq!(std::fs::read_to_string(staging.join(name)).unwrap(), holds);
    }
    // A directory under the probe's name is no probe.
    let (lab, undo, _) = two_files();
    let locks = lab.service.lock_folder(lab.root).unwrap();
    lab.service
        .stage_restore(&locks, undo.folder(None))
        .unwrap();
    drop(locks);
    let staging = lab.folder.join(undo.staging());
    std::fs::create_dir(staging.join("probe.a")).unwrap();
    let Settled::Unsettled { held, .. } = settle(&lab, &undo) else {
        panic!("a directory taken for the probe");
    };
    assert_eq!(held[0].path, None);
    assert!(staging.join("probe.a").is_dir());
}

// ── Kill points 25 to 27: a path the own point did not keep ────────────────

/// The bound a file's content is kept within, small, so a file the turn grew
/// past it is one no restore point keeps.
fn small() -> ScanBounds {
    ScanBounds {
        file_bytes: 100,
        ..bounds()
    }
}

/// A turn that grew `big.bin` past what a restore point keeps and changed
/// `z.txt`: its undo, `big.bin` named to be overwritten though its present
/// content cannot be kept (`NOT_REDOABLE` named), writes both back,
/// `big.bin`'s moved entry kept until the journal settles.
fn not_kept() -> (Lab, Undo, BTreeMap<String, String>) {
    let lab = Lab::with_git(false, |folder| {
        write(folder, "big.bin", "small\n");
        write(folder, "z.txt", "z before\n");
    });
    let before = person(&lab.folder);
    let span = span(&lab, |folder| {
        write(folder, "big.bin", &"grown past the bound\n".repeat(10));
        write(folder, "z.txt", "z after\n");
    });
    let named = PlanNames {
        overwrite: ["big.bin".to_owned()].into(),
        ..PlanNames::default()
    };
    let unnamed = plan_within(&lab, &span, PlanNames::default(), small());
    let refused = unnamed
        .entries
        .iter()
        .find(|e| e.path == "big.bin")
        .unwrap();
    assert_eq!(refused.disposition, RestoreDisposition::NotRedoable);
    let plan = plan_within(&lab, &span, named, small());
    let entry = plan.entries.iter().find(|e| e.path == "big.bin").unwrap();
    assert_eq!(entry.disposition, RestoreDisposition::Restore);
    assert!(entry.not_kept.is_some(), "{entry:?}");
    let undo = open(&lab, &span, plan);
    assert_eq!(undo.paths, ["big.bin", "z.txt"]);
    (lab, undo, before)
}

fn small_job(lab: &Lab, undo: &Undo, seed: u64, mode: Mode, calls: Vec<Call>) -> Job {
    Job {
        file_bytes: Some(small().file_bytes),
        ..job(lab, undo, seed, mode, calls)
    }
}

// And `a_path_the_own_point_could_not_keep_is_put_back_from_its_moved_entry`:
// such a path, overwritten and then rolled back by a later path found changed,
// is put back from its kept `old.<n>` byte for byte, no `back.<n>` made;
// completed, its `old.<n>` unlinked only once every path is written and every
// mode set; killed with it kept, completed or rolled back from it; killed in
// the rollback with the restore's entry in `undone.<n>`, put back; and, the
// path made foreign before a start, its `old.<n>` never unlinked, left with the
// journal unsettled and both named.
#[test]
fn a_path_the_own_point_could_not_keep_is_put_back_from_its_moved_entry() {
    let grown = "grown past the bound\n".repeat(10);
    // Completed, its moved entry unlinked last.
    let (lab, undo, before) = not_kept();
    assert_eq!(act_within(&lab, &undo, small()), Acted::Written);
    assert_eq!(person(&lab.folder), before);

    // Rolled back by `z.txt` changed at its move: from its `old.<n>`.
    let (lab, undo, _) = not_kept();
    let call = Call {
        point: "restore.resolved".into(),
        path: "z.txt".into(),
        change: Change::Edit("the person's\n".into()),
    };
    let acted = {
        let _armed = arm(&lab, &lab.folder.join(undo.staging()), &call);
        act_within(&lab, &undo, small())
    };
    let Acted::RolledBack(_, rollback) = acted else {
        panic!("{acted:?}");
    };
    assert!(rollback.settled(), "{rollback:?}");
    assert_eq!(content(&lab, "big.bin"), grown, "byte for byte");

    // Row 25: killed placed, its `old.<n>` kept past its placing.
    let (lab, undo, before) = not_kept();
    killed_at(
        &lab,
        &small_job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.file_written#1",
    );
    assert_eq!(staged(&lab.folder, &undo), ["old.0"]);
    assert_eq!(settle_within(&lab, &undo, small()), Settled::Written);
    assert_eq!(person(&lab.folder), before);

    let (lab, undo, _) = not_kept();
    killed_at(
        &lab,
        &small_job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.file_written#1",
    );
    write(&lab.folder, "z.txt", "the person's\n");
    assert_eq!(
        settled_put_back(&settle_within(&lab, &undo, small())),
        ["z.txt"]
    );
    assert_eq!(content(&lab, "big.bin"), grown, "row 25's rollback");

    // Row 26: killed in the rollback, the restore's entry in `undone.<n>`.
    let (lab, undo, _) = not_kept();
    let calls = vec![call];
    killed_at(
        &lab,
        &small_job(&lab, &undo, 1, Mode::Act, calls),
        "restore.rollback_moved_away",
    );
    assert!(!lab.folder.join("big.bin").exists());
    assert_eq!(staged(&lab.folder, &undo), ["old.0", "undone.0"]);
    assert_eq!(
        settled_put_back(&settle_within(&lab, &undo, small())),
        ["z.txt"]
    );
    assert_eq!(content(&lab, "big.bin"), grown, "row 26");

    // Row 27: the path made foreign before the start: its `old.<n>` is the
    // only copy of what stood there, never unlinked.
    let (lab, undo, _) = not_kept();
    killed_at(
        &lab,
        &small_job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.file_written#1",
    );
    write(&lab.folder, "big.bin", "the person's\n");
    let Settled::Unsettled { held, .. } = settle_within(&lab, &undo, small()) else {
        panic!("settled over the only copy");
    };
    assert_eq!(held[0].path.as_deref(), Some("big.bin"));
    assert!(held[0].temporary.ends_with("/old.0"));
    let old = lab.folder.join(undo.staging()).join("old.0");
    assert_eq!(std::fs::read_to_string(&old).unwrap(), grown);
    assert_eq!(
        journal(&lab, &undo).status,
        RestoreJournalStatus::RollingBack
    );
    assert_eq!(content(&lab, "big.bin"), "the person's\n");
}

// ── Swaps ───────────────────────────────────────────────────────────────────

/// Every entry under `dir`, by path, with what it holds: what a test reads
/// before and after to show nothing outside the folder was written, made
/// or removed.
fn outside(dir: &Path) -> BTreeMap<String, String> {
    use std::os::unix::fs::MetadataExt as _;
    crate::common::restore_act::tree(dir)
        .into_iter()
        .map(|(path, shown)| {
            let meta = std::fs::symlink_metadata(dir.join(&path)).unwrap();
            (
                path,
                format!("{shown} ctime {}.{}", meta.ctime(), meta.ctime_nsec()),
            )
        })
        .collect()
}

// And `a_restore_never_writes_outside_the_folder_however_a_path_is_swapped`:
// through `restore.resolved` with `call`, an ancestor directory swapped for a
// link to a directory outside the folder, and the leaf for a link to a file
// outside, before the move away: nothing outside is written, made or removed,
// and the restore rolls back.
#[test]
fn a_restore_never_writes_outside_the_folder_however_a_path_is_swapped() {
    for leaf in [false, true] {
        let lab = Lab::with_git(false, |folder| {
            write(folder, "a.txt", "a before\n");
            write(folder, "src/lib.rs", "fn one() {}\n");
        });
        let undo = undo_of(
            &lab,
            |folder| {
                write(folder, "a.txt", "a after\n");
                write(folder, "src/lib.rs", "fn two() {}\n");
            },
            PlanNames::default(),
        );
        std::fs::write(lab.outside.join("tree/lib.rs"), "outside's own\n").unwrap();
        let seen_outside = outside(&lab.outside);
        let (path, folder, out) = (
            if leaf { "a.txt" } else { "src/lib.rs" },
            lab.folder.clone(),
            lab.outside.clone(),
        );
        let subject = format!("restore {}", folder.join(path).display());
        let _armed = call_at("restore.resolved", move |reached| {
            if reached != subject {
                return;
            }
            if leaf {
                std::fs::remove_file(folder.join("a.txt")).unwrap();
                std::os::unix::fs::symlink(out.join("secret.txt"), folder.join("a.txt")).unwrap();
            } else {
                std::fs::rename(folder.join("src"), folder.join("src.moved")).unwrap();
                std::os::unix::fs::symlink(out.join("tree"), folder.join("src")).unwrap();
            }
        });
        let acted = act(&lab, &undo);
        assert!(matches!(acted, Acted::RolledBack(..)), "{acted:?}");
        assert_eq!(
            outside(&lab.outside),
            seen_outside,
            "nothing outside touched"
        );
        assert_eq!(
            std::fs::read_to_string(lab.outside.join("secret.txt")).unwrap(),
            crate::common::restore_lab::SECRET
        );
        let swapped = if leaf { "a.txt" } else { "src" };
        assert!(
            std::fs::symlink_metadata(lab.folder.join(swapped))
                .unwrap()
                .file_type()
                .is_symlink(),
            "the swap is left as it was made, never followed"
        );
        if leaf {
            assert_eq!(content(&lab, "src/lib.rs"), "fn two() {}\n", "put back");
        } else {
            assert_eq!(content(&lab, "a.txt"), "a after\n", "put back");
        }
    }
}

// `a_swap_before_the_move_is_caught_and_undone` and
// `a_moved_entry_that_is_not_the_expected_one_is_put_back`: a leaf replaced, or
// saved over in place, just before its move away is caught by the judgment of
// what was moved, which a rename's moving of the change time never trips, and
// renamed back, the restore rolled back with the person's content at the path.
#[test]
fn a_swap_before_the_move_is_caught_and_undone() {
    for change in [
        Change::Replace("a save, another file\n".into()),
        Change::Edit("a save in place\n".into()),
    ] {
        let (lab, undo, _) = two_files();
        let saved = match &change {
            Change::Replace(c) | Change::Edit(c) => c.clone(),
            _ => unreachable!(),
        };
        let call = Call {
            point: "restore.resolved".into(),
            path: "b.txt".into(),
            change,
        };
        let acted = {
            let _armed = arm(&lab, &lab.folder.join(undo.staging()), &call);
            act(&lab, &undo)
        };
        let Acted::RolledBack(reason, rollback) = acted else {
            panic!("{acted:?}");
        };
        assert!(reason.contains("b.txt"), "{reason}");
        assert!(rollback.settled());
        assert_eq!(content(&lab, "b.txt"), saved);
        assert_eq!(content(&lab, "a.txt"), "a after the turn\n", "put back");
        assert!(!lab.folder.join(undo.staging()).exists());
    }
}

// The same as a race, a background thread looping `renameat2(RENAME_EXCHANGE)`
// on two of the folder's files, one of them a path the restore writes, while
// restores run: each settles, completed or rolled back, nothing outside the
// folder is touched, no content is lost and nothing is left in a staging
// directory but what the restore names held.
#[test]
fn a_restore_raced_by_exchanges_loses_nothing_and_reaches_nothing_outside() {
    for round in 0..8 {
        let lab = Lab::with_git(false, |folder| {
            write(folder, "a.txt", "a before\n");
            write(folder, "b.txt", "b before\n");
            write(folder, "other.txt", "other\n");
        });
        let undo = undo_of(
            &lab,
            |folder| {
                write(folder, "a.txt", "a after\n");
                write(folder, "b.txt", "b after\n");
            },
            PlanNames::default(),
        );
        let seen_outside = outside(&lab.outside);
        let stop = Arc::new(AtomicBool::new(false));
        let racer = {
            let (stop, folder) = (Arc::clone(&stop), lab.folder.clone());
            std::thread::spawn(move || {
                let dir = rustix::fs::open(
                    &folder,
                    rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
                    rustix::fs::Mode::empty(),
                )
                .unwrap();
                let mut swaps = 0u64;
                while !stop.load(Ordering::SeqCst) {
                    if rustix::fs::renameat_with(
                        &dir,
                        "a.txt",
                        &dir,
                        "other.txt",
                        rustix::fs::RenameFlags::EXCHANGE,
                    )
                    .is_ok()
                    {
                        swaps += 1;
                    }
                }
                swaps
            })
        };
        let acted = act(&lab, &undo);
        stop.store(true, Ordering::SeqCst);
        let swaps = racer.join().unwrap();
        assert_eq!(outside(&lab.outside), seen_outside, "round {round}");
        let mut contents: Vec<String> = ["a.txt", "b.txt", "other.txt"]
            .iter()
            .filter_map(|p| std::fs::read_to_string(lab.folder.join(p)).ok())
            .collect();
        contents.sort();
        // Each of the three files holds one known content, none torn and
        // none lost: `other` among them, and `a`'s before or after.
        assert!(
            contents.contains(&"other\n".to_owned()),
            "round {round}: {contents:?}"
        );
        for content in &contents {
            assert!(
                [
                    "a before\n",
                    "a after\n",
                    "b before\n",
                    "b after\n",
                    "other\n"
                ]
                .contains(&content.as_str()),
                "round {round}: {content:?}"
            );
        }
        match acted {
            Acted::Written => assert_eq!(content(&lab, "b.txt"), "b before\n"),
            Acted::RolledBack(_, rollback) => {
                if rollback.settled() {
                    assert!(!lab.folder.join(undo.staging()).exists(), "round {round}");
                } else {
                    for held in &rollback.held {
                        assert!(lab.folder.join(&held.temporary).exists(), "{held:?}");
                    }
                }
            }
            Acted::Unsettled(why) => panic!("round {round}: {why}"),
        }
        let _ = swaps;
    }
}

// ── The probe, a full disk, and what a temporary is ────────────────────────

// And `a_folder_that_cannot_rename_without_replacing_is_never_restored`: a filesystem refusing
// `RENAME_NOREPLACE`, through `restore.exchange_probed`'s `error`, refuses the restore with
// nothing written: rolled back, its reason saying why, its own point never taken, its staging
// directory removed.
#[test]
fn a_folder_that_cannot_rename_without_replacing_is_never_restored() {
    let (lab, undo, _) = two_files();
    let turned = person(&lab.folder);
    let output = run(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        Some("restore.exchange_probed=error"),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let outcome = returned(&lab, 1);
    assert!(outcome.contains("RolledBack"), "{outcome}");
    assert!(
        outcome.contains("refuses to rename without replacing"),
        "{outcome}"
    );
    let stored = journal(&lab, &undo);
    assert_eq!(stored.status, RestoreJournalStatus::RollingBack);
    assert!(
        stored.own_point_id.is_none(),
        "nothing taken, nothing written"
    );
    assert_eq!(person(&lab.folder), turned);
    assert!(!lab.folder.join(undo.staging()).exists());
}

// A full disk mid-way: a removal made, then a write refused for want of room,
// the restore rolled back with the disk's reason; its rollback's own write
// refused too while the disk stays full, the journal left `ROLLING_BACK` and a
// start's settling recording no outcome; and the next start, with room again,
// finishes it.
#[test]
fn a_full_disk_mid_way_is_rolled_back_with_the_disks_reason() {
    let (lab, undo, _, _) = a_stopped_act();
    let turned_b = content(&lab, "b.txt");
    let output = run(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        Some("restore.temporary_written#1=full"),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stored = journal(&lab, &undo);
    assert_eq!(stored.status, RestoreJournalStatus::RollingBack);
    let reason = stored.rollback_reason.unwrap();
    assert!(reason.contains("the disk is full"), "{reason}");
    assert!(
        !lab.folder.join("c.txt").exists(),
        "removed before the disk filled"
    );
    // A start while the disk is still full continues the rollback and
    // cannot finish it: nothing recorded of its outcome.
    let output = run(
        &lab,
        &job(&lab, &undo, 2, Mode::Settle, Vec::new()),
        Some("restore.temporary_written#1=full"),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        returned(&lab, 2).starts_with("Unsettled"),
        "{}",
        returned(&lab, 2)
    );
    let stored = journal(&lab, &undo);
    assert_eq!(stored.folder_outcome, None);
    assert_eq!(stored.status, RestoreJournalStatus::RollingBack);
    assert_eq!(
        next_start(&lab, &undo),
        Settled::PutBack {
            left: Vec::new(),
            reason
        }
    );
    assert_eq!(content(&lab, "c.txt"), "made by the turn\n", "put back");
    assert_eq!(content(&lab, "b.txt"), turned_b);
}

// And `a_temporary_is_judged_by_itself_before_its_path`: a `new.<n>` torn by a
// kill mid-write, at `0000`, is removed whatever its path holds by then, a
// checkout of the path to the plan's content among them, and the path judged as
// it stands: there, written.
#[test]
fn a_temporary_is_judged_by_itself_before_its_path() {
    let (lab, undo, before) = two_files();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.temporary_written",
    );
    // A checkout of `a.txt` to the content the plan gives it.
    write(&lab.folder, "a.txt", "a before\n");
    let stored = undo_stored(&lab, undo.journal.id);
    let judged = {
        let locks = lab.service.lock_folder(lab.root).unwrap();
        let own = lab.service.own_state(&stored.journal).unwrap();
        lab.service
            .judge_restore(&locks, stored.folder(own.as_ref()))
            .unwrap()
    };
    use oath_execution::isolation::restore::engine::{PathState, TemporaryVerdict};
    assert_eq!(judged.temporaries[0].verdict, TemporaryVerdict::Unfinished);
    assert_eq!(
        judged.paths[0].state,
        PathState::Written,
        "judged as it stands"
    );
    assert_eq!(next_start(&lab, &undo), Settled::Written);
    assert_eq!(person(&lab.folder), before);
}

// And `a_link_is_judged_by_its_target_never_by_an_identity_it_lacks`: an
// existing link overwritten, removed, and rolled back, killed at rows 7, 9 and
// 10, judged by its type and target and never by an identity its scan does not
// record, each completing or rolling back.
#[test]
fn a_link_is_judged_by_its_target_never_by_an_identity_it_lacks() {
    let make = || {
        let lab = Lab::with_git(false, |folder| {
            write(folder, "target-one", "one\n");
            write(folder, "target-two", "two\n");
            std::os::unix::fs::symlink("target-one", folder.join("link")).unwrap();
            write(folder, "z.txt", "z before\n");
        });
        let before = person(&lab.folder);
        let undo = undo_of(
            &lab,
            |folder| {
                std::fs::remove_file(folder.join("link")).unwrap();
                std::os::unix::fs::symlink("target-two", folder.join("link")).unwrap();
                std::os::unix::fs::symlink("target-one", folder.join("made-link")).unwrap();
                write(folder, "z.txt", "z after\n");
            },
            PlanNames::default(),
        );
        assert_eq!(undo.paths, ["link", "made-link", "z.txt"]);
        (lab, undo, before)
    };
    // `moved_away`: `made-link`'s removal (1, row 10), `link`'s overwrite
    // (2, row 7); `file_written`: `made-link` removed (1), `link` placed
    // (2, row 9).
    for point in [
        "restore.moved_away#1",
        "restore.moved_away#2",
        "restore.file_written#2",
    ] {
        let (lab, undo, before) = make();
        killed_at(&lab, &job(&lab, &undo, 1, Mode::Act, Vec::new()), point);
        assert_eq!(next_start(&lab, &undo), Settled::Written, "{point}");
        assert_eq!(person(&lab.folder), before, "{point}");
        assert_eq!(
            std::fs::read_link(lab.folder.join("link")).unwrap(),
            Path::new("target-one")
        );

        let (lab, undo, _) = make();
        let turned = person(&lab.folder);
        killed_at(&lab, &job(&lab, &undo, 2, Mode::Act, Vec::new()), point);
        write(&lab.folder, "z.txt", "the person's\n");
        assert_eq!(
            settled_put_back(&next_start(&lab, &undo)),
            ["z.txt"],
            "{point}"
        );
        let mut expected = turned;
        expected.insert("z.txt".into(), "file 644 the person's\n".into());
        assert_eq!(person(&lab.folder), expected, "{point}'s rollback");
    }
}

// And `a_restores_own_temporary_never_holds_a_foreign_path`: a path made
// foreign after rows 9, 7 and 17, its own `old.<n>` or `undone.<n>` unlinked,
// the path left as the person left it, and the journal settling.
#[test]
fn a_restores_own_temporary_never_holds_a_foreign_path() {
    for point in ["restore.file_written#1", "restore.moved_away#1"] {
        let (lab, undo, _) = two_files();
        killed_at(&lab, &job(&lab, &undo, 1, Mode::Act, Vec::new()), point);
        write(&lab.folder, "a.txt", "the person's\n");
        assert_eq!(
            settled_put_back(&next_start(&lab, &undo)),
            ["a.txt"],
            "{point}"
        );
        assert_eq!(content(&lab, "a.txt"), "the person's\n");
    }
    let (lab, undo, _, calls) = a_stopped_act();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, calls),
        "restore.rollback_moved_away",
    );
    write(&lab.folder, "a.txt", "the person's\n");
    assert_eq!(
        settled_put_back(&next_start(&lab, &undo)),
        ["a.txt", "b.txt"]
    );
    assert_eq!(content(&lab, "a.txt"), "the person's\n");
}

// And `a_moved_entry_that_is_someones_is_never_removed`: an `old.<n>` holding a
// person's save is never removed: renamed back where its path is absent, the
// restore rolled back; and, its path made again since, left, the journal
// `ROLLING_BACK` once the path is foreign and unsettled, both named for the
// person.
#[test]
fn a_moved_entry_that_is_someones_is_never_removed() {
    let (lab, undo, _) = two_files();
    let calls = vec![Call {
        point: "restore.moved_away".into(),
        path: "a.txt".into(),
        change: Change::EditStaged("old.0".into(), "the person's save\n".into()),
    }];
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, calls.clone()),
        "restore.moved_away",
    );
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["a.txt"]);
    assert_eq!(
        content(&lab, "a.txt"),
        "the person's save\n",
        "renamed back"
    );

    let (lab, undo, _) = two_files();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, calls),
        "restore.moved_away",
    );
    write(&lab.folder, "a.txt", "made again since\n");
    let Settled::Unsettled { held, .. } = settle(&lab, &undo) else {
        panic!("someone's moved entry let go");
    };
    assert_eq!(held[0].path.as_deref(), Some("a.txt"));
    assert!(held[0].temporary.ends_with("/old.0"));
    assert_eq!(
        std::fs::read_to_string(lab.folder.join(undo.staging()).join("old.0")).unwrap(),
        "the person's save\n"
    );
    assert_eq!(
        journal(&lab, &undo).status,
        RestoreJournalStatus::RollingBack
    );
    assert_eq!(content(&lab, "a.txt"), "made again since\n");
}

// ── What a restore never replaces, and the order of its steps ──────────────

// Every staging directory is recorded on the journal before it is made; a
// temporary's content is synced before it is placed; and every directory a
// restore changes, a staging directory among them, is synced after its last
// change and before the restore completes, a directory's mode set synced with
// it.
#[test]
fn every_directory_a_restore_changes_is_synced_before_it_completes() {
    use oath_execution::isolation::restore::engine::{Step, observed};
    let lab = Lab::with_git(false, |folder| {
        write(folder, "kept.txt", "before\n");
        write(folder, "gone/deep.txt", "removed by the turn\n");
        write(folder, "ro/a.txt", "a\n");
        write(folder, "sub/plain.txt", "plain before\n");
        write(folder, "modeonly/x.txt", "x\n");
    });
    mode(&lab.folder, "ro", 0o555);
    let undo = undo_of(
        &lab,
        |folder| {
            write(folder, "kept.txt", "after\n");
            std::fs::remove_dir_all(folder.join("gone")).unwrap();
            write(folder, "made/new.txt", "made by the turn\n");
            mode(folder, "ro", 0o755);
            write(folder, "ro/a.txt", "changed\n");
            write(folder, "sub/plain.txt", "plain after\n");
            mode(folder, "modeonly", 0o700);
        },
        PlanNames::default(),
    );
    let steps = Arc::new(std::sync::Mutex::new(Vec::new()));
    let watching = {
        let steps = Arc::clone(&steps);
        observed::watch(&lab.folder, move |step| {
            steps.lock().unwrap().push(step.clone())
        })
    };
    assert_eq!(act(&lab, &undo), Acted::Written);
    drop(watching);
    let steps = steps.lock().unwrap().clone();
    let at = |wanted: &Step| steps.iter().position(|s| s == wanted);
    let last = |wanted: &Step| steps.iter().rposition(|s| s == wanted);
    let staging = undo.staging();
    assert!(
        at(&Step::Recorded(staging.clone())).unwrap() < at(&Step::Made(staging.clone())).unwrap(),
        "recorded before it is made: {steps:?}"
    );
    for step in &steps {
        match step {
            // A directory the restore removed in the end has nothing left
            // to sync; its parent is.
            Step::Changed(dir) | Step::ModeSet(dir) if lab.folder.join(dir).is_dir() => {
                let changed = last(step).unwrap();
                let synced = last(&Step::Synced(dir.clone()));
                assert!(
                    synced.is_some_and(|synced| synced > changed),
                    "{dir:?} changed and not synced after: {steps:?}"
                );
            }
            Step::Placed(path) => {
                let placed = at(step).unwrap();
                if path.ends_with(".txt") {
                    let content = at(&Step::ContentSynced(path.clone()));
                    assert!(
                        content.is_some_and(|content| content < placed),
                        "{path} placed before its content was synced: {steps:?}"
                    );
                }
            }
            _ => {}
        }
    }
    assert!(steps.contains(&Step::ModeSet("ro".into())), "{steps:?}");
    assert!(
        steps.contains(&Step::ModeSet("modeonly".into())),
        "{steps:?}"
    );
    assert!(steps.contains(&Step::Changed("sub".into())), "{steps:?}");
    assert!(steps.contains(&Step::Changed(String::new())), "{steps:?}");
    // The staging directory made is synced into its parent before the
    // first temporary is made in it.
    let made = at(&Step::Made(staging.clone())).unwrap();
    let first_content = steps
        .iter()
        .position(|s| matches!(s, Step::ContentSynced(_)))
        .unwrap();
    assert!(
        steps[made..first_content].contains(&Step::Synced(String::new())),
        "{steps:?}"
    );

    // A rollback's directories the same, one below the root among them.
    let lab = Lab::with_git(false, |folder| {
        write(folder, "sub/a.txt", "a before\n");
        write(folder, "sub/b.txt", "b before\n");
        write(folder, "c.txt", "c before\n");
    });
    let undo = undo_of(
        &lab,
        |folder| {
            write(folder, "sub/a.txt", "a after\n");
            write(folder, "sub/b.txt", "b after\n");
            write(folder, "c.txt", "c after\n");
        },
        PlanNames::default(),
    );
    let calls = [Call {
        point: "restore.resolved".into(),
        path: "sub/b.txt".into(),
        change: Change::Edit("the person's\n".into()),
    }];
    let steps = Arc::new(std::sync::Mutex::new(Vec::new()));
    let watching = {
        let steps = Arc::clone(&steps);
        observed::watch(&lab.folder, move |step| {
            steps.lock().unwrap().push(step.clone())
        })
    };
    let acted = {
        let staging = lab.folder.join(undo.staging());
        let _armed: Vec<CallGuard> = calls.iter().map(|c| arm(&lab, &staging, c)).collect();
        act(&lab, &undo)
    };
    drop(watching);
    assert!(matches!(acted, Acted::RolledBack(..)), "{acted:?}");
    let steps = steps.lock().unwrap().clone();
    let first_back = steps
        .iter()
        .rposition(|s| matches!(s, Step::Placed(path) if path == "sub/a.txt"))
        .expect("sub/a.txt put back");
    assert!(
        steps[first_back..].contains(&Step::Changed("sub".into())),
        "{steps:?}"
    );
    for (index, step) in steps.iter().enumerate().skip(first_back) {
        if let Step::Changed(dir) = step
            && lab.folder.join(dir).is_dir()
        {
            assert!(
                steps[index..].contains(&Step::Synced(dir.clone())),
                "{dir:?} changed by the rollback and not synced after: {steps:?}"
            );
        }
    }
}

// A name a process took in the staging directory, the moment before the restore
// moves a path away to it, is never replaced: the move is refused, the path
// changed, the process's file kept.
#[test]
fn a_temporary_name_someone_took_is_never_replaced() {
    let (lab, undo, _) = two_files();
    let call = Call {
        point: "restore.resolved".into(),
        path: "a.txt".into(),
        change: Change::EditStaged("old.0".into(), "a process's own\n".into()),
    };
    let acted = {
        let _armed = arm(&lab, &lab.folder.join(undo.staging()), &call);
        act(&lab, &undo)
    };
    let Acted::RolledBack(reason, rollback) = acted else {
        panic!("{acted:?}");
    };
    assert!(reason.contains("taken"), "{reason}");
    assert!(
        !rollback.settled(),
        "the process's file waits for the person"
    );
    assert_eq!(
        std::fs::read_to_string(lab.folder.join(undo.staging()).join("old.0")).unwrap(),
        "a process's own\n"
    );
    assert_eq!(content(&lab, "a.txt"), "a after the turn\n");
}

// A path someone made in the moment between its move away and its placing is
// never overwritten: the placing is refused, the path left as they made it, its
// moved entry, stored by the own point, let go.
#[test]
fn a_path_made_in_the_moment_before_its_placing_is_never_overwritten() {
    let (lab, undo, _) = two_files();
    let call = Call {
        point: "restore.moved_away".into(),
        path: "a.txt".into(),
        change: Change::Make("made in that moment\n".into()),
    };
    let acted = {
        let _armed = arm(&lab, &lab.folder.join(undo.staging()), &call);
        act(&lab, &undo)
    };
    let Acted::RolledBack(reason, rollback) = acted else {
        panic!("{acted:?}");
    };
    assert!(reason.contains("a.txt"), "{reason}");
    assert!(rollback.settled(), "{rollback:?}");
    assert_eq!(rollback.left[0].path, "a.txt");
    assert_eq!(content(&lab, "a.txt"), "made in that moment\n");
    assert!(!lab.folder.join(undo.staging()).exists());
}

// A rollback's moves are `RENAME_NOREPLACE` too: a name a process took for its
// `undone.<n>` is never replaced, and its rename back, someone having made the
// path in that moment, is refused, the restore's entry kept and the journal
// unsettled.
#[test]
fn a_rollbacks_moves_never_replace_what_stands() {
    let (lab, undo, _, mut calls) = a_stopped_act();
    calls.push(Call {
        point: "restore.rolling_back".into(),
        path: String::new(),
        change: Change::EditStaged("undone.0".into(), "a process's own\n".into()),
    });
    let staging = lab.folder.join(undo.staging());
    let acted = {
        let _armed: Vec<CallGuard> = calls.iter().map(|c| arm(&lab, &staging, c)).collect();
        act(&lab, &undo)
    };
    let Acted::RolledBack(_, rollback) = acted else {
        panic!("{acted:?}");
    };
    assert!(
        rollback.left.iter().any(|l| l.path == "a.txt"),
        "{rollback:?}"
    );
    assert_eq!(
        std::fs::read_to_string(staging.join("undone.0")).unwrap(),
        "a process's own\n"
    );

    let (lab, undo, _, mut calls) = a_stopped_act();
    calls.push(Call {
        point: "restore.rollback_moved_away".into(),
        path: "a.txt".into(),
        change: Change::EditStagedAndMake("undone.0".into(), "the person's\n".into()),
    });
    let staging = lab.folder.join(undo.staging());
    let acted = {
        let _armed: Vec<CallGuard> = calls.iter().map(|c| arm(&lab, &staging, c)).collect();
        act(&lab, &undo)
    };
    let Acted::RolledBack(_, rollback) = acted else {
        panic!("{acted:?}");
    };
    assert!(!rollback.settled());
    assert_eq!(rollback.held[0].path.as_deref(), Some("a.txt"));
    assert_eq!(content(&lab, "a.txt"), "the person's\n");
    assert!(staging.join("undone.0").exists());
}

// What is moved away is judged by each field its scan records for a file, and a
// change of any one is caught, renamed back and the restore rolled back: its
// bits, its size, its modification time, or its inode, another file put there
// with the same content and times.
#[test]
fn a_moved_entry_is_judged_by_every_field_its_scan_records() {
    for field in ["bits", "size", "modified", "inode"] {
        let (lab, undo, _) = two_files();
        let at = lab.folder.join("b.txt");
        let subject = format!("restore {}", at.display());
        let changed = field.to_owned();
        let _armed = call_at("restore.resolved", move |reached| {
            if reached != subject {
                return;
            }
            let times = std::fs::metadata(&at).unwrap().modified().unwrap();
            let keep_time = |path: &Path| {
                std::fs::File::options()
                    .write(true)
                    .open(path)
                    .unwrap()
                    .set_times(std::fs::FileTimes::new().set_modified(times))
                    .unwrap();
            };
            match changed.as_str() {
                "bits" => mode(at.parent().unwrap(), "b.txt", 0o600),
                "size" => {
                    std::fs::write(&at, "b after the turn, longer\n").unwrap();
                    keep_time(&at);
                }
                "modified" => {
                    std::fs::File::options()
                        .write(true)
                        .open(&at)
                        .unwrap()
                        .set_times(
                            std::fs::FileTimes::new()
                                .set_modified(times + std::time::Duration::from_secs(5)),
                        )
                        .unwrap();
                }
                "inode" => {
                    let beside = at.with_extension("copy");
                    std::fs::copy(&at, &beside).unwrap();
                    keep_time(&beside);
                    std::fs::rename(&beside, &at).unwrap();
                }
                _ => unreachable!(),
            }
        });
        let acted = act(&lab, &undo);
        let Acted::RolledBack(reason, rollback) = acted else {
            panic!("{field}: {acted:?}");
        };
        assert!(reason.contains("b.txt"), "{field}: {reason}");
        assert!(rollback.settled(), "{field}");
        assert_eq!(content(&lab, "a.txt"), "a after the turn\n", "{field}");
    }
}

// A link moved away is judged by its target alone: a link put back with another
// target in its place is caught.
#[test]
fn a_link_swapped_for_another_target_is_caught() {
    let lab = Lab::with_git(false, |folder| {
        write(folder, "one", "one\n");
        write(folder, "two", "two\n");
        std::os::unix::fs::symlink("one", folder.join("link")).unwrap();
    });
    let undo = undo_of(
        &lab,
        |folder| {
            std::fs::remove_file(folder.join("link")).unwrap();
            std::os::unix::fs::symlink("two", folder.join("link")).unwrap();
        },
        PlanNames::default(),
    );
    let at = lab.folder.join("link");
    let subject = format!("restore {}", at.display());
    let _armed = call_at("restore.resolved", move |reached| {
        if reached == subject {
            std::fs::remove_file(&at).unwrap();
            std::os::unix::fs::symlink("elsewhere", &at).unwrap();
        }
    });
    let acted = act(&lab, &undo);
    assert!(matches!(acted, Acted::RolledBack(..)), "{acted:?}");
    assert_eq!(
        std::fs::read_link(lab.folder.join("link")).unwrap(),
        Path::new("elsewhere")
    );
}

// A directory someone fills in the moment between the removal of what the plan
// removes under it and its own removal is refused `ENOTEMPTY`, the path
// changed: what they put there stays.
#[test]
fn a_directory_filled_in_the_moment_before_its_removal_is_refused() {
    let (lab, undo, _) = a_made_directory();
    let call = Call {
        point: "restore.file_written".into(),
        path: "d/f.txt".into(),
        change: Change::Make(String::new()),
    };
    // The change makes `d/f.txt` itself again: a file in `d/` the moment
    // after its removal and before `d/`'s.
    let acted = {
        let _armed = arm(&lab, &lab.folder.join(undo.staging()), &call);
        act(&lab, &undo)
    };
    let Acted::RolledBack(reason, _) = acted else {
        panic!("{acted:?}");
    };
    assert!(reason.starts_with("d "), "{reason}");
    assert!(lab.folder.join("d/f.txt").exists());
}

// A directory is removed in place only at a mode the restore knows, so one
// someone gave other bits in the moment after its contents' removal and before
// its own is refused and left at their bits.
#[test]
fn a_directory_chmodded_in_the_moment_before_its_removal_is_refused() {
    let (lab, undo, _) = a_made_directory();
    let call = Call {
        point: "restore.file_written".into(),
        path: "d/f.txt".into(),
        change: Change::Chmod("d".into(), 0o711),
    };
    let acted = {
        let _armed = arm(&lab, &lab.folder.join(undo.staging()), &call);
        act(&lab, &undo)
    };
    let Acted::RolledBack(reason, _) = acted else {
        panic!("{acted:?}");
    };
    assert!(reason.starts_with("d "), "{reason}");
    assert_eq!(person(&lab.folder)["d"], "dir 711", "left at their bits");
}

// A temporary of a path that is not in that path's own staging directory is
// someone's: a restore's temporaries live in the staging directory at the top
// of the mount their path lies on.
#[test]
fn a_temporary_in_another_paths_staging_directory_is_someones() {
    let lab = Lab::with_git(false, |folder| {
        write(folder, "a.txt", "a before\n");
        write(folder, "sub/b.txt", "b before\n");
    });
    let undo = undo_of(
        &lab,
        |folder| {
            write(folder, "a.txt", "a after\n");
            write(folder, "sub/b.txt", "b after\n");
        },
        PlanNames::default(),
    );
    // A staging directory recorded at `sub/`, as at the top of a mount: the
    // root's path's temporary put there is no temporary of the restore's.
    let name = undo.staging();
    oath_store::repository::restore::change_journal_alone(
        &lab.world.writer,
        undo.journal.id,
        &oath_store::repository::restore::JournalChange::Staging(vec![
            name.clone(),
            format!("sub/{name}"),
        ]),
    )
    .unwrap();
    write(&lab.folder.join("sub").join(&name), "new.0", "a before\n");
    let stored = undo_stored(&lab, undo.journal.id);
    let judged = {
        let locks = lab.service.lock_folder(lab.root).unwrap();
        lab.service
            .judge_restore(&locks, stored.folder(None))
            .unwrap()
    };
    use oath_execution::isolation::restore::engine::TemporaryVerdict;
    assert_eq!(judged.temporaries.len(), 1);
    assert_eq!(judged.temporaries[0].verdict, TemporaryVerdict::Someones);
    assert_eq!(judged.temporaries[0].path.as_deref(), Some("a.txt"));
}

// A path the restore made that a rollback removed again is counted put back by
// a later start, never named as left.
#[test]
fn a_rollback_counts_a_path_it_removed_as_put_back() {
    let lab = Lab::with_git(false, |folder| {
        write(folder, "a.txt", "removed by the turn\n");
        write(folder, "b.txt", "b before\n");
    });
    let undo = undo_of(
        &lab,
        |folder| {
            std::fs::remove_file(folder.join("a.txt")).unwrap();
            write(folder, "b.txt", "b after the turn\n");
        },
        PlanNames::default(),
    );
    let turned = person(&lab.folder);
    let calls = vec![Call {
        point: "restore.resolved".into(),
        path: "b.txt".into(),
        change: Change::Edit("the person's\n".into()),
    }];
    // `a.txt` written back (the first path), `b.txt` stopped, the
    // rollback removing `a.txt` again and killed once it has.
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, calls),
        "restore.rollback_written#1",
    );
    assert!(!lab.folder.join("a.txt").exists());
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["b.txt"]);
    let mut expected = turned;
    expected.insert("b.txt".into(), "file 644 the person's\n".into());
    assert_eq!(person(&lab.folder), expected);
}

// The restore's own interim state: a directory the plan gave its mode, given
// its owner's bits again by a rollback that writes in it, and a directory on
// the way that is no path of the plan, given them by the act, are each taken
// for the restore's own after a kill, never foreign, and given the mode they
// had.
#[test]
fn a_directory_given_its_owners_bits_is_never_foreign() {
    let (lab, undo, _) = closed_directories();
    let turned = person(&lab.folder);
    written_and_closed(&lab, &undo);
    assert_eq!(person(&lab.folder)["x"], "dir 500");
    write(&lab.folder, "z.txt", "the person's\n");
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Settle, Vec::new()),
        "restore.rollback_written#1",
    );
    assert_eq!(person(&lab.folder)["x"], "dir 700", "its owner's bits");
    assert_eq!(settled_put_back(&next_start(&lab, &undo)), ["z.txt"]);
    let mut expected = turned;
    expected.insert("z.txt".into(), "file 644 the person's\n".into());
    assert_eq!(person(&lab.folder), expected);

    let lab = Lab::with_git(false, |folder| write(folder, "w/f", "f before\n"));
    mode(&lab.folder, "w", 0o555);
    let before = person(&lab.folder);
    let undo = undo_of(
        &lab,
        |folder| {
            mode(folder, "w", 0o755);
            write(folder, "w/f", "f after\n");
            mode(folder, "w", 0o555);
        },
        PlanNames::default(),
    );
    assert_eq!(undo.paths, ["w/f"], "the way is no path of the plan");
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.file_written#1",
    );
    assert_eq!(person(&lab.folder)["w"], "dir 755");
    assert_eq!(next_start(&lab, &undo), Settled::Written);
    assert_eq!(person(&lab.folder), before, "its mode given back");
}

// Rows 25 and 26 for a removal: a path the turn made past what a restore point
// keeps, named to be removed though it cannot be redone, keeps its moved entry
// until the journal settles: completion unlinks it, a rollback renames it back.
#[test]
fn a_removed_path_the_own_point_could_not_keep_keeps_its_moved_entry() {
    let grown = "grown past the bound\n".repeat(10);
    let make = || {
        let lab = Lab::with_git(false, |folder| write(folder, "z.txt", "z before\n"));
        let before = person(&lab.folder);
        let span = span(&lab, |folder| {
            write(folder, "big.bin", &"grown past the bound\n".repeat(10));
            write(folder, "z.txt", "z after\n");
        });
        let named = PlanNames {
            overwrite: ["big.bin".to_owned()].into(),
            ..PlanNames::default()
        };
        let plan = plan_within(&lab, &span, named, small());
        let undo = open(&lab, &span, plan);
        assert_eq!(undo.paths, ["big.bin", "z.txt"]);
        (lab, undo, before)
    };
    let (lab, undo, before) = make();
    killed_at(
        &lab,
        &small_job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.file_written#1",
    );
    assert!(!lab.folder.join("big.bin").exists());
    assert_eq!(
        staged(&lab.folder, &undo),
        ["old.0"],
        "kept past its removal"
    );
    assert_eq!(settle_within(&lab, &undo, small()), Settled::Written);
    assert_eq!(person(&lab.folder), before);

    let (lab, undo, _) = make();
    killed_at(
        &lab,
        &small_job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.file_written#1",
    );
    write(&lab.folder, "z.txt", "the person's\n");
    assert_eq!(
        settled_put_back(&settle_within(&lab, &undo, small())),
        ["z.txt"]
    );
    assert_eq!(content(&lab, "big.bin"), grown, "renamed back");
}

// "its staging directories, as the act makes them": a start that needs a
// staging directory makes and probes it as the act does, and probes one it
// finds standing; a filesystem refusing the flag rolls the restore back where
// nothing is written yet, and where paths are written leaves the journal
// unsettled rather than roll back a restore its earlier renames were taken on.
#[test]
fn a_start_on_a_filesystem_refusing_the_flag_writes_nothing_more() {
    // Row 1: nothing written, no staging directory.
    let (lab, undo, _) = two_files();
    let turned = person(&lab.folder);
    let output = run(
        &lab,
        &job(&lab, &undo, 1, Mode::Settle, Vec::new()),
        Some("restore.exchange_probed=error"),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        returned(&lab, 1).starts_with("PutBack"),
        "{}",
        returned(&lab, 1)
    );
    assert_eq!(person(&lab.folder), turned);

    // Row 9: a path written, its staging directory standing.
    let (lab, undo, _) = two_files();
    killed_at(
        &lab,
        &job(&lab, &undo, 1, Mode::Act, Vec::new()),
        "restore.file_written",
    );
    let output = run(
        &lab,
        &job(&lab, &undo, 2, Mode::Settle, Vec::new()),
        Some("restore.exchange_probed=error"),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        returned(&lab, 2).starts_with("Unsettled"),
        "{}",
        returned(&lab, 2)
    );
    assert_eq!(journal(&lab, &undo).status, RestoreJournalStatus::Open);
    assert_eq!(
        content(&lab, "a.txt"),
        "a before\n",
        "what was written stays"
    );
    assert_eq!(
        next_start(&lab, &undo),
        Settled::Written,
        "the next start settles it"
    );
}

// A path someone made in the moment between a rollback's move of the restore's
// entry and its placing is left as they made it, never overwritten, and the
// rollback's own temporaries for it are let go, so the rollback settles.
#[test]
fn a_path_made_in_the_moment_before_a_rollbacks_placing_is_left() {
    let (lab, undo, _, mut calls) = a_stopped_act();
    calls.push(Call {
        point: "restore.rollback_moved_away".into(),
        path: "a.txt".into(),
        change: Change::Make("made in that moment\n".into()),
    });
    let staging = lab.folder.join(undo.staging());
    let acted = {
        let _armed: Vec<CallGuard> = calls.iter().map(|c| arm(&lab, &staging, c)).collect();
        act(&lab, &undo)
    };
    let Acted::RolledBack(_, rollback) = acted else {
        panic!("{acted:?}");
    };
    assert!(rollback.settled(), "{rollback:?}");
    assert!(
        rollback.left.iter().any(|l| l.path == "a.txt"),
        "{rollback:?}"
    );
    assert_eq!(content(&lab, "a.txt"), "made in that moment\n");
    assert!(!staging.exists(), "nothing of the rollback's left behind");
}
