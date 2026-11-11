//! A restore's engine, the folder half of a person's restore: each span
//! recorded over a change of a folder, its undo planned and its journal opened
//! opens one, then the act made through the folder's handles and its staging
//! directories, each path looked at and written as one, a rollback put back
//! from the restore's own restore point, and what a stopped host leaves judged
//! and settled. The races and the kills at each failpoint are `handle_races`',
//! in a binary built with the failpoints.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use crate::common::restore_act::{
    Acted, Spans, act, journal, open_forged, person, plan, settle, span, staged, undo_of,
};
use crate::common::restore_lab::{Lab, mode, write};
use oath_core::restore::{PlanNames, RestoreDisposition, RestoreJournalStatus};
use oath_execution::isolation::restore::engine::{
    Completion, RestoreFolder, RestoreSpans as _, Settled, Staging, own_point_keeps,
};

fn chmod(folder: &Path, path: &str, bits: u32) {
    mode(folder, path, bits);
}

fn bits(folder: &Path, path: &str) -> u32 {
    std::fs::symlink_metadata(folder.join(path))
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

// A turn that modified, created and removed files, changed a mode, replaced a
// link, turned a file into a directory and a directory into a file, undone
// through the folder's handles, leaves the folder as it was before the turn,
// path for path and mode for mode; its staging directory is gone after.
#[test]
fn a_turns_every_change_is_written_back() {
    let lab = Lab::with_git(false, |folder| {
        write(folder, "kept.txt", "before\n");
        write(folder, "gone.txt", "removed by the turn\n");
        write(folder, "moded.sh", "#!/bin/sh\n");
        write(folder, "src/lib.rs", "fn one() {}\n");
        write(folder, "was_file", "a file the turn made a directory\n");
        write(
            folder,
            "was_dir/inner.txt",
            "a directory the turn made a file\n",
        );
        write(folder, "tree/sub/leaf.txt", "a tree the turn removed\n");
        std::os::unix::fs::symlink("kept.txt", folder.join("link")).unwrap();
    });
    let before = person(&lab.folder);
    let undo = undo_of(
        &lab,
        |folder| {
            write(folder, "kept.txt", "after\n");
            std::fs::remove_file(folder.join("gone.txt")).unwrap();
            write(folder, "made.txt", "made by the turn\n");
            write(folder, "new/deep/file.txt", "a new tree\n");
            chmod(folder, "moded.sh", 0o755);
            std::fs::remove_file(folder.join("link")).unwrap();
            std::os::unix::fs::symlink("src/lib.rs", folder.join("link")).unwrap();
            std::fs::remove_file(folder.join("was_file")).unwrap();
            write(folder, "was_file/now.txt", "inside\n");
            std::fs::remove_dir_all(folder.join("was_dir")).unwrap();
            write(folder, "was_dir", "now a file\n");
            std::fs::remove_dir_all(folder.join("tree")).unwrap();
        },
        PlanNames::default(),
    );
    for entry in &undo.plan.entries {
        assert_eq!(
            entry.disposition,
            RestoreDisposition::Restore,
            "{}: {:?}",
            entry.path,
            entry.note
        );
    }
    assert_eq!(act(&lab, &undo), Acted::Written);
    assert_eq!(person(&lab.folder), before);
    assert!(
        !lab.folder.join(undo.staging()).exists(),
        "its staging directory is removed"
    );
    assert_eq!(journal(&lab, &undo).status, RestoreJournalStatus::Open);
}

// A directory the span made `0555` is written into and given its mode back, and
// a directory restored as `0555` is given its mode only once its files are in
// it; a set-user bit is never set.
#[test]
fn a_directory_closed_in_the_span_is_written_into_and_given_its_mode() {
    let lab = Lab::with_git(false, |folder| {
        write(folder, "ro/a.txt", "a\n");
        write(folder, "back/b.txt", "b\n");
        write(folder, "setuid", "x\n");
    });
    chmod(&lab.folder, "back", 0o555);
    chmod(&lab.folder, "setuid", 0o4755);
    let undo = undo_of(
        &lab,
        |folder| {
            write(folder, "ro/a.txt", "changed\n");
            write(folder, "ro/new.txt", "made\n");
            chmod(folder, "ro", 0o555);
            chmod(folder, "back", 0o755);
            write(folder, "back/b.txt", "changed\n");
            chmod(folder, "setuid", 0o644);
        },
        PlanNames::default(),
    );
    assert_eq!(act(&lab, &undo), Acted::Written);
    assert_eq!(bits(&lab.folder, "ro"), 0o755);
    assert_eq!(
        std::fs::read_to_string(lab.folder.join("ro/a.txt")).unwrap(),
        "a\n"
    );
    assert!(!lab.folder.join("ro/new.txt").exists());
    assert_eq!(bits(&lab.folder, "back"), 0o555);
    assert_eq!(
        std::fs::read_to_string(lab.folder.join("back/b.txt")).unwrap(),
        "b\n"
    );
    assert_eq!(bits(&lab.folder, "setuid"), 0o755, "never a set-user bit");
    chmod(&lab.folder, "back", 0o755);
}

// A host killed after the journal's commit, before any staging directory,
// leaves a restore its next start completes: the directories recorded, made and
// probed, the own point taken and the paths written.
#[test]
fn a_restore_left_before_its_staging_is_completed_by_the_next_start() {
    let lab = Lab::with_git(false, |folder| write(folder, "a.txt", "before\n"));
    let before = person(&lab.folder);
    let undo = undo_of(
        &lab,
        |folder| write(folder, "a.txt", "after\n"),
        PlanNames::default(),
    );
    assert_eq!(settle(&lab, &undo), Settled::Written);
    assert_eq!(person(&lab.folder), before);
    assert!(
        !lab.folder.join(undo.staging()).exists(),
        "made, recorded and removed"
    );
    assert!(staged(&lab.folder, &undo).is_empty());
    let journal = journal(&lab, &undo);
    assert_eq!(
        journal.staging,
        [undo.staging()],
        "recorded before it was made"
    );
    let own = oath_store::repository::restore::point(
        &lab.world.db.reader().unwrap(),
        journal.own_point_id.unwrap(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(own.status, oath_core::restore::RestorePointStatus::Closed);
    assert_eq!(
        journal.folder_outcome,
        Some(oath_core::restore::FolderOutcome::Written)
    );
    assert!(journal.own_point_id.is_some());
}

// A restored link is made again with its target, and never followed: one whose
// target lies outside the folder, the outside file untouched, and one whose
// target does not exist.
#[test]
fn a_restored_link_is_made_with_its_target_and_never_followed() {
    let lab = Lab::with_git(false, |_| {});
    let outside = lab.outside.join("secret.txt");
    std::os::unix::fs::symlink(&outside, lab.folder.join("out")).unwrap();
    std::os::unix::fs::symlink("nowhere", lab.folder.join("dangling")).unwrap();
    let before = person(&lab.folder);
    let undo = undo_of(
        &lab,
        |folder| {
            std::fs::remove_file(folder.join("out")).unwrap();
            std::fs::remove_file(folder.join("dangling")).unwrap();
            write(folder, "dangling", "a file where a link was\n");
        },
        PlanNames::default(),
    );
    assert_eq!(act(&lab, &undo), Acted::Written);
    assert_eq!(person(&lab.folder), before);
    assert_eq!(std::fs::read_link(lab.folder.join("out")).unwrap(), outside);
    assert_eq!(
        std::fs::read_to_string(&outside).unwrap(),
        crate::common::restore_lab::SECRET,
        "never followed"
    );
}

// "What a restore does not keep": a file with another hard link, both names
// changed in place by the span, is written back by replacement: each name its
// own file afterwards, holding what it held.
#[test]
fn a_hard_linked_file_is_restored_as_its_own() {
    let lab = Lab::with_git(false, |folder| write(folder, "one", "shared\n"));
    std::fs::hard_link(lab.folder.join("one"), lab.folder.join("two")).unwrap();
    let undo = undo_of(
        &lab,
        |folder| write(folder, "one", "changed through one name\n"),
        PlanNames::default(),
    );
    assert!(
        undo.plan.entries.iter().any(|e| e
            .note
            .as_deref()
            .is_some_and(|n| n.contains("another name"))),
        "the plan says it no longer shares it"
    );
    assert_eq!(act(&lab, &undo), Acted::Written);
    let inode = |name: &str| {
        std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(lab.folder.join(name)).unwrap())
    };
    assert_ne!(inode("one"), inode("two"), "its own file");
    for name in ["one", "two"] {
        assert_eq!(
            std::fs::read_to_string(lab.folder.join(name)).unwrap(),
            "shared\n"
        );
    }
}

// `NOT_EMPTIED`, and
// `a_directory_holding_what_the_restore_must_not_remove_is_left`: a directory
// `deploy/` the plan would remove holding a secret, a protected file, a path
// left, or a file the person added, is left with everything under it, the
// secret never moved out of its class, while the rest of the restore is made.
#[test]
fn a_directory_holding_what_the_restore_must_not_remove_is_left() {
    type Make = fn(&Path);
    let cases: [(&str, Make); 4] = [
        ("a secret", |f| write(f, "deploy/.kube/config", "token\n")),
        ("a protected path", |f| {
            write(f, "deploy/.vscode/x.json", "{}\n");
        }),
        ("a path left", |_| {}),
        ("the person's file", |_| {}),
    ];
    for (what, during) in cases {
        let lab = Lab::with_git(false, |folder| write(folder, "keep.txt", "keep before\n"));
        let span = crate::common::restore_act::span(&lab, |folder| {
            write(folder, "deploy/run.sh", "run\n");
            write(folder, "keep.txt", "keep after\n");
            during(folder);
        });
        if what == "the person's file" {
            write(&lab.folder, "deploy/notes.txt", "added after the turn\n");
        }
        let names = PlanNames {
            leave: if what == "a path left" {
                ["deploy/run.sh".to_owned()].into()
            } else {
                Default::default()
            },
            ..PlanNames::default()
        };
        let plan = crate::common::restore_act::plan(&lab, &span, names);
        let undo = crate::common::restore_act::open(&lab, &span, plan);
        assert_eq!(undo.paths, ["keep.txt"], "{what}");
        let deploy = crate::common::restore_act::tree(&lab.folder.join("deploy"));
        assert_eq!(act(&lab, &undo), Acted::Written, "{what}");
        assert_eq!(
            crate::common::restore_act::tree(&lab.folder.join("deploy")),
            deploy,
            "{what}: nothing under it touched"
        );
        assert_eq!(
            std::fs::read_to_string(lab.folder.join("keep.txt")).unwrap(),
            "keep before\n"
        );
    }
}

// A directory the plan removes holds only paths the plan removes, each in a
// state the rules accept; a path of its plan in it that someone changed is
// foreign, and so the directory holding it.
#[test]
fn a_directory_holding_a_foreign_path_of_its_plan_is_foreign() {
    let lab = Lab::with_git(false, |folder| write(folder, "z.txt", "z before\n"));
    let undo = undo_of(
        &lab,
        |folder| {
            write(folder, "gen/a.txt", "made by the turn\n");
            write(folder, "z.txt", "z after\n");
        },
        PlanNames::default(),
    );
    write(&lab.folder, "gen/a.txt", "the person's, after the plan\n");
    let locks = lab.service.lock_folder(lab.root).unwrap();
    let judged = lab
        .service
        .judge_restore(&locks, undo.folder(None))
        .unwrap();
    use oath_execution::isolation::restore::engine::PathState;
    let state = |path: &str| {
        judged
            .paths
            .iter()
            .find(|p| p.path == path)
            .map(|p| p.state.clone())
            .unwrap()
    };
    assert!(
        matches!(state("gen/a.txt"), PathState::Foreign(_)),
        "{judged:?}"
    );
    let PathState::Foreign(why) = state("gen") else {
        panic!("the directory holding it taken as unwritten: {judged:?}");
    };
    assert!(why.contains("gen/a.txt"), "{why}");
    assert_eq!(state("z.txt"), PathState::Unwritten);
}

// A path someone changed after the plan is judged foreign before anything is
// written, so the restore stops with every path as it stood, the last in its
// order as much as the first.
#[test]
fn a_foreign_path_stops_the_restore_before_its_first_write() {
    let lab = Lab::with_git(false, |folder| {
        write(folder, "a.txt", "a before\n");
        write(folder, "z.txt", "z before\n");
    });
    let undo = undo_of(
        &lab,
        |folder| {
            write(folder, "a.txt", "a after\n");
            write(folder, "z.txt", "z after\n");
        },
        PlanNames::default(),
    );
    let locks = lab.service.lock_folder(lab.root).unwrap();
    assert_eq!(
        lab.service
            .stage_restore(&locks, undo.folder(None))
            .unwrap(),
        Staging::Ready
    );
    let own = Spans::new(&lab)
        .take_own(&undo.journal, &locks)
        .unwrap()
        .unwrap();
    write(&lab.folder, "z.txt", "the person's, after the plan\n");
    let Completion::Stopped(stopped) = lab
        .service
        .complete_restore(&locks, undo.folder(Some(&own)))
        .unwrap()
    else {
        panic!("a foreign path written over");
    };
    assert_eq!(stopped.path, "z.txt");
    assert_eq!(
        std::fs::read_to_string(lab.folder.join("a.txt")).unwrap(),
        "a after\n",
        "nothing written before the stop"
    );
    assert_eq!(
        std::fs::read_to_string(lab.folder.join("z.txt")).unwrap(),
        "the person's, after the plan\n"
    );
}

// A directory the plan removes is removed in place, never moved away; one
// someone filled after the plan, before its removal, is refused as changed, the
// restore rolled back and the person's file left where they put it.
#[test]
fn a_directory_filled_before_its_removal_is_refused_as_changed() {
    let lab = Lab::with_git(false, |folder| write(folder, "z.txt", "z before\n"));
    let undo = undo_of(
        &lab,
        |folder| {
            write(folder, "gen/a.txt", "made by the turn\n");
            write(folder, "z.txt", "z after\n");
        },
        PlanNames::default(),
    );
    let locks = lab.service.lock_folder(lab.root).unwrap();
    assert_eq!(
        lab.service
            .stage_restore(&locks, undo.folder(None))
            .unwrap(),
        Staging::Ready
    );
    let mut spans = Spans::new(&lab);
    let own = spans.take_own(&undo.journal, &locks).unwrap().unwrap();
    write(
        &lab.folder,
        "gen/theirs.txt",
        "the person's, after the plan\n",
    );
    let Completion::Stopped(stopped) = lab
        .service
        .complete_restore(&locks, undo.folder(Some(&own)))
        .unwrap()
    else {
        panic!("a filled directory written");
    };
    assert_eq!(stopped.path, "gen");
    assert!(stopped.why.contains("gen/theirs.txt"), "{stopped:?}");
    lab.service
        .begin_restore_rollback(&undo.journal, &stopped.why)
        .unwrap();
    let rollback = lab
        .service
        .roll_back_restore(&locks, undo.folder(Some(&own)))
        .unwrap();
    assert!(rollback.settled(), "{rollback:?}");
    assert_eq!(
        std::fs::read_to_string(lab.folder.join("gen/theirs.txt")).unwrap(),
        "the person's, after the plan\n"
    );
    assert_eq!(
        std::fs::read_to_string(lab.folder.join("gen/a.txt")).unwrap(),
        "made by the turn\n"
    );
    assert_eq!(
        std::fs::read_to_string(lab.folder.join("z.txt")).unwrap(),
        "z after\n",
        "nothing was written"
    );
}

// Row 24, and `a_scan_never_records_a_staging_directory`: a scan, and a plan's
// walk, beside an unsettled journal record nothing at or under its staging
// directories, a person's save moved into an `old.<n>` among what stands there,
// so no temporary is stored as the folder's own; a directory merely named like
// one, which no journal records, is recorded as any.
#[test]
fn a_scan_never_records_a_staging_directory() {
    let lab = Lab::with_git(false, |folder| write(folder, "a.txt", "before\n"));
    let undo = undo_of(
        &lab,
        |folder| write(folder, "a.txt", "after\n"),
        PlanNames::default(),
    );
    let locks = lab.service.lock_folder(lab.root).unwrap();
    lab.service
        .stage_restore(&locks, undo.folder(None))
        .unwrap();
    drop(locks);
    let staging = undo.staging();
    write(
        &lab.folder.join(&staging),
        "old.0",
        "a person's save, moved away\n",
    );
    write(
        &lab.folder,
        ".oath-restore.restore_not_a_journal/x.txt",
        "a person's own\n",
    );
    let scan = lab.scan();
    for (path, _) in scan.state.iter() {
        assert!(!path.starts_with(&staging), "{path} recorded");
    }
    assert!(
        scan.state
            .get(".oath-restore.restore_not_a_journal/x.txt")
            .is_some(),
        "a directory merely named like one is recorded"
    );
    drop(scan);
    let look = lab
        .service
        .look_folder(
            &oath_execution::isolation::restore::ScanRequest {
                workspace_id: lab.root,
                bounds: crate::common::restore_lab::bounds(),
                resumed: false,
                undo: oath_execution::isolation::restore::UndoPaths::none(),
            },
            &[],
        )
        .unwrap();
    assert!(look.passed.contains(&staging), "{:?}", look.passed);
    assert!(
        look.state
            .iter()
            .all(|(path, _)| !path.starts_with(&staging))
    );

    // Once the journal settles and its staging directory is gone, nothing
    // is passed by.
    std::fs::remove_file(lab.folder.join(&staging).join("old.0")).unwrap();
    assert_eq!(settle(&lab, &undo), Settled::Written);
    let look = lab
        .service
        .look_folder(
            &oath_execution::isolation::restore::ScanRequest {
                workspace_id: lab.root,
                bounds: crate::common::restore_lab::bounds(),
                resumed: false,
                undo: oath_execution::isolation::restore::UndoPaths::none(),
            },
            &[],
        )
        .unwrap();
    assert!(look.passed.is_empty(), "{:?}", look.passed);
    // Settled, its staging directory standing again, not yet cleaned: still
    // passed by.
    write(&lab.folder.join(&staging), "left.txt", "not yet cleaned\n");
    let scan = lab.scan();
    assert!(
        scan.state
            .iter()
            .all(|(path, _)| !path.starts_with(&staging))
    );
}

// A directory a person `chmod`ed while no host ran, at a mode neither the
// plan's, nor its found one, nor an interim one, is foreign: the restore rolls
// back and the mode stays the person's, never set back; one on the way that is
// no path of the plan the same.
#[test]
fn a_directory_a_person_chmodded_while_no_host_ran_is_foreign() {
    for planned in [true, false] {
        let lab = Lab::with_git(false, |folder| write(folder, "dir/a.txt", "before\n"));
        let undo = undo_of(
            &lab,
            |folder| {
                write(folder, "dir/a.txt", "after\n");
                if planned {
                    mode(folder, "dir", 0o700);
                }
            },
            PlanNames::default(),
        );
        let locks = lab.service.lock_folder(lab.root).unwrap();
        lab.service
            .stage_restore(&locks, undo.folder(None))
            .unwrap();
        Spans::new(&lab)
            .take_own(&undo.journal, &locks)
            .unwrap()
            .unwrap();
        drop(locks);
        mode(&lab.folder, "dir", 0o750);
        let Settled::PutBack { left, .. } = settle(&lab, &undo) else {
            panic!("written over a person's chmod");
        };
        assert_eq!(left[0].path, "dir");
        assert_eq!(bits(&lab.folder, "dir"), 0o750, "never set back");
        assert_eq!(
            std::fs::read_to_string(lab.folder.join("dir/a.txt")).unwrap(),
            "after\n"
        );
    }
}

// Row 12: a directory the restore makes at `0700` in a group-shared folder at
// `02775` is given the set-group-ID bit by the kernel, and is still the
// restore's own until its mode is set. A host killed between its making and its
// mode leaves a restore the next start completes, the directory then at the
// plan's mode with the bit cleared; and a rollback from there removes it, never
// leaving it in the person's folder as a path someone changed.
#[test]
fn a_directory_made_under_a_set_group_id_parent_is_the_restores_own() {
    use std::os::unix::fs::DirBuilderExt as _;
    for completes in [true, false] {
        let lab = Lab::with_git(false, |folder| {
            chmod(folder, "", 0o2775);
            write(folder, "gen/out.txt", "generated\n");
            write(folder, "a.txt", "before\n");
        });
        let made_at = bits(&lab.folder, "gen");
        assert_eq!(made_at & 0o2000, 0o2000, "the kernel gives the bit");
        let undo = undo_of(
            &lab,
            |folder| std::fs::remove_dir_all(folder.join("gen")).unwrap(),
            PlanNames::default(),
        );
        let locks = lab.service.lock_folder(lab.root).unwrap();
        lab.service
            .stage_restore(&locks, undo.folder(None))
            .unwrap();
        let own = Spans::new(&lab)
            .take_own(&undo.journal, &locks)
            .unwrap()
            .unwrap();
        // What the restore's make leaves before its mode is set.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(lab.folder.join("gen"))
            .unwrap();
        assert_eq!(bits(&lab.folder, "gen"), 0o2700);
        if completes {
            drop(locks);
            assert_eq!(settle(&lab, &undo), Settled::Written);
            assert_eq!(bits(&lab.folder, "gen"), made_at & 0o777, "the bit cleared");
            assert_eq!(
                std::fs::read_to_string(lab.folder.join("gen/out.txt")).unwrap(),
                "generated\n"
            );
        } else {
            lab.service
                .begin_restore_rollback(&undo.journal, "a later path changed")
                .unwrap();
            let rollback = lab
                .service
                .roll_back_restore(&locks, undo.folder(Some(&own)))
                .unwrap();
            assert!(rollback.settled(), "{rollback:?}");
            assert!(rollback.left.is_empty(), "{:?}", rollback.left);
            assert!(
                !lab.folder.join("gen").exists(),
                "the directory it made removed"
            );
        }
    }
}

// A plan that is not the journal's, or paths other than the journal's, write
// nothing, and the engine refuses a path within a `.git`, at or under a staging
// directory, or of a kind it never writes, before anything is written.
#[test]
fn only_the_journals_own_plan_is_ever_written() {
    let lab = Lab::with_git(false, |folder| write(folder, "a.txt", "before\n"));
    let undo = undo_of(
        &lab,
        |folder| write(folder, "a.txt", "after\n"),
        PlanNames::default(),
    );
    let locks = lab.service.lock_folder(lab.root).unwrap();
    let mut other = undo.plan.clone();
    other.entries[0].becomes.as_mut().unwrap().mode = Some(0o600);
    let refused = |plan: &oath_core::restore::RestorePlan, paths: &[String]| {
        lab.service
            .stage_restore(
                &locks,
                RestoreFolder {
                    journal: &undo.journal,
                    plan,
                    paths,
                    own: None,
                },
            )
            .is_err()
    };
    assert!(refused(&other, &undo.paths), "another plan");
    assert!(refused(&undo.plan, &[]), "other paths");
    drop(locks);
    // Plans forged at their own digests and stored as their journals' own,
    // each refused by the path check before anything is made: a path under
    // a staging directory, an entry of another kind or a secret, a file
    // whose content was not kept. A path within a `.git` or a `.oath` the
    // store refuses to record at all, and the check's own test refuses.
    let forged = |change: &dyn Fn(&mut oath_core::restore::PlanEntry, &str)| {
        let lab = Lab::with_git(false, |folder| write(folder, "a.txt", "before\n"));
        let span = span(&lab, |folder| write(folder, "a.txt", "after\n"));
        let plan = plan(&lab, &span, PlanNames::default());
        let undo = open_forged(&lab, &span, plan, |plan, staging| {
            change(&mut plan.entries[0], staging);
        });
        let locks = lab.service.lock_folder(lab.root).unwrap();
        let why = match lab.service.stage_restore(&locks, undo.folder(None)) {
            Ok(staged) => format!("staged: {staged:?}"),
            Err(error) => error.to_string(),
        };
        assert!(!lab.folder.join(undo.staging()).exists(), "nothing made");
        why
    };
    let refused = |why: String, said: &str| {
        assert!(why.contains(said), "{why}");
    };
    refused(
        forged(&|e, staging| e.path = format!("{staging}/new.0")),
        "never writes in its staging directories",
    );
    refused(
        forged(&|e, _| e.now.as_mut().unwrap().kind = oath_core::restore::EntryKind::Other),
        "an entry of another kind or a secret",
    );
    refused(
        forged(&|e, _| e.becomes.as_mut().unwrap().kind = oath_core::restore::EntryKind::Secret),
        "an entry of another kind or a secret",
    );
    refused(
        forged(&|e, _| e.becomes.as_mut().unwrap().digest = None),
        "only from its kept content",
    );
    assert!(!lab.folder.join(undo.staging()).exists(), "nothing made");
}

// The own point must keep what stands at every path the plan writes, its
// content kept, or the restore writes nothing; a path named NOT_REDOABLE with
// --overwrite is the one exception.
#[test]
fn a_restore_its_own_point_cannot_put_back_writes_nothing() {
    let lab = Lab::with_git(false, |folder| write(folder, "a.txt", "before\n"));
    let undo = undo_of(
        &lab,
        |folder| write(folder, "a.txt", "after\n"),
        PlanNames::default(),
    );
    let locks = lab.service.lock_folder(lab.root).unwrap();
    lab.service
        .stage_restore(&locks, undo.folder(None))
        .unwrap();
    write(
        &lab.folder.join(undo.staging()),
        "old.0",
        "in the staging directory as the own point is taken\n",
    );
    let mut own = Spans::new(&lab)
        .take_own(&undo.journal, &locks)
        .unwrap()
        .unwrap();
    assert!(
        own.iter()
            .all(|(path, _)| !path.starts_with(&undo.staging())),
        "the own point's scan passes by its staging directory"
    );
    std::fs::remove_file(lab.folder.join(undo.staging()).join("old.0")).unwrap();
    assert!(own_point_keeps(&undo.plan, &own).is_ok());
    let mut entries: Vec<oath_core::restore::ScanEntry> = own
        .iter()
        .map(|(path, state)| oath_core::restore::ScanEntry {
            path: path.to_owned(),
            state: state.clone(),
        })
        .collect();
    for entry in &mut entries {
        if entry.path == "a.txt" {
            entry.state.digest = None;
            entry.state.not_kept = Some(oath_core::restore::NotKept::DiskFloor);
        }
    }
    own = oath_store::restore::ScanState::from_entries(entries).unwrap();
    let (path, why) = own_point_keeps(&undo.plan, &own).unwrap_err();
    assert_eq!(path, "a.txt");
    assert!(why.contains("DiskFloor"), "{why}");
    assert!(matches!(
        lab.service
            .complete_restore(&locks, undo.folder(Some(&own)))
            .unwrap(),
        Completion::Refused { .. }
    ));
    assert!(matches!(
        lab.service
            .complete_restore(&locks, undo.folder(None))
            .unwrap(),
        Completion::Refused { .. }
    ));
    assert_eq!(
        std::fs::read_to_string(lab.folder.join("a.txt")).unwrap(),
        "after\n",
        "nothing written"
    );
    let empty = oath_store::restore::ScanState::new();
    assert!(own_point_keeps(&undo.plan, &empty).is_err());

    // A restore that only makes paths again writes nothing without its own
    // point either, though an empty one would hold all the plan saw.
    let lab = Lab::with_git(false, |folder| write(folder, "gone.txt", "removed\n"));
    let undo = undo_of(
        &lab,
        |folder| std::fs::remove_file(folder.join("gone.txt")).unwrap(),
        PlanNames::default(),
    );
    let locks = lab.service.lock_folder(lab.root).unwrap();
    lab.service
        .stage_restore(&locks, undo.folder(None))
        .unwrap();
    assert!(matches!(
        lab.service
            .complete_restore(&locks, undo.folder(None))
            .unwrap(),
        Completion::Refused { .. }
    ));
    assert!(!lab.folder.join("gone.txt").exists(), "nothing written");
}

// A scan passes by every staging directory of a recorded folder overlapping its
// own, at its path in its own folder: a restore of a folder within it is no
// part of its state.
#[test]
fn a_scan_passes_by_the_staging_of_a_folder_within_it() {
    let lab = Lab::with_git(false, |folder| {
        write(folder, "outer.txt", "outer\n");
        write(folder, "sub/a.txt", "before\n");
    });
    let sub_root = lab
        .service
        .open_root(
            &lab.folder.join("sub"),
            Some(&crate::common::restore_lab::by(&lab.world)),
        )
        .unwrap();
    let within = Lab::reopen_at(
        crate::common::World::reopen(lab.world.dir.path(), lab.world.identities(), 99),
        false,
        sub_root.id,
        lab.folder.join("sub"),
    );
    let undo = undo_of(
        &within,
        |folder| write(folder, "a.txt", "after\n"),
        PlanNames::default(),
    );
    let locks = within.service.lock_folder(within.root).unwrap();
    within
        .service
        .stage_restore(&locks, undo.folder(None))
        .unwrap();
    drop(locks);
    let staging = format!("sub/{}", undo.staging());
    write(&lab.folder.join(&staging), "old.0", "moved away\n");
    let scan = lab.scan();
    assert!(
        scan.state
            .iter()
            .all(|(path, _)| !path.starts_with(&staging)),
        "the folder within's staging directory recorded"
    );
    assert!(scan.state.get("sub/a.txt").is_some());
}

// A path under something that is no directory, a file someone put where a
// directory of the plan's way stood while no host ran, is foreign, never taken
// for absent; one the plan itself turns into a directory is the plan's own
// doing.
#[test]
fn a_path_under_something_no_directory_is_foreign() {
    let lab = Lab::with_git(false, |folder| {
        write(folder, "dir/a.txt", "before\n");
        write(folder, "was_file", "a file the turn made a directory\n");
    });
    let undo = undo_of(
        &lab,
        |folder| {
            write(folder, "dir/a.txt", "after\n");
            write(folder, "dir/made.txt", "made\n");
            std::fs::remove_file(folder.join("was_file")).unwrap();
            write(folder, "was_file/inside.txt", "inside\n");
        },
        PlanNames::default(),
    );
    std::fs::rename(lab.folder.join("dir"), lab.folder.join("dir.moved")).unwrap();
    write(&lab.folder, "dir", "a file where the directory was\n");
    let locks = lab.service.lock_folder(lab.root).unwrap();
    let judged = lab
        .service
        .judge_restore(&locks, undo.folder(None))
        .unwrap();
    use oath_execution::isolation::restore::engine::PathState;
    let state = |path: &str| {
        judged
            .paths
            .iter()
            .find(|p| p.path == path)
            .map(|p| p.state.clone())
            .unwrap()
    };
    assert!(
        matches!(state("dir/made.txt"), PathState::Foreign(_)),
        "{judged:?}"
    );
    assert_eq!(state("was_file/inside.txt"), PathState::Unwritten);
}

// Each act is refused outside the state it is made in, and with locks that are
// not its folder's: the staging directories and the writes while the journal is
// open, the rollback once it is recorded `ROLLING_BACK`, which is recorded
// once, with a reason held to its bound and never empty; and a staging
// directory that stands already is never taken for the act's own.
#[test]
fn each_act_of_a_restore_is_made_only_in_its_own_state() {
    let lab = Lab::with_git(false, |folder| write(folder, "a.txt", "before\n"));
    let undo = undo_of(
        &lab,
        |folder| write(folder, "a.txt", "after\n"),
        PlanNames::default(),
    );
    // Another folder's locks.
    let elsewhere = lab.world.dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let other = lab
        .service
        .open_root(
            &elsewhere,
            Some(&crate::common::restore_lab::by(&lab.world)),
        )
        .unwrap();
    let theirs = lab.service.lock_folder(other.id).unwrap();
    let locks_refused = |result: Result<String, String>| {
        result.is_err_and(|why| why.contains("its own folder's locks"))
    };
    assert!(locks_refused(
        lab.service
            .stage_restore(&theirs, undo.folder(None))
            .map(|s| format!("{s:?}"))
            .map_err(|e| e.to_string())
    ));
    assert!(locks_refused(
        lab.service
            .remove_restore_staging(&theirs, &undo.journal)
            .map(|s| format!("{s:?}"))
            .map_err(|e| e.to_string())
    ));
    drop(theirs);
    // A staging directory standing already.
    std::fs::create_dir(lab.folder.join(undo.staging())).unwrap();
    let locks = lab.service.lock_folder(lab.root).unwrap();
    assert!(matches!(
        lab.service
            .stage_restore(&locks, undo.folder(None))
            .unwrap(),
        Staging::Refused { .. }
    ));
    std::fs::remove_dir(lab.folder.join(undo.staging())).unwrap();
    assert!(
        lab.service
            .roll_back_restore(&locks, undo.folder(None))
            .is_err(),
        "no rollback before one is recorded"
    );
    let long = "x".repeat(oath_core::restore::MAX_ROLLBACK_REASON_CHARS * 2);
    let rolling = lab
        .service
        .begin_restore_rollback(&undo.journal, &long)
        .unwrap();
    assert_eq!(
        rolling.rollback_reason.unwrap().chars().count(),
        oath_core::restore::MAX_ROLLBACK_REASON_CHARS
    );
    let again = lab
        .service
        .begin_restore_rollback(&undo.journal, "  ")
        .unwrap();
    assert_eq!(
        again.status,
        RestoreJournalStatus::RollingBack,
        "continued, once"
    );
    assert!(
        lab.service
            .stage_restore(&locks, undo.folder(None))
            .is_err()
    );
    assert!(
        lab.service
            .complete_restore(&locks, undo.folder(None))
            .is_err()
    );

    // A reason that says nothing is given one.
    let lab = Lab::with_git(false, |folder| write(folder, "a.txt", "before\n"));
    let undo = undo_of(
        &lab,
        |folder| write(folder, "a.txt", "after\n"),
        PlanNames::default(),
    );
    let rolling = lab
        .service
        .begin_restore_rollback(&undo.journal, " \n ")
        .unwrap();
    assert!(!rolling.rollback_reason.unwrap().trim().is_empty());
}

// The own point must hold what the plan saw at every path it writes, and
// nothing where it saw nothing, each standing as it was.
#[test]
fn the_own_point_holds_what_the_plan_saw_at_every_path_it_writes() {
    let lab = Lab::with_git(false, |folder| {
        write(folder, "a.txt", "before\n");
        write(folder, "gone.txt", "removed by the turn\n");
    });
    let undo = undo_of(
        &lab,
        |folder| {
            write(folder, "a.txt", "after\n");
            std::fs::remove_file(folder.join("gone.txt")).unwrap();
        },
        PlanNames::default(),
    );
    let locks = lab.service.lock_folder(lab.root).unwrap();
    lab.service
        .stage_restore(&locks, undo.folder(None))
        .unwrap();
    let own = Spans::new(&lab)
        .take_own(&undo.journal, &locks)
        .unwrap()
        .unwrap();
    assert!(own_point_keeps(&undo.plan, &own).is_ok());
    let changed = |edit: &dyn Fn(&mut Vec<oath_core::restore::ScanEntry>)| {
        let mut entries: Vec<oath_core::restore::ScanEntry> = own
            .iter()
            .map(|(path, state)| oath_core::restore::ScanEntry {
                path: path.to_owned(),
                state: state.clone(),
            })
            .collect();
        edit(&mut entries);
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        oath_store::restore::ScanState::from_entries(entries).unwrap()
    };
    // Something where the plan saw nothing.
    let extra = changed(&|entries| {
        let mut file = entries.iter().find(|e| e.path == "a.txt").unwrap().clone();
        file.path = "gone.txt".into();
        entries.push(file);
    });
    assert_eq!(
        own_point_keeps(&undo.plan, &extra).unwrap_err().0,
        "gone.txt"
    );
    // What stands otherwise than the plan saw.
    let other = changed(&|entries| {
        let file = entries.iter_mut().find(|e| e.path == "a.txt").unwrap();
        file.state.mode = Some(0o600);
    });
    assert_eq!(own_point_keeps(&undo.plan, &other).unwrap_err().0, "a.txt");
}

// A restore whose own point a start finds recorded with nothing, its scan
// having stored nothing, is rolled back with nothing written, never given a
// second own point.
#[test]
fn a_restore_whose_own_point_holds_nothing_is_rolled_back() {
    let lab = Lab::with_git(false, |folder| write(folder, "a.txt", "before\n"));
    let undo = undo_of(
        &lab,
        |folder| write(folder, "a.txt", "after\n"),
        PlanNames::default(),
    );
    let scan = oath_core::restore::WorkspaceScan {
        id: lab.world.ids.next_id(),
        workspace_id: lab.root,
        seq: oath_store::repository::restore::latest_scan(
            &lab.world.db.reader().unwrap(),
            lab.root,
        )
        .unwrap()
        .map_or(1, |latest| latest.seq + 1),
        whole: true,
        state_digest: None,
        status: oath_core::restore::WorkspaceScanStatus::Kept,
        coverage: oath_core::restore::RestoreCoverage::None,
        not_kept: Default::default(),
        entries: 0,
        stored_bytes: 0,
        taken_at: lab.world.now(),
    };
    let point = oath_core::restore::RestorePoint {
        id: lab.world.ids.next_id(),
        workspace_id: lab.root,
        session_id: lab.world.session_id,
        turn_id: None,
        restore_id: Some(undo.journal.id),
        reason: oath_core::restore::RestorePointReason::Restore,
        status: oath_core::restore::RestorePointStatus::Open,
        coverage: oath_core::restore::RestoreCoverage::None,
        opened_scan_id: scan.id,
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
    lab.world
        .writer
        .commit(
            crate::common::restore_act::said(&lab, "a point that holds nothing"),
            vec![
                oath_store::StateMutation::InsertWorkspaceScan(Box::new(scan)),
                oath_store::StateMutation::InsertRestorePoint(Box::new(point.clone())),
                oath_store::StateMutation::ChangeRestoreJournal {
                    restore_id: undo.journal.id,
                    change: oath_store::repository::restore::JournalChange::OwnPoint(point.id),
                },
            ],
        )
        .unwrap();
    let Settled::PutBack { reason, left } = settle(&lab, &undo) else {
        panic!("written with an own point that holds nothing");
    };
    assert!(reason.contains("holds nothing"), "{reason}");
    assert!(left.is_empty());
    assert_eq!(
        std::fs::read_to_string(lab.folder.join("a.txt")).unwrap(),
        "after\n"
    );
}
