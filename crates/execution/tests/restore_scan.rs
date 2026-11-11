//! A restore point's scan of a folder.
//!
//! Every directory, file, link and permission recorded and the folder left
//! byte for byte as it was; a file read whole or not at all; what cannot be
//! read or listed recorded and gone past, every other walk failing as it
//! did; a secret's other name never stored; the host's temporary names
//! never hiding a file; an unchanged file never read again; what Git
//! ignores kept within the set bounds, judged by the enclosing repository, by a
//! nested one's own rules in a folder in none **[Q3]**, and never stored
//! unjudged; the person's `include` and `exclude`; each bound; and the folder's
//! locks. Swaps at an exact moment, and counts at a failpoint, are in
//! `handle_races`.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use crate::common;
use crate::common::restore_lab::{
    Lab, bounds, by, committed, entry, fifo, git_at, mode, paths, write,
};
use oath_core::restore::{EntryKind, NotKept, RestoreCoverage};
use oath_execution::isolation::manifest;
use oath_execution::isolation::restore::{
    self, IgnoreJudgment, RestoreScan, ScanBounds, ScanRequest, UndoPaths,
};

fn kept(scan: &RestoreScan, path: &str) -> bool {
    let entry = entry(scan, path);
    entry.not_kept.is_none() && entry.digest.is_some()
}

fn not_kept(scan: &RestoreScan, path: &str) -> Option<NotKept> {
    entry(scan, path).not_kept
}

/// Every path under `dir` with what it is, its mode and its content or
/// target, and its modification time: what a scan must leave exactly as it
/// found it.
/// What stands at a path: its kind, its bits, its content or target, and
/// its modification time.
type Found = (String, u32, Vec<u8>, (i64, i64));

fn snapshot(dir: &Path) -> BTreeMap<String, Found> {
    use std::os::unix::fs::MetadataExt as _;
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(at) = stack.pop() {
        let mut names: Vec<_> = std::fs::read_dir(&at).unwrap().flatten().collect();
        names.sort_by_key(std::fs::DirEntry::file_name);
        for found in names {
            let path = found.path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            let relative = path.strip_prefix(dir).unwrap().display().to_string();
            let (kind, content) = if meta.file_type().is_symlink() {
                (
                    "link",
                    std::fs::read_link(&path)
                        .unwrap()
                        .into_os_string()
                        .into_encoded_bytes(),
                )
            } else if meta.is_dir() {
                stack.push(path.clone());
                ("dir", Vec::new())
            } else if meta.is_file() {
                ("file", std::fs::read(&path).unwrap_or_default())
            } else {
                ("other", Vec::new())
            };
            out.insert(
                relative,
                (
                    kind.to_owned(),
                    meta.mode() & 0o7777,
                    content,
                    (meta.mtime(), meta.mtime_nsec()),
                ),
            );
        }
    }
    out
}

// A scan records every directory with its bits, every file with its content,
// size, bits and identity, every link with its target, never followed, and
// anything else by its path, skipping `.git` and `.oath`; and it writes nothing
// in the folder, which is byte for byte, mode for mode and time for time as it
// was.
#[test]
fn a_scan_records_every_entry_and_writes_nothing() {
    let lab = Lab::new(|folder| {
        write(folder, "src/lib.rs", "pub fn one() {}\n");
        write(folder, "src/bin/run.sh", "#!/bin/sh\n");
        mode(folder, "src/bin/run.sh", 0o755);
        write(folder, "private/notes.md", "mine\n");
        mode(folder, "private/notes.md", 0o600);
        mode(folder, "private", 0o700);
        std::fs::create_dir(folder.join("empty")).unwrap();
        std::os::unix::fs::symlink("src/lib.rs", folder.join("alias.rs")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", folder.join("escape")).unwrap();
        fifo(&folder.join("pipe"));
        write(folder, ".oath/policies/allow.toml", "x");
        write(folder, "vendor/.GIT/hooks/post-checkout", "x");
        write(folder, "binary.bin", "\u{0}\u{1}\u{2}");
    });
    let before = snapshot(&lab.folder);
    let scan = lab.scan();
    assert_eq!(snapshot(&lab.folder), before, "the scan wrote nothing");

    let lib = entry(&scan, "src/lib.rs");
    assert_eq!(lib.kind, EntryKind::File);
    assert_eq!(lib.mode, Some(0o644));
    assert_eq!(lib.size, Some(16));
    assert!(lib.identity.is_some());
    assert_eq!(lab.content(lib), b"pub fn one() {}\n");
    assert_eq!(entry(&scan, "src/bin/run.sh").mode, Some(0o755));
    assert_eq!(entry(&scan, "private/notes.md").mode, Some(0o600));
    assert_eq!(entry(&scan, "private").kind, EntryKind::Directory);
    assert_eq!(entry(&scan, "private").mode, Some(0o700));
    assert_eq!(entry(&scan, "empty").kind, EntryKind::Directory);
    assert_eq!(lab.content(entry(&scan, "binary.bin")), b"\0\x01\x02");
    let alias = entry(&scan, "alias.rs");
    assert_eq!(alias.kind, EntryKind::Link);
    assert_eq!(alias.link_target.as_deref(), Some("src/lib.rs"));
    let escape = entry(&scan, "escape");
    assert_eq!(escape.link_target.as_deref(), Some("/etc/passwd"));
    assert!(escape.digest.is_none(), "a link is never followed");
    let pipe = entry(&scan, "pipe");
    assert_eq!(
        (pipe.kind, pipe.not_kept),
        (EntryKind::Other, Some(NotKept::OtherKind))
    );
    assert!(
        paths(&scan)
            .iter()
            .all(|path| !path.starts_with(".oath") && !path.to_lowercase().contains(".git")),
        "{:?}",
        paths(&scan)
    );
    assert_eq!(scan.coverage, RestoreCoverage::Whole);
    assert_eq!(scan.ignore, IgnoreJudgment::NoRepository);
    assert_eq!(scan.read, 4, "each kept file read once");
    // Nothing of the host's beside the folder either: the store and the
    // cache are the host's own.
    lab.record(scan);
    assert_eq!(snapshot(&lab.folder), before);
}

// A file whose mode denies its owner reading is recorded `UNREADABLE`, with its
// bits and identity, and the walk goes on whole.
#[test]
fn a_file_its_owner_cannot_read_is_unreadable_and_the_walk_whole() {
    let lab = Lab::new(|folder| {
        write(folder, "a/locked.txt", "no\n");
        mode(folder, "a/locked.txt", 0o000);
        write(folder, "a/open.txt", "yes\n");
        write(folder, "b/after.txt", "after\n");
    });
    let scan = lab.scan();
    let locked = entry(&scan, "a/locked.txt");
    assert_eq!(locked.not_kept, Some(NotKept::Unreadable));
    assert_eq!(locked.mode, Some(0o000));
    assert!(locked.identity.is_some() && locked.digest.is_none());
    assert!(kept(&scan, "a/open.txt"));
    assert!(kept(&scan, "b/after.txt"), "the walk went on");
    assert_eq!(scan.coverage, RestoreCoverage::Partial);
    assert_eq!(scan.not_kept.get(&NotKept::Unreadable), Some(&1));
}

// A directory its owner cannot search (`0600`) and one it cannot read (`0300`)
// are each recorded `UNREADABLE` and the scan goes on past them; a revision
// scan's walk over the same folder fails as it always has, since only a restore
// point's scan goes on.
#[test]
fn an_unreadable_directory_never_stops_a_scan() {
    let lab = Lab::new(|folder| {
        write(folder, "listed/inside.txt", "a\n");
        write(folder, "entered/inside.txt", "b\n");
        write(folder, "z/after.txt", "after\n");
        mode(folder, "listed", 0o600);
        mode(folder, "entered", 0o300);
    });
    let scan = lab.scan();
    for path in ["listed", "entered"] {
        let directory = entry(&scan, path);
        assert_eq!(directory.kind, EntryKind::Directory, "{path}");
        assert_eq!(directory.not_kept, Some(NotKept::Unreadable), "{path}");
        assert!(
            scan.state.get(&format!("{path}/inside.txt")).is_none(),
            "{path}: nothing of it is recorded"
        );
        assert!(
            !restore::reached(&scan.state, scan.cut(), &format!("{path}/inside.txt")),
            "{path}: what it holds is never taken for absent"
        );
    }
    assert_eq!(entry(&scan, "listed").mode, Some(0o600));
    assert_eq!(entry(&scan, "entered").mode, Some(0o300));
    assert!(kept(&scan, "z/after.txt"));
    drop(scan);
    // Every other walk fails at each, as it did.
    for (blocked, open) in [("entered", "listed"), ("listed", "entered")] {
        mode(&lab.folder, open, 0o755);
        mode(
            &lab.folder,
            blocked,
            if blocked == "listed" { 0o600 } else { 0o300 },
        );
        let failed = manifest::scan(&lab.folder);
        assert_eq!(
            failed.map(|_| ()).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::PermissionDenied),
            "{blocked}"
        );
    }
    mode(&lab.folder, "listed", 0o755);
    mode(&lab.folder, "entered", 0o755);
}

// M21: a secret path is recorded by its path and identity alone; and another
// name of a secret file, met by the walk before the secret itself, is read only
// after the walk and so never stored: no stored record holds a secret's hash.
#[test]
fn a_secrets_other_name_met_first_is_never_stored() {
    let lab = Lab::new(|folder| {
        write(folder, "sub/.env", "TOKEN=1\n");
        std::fs::hard_link(folder.join("sub/.env"), folder.join("alias.txt")).unwrap();
        write(folder, "plain.txt", "plain\n");
    });
    let scan = lab.scan();
    for path in ["sub/.env", "alias.txt"] {
        let secret = entry(&scan, path);
        assert_eq!(secret.kind, EntryKind::Secret, "{path}");
        assert!(
            secret.digest.is_none() && secret.identity.is_some(),
            "{path}"
        );
    }
    let digest = manifest::hash_bytes(b"TOKEN=1\n");
    assert!(!lab.store.contains(&digest).unwrap(), "never stored");
    assert!(!scan.reused.contains(&digest) && !scan.stored.contains(&digest));
    assert!(kept(&scan, "plain.txt"));
    // A file with another name that is no secret's is read after the walk
    // and kept.
    std::fs::hard_link(lab.folder.join("plain.txt"), lab.folder.join("plain2.txt")).unwrap();
    drop(scan);
    let scan = lab.scan();
    assert!(kept(&scan, "plain.txt") && kept(&scan, "plain2.txt"));
}

// A file under a name the host's own temporaries use, a publish's or a
// restore's, is recorded `OTHER_KIND` and listed, never skipped, so a process
// cannot hide output from undo under one.
#[test]
fn a_temporary_name_never_hides_a_file_from_undo() {
    let lab = Lab::new(|folder| {
        write(folder, ".oath-publish.x", "hidden?\n");
        write(folder, "deep/.oath-restore.y.1", "hidden?\n");
        std::os::unix::fs::symlink("elsewhere", folder.join(".oath-publish.link")).unwrap();
    });
    let scan = lab.scan();
    for path in [".oath-publish.x", "deep/.oath-restore.y.1"] {
        let found = entry(&scan, path);
        assert_eq!(
            (found.kind, found.not_kept),
            (EntryKind::File, Some(NotKept::OtherKind)),
            "{path}"
        );
        assert!(found.identity.is_some());
    }
    assert_eq!(
        not_kept(&scan, ".oath-publish.link"),
        Some(NotKept::OtherKind)
    );
    assert_eq!(scan.not_kept.get(&NotKept::OtherKind), Some(&3));
}

// An unchanged file is judged by its identity and times and never read again,
// its content stored once; a changed one is read; and one whose change time was
// within the tick of the scan that recorded it is read again by the next.
#[test]
fn an_unchanged_file_is_never_read_again() {
    let lab = Lab::new(|folder| {
        for index in 0..10 {
            write(folder, &format!("f{index}.txt"), &format!("{index}\n"));
        }
    });
    let first = lab.scan();
    assert_eq!(first.read, 10);
    assert_eq!(first.stored.len(), 10);
    lab.record(first);
    let second = lab.scan();
    assert_eq!(second.read, 0, "nothing read again");
    assert!(second.stored.is_empty());
    assert_eq!(
        second.reused.len(),
        10,
        "each content checked again at the commit"
    );
    lab.record(second);
    write(&lab.folder, "f3.txt", "changed\n");
    let third = lab.scan();
    assert_eq!(third.read, 1);
    assert_eq!(lab.content(entry(&third, "f3.txt")), b"changed\n");
    lab.record(third);
    // Within the tick of the scan that recorded it, a file is read again,
    // however unchanged.
    let ticking = ScanBounds {
        tick: Duration::from_secs(3600),
        ..bounds()
    };
    let fourth = lab.scan_within(ticking, UndoPaths::none());
    assert_eq!(fourth.read, 10);
    assert!(fourth.stored.is_empty(), "read again, stored once");
    drop(fourth);
    // A cache that names an older scan is set aside: every file read once.
    std::fs::remove_dir_all(lab.world.dir.path().join("state/restore-cache")).unwrap();
    let fifth = lab.scan();
    assert_eq!(fifth.read, 10);
    lab.record(fifth);
    // A clock stepped back, so every change time is before the scan the
    // cache names: a changed file is still told by its identity.
    let cache = lab
        .world
        .dir
        .path()
        .join(format!("state/restore-cache/{}.json", lab.root));
    let mut written: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&cache).unwrap()).unwrap();
    written["started_nanos"] = serde_json::json!(i64::MAX / 2);
    std::fs::write(&cache, serde_json::to_vec(&written).unwrap()).unwrap();
    write(&lab.folder, "f3.txt", "and again\n");
    let sixth = lab.scan();
    assert_eq!(sixth.read, 1);
    assert_eq!(lab.content(entry(&sixth, "f3.txt")), b"and again\n");
}

// A scan's reused content gone from the store is read again from the folder,
// through handles, and staged as what it was.
#[test]
fn a_reused_content_is_read_again_from_the_folder() {
    let lab = Lab::new(|folder| write(folder, "a/b.txt", "again\n"));
    let scan = lab.scan();
    let digest = manifest::hash_bytes(b"again\n");
    let staged = scan.restage(&digest).unwrap().expect("still in the folder");
    assert_eq!(staged.digest(), &digest);
    write(&lab.folder, "a/b.txt", "moved on\n");
    assert!(
        scan.restage(&digest).unwrap().is_none(),
        "never other content"
    );
}

// A `.gitignore` that is a FIFO in a repository is judged on its handle and Git
// is not asked: the scan ends at once, no `git` left, with no Git judgment;
// every directory it could not judge is measured, a large untracked one stored
// not at all, while every path `HEAD` tracks is kept as any.
#[test]
fn a_scan_without_git_judgment_stores_nothing_it_could_not_judge() {
    let lab = Lab::new(|folder| {
        write(folder, ".gitignore", "node_modules/\n");
        write(folder, "src/main.rs", "fn main() {}\n");
        committed(folder);
        std::fs::remove_file(folder.join(".gitignore")).unwrap();
        fifo(&folder.join(".gitignore"));
        for index in 0..30 {
            write(folder, &format!("node_modules/p{index}/index.js"), "x\n");
        }
        write(folder, "notes/new.md", "untracked, small\n");
    });
    let small = ScanBounds {
        ignored_directory_entries: 20,
        ..bounds()
    };
    let started = std::time::Instant::now();
    let scan = lab.scan_within(small, UndoPaths::none());
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(common::no_git_left_naming(lab.world.dir.path()));
    assert!(
        matches!(&scan.ignore, IgnoreJudgment::Unanswered { why } if why.contains(".gitignore")),
        "{:?}",
        scan.ignore
    );
    assert_eq!(scan.coverage, RestoreCoverage::Partial);
    assert_eq!(
        not_kept(&scan, "node_modules"),
        Some(NotKept::IgnoreUnanswered)
    );
    assert!(
        paths(&scan)
            .iter()
            .all(|path| !path.starts_with("node_modules/")),
        "nothing of it recorded or stored"
    );
    assert!(!lab.store.contains(&manifest::hash_bytes(b"x\n")).unwrap());
    assert!(kept(&scan, "src/main.rs"), "tracked, kept as any");
    assert!(kept(&scan, "notes/new.md"), "untracked within the bound");
    assert!(
        scan.left_out
            .iter()
            .any(|left| left.path == "node_modules" && left.entries == 21)
    );
    // And a host with no Git judges nothing in a repository.
    drop(scan);
    let without = Lab::with_git(false, |folder| {
        write(folder, "src/main.rs", "fn main() {}\n");
        committed(folder);
        for index in 0..30 {
            write(folder, &format!("big/f{index}"), "y\n");
        }
    });
    let scan = without.scan_within(small, UndoPaths::none());
    assert!(matches!(scan.ignore, IgnoreJudgment::Unanswered { .. }));
    assert_eq!(not_kept(&scan, "big"), Some(NotKept::IgnoreUnanswered));
    assert!(
        !without
            .store
            .contains(&manifest::hash_bytes(b"y\n"))
            .unwrap()
    );
}

// A folder within a repository is judged by the enclosing repository's rules,
// its paths asked from the repository's top, a path `HEAD` tracks never
// ignored; a loose ignored file kept, and an ignored directory within its bound
// kept whole.
#[test]
fn a_folder_within_a_repository_is_judged_by_the_enclosing_repositorys_rules() {
    let world_dir = common::tempdir().unwrap();
    let top = world_dir.path().join("repo");
    write(
        &top,
        ".gitignore",
        "*.log\nbuild/\nvendor/\n/sub/anchored.txt\n",
    );
    write(&top, "sub/keep.log", "tracked though ignored\n");
    write(&top, "sub/src.rs", "src\n");
    write(
        &top,
        "sub/vendor/keep.txt",
        "tracked in an ignored directory\n",
    );
    git_at(&top, &["init", "-q"]);
    git_at(&top, &["add", "-A"]);
    git_at(&top, &["add", "-f", "sub/keep.log", "sub/vendor/keep.txt"]);
    git_at(&top, &["commit", "-q", "-m", "base"]);
    let lab = Lab::new(|folder| {
        std::fs::remove_dir(folder).unwrap();
        std::os::unix::fs::symlink(top.join("sub"), folder).unwrap();
    });
    write(&lab.folder, "run.log", "loose\n");
    write(&lab.folder, "anchored.txt", "anchored\n");
    write(&lab.folder, "notes.md", "notes\n");
    write(&lab.folder, "build/out.o", "built\n");
    for index in 0..30 {
        write(&lab.folder, &format!("build/big/o{index}"), "o\n");
        write(&lab.folder, &format!("vendor/v{index}"), "v\n");
    }
    let small = ScanBounds {
        ignored_directory_entries: 20,
        ..bounds()
    };
    let scan = lab.scan_within(small, UndoPaths::none());
    assert_eq!(scan.ignore, IgnoreJudgment::Judged);
    assert!(kept(&scan, "src.rs"));
    assert!(kept(&scan, "keep.log"), "tracked, never ignored");
    assert!(kept(&scan, "run.log"), "a loose ignored file is kept");
    assert_eq!(not_kept(&scan, "build"), Some(NotKept::Ignored));
    assert!(
        scan.left_out
            .iter()
            .any(|left| left.path == "build" && left.why == NotKept::Ignored)
    );
    // An ignored directory holding a path `HEAD` tracks is entered as any,
    // its untracked entries judged one by one.
    assert_eq!(entry(&scan, "vendor").not_kept, None);
    assert!(kept(&scan, "vendor/keep.txt"));
    assert!(
        kept(&scan, "vendor/v0"),
        "loose ignored, within the aggregate"
    );
    drop(scan);
    // Each path is asked from the repository's top: an anchored pattern
    // there reaches the folder's file.
    let none_ignored = ScanBounds {
        ignored_entries: 0,
        ..small
    };
    let scan = lab.scan_within(none_ignored, UndoPaths::none());
    assert_eq!(not_kept(&scan, "anchored.txt"), Some(NotKept::Ignored));
    assert!(kept(&scan, "notes.md"));
    lab.record(scan);
    // An ignore file above the folder changed: its verdicts asked again.
    write(
        &top,
        ".gitignore",
        "*.log\nbuild/\nvendor/\n/sub/anchored.txt\n*.md\n",
    );
    let scan = lab.scan_within(none_ignored, UndoPaths::none());
    assert_eq!(not_kept(&scan, "notes.md"), Some(NotKept::Ignored));
    drop(scan);
    // Shrunk within its bound, it is left as it was last measured for a
    // day after its change time moved, and then measured again and kept
    // whole.
    std::fs::remove_dir_all(lab.folder.join("build/big")).unwrap();
    let scan = lab.scan_within(small, UndoPaths::none());
    assert_eq!(not_kept(&scan, "build"), Some(NotKept::Ignored));
    drop(scan);
    let a_day_on = ScanBounds {
        remeasure_after: Duration::ZERO,
        ..small
    };
    let scan = lab.scan_within(a_day_on, UndoPaths::none());
    assert!(kept(&scan, "build/out.o"), "within its bound, kept whole");
}

// **[Q3]**: a folder in no repository keeps everything within its bounds,
// however a repository would ignore it; the person's `exclude` narrows it; what
// did not fit the folder's bound is named with the directory holding it; and a
// repository nested in it is judged by its own rules from its own top.
#[test]
fn a_folder_in_no_repository_keeps_everything_within_its_bounds() {
    let lab = Lab::new(|folder| {
        for index in 0..40 {
            write(
                folder,
                &format!("target/o{index}"),
                &format!("{index:04}\n"),
            );
        }
        write(folder, "src/lib.rs", "lib\n");
        write(folder, "cache/blob", "excluded\n");
        write(folder, "nested/.gitignore", "out/\n");
        write(folder, "nested/kept.rs", "kept\n");
        committed(&folder.join("nested"));
        for index in 0..30 {
            write(folder, &format!("nested/out/x{index}"), "out\n");
        }
    });
    let small = ScanBounds {
        ignored_directory_entries: 20,
        ..bounds()
    };
    let undo = UndoPaths::new(&[], &["cache/".to_owned()]).unwrap();
    let scan = lab.scan_within(small, undo.clone());
    assert_eq!(scan.ignore, IgnoreJudgment::NoRepository);
    assert!((0..40).all(|index| kept(&scan, &format!("target/o{index}"))));
    assert!(kept(&scan, "src/lib.rs"));
    assert_eq!(not_kept(&scan, "cache"), Some(NotKept::Excluded));
    assert!(scan.state.get("cache/blob").is_none());
    assert!(kept(&scan, "nested/kept.rs"));
    assert_eq!(not_kept(&scan, "nested/out"), Some(NotKept::Ignored));
    assert_eq!(scan.coverage, RestoreCoverage::Whole);
    drop(scan);
    // Past the folder's bound, nothing more is stored, and the directory
    // holding most of what was left is named.
    let bounded = ScanBounds {
        folder_bytes: 100,
        ..small
    };
    let fresh = Lab::new(|folder| {
        for index in 0..40 {
            write(
                folder,
                &format!("target/o{index}"),
                &format!("{index:04}\n"),
            );
        }
    });
    let scan = fresh.scan_within(bounded, UndoPaths::none());
    let left: Vec<_> = (0..40)
        .filter(|index| not_kept(&scan, &format!("target/o{index}")) == Some(NotKept::FolderBound))
        .collect();
    assert_eq!(left.len(), 20, "100 bytes hold twenty files of five");
    assert_eq!(scan.coverage, RestoreCoverage::Partial);
    assert!(scan.left_out.iter().any(|left| left.path == "target"
        && left.why == NotKept::FolderBound
        && left.entries == 20));
    assert_eq!(scan.stored_bytes, 100);
}

// A file larger than the most a change set carries is not kept, `TOO_LARGE`;
// one at it is.
#[test]
fn a_file_past_the_file_bound_is_never_kept() {
    let lab = Lab::new(|folder| {
        std::fs::write(folder.join("at.bin"), vec![1u8; 1024]).unwrap();
        std::fs::write(folder.join("past.bin"), vec![2u8; 1025]).unwrap();
    });
    let scan = lab.scan_within(
        ScanBounds {
            file_bytes: 1024,
            ..bounds()
        },
        UndoPaths::none(),
    );
    assert!(kept(&scan, "at.bin"));
    let past = entry(&scan, "past.bin");
    assert_eq!(past.not_kept, Some(NotKept::TooLarge));
    assert_eq!(past.size, Some(1025));
    assert!(
        !lab.store
            .contains(&manifest::hash_bytes(&[2u8; 1025]))
            .unwrap()
    );
    assert_eq!(
        scan.coverage,
        RestoreCoverage::Whole,
        "the exception"
    );
}

// A folder of more kept entries than the walk judges is partial at every scan,
// past the same entries each time; the directories it did not finish are named,
// and nothing past the bound is taken for absent.
#[test]
fn a_folder_past_the_walks_entries_is_partial_past_the_same_entries_each_scan() {
    let lab = Lab::new(|folder| {
        for index in 0..30 {
            write(folder, &format!("a/f{index:02}"), "a\n");
            write(folder, &format!("b/f{index:02}"), "b\n");
        }
    });
    let few = ScanBounds {
        walk: oath_execution::isolation::walk::Bounds {
            entries: 45,
            ..bounds().walk
        },
        ..bounds()
    };
    let first = lab.scan_within(few, UndoPaths::none());
    assert!(first.cut());
    assert_eq!(first.coverage, RestoreCoverage::Partial);
    assert_eq!(not_kept(&first, "b"), Some(NotKept::PastBound));
    assert!(
        first
            .left_out
            .iter()
            .any(|left| left.path == "b" && left.why == NotKept::PastBound)
    );
    assert!(!restore::reached(&first.state, first.cut(), "b/f29"));
    assert!(
        !restore::reached(&first.state, first.cut(), "c"),
        "nor at the root"
    );
    assert!(restore::reached(&first.state, first.cut(), "a/gone"));
    let reached = paths(&first);
    lab.record(first);
    let second = lab.scan_within(few, UndoPaths::none());
    assert_eq!(paths(&second), reached, "past the same entries");
    assert!(
        second
            .not_kept
            .get(&NotKept::PastBound)
            .is_some_and(|n| *n >= 2)
    );
}

// An ignored directory past its bound is left whole, named with its size as far
// as it was measured; one within is kept whole; loose ignored files and many
// small ignored directories are kept to the aggregate bound in the walk's order
// and the rest named by the directories holding them; a tracked file Git's
// rules would ignore is kept as any; and `include` and `exclude` each win.
#[test]
fn what_git_ignores_is_kept_within_the_owners_bounds() {
    let lab = Lab::new(|folder| {
        write(folder, "tracked.o", "tracked\n");
        committed(folder);
        write(
            folder,
            ".gitignore",
            "*.o\n__pycache__/\nbig/\nsmall/\n.toolstate/\n",
        );
        for index in 0..21 {
            write(folder, &format!("big/e{index:02}"), "big\n");
        }
        for index in 0..20 {
            write(folder, &format!("small/e{index:02}"), "small\n");
        }
        for index in 0..8 {
            write(folder, &format!("objs/f{index}.o"), &format!("o{index}\n"));
        }
        for index in 0..6 {
            write(
                folder,
                &format!("py/m{index}/__pycache__/c.pyc"),
                &format!("c{index}\n"),
            );
        }
        for index in 0..30 {
            write(folder, &format!(".toolstate/h{index}"), "handoff\n");
        }
    });
    let bounded = ScanBounds {
        ignored_directory_entries: 20,
        ignored_entries: 15,
        ..bounds()
    };
    let scan = lab.scan_within(bounded, UndoPaths::none());
    assert_eq!(scan.ignore, IgnoreJudgment::Judged);
    assert_eq!(not_kept(&scan, "big"), Some(NotKept::Ignored));
    let big = scan
        .left_out
        .iter()
        .find(|left| left.path == "big")
        .unwrap();
    assert_eq!(big.entries, 21, "as far as the measure went");
    assert_eq!(not_kept(&scan, ".toolstate"), Some(NotKept::Ignored));
    assert!(kept(&scan, "tracked.o"), "tracked, never ignored");
    // In the walk's order: `small/` itself, the eight loose `*.o`, then
    // two entries for each cache, to fifteen; past it, the rest are left
    // and named by the directories holding them.
    assert!(entry(&scan, "small").not_kept.is_none());
    let objects: Vec<_> = (0..8)
        .map(|index| kept(&scan, &format!("objs/f{index}.o")))
        .collect();
    assert_eq!(objects, vec![true; 8]);
    let caches: Vec<bool> = (0..6)
        .map(|index| {
            scan.state
                .get(&format!("py/m{index}/__pycache__/c.pyc"))
                .is_some_and(|e| e.not_kept.is_none())
        })
        .collect();
    assert_eq!(caches, [true, true, true, false, false, false]);
    assert_eq!(not_kept(&scan, "py/m3/__pycache__"), Some(NotKept::Ignored));
    assert_eq!(not_kept(&scan, "small/e00"), Some(NotKept::Ignored));
    let small = scan
        .left_out
        .iter()
        .find(|left| left.path == "small")
        .unwrap();
    assert_eq!((small.why, small.entries), (NotKept::Ignored, 20));
    assert!(
        scan.left_out
            .iter()
            .any(|left| left.path == "py/m3" && left.why == NotKept::Ignored),
        "{:?}",
        scan.left_out
    );
    assert_eq!(scan.coverage, RestoreCoverage::Whole, "left by the rule");
    drop(scan);
    // `include` keeps the person's handoffs past every bound; `exclude`
    // leaves a path, winning where both match.
    let undo = UndoPaths::new(
        &[".toolstate/".to_owned()],
        &["tracked.o".to_owned(), ".toolstate/h0".to_owned()],
    )
    .unwrap();
    let scan = lab.scan_within(bounded, undo);
    assert!((1..30).all(|index| kept(&scan, &format!(".toolstate/h{index}"))));
    assert_eq!(not_kept(&scan, ".toolstate/h0"), Some(NotKept::Excluded));
    assert_eq!(not_kept(&scan, "tracked.o"), Some(NotKept::Excluded));
}

// Git's verdicts are kept beside the identity of every ignore file it read for
// them, and asked again when one changes.
#[test]
fn an_ignore_file_changed_since_is_asked_again() {
    let lab = Lab::new(|folder| {
        write(folder, ".gitignore", "*.tmp\n");
        write(folder, "sub/.gitignore", "\n");
        committed(folder);
    });
    write(&lab.folder, "sub/a.log", "a\n");
    write(&lab.folder, "b.log", "b\n");
    write(&lab.folder, "c.md", "c\n");
    let bounded = ScanBounds {
        ignored_entries: 0,
        ..bounds()
    };
    let first = lab.scan_within(bounded, UndoPaths::none());
    assert!(kept(&first, "sub/a.log") && kept(&first, "b.log"));
    lab.record(first);
    write(&lab.folder, "sub/.gitignore", "*.log\n");
    let second = lab.scan_within(bounded, UndoPaths::none());
    assert_eq!(not_kept(&second, "sub/a.log"), Some(NotKept::Ignored));
    assert!(kept(&second, "b.log"));
    lab.record(second);
    write(&lab.folder, ".gitignore", "*.tmp\n*.log\n");
    let third = lab.scan_within(bounded, UndoPaths::none());
    assert_eq!(not_kept(&third, "b.log"), Some(NotKept::Ignored));
    assert!(kept(&third, "c.md"));
    lab.record(third);
    // The repository's `info/exclude` changed: asked again.
    write(&lab.folder, ".git/info/exclude", "*.md\n");
    let fourth = lab.scan_within(bounded, UndoPaths::none());
    assert_eq!(not_kept(&fourth, "c.md"), Some(NotKept::Ignored));
    lab.record(fourth);
    // An ignore file gone is a change too.
    std::fs::remove_file(lab.folder.join(".git/info/exclude")).unwrap();
    let fifth = lab.scan_within(bounded, UndoPaths::none());
    assert!(kept(&fifth, "c.md"));
}

// Inside an ignored directory kept whole, every directory counts toward the
// aggregate as every file does.
#[test]
fn a_directory_inside_a_kept_ignored_one_counts_toward_the_aggregate() {
    let lab = Lab::new(|folder| {
        write(folder, "src.rs", "s\n");
        committed(folder);
        write(folder, ".gitignore", "build/\n");
        for index in 1..=3 {
            write(folder, &format!("build/d{index}/f"), &format!("{index}\n"));
        }
    });
    let scan = lab.scan_within(
        ScanBounds {
            ignored_entries: 4,
            ..bounds()
        },
        UndoPaths::none(),
    );
    // `build/` and its three directories are the four; their files left.
    for index in 1..=3 {
        assert_eq!(entry(&scan, &format!("build/d{index}")).not_kept, None);
        assert_eq!(
            not_kept(&scan, &format!("build/d{index}/f")),
            Some(NotKept::Ignored)
        );
    }
}

// Below the disk floor a scan stores no new content, `DISK_FLOOR`, and its
// point is partial.
#[test]
fn below_the_disk_floor_a_scan_stores_nothing_new() {
    let lab = Lab::new(|folder| write(folder, "a.txt", "a\n"));
    let scan = lab.scan_within(
        ScanBounds {
            disk_floor: u64::MAX / 2,
            ..bounds()
        },
        UndoPaths::none(),
    );
    assert_eq!(not_kept(&scan, "a.txt"), Some(NotKept::DiskFloor));
    assert!(scan.stored.is_empty());
    assert_eq!(scan.coverage, RestoreCoverage::Partial);
}

// Step 1: a scan takes the folder's publish lock, so a publish holding it holds
// the scan until it ends; and the lock of every recorded folder overlapping it.
#[test]
fn a_scan_beside_a_publish_waits_for_it() {
    let lab = Lab::new(|folder| write(folder, "sub/a.txt", "a\n"));
    let sub = lab
        .service
        .open_root(&lab.folder.join("sub"), Some(&by(&lab.world)))
        .unwrap()
        .id;
    let locks = lab.world.dir.path().join("state/publish-locks");
    for held in [lab.root, sub] {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(locks.join(format!("{held}.lock")))
            .unwrap();
        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive).unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        let (service, root) = (&lab.service, lab.root);
        std::thread::scope(|scope| {
            scope.spawn(move || {
                let scan = service
                    .scan_folder(&ScanRequest {
                        bounds: bounds(),
                        ..ScanRequest::new(root)
                    })
                    .unwrap();
                let _ = done.send(scan.state.len());
            });
            assert!(
                finished.recv_timeout(Duration::from_millis(400)).is_err(),
                "the scan waits on {held}'s publish lock"
            );
            drop(file);
            assert!(finished.recv_timeout(Duration::from_secs(20)).is_ok());
        });
    }
    // Its own locks, scan and publish, are held until it is let go.
    let mut scan = lab.scan();
    assert!(scan.release().is_some_and(|held| held.folders().len() == 2));
}

// The scan's bounds are provisional numbers.
#[test]
fn the_hosts_scan_bounds_are_the_memos_provisional_numbers() {
    let host = ScanBounds::HOST;
    assert_eq!(host.walk, oath_execution::isolation::walk::Bounds::HOST);
    assert_eq!(host.walk.entries, 200_000);
    assert_eq!(host.walk.bytes, 4 << 30);
    assert_eq!(host.walk.time, Duration::from_secs(60));
    assert_eq!(host.resumed_time, Duration::from_secs(15));
    assert_eq!(host.walk_for(true).time, Duration::from_secs(15));
    assert_eq!(host.walk_for(false).time, Duration::from_secs(60));
    assert_eq!(host.file_bytes, 64 << 20);
    assert_eq!(host.ignored_directory_entries, 2_000);
    assert_eq!(host.ignored_directory_bytes, 64 << 20);
    assert_eq!(host.ignored_entries, 10_000);
    assert_eq!(host.ignored_bytes, 256 << 20);
    assert_eq!(host.folder_bytes, 4 << 30);
    assert_eq!(restore::FOLDER_BOUND, 4 << 30);
    assert_eq!(host.disk_floor, 1 << 30);
    assert_eq!(host.remeasure_after, Duration::from_secs(86_400));
    assert_eq!(host.tick, Duration::from_secs(1));
    assert_eq!(oath_core::restore::MAX_LEFT_OUT_NAMED, 10);
}

// An ignored directory's measure counts toward the walk's entries, so a folder
// whose measures and walk pass the bound together is cut short, as one whose
// walk alone passed it would be.
#[test]
fn an_ignored_directorys_measure_counts_toward_the_walks_entries() {
    let lab = Lab::new(|folder| {
        write(folder, ".gitignore", "kept/\n");
        committed(folder);
        for index in 0..20 {
            write(folder, &format!("kept/e{index:02}"), "k\n");
        }
    });
    // The walk alone judges 22 entries, within 30; with the measure's 20
    // it passes them.
    let bounded = ScanBounds {
        walk: oath_execution::isolation::walk::Bounds {
            entries: 30,
            ..bounds().walk
        },
        ..bounds()
    };
    let scan = lab.scan_within(bounded, UndoPaths::none());
    assert!(scan.cut(), "{:?}", scan.not_kept);
    drop(scan);
    let roomy = ScanBounds {
        walk: oath_execution::isolation::walk::Bounds {
            entries: 50,
            ..bounds().walk
        },
        ..bounds()
    };
    let scan = lab.scan_within(roomy, UndoPaths::none());
    assert!(!scan.cut());
    assert!(kept(&scan, "kept/e19"));
}

// Step 1: a scan is taken in a folder's root alone, never in a view, and only
// under its own folder's locks.
#[test]
fn a_scan_is_taken_in_a_folders_root_alone_and_under_its_locks() {
    let lab = Lab::with_git(false, |folder| write(folder, "a.txt", "a\n"));
    let view = lab
        .service
        .create_view(
            lab.root,
            oath_core::workspace::WorkspaceMode::OverlayRw,
            None,
            &by(&lab.world),
        )
        .unwrap();
    let refused = lab.service.scan_folder(&ScanRequest {
        bounds: bounds(),
        ..ScanRequest::new(view.id)
    });
    assert!(
        matches!(
            refused,
            Err(oath_execution::isolation::WorkspaceError::Refused { .. })
        ),
        "{refused:?}"
    );
    let other = lab
        .service
        .open_root(&lab.outside, Some(&by(&lab.world)))
        .unwrap()
        .id;
    let locks = lab.service.lock_folder(other).unwrap();
    let refused = lab.service.scan_folder_holding(
        locks,
        &ScanRequest {
            bounds: bounds(),
            ..ScanRequest::new(lab.root)
        },
    );
    assert!(
        matches!(
            refused,
            Err(oath_execution::isolation::WorkspaceError::Refused { .. })
        ),
        "{refused:?}"
    );
    let locks = lab.service.lock_folder(lab.root).unwrap();
    assert!(
        lab.service
            .scan_folder_holding(
                locks,
                &ScanRequest {
                    bounds: bounds(),
                    ..ScanRequest::new(lab.root)
                },
            )
            .is_ok()
    );
}

// The host's cache is never authoritative: one naming any scan but the folder's
// latest, one set aside for a scan recorded with no state, and one for another
// folder's record are never trusted, and the next scan reads every file once.
#[test]
fn a_cache_naming_any_scan_but_the_latest_is_never_trusted() {
    let lab = Lab::new(|folder| {
        for index in 0..5 {
            write(folder, &format!("f{index}"), &format!("{index}\n"));
        }
    });
    let first = lab.scan();
    lab.record(first);
    assert_eq!(lab.scan().read, 0, "the cache names the latest scan");
    // A later scan recorded without the cache told: it names an older one.
    let later = lab.scan();
    lab.record_unremembered(later);
    assert_eq!(lab.scan().read, 5);
    // Told, then told again of a scan with no state: set aside.
    let told = lab.scan();
    let mut row = lab.record(told);
    assert_eq!(lab.scan().read, 0);
    let scan = lab.scan();
    row.state_digest = None;
    lab.service.remember_scan(&scan, &row).unwrap();
    drop(scan);
    assert_eq!(lab.scan().read, 5);
    // Another folder's record is refused.
    let scan = lab.scan();
    let mut row = lab.record(scan);
    row.workspace_id = lab.world.workspace_id;
    let scan = lab.scan();
    assert!(lab.service.remember_scan(&scan, &row).is_err());
    // A record of another scan's entries is not trusted.
    let mut row = lab.record(scan);
    row.entries += 1;
    let scan = lab.scan();
    lab.service.remember_scan(&scan, &row).unwrap();
    drop(scan);
    assert_eq!(lab.scan().read, 5);
}

// The walk's bytes are spent on what it reads: past them a file is
// `PAST_BOUND`, never kept, and the point is cut short.
#[test]
fn a_folder_past_the_walks_bytes_is_partial() {
    let lab = Lab::new(|folder| {
        write(folder, "a", "123456\n");
        write(folder, "b", "123456\n");
    });
    let few = ScanBounds {
        walk: oath_execution::isolation::walk::Bounds {
            bytes: 10,
            ..bounds().walk
        },
        ..bounds()
    };
    let scan = lab.scan_within(few, UndoPaths::none());
    assert!(kept(&scan, "a"));
    assert_eq!(not_kept(&scan, "b"), Some(NotKept::PastBound));
    assert!(scan.cut());
    assert_eq!(scan.coverage, RestoreCoverage::Partial);
}

// A folder with no Git judgment is partial, however little it left: the point
// says it had none.
#[test]
fn a_repository_with_no_git_judgment_is_partial_however_little_it_left() {
    let lab = Lab::with_git(false, |folder| {
        write(folder, "src/main.rs", "fn main() {}\n");
        committed(folder);
    });
    let scan = lab.scan();
    assert!(matches!(scan.ignore, IgnoreJudgment::Unanswered { .. }));
    assert!(kept(&scan, "src/main.rs"), "within the bound");
    assert_eq!(scan.coverage, RestoreCoverage::Partial);
}

// What Git ignores is kept to the aggregate's bytes too, and past the bound the
// rest are left whatever their size; and a file the person includes is kept
// past it.
#[test]
fn the_aggregate_bound_holds_its_bytes_and_leaves_every_one_after() {
    let lab = Lab::new(|folder| {
        write(folder, "src.rs", "s\n");
        committed(folder);
        write(folder, ".gitignore", "*.o\n");
        std::fs::write(folder.join("a_big.o"), vec![b'x'; 100]).unwrap();
        write(folder, "b.o", "b\n");
        write(folder, "c.o", "c\n");
    });
    let bounded = ScanBounds {
        ignored_bytes: 50,
        ..bounds()
    };
    let scan = lab.scan_within(bounded, UndoPaths::new(&["c.o".to_owned()], &[]).unwrap());
    assert_eq!(not_kept(&scan, "a_big.o"), Some(NotKept::Ignored));
    assert_eq!(
        not_kept(&scan, "b.o"),
        Some(NotKept::Ignored),
        "the rest are left"
    );
    assert!(kept(&scan, "c.o"), "included");
    assert!(kept(&scan, "src.rs"));
    drop(scan);
    // A file past the most a file is kept at counts for none of it.
    let scan = lab.scan_within(
        ScanBounds {
            file_bytes: 60,
            ..bounded
        },
        UndoPaths::none(),
    );
    assert_eq!(not_kept(&scan, "a_big.o"), Some(NotKept::TooLarge));
    assert!(kept(&scan, "b.o") && kept(&scan, "c.o"));
}

/// Run `/bin/sh -c script` in a real bubblewrap sandbox over the lab's
/// folder, mounted writable, as an agent's `exec` runs: what leaves the
/// sandbox's mount points behind in a folder with no repository.
fn launch_in(lab: &Lab, script: &str) {
    use std::sync::Arc;

    use oath_execution::capability::process::{ExecRequest, LocalProcess, ProcessCapability as _};
    use oath_execution::{BubblewrapBackend, CapabilityContext, ProcessSupervisor, WorkspaceRoot};
    use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};

    let world = &lab.world;
    let artifacts: Arc<dyn ArtifactStore> = Arc::new(
        LocalCasArtifactStore::open(
            world.dir.path().join("launch-artifacts"),
            Arc::clone(&world.db),
            world.clock.clone(),
        )
        .unwrap(),
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let backend = BubblewrapBackend::locate();
    if let Err(refusal) = runtime.block_on(oath_execution::sandbox::SandboxBackend::probe(&backend))
    {
        panic!(
            "this host cannot build the sandbox this test needs ({:?}: {}). \
             Install bubblewrap; the test fails rather than skips.",
            refusal.reason, refusal.detail
        );
    }
    let supervisor = Arc::new(ProcessSupervisor::new(
        Arc::new(backend),
        Arc::clone(&world.writer),
        world.clock.clone(),
        artifacts,
    ));
    let grants = [
        "process.exec",
        "filesystem.read",
        "filesystem.write",
        "filesystem.create",
        "filesystem.delete",
        "filesystem.rename",
    ];
    let process = LocalProcess::new(
        WorkspaceRoot::open(&lab.folder).unwrap(),
        Arc::new(world.broker(grants.iter().map(|g| world.host_grant(g)).collect())),
        supervisor,
    );
    let context = CapabilityContext {
        principal_id: world.principal_id,
        agent_id: world.agent_id,
        task_id: world.task_id,
        session_id: world.session_id,
        workspace_id: world.workspace_id,
        operation: None,
    };
    let outcome = runtime
        .block_on(process.exec(
            &context,
            &ExecRequest {
                elevation: Default::default(),
                argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
                cwd: None,
                timeout_ms: Some(30_000),
            },
        ))
        .unwrap();
    assert_eq!(outcome.exit_code, Some(0), "{outcome:?}");
}

// **[Q3]**, and the defect the milestone's found: a sandbox launched in a
// folder with no repository leaves an empty `.git` (and `.oath`) there as its
// mount point, which Git ignores when it looks for a repository. The scan's
// look agrees: the folder is still in no repository, scanned whole, every
// untracked path kept, nothing `IGNORE_UNANSWERED`.
#[test]
fn a_folder_a_sandbox_ran_in_is_still_in_no_repository() {
    let lab = Lab::new(|folder| {
        write(folder, "src/lib.rs", "lib\n");
        write(folder, "node_modules/x/index.js", "x\n");
    });
    launch_in(&lab, "echo made > /workspace/made.txt");
    let git = lab.folder.join(".git");
    assert!(git.is_dir(), "the launch left its mount point");
    assert_eq!(std::fs::read_dir(&git).unwrap().count(), 0, "an empty one");
    let scan = lab.scan();
    assert_eq!(scan.ignore, IgnoreJudgment::NoRepository);
    assert_eq!(scan.coverage, RestoreCoverage::Whole);
    for path in ["src/lib.rs", "node_modules/x/index.js", "made.txt"] {
        assert!(kept(&scan, path), "{path}");
    }
    assert!(!scan.not_kept.contains_key(&NotKept::IgnoreUnanswered));
    drop(scan);
    // A second launch and a later scan the same: the point is not partial
    // at every span after the first command.
    launch_in(&lab, "true");
    let scan = lab.scan();
    assert_eq!(scan.coverage, RestoreCoverage::Whole);
    assert_eq!(scan.ignore, IgnoreJudgment::NoRepository);
}

// **[Q3]**: an empty `.git` and an invalid one (a `.git` file naming nothing, a
// `.git` directory missing what makes one) each leave the folder in no
// repository, kept whole, and a repository nested in a folder in none is judged
// by its own rules only where its `.git` makes it one; a valid `.git` makes the
// folder a repository Git judges, its large ignored output left.
#[test]
fn only_a_valid_git_makes_a_folder_a_repository() {
    let small = ScanBounds {
        ignored_directory_entries: 2,
        ..bounds()
    };
    let three = |folder: &Path, dir: &str| {
        for index in 0..3 {
            write(folder, &format!("{dir}/o{index}"), "o\n");
        }
    };
    type Make<'a> = &'a dyn Fn(&Path);
    let cases: [(&str, Make<'_>); 3] = [
        ("empty", &|git: &Path| std::fs::create_dir(git).unwrap()),
        ("a file naming nothing", &|git: &Path| {
            std::fs::write(git, "not a pointer\n").unwrap();
        }),
        ("a directory missing objects", &|git: &Path| {
            std::fs::create_dir_all(git.join("refs")).unwrap();
            std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        }),
    ];
    for (what, make) in cases {
        let lab = Lab::new(|folder| {
            write(folder, ".gitignore", "out/\n");
            three(folder, "out");
            write(folder, "src/lib.rs", "lib\n");
            make(&folder.join(".git"));
            write(folder, "vendor/.gitignore", "gen/\n");
            three(folder, "vendor/gen");
            make(&folder.join("vendor/.git"));
        });
        let scan = lab.scan_within(small, UndoPaths::none());
        assert_eq!(scan.ignore, IgnoreJudgment::NoRepository, "{what}");
        assert_eq!(scan.coverage, RestoreCoverage::Whole, "{what}");
        for path in ["out/o0", "out/o2", "src/lib.rs", "vendor/gen/o1"] {
            assert!(kept(&scan, path), "{what}: {path}");
        }
    }
    let lab = Lab::new(|folder| {
        write(folder, ".gitignore", "out/\n");
        write(folder, "src/lib.rs", "lib\n");
        committed(folder);
        three(folder, "out");
    });
    let scan = lab.scan_within(small, UndoPaths::none());
    assert_eq!(scan.ignore, IgnoreJudgment::Judged);
    assert!(kept(&scan, "src/lib.rs"));
    assert_eq!(not_kept(&scan, "out"), Some(NotKept::Ignored));
}
