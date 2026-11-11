//! A restore's plan, over recorded spans and folders built for each.
//!
//! Each span is recorded as the milestone's one: a scan of the folder before it
//! and one after, each stored, and its change list the paths both reached that
//! differ, each with the writer the test says. The plan is then made from the
//! spans and a walk of the folder now: every disposition and each rule across
//! spans, what is left and said, and that computing it writes nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use crate::common::restore_lab::{Lab, bounds, committed, write};
use oath_core::restore::{
    ChangeListEntry, ChangeWriter, EntryKind, NotKept, PlanEntry, PlanNames, RestoreDisposition,
};
use oath_execution::isolation::restore::plan::{FolderPlan, FolderPlanRequest, PlanSpan};
use oath_execution::isolation::restore::{ScanBounds, ScanRequest, UndoPaths, reached};
use oath_store::restore::ScanState;

/// A folder's state as a recorded scan saw it.
struct Seen {
    state: ScanState,
    cut: bool,
}

/// Scan the lab's folder within `bounds` and record the scan, as a restore
/// point's taking or close does.
fn seen_within(lab: &Lab, bounds: ScanBounds) -> Seen {
    let scan = lab.scan_within(bounds, UndoPaths::none());
    let seen = Seen {
        state: scan.state.clone(),
        cut: scan.cut(),
    };
    lab.record(scan);
    seen
}

fn seen(lab: &Lab) -> Seen {
    seen_within(lab, bounds())
}

/// A span's change list, as the fifth unit computes one: each path both
/// scans reached whose entry differs or stands in one alone, its writer
/// as `writer` says.
fn span(label: &str, found: &Seen, left: &Seen, writer: &dyn Fn(&str) -> ChangeWriter) -> PlanSpan {
    let paths: BTreeSet<&str> = found
        .state
        .iter()
        .map(|(path, _)| path)
        .chain(left.state.iter().map(|(path, _)| path))
        .collect();
    let mut changes = Vec::new();
    for path in paths {
        if !reached(&found.state, found.cut, path) || !reached(&left.state, left.cut, path) {
            continue;
        }
        let (was, now) = (found.state.get(path), left.state.get(path));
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
    PlanSpan {
        point_id: oath_core::ids::RestorePointId::generate(),
        label: label.to_owned(),
        changes,
    }
}

fn agent(_: &str) -> ChangeWriter {
    ChangeWriter::FileTool
}

/// The plan of `spans`, newest first, over the lab's folder now.
fn plan_with(lab: &Lab, spans: &[PlanSpan], names: PlanNames, diff: bool) -> FolderPlan {
    lab.service
        .plan_folder(&request(lab, spans, names, diff, bounds()), None)
        .unwrap()
}

/// What a plan of `spans` asks, its walk of the folder now within
/// `bounds`.
fn request(
    lab: &Lab,
    spans: &[PlanSpan],
    names: PlanNames,
    diff: bool,
    bounds: ScanBounds,
) -> FolderPlanRequest {
    FolderPlanRequest {
        look: ScanRequest {
            workspace_id: lab.root,
            bounds,
            resumed: false,
            undo: UndoPaths::none(),
        },
        pass_by: Vec::new(),
        spans: spans.to_vec(),
        names,
        instruction_names: vec!["AGENTS.md".to_owned()],
        diff,
    }
}

/// The plan of `spans` within `bounds`, with `names`.
fn plan_within(lab: &Lab, spans: &[PlanSpan], names: PlanNames, bounds: ScanBounds) -> FolderPlan {
    lab.service
        .plan_folder(&request(lab, spans, names, false, bounds), None)
        .unwrap()
}

fn plan(lab: &Lab, spans: &[PlanSpan]) -> FolderPlan {
    plan_with(lab, spans, PlanNames::default(), false)
}

fn at<'p>(plan: &'p FolderPlan, path: &str) -> &'p PlanEntry {
    plan.entries
        .iter()
        .find(|entry| entry.path == path)
        .unwrap_or_else(|| {
            panic!(
                "{path} is not in the plan: {:?}",
                plan.entries.iter().map(|e| &e.path).collect::<Vec<_>>()
            )
        })
}

fn disposition(plan: &FolderPlan, path: &str) -> RestoreDisposition {
    at(plan, path).disposition
}

fn names(overwrite: &[&str], include: &[&str], leave: &[&str]) -> PlanNames {
    let set = |paths: &[&str]| paths.iter().map(|p| (*p).to_owned()).collect();
    PlanNames {
        overwrite: set(overwrite),
        include: set(include),
        leave: set(leave),
    }
}

fn chmod(folder: &Path, path: &str, mode: u32) {
    std::fs::set_permissions(folder.join(path), std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Make the folder what `plan` writes: each removal deepest first, then
/// each entry shallowest first, from the restore store's content; as a
/// restore of it would leave the folder, for the composition tests.
fn apply(lab: &Lab, plan: &FolderPlan) {
    let written: Vec<&PlanEntry> = plan.entries.iter().filter(|e| e.written()).collect();
    let mut removals: Vec<&&PlanEntry> = written.iter().filter(|e| e.now.is_some()).collect();
    removals.sort_by_key(|e| std::cmp::Reverse(e.path.matches('/').count()));
    for entry in removals {
        let path = lab.folder.join(&entry.path);
        let keep_directory = entry.now.as_ref().map(|n| n.kind) == Some(EntryKind::Directory)
            && entry.becomes.as_ref().map(|b| b.kind) == Some(EntryKind::Directory);
        if keep_directory {
            continue;
        }
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() => std::fs::remove_dir(&path).unwrap(),
            Ok(_) => std::fs::remove_file(&path).unwrap(),
            Err(_) => {}
        }
    }
    for entry in &written {
        let Some(becomes) = &entry.becomes else {
            continue;
        };
        let path = lab.folder.join(&entry.path);
        match becomes.kind {
            EntryKind::Directory => {
                std::fs::create_dir_all(&path).unwrap();
            }
            EntryKind::File => {
                std::fs::write(&path, lab.content(becomes)).unwrap();
            }
            EntryKind::Link => {
                std::os::unix::fs::symlink(becomes.link_target.as_ref().unwrap(), &path).unwrap();
            }
            other => panic!("nothing of kind {other:?} is written"),
        }
        if let Some(mode) = becomes.mode {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }
}

/// What stands at each path of `folder`, by kind, bits and content or
/// target: what two ways of undoing must leave alike.
fn folder_state(folder: &Path) -> BTreeMap<String, (String, u32, Vec<u8>)> {
    use std::os::unix::fs::MetadataExt as _;
    let mut out = BTreeMap::new();
    let mut stack = vec![folder.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for found in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = found.path();
            let relative = path.strip_prefix(folder).unwrap().display().to_string();
            if relative == ".git" || relative.starts_with(".git/") {
                continue;
            }
            let meta = std::fs::symlink_metadata(&path).unwrap();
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
            } else {
                ("file", std::fs::read(&path).unwrap())
            };
            out.insert(relative, (kind.to_owned(), meta.mode() & 0o7777, content));
        }
    }
    out
}

// First check: a turn that modified, created, deleted and renamed tracked and
// untracked files, changed a mode, replaced a link and turned a file into a
// directory is planned back whole, each path to the entry the span found, and
// the difference of its text files carried when asked.
#[test]
fn a_turns_every_change_is_planned_back() {
    let lab = Lab::new(|folder| {
        write(folder, "src/lib.rs", "pub fn one() {}\n");
        write(folder, "docs/a.md", "a guide\n");
        write(folder, "run.sh", "echo run\n");
        write(folder, "data", "a file\n");
        std::os::unix::fs::symlink("src/lib.rs", folder.join("link")).unwrap();
        write(folder, "hard.txt", "one content, two names\n");
        write(folder, "AGENTS.md", "the person's instructions\n");
        std::fs::hard_link(folder.join("hard.txt"), folder.join("hard2.txt")).unwrap();
        committed(folder);
        write(folder, "notes.txt", "untracked notes\n");
    });
    chmod(&lab.folder, "run.sh", 0o644);
    let found = seen(&lab);
    let original = folder_state(&lab.folder);
    let folder = &lab.folder;
    write(folder, "src/lib.rs", "pub fn two() {}\n");
    write(folder, "src/new.rs", "new\n");
    write(folder, "AGENTS.md", "the agent's instructions\n");
    std::fs::remove_file(folder.join("docs/a.md")).unwrap();
    std::fs::rename(folder.join("notes.txt"), folder.join("notes2.txt")).unwrap();
    chmod(folder, "run.sh", 0o755);
    std::fs::remove_file(folder.join("link")).unwrap();
    std::os::unix::fs::symlink("docs", folder.join("link")).unwrap();
    std::fs::remove_file(folder.join("data")).unwrap();
    write(folder, "data/inside.txt", "now a directory\n");
    // Written in place, as every name of it shows.
    std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(folder.join("hard.txt"))
        .and_then(|mut file| std::io::Write::write_all(&mut file, b"changed in place\n"))
        .unwrap();
    let left = seen(&lab);
    let before = found.state.clone();
    let plan = plan_with(
        &lab,
        &[span("turn 1", &found, &left, &agent)],
        PlanNames::default(),
        true,
    );
    for path in [
        "src/lib.rs",
        "src/new.rs",
        "docs/a.md",
        "notes.txt",
        "notes2.txt",
        "run.sh",
        "link",
        "data",
        "data/inside.txt",
        "hard.txt",
        "hard2.txt",
        "AGENTS.md",
    ] {
        let entry = at(&plan, path);
        assert_eq!(
            entry.disposition,
            RestoreDisposition::Restore,
            "{path}: {entry:?}"
        );
        assert_eq!(entry.becomes.as_ref(), before.get(path), "{path}");
    }
    assert_eq!(
        at(&plan, "run.sh").becomes.as_ref().unwrap().mode,
        Some(0o644)
    );
    assert_eq!(
        at(&plan, "link")
            .becomes
            .as_ref()
            .unwrap()
            .link_target
            .as_deref(),
        Some("src/lib.rs")
    );
    assert_eq!(
        at(&plan, "data").becomes.as_ref().unwrap().kind,
        EntryKind::File
    );
    assert!(
        at(&plan, "AGENTS.md").instruction,
        "an instruction file is marked"
    );
    assert!(!at(&plan, "src/lib.rs").instruction);
    for name in ["hard.txt", "hard2.txt"] {
        assert!(
            at(&plan, name)
                .note
                .as_deref()
                .unwrap()
                .contains("another name"),
            "a file with another name no longer shares it, and the plan says so"
        );
    }
    let diff = plan.diff.as_deref().unwrap();
    assert!(
        diff.contains("-pub fn two() {}") && diff.contains("+pub fn one() {}"),
        "{diff}"
    );
    // Made, the folder is as it was before the turn, path for path.
    apply(&lab, &plan);
    assert_eq!(folder_state(&lab.folder), original);
}

// Second check: a file the person changed after the turn is `CHANGED_SINCE` and
// left, and written only when the person names it to be overwritten.
#[test]
fn a_file_changed_since_is_left_unless_named() {
    let lab = Lab::new(|folder| {
        write(folder, "notes.txt", "the person's notes\n");
        write(folder, "back.txt", "as it was\n");
    });
    let found = seen(&lab);
    write(&lab.folder, "notes.txt", "the agent's edit\n");
    write(&lab.folder, "back.txt", "the agent's edit\n");
    let left = seen(&lab);
    // The person puts one back themselves: already as it was.
    write(&lab.folder, "back.txt", "as it was\n");
    write(
        &lab.folder,
        "notes.txt",
        "the person's edit after the turn\n",
    );
    let spans = [span("turn 1", &found, &left, &agent)];
    let plan = plan(&lab, &spans);
    let entry = at(&plan, "notes.txt");
    assert_eq!(entry.disposition, RestoreDisposition::ChangedSince);
    assert!(entry.note.as_deref().unwrap().contains("since turn 1"));
    assert_eq!(disposition(&plan, "back.txt"), RestoreDisposition::Already);
    assert!(!at(&plan, "back.txt").written());
    let named = plan_with(&lab, &spans, names(&["notes.txt"], &[], &[]), false);
    assert_eq!(
        disposition(&named, "notes.txt"),
        RestoreDisposition::Restore
    );
    assert_eq!(
        at(&named, "notes.txt").becomes.as_ref(),
        found.state.get("notes.txt")
    );
}

// Rule 2: a change none of the session's own writers made is `NOT_THE_AGENTS`,
// its writer given, for each of the four, and written only when the person
// includes it; and every change by one of the session's own four is put back.
#[test]
fn a_change_by_none_of_the_sessions_writers_is_left_unless_included() {
    let others = [
        ("published.txt", ChangeWriter::PersonPublish),
        ("other.txt", ChangeWriter::OtherSession),
        ("mode", ChangeWriter::Host),
        ("person.txt", ChangeWriter::None),
    ];
    let own = [
        ("patched.txt", ChangeWriter::FileTool),
        ("set.txt", ChangeWriter::ChangeSet),
        ("ran.txt", ChangeWriter::Process),
        ("restored.txt", ChangeWriter::Restore),
    ];
    let lab = Lab::new(|folder| {
        for (path, _) in others.iter().chain(&own) {
            if *path == "mode" {
                std::fs::create_dir(folder.join(path)).unwrap();
            } else {
                write(folder, path, "before\n");
            }
        }
    });
    chmod(&lab.folder, "mode", 0o700);
    let found = seen(&lab);
    for (path, _) in others.iter().chain(&own) {
        if *path == "mode" {
            chmod(&lab.folder, path, 0o755);
        } else {
            write(&lab.folder, path, "after\n");
        }
    }
    let left = seen(&lab);
    let writers: BTreeMap<&str, ChangeWriter> = others.iter().chain(&own).copied().collect();
    let spans = [span("turn 1", &found, &left, &|path| writers[path])];
    let plan = plan(&lab, &spans);
    for (path, writer) in others {
        let entry = at(&plan, path);
        assert_eq!(
            entry.disposition,
            RestoreDisposition::NotTheAgents,
            "{path}"
        );
        assert_eq!(entry.writer, Some(writer), "{path}");
    }
    for (path, _) in own {
        assert_eq!(
            disposition(&plan, path),
            RestoreDisposition::Restore,
            "{path}"
        );
    }
    assert_eq!(
        at(&plan, "ran.txt").writer,
        Some(ChangeWriter::Process),
        "the residual named"
    );
    let included = plan_with(&lab, &spans, names(&[], &["published.txt"], &[]), false);
    assert_eq!(
        disposition(&included, "published.txt"),
        RestoreDisposition::Restore
    );
    assert_eq!(
        disposition(&included, "other.txt"),
        RestoreDisposition::NotTheAgents
    );
}

// A classified path or an editor's settings is `PROTECTED` and written only
// when included; a path within a directory Git takes as a repository, or making
// one, is `REPOSITORY` and never written; a nested repository the span deleted
// comes back as its working files alone, the plan saying its `.git` does not; a
// secret path and a content not kept are `NOT_KEPT`; and a present content the
// restore's own point could not keep is `NOT_REDOABLE`, written only when named
// to be overwritten and then said to be beyond any redo.
#[test]
fn what_the_restore_must_not_write_is_left_and_said() {
    let small = ScanBounds {
        file_bytes: 64,
        ..bounds()
    };
    let lab = Lab::new(|folder| {
        write(folder, ".vscode/settings.json", "{}\n");
        write(folder, "bare/HEAD", "ref: refs/heads/main\n");
        write(folder, "bare/config", "[core]\n");
        std::fs::create_dir_all(folder.join("bare/objects")).unwrap();
        std::fs::create_dir_all(folder.join("bare/refs")).unwrap();
        write(folder, "vendor/lib/a.c", "int a;\n");
        committed(&folder.join("vendor/lib"));
        write(folder, ".env", "TOKEN=one\n");
        write(folder, "huge.bin", &"x".repeat(100));
        write(folder, "grown.bin", "small\n");
        write(folder, "pipe", "a file before the turn\n");
        write(folder, "dead/HEAD", "ref: refs/heads/main\n");
        write(folder, "dead/objects/info", "\n");
        write(folder, "dead/refs/heads", "\n");
        write(
            folder,
            "token.txt",
            "a token the rules once took for secret\n",
        );
    });
    let found = seen_within(&lab, small);
    let folder = &lab.folder;
    write(folder, ".vscode/settings.json", "{\"agent\": true}\n");
    write(folder, "bare/config", "[core] changed\n");
    std::fs::remove_dir_all(folder.join("vendor")).unwrap();
    write(folder, ".env", "TOKEN=two\n");
    write(folder, "huge.bin", &"y".repeat(100));
    write(folder, "grown.bin", &"z".repeat(100));
    std::fs::remove_dir_all(folder.join("dead")).unwrap();
    std::fs::remove_file(folder.join("pipe")).unwrap();
    crate::common::restore_lab::fifo(&folder.join("pipe"));
    let left = seen_within(&lab, small);
    let mut turned = span("turn 1", &found, &left, &agent);
    // A path a span's scan recorded as secret, the rules since changed, and
    // a path the rules take for secret now that the span's scans recorded
    // as a file, since removed: each never put back.
    let kept_file = found.state.get("grown.bin").unwrap().clone();
    let secret = oath_core::restore::EntryState {
        kind: EntryKind::Secret,
        mode: None,
        size: None,
        digest: None,
        link_target: None,
        identity: kept_file.identity,
        not_kept: Some(NotKept::Secret),
    };
    turned.changes.push(ChangeListEntry {
        path: "token.txt".to_owned(),
        found: Some(found.state.get("token.txt").unwrap().clone()),
        left: Some(secret),
        writer: ChangeWriter::FileTool,
    });
    turned.changes.push(ChangeListEntry {
        path: "old.pem".to_owned(),
        found: Some(kept_file),
        left: None,
        writer: ChangeWriter::FileTool,
    });
    turned.changes.sort_by(|a, b| a.path.cmp(&b.path));
    let spans = [turned];
    let plan = plan_within(&lab, &spans, PlanNames::default(), small);
    assert_eq!(
        disposition(&plan, ".vscode/settings.json"),
        RestoreDisposition::Protected
    );
    for path in ["token.txt", "old.pem"] {
        let entry = at(&plan, path);
        assert_eq!(entry.disposition, RestoreDisposition::NotKept, "{path}");
        assert_eq!(entry.not_kept, Some(NotKept::Secret), "{path}");
    }
    // Putting back what the span removed would make a repository again.
    assert_eq!(
        disposition(&plan, "dead/HEAD"),
        RestoreDisposition::Repository
    );
    let pipe = at(&plan, "pipe");
    assert_eq!(pipe.disposition, RestoreDisposition::NotRedoable);
    assert_eq!(pipe.not_kept, Some(NotKept::OtherKind));
    let repository = at(&plan, "bare/config");
    assert_eq!(repository.disposition, RestoreDisposition::Repository);
    assert!(repository.note.as_deref().unwrap().contains("bare"));
    for path in ["vendor", "vendor/lib", "vendor/lib/a.c"] {
        assert_eq!(
            disposition(&plan, path),
            RestoreDisposition::Restore,
            "{path}"
        );
    }
    assert!(
        at(&plan, "vendor/lib")
            .note
            .as_deref()
            .unwrap()
            .contains(".git"),
        "a nested repository's .git does not come back, and the plan says so"
    );
    let secret = at(&plan, ".env");
    assert_eq!(secret.disposition, RestoreDisposition::NotKept);
    assert_eq!(secret.not_kept, Some(NotKept::Secret));
    assert!(secret.becomes.as_ref().is_none_or(|b| b.digest.is_none()));
    let large = at(&plan, "huge.bin");
    assert_eq!(large.disposition, RestoreDisposition::NotKept);
    assert_eq!(large.not_kept, Some(NotKept::TooLarge));
    let unredoable = at(&plan, "grown.bin");
    assert_eq!(unredoable.disposition, RestoreDisposition::NotRedoable);
    assert_eq!(unredoable.not_kept, Some(NotKept::TooLarge));
    let named = lab
        .service
        .plan_folder(
            &FolderPlanRequest {
                look: ScanRequest {
                    workspace_id: lab.root,
                    bounds: small,
                    resumed: false,
                    undo: UndoPaths::none(),
                },
                pass_by: Vec::new(),
                spans: spans.to_vec(),
                names: names(
                    &["grown.bin", "bare/config"],
                    &[".vscode/settings.json"],
                    &[],
                ),
                instruction_names: Vec::new(),
                diff: false,
            },
            None,
        )
        .unwrap();
    assert_eq!(
        disposition(&named, "grown.bin"),
        RestoreDisposition::Restore
    );
    assert!(
        at(&named, "grown.bin")
            .note
            .as_deref()
            .unwrap()
            .contains("redo")
    );
    assert_eq!(
        disposition(&named, ".vscode/settings.json"),
        RestoreDisposition::Restore
    );
    assert_eq!(
        disposition(&named, "bare/config"),
        RestoreDisposition::Repository,
        "no name writes within a repository"
    );
}

// Rule 1: a change made between two spans that both changed a path, a person's
// edit while the turn waited, is `CHANGED_SINCE`, the gap named, and never
// overwritten unless named; and a span whose writer for the path was not the
// session's own makes it `NOT_THE_AGENTS` whatever the other spans' writers.
#[test]
fn a_change_between_two_spans_is_never_overwritten() {
    let lab = Lab::new(|folder| {
        write(folder, "gap.txt", "A\n");
        write(folder, "mixed.txt", "A\n");
        write(folder, "whole.txt", "A\n");
    });
    let first_found = seen(&lab);
    write(&lab.folder, "gap.txt", "B\n");
    write(&lab.folder, "mixed.txt", "B\n");
    write(&lab.folder, "whole.txt", "B\n");
    let first_left = seen(&lab);
    // The turn waits; the person edits one file.
    write(&lab.folder, "gap.txt", "the person's C\n");
    let second_found = seen(&lab);
    write(&lab.folder, "gap.txt", "D\n");
    write(&lab.folder, "mixed.txt", "C\n");
    write(&lab.folder, "whole.txt", "C\n");
    let second_left = seen(&lab);
    let spans = [
        span(
            "turn 1 (after a wait)",
            &second_found,
            &second_left,
            &|path| {
                if path == "mixed.txt" {
                    ChangeWriter::None
                } else {
                    ChangeWriter::FileTool
                }
            },
        ),
        span("turn 1", &first_found, &first_left, &agent),
    ];
    let plan = plan(&lab, &spans);
    let gap = at(&plan, "gap.txt");
    assert_eq!(gap.disposition, RestoreDisposition::ChangedSince);
    let note = gap.note.as_deref().unwrap();
    assert!(
        note.contains("between turn 1 and turn 1 (after a wait)"),
        "{note}"
    );
    let mixed = at(&plan, "mixed.txt");
    assert_eq!(mixed.disposition, RestoreDisposition::NotTheAgents);
    assert_eq!(mixed.writer, Some(ChangeWriter::None));
    // Unbroken and the session's own: put back to what the oldest span
    // found, in one write.
    let whole = at(&plan, "whole.txt");
    assert_eq!(whole.disposition, RestoreDisposition::Restore);
    assert_eq!(whole.becomes.as_ref(), first_found.state.get("whole.txt"));
    let named = plan_with(&lab, &spans, names(&["gap.txt"], &[], &[]), false);
    assert_eq!(disposition(&named, "gap.txt"), RestoreDisposition::Restore);
    assert_eq!(
        at(&named, "gap.txt").becomes.as_ref(),
        first_found.state.get("gap.txt")
    );
}

// A path the person names to be left is `LEFT` whatever it would otherwise be,
// put back, changed since or protected alike.
#[test]
fn a_path_named_to_be_left_is_never_written() {
    let lab = Lab::new(|folder| {
        write(folder, "a.txt", "a\n");
        write(folder, "b.txt", "b\n");
        write(folder, ".vscode/tasks.json", "{}\n");
    });
    let found = seen(&lab);
    for path in ["a.txt", "b.txt", ".vscode/tasks.json"] {
        write(&lab.folder, path, "changed\n");
    }
    let left = seen(&lab);
    write(&lab.folder, "b.txt", "changed again\n");
    let spans = [span("turn 1", &found, &left, &agent)];
    let plan = plan_with(
        &lab,
        &spans,
        names(
            &["b.txt"],
            &[".vscode/tasks.json"],
            &["a.txt", "b.txt", ".vscode/tasks.json"],
        ),
        false,
    );
    for path in ["a.txt", "b.txt", ".vscode/tasks.json"] {
        assert_eq!(disposition(&plan, path), RestoreDisposition::Left, "{path}");
        assert!(!at(&plan, path).written());
    }
}

// `NOT_EMPTIED`: a directory the plan would remove, or change into a file,
// while the folder now holds anything under it the plan does not remove is left
// with everything under it, the plan naming how many it holds and the first: a
// secret path, a protected path, a path named to be left, a file the person
// added, and a nested repository's `.git`, which every walk passes by and no
// plan names. One holding only what the plan removes is removed.
#[test]
fn a_directory_holding_what_the_restore_must_not_remove_is_left() {
    type Make = fn(&Path);
    let cases: [(&str, Make, &str); 5] = [
        (
            "a secret",
            |f| write(f, "deploy/.kube/config", "token\n"),
            "deploy/.kube",
        ),
        (
            "a protected path",
            |f| write(f, "deploy/.vscode/x.json", "{}\n"),
            "deploy/.vscode",
        ),
        ("a path left", |_| {}, "deploy/run.sh"),
        ("the person's file", |_| {}, "deploy/notes.txt"),
        (
            "a nested repository's .git",
            |f| {
                write(f, "deploy/gen/a.txt", "a\n");
                committed(&f.join("deploy/gen"));
            },
            "deploy/gen",
        ),
    ];
    for (what, during, first) in cases {
        let lab = Lab::new(|folder| write(folder, "keep.txt", "keep\n"));
        let found = seen(&lab);
        write(&lab.folder, "deploy/run.sh", "run\n");
        during(&lab.folder);
        let left = seen(&lab);
        if what == "the person's file" {
            write(&lab.folder, "deploy/notes.txt", "added after the turn\n");
        }
        let leave: &[&str] = if what == "a path left" {
            &["deploy/run.sh"]
        } else {
            &[]
        };
        let plan = plan_with(
            &lab,
            &[span("turn 1", &found, &left, &agent)],
            names(&[], &[], leave),
            false,
        );
        let deploy = at(&plan, "deploy");
        assert_eq!(deploy.disposition, RestoreDisposition::NotEmptied, "{what}");
        let note = deploy.note.as_deref().unwrap();
        assert!(
            note.contains(&format!("the first {first}")),
            "{what}: {note}"
        );
        if what == "a secret" {
            // The directory within names what it holds itself, and holds
            // its parent in turn.
            let kube = at(&plan, "deploy/.kube");
            assert_eq!(kube.disposition, RestoreDisposition::NotEmptied);
            assert!(
                kube.note
                    .as_deref()
                    .unwrap()
                    .contains("the first deploy/.kube/config"),
                "{kube:?}"
            );
        }
        assert!(
            plan.entries
                .iter()
                .filter(|entry| entry.path.starts_with("deploy/"))
                .all(|entry| !entry.written()),
            "{what}: nothing under it is written"
        );
    }
    // One holding only what the plan removes is removed, deepest first.
    let lab = Lab::new(|folder| write(folder, "keep.txt", "keep\n"));
    let found = seen(&lab);
    write(&lab.folder, "gen/sub/a.txt", "a\n");
    write(&lab.folder, "gen/b.txt", "b\n");
    let left = seen(&lab);
    let plan = plan(&lab, &[span("turn 1", &found, &left, &agent)]);
    for path in ["gen", "gen/sub", "gen/sub/a.txt", "gen/b.txt"] {
        assert_eq!(
            disposition(&plan, path),
            RestoreDisposition::Restore,
            "{path}"
        );
        assert!(at(&plan, path).becomes.is_none(), "{path} is removed");
    }
}

// A path whose directory would not stand as a directory once the plan is made
// is left, since nothing can be put back under it, until the directory is put
// back too.
#[test]
fn nothing_is_put_back_under_a_directory_left_as_no_directory() {
    let lab = Lab::new(|folder| write(folder, "dir/a.txt", "a\n"));
    let found = seen(&lab);
    std::fs::remove_dir_all(lab.folder.join("dir")).unwrap();
    let left = seen(&lab);
    write(
        &lab.folder,
        "dir",
        "the person's file where the directory was\n",
    );
    let spans = [span("turn 1", &found, &left, &agent)];
    let plan = plan(&lab, &spans);
    assert_eq!(disposition(&plan, "dir"), RestoreDisposition::ChangedSince);
    let under = at(&plan, "dir/a.txt");
    assert_eq!(under.disposition, RestoreDisposition::ChangedSince);
    assert!(
        under
            .note
            .as_deref()
            .unwrap()
            .contains("would not stand as a directory")
    );
    let named = plan_with(&lab, &spans, names(&["dir"], &[], &[]), false);
    assert_eq!(disposition(&named, "dir"), RestoreDisposition::Restore);
    assert_eq!(
        disposition(&named, "dir/a.txt"),
        RestoreDisposition::Restore
    );
}

// Composition: undoing the latest turn twice leaves what restoring to before
// the second-latest leaves, path for path; and an undo followed by its redo,
// the restore's own span reversed, leaves the folder as before both.
#[test]
fn undoing_twice_is_restoring_to_before_and_a_redo_puts_an_undo_back() {
    let build = |folder: &Path| {
        write(folder, "a.txt", "A0\n");
        write(folder, "b.txt", "B0\n");
    };
    let turns = |lab: &Lab| {
        let t1_found = seen(lab);
        write(&lab.folder, "a.txt", "A1\n");
        write(&lab.folder, "c.txt", "C1\n");
        let t1_left = seen(lab);
        let t2_found = seen(lab);
        write(&lab.folder, "a.txt", "A2\n");
        std::fs::remove_file(lab.folder.join("b.txt")).unwrap();
        write(&lab.folder, "c.txt", "C2\n");
        let t2_left = seen(lab);
        (
            span("turn 1", &t1_found, &t1_left, &agent),
            span("turn 2", &t2_found, &t2_left, &agent),
        )
    };
    // Restoring to before turn 1 in one plan.
    let once = Lab::new(build);
    let (t1, t2) = turns(&once);
    apply(&once, &plan(&once, &[t2.clone(), t1.clone()]));
    let before_both = folder_state(&once.folder);
    // Undoing turn 2, then turn 1.
    let twice = Lab::new(build);
    let (t1, t2) = turns(&twice);
    apply(&twice, &plan(&twice, std::slice::from_ref(&t2)));
    apply(&twice, &plan(&twice, std::slice::from_ref(&t1)));
    assert_eq!(folder_state(&twice.folder), before_both, "path for path");
    // An undo, its own span recorded, then its redo.
    let redo = Lab::new(build);
    let (_, t2) = turns(&redo);
    let after_turns = folder_state(&redo.folder);
    let own_found = seen(&redo);
    apply(&redo, &plan(&redo, std::slice::from_ref(&t2)));
    let own_left = seen(&redo);
    let own = span("restore 1", &own_found, &own_left, &|_| {
        ChangeWriter::Restore
    });
    let redone = plan(&redo, std::slice::from_ref(&own));
    assert!(
        redone.entries.iter().all(|entry| entry.written()),
        "{redone:?}"
    );
    let redo_found = seen(&redo);
    apply(&redo, &redone);
    let redo_left = seen(&redo);
    assert_eq!(folder_state(&redo.folder), after_turns, "as before both");
    // A fresh undo after the redo reads the redo's span, the undo's and the
    // turn's, newest first, unbroken and the session's own, compares the
    // folder with what the redo left and puts back what the turn found.
    let redone_span = span("restore 2", &redo_found, &redo_left, &|_| {
        ChangeWriter::Restore
    });
    let again = plan(&redo, &[redone_span, own, t2.clone()]);
    for change in &t2.changes {
        let entry = at(&again, &change.path);
        assert_eq!(
            entry.disposition,
            RestoreDisposition::Restore,
            "{}",
            change.path
        );
        assert_eq!(entry.becomes, change.found, "{}", change.path);
    }
}

// The digest covers each path's disposition, its entry now and the entry it
// would be given, and the names the person gave: a folder changed since the
// plan, or another name, gives another; the same folder and names, the same.
#[test]
fn a_plans_digest_moves_with_what_it_writes_and_the_names_given() {
    use oath_core::restore::{RestorePlan, RestoreTarget};
    use oath_execution::isolation::restore::plan::plan_digest;
    let lab = Lab::new(|folder| {
        write(folder, "a.txt", "A\n");
        write(folder, "b.txt", "B\n");
    });
    let found = seen(&lab);
    write(&lab.folder, "a.txt", "A2\n");
    write(&lab.folder, "b.txt", "B2\n");
    let left = seen(&lab);
    let spans = [span("turn 1", &found, &left, &agent)];
    let turn_id: oath_core::ids::TurnId = lab.world.ids.next_id();
    let digest_of = |names: PlanNames| {
        let planned = plan_with(&lab, &spans, names.clone(), false);
        plan_digest(&RestorePlan {
            session_id: lab.world.session_id,
            workspace_id: lab.root,
            target: RestoreTarget::Turn { turn_id },
            point_ids: Vec::new(),
            checkpoint_id: None,
            forks_from: None,
            returns_before: None,
            names,
            entries: planned.entries,
            cannot_undo: Vec::new(),
            cannot_undo_unnamed: 0,
            ending: Vec::new(),
            processes: Vec::new(),
            overlapped: Vec::new(),
            filesystem: planned.filesystem,
            may_be_refused: false,
            notes: planned.notes,
            diff: None,
            diff_omitted: 0,
            digest: plan_digest_placeholder(),
        })
    };
    let first = digest_of(PlanNames::default());
    assert_eq!(
        digest_of(PlanNames::default()),
        first,
        "the same folder, the same digest"
    );
    assert_ne!(digest_of(names(&[], &[], &["a.txt"])), first);
    write(&lab.folder, "b.txt", "B3\n");
    assert_ne!(
        digest_of(PlanNames::default()),
        first,
        "a folder changed since the plan"
    );
}

fn plan_digest_placeholder() -> oath_core::artifact::ContentDigest {
    oath_core::artifact::ContentDigest::new(
        oath_core::artifact::DigestAlgorithm::Blake3,
        vec![0; 32],
    )
    .unwrap()
}

/// Every file under `dir` with its bytes, but SQLite's shared-memory index,
/// which a reader writes: what computing a plan must leave as it was.
fn every_byte(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(at) = stack.pop() {
        for found in std::fs::read_dir(&at).unwrap().flatten() {
            let path = found.path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            let relative = path.strip_prefix(dir).unwrap().display().to_string();
            if relative.ends_with("-shm") {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
                out.insert(format!("{relative}/"), Vec::new());
            } else if meta.is_file() {
                out.insert(relative, std::fs::read(&path).unwrap());
            } else {
                out.insert(relative, b"other".to_vec());
            }
        }
    }
    out
}

// Computing a plan records nothing and writes nothing: the folder, the store,
// its restore store and the host's cache are byte for byte as they were,
// however many times it is computed and with its difference.
#[test]
fn computing_a_plan_writes_nothing() {
    let lab = Lab::new(|folder| {
        write(folder, "a.txt", "A\n");
        write(folder, "dir/b.txt", "B\n");
        committed(folder);
    });
    let found = seen(&lab);
    write(&lab.folder, "a.txt", "A2\n");
    write(&lab.folder, "new.txt", "N\n");
    std::fs::remove_file(lab.folder.join("dir/b.txt")).unwrap();
    let left = seen(&lab);
    write(&lab.folder, "unchanged-by-the-turn.txt", "the person's\n");
    let spans = [span("turn 1", &found, &left, &agent)];
    // The folder's lock files stand from its scans: none is made now.
    let before = every_byte(lab.world.dir.path());
    for _ in 0..2 {
        let planned = plan_with(&lab, &spans, names(&["a.txt"], &[], &[]), true);
        assert!(planned.entries.iter().any(PlanEntry::written));
        assert!(planned.diff.is_some());
    }
    assert_eq!(
        every_byte(lab.world.dir.path()),
        before,
        "nothing written anywhere"
    );
}

// A path the walk of the folder now did not reach, under a directory it did not
// enter or past where it stopped, is `NOT_KEPT` and never written, and a
// directory the restore would remove whose contents the walk did not enter is
// left with them, never removed over what no walk saw.
#[test]
fn a_path_the_walk_now_did_not_reach_is_never_written() {
    let small = ScanBounds {
        ignored_directory_entries: 2,
        ..bounds()
    };
    let lab = Lab::new(|folder| {
        write(folder, ".gitignore", "cache/\n");
        write(folder, "src/lib.rs", "lib\n");
        committed(folder);
    });
    let found = seen_within(&lab, small);
    write(&lab.folder, "cache/a.txt", "the turn's\n");
    write(&lab.folder, "top.txt", "the turn's\n");
    let left = seen_within(&lab, small);
    // The ignored directory grows past its bound since: no walk enters it.
    for name in ["b", "c", "d"] {
        write(&lab.folder, &format!("cache/{name}"), "the person's\n");
    }
    let spans = [span("turn 1", &found, &left, &agent)];
    let plan = plan_within(&lab, &spans, PlanNames::default(), small);
    for path in ["cache", "cache/a.txt"] {
        let entry = at(&plan, path);
        assert_eq!(entry.disposition, RestoreDisposition::NotKept, "{path}");
        assert_eq!(entry.not_kept, Some(NotKept::Ignored), "{path}");
    }
    assert_eq!(disposition(&plan, "top.txt"), RestoreDisposition::Restore);
    // A walk now cut short at its first entry reaches nothing at the root.
    let cut = ScanBounds {
        walk: oath_execution::isolation::walk::Bounds {
            entries: 1,
            ..small.walk
        },
        ..small
    };
    let plan = plan_within(&lab, &spans, PlanNames::default(), cut);
    assert!(plan.look.cut);
    assert!(
        plan.notes
            .iter()
            .any(|note| note.contains("did not reach all of it")),
        "{:?}",
        plan.notes
    );
    let top = at(&plan, "top.txt");
    assert_eq!(top.disposition, RestoreDisposition::NotKept);
    assert_eq!(top.not_kept, Some(NotKept::PastBound));
}

// The unified difference of the text files a restore would write is carried
// when asked, each whole file in turn, to 128 KiB, the bytes past it counted; a
// file that is not text is never shown.
#[test]
fn a_plans_difference_shows_text_alone_and_is_bounded() {
    use oath_execution::isolation::restore::plan::MAX_PLAN_DIFF_BYTES;
    let lab = Lab::new(|folder| {
        write(folder, "a.txt", &"a line of the first file\n".repeat(3_000));
        write(
            folder,
            "b.txt",
            &"a line of the second file\n".repeat(3_000),
        );
        std::fs::write(folder.join("a.bin"), [0xff, 0xfe, 0x00, 0x01]).unwrap();
    });
    let found = seen(&lab);
    write(&lab.folder, "a.txt", &"changed\n".repeat(3_000));
    write(&lab.folder, "b.txt", &"changed too\n".repeat(3_000));
    std::fs::write(lab.folder.join("a.bin"), [0xff, 0x00]).unwrap();
    let left = seen(&lab);
    let plan = plan_with(
        &lab,
        &[span("turn 1", &found, &left, &agent)],
        PlanNames::default(),
        true,
    );
    let diff = plan.diff.as_deref().unwrap();
    assert!(diff.len() <= MAX_PLAN_DIFF_BYTES, "{}", diff.len());
    assert!(diff.contains("+a line of the first file"));
    assert!(plan.diff_omitted > 0, "the second file's bytes counted");
    assert!(!diff.contains("a.bin") && !diff.contains("Binary"));
    assert_eq!(disposition(&plan, "a.bin"), RestoreDisposition::Restore);
}

// A file whose name holds a line feed is planned as any file is, but its text
// is never written into the difference, where its name stands raw in the
// headers and a line feed in it would begin a header of its choosing, another
// file's; its bytes are counted among those not shown, and the files after it
// are shown.
#[test]
fn a_path_holding_a_line_feed_is_never_written_into_the_difference() {
    const FORGED: &str = "a\n+++ b/forged.txt\n@@ -0,0 +1 @@\n+forged";
    let lab = Lab::new(|folder| {
        write(folder, FORGED, "first\n");
        write(folder, "z.txt", "z before\n");
    });
    let found = seen(&lab);
    write(&lab.folder, FORGED, "second\n");
    write(&lab.folder, "z.txt", "z after\n");
    let left = seen(&lab);
    let plan = plan_with(
        &lab,
        &[span("turn 1", &found, &left, &agent)],
        PlanNames::default(),
        true,
    );
    assert_eq!(disposition(&plan, FORGED), RestoreDisposition::Restore);
    let diff = plan.diff.as_deref().unwrap();
    assert!(!diff.contains("forged"), "{diff}");
    assert!(
        diff.contains("+++ b/z.txt") && diff.contains("+z before"),
        "{diff}"
    );
    assert!(plan.diff_omitted > 0, "the unshown file's bytes counted");
}

// Step 4: a plan's walk passes by each directory it is asked to, a journal's
// staging directory, recording nothing at or under it; and a directory the plan
// would remove that holds one is left.
#[test]
fn a_directory_the_walk_passes_by_is_never_walked_and_keeps_its_parent() {
    let lab = Lab::new(|folder| write(folder, "keep.txt", "keep\n"));
    let found = seen(&lab);
    write(&lab.folder, "out/a.txt", "the turn's\n");
    // A process's own file under a staging directory's name, which the
    // span's scans recorded and a plan's walk passes by.
    write(&lab.folder, "out/.oath-restore.x/new.0", "a temporary\n");
    let left = seen(&lab);
    let spans = [span("turn 1", &found, &left, &agent)];
    let mut asked = request(&lab, &spans, PlanNames::default(), false, bounds());
    asked.pass_by = vec!["out/.oath-restore.x".to_owned()];
    let plan = lab.service.plan_folder(&asked, None).unwrap();
    assert!(plan.look.passed.contains("out/.oath-restore.x"));
    assert!(
        plan.look
            .state
            .iter()
            .all(|(path, _)| !path.starts_with("out/.oath-restore.x")),
        "nothing at or under it recorded"
    );
    for path in ["out/.oath-restore.x", "out/.oath-restore.x/new.0"] {
        let entry = at(&plan, path);
        assert_eq!(entry.disposition, RestoreDisposition::NotKept, "{path}");
        assert!(!entry.written(), "nothing at or under it is written");
    }
    let out = at(&plan, "out");
    assert_eq!(out.disposition, RestoreDisposition::NotEmptied);
    assert!(out.note.as_deref().unwrap().contains("out/.oath-restore.x"));
}

// A plan's walk holds the folder's locks, so it reads no half-published folder:
// it waits while a publish or a scan holds them, and is refused locks that are
// not its folder's.
#[test]
fn a_plans_walk_holds_its_own_folders_locks() {
    let lab = Lab::new(|folder| write(folder, "a.txt", "a\n"));
    let found = seen(&lab);
    write(&lab.folder, "a.txt", "b\n");
    let left = seen(&lab);
    let spans = [span("turn 1", &found, &left, &agent)];
    // A publish holding the folder's publish lock, let go a moment later.
    let lock = lab
        .world
        .dir
        .path()
        .join("state/publish-locks")
        .join(format!("{}.lock", lab.root));
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock)
        .unwrap();
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let publish = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(500));
        let released = std::time::Instant::now();
        drop(file);
        released
    });
    let planned = plan(&lab, &spans);
    let done = std::time::Instant::now();
    let released = publish.join().unwrap();
    assert!(done >= released, "the walk waited for the folder's locks");
    assert_eq!(planned.entries.len(), 1);
    let other = lab.world.dir.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    let other = lab
        .service
        .open_root(&other, Some(&crate::common::restore_lab::by(&lab.world)))
        .unwrap()
        .id;
    let theirs = lab.service.lock_folder(other).unwrap();
    let refused = lab
        .service
        .plan_folder(
            &request(&lab, &spans, PlanNames::default(), false, bounds()),
            Some(&theirs),
        )
        .unwrap_err();
    assert!(
        refused.to_string().contains("its own folder's locks"),
        "{refused}"
    );
}

// As the milestone's amends the plan: an entry of another kind standing at a
// path now (a FIFO) is `NOT_REDOABLE` whatever `--overwrite` names, the plan
// saying an overwrite cannot reach it, since a scan records one by its kind
// alone, with no identity or mode a look before a write could judge it by.
#[test]
fn an_entry_of_another_kind_is_never_overwritten() {
    let lab = Lab::new(|folder| write(folder, "pipe", "a file before the turn\n"));
    let found = seen(&lab);
    std::fs::remove_file(lab.folder.join("pipe")).unwrap();
    crate::common::restore_lab::fifo(&lab.folder.join("pipe"));
    let left = seen(&lab);
    let spans = [span("turn 1", &found, &left, &agent)];
    for named in [names(&[], &[], &[]), names(&["pipe"], &[], &[])] {
        let plan = plan_with(&lab, &spans, named.clone(), false);
        let pipe = at(&plan, "pipe");
        assert_eq!(
            pipe.disposition,
            RestoreDisposition::NotRedoable,
            "{named:?}"
        );
        assert_eq!(pipe.not_kept, Some(NotKept::OtherKind));
        assert!(
            pipe.note
                .as_deref()
                .unwrap()
                .contains("--overwrite cannot reach it"),
            "{pipe:?}"
        );
        assert!(!pipe.written());
    }
}
