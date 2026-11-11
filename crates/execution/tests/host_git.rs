//! Host Git asked what it ignores, as a co-process, path by path, and every
//! path at once.
//!
//! The ignore files a view's change set is judged with are in
//! `workspace_isolation.rs`; a Git made to stall, which needs a failpoint,
//! is in `handle_races.rs`.

use crate::common;

use std::path::Path;
use std::process::Command;

use oath_execution::isolation::git::{Git, GitError, Unanswered};

fn git(dir: &Path, args: &[&str]) {
    let output = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "init.defaultBranch=main",
            "-c",
            "commit.gpgsign=false",
            // A submodule's clone from a local path, which Git refuses by
            // default since 2.38.1.
            "-c",
            "protocol.file.allow=always",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A repository at `dir` with one commit.
fn repository(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q"]);
    git(dir, &["commit", "-q", "--allow-empty", "-m", "base"]);
}

fn host_git() -> Git {
    Git::find().expect("host Git is installed where the backend looks")
}

// The co-process a restore point's scan asks, one path at a time, each answered
// before the next is asked and with Git still running: a pattern's match, a
// path no pattern matches, a negated pattern's match, which `--verbose` reports
// and which is not ignored, and a directory a directory's pattern matches; then
// several at once, in order; and Git ends as it should once its questions are
// closed.
#[test]
fn check_ignore_answers_each_path_as_it_is_asked() {
    let dir = common::tempdir().unwrap();
    let top = dir.path().join("repo");
    repository(&top);
    std::fs::write(top.join(".gitignore"), "*.o\n!keep.o\nbuild/\n").unwrap();
    std::fs::create_dir_all(top.join("build")).unwrap();
    std::fs::create_dir_all(top.join("src")).unwrap();
    let mut asked = host_git().check_ignore(&top).unwrap();
    for (path, ignored) in [
        ("a.o", true),
        ("a.c", false),
        ("keep.o", false),
        ("build", true),
        ("src", false),
        ("src/deep/b.o", true),
    ] {
        assert_eq!(asked.ask(path).unwrap(), ignored, "{path}");
    }
    assert_eq!(
        asked.ask_all(&["x.o", "y.c", "build"]).unwrap(),
        vec![true, false, true]
    );
    asked.finish().unwrap();
    assert!(common::no_git_left_naming(dir.path()));
}

// Settled it: `--no-index` is kept, so the answer is the ignore rules' alone,
// and a path inside a submodule is answered by the superproject's rules and the
// submodule's own `.gitignore`, which Git without it refuses for every path.
#[test]
fn a_path_inside_a_submodule_is_answered() {
    let dir = common::tempdir().unwrap();
    let sub = dir.path().join("sub");
    repository(&sub);
    std::fs::write(sub.join("f.txt"), "f\n").unwrap();
    git(&sub, &["add", "f.txt"]);
    git(&sub, &["commit", "-q", "-m", "f"]);
    let top = dir.path().join("super");
    repository(&top);
    git(
        &top,
        &["submodule", "add", "-q", sub.to_str().unwrap(), "module"],
    );
    git(&top, &["commit", "-q", "-m", "module"]);
    std::fs::write(top.join(".gitignore"), "*.tmp\n").unwrap();
    std::fs::write(top.join("module/.gitignore"), "*.log\n").unwrap();
    let ignored = host_git()
        .ignored(
            &top,
            &["module/a.log", "module/a.tmp", "module/a.c", "b.tmp"],
        )
        .unwrap();
    assert_eq!(
        ignored.into_iter().collect::<Vec<_>>(),
        vec!["b.tmp", "module/a.log", "module/a.tmp"]
    );
    let mut asked = host_git().check_ignore(&top).unwrap();
    assert!(asked.ask("module/b.log").unwrap());
    assert!(!asked.ask("module/b.c").unwrap());
}

// A path that is not a workspace path, one that could carry a NUL into Git's
// `-z` questions or name its way out, is refused before Git hears it, and the
// co-process goes on.
#[test]
fn a_path_that_is_not_a_workspace_path_is_never_asked() {
    let dir = common::tempdir().unwrap();
    let top = dir.path().join("repo");
    repository(&top);
    let mut asked = host_git().check_ignore(&top).unwrap();
    for path in ["", "a\0b", "../out", "/abs", "a//b", "src/"] {
        assert!(
            matches!(asked.ask(path), Err(GitError::Refused { .. })),
            "{path:?}"
        );
    }
    assert!(!asked.ask("a.c").unwrap());
}

// A co-process whose request was refused for an ignore file asks Git nothing
// more, and every later question is refused too, rather than answered by rules
// it could not judge.
#[test]
fn a_co_process_refused_once_asks_nothing_more() {
    let dir = common::tempdir().unwrap();
    let top = dir.path().join("repo");
    repository(&top);
    std::fs::create_dir_all(top.join("sub")).unwrap();
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        top.join("sub/.gitignore"),
        rustix::fs::Mode::from_raw_mode(0o644),
    )
    .unwrap();
    let mut asked = host_git().check_ignore(&top).unwrap();
    assert!(!asked.ask("a.c").unwrap());
    assert!(matches!(
        asked.ask("sub/x"),
        Err(GitError::Unanswered(Unanswered::NotRegular(place))) if place == "sub/.gitignore"
    ));
    assert!(matches!(asked.ask("b.c"), Err(GitError::Failed { .. })));
    assert!(common::no_git_left_naming(dir.path()));
}
