//! The `GIT_WORKTREE` backend, and running host Git safely.
//!
//! # Host Git never runs what a repository configures
//!
//! A repository can configure Git to run programs: hooks, filter drivers, an
//! fsmonitor, a pager. Any of them would be repository text executing on the
//! host, outside every sandbox, and repository text never gains authority.
//! So every Git command here:
//!
//! - runs with an emptied environment and no system or global configuration,
//!   so nothing but the repository's own configuration is read at all;
//! - overrides that configuration on the command line, which takes precedence
//!   over every file, for the settings that run programs: hooks go to
//!   `/dev/null` and the fsmonitor is off;
//! - never fetches: lazy fetching is off and every transport protocol is
//!   disallowed by the environment, which overrides any `protocol.*` key a
//!   repository sets. A partial clone would otherwise fetch a missing object
//!   from a remote whose URL or upload program the repository names, and that
//!   runs a program;
//! - never looks above the root for a repository. A root whose `.git` is empty
//!   or missing is not its parent's repository, and a root whose repository's
//!   top level is anywhere else is not given a worktree at all;
//! - is one of `rev-parse`, `worktree add --no-checkout`, `ls-tree`,
//!   `cat-file --batch` and `check-ignore`, none of which applies a filter,
//!   runs a hook once hooks are pointed nowhere, or starts a pager.
//!   `check-ignore` reads the view's own ignore files and the repository's
//!   `info/exclude`, and no excludes file the configuration names.
//!
//! # Host Git never holds the host
//!
//! `check-ignore` reads the ignore files of a folder a sandboxed process can
//! write, by name, and blocks opening one that is a FIFO until it is killed. So
//! before Git is asked about a path, every ignore file it would read for it,
//! each `.gitignore` in the directories on the way from the folder's top and
//! the repository's `info/exclude`, is judged on its own handle, opened without
//! following a link and without blocking ([`CheckIgnore`]): one that is not a
//! regular file, or is larger than [`MAX_IGNORE_FILE_BYTES`], and Git is not
//! asked ([`Unanswered`]). Git then runs in a process group of its own, under
//! the system's `timeout` with the whole bound, and the host waits at most its
//! own deadline for each answer ([`IgnoreBounds`]); a Git that does not answer
//! is ended by signalling its whole group, so neither `timeout` nor a Git
//! blocked on a FIFO is left behind. A host where no `timeout` is found on its
//! fixed list runs Git without it, under its own two deadlines alone, the whole
//! bound and each answer's, ending the group itself; there a Git a killed host
//! left blocked on a FIFO stays until the machine ends it, which the host's log
//! says when it finds Git.
//!
//! **The residual**: Git still opens each ignore file by name, so one swapped
//! for a FIFO between the host's judgement and Git's read can block it, which
//! the deadline ends; its reach is which paths Git calls ignored, and no file's
//! content is read into the host.
//!
//! A view's worktree registration is removed by this module, exactly: the
//! registration the view's own `.git` pointer names, and only when that
//! registration points back at the view. `git worktree prune` is never run,
//! because it also forgets the person's own worktrees whose directories happen
//! to be missing.
//!
//! The files of a worktree view are then written by this module from raw blob
//! content, never by a Git checkout, so no `.gitattributes` filter, smudge or
//! text conversion applies. Every path in the tree is checked before anything
//! is written, because a crafted tree object can name `..` where `fsck` would
//! have refused it; and links are created after every regular file, so that no
//! write can pass through one.

use std::collections::{BTreeSet, HashSet};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::{Pid, Signal};

use oath_core::workspace::{check_workspace_path, is_oath_name};

use super::handles::DIRECTORY;

/// Where Git is looked for. A fixed list rather than the daemon's `PATH`, so
/// the program run is the system's, not whatever a session's environment
/// happened to put first.
const CANDIDATES: &[&str] = &["/usr/bin/git", "/bin/git", "/usr/local/bin/git"];

/// Where the system's `timeout`, which bounds every `check-ignore`, is
/// looked for: a fixed list, for the reason Git's is one.
const TIMEOUT_CANDIDATES: &[&str] = &["/usr/bin/timeout", "/bin/timeout", "/usr/local/bin/timeout"];

/// The only transport protocol host Git may use: one that does not exist, so
/// that `GIT_ALLOW_PROTOCOL` allows none.
const NO_PROTOCOL: &str = "oath-no-protocol";

/// The largest ignore file Git is asked to read.
///
/// **Provisional**: 1 MiB. An ignore file a person or a project writes is a few
/// hundred lines; one past this is not, and Git is not asked rather than made
/// to read whatever a process put there.
pub const MAX_IGNORE_FILE_BYTES: u64 = 1024 * 1024;

/// How an ignore file is opened to be judged: never through a link, and
/// without blocking, so a FIFO opens at once and is refused on its handle
/// rather than waited on, as Git would wait.
const IGNORE_FILE: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

/// How long host Git may take to say what it ignores: two bounds, kept
/// apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IgnoreBounds {
    /// The longest one Git runs at all, enforced by the system's `timeout`
    /// around it rather than by the host, so a Git a killed host left ends
    /// too.
    pub whole: Duration,
    /// The longest the host waits for any one answer before it ends Git
    /// with its process group.
    pub answer: Duration,
}

impl IgnoreBounds {
    /// The host's bounds.
    ///
    /// **Provisional**: 70 seconds whole, the 60 a walk of the folder may take
    /// ([`super::walk::Bounds::HOST`]) and ten more, so `timeout` never ends a
    /// Git a live scan still asks; and 10 seconds for one answer, where Git
    /// answers a path from files it has already read in microseconds.
    pub const HOST: Self = Self {
        whole: Duration::from_secs(70),
        answer: Duration::from_secs(10),
    };
}

/// Host Git, found once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Git {
    program: PathBuf,
    /// The system's `timeout`, or `None` where none is on its fixed list:
    /// then the host bounds Git alone (module documentation).
    timeout: Option<PathBuf>,
    /// How long it may take to say what it ignores.
    ignore_bounds: IgnoreBounds,
}

/// Why Git was not asked what it ignores, or gave no answer. Its text names an
/// ignore file by its place in the folder, never its content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unanswered {
    /// An ignore file Git would read is a FIFO, a socket, a device, a
    /// directory or a link: never read, since Git would block opening a
    /// FIFO.
    #[error("the ignore file {0} is not a regular file")]
    NotRegular(String),
    /// An ignore file Git would read is larger than
    /// [`MAX_IGNORE_FILE_BYTES`].
    #[error(
        "the ignore file {path} holds {size} bytes, more than the {} Git is asked to read",
        MAX_IGNORE_FILE_BYTES
    )]
    TooLarge {
        /// Its place in the folder.
        path: String,
        /// Its size.
        size: u64,
    },
    /// An ignore file Git would read could not be judged on its handle.
    #[error("the ignore file {0} could not be judged")]
    Unjudged(String),
    /// Git gave no answer within the host's deadline, and was ended with
    /// its group.
    #[error("host Git did not answer within {0:?}")]
    Deadline(Duration),
    /// Git ran past its whole bound, and `timeout` ended it, or the host
    /// did where there is no `timeout`.
    #[error("host Git ran past its {0:?}")]
    PastBound(Duration),
}

/// Why a Git step failed. Its text never carries Git's own output, which can
/// quote repository content; that goes to the host log.
#[derive(Debug, thiserror::Error)]
pub enum GitError {
    /// Git could not be run, or did not succeed.
    #[error("git {step} failed")]
    Failed {
        /// Which step.
        step: &'static str,
    },
    /// The repository holds something a view cannot be made of.
    #[error("the repository cannot be made into a view: {reason}")]
    Refused {
        /// Why, naming no content.
        reason: String,
    },
    /// Writing the view failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Git was not asked what it ignores, or did not answer.
    #[error(transparent)]
    Unanswered(#[from] Unanswered),
}

/// One entry of `ls-tree -r`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TreeEntry {
    mode: String,
    kind: String,
    object: String,
    path: String,
}

impl Git {
    /// Host Git, if it is installed where this module looks.
    #[must_use]
    pub fn find() -> Option<Self> {
        let program = CANDIDATES
            .iter()
            .map(PathBuf::from)
            .find(|path| path.is_file())?;
        let timeout = TIMEOUT_CANDIDATES
            .iter()
            .map(PathBuf::from)
            .find(|path| path.is_file());
        if timeout.is_none() {
            // The residual a host without `timeout` keeps, said when it
            // finds Git, which every host does as it starts.
            tracing::warn!(
                "no timeout program is on its fixed list: host Git is bounded by the host \
                 alone, and a Git a killed host left blocked on a FIFO stays until the machine \
                 ends it"
            );
        }
        Some(Self {
            program,
            timeout,
            ignore_bounds: IgnoreBounds::HOST,
        })
    }

    /// The same Git, saying what it ignores within `bounds` rather than
    /// [`IgnoreBounds::HOST`]: for a test that shows a Git that stops
    /// answering ended, without waiting the host's bounds out.
    #[must_use]
    pub fn with_ignore_bounds(mut self, bounds: IgnoreBounds) -> Self {
        self.ignore_bounds = bounds;
        self
    }

    /// A Git command against `repo`, with the repository's ability to run
    /// programs taken away (module documentation).
    fn command(&self, repo: &Path) -> Command {
        let mut command = Command::new(&self.program);
        self.configure(&mut command, repo);
        command
    }

    /// A Git command against `repo` as [`Git::command`] makes one, run by
    /// `timeout` with the whole bound where there is one, in a process
    /// group of its own made at its spawn.
    ///
    /// `timeout` runs in the foreground, so it makes no group of its own and
    /// the one the host made holds it and Git from the first instant; at its
    /// bound it kills Git, whose `check-ignore` starts nothing of its own,
    /// and reaps it. With no `timeout`, Git leads the group itself.
    fn bounded_command(&self, repo: &Path) -> Command {
        let mut command = match &self.timeout {
            Some(timeout) => {
                let mut command = Command::new(timeout);
                command
                    .arg("--foreground")
                    .args(["--signal", "KILL"])
                    .arg(format!("{}s", self.ignore_bounds.whole.as_secs_f64()))
                    .arg(&self.program);
                command
            }
            None => Command::new(&self.program),
        };
        self.configure(&mut command, repo);
        command.process_group(0);
        command
    }

    /// Spawn a bounded Git command whose output is read, its group held.
    fn spawn_bounded(
        &self,
        repo: &Path,
        args: &[&str],
        stdin: bool,
        step: &'static str,
    ) -> Result<(Group, Option<std::process::ChildStdin>, ChildStdout), GitError> {
        let mut command = self.bounded_command(repo);
        command
            .args(args)
            // Each answer is written as it is made, whatever a default may
            // become: `check-ignore` flushes after every path to a pipe
            // (Git 2.56), and the variable keeps it so.
            .env("GIT_FLUSH", "1")
            .stdin(if stdin { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = command.spawn().map_err(|_| GitError::Failed { step })?;
        let input = child.stdin.take();
        let output = child.stdout.take();
        // With no `timeout`, the host keeps the whole bound itself.
        let until = self
            .timeout
            .is_none()
            .then(|| Instant::now() + self.ignore_bounds.whole);
        let group = Group::new(child, until);
        let output = output.ok_or(GitError::Failed { step })?;
        Ok((group, input, output))
    }

    fn configure(&self, command: &mut Command, repo: &Path) {
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_PAGER", "cat")
            // A missing object is an error, never a fetch, and no transport
            // is allowed even if one were attempted: the environment beats a
            // repository's `protocol.<name>.allow`, which the command-line
            // `protocol.allow` below does not.
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_ALLOW_PROTOCOL", NO_PROTOCOL);
        // Discovery stops at the root: a root with an empty or missing `.git`
        // inside someone's repository is not that repository.
        if let Some(parent) = repo.parent() {
            command.env("GIT_CEILING_DIRECTORIES", parent);
        }
        command
            .arg("-C")
            .arg(repo)
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.pager=cat",
                "-c",
                "protocol.allow=never",
            ])
            .stdin(Stdio::null());
    }

    fn output(&self, repo: &Path, step: &'static str, args: &[&str]) -> Result<Vec<u8>, GitError> {
        let output = self
            .command(repo)
            .args(args)
            .stderr(Stdio::piped())
            .output()
            .map_err(|_| GitError::Failed { step })?;
        if !output.status.success() {
            tracing::warn!(
                step,
                stderr = %String::from_utf8_lossy(&output.stderr),
                "a git step failed"
            );
            return Err(GitError::Failed { step });
        }
        Ok(output.stdout)
    }

    /// The commit `HEAD` names in the repository at `repo`, if it names one.
    ///
    /// `None` for a directory that is not a repository, for one with no commit
    /// yet, and for one whose repository's top level is not `repo` itself:
    /// none of them can be the base of a worktree of `repo`.
    #[must_use]
    pub fn head(&self, repo: &Path) -> Option<String> {
        if std::fs::symlink_metadata(repo.join(".git")).is_err() {
            return None;
        }
        // The repository Git found must be this directory's own. A
        // `core.worktree` setting, or anything else that moves the top level,
        // makes it some other directory's.
        let toplevel = self
            .output(repo, "rev-parse", &["rev-parse", "--show-toplevel"])
            .ok()?;
        let toplevel = PathBuf::from(String::from_utf8(toplevel).ok()?.trim_end_matches('\n'));
        let ours = std::fs::canonicalize(repo).ok()?;
        if std::fs::canonicalize(&toplevel).ok()? != ours {
            return None;
        }
        let out = self
            .output(
                repo,
                "rev-parse",
                &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
            )
            .ok()?;
        let commit = String::from_utf8(out).ok()?.trim().to_owned();
        let hex = commit.len() == 40 || commit.len() == 64;
        (hex && commit.bytes().all(|b| b.is_ascii_hexdigit())).then_some(commit)
    }

    /// Register a worktree of `repo` at `dir`, detached at `commit`, without a
    /// checkout, and write its files from the commit's blobs.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::Refused`] for a tree naming a path a view cannot
    /// hold, and otherwise the step that failed. On failure the caller removes
    /// the registration ([`Git::forget_worktree`]) and `dir`.
    pub fn materialize(&self, repo: &Path, dir: &Path, commit: &str) -> Result<(), GitError> {
        let dir_text = dir.to_str().ok_or_else(|| GitError::Refused {
            reason: "the view's directory is not UTF-8".to_owned(),
        })?;
        self.output(
            repo,
            "worktree add",
            &[
                "worktree",
                "add",
                "--no-checkout",
                "--detach",
                dir_text,
                commit,
            ],
        )?;
        let entries = self.tree(repo, commit)?;
        self.write_entries(repo, dir, &entries)
    }

    /// The paths the commit `HEAD` names in the repository at `repo` holds,
    /// or `None` when `HEAD` names none: what is tracked, for leaving out
    /// only what is ignored and untracked.
    ///
    /// # Errors
    ///
    /// As [`Git::materialize`]'s reading of the tree.
    pub fn tracked(
        &self,
        repo: &Path,
    ) -> Result<Option<std::collections::BTreeSet<String>>, GitError> {
        let Some(commit) = self.head(repo) else {
            return Ok(None);
        };
        Ok(Some(
            self.tree(repo, &commit)?
                .into_iter()
                .map(|entry| entry.path)
                .collect(),
        ))
    }

    fn tree(&self, repo: &Path, commit: &str) -> Result<Vec<TreeEntry>, GitError> {
        let out = self.output(
            repo,
            "ls-tree",
            &["ls-tree", "-r", "-z", "--full-tree", commit],
        )?;
        let mut entries = Vec::new();
        for record in out.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            let text = std::str::from_utf8(record).map_err(|_| GitError::Refused {
                reason: "the tree names a path that is not UTF-8".to_owned(),
            })?;
            let (meta, path) = text
                .split_once('\t')
                .ok_or(GitError::Failed { step: "ls-tree" })?;
            let mut parts = meta.split(' ');
            let (Some(mode), Some(kind), Some(object), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(GitError::Failed { step: "ls-tree" });
            };
            // A root's committed `.oath` is its policy, which a view does not
            // carry: left out, as a copy leaves it out, rather than refusing
            // the view.
            if path.split('/').any(is_oath_name) {
                continue;
            }
            // A crafted tree can name `..` or `.git` where `fsck` would have
            // refused it; nothing is written until every path has passed.
            check_workspace_path(path).map_err(|_| GitError::Refused {
                reason: "the tree names a path outside the view or under .git".to_owned(),
            })?;
            entries.push(TreeEntry {
                mode: mode.to_owned(),
                kind: kind.to_owned(),
                object: object.to_owned(),
                path: path.to_owned(),
            });
        }
        Ok(entries)
    }

    fn write_entries(
        &self,
        repo: &Path,
        dir: &Path,
        entries: &[TreeEntry],
    ) -> Result<(), GitError> {
        let blobs: Vec<&TreeEntry> = entries.iter().filter(|e| e.kind == "blob").collect();
        let contents = self.blobs(repo, &blobs)?;
        // Regular files first, then links, so that no file is ever written
        // through a link this tree created.
        let mut links = Vec::new();
        for (entry, content) in blobs.iter().zip(contents) {
            let target = dir.join(&entry.path);
            match entry.mode.as_str() {
                "100644" | "100755" => {
                    if let Some(parent) = target.parent() {
                        create_real_dirs(dir, parent)?;
                    }
                    write_new(&target, &content)?;
                    let mode = if entry.mode == "100755" { 0o755 } else { 0o644 };
                    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode))?;
                }
                "120000" => links.push((target, content)),
                _ => {
                    return Err(GitError::Refused {
                        reason: format!("a blob with mode {}", entry.mode),
                    });
                }
            }
        }
        for entry in entries.iter().filter(|e| e.kind == "commit") {
            // A submodule: its directory, empty. Its content is another
            // repository's, and no view carries Git state.
            create_real_dirs(dir, &dir.join(&entry.path))?;
        }
        for (target, content) in links {
            if let Some(parent) = target.parent() {
                create_real_dirs(dir, parent)?;
            }
            let link = <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(&content);
            std::os::unix::fs::symlink(link, &target)?;
        }
        Ok(())
    }

    /// Which of `paths`, relative to the worktree at `dir`, its ignore rules
    /// ignore.
    ///
    /// Asked with `--no-index`, so the answer is the rules' alone: whether a
    /// path is tracked is the caller's to say, from the view's base. The
    /// rules are the view's own ignore files and the repository's
    /// `info/exclude`; an excludes file named by configuration is not read.
    /// Asked through [`CheckIgnore`], every path at once, so every ignore
    /// file is judged on its handle before Git is started, and within this
    /// Git's [`IgnoreBounds`].
    ///
    /// # Errors
    ///
    /// Returns [`GitError::Unanswered`] when an ignore file is not one Git is
    /// asked to read or Git did not answer within its bounds, and
    /// [`GitError::Failed`] if Git could not answer.
    pub fn ignored(&self, dir: &Path, paths: &[&str]) -> Result<BTreeSet<String>, GitError> {
        if paths.is_empty() {
            return Ok(BTreeSet::new());
        }
        let mut asked = self.check_ignore(dir)?;
        let answers = asked.ask_all(paths)?;
        asked.finish()?;
        Ok(paths
            .iter()
            .zip(answers)
            .filter(|(_, ignored)| *ignored)
            .map(|(path, _)| (*path).to_owned())
            .collect())
    }

    /// `check-ignore` for the folder at `top`, as a co-process asked path by
    /// path, each path relative to `top`, which is the top of its
    /// repository's worktree.
    ///
    /// The repository's `info/exclude` is found, by a Git run within the same
    /// bounds, and judged here; each `.gitignore` is judged as a path below
    /// it is first asked, and Git itself is started at the first question.
    ///
    /// # Errors
    ///
    /// Returns the judgement that refused `info/exclude`, and the failure
    /// that stopped Git saying where it is.
    pub fn check_ignore(&self, top: &Path) -> Result<CheckIgnore, GitError> {
        let root = rustix::fs::open(
            top,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        let exclude = self.exclude_file(top)?;
        judge(
            rustix::fs::open(&exclude, IGNORE_FILE, Mode::empty()),
            "info/exclude",
        )?;
        Ok(CheckIgnore {
            git: self.clone(),
            top: top.to_path_buf(),
            exclude,
            root,
            judged: HashSet::new(),
            running: None,
            spent: false,
        })
    }

    /// Where the repository of the worktree at `top` keeps the
    /// `info/exclude` its `check-ignore` reads, from Git itself: a linked
    /// worktree's is its repository's common directory's.
    fn exclude_file(&self, top: &Path) -> Result<PathBuf, GitError> {
        const STEP: &str = "rev-parse";
        let (mut group, _, output) = self.spawn_bounded(
            top,
            &[
                "rev-parse",
                "--path-format=absolute",
                "--git-path",
                "info/exclude",
            ],
            false,
            STEP,
        )?;
        let (sender, read) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut output = output;
            let mut out = Vec::new();
            let _ = sender.send(output.read_to_end(&mut out).map(|_| out));
        });
        let answer = read.recv_timeout(group.within(self.ignore_bounds.answer));
        if answer.is_err() {
            group.end();
        }
        let _ = reader.join();
        let out = match answer {
            Ok(Ok(out)) => out,
            Ok(Err(error)) => return Err(error.into()),
            Err(RecvTimeoutError::Timeout) => return Err(self.past(&group).into()),
            Err(RecvTimeoutError::Disconnected) => return Err(GitError::Failed { step: STEP }),
        };
        let Some(status) = group.wait_bounded()? else {
            return Err(Unanswered::PastBound(self.ignore_bounds.whole).into());
        };
        if !status.success() {
            return Err(self.why_ended(status, STEP));
        }
        let path = PathBuf::from(
            String::from_utf8(out)
                .map_err(|_| GitError::Failed { step: STEP })?
                .trim_end_matches('\n'),
        );
        if !path.is_absolute() {
            return Err(GitError::Failed { step: STEP });
        }
        Ok(path)
    }

    /// What a wait for an answer that ran out was past: the host's whole
    /// bound, where it keeps one and it has passed, or the answer's
    /// deadline.
    fn past(&self, group: &Group) -> Unanswered {
        if group.until.is_some_and(|until| Instant::now() >= until) {
            Unanswered::PastBound(self.ignore_bounds.whole)
        } else {
            Unanswered::Deadline(self.ignore_bounds.answer)
        }
    }

    /// Why a bounded Git that ended unasked for did: `timeout`'s bound when
    /// it was killed, as `timeout` kills it, and its failure otherwise.
    ///
    /// Which status says the bound ended it depends on whose `timeout` the
    /// host has. GNU's, sending `SIGKILL`, exits 128 and the signal, 137;
    /// uutils', which Ubuntu installs as its `timeout` from 25.10 on, exits
    /// 124 whatever the signal it sent, as of 0.8.0 and 0.10.0, the versions
    /// Ubuntu 26.04 has. GNU documents 124 too, for any other signal. Found
    /// on CI's Ubuntu 26.04 runner, where a Git ended at its bound was taken
    /// for one that failed (2026-11-13). Neither is a status `check-ignore`
    /// exits with of its own: 0 or 1 for its answers, 128 for its failure.
    fn why_ended(&self, status: ExitStatus, step: &'static str) -> GitError {
        /// What `timeout` exits with having ended Git at its bound.
        const AT_BOUND: [i32; 2] = [128 + 9, 124];
        let at_bound =
            status.code().is_some_and(|code| AT_BOUND.contains(&code)) || status.signal().is_some();
        if self.timeout.is_some() && at_bound {
            Unanswered::PastBound(self.ignore_bounds.whole).into()
        } else {
            GitError::Failed { step }
        }
    }

    /// The content of each blob, in order, from one `cat-file --batch`.
    fn blobs(&self, repo: &Path, blobs: &[&TreeEntry]) -> Result<Vec<Vec<u8>>, GitError> {
        const STEP: &str = "cat-file";
        let mut child = self
            .command(repo)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| GitError::Failed { step: STEP })?;
        let mut stdin = child.stdin.take().ok_or(GitError::Failed { step: STEP })?;
        let request: String = blobs.iter().map(|e| format!("{}\n", e.object)).collect();
        // Written from another thread: Git answers as it reads, and a request
        // larger than the pipe would otherwise deadlock against an unread
        // answer.
        let writer = std::thread::spawn(move || stdin.write_all(request.as_bytes()));
        let mut out = BufReader::new(child.stdout.take().ok_or(GitError::Failed { step: STEP })?);
        let mut contents = Vec::with_capacity(blobs.len());
        for entry in blobs {
            let mut header = String::new();
            out.read_line(&mut header)?;
            let mut fields = header.split_whitespace();
            let (Some(object), Some("blob"), Some(size)) =
                (fields.next(), fields.next(), fields.next())
            else {
                return Err(GitError::Failed { step: STEP });
            };
            if object != entry.object {
                return Err(GitError::Failed { step: STEP });
            }
            let size: usize = size.parse().map_err(|_| GitError::Failed { step: STEP })?;
            let mut content = vec![0u8; size];
            out.read_exact(&mut content)?;
            let mut newline = [0u8; 1];
            out.read_exact(&mut newline)?;
            contents.push(content);
        }
        drop(out);
        let _ = writer.join();
        let status = child.wait()?;
        if !status.success() {
            return Err(GitError::Failed { step: STEP });
        }
        Ok(contents)
    }

    /// Remove the registration of the worktree view at `view` from `repo`,
    /// and no other (module documentation).
    ///
    /// Found from the view's own `.git` pointer while its directory is there,
    /// and otherwise by looking through `repo`'s registrations for the one
    /// that points at `view`, as for a view whose directory was lost.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::Failed`] if the repository's registrations cannot
    /// be found, and the I/O error that stopped a removal.
    pub fn forget_worktree(&self, repo: &Path, view: &Path) -> Result<(), GitError> {
        if forget_by_pointer(view)? {
            return Ok(());
        }
        let common = self.output(
            repo,
            "rev-parse",
            &["rev-parse", "--path-format=absolute", "--git-common-dir"],
        )?;
        let common = PathBuf::from(
            String::from_utf8(common)
                .map_err(|_| GitError::Failed { step: "rev-parse" })?
                .trim_end_matches('\n'),
        );
        let registrations = match std::fs::read_dir(common.join("worktrees")) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        for entry in registrations {
            let admin = entry?.path();
            if points_back(&admin, view) {
                std::fs::remove_dir_all(&admin)?;
            }
        }
        Ok(())
    }
}

/// Remove the worktree registration that the `.git` pointer in `view` names,
/// if it is one and points back at `view`. Whether one was removed.
///
/// Needs no repository and no Git, so recovery can use it for a directory
/// under the views directory that no record owns: a worktree view made at its
/// final path by a host that crashed before recording it.
///
/// # Errors
///
/// Returns the I/O error that stopped the removal.
pub fn forget_by_pointer(view: &Path) -> std::io::Result<bool> {
    let pointer = view.join(".git");
    match std::fs::symlink_metadata(&pointer) {
        Ok(metadata) if metadata.file_type().is_file() => {}
        _ => return Ok(false),
    }
    let Ok(text) = std::fs::read_to_string(&pointer) else {
        return Ok(false);
    };
    let Some(admin) = text.lines().next().and_then(|l| l.strip_prefix("gitdir: ")) else {
        return Ok(false);
    };
    let admin = view.join(admin.trim());
    if !points_back(&admin, view) {
        return Ok(false);
    }
    std::fs::remove_dir_all(&admin)?;
    Ok(true)
}

/// Whether `admin` is a worktree registration, `worktrees/<name>` in some
/// repository's Git directory, whose `gitdir` names `view`'s `.git`. Only Git
/// writes such a back pointer, so a directory that is not a registration of
/// this view is never removed on the word of a file inside the view.
fn points_back(admin: &Path, view: &Path) -> bool {
    let in_worktrees = admin
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|name| name == "worktrees");
    let is_dir = std::fs::symlink_metadata(admin).is_ok_and(|m| m.file_type().is_dir());
    if !in_worktrees || !is_dir {
        return false;
    }
    let Ok(back) = std::fs::read_to_string(admin.join("gitdir")) else {
        return false;
    };
    let back = PathBuf::from(back.trim_end_matches('\n'));
    let back = if back.is_absolute() {
        back
    } else {
        admin.join(back)
    };
    normalized(&back) == normalized(&view.join(".git"))
}

/// `path` made canonical as far as it exists: a view that was lost has no
/// directory to resolve, but the directory holding it does.
fn normalized(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => normalized(parent).join(name),
        _ => path.to_path_buf(),
    }
}

/// Create `path` and its parents below `root` as real directories, refusing a
/// component that exists and is anything else, a link above all.
fn create_real_dirs(root: &Path, path: &Path) -> Result<(), GitError> {
    let relative = path.strip_prefix(root).map_err(|_| GitError::Refused {
        reason: "a path outside the view".to_owned(),
    })?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(_) => {
                return Err(GitError::Refused {
                    reason: "the tree names a path through something that is not a directory"
                        .to_owned(),
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&current)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Write `content` to a new file at `path`, refusing one that exists, a link
/// included.
fn write_new(path: &Path, content: &[u8]) -> Result<(), GitError> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                GitError::Refused {
                    reason: "the tree names one path twice".to_owned(),
                }
            } else {
                error.into()
            }
        })?;
    file.write_all(content)?;
    Ok(())
}

/// Judge an ignore file Git would read on the handle `opened` gave: absent,
/// or a regular file within [`MAX_IGNORE_FILE_BYTES`], or Git is not asked.
/// `label` is its place in the folder, for the refusal.
fn judge(opened: rustix::io::Result<OwnedFd>, label: &str) -> Result<(), Unanswered> {
    let file = match opened {
        Ok(file) => file,
        // Nothing for Git to read: none there, or a directory on the way
        // that is a file.
        Err(Errno::NOENT | Errno::NOTDIR) => return Ok(()),
        // A link, refused by `O_NOFOLLOW`, or a socket, which no open reads.
        Err(Errno::LOOP | Errno::NXIO) => return Err(Unanswered::NotRegular(label.to_owned())),
        Err(_) => return Err(Unanswered::Unjudged(label.to_owned())),
    };
    let stat = rustix::fs::fstat(&file).map_err(|_| Unanswered::Unjudged(label.to_owned()))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(Unanswered::NotRegular(label.to_owned()));
    }
    let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
    if size > MAX_IGNORE_FILE_BYTES {
        return Err(Unanswered::TooLarge {
            path: label.to_owned(),
            size,
        });
    }
    Ok(())
}

/// Host Git's `check-ignore --no-index --stdin`, asked path by path as a
/// co-process, which a restore point's scan asks of each directory before it
/// enters it and each file it meets, and [`Git::ignored`] asks every path of a
/// change set at once.
///
/// Before a path is asked, the `.gitignore` of every directory on its way
/// from the top is judged on its own handle, each directory opened from the
/// one before without following a link, and the file without following a
/// link and without blocking; each directory once. Git answers each path as
/// it is asked, which is what makes the co-process (Git 2.56: it flushes
/// after every path to a pipe, and `GIT_FLUSH` holds it to that), and every
/// answer is waited on for at most the bounds' `answer`. A request that is
/// refused or not answered ends Git with its group and spends the
/// co-process: nothing more is asked of it. Dropping it ends Git the same
/// way, so no `git` or `timeout` outlives it.
#[derive(Debug)]
pub struct CheckIgnore {
    git: Git,
    top: PathBuf,
    /// The repository's `info/exclude`, where Git said it is.
    exclude: PathBuf,
    /// The top, opened once: every ignore file is judged through it.
    root: OwnedFd,
    /// Each directory whose `.gitignore` has been judged.
    judged: HashSet<String>,
    running: Option<Running>,
    spent: bool,
}

/// Git's answer for one path: whether it is ignored. With `--verbose` a path
/// a negated pattern matches is answered with that pattern, `!` first, and
/// is not ignored.
#[derive(Debug)]
struct Answer {
    path: Vec<u8>,
    ignored: bool,
}

/// The running co-process: its group, the thread that writes its questions
/// and the one that reads its answers, so the host never blocks on either
/// pipe and waits on an answer only within its deadline.
#[derive(Debug)]
struct Running {
    group: Group,
    requests: Option<mpsc::Sender<Vec<u8>>>,
    answers: mpsc::Receiver<Answer>,
    writer: Option<JoinHandle<()>>,
    reader: Option<JoinHandle<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.requests = None;
        // Ended first, so both threads find their pipe closed and end.
        self.group.end();
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

/// A bounded Git: `timeout`, the leader of a process group of its own, and
/// Git under it. Ended by signalling the whole group, and only while its leader
/// is not yet reaped, so the group signalled is this one and no other that came
/// to have its number.
#[derive(Debug)]
struct Group {
    child: Child,
    status: Option<ExitStatus>,
    signalled: bool,
    /// The whole bound, kept by the host where there is no `timeout` to
    /// keep it.
    until: Option<Instant>,
}

impl Group {
    const fn new(child: Child, until: Option<Instant>) -> Self {
        Self {
            child,
            status: None,
            signalled: false,
            until,
        }
    }

    /// How long to wait for an answer: its deadline, or less where the
    /// host keeps the whole bound and less of it is left.
    fn within(&self, answer: Duration) -> Duration {
        self.until.map_or(answer, |until| {
            answer.min(until.saturating_duration_since(Instant::now()))
        })
    }

    /// Wait for a Git that closed its answers to end: by itself, which
    /// `timeout` bounds; or, where the host keeps the whole bound, within
    /// what is left of it, and ended with its group past it (`None`).
    fn wait_bounded(&mut self) -> std::io::Result<Option<ExitStatus>> {
        let Some(until) = self.until else {
            return self.wait().map(Some);
        };
        loop {
            if let Some(status) = self.status {
                return Ok(Some(status));
            }
            if let Some(status) = self.child.try_wait()? {
                self.status = Some(status);
                return Ok(Some(status));
            }
            if Instant::now() >= until {
                self.end();
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// End every process of the group, and reap its leader.
    fn end(&mut self) {
        if self.status.is_none() && !self.signalled {
            self.signalled = true;
            let _ = rustix::process::kill_process_group(Pid::from_child(&self.child), Signal::KILL);
        }
        if self.status.is_none() {
            self.status = self.child.wait().ok();
        }
    }

    /// Wait for the group's leader to end by itself: `timeout` ends once
    /// Git has, and within its bound.
    fn wait(&mut self) -> std::io::Result<ExitStatus> {
        if let Some(status) = self.status {
            return Ok(status);
        }
        let status = self.child.wait()?;
        self.status = Some(status);
        Ok(status)
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.end();
    }
}

impl CheckIgnore {
    /// Where the repository's `info/exclude` is, which Git reads beside
    /// each `.gitignore`: for a scan that keeps its verdicts beside the
    /// identity of every ignore file Git reads, and asks again when one
    /// changes.
    #[must_use]
    pub fn exclude_path(&self) -> &Path {
        &self.exclude
    }

    /// Whether `path`, relative to the top, is ignored.
    ///
    /// # Errors
    ///
    /// As [`CheckIgnore::ask_all`].
    pub fn ask(&mut self, path: &str) -> Result<bool, GitError> {
        Ok(self.ask_all(&[path])?.first().copied().unwrap_or(false))
    }

    /// Whether each of `paths`, relative to the top, is ignored, in order:
    /// every ignore file judged first, then every path asked, each answer
    /// waited on within the deadline.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::Refused`] for a path that is not a workspace path,
    /// [`GitError::Unanswered`] for an ignore file Git is not asked to read
    /// or a Git that did not answer in time, and [`GitError::Failed`] for one
    /// that failed or a co-process already spent. Every error but the first
    /// spends it.
    pub fn ask_all(&mut self, paths: &[&str]) -> Result<Vec<bool>, GitError> {
        const STEP: &str = "check-ignore";
        if self.spent {
            return Err(GitError::Failed { step: STEP });
        }
        let mut request = Vec::new();
        for path in paths {
            // A path is one `-z` record and a pathspec only of itself.
            check_workspace_path(path).map_err(|_| GitError::Refused {
                reason: "a path asked of Git is not a workspace path".to_owned(),
            })?;
            if let Err(refused) = self.judge_on_the_way(path) {
                self.spend();
                return Err(refused.into());
            }
            // Every ignore file Git reads for the path judged, the request
            // not yet written: where a test swaps one for a FIFO, the
            // residual the deadline ends.
            oath_core::failpoint!(
                "git.ignore_asked",
                at = self.top.join(path).to_string_lossy()
            );
            // Each path is a pathspec to `check-ignore`, so one beginning
            // with `:` would be read as pathspec magic, which it refuses for
            // every path: written from `./`, a path is only ever itself.
            request.extend_from_slice(b"./");
            request.extend_from_slice(path.as_bytes());
            request.push(0);
        }
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let running = match self.running.take() {
            Some(running) => running,
            None => match self.start() {
                Ok(running) => running,
                Err(error) => {
                    self.spent = true;
                    return Err(error);
                }
            },
        };
        let answered = self.answers(&running, request, paths);
        match answered {
            Ok(answers) => {
                self.running = Some(running);
                Ok(answers)
            }
            Err(Ended::Deadline) => {
                let past = self.git.past(&running.group);
                drop(running);
                self.spent = true;
                Err(past.into())
            }
            Err(Ended::Closed) => {
                let mut running = running;
                // Git closed its answers: it has ended, or `timeout` ended
                // it, and `timeout` ends once it has.
                let why = match running.group.wait_bounded() {
                    Ok(Some(status)) => self.git.why_ended(status, STEP),
                    Ok(None) => Unanswered::PastBound(self.git.ignore_bounds.whole).into(),
                    Err(error) => error.into(),
                };
                drop(running);
                self.spent = true;
                Err(why)
            }
            Err(Ended::Misread) => {
                drop(running);
                self.spent = true;
                Err(GitError::Failed { step: STEP })
            }
        }
    }

    /// Close Git's questions and wait, within the deadline, for it to end
    /// as it should: having answered every question and nothing more.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::Unanswered`] for a Git that did not end within
    /// the deadline, and [`GitError::Failed`] for one that answered more,
    /// ended in failure, or was spent by a request it did not answer.
    pub fn finish(mut self) -> Result<(), GitError> {
        const STEP: &str = "check-ignore";
        if self.spent {
            return Err(GitError::Failed { step: STEP });
        }
        let Some(mut running) = self.running.take() else {
            return Ok(());
        };
        running.requests = None;
        match running
            .answers
            .recv_timeout(running.group.within(self.git.ignore_bounds.answer))
        {
            Err(RecvTimeoutError::Disconnected) => {}
            Ok(_) => return Err(GitError::Failed { step: STEP }),
            Err(RecvTimeoutError::Timeout) => return Err(self.git.past(&running.group).into()),
        }
        let Some(status) = running.group.wait_bounded()? else {
            return Err(Unanswered::PastBound(self.git.ignore_bounds.whole).into());
        };
        // 0: some were ignored; 1: none was; anything else is a failure.
        if !matches!(status.code(), Some(0 | 1)) {
            return Err(self.git.why_ended(status, STEP));
        }
        Ok(())
    }

    /// Send `request` and read one answer for each of `paths`, each within
    /// the deadline.
    fn answers(
        &self,
        running: &Running,
        request: Vec<u8>,
        paths: &[&str],
    ) -> Result<Vec<bool>, Ended> {
        let sent = running
            .requests
            .as_ref()
            .is_some_and(|requests| requests.send(request).is_ok());
        if !sent {
            return Err(Ended::Closed);
        }
        let mut answers = Vec::with_capacity(paths.len());
        for path in paths {
            let wait = running.group.within(self.git.ignore_bounds.answer);
            let answer = match running.answers.recv_timeout(wait) {
                Ok(answer) => answer,
                Err(RecvTimeoutError::Timeout) => return Err(Ended::Deadline),
                Err(RecvTimeoutError::Disconnected) => return Err(Ended::Closed),
            };
            // Answered in the order asked, each naming its path as given.
            if answer.path.strip_prefix(b"./") != Some(path.as_bytes()) {
                return Err(Ended::Misread);
            }
            answers.push(answer.ignored);
        }
        Ok(answers)
    }

    /// Start Git, its writer and its reader.
    fn start(&self) -> Result<Running, GitError> {
        const STEP: &str = "check-ignore";
        let (group, input, output) = self.git.spawn_bounded(
            &self.top,
            &[
                "-c",
                "core.excludesFile=/dev/null",
                "check-ignore",
                "--no-index",
                "--stdin",
                "-z",
                "--non-matching",
                "--verbose",
            ],
            true,
            STEP,
        )?;
        let mut input = input.ok_or(GitError::Failed { step: STEP })?;
        let (requests, asked) = mpsc::channel::<Vec<u8>>();
        let writer = std::thread::spawn(move || {
            for request in asked {
                if input.write_all(&request).is_err() {
                    return;
                }
            }
        });
        let (answered, answers) = mpsc::channel();
        let reader = std::thread::spawn(move || read_answers(output, &answered));
        Ok(Running {
            group,
            requests: Some(requests),
            answers,
            writer: Some(writer),
            reader: Some(reader),
        })
    }

    /// Judge the `.gitignore` of every directory on the way to `path`, the
    /// top's included, not judged before.
    fn judge_on_the_way(&mut self, path: &str) -> Result<(), Unanswered> {
        let ways = std::iter::once("").chain(path.match_indices('/').map(|(at, _)| &path[..at]));
        for dir in ways {
            if self.judged.contains(dir) {
                continue;
            }
            self.judge_dir(dir)?;
            self.judged.insert(dir.to_owned());
        }
        Ok(())
    }

    /// Judge the `.gitignore` in `dir`, reached from the top through real
    /// directories alone, each opened without following a link.
    fn judge_dir(&self, dir: &str) -> Result<(), Unanswered> {
        let label = if dir.is_empty() {
            ".gitignore".to_owned()
        } else {
            format!("{dir}/.gitignore")
        };
        let mut current = rustix::fs::openat(&self.root, ".", DIRECTORY, Mode::empty())
            .map_err(|_| Unanswered::Unjudged(label.clone()))?;
        for name in dir.split('/').filter(|name| !name.is_empty()) {
            current = match rustix::fs::openat(&current, name, DIRECTORY, Mode::empty()) {
                Ok(next) => next,
                // Git reads nothing below a directory that is not there or
                // not one, and refuses a path beyond a link (Git 2.56:
                // "beyond a symbolic link"), a link opened here failing
                // `O_DIRECTORY` before `O_NOFOLLOW`.
                Err(Errno::NOENT | Errno::NOTDIR) => return Ok(()),
                Err(_) => return Err(Unanswered::Unjudged(label)),
            };
        }
        judge(
            rustix::fs::openat(&current, ".gitignore", IGNORE_FILE, Mode::empty()),
            &label,
        )
    }

    fn spend(&mut self) {
        self.running = None;
        self.spent = true;
    }
}

/// How a request went unanswered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// No answer within the deadline.
    Deadline,
    /// Git closed its answers, or its questions.
    Closed,
    /// An answer for a path not asked.
    Misread,
}

/// Read `--verbose --non-matching -z` answers, four fields each, the source,
/// the line, the pattern and the path, until Git closes its output.
fn read_answers(output: ChildStdout, answered: &mpsc::Sender<Answer>) {
    let mut output = BufReader::new(output);
    loop {
        let mut fields: [Vec<u8>; 4] = Default::default();
        for field in &mut fields {
            match output.read_until(0, field) {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    if field.pop() != Some(0) {
                        return;
                    }
                }
            }
        }
        let [_, _, pattern, path] = fields;
        let ignored = pattern.first().is_some_and(|first| *first != b'!');
        if answered.send(Answer { path, ignored }).is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod stand_in {
    use super::*;

    /// A stand-in for Git in `dir`: its `rev-parse` runs `rev_parse`, and
    /// its `check-ignore` writes `answer` at once, reads its questions until
    /// they close, and exits with `status`.
    fn stand_in_running(dir: &Path, rev_parse: &str, answer: &str, status: u8) -> Git {
        let program = dir.join("git");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\ncase \"$*\" in\n*rev-parse*) {rev_parse} ;;\n\
                 *) printf '{answer}'; cat >/dev/null; exit {status} ;;\nesac\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        Git {
            program,
            ..Git::find().expect("host Git and timeout are installed")
        }
    }

    /// [`stand_in_running`] whose `rev-parse` names an `info/exclude` that
    /// is not there.
    fn stand_in(dir: &Path, answer: &str, status: u8) -> Git {
        let rev_parse = format!("echo {}/exclude", dir.display());
        stand_in_running(dir, &rev_parse, answer, status)
    }

    // The Git run to find `info/exclude` is bounded as `check-ignore` is: one
    // that does not answer is ended with its group at the deadline, what it
    // started with it.
    #[test]
    fn a_git_that_never_says_where_its_exclude_file_is_is_ended_at_the_deadline() {
        let dir = tempfile::tempdir().unwrap();
        // A duration no other test sleeps for, to know it by.
        let marker = format!("59.{}", std::process::id());
        let git = stand_in_running(dir.path(), &format!("exec /bin/sleep {marker}"), "", 0)
            .with_ignore_bounds(IgnoreBounds {
                whole: Duration::from_secs(30),
                answer: Duration::from_secs(1),
            });
        let start = std::time::Instant::now();
        assert!(matches!(
            git.check_ignore(dir.path()),
            Err(GitError::Unanswered(Unanswered::Deadline(_)))
        ));
        assert!(start.elapsed() < Duration::from_secs(10));
        let asleep = || {
            std::fs::read_dir("/proc").unwrap().flatten().any(|entry| {
                std::fs::read(entry.path().join("cmdline"))
                    .is_ok_and(|line| line == format!("/bin/sleep\0{marker}\0").as_bytes())
            })
        };
        let until = std::time::Instant::now() + Duration::from_secs(2);
        while asleep() && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!asleep(), "ended with its group");
    }

    // Each answer is taken for the path it names, in the order asked; an answer
    // naming a path not asked spends the co-process rather than give one path
    // another's verdict.
    #[test]
    fn an_answer_naming_a_path_not_asked_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let git = stand_in(dir.path(), "x\\000\\000*.c\\000./other.c\\000", 1);
        let mut asked = git.check_ignore(dir.path()).unwrap();
        assert!(matches!(asked.ask("a.c"), Err(GitError::Failed { .. })));
    }

    // A Git that answered every question and then ended in failure fails the
    // request, as a failed `check-ignore` always has.
    #[test]
    fn a_git_that_answers_and_ends_in_failure_fails_the_request() {
        let dir = tempfile::tempdir().unwrap();
        let git = stand_in(dir.path(), "\\000\\000\\000./a.c\\000", 128);
        assert!(matches!(
            git.ignored(dir.path(), &["a.c"]),
            Err(GitError::Failed { .. })
        ));
        let git = stand_in(dir.path(), "\\000\\000\\000./a.c\\000", 1);
        assert!(git.ignored(dir.path(), &["a.c"]).unwrap().is_empty());
    }
    /// [`stand_in_running`] whose `check-ignore` never answers, on a host
    /// with no `timeout`, within `bounds`; and the duration it sleeps for,
    /// which no other test sleeps for, to know it by.
    fn never_answering(dir: &Path, bounds: IgnoreBounds, seconds: u32) -> (Git, String) {
        let marker = format!("{seconds}.{}", std::process::id());
        let program = dir.join("git");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\ncase \"$*\" in\n*rev-parse*) echo {}/exclude ;;\n\
                 *) exec /bin/sleep {marker} ;;\nesac\n",
                dir.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let git = Git {
            program,
            timeout: None,
            ..Git::find().expect("host Git is installed")
        }
        .with_ignore_bounds(bounds);
        (git, marker)
    }

    /// Whether `/bin/sleep marker` still runs, looked for again for up to
    /// two seconds after its group's `SIGKILL`.
    fn still_asleep(marker: &str) -> bool {
        let asleep = || {
            std::fs::read_dir("/proc").unwrap().flatten().any(|entry| {
                std::fs::read(entry.path().join("cmdline"))
                    .is_ok_and(|line| line == format!("/bin/sleep\0{marker}\0").as_bytes())
            })
        };
        let until = std::time::Instant::now() + Duration::from_secs(2);
        while asleep() && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        asleep()
    }

    // A host on which no `timeout` is found runs Git without it, under its own
    // two deadlines alone: a Git that never answers is ended with its group at
    // the whole bound when that comes first, and at the answer's deadline
    // otherwise, nothing left either way.
    #[test]
    fn a_host_with_no_timeout_bounds_git_by_its_own_two_deadlines() {
        let dir = tempfile::tempdir().unwrap();
        let (git, marker) = never_answering(
            dir.path(),
            IgnoreBounds {
                whole: Duration::from_secs(2),
                answer: Duration::from_secs(60),
            },
            58,
        );
        let start = std::time::Instant::now();
        assert!(matches!(
            git.ignored(dir.path(), &["a.c"]),
            Err(GitError::Unanswered(Unanswered::PastBound(_)))
        ));
        assert!(start.elapsed() < Duration::from_secs(20), "the whole bound");
        assert!(!still_asleep(&marker), "ended with its group");

        let (git, marker) = never_answering(
            dir.path(),
            IgnoreBounds {
                whole: Duration::from_secs(60),
                answer: Duration::from_secs(1),
            },
            57,
        );
        let start = std::time::Instant::now();
        assert!(matches!(
            git.ignored(dir.path(), &["a.c"]),
            Err(GitError::Unanswered(Unanswered::Deadline(_)))
        ));
        assert!(start.elapsed() < Duration::from_secs(20), "the deadline");
        assert!(!still_asleep(&marker), "ended with its group");
    }

    /// A stand-in for uutils' `timeout` as Ubuntu 26.04 has it, in `dir`:
    /// run as the host runs `timeout`, it kills a `check-ignore` at its bound
    /// and exits 124, where GNU's exits 137. Any other Git it runs as itself.
    fn uutils_timeout(dir: &Path) -> PathBuf {
        let program = dir.join("timeout");
        std::fs::write(
            &program,
            // `--foreground --signal KILL <bound>s <git> <arguments>`. A
            // command put in the background reads /dev/null unless given a
            // standard input of its own, so it is given the host's.
            "#!/bin/sh\nshift 3\nbound=\"${1%s}\"\nshift\n\
             case \"$*\" in\n*check-ignore*) ;;\n*) exec \"$@\" ;;\nesac\n\
             exec 3<&0\n\"$@\" <&3 3<&- &\nexec 3<&-\n\
             sleep \"$bound\" >/dev/null\nkill -KILL $!\nwait\nexit 124\n",
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        program
    }

    // A Git that `timeout` ended at the whole bound is past the bound whichever
    // `timeout` the host has: uutils' exits 124 where GNU's exits 137, and CI's Ubuntu
    // 26.04 runner, with uutils', took it for a Git that failed (2026-11-13). The
    // host's own `timeout`, GNU's here, is held by
    // `handle_races::a_git_past_its_whole_bound_is_ended_by_timeout`.
    #[test]
    fn a_git_ended_at_its_bound_by_uutils_timeout_is_past_the_bound() {
        let dir = tempfile::tempdir().unwrap();
        let (git, marker) = never_answering(
            dir.path(),
            IgnoreBounds {
                whole: Duration::from_secs(2),
                answer: Duration::from_secs(60),
            },
            56,
        );
        let git = Git {
            timeout: Some(uutils_timeout(dir.path())),
            ..git
        };
        let start = std::time::Instant::now();
        let ended = git.ignored(dir.path(), &["a.c"]);
        assert!(
            matches!(ended, Err(GitError::Unanswered(Unanswered::PastBound(whole))) if whole == Duration::from_secs(2)),
            "{ended:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(20), "the whole bound");
        assert!(!still_asleep(&marker), "ended by its timeout");
    }

    // What each status a bounded Git's group ends with says, where the host has
    // a `timeout`: either `timeout`'s at its bound, or a death by signal, is
    // the bound; `check-ignore`'s own failure is not. With no `timeout`, no
    // status is taken for one.
    #[test]
    fn each_timeouts_status_at_its_bound_is_past_it_and_gits_own_failure_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let git = stand_in(dir.path(), "", 0);
        let exited = |code: i32| ExitStatus::from_raw(code << 8);
        for (status, past) in [
            (exited(124), true),
            (exited(128 + 9), true),
            (ExitStatus::from_raw(9), true),
            (exited(128), false),
            (exited(1), false),
            (exited(125), false),
        ] {
            assert_eq!(
                matches!(
                    git.why_ended(status, "check-ignore"),
                    GitError::Unanswered(Unanswered::PastBound(_))
                ),
                past,
                "{status:?}"
            );
        }
        let without = Git {
            timeout: None,
            ..stand_in(dir.path(), "", 0)
        };
        assert!(matches!(
            without.why_ended(exited(124), "check-ignore"),
            GitError::Failed { .. }
        ));
    }

    // With no `timeout`, a Git that answers is asked as any: the host's own
    // bounds hold it, they do not refuse it.
    #[test]
    fn a_host_with_no_timeout_still_asks_git() {
        let dir = tempfile::tempdir().unwrap();
        let git = Git {
            timeout: None,
            ..stand_in(dir.path(), "x\\000\\000*.c\\000./a.c\\000", 0)
        };
        assert_eq!(
            git.ignored(dir.path(), &["a.c"])
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>(),
            vec!["a.c"]
        );
    }
}
