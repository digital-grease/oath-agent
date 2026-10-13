//! The `GIT_WORKTREE` backend, and running host Git safely.
//!
//! # Host Git never runs what a repository configures
//!
//! A repository can configure Git to run programs: hooks, filter drivers, an
//! fsmonitor, a pager. Any of them would be repository text executing on the
//! host, outside every sandbox, which and invariant 10 forbid. So every Git
//! command here:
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

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use oath_core::workspace::{check_workspace_path, is_oath_name};

/// Where Git is looked for. A fixed list rather than the daemon's `PATH`, so
/// the program run is the system's, not whatever a session's environment
/// happened to put first.
const CANDIDATES: &[&str] = &["/usr/bin/git", "/bin/git", "/usr/local/bin/git"];

/// The only transport protocol host Git may use: one that does not exist, so
/// that `GIT_ALLOW_PROTOCOL` allows none.
const NO_PROTOCOL: &str = "oath-no-protocol";

/// Host Git, found once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Git {
    program: PathBuf,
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
        CANDIDATES
            .iter()
            .map(PathBuf::from)
            .find(|path| path.is_file())
            .map(|program| Self { program })
    }

    /// A Git command against `repo`, with the repository's ability to run
    /// programs taken away (module documentation).
    fn command(&self, repo: &Path) -> Command {
        let mut command = Command::new(&self.program);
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
        command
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
    ///
    /// # Errors
    ///
    /// Returns [`GitError::Failed`] if Git could not answer.
    pub fn ignored(
        &self,
        dir: &Path,
        paths: &[&str],
    ) -> Result<std::collections::BTreeSet<String>, GitError> {
        const STEP: &str = "check-ignore";
        if paths.is_empty() {
            return Ok(std::collections::BTreeSet::new());
        }
        let mut child = self
            .command(dir)
            .args([
                "-c",
                "core.excludesFile=/dev/null",
                "check-ignore",
                "--no-index",
                "--stdin",
                "-z",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| GitError::Failed { step: STEP })?;
        let mut stdin = child.stdin.take().ok_or(GitError::Failed { step: STEP })?;
        // Each path is a pathspec to `check-ignore`, so one beginning with
        // `:` would be read as pathspec magic, which it refuses for every
        // path: written from `./`, a path is only ever itself.
        let mut request = Vec::new();
        for path in paths {
            request.extend_from_slice(b"./");
            request.extend_from_slice(path.as_bytes());
            request.push(0);
        }
        // Written from another thread, as for `cat-file`: Git answers as it
        // reads.
        let writer = std::thread::spawn(move || stdin.write_all(&request));
        let mut answer = Vec::new();
        child
            .stdout
            .take()
            .ok_or(GitError::Failed { step: STEP })?
            .read_to_end(&mut answer)?;
        let _ = writer.join();
        let status = child.wait()?;
        // 0: some were ignored; 1: none was; anything else is a failure.
        if !matches!(status.code(), Some(0 | 1)) {
            return Err(GitError::Failed { step: STEP });
        }
        // Looked up in a set: a build's output can be tens of thousands of
        // paths.
        let asked: std::collections::HashSet<&str> = paths.iter().copied().collect();
        Ok(answer
            .split(|byte| *byte == 0)
            .filter(|path| !path.is_empty())
            .map(|path| String::from_utf8_lossy(path).into_owned())
            .map(|path| path.strip_prefix("./").map(str::to_owned).unwrap_or(path))
            .filter(|path| asked.contains(path.as_str()))
            .collect())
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
