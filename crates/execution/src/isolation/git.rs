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
//! - is one of `rev-parse`, `worktree add --no-checkout`, `ls-tree`,
//!   `cat-file --batch` and `worktree prune`, none of which applies a filter,
//!   runs a hook once hooks are pointed nowhere, or starts a pager.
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

use oath_core::workspace::check_workspace_path;

/// Where Git is looked for. A fixed list rather than the daemon's `PATH`, so
/// the program run is the system's, not whatever a session's environment
/// happened to put first.
const CANDIDATES: &[&str] = &["/usr/bin/git", "/bin/git", "/usr/local/bin/git"];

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
    /// `None` for a directory that is not a repository and for one with no
    /// commit yet: neither can be the base of a worktree.
    #[must_use]
    pub fn head(&self, repo: &Path) -> Option<String> {
        if std::fs::symlink_metadata(repo.join(".git")).is_err() {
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
    /// `dir` and prunes the registration.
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

    /// Forget worktrees of `repo` whose directories are gone.
    ///
    /// # Errors
    ///
    /// Returns [`GitError::Failed`] if Git did not succeed.
    pub fn prune(&self, repo: &Path) -> Result<(), GitError> {
        self.output(repo, "worktree prune", &["worktree", "prune"])
            .map(|_| ())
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
