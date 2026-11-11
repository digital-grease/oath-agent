//! What a restore point's scan keeps of what Git ignores: the repository a
//! folder is judged by, each region of the folder and how it is judged, the
//! tracked paths, and an ignored directory's measure.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Mode};
use rustix::io::Errno;

use super::super::git::{CheckIgnore, Git};
use super::super::handles::{DIRECTORY, Tree};
use super::super::manifest;
use super::super::walk::{self, Admit, Budget, Cannot, Partial, Visitor};
use super::ScanBounds;

/// How a region of the folder is judged.
#[derive(Debug)]
pub(super) enum Kind {
    /// No repository: nothing is ignored, a fact of the folder **(Q3)**.
    NoRepository,
    /// By host Git's co-process for its repository.
    Judged(Box<CheckIgnore>),
    /// With no Git judgment, and why: every untracked directory measured
    /// as an ignored one is, and nothing it could not judge stored.
    Unanswered(String),
}

/// A part of the folder judged one way: the folder itself, or a repository
/// nested in a folder in none, from its own top.
#[derive(Debug)]
pub(super) struct Region {
    /// Its root, by its path in the folder, empty for the folder's own.
    pub(super) root: String,
    /// The root's path under its repository's top, where the folder lies
    /// within an enclosing repository: what each path asked of Git begins
    /// with. Empty otherwise.
    prefix: String,
    /// Its repository's top on the host, where it has one.
    top: Option<PathBuf>,
    pub(super) kind: Kind,
    /// The paths its repository's `HEAD` tracks, by their paths under the
    /// top, read once when first needed: `Some(None)` where there is no
    /// `HEAD` to read, so nothing is tracked.
    tracked: Option<Option<BTreeSet<String>>>,
}

impl Region {
    /// A region with no repository.
    pub(super) const fn none(root: String) -> Self {
        Self {
            root,
            prefix: String::new(),
            top: None,
            kind: Kind::NoRepository,
            tracked: None,
        }
    }

    /// A region of the repository at `top`, its root `prefix` under it,
    /// judged by `asked`, or with no judgment and why.
    pub(super) const fn repository(root: String, prefix: String, top: PathBuf, kind: Kind) -> Self {
        Self {
            root,
            prefix,
            top: Some(top),
            kind,
            tracked: None,
        }
    }

    /// The key its ignore files are remembered under.
    pub(super) fn key(&self, what: &str) -> String {
        format!("{}:{what}", self.root)
    }

    /// `path`, a path of the folder within this region, as its repository's
    /// top names it.
    pub(super) fn under_top(&self, path: &str) -> String {
        let inside = if self.root.is_empty() {
            path
        } else {
            path.strip_prefix(&self.root)
                .and_then(|rest| rest.strip_prefix('/'))
                .unwrap_or(path)
        };
        if self.prefix.is_empty() {
            inside.to_owned()
        } else {
            format!("{}/{inside}", self.prefix)
        }
    }

    /// Whether its judgment is Git's.
    pub(super) const fn judged(&self) -> bool {
        matches!(self.kind, Kind::Judged(_))
    }

    /// Stop judging by Git, saying why: the co-process is ended, and every
    /// verdict not yet given is not asked.
    pub(super) fn unanswered(&mut self, why: String) {
        if matches!(self.kind, Kind::Judged(_)) {
            tracing::warn!(%why, "host Git stopped answering a restore point's scan");
            self.kind = Kind::Unanswered(why);
        }
    }

    /// Whether `HEAD` tracks `path`, a path of the folder.
    pub(super) fn tracks(&mut self, git: Option<&Git>, path: &str) -> bool {
        let under = self.under_top(path);
        self.tracked(git).is_some_and(|set| set.contains(&under))
    }

    /// Whether `HEAD` tracks anything beneath the directory `path`.
    pub(super) fn tracks_beneath(&mut self, git: Option<&Git>, path: &str) -> bool {
        let under = format!("{}/", self.under_top(path));
        self.tracked(git).is_some_and(|set| {
            set.range(under.clone()..)
                .next()
                .is_some_and(|first| first.starts_with(&under))
        })
    }

    fn tracked(&mut self, git: Option<&Git>) -> Option<&BTreeSet<String>> {
        if self.tracked.is_none() {
            let read = match (git, &self.top) {
                (Some(git), Some(top)) => git.tracked(top).unwrap_or_else(|error| {
                    tracing::warn!(%error, "a repository's tracked paths could not be read");
                    None
                }),
                _ => None,
            };
            self.tracked = Some(read);
        }
        self.tracked.as_ref().and_then(Option::as_ref)
    }
}

/// The most of a `.git` file read to judge it a pointer to a repository's
/// directory: one line, `gitdir: ` and a path.
///
/// **Provisional**: `PATH_MAX`, 4,096 bytes, beyond which no system call
/// takes the path it names, and the prefix and a line's end; a larger one
/// names no directory Git could open, and is no repository.
pub(super) const MAX_GITFILE_BYTES: u64 = 4096 + 16;

/// Whether the `.git` in the directory `dir` makes it a repository, as
/// Git's own discovery decides one (the milestone's, from a defect its fifth
/// found): a `.git` directory only when it is a valid repository's directory, a
/// `HEAD` in it with `objects` and `refs`, or with a `commondir` (the names the
/// file tools judge a repository by,
/// `super::super::handles::holds_repository`); a `.git` file only when it names
/// a repository's directory, `gitdir: ` and a path. Read through the handle
/// `dir`, the `.git` opened without following a link or blocking.
///
/// An empty `.git` is no repository: a sandbox's launch in a folder with
/// none leaves one there as a mount point (`crate::sandbox::bubblewrap`,
/// the `.git` arm), and Git ignores it when it looks for a repository.
/// Nor is a link, a `.git` file that names nothing, or anything else: Git
/// refuses an invalid `.git` file outright, where this judgment goes on as
/// though none stood there, the folder then judged by what lies above it or
/// as in no repository **[Q3]**.
pub(super) fn holds_git(dir: &OwnedFd) -> bool {
    match rustix::fs::openat(dir, c".git", DIRECTORY, Mode::empty()) {
        Ok(git) => {
            super::super::handles::holds_repository(super::super::handles::repository_names(&git))
        }
        // A file, or a link, which `O_NOFOLLOW` with `O_DIRECTORY` refuses
        // as no directory before it refuses it as a link.
        Err(Errno::NOTDIR) => names_a_gitdir(dir),
        Err(_) => false,
    }
}

/// Whether the `.git` in `dir` names a repository's directory: `gitdir: `
/// and a path, on one line with no NUL, within [`MAX_GITFILE_BYTES`],
/// opened without following a link and without blocking.
fn names_a_gitdir(dir: &OwnedFd) -> bool {
    let Ok(file) = rustix::fs::openat(dir, c".git", super::super::handles::READ, Mode::empty())
    else {
        return false;
    };
    // A FIFO opened without blocking reads nothing, or fails once its
    // writer has nothing more, and a device is read within the bound: none
    // reads as a pointer, so what it is need not be judged first.
    let mut bytes = Vec::new();
    let read = std::io::Read::read_to_end(
        &mut std::io::Read::take(std::fs::File::from(file), MAX_GITFILE_BYTES + 1),
        &mut bytes,
    );
    if read.is_err() || bytes.len() as u64 > MAX_GITFILE_BYTES {
        return false;
    }
    let Some(rest) = bytes.strip_prefix(b"gitdir: ") else {
        return false;
    };
    let line = rest.strip_suffix(b"\n").unwrap_or(rest);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    !line.is_empty() && !line.contains(&b'\n') && !line.contains(&0)
}

/// Whether the directory at `dir`, on the host, holds a `.git` that makes
/// it a repository ([`holds_git`]): opened by its name, as the directories
/// above a folder are the person's, and the `.git` in it judged through that
/// handle.
fn holds_git_at(dir: &Path) -> bool {
    rustix::fs::open(
        dir,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        Mode::empty(),
    )
    .is_ok_and(|handle| holds_git(&handle))
}

/// The repository the folder at `folder` is judged: found by looking for a
/// `.git` that makes a repository ([`holds_git`]) in the folder itself and then
/// in each directory above it, never below, as far as the filesystem's root.
/// Each directory is opened by its name, those above the folder being the
/// person's, mounted writable by no sandbox, so a name is safe there; the
/// `.git` in it is judged through that handle. An empty or invalid `.git` is
/// passed by, as Git passes an empty one by. Its top, and the folder's path
/// under it, `/`-separated; `None` for a folder in no repository. A folder
/// under a top whose path is no workspace path cannot be asked about and is
/// returned with no prefix it could use: `Some((top, None))`.
pub(super) fn enclosing(folder: &Path) -> Option<(PathBuf, Option<String>)> {
    let mut at = Some(folder);
    while let Some(dir) = at {
        if holds_git_at(dir) {
            let under = folder.strip_prefix(dir).ok()?;
            let prefix = manifest::written(under);
            let usable = under.to_str().is_some()
                && (prefix.is_empty()
                    || oath_core::workspace::check_workspace_path(&prefix).is_ok());
            return Some((dir.to_path_buf(), usable.then_some(prefix)));
        }
        at = dir.parent();
    }
    None
}

/// The region judging the folder at `folder` by its enclosing repository,
/// or none.
pub(super) fn region_of_folder(git: Option<&Git>, folder: &Path) -> Region {
    let Some((top, prefix)) = enclosing(folder) else {
        return Region::none(String::new());
    };
    let Some(prefix) = prefix else {
        return Region::repository(
            String::new(),
            String::new(),
            top,
            Kind::Unanswered("the folder's path under its repository is no workspace path".into()),
        );
    };
    let kind = asked(git, &top);
    Region::repository(String::new(), prefix, top, kind)
}

/// The region judging a repository nested at `root` in a folder in none,
/// by its own rules from its own top (**(Q3)**): `dir` is its handle as the
/// walk holds it, and Git, which opens it by its name, is asked only where that
/// name still reaches the same directory.
pub(super) fn region_of_nested(
    git: Option<&Git>,
    folder: &Path,
    root: String,
    dir: &OwnedFd,
) -> Region {
    let top = folder.join(&root);
    let held = rustix::fs::fstat(dir).map(|stat| super::super::handles::identity(&stat));
    let named = std::fs::metadata(&top).map(|meta| {
        use std::os::unix::fs::MetadataExt as _;
        (meta.dev(), meta.ino())
    });
    let kind = match (held, named) {
        (Ok(held), Ok(named)) if held == named => asked(git, &top),
        _ => Kind::Unanswered(format!("{root} changed while it was judged")),
    };
    Region::repository(root, String::new(), top, kind)
}

/// Git's co-process for the repository at `top`, or why there is none.
fn asked(git: Option<&Git>, top: &Path) -> Kind {
    let Some(git) = git else {
        return Kind::Unanswered("host Git is not installed where the host looks for it".into());
    };
    match git.check_ignore(top) {
        Ok(asking) => Kind::Judged(Box::new(asking)),
        Err(error) => Kind::Unanswered(error.to_string()),
    }
}

/// What a measure of an ignored directory found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Measured {
    /// Within the bound: kept whole.
    Within { entries: u64, bytes: u64 },
    /// Past it, as far as the measure went: left whole.
    Over { entries: u64, bytes: u64 },
    /// The scan's own bounds ran out while it measured.
    PastBound,
    /// No directory now: swapped for something else since it was judged.
    Other,
    /// It cannot be listed or entered.
    Unreadable,
    /// Gone since it was judged.
    Gone,
}

/// Measure the directory `name` in `dir`, at `shown`, by a walk of its own
/// through handles (`isolation.listed`'s subject `restore-measure`),
/// bounded at the bounds' ignored directory's entries and bytes, its
/// entries counted toward `budget`'s, at most one more than the bound. It reads
/// no file: a file's bytes are its size.
pub(super) fn measure(
    tree: &Tree,
    dir: &OwnedFd,
    name: &OsStr,
    shown: &Path,
    bounds: &ScanBounds,
    budget: &mut Budget,
) -> std::io::Result<Measured> {
    let start = match rustix::fs::openat(dir, name, DIRECTORY, Mode::empty()) {
        Ok(start) => start,
        Err(Errno::LOOP | Errno::NOTDIR) => return Ok(Measured::Other),
        Err(Errno::NOENT) => return Ok(Measured::Gone),
        Err(Errno::ACCESS | Errno::PERM) => return Ok(Measured::Unreadable),
        Err(errno) => return Err(walk::at(shown, errno.into())),
    };
    let mut within = budget.within(bounds.ignored_directory_entries, u64::MAX);
    let mut measuring = Measuring {
        bytes: 0,
        limit: bounds.ignored_directory_bytes,
        over: false,
    };
    walk::walk(
        "restore-measure",
        tree,
        start,
        shown.to_path_buf(),
        shown.to_path_buf(),
        false,
        &mut within,
        &mut measuring,
    )?;
    let past_entries = matches!(within.stopped(), Some(Partial::Entries(_)));
    // What it judged, and the one past the bound that stopped it, which a
    // listing past the bound stops before it judges any.
    let judged = within.judged() + u64::from(past_entries);
    if !budget.charge(judged) || matches!(within.stopped(), Some(Partial::Time(_))) {
        return Ok(Measured::PastBound);
    }
    Ok(if past_entries {
        // More than the bound: as far as the measure went.
        Measured::Over {
            entries: bounds.ignored_directory_entries + 1,
            bytes: measuring.bytes,
        }
    } else if measuring.over {
        Measured::Over {
            entries: judged,
            bytes: measuring.bytes,
        }
    } else {
        Measured::Within {
            entries: judged,
            bytes: measuring.bytes,
        }
    })
}

/// A measure's visitor: each file's size summed, judged on its parent's
/// handle without following a link and never read, until the bytes pass
/// their bound.
#[derive(Debug)]
struct Measuring {
    bytes: u64,
    limit: u64,
    over: bool,
}

impl Visitor for Measuring {
    fn admit(&mut self, name: &OsStr, _shown: &Path) -> Admit {
        if manifest::skipped(name) {
            Admit::Skip
        } else {
            Admit::Judge
        }
    }

    fn file(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        _shown: &Path,
        _budget: &mut Budget,
    ) -> std::io::Result<()> {
        if let Ok(stat) = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            self.bytes = self
                .bytes
                .saturating_add(u64::try_from(stat.st_size).unwrap_or(u64::MAX));
            self.over |= self.bytes > self.limit;
        }
        Ok(())
    }

    fn other(&mut self, _shown: &Path) -> std::io::Result<()> {
        Ok(())
    }

    fn cannot_judge(&mut self, _shown: &Path, _cannot: Cannot, errno: Errno) -> bool {
        // An unreadable part of an ignored directory is counted, and the
        // scan that enters it records it as unreadable.
        matches!(errno, Errno::ACCESS | Errno::PERM)
    }

    fn done(&self) -> bool {
        self.over
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repository(dir: &Path) {
        for args in [
            &["init", "-q"][..],
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "base",
            ],
        ] {
            let ran = std::process::Command::new("git")
                .current_dir(dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .output()
                .unwrap();
            assert!(ran.status.success());
        }
    }

    fn held(dir: &Path) -> OwnedFd {
        rustix::fs::open(
            dir,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap()
    }

    // **[Q3]**, and the defect the milestone's found: a `.git` makes a
    // directory a repository only as Git's own discovery takes one. An empty
    // `.git`, which a sandbox's launch leaves as its mount point, is none; nor
    // is an invalid `.git` directory, a `.git` file that names no directory, a
    // link or a FIFO. A valid directory, a linked worktree's `commondir` form
    // among them, and a `.git` file naming one, are.
    #[test]
    fn a_git_makes_a_repository_only_as_git_takes_one() {
        let at = tempfile::tempdir().unwrap();
        let case = |name: &str, make: &dyn Fn(&Path)| {
            let dir = at.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            make(&dir.join(".git"));
            holds_git(&held(&dir))
        };
        let dir = |names: &'static [&'static str]| {
            move |git: &Path| {
                std::fs::create_dir(git).unwrap();
                for name in names {
                    if *name == "HEAD" || *name == "commondir" {
                        std::fs::write(git.join(name), "ref: refs/heads/main\n").unwrap();
                    } else {
                        std::fs::create_dir(git.join(name)).unwrap();
                    }
                }
            }
        };
        assert!(!case("empty", &dir(&[])), "an empty .git is no repository");
        assert!(!case("headless", &dir(&["objects", "refs"])));
        assert!(!case("no-refs", &dir(&["HEAD", "objects"])));
        assert!(case("valid", &dir(&["HEAD", "objects", "refs"])));
        assert!(case("worktree", &dir(&["HEAD", "commondir"])));
        let file = |content: &'static [u8]| move |git: &Path| std::fs::write(git, content).unwrap();
        assert!(case(
            "gitfile",
            &file(b"gitdir: /elsewhere/.git/worktrees/x\n")
        ));
        assert!(case("gitfile-crlf", &file(b"gitdir: ../repo.git\r\n")));
        assert!(!case("empty-file", &file(b"")));
        assert!(!case("junk", &file(b"not a pointer\n")));
        assert!(!case("no-path", &file(b"gitdir: \n")));
        assert!(!case("two-lines", &file(b"gitdir: a\nb\n")));
        let long = vec![b'a'; usize::try_from(MAX_GITFILE_BYTES).unwrap()];
        assert!(!case("too-long", &move |git: &Path| {
            let mut bytes = b"gitdir: ".to_vec();
            bytes.extend_from_slice(&long);
            std::fs::write(git, bytes).unwrap();
        }));
        assert!(!case("nul", &file(b"gitdir: a\0b\n")));
        // A FIFO holding a pointer's bytes, written by a process holding it
        // open: never read as one.
        let held_open = std::cell::RefCell::new(None);
        assert!(!case("fifo-with-bytes", &|git: &Path| {
            rustix::fs::mknodat(
                rustix::fs::CWD,
                git,
                rustix::fs::FileType::Fifo,
                Mode::from_raw_mode(0o644),
                0,
            )
            .unwrap();
            let writer = rustix::fs::open(git, rustix::fs::OFlags::RDWR, Mode::empty()).unwrap();
            rustix::io::write(&writer, b"gitdir: elsewhere\n").unwrap();
            *held_open.borrow_mut() = Some(writer);
        }));
        drop(held_open);
        let pointer = at.path().join("gitfile/.git");
        assert!(
            !case("link-to-gitfile", &move |git: &Path| {
                std::os::unix::fs::symlink(&pointer, git).unwrap();
            }),
            "a link to a valid .git file is never followed"
        );
        let valid = at.path().join("valid/.git");
        assert!(!case("link", &move |git: &Path| {
            std::os::unix::fs::symlink(&valid, git).unwrap();
        }));
        assert!(!case("fifo", &|git: &Path| {
            rustix::fs::mknodat(
                rustix::fs::CWD,
                git,
                rustix::fs::FileType::Fifo,
                Mode::from_raw_mode(0o644),
                0,
            )
            .unwrap();
        }));
    }

    // The look for the repository a folder lies in passes an empty `.git` by,
    // as Git does: a folder holding one, inside a repository, is judged by that
    // repository, and one in none is in none.
    #[test]
    fn an_empty_git_is_passed_by_when_the_enclosing_repository_is_found() {
        let at = tempfile::tempdir().unwrap();
        let top = at.path().join("top");
        std::fs::create_dir_all(top.join("sub/.git")).unwrap();
        let lone = at.path().join("lone");
        std::fs::create_dir_all(lone.join(".git")).unwrap();
        assert_eq!(enclosing(&lone), None, "an empty .git is no repository");
        assert_eq!(enclosing(&top.join("sub")), None);
        repository(&top);
        assert_eq!(
            enclosing(&top.join("sub")),
            Some((top.clone(), Some("sub".to_owned()))),
            "judged by the repository above"
        );
    }

    // **[Q3]**: a repository nested in a folder in none is judged by Git from
    // its own top, which Git opens by its name: only where that name still
    // reaches the directory the walk holds. One swapped since, the name now
    // another directory's, has no judgment.
    #[test]
    fn a_nested_repository_is_judged_only_where_its_name_is_the_directory_held() {
        let git = Git::find().expect("host Git is installed where the host looks");
        let folder = tempfile::tempdir().unwrap();
        for name in ["nested", "other"] {
            std::fs::create_dir(folder.path().join(name)).unwrap();
            repository(&folder.path().join(name));
        }
        let held = |name: &str| {
            rustix::fs::open(
                folder.path().join(name),
                rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
                Mode::empty(),
            )
            .unwrap()
        };
        let judged = region_of_nested(Some(&git), folder.path(), "nested".into(), &held("nested"));
        assert!(judged.judged(), "{:?}", judged.kind);
        let swapped = region_of_nested(Some(&git), folder.path(), "nested".into(), &held("other"));
        assert!(
            matches!(&swapped.kind, Kind::Unanswered(why) if why.contains("changed")),
            "{:?}",
            swapped.kind
        );
    }
}
