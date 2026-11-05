//! A project's local MCP server's program, read to be digested.
//!
//! A project's integration names a program its folder holds: the file its
//! `command[0]` resolves to, the scripts its arguments name, and what its
//! `pin` globs name. A `git pull`, a branch switch, or a process with the
//! folder writable can replace any of them after a person enabled the
//! integration, so each is read here and hashed, for the integration's
//! digest to cover it, at discovery and again before every launch.
//!
//! Each file is read as the host's other walks of a tree a process can
//! write read one ([`super::walk`]): every directory on the way opened from
//! its parent's handle without following a link, the file opened without
//! following one and without blocking, judged a regular file on its handle,
//! and hashed at most to its size when opened. A link anywhere among them
//! refuses the integration rather than being followed, since what it names
//! could change without the digest changing; and so does anything that is
//! not a regular file where a file is needed.
//!
//! **Residual, recorded**: what the program loads that no rule here names, a
//! dependency installed in the project, is not covered; `pin` is how a person
//! covers it.

use std::ffi::OsStr;
use std::os::fd::OwnedFd;
use std::path::Path;

pub use oath_core::extension::ProgramFile;
use rustix::fs::{AtFlags, FileType, Mode};

use super::handles::{DIRECTORY, Tree, hash_within};
use super::walk::{self, Admit, Bounds, Budget, Visitor};

/// The most files a project's server's program is digested over: its
/// program, its scripts and its pinned files together.
///
/// **Provisional**: a server's own sources, not its installed dependencies; a
/// thousand files is far more than a server's sources and far less than a
/// dependency tree, which `pin` is not for.
pub const MAX_PROGRAM_FILES: usize = 1_000;

/// The most bytes of them read.
///
/// **Provisional**, for the reason [`MAX_PROGRAM_FILES`] gives: 64 MiB holds a
/// server's sources and an interpreter's script many times over, and is read
/// before every launch.
pub const MAX_PROGRAM_BYTES: u64 = 64 * 1024 * 1024;

/// A path the program names, and whether it must be a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// Relative to the project's root.
    pub path: String,
    /// The program itself, which must be a regular file; an argument that
    /// names nothing, or a directory, is passed over.
    pub required: bool,
}

/// Why a program could not be digested: the integration is refused.
#[derive(Debug, thiserror::Error)]
pub enum ProgramRefused {
    /// A link at a path the program names, or on the way to one, or among
    /// what a `pin` names.
    #[error(
        "{0} is a link, or is reached through one: a project's server's program, its scripts \
         and its pinned files are never read through a link, since what one names could change \
         without the integration's digest"
    )]
    Link(String),
    /// Something that is not a regular file where a file is needed.
    #[error("{0} is not a regular file")]
    NotAFile(String),
    /// More files than [`MAX_PROGRAM_FILES`].
    #[error("its program and pinned files are more than the {MAX_PROGRAM_FILES} files one may pin")]
    TooManyFiles,
    /// More bytes than [`MAX_PROGRAM_BYTES`].
    #[error(
        "its program and pinned files hold more than the {} MiB one may pin",
        MAX_PROGRAM_BYTES / (1024 * 1024)
    )]
    TooLarge,
    /// The integration's `directory` is not a real directory of the project.
    #[error("its `directory` is not a directory of the project reached through no link")]
    Directory,
    /// The walk of its pinned files stopped at a bound.
    #[error("its pinned files could not be walked whole: {0}")]
    Partial(walk::Partial),
    /// The filesystem failed.
    #[error("{path} could not be read: {error}")]
    Unreadable {
        /// Where.
        path: String,
        /// Why.
        error: std::io::Error,
    },
}

/// What is left of a program's bounds.
#[derive(Debug)]
struct Counted {
    files: Vec<ProgramFile>,
    bytes: u64,
}

impl Counted {
    /// Hash `file`, `size` bytes of it, as the file at `path`, within the
    /// program's bounds and the walk's time.
    fn hash(
        &mut self,
        path: String,
        file: std::fs::File,
        size: u64,
        budget: &mut Budget,
    ) -> Result<(), ProgramRefused> {
        if self.files.len() >= MAX_PROGRAM_FILES {
            return Err(ProgramRefused::TooManyFiles);
        }
        self.bytes = self.bytes.saturating_add(size);
        if self.bytes > MAX_PROGRAM_BYTES {
            return Err(ProgramRefused::TooLarge);
        }
        let digest = hash_within(file, size, || budget.in_time())
            .map_err(|error| ProgramRefused::Unreadable {
                path: path.clone(),
                error,
            })?
            .ok_or_else(|| {
                ProgramRefused::Partial(
                    budget
                        .stopped()
                        .unwrap_or(walk::Partial::Time(Bounds::HOST.time)),
                )
            })?;
        self.files.push(ProgramFile { path, digest });
        Ok(())
    }
}

/// The files of a project's server's program in the folder at `root`, each
/// read through no-follow handles and hashed: each of `named`, the program
/// `command[0]` resolves to when it lies in the project and each argument
/// naming a path in the integration's directory; and each regular file under
/// `directory`, relative to `root`, that one of `pins` names, in
/// `protected_paths`' glob syntax relative to `directory`. In path order, each
/// once.
///
/// # Errors
///
/// Returns [`ProgramRefused`] for a link among them or on the way to one,
/// something not a regular file where one is needed, more than
/// [`MAX_PROGRAM_FILES`] files or [`MAX_PROGRAM_BYTES`] bytes, a
/// `directory` that is no real directory, a walk past its bounds, or a file
/// that cannot be read.
pub fn program_files(
    root: &Path,
    named: &[Named],
    directory: Option<&str>,
    pins: &[String],
) -> Result<Vec<ProgramFile>, ProgramRefused> {
    within(root, named, directory, pins, Bounds::HOST)
}

/// As [`program_files`], its walk within `bounds`.
fn within(
    root: &Path,
    named: &[Named],
    directory: Option<&str>,
    pins: &[String],
    bounds: Bounds,
) -> Result<Vec<ProgramFile>, ProgramRefused> {
    let unreadable = |path: &str| {
        let path = path.to_owned();
        move |error: std::io::Error| ProgramRefused::Unreadable { path, error }
    };
    let tree = Tree::open(root).map_err(unreadable("the project's root"))?;
    let mut budget = Budget::new(bounds);
    let mut counted = Counted {
        files: Vec::new(),
        bytes: 0,
    };
    for name in named {
        read_named(&tree, name, &mut counted, &mut budget)?;
    }
    if !pins.is_empty() {
        let directory = directory.unwrap_or("");
        let start = tree
            .directory(directory)
            .map_err(unreadable(directory))?
            .ok_or(ProgramRefused::Directory)?;
        let mut pinning = Pinning {
            directory,
            pins,
            counted: &mut counted,
            refused: None,
        };
        let walked = walk::walk(
            "pin",
            &tree,
            start,
            directory.into(),
            std::path::PathBuf::new(),
            false,
            &mut budget,
            &mut pinning,
        );
        if let Some(refused) = pinning.refused {
            return Err(refused);
        }
        walked.map_err(unreadable(directory))?;
        if let Some(partial) = budget.stopped() {
            return Err(ProgramRefused::Partial(partial));
        }
    }
    let mut files = counted.files;
    files.sort_by(|a, b| a.path.cmp(&b.path));
    files.dedup_by(|a, b| a.path == b.path);
    Ok(files)
}

/// Read the file at `name.path` through handles: each directory on the way
/// opened without following a link, the leaf judged without following it.
fn read_named(
    tree: &Tree,
    name: &Named,
    counted: &mut Counted,
    budget: &mut Budget,
) -> Result<(), ProgramRefused> {
    let path = name.path.as_str();
    let link = || ProgramRefused::Link(path.to_owned());
    let absent = || {
        if name.required {
            Err(ProgramRefused::NotAFile(path.to_owned()))
        } else {
            Ok(())
        }
    };
    let unreadable = |error: std::io::Error| ProgramRefused::Unreadable {
        path: path.to_owned(),
        error,
    };
    let (dirs, leaf) = match path.rsplit_once('/') {
        Some((dirs, leaf)) => (dirs, leaf),
        None => ("", path),
    };
    let mut current: OwnedFd = rustix::fs::openat(tree.root(), c".", DIRECTORY, Mode::empty())
        .map_err(|e| unreadable(e.into()))?;
    for component in dirs.split('/').filter(|c| !c.is_empty()) {
        current = match rustix::fs::openat(&current, component, DIRECTORY, Mode::empty()) {
            Ok(next) => next,
            Err(rustix::io::Errno::NOENT) => return absent(),
            // `O_NOFOLLOW` refuses a link; a file on the way names nothing.
            Err(rustix::io::Errno::LOOP) => return Err(link()),
            Err(rustix::io::Errno::NOTDIR) => {
                return match rustix::fs::statat(&current, component, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink => {
                        Err(link())
                    }
                    _ => absent(),
                };
            }
            Err(errno) => return Err(unreadable(errno.into())),
        };
    }
    let stat = match rustix::fs::statat(&current, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(rustix::io::Errno::NOENT) => return absent(),
        Err(errno) => return Err(unreadable(errno.into())),
    };
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::Symlink => Err(link()),
        FileType::Directory if !name.required => Ok(()),
        FileType::RegularFile => {
            let Some((file, stat)) =
                walk::open_regular(&current, OsStr::new(leaf)).map_err(unreadable)?
            else {
                // Swapped since it was judged: never read.
                return Err(ProgramRefused::NotAFile(path.to_owned()));
            };
            let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
            counted.hash(path.to_owned(), file, size, budget)
        }
        _ => Err(ProgramRefused::NotAFile(path.to_owned())),
    }
}

/// The walk of a program's directory for what its `pin` globs name.
struct Pinning<'a> {
    directory: &'a str,
    pins: &'a [String],
    counted: &'a mut Counted,
    refused: Option<ProgramRefused>,
}

impl Pinning<'_> {
    /// Whether a pin names `shown`, relative to the directory.
    fn pinned(&self, shown: &Path) -> bool {
        let shown = shown.to_string_lossy();
        self.pins
            .iter()
            .any(|pin| crate::capability::glob::matches(pin, &shown))
    }

    /// `shown` relative to the project's root.
    fn rooted(&self, shown: &Path) -> String {
        let shown = shown.to_string_lossy();
        if self.directory.is_empty() {
            shown.into_owned()
        } else {
            format!("{}/{shown}", self.directory)
        }
    }

    /// Stop the walk with `refused`.
    fn refuse(&mut self, refused: ProgramRefused) -> std::io::Error {
        let error = std::io::Error::other(refused.to_string());
        self.refused = Some(refused);
        error
    }
}

impl Visitor for Pinning<'_> {
    fn admit(&mut self, _name: &OsStr, _shown: &Path) -> Admit {
        Admit::Judge
    }

    fn file(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        shown: &Path,
        budget: &mut Budget,
    ) -> std::io::Result<()> {
        if !self.pinned(shown) {
            return Ok(());
        }
        let path = self.rooted(shown);
        let Some((file, stat)) = walk::open_regular(dir, name).map_err(|e| walk::at(shown, e))?
        else {
            return Err(self.refuse(ProgramRefused::NotAFile(path)));
        };
        let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
        match self.counted.hash(path, file, size, budget) {
            Ok(()) => Ok(()),
            Err(refused) => Err(self.refuse(refused)),
        }
    }

    fn link(
        &mut self,
        _dir: &OwnedFd,
        _name: &OsStr,
        shown: &Path,
        _real: &Path,
        _budget: &mut Budget,
    ) -> std::io::Result<Option<std::path::PathBuf>> {
        // A link a pin names refuses the integration; one it does not is
        // passed over, never followed.
        if self.pinned(shown) {
            let path = self.rooted(shown);
            return Err(self.refuse(ProgramRefused::Link(path)));
        }
        Ok(None)
    }

    fn other(&mut self, shown: &Path) -> std::io::Result<()> {
        if self.pinned(shown) {
            let path = self.rooted(shown);
            return Err(self.refuse(ProgramRefused::NotAFile(path)));
        }
        Ok(())
    }

    fn done(&self) -> bool {
        self.refused.is_some()
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn named(path: &str, required: bool) -> Named {
        Named {
            path: path.to_owned(),
            required,
        }
    }

    fn folder() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("srv/src/pkg")).unwrap();
        std::fs::write(dir.path().join("srv/run"), "#!/bin/sh\n").unwrap();
        std::fs::write(dir.path().join("srv/server.py"), "print(1)\n").unwrap();
        std::fs::write(dir.path().join("srv/src/a.py"), "a = 1\n").unwrap();
        std::fs::write(dir.path().join("srv/src/pkg/b.py"), "b = 2\n").unwrap();
        std::fs::write(dir.path().join("srv/src/notes.txt"), "not pinned\n").unwrap();
        dir
    }

    fn paths(files: &[ProgramFile]) -> Vec<&str> {
        files.iter().map(|f| f.path.as_str()).collect()
    }

    // The program, an argument naming a file of the directory and each pinned
    // file are digested, in path order, each once; an argument naming nothing
    // or a directory is passed over.
    #[test]
    fn the_program_its_scripts_and_its_pinned_files_are_digested() {
        let dir = folder();
        let files = program_files(
            dir.path(),
            &[
                named("srv/run", true),
                named("srv/server.py", false),
                named("srv/--port", false),
                named("srv/src", false),
                named("srv/src/a.py", false),
            ],
            Some("srv"),
            &["src/**/*.py".to_owned()],
        )
        .unwrap();
        assert_eq!(
            paths(&files),
            [
                "srv/run",
                "srv/server.py",
                "srv/src/a.py",
                "srv/src/pkg/b.py"
            ]
        );
        let before = files.clone();
        std::fs::write(dir.path().join("srv/src/pkg/b.py"), "b = 3\n").unwrap();
        let after = program_files(
            dir.path(),
            &[named("srv/run", true)],
            Some("srv"),
            &["src/**/*.py".to_owned()],
        )
        .unwrap();
        let changed = |path: &str| {
            before.iter().find(|f| f.path == path).map(|f| &f.digest)
                != after.iter().find(|f| f.path == path).map(|f| &f.digest)
        };
        assert!(changed("srv/src/pkg/b.py"));
        assert!(!changed("srv/src/a.py"));
    }

    // A link among them refuses: the program, an argument, a directory on the
    // way, or a file a pin names; a link no pin names is passed over and never
    // followed.
    #[test]
    fn a_link_among_them_refuses() {
        let dir = folder();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("evil.py"), "x\n").unwrap();
        symlink(
            outside.path().join("evil.py"),
            dir.path().join("srv/linked.py"),
        )
        .unwrap();
        symlink(dir.path().join("srv/src"), dir.path().join("srv/via")).unwrap();
        for (path, required) in [("srv/linked.py", true), ("srv/linked.py", false)] {
            assert!(matches!(
                program_files(dir.path(), &[named(path, required)], Some("srv"), &[]),
                Err(ProgramRefused::Link(at)) if at == path
            ));
        }
        assert!(matches!(
            program_files(
                dir.path(),
                &[named("srv/via/a.py", false)],
                Some("srv"),
                &[]
            ),
            Err(ProgramRefused::Link(_))
        ));
        assert!(matches!(
            program_files(dir.path(), &[], Some("srv"), &["*.py".to_owned()]),
            Err(ProgramRefused::Link(at)) if at == "srv/linked.py"
        ));
        // Not pinned: passed over, and what it names never read.
        let files = program_files(dir.path(), &[], Some("srv"), &["src/*.py".to_owned()]).unwrap();
        assert_eq!(paths(&files), ["srv/src/a.py"]);
        // A `directory` that is a link is no directory of the project.
        assert!(matches!(
            program_files(dir.path(), &[], Some("srv/via"), &["*.py".to_owned()]),
            Err(ProgramRefused::Directory)
        ));
    }

    // The program must be a regular file; a FIFO is neither read nor waited on.
    #[test]
    fn the_program_must_be_a_regular_file_and_a_fifo_is_never_waited_on() {
        let dir = folder();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            dir.path().join("srv/fifo.py"),
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        for (path, required) in [
            ("srv/fifo.py", true),
            ("srv/fifo.py", false),
            ("srv/src", true),
        ] {
            assert!(matches!(
                program_files(dir.path(), &[named(path, required)], Some("srv"), &[]),
                Err(ProgramRefused::NotAFile(_))
            ));
        }
        assert!(matches!(
            program_files(dir.path(), &[], Some("srv"), &["*.py".to_owned()]),
            Err(ProgramRefused::NotAFile(at)) if at == "srv/fifo.py"
        ));
        assert!(matches!(
            program_files(dir.path(), &[named("srv/missing", true)], Some("srv"), &[]),
            Err(ProgramRefused::NotAFile(_))
        ));
    }

    // A pinned walk past its bounds is refused, never taken for whole.
    #[test]
    fn a_pinned_walk_past_its_bounds_is_refused() {
        let dir = folder();
        let bounds = Bounds {
            entries: 2,
            ..Bounds::HOST
        };
        assert!(matches!(
            within(
                dir.path(),
                &[],
                Some("srv"),
                &["**/*.py".to_owned()],
                bounds
            ),
            Err(ProgramRefused::Partial(walk::Partial::Entries(2)))
        ));
    }

    // Provisional: at most a thousand files and 64 MiB.
    #[test]
    fn a_program_past_its_bounds_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("many")).unwrap();
        for n in 0..=MAX_PROGRAM_FILES {
            std::fs::write(dir.path().join(format!("many/{n}.py")), "").unwrap();
        }
        assert!(matches!(
            program_files(dir.path(), &[], Some("many"), &["*.py".to_owned()]),
            Err(ProgramRefused::TooManyFiles)
        ));
        std::fs::create_dir(dir.path().join("large")).unwrap();
        let file = std::fs::File::create(dir.path().join("large/big.bin")).unwrap();
        file.set_len(MAX_PROGRAM_BYTES + 1).unwrap();
        assert!(matches!(
            program_files(dir.path(), &[named("large/big.bin", true)], None, &[]),
            Err(ProgramRefused::TooLarge)
        ));
    }
}
