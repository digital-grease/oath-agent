//! The host's walk of a tree a sandboxed process can write.
//!
//! A revision scan, a copy view, a verifier's copy, a read-only snapshot's
//! modes, a search and a publish's judgement each walk a folder a process may
//! be writing while they run. They walk it here, in the protected walk's
//! discipline: each directory opened from its parent's handle without following
//! a link, a bounded set of those handles held, and each entry judged with
//! `fstatat(AT_SYMLINK_NOFOLLOW)` on its parent's handle, never by the type
//! `readdir` reported nor by its name from the root. A directory swapped for a
//! link after it was judged fails to open as one and is counted as something
//! else, never entered; a file is opened by its visitor from its parent's
//! handle without following a link and without blocking, and judged a regular
//! file on that handle, so a FIFO, a socket or a link swapped in after the
//! listing is neither read nor waited on.
//!
//! A walk is bounded in bytes read, entries judged and time
//! ([`Bounds::HOST`]); past a bound it stops and says why ([`Partial`]),
//! and its caller says its result is partial, or refuses it, rather than
//! taking it for whole.
//!
//! A search follows a link inside the folder (`follow`), as the file tools
//! do: the link is resolved by the handle resolver (`isolation::handles`),
//! kept only when it lands inside the folder, and a linked directory entered
//! through the handle the resolution reached, each directory entered once
//! by its device and inode so a cycle of links ends.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, FileType, Mode};

use super::handles::{DIRECTORY, Tree, identity};

/// What a walk may cost before it stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The most bytes of file content it reads.
    pub bytes: u64,
    /// The most entries it judges.
    pub entries: u64,
    /// The longest it runs.
    pub time: Duration,
}

impl Bounds {
    /// The bounds of the host's walks of a tree a process can write: a
    /// revision scan, a copy view and a verifier's copy.
    ///
    /// **Provisional**: 4 GiB, 200,000 entries and 60 seconds, each named for
    /// what it protects: the bytes the host reads, since the sandbox bounds a
    /// file at 1 GiB and not their number, so a thousand sparse files cost no
    /// disk and would make every later patch hash a terabyte; the entries it
    /// holds in memory; and how long a call waits on it. Chosen to be far above
    /// a real repository (this one is under 50,000 entries) and far below what
    /// makes the host stall.
    pub const HOST: Self = Self {
        bytes: 4 * 1024 * 1024 * 1024,
        entries: 200_000,
        time: Duration::from_secs(60),
    };
}

/// Why a walk stopped before it was whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Partial {
    /// It would have read more than its bytes.
    Bytes(u64),
    /// It would have judged more than its entries.
    Entries(u64),
    /// It ran past its time.
    Time(Duration),
}

impl std::fmt::Display for Partial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bytes(bytes) => write!(
                f,
                "the folder's files hold more than the {} MiB a walk of it reads",
                bytes / (1024 * 1024)
            ),
            Self::Entries(entries) => write!(
                f,
                "the folder holds more than the {entries} entries a walk of it judges"
            ),
            Self::Time(time) => write!(
                f,
                "walking the folder took longer than its {} seconds",
                time.as_secs()
            ),
        }
    }
}

/// A walk past its bounds, as an error: what a caller that needs the whole
/// tree, a copy view or a change set, refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the folder is too large to walk whole: {0}")]
pub struct TooLarge(pub Partial);

impl TooLarge {
    /// As an I/O error, which [`TooLarge::of`] finds again.
    #[must_use]
    pub fn into_io(self) -> std::io::Error {
        std::io::Error::other(self)
    }

    /// The bound an I/O error from a walk says it passed, if it says one.
    #[must_use]
    pub fn of(error: &std::io::Error) -> Option<Self> {
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Self>())
            .copied()
    }
}

/// What is left of a walk's bounds.
#[derive(Debug)]
pub(crate) struct Budget {
    bounds: Bounds,
    bytes: u64,
    entries: u64,
    deadline: Instant,
    stopped: Option<Partial>,
}

impl Budget {
    /// A walk's whole bounds, its time counted from now.
    pub(crate) fn new(bounds: Bounds) -> Self {
        Self {
            bounds,
            bytes: bounds.bytes,
            entries: bounds.entries,
            deadline: Instant::now() + bounds.time,
            stopped: None,
        }
    }

    /// Why the walk stopped, if it did.
    pub(crate) const fn stopped(&self) -> Option<Partial> {
        self.stopped
    }

    /// Count one entry judged: `false`, the walk stopped, past the entries
    /// or the time.
    pub(crate) fn entry(&mut self) -> bool {
        if !self.in_time() {
            return false;
        }
        if self.entries == 0 {
            self.stopped = Some(Partial::Entries(self.bounds.entries));
            return false;
        }
        self.entries -= 1;
        true
    }

    /// Take `bytes` to read: `false`, the walk stopped, past the bytes.
    pub(crate) fn bytes(&mut self, bytes: u64) -> bool {
        if self.stopped.is_some() {
            return false;
        }
        if bytes > self.bytes {
            self.stopped = Some(Partial::Bytes(self.bounds.bytes));
            return false;
        }
        self.bytes -= bytes;
        true
    }

    /// Whether the walk is within its time: `false`, the walk stopped.
    pub(crate) fn in_time(&mut self) -> bool {
        if self.stopped.is_some() {
            return false;
        }
        if Instant::now() >= self.deadline {
            self.stopped = Some(Partial::Time(self.bounds.time));
            return false;
        }
        true
    }
}

/// What a visitor says of an entry before it is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admit {
    /// Neither judged nor counted: a `.git` or a `.oath`, or a path left
    /// out.
    Skip,
    /// Counted as something else without being judged: a name a manifest
    /// cannot write.
    Other,
    /// Judged.
    Judge,
}

/// What a walk does with what it finds. Every path a visitor is given is
/// relative to the tree's root, as the walk reached it: through a linked
/// directory, where the walk follows one, by the link's name.
pub(crate) trait Visitor {
    /// Whether to judge the entry `name` at `shown`.
    fn admit(&mut self, _name: &OsStr, _shown: &Path) -> Admit {
        Admit::Judge
    }

    /// A directory entered, the root's `shown` empty: its handle, before its
    /// entries.
    fn entered(&mut self, _shown: &Path, _dir: &OwnedFd) -> std::io::Result<()> {
        Ok(())
    }

    /// A directory whose entries are all done: its handle.
    fn left(&mut self, _shown: &Path, _dir: &OwnedFd) -> std::io::Result<()> {
        Ok(())
    }

    /// A directory that could not be opened to be read: a handle to read
    /// it with, once the visitor has given its owner's read back, or `None`
    /// for the walk to fail with the error it met.
    fn unreadable(
        &mut self,
        _parent: &OwnedFd,
        _name: &OsStr,
        _shown: &Path,
    ) -> std::io::Result<Option<OwnedFd>> {
        Ok(None)
    }

    /// An entry judged a regular file, `name` in `dir`: the visitor opens it
    /// itself, from `dir`, without following a link and without blocking,
    /// and judges it again on its handle.
    fn file(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        shown: &Path,
        budget: &mut Budget,
    ) -> std::io::Result<()>;

    /// An entry judged a link, `name` in `dir`, at `real` through real
    /// directories: where the visitor follows it to a directory inside the
    /// folder, that directory's path from the root through real
    /// directories, for the walk to enter.
    fn link(
        &mut self,
        _dir: &OwnedFd,
        _name: &OsStr,
        shown: &Path,
        _real: &Path,
        _budget: &mut Budget,
    ) -> std::io::Result<Option<PathBuf>> {
        self.other(shown)?;
        Ok(None)
    }

    /// Anything else: a FIFO, a socket, a device, or a directory swapped
    /// since it was judged.
    fn other(&mut self, shown: &Path) -> std::io::Result<()>;

    /// Whether the visitor has seen enough, and the walk ends.
    fn done(&self) -> bool {
        false
    }
}

/// How many directories on its way down a walk keeps open, besides the
/// root's: as many as the protected walk keeps
/// (`crate::protected`'s `HELD_DIRECTORIES`), for the same reason. One let go
/// is opened again through `..` from its child, or from the root through real
/// directories, checked to be the same directory.
const HELD: usize = 16;

/// A directory still to enter.
#[derive(Debug)]
enum Pending {
    /// An entry of the directory it is listed in.
    Child(OsString),
    /// A linked directory, by its path through real directories and the
    /// path the walk shows it at.
    Linked { real: PathBuf, shown: PathBuf },
}

/// One directory on the walk's way down.
#[derive(Debug)]
struct Frame {
    /// Held for the root and the deepest [`HELD`].
    fd: Option<OwnedFd>,
    identity: (u64, u64),
    real: PathBuf,
    shown: PathBuf,
    /// What is still to enter, the next last.
    pending: Vec<Pending>,
}

/// Walk `tree` from the directory `start`, `real` through real directories
/// and shown at `shown`, calling `visitor` for what it finds, within
/// `budget`; following a link inside the folder where `follow`. A walk
/// past its bounds returns with the budget saying why. `what` names the
/// walk in the subject of the failpoint `isolation.listed`: `scan`, `copy`,
/// `read-only`, `writable`, `search` or `vacated`.
///
/// # Errors
///
/// Returns the I/O error that stopped it, naming the path it met, or a
/// visitor's.
#[allow(clippy::too_many_arguments)]
pub(crate) fn walk(
    what: &'static str,
    tree: &Tree,
    start: OwnedFd,
    real: PathBuf,
    shown: PathBuf,
    follow: bool,
    budget: &mut Budget,
    visitor: &mut dyn Visitor,
) -> std::io::Result<()> {
    let start_identity = identity(&rustix::fs::fstat(&start)?);
    let mut visited: HashSet<(u64, u64)> = HashSet::new();
    visited.insert(start_identity);
    visitor.entered(&shown, &start)?;
    let mut frames = vec![Frame {
        fd: Some(start),
        identity: start_identity,
        real,
        shown,
        pending: Vec::new(),
    }];
    list(what, tree, &mut frames, budget, visitor)?;
    loop {
        if budget.stopped().is_some() || visitor.done() {
            return Ok(());
        }
        let Some(top) = frames.last_mut() else {
            return Ok(());
        };
        let Some(next) = top.pending.pop() else {
            let child = frames.pop().expect("a directory on top");
            let fd = child.fd.as_ref().expect("the top directory is held");
            visitor.left(&child.shown, fd)?;
            if let Some(parent) = frames.last_mut()
                && parent.fd.is_none()
            {
                parent.fd = Some(reopen(tree, parent, fd)?);
            }
            continue;
        };
        let (opened, real, shown) = match next {
            Pending::Child(name) => {
                let parent = top.fd.as_ref().expect("the top directory is held");
                let real = top.real.join(&name);
                let shown = top.shown.join(&name);
                let opened =
                    match rustix::fs::openat(parent, name.as_os_str(), DIRECTORY, Mode::empty()) {
                        Ok(dir) => Some(dir),
                        // Swapped for a link or a file since it was judged.
                        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                            visitor.other(&shown)?;
                            None
                        }
                        // Gone since.
                        Err(rustix::io::Errno::NOENT) => None,
                        Err(rustix::io::Errno::ACCESS) => {
                            match visitor.unreadable(parent, &name, &shown)? {
                                Some(dir) => Some(dir),
                                None => {
                                    return Err(at(&shown, rustix::io::Errno::ACCESS.into()));
                                }
                            }
                        }
                        Err(errno) => return Err(at(&shown, errno.into())),
                    };
                (opened, real, shown)
            }
            Pending::Linked { real, shown } => (open_real(tree, &real)?, real, shown),
        };
        let Some(dir) = opened else {
            continue;
        };
        let dir_identity = identity(&rustix::fs::fstat(&dir)?);
        if follow && !visited.insert(dir_identity) {
            // Entered already, by another name: a cycle of links ends here.
            continue;
        }
        visitor.entered(&shown, &dir)?;
        frames.push(Frame {
            fd: Some(dir),
            identity: dir_identity,
            real,
            shown,
            pending: Vec::new(),
        });
        let depth = frames.len() - 1;
        if depth > HELD {
            frames[depth - HELD].fd = None;
        }
        list(what, tree, &mut frames, budget, visitor)?;
    }
}

/// List the directory on top and judge each entry, in name order.
fn list(
    what: &'static str,
    tree: &Tree,
    frames: &mut [Frame],
    budget: &mut Budget,
    visitor: &mut dyn Visitor,
) -> std::io::Result<()> {
    // The tree names the failpoint's subject alone.
    #[cfg(not(feature = "fault-injection"))]
    let _ = (what, tree);
    let top = frames.last_mut().expect("a directory on top");
    let fd = top.fd.as_ref().expect("the top directory is held");
    let mut names = read_names(fd).map_err(|error| at(&top.shown, error))?;
    names.sort();
    let mut pending = Vec::new();
    for name in names {
        let shown = top.shown.join(&name);
        match visitor.admit(&name, &shown) {
            Admit::Skip => continue,
            Admit::Other => {
                if !budget.entry() {
                    break;
                }
                visitor.other(&shown)?;
                continue;
            }
            Admit::Judge => {}
        }
        if !budget.entry() {
            break;
        }
        let stat = match rustix::fs::statat(fd, name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(errno) => return Err(at(&shown, errno.into())),
        };
        let real = top.real.join(&name);
        // Listed and judged, and not yet opened.
        oath_core::failpoint!("isolation.listed", at = tree.subject(what, &real));
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => pending.push(Pending::Child(name)),
            FileType::RegularFile => visitor.file(fd, &name, &shown, budget)?,
            FileType::Symlink => {
                if let Some(real) = visitor.link(fd, &name, &shown, &real, budget)? {
                    pending.push(Pending::Linked { real, shown });
                }
            }
            _ => visitor.other(&shown)?,
        }
        if budget.stopped().is_some() || visitor.done() {
            break;
        }
    }
    // Real directories are entered before linked ones, so a file reached
    // both ways is found by its own path, and a link to a directory the
    // walk has entered already is not entered again.
    let (linked, mut children): (Vec<Pending>, Vec<Pending>) = pending
        .into_iter()
        .partition(|next| matches!(next, Pending::Linked { .. }));
    children.extend(linked);
    children.reverse();
    top.pending = children;
    Ok(())
}

/// The directory `real`, through real directories from the root, each
/// opened without following a link: `None` when one is no longer there as
/// a directory.
fn open_real(tree: &Tree, real: &Path) -> std::io::Result<Option<OwnedFd>> {
    let mut current = rustix::fs::openat(tree.root(), c".", DIRECTORY, Mode::empty())?;
    for name in real.iter() {
        current = match rustix::fs::openat(&current, name, DIRECTORY, Mode::empty()) {
            Ok(next) => next,
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR | rustix::io::Errno::NOENT) => {
                return Ok(None);
            }
            Err(errno) => return Err(at(real, errno.into())),
        };
    }
    Ok(Some(current))
}

/// Open again `frame`, let go on the way down, from `child`, which was
/// entered from it, or from the root through real directories: checked to
/// be the same directory, and otherwise the walk fails, the tree changed
/// under it.
fn reopen(tree: &Tree, frame: &Frame, child: &OwnedFd) -> std::io::Result<OwnedFd> {
    let same =
        |fd: &OwnedFd| rustix::fs::fstat(fd).is_ok_and(|stat| identity(&stat) == frame.identity);
    if let Ok(up) = rustix::fs::openat(child, c"..", DIRECTORY, Mode::empty())
        && same(&up)
    {
        return Ok(up);
    }
    match open_real(tree, &frame.real)? {
        Some(fd) if same(&fd) => Ok(fd),
        _ => Err(std::io::Error::other(format!(
            "{}: changed while it was walked",
            shown(&frame.shown)
        ))),
    }
}

/// Every name in the directory `fd`, but `.` and `..`.
fn read_names(fd: &OwnedFd) -> std::io::Result<Vec<OsString>> {
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(fd)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        names.push(OsStr::from_bytes(name.to_bytes()).to_owned());
    }
    Ok(names)
}

/// `path` as a walk's error names it, `.` for the root.
pub(crate) fn shown(path: &Path) -> String {
    if path.as_os_str().is_empty() {
        ".".to_owned()
    } else {
        path.to_string_lossy().into_owned()
    }
}

/// `error`, naming the path it was met at, so a view that cannot be read
/// can be told which of its files to fix.
pub(crate) fn at(path: &Path, error: std::io::Error) -> std::io::Error {
    std::io::Error::new(error.kind(), format!("{}: {error}", shown(path)))
}

/// Open the regular file `name` in `dir` to read it, without following a
/// link and without blocking: the file and its status, judged on its
/// handle, or `None` when it is no regular file now, a link, a socket or a
/// FIFO swapped in since it was judged, which is never read.
///
/// # Errors
///
/// Returns the I/O error opening it, other than those.
pub(crate) fn open_regular(
    dir: &OwnedFd,
    name: &OsStr,
) -> std::io::Result<Option<(std::fs::File, rustix::fs::Stat)>> {
    let file = match rustix::fs::openat(dir, name, super::handles::READ, Mode::empty()) {
        Ok(file) => file,
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NXIO | rustix::io::Errno::NOENT) => {
            return Ok(None);
        }
        Err(errno) => return Err(errno.into()),
    };
    let stat = rustix::fs::fstat(&file)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Ok(None);
    }
    Ok(Some((std::fs::File::from(file), stat)))
}

/// Change the mode of what `handle` holds to `mode`, through
/// `/proc/self/fd`, which reaches the file the handle holds and no other: a
/// handle opened with `O_PATH` cannot have its mode changed directly, and
/// changing it by name would follow a link put there.
pub(crate) fn chmod_held(handle: &OwnedFd, mode: u32) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    let through = format!("/proc/self/fd/{}", handle.as_raw_fd());
    rustix::fs::chmod(through.as_str(), Mode::from_raw_mode(mode)).map_err(Into::into)
}

/// `name` in `dir`, opened with `O_PATH` and without following a link,
/// when it is of `kind`: a handle that names the file and reads nothing,
/// whatever its mode, to change its mode through.
pub(crate) fn path_handle(
    dir: &OwnedFd,
    name: &OsStr,
    kind: FileType,
) -> std::io::Result<Option<(OwnedFd, u32)>> {
    let handle = match rustix::fs::openat(
        dir,
        name,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(handle) => handle,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(errno) => return Err(errno.into()),
    };
    let stat = rustix::fs::fstat(&handle)?;
    if FileType::from_raw_mode(stat.st_mode) != kind {
        return Ok(None);
    }
    Ok(Some((handle, stat.st_mode & 0o7777)))
}
