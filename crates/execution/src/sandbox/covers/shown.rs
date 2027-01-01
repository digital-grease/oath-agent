//! A folder of the host's as a sandbox is shown it: held open from before the sandbox is built, so
//! that it is the one the sandbox has whatever its path names by then.

use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{Mode, OFlags, ResolveFlags};

use super::Reached;

const FOLDER: OFlags = OFlags::PATH
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// A folder of the host's a sandbox is shown.
#[derive(Debug, Clone)]
pub struct Shown {
    /// Where it is inside the sandbox.
    pub target: String,
    /// Whether the sandbox may write in it, where nothing covers it.
    pub writable: bool,
    held: Arc<OwnedFd>,
}

impl Shown {
    /// The folder at `folder`, shown at `target`.
    ///
    /// # Errors
    ///
    /// Why it cannot be held open.
    pub fn open(folder: &Path, target: String, writable: bool) -> std::io::Result<Self> {
        Ok(Self {
            target,
            writable,
            held: Arc::new(rustix::fs::open(
                folder,
                FOLDER.difference(OFlags::NOFOLLOW),
                Mode::empty(),
            )?),
        })
    }

    /// Which folder it is.
    pub(super) fn is(&self) -> rustix::io::Result<Reached> {
        super::reached(&*self.held)
    }

    /// A path that names it, whatever it is called by now.
    pub(super) fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}/.", self.held.as_raw_fd()))
    }

    /// The folder at `relative` of it, through no link; `None` where there is none.
    pub(super) fn folder(&self, relative: impl AsRef<Path>) -> std::io::Result<Option<OwnedFd>> {
        let relative = relative.as_ref();
        if relative.as_os_str().is_empty() {
            return Ok(Some(self.held.try_clone()?));
        }
        let beneath = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS;
        match rustix::fs::openat2(&self.held, relative, FOLDER, Mode::empty(), beneath) {
            Ok(folder) => Ok(Some(folder)),
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP) => {
                Ok(None)
            }
            Err(errno) => Err(errno.into()),
        }
    }

    /// Where `folder` is in it now; `None` for one removed, or moved out of it.
    ///
    /// # Errors
    ///
    /// Why that cannot be told, a name it was given that nothing else here can say among them.
    pub(super) fn whereabouts(&self, folder: &OwnedFd) -> std::io::Result<Option<String>> {
        if rustix::fs::fstat(folder)?.st_nlink == 0 {
            return Ok(None);
        }
        let named =
            |held: &OwnedFd| std::fs::read_link(format!("/proc/self/fd/{}", held.as_raw_fd()));
        // Either may be moved between the one look and the other, and not again and again.
        for _ in 0..3 {
            let (top, at) = (named(&self.held)?, named(folder)?);
            if named(&self.held)? != top {
                continue;
            }
            return match at.strip_prefix(&top) {
                Ok(relative) => relative
                    .to_str()
                    .map(|at| Some(at.to_owned()))
                    .ok_or_else(|| {
                        std::io::Error::other("a folder in it was given a name that is no text")
                    }),
                Err(_) => Ok(None),
            };
        }
        Err(std::io::Error::other(
            "the folder it is shown is moved without rest",
        ))
    }
}
