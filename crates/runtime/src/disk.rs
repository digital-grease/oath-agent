//! The floor of free space below which the host takes on no more work.
//!
//! Before a turn starts, and at each iteration of its loop, the host reads
//! the free space of the filesystem holding its store. Below the floor,
//! [`oath_store::paths::DISK_FLOOR_BYTES`], a new turn is refused before
//! anything of it is recorded, and a running one ends `FAILED` at its next
//! iteration, saying the disk holding the store is nearly full: the room
//! left is the ledger's, to record why work stopped, a checkpoint and a
//! process's end. A free space that cannot be read stops work the same way,
//! failing closed. Bounding a workspace's own growth is outside it.

use std::path::Path;
use std::sync::Arc;

/// What the host reads of the free space of the filesystem holding a
/// directory: `statvfs` for a host, a test's stand-in for a disk it cannot
/// fill.
pub trait FreeSpace: Send + Sync + std::fmt::Debug {
    /// The bytes an unprivileged writer may still use there.
    ///
    /// # Errors
    ///
    /// Returns the failure to read it.
    fn available(&self, dir: &Path) -> std::io::Result<u64>;
}

/// The machine's own free space, by `statvfs`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Statvfs;

impl FreeSpace for Statvfs {
    fn available(&self, dir: &Path) -> std::io::Result<u64> {
        oath_store::paths::free_bytes(dir)
    }
}

/// The floor, and how free space is read.
#[derive(Debug, Clone)]
pub struct DiskFloor {
    /// Below this many bytes free, no new work.
    pub bytes: u64,
    /// How free space is read.
    pub free: Arc<dyn FreeSpace>,
}

impl Default for DiskFloor {
    fn default() -> Self {
        Self::host()
    }
}

impl DiskFloor {
    /// The host's: [`oath_store::paths::DISK_FLOOR_BYTES`], read by
    /// `statvfs`.
    #[must_use]
    pub fn host() -> Self {
        Self {
            bytes: oath_store::paths::DISK_FLOOR_BYTES,
            free: Arc::new(Statvfs),
        }
    }

    /// `Ok` when the filesystem holding `store`, the database's file, has
    /// at least the floor free; otherwise what to tell the person.
    ///
    /// # Errors
    ///
    /// Returns why work stops: the disk below the floor, or its free space
    /// unreadable.
    pub fn check(&self, store: &Path) -> Result<(), String> {
        let dir = store
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        match self.free.available(dir) {
            Ok(free) if free >= self.bytes => Ok(()),
            Ok(free) => Err(format!(
                "the disk holding the store is nearly full: {free} byte(s) free at {}, below \
                 the {} the host keeps to record why work stops; free some space and ask again",
                dir.display(),
                self.bytes
            )),
            Err(error) => Err(format!(
                "the free space of the disk holding the store at {} cannot be read ({error}), \
                 so the host takes on no more work there",
                dir.display()
            )),
        }
    }
}
