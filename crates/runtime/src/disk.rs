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

/// Free space read as more than any floor, whatever the disk holds: the
/// stand-in a test host whose disk is not under test is given, so whether
/// its turns run does not depend on how full the machine's temporary
/// filesystem is. Never a host's: a host reads `statvfs` ([`Statvfs`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct AmpleForTests;

impl FreeSpace for AmpleForTests {
    fn available(&self, _dir: &Path) -> std::io::Result<u64> {
        Ok(u64::MAX)
    }
}

/// The variable that, in a build with the `test-disk-floor` feature alone,
/// gives a host built from [`crate::RuntimeConfig::new`] the
/// [`DiskFloor::ample_for_tests`] floor: how a test that runs the installed
/// executable keeps its turns from depending on the machine's free space.
/// A build without the feature, every build that serves a person, never
/// reads it.
pub const AMPLE_FOR_TESTS_VARIABLE: &str = "OATH_TEST_DISK_AMPLE";

impl DiskFloor {
    /// The host's: [`oath_store::paths::DISK_FLOOR_BYTES`], read by
    /// `statvfs`. In a build with the `test-disk-floor` feature, a process
    /// whose environment names [`AMPLE_FOR_TESTS_VARIABLE`] is given
    /// [`Self::ample_for_tests`] instead.
    #[must_use]
    pub fn host() -> Self {
        #[cfg(feature = "test-disk-floor")]
        if std::env::var_os(AMPLE_FOR_TESTS_VARIABLE).is_some() {
            return Self::ample_for_tests();
        }
        Self {
            bytes: oath_store::paths::DISK_FLOOR_BYTES,
            free: Arc::new(Statvfs),
        }
    }

    /// The host's floor over [`AmpleForTests`]: what a test host whose disk
    /// is not under test is given. The floor itself is tested with stand-ins
    /// that report a given free space.
    #[must_use]
    pub fn ample_for_tests() -> Self {
        Self {
            bytes: oath_store::paths::DISK_FLOOR_BYTES,
            free: Arc::new(AmpleForTests),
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
        self.check_beside(store, 0)
    }

    /// As [`Self::check`], with `more` bytes written there first.
    ///
    /// # Errors
    ///
    /// As [`Self::check`].
    pub fn check_beside(&self, store: &Path, more: u64) -> Result<(), String> {
        let least = self.bytes.saturating_add(more);
        let dir = store
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        match self.free.available(dir) {
            Ok(free) if free >= least => Ok(()),
            Ok(free) if more > 0 => Err(format!(
                "the disk holding the store has {free} byte(s) free at {}, and a copy of it \
                 would leave less than the {} the host keeps to record why work stops",
                dir.display(),
                self.bytes
            )),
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
