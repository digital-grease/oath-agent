//! Undo of the main agent's edits: the scan that takes and closes a restore
//! point.
//!
//! A **restore point** is the folder's own state, read by the host before a
//! span of a root turn's work and again after it: what changed between is
//! the span's. This module's scan reads it, as every host walker of a tree a
//! process can write reads one ([`super::walk`]): each directory opened from
//! its parent's handle without following a link, each entry judged with
//! `fstatat(AT_SYMLINK_NOFOLLOW)` on that handle, each file opened from its
//! parent without following a link and without blocking and judged a regular
//! file on its own handle, never by a name from the root. It writes, renames
//! and changes the mode of nothing in the folder, and nothing outside the
//! folder is read, however a process swaps an entry while it walks.
//!
//! # What it records
//!
//! Every directory with its permission bits; every regular file with its
//! size, bits, identity (device, inode, size, and modification and change
//! times) and, where its content is kept, its digest and its content in the
//! restore store (`oath_store::restore`); every link with its target's text,
//! never followed; anything else by its path alone; a name the host's own
//! temporaries use as `OTHER_KIND`, recorded and never skipped; and a secret
//! path by its path and identity alone. A `.git` and a `.oath` are skipped at
//! any depth and in any case, as every walk skips them.
//!
//! A file is read whole or not at all: read to its size at open, judged
//! again on its handle, and read once more when it moved during the read,
//! `CHANGING` when it still moves. A file its owner cannot read, and a
//! directory its owner cannot list or enter, are `UNREADABLE`, the walk
//! going on past them (`super::walk::Visitor::cannot_judge`). A file with
//! more than one name is read only after the walk, once every secret's
//! identity is known, so a secret's other name met first is never stored.
//!
//! # What it keeps of what Git ignores
//!
//! Judged by host Git's co-process (`super::git::CheckIgnore`): a folder
//! within a repository by the enclosing repository's rules, a path its
//! `HEAD` tracks never ignored; an ignored directory measured before it is
//! entered and kept whole within its bound, left whole and named past it;
//! everything ignored kept within an aggregate bound; a folder in no
//! repository kept whole within its bounds, a repository nested in it
//! judged by its own rules **(Q3)**; and where Git cannot judge, every
//! directory measured as an ignored one is and nothing it could not judge
//! stored (`IGNORE_UNANSWERED`). The person's `[undo] include` keeps a path
//! whatever Git says and `exclude` leaves one, `exclude` winning
//! ([`UndoPaths`]).
//!
//! # Locks
//!
//! A scan holds the folder's scan lock (`{target}.scan.lock`, new) and its
//! publish lock (`{target}.lock`, a publish's), and those of every recorded
//! folder overlapping it, all in one fixed order ([`FolderLocks`]), until
//! its caller has committed it, so no publish writes the folder while a
//! scan reads it and the folder's sequence is the order its scans walked.
//!
//! # What it leaves to its caller
//!
//! A scan stores the content it read and returns the state it recorded
//! ([`RestoreScan`]); the caller commits the scan's row, its state, what it
//! holds and its restore point in one last commit
//! (`oath_store::restore::RestoreStore::commit_naming`), and then tells the
//! host's cache of what each file was which scan it recorded
//! (`super::WorkspaceService::remember_scan`). Taking and closing restore
//! points is the runtime's (the milestone's).
//!
//! # The plan and the restore
//!
//! [`plan`] computes what a restore would do with each path, from the spans'
//! change lists and a walk of the folder now that stores nothing (the
//! milestone's); [`engine`] makes it, the folder half of a person's restore:
//! its staging directories, each write looked at and done as one through the
//! folder's handles, its rollback, and the judgment of what a host killed at
//! any point leaves (the seventh). Every scan and the plan's walk pass by the
//! staging directories a journal of the folder, or of a recorded folder
//! overlapping it, records while they may stand.

mod cache;
pub mod engine;
mod judge;
pub mod plan;
mod scan;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oath_core::artifact::ContentDigest;
use oath_core::ids::WorkspaceId;
use oath_core::restore::{EntryKind, FileIdentity, LeftOutDirectory, NotKept, RestoreCoverage};
use oath_store::StoreResult;
use oath_store::restore::{FolderState, RestoreStore, ScanState, Staged};

use super::walk::{self, Partial};

pub(crate) use scan::{Host, Walking, run};

/// The prefix of a restore's staging directories' names,
/// `.oath-restore.<journal>` ([`oath_core::restore::STAGING_PREFIX`]): a file
/// under it a scan records as `OTHER_KIND`, as it records a publish's
/// temporary; a directory under it is passed by only where a journal records it
/// (the milestone's), and recorded as any otherwise.
pub(crate) const RESTORE_TEMPORARY_PREFIX: &str = oath_core::restore::STAGING_PREFIX;

/// A folder's present content in the restore store, past which a scan
/// stores no new content for it (`FOLDER_BOUND`).
///
/// **Provisional**: 4 GiB, well above a source tree, this repository's 25 MB
/// among them, and below what would bring a person's disk to the floor unasked.
/// `[undo] keep_present_bytes` changes it ([`ScanBounds::folder_bytes`]).
pub const FOLDER_BOUND: u64 = 4 * 1024 * 1024 * 1024;

/// What a restore point's scan may cost and keep, each bound named for what it
/// protects. [`ScanBounds::HOST`] is the host's; a test gives smaller ones, so
/// the rule is shown at a small bound without building the host's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanBounds {
    /// The walk's own bounds: the bytes it reads, the entries it judges and
    /// its time.
    pub walk: walk::Bounds,
    /// The time bound of a resumed span's scan, in place of the walk's.
    pub resumed_time: Duration,
    /// The largest file whose content is kept: one larger is `TOO_LARGE`.
    pub file_bytes: u64,
    /// The most entries an ignored directory is kept whole within.
    pub ignored_directory_entries: u64,
    /// The most bytes an ignored directory is kept whole within.
    pub ignored_directory_bytes: u64,
    /// The most entries of what Git ignores a scan keeps in all.
    pub ignored_entries: u64,
    /// The most bytes of what Git ignores a scan keeps in all.
    pub ignored_bytes: u64,
    /// A folder's present content in the restore store ([`FOLDER_BOUND`]).
    pub folder_bytes: u64,
    /// The free space on the restore store's filesystem below which a scan
    /// stores no more (`DISK_FLOOR`).
    pub disk_floor: u64,
    /// How long a large ignored directory whose change time moved is left
    /// as it was last measured before it is measured again.
    pub remeasure_after: Duration,
    /// How close to the scan that recorded a file its change time may be for
    /// that scan's identity of it to be trusted by the next.
    pub tick: Duration,
}

impl ScanBounds {
    /// The host's bounds, each **Provisional** with its reason:
    ///
    /// - the walk's: 4 GiB read, 200,000 entries and 60 seconds
    ///   ([`walk::Bounds::HOST`]);
    /// - 15 seconds for a resumed span's scan: a person waiting on a resumed
    ///   turn waits on it, and what it does not reach the next span reads;
    /// - 64 MiB a file, the most a change set carries and a publish backs up
    ///   ([`super::MAX_CHANGESET_BYTES`]);
    /// - an ignored directory kept whole within 2,000 entries and 64 MiB,
    ///   which keeps `docs/` and leaves `target/`;
    /// - 10,000 entries and 256 MiB of what Git ignores in all: a person's
    ///   own ignored files are a handful, an in-tree build's are not;
    /// - [`FOLDER_BOUND`], 4 GiB of present content;
    /// - the disk floor, 1 GiB free (`oath_store::paths::DISK_FLOOR_BYTES`);
    /// - a large ignored directory measured again a day after its last
    ///   measure once its change time moved: a build directory changes at
    ///   every build, and once a day keeps a shrunk one from being left for
    ///   good;
    /// - one second for a change in the scan's tick: a filesystem's clock
    ///   may tick coarser than the change.
    pub const HOST: Self = Self {
        walk: walk::Bounds::HOST,
        resumed_time: Duration::from_secs(15),
        file_bytes: super::MAX_CHANGESET_BYTES as u64,
        ignored_directory_entries: 2_000,
        ignored_directory_bytes: 64 * 1024 * 1024,
        ignored_entries: 10_000,
        ignored_bytes: 256 * 1024 * 1024,
        folder_bytes: FOLDER_BOUND,
        disk_floor: oath_store::paths::DISK_FLOOR_BYTES,
        remeasure_after: Duration::from_secs(24 * 60 * 60),
        tick: Duration::from_secs(1),
    };

    /// The walk's bounds for a span's scan: its time the resumed span's
    /// where the span resumes.
    #[must_use]
    pub const fn walk_for(&self, resumed: bool) -> walk::Bounds {
        if resumed {
            walk::Bounds {
                time: self.resumed_time,
                ..self.walk
            }
        } else {
            self.walk
        }
    }
}

impl Default for ScanBounds {
    fn default() -> Self {
        Self::HOST
    }
}

/// One `[undo] include` or `exclude` glob, as a policy file's `protected_paths`
/// are written and matched (`crate::capability::glob`): a trailing `/` names a
/// directory alone.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UndoGlob {
    glob: String,
    directory: bool,
}

impl UndoGlob {
    /// Whether `path`, or a directory it lies within, matches: `path`
    /// itself only when it is a directory, for a glob that names one.
    fn matches(&self, path: &str, is_directory: bool) -> bool {
        let parts: Vec<&str> = path.split('/').collect();
        (1..=parts.len()).any(|n| {
            let whole = n == parts.len();
            if whole && self.directory && !is_directory {
                return false;
            }
            crate::capability::glob::matches(&self.glob, &parts[..n].join("/"))
        })
    }
}

/// The person's `[undo] include` and `exclude`: `include` keeps a path Git
/// ignores, past bounds too, and `exclude` leaves one, `exclude` winning where
/// both match. Neither reaches a `.git`, a `.oath` or a secret path, which a
/// scan judges first. Read from the person's or the system's `config.toml` by
/// the runtime and given to the scan as they are.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UndoPaths {
    include: Vec<UndoGlob>,
    exclude: Vec<UndoGlob>,
}

impl UndoPaths {
    /// Neither: what a folder's restore point keeps by the rules alone.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// `include` and `exclude`, each glob checked as a `protected_paths`
    /// glob is (`crate::protected::check_glob`), a trailing `/` first taken
    /// off and kept as naming a directory.
    ///
    /// # Errors
    ///
    /// Says which glob is not one, by its place, never quoting it.
    pub fn new(include: &[String], exclude: &[String]) -> Result<Self, String> {
        let read = |globs: &[String], key: &str| -> Result<Vec<UndoGlob>, String> {
            globs
                .iter()
                .enumerate()
                .map(|(at, glob)| {
                    let directory = glob.ends_with('/');
                    let glob = glob.strip_suffix('/').unwrap_or(glob);
                    crate::protected::check_glob(glob)
                        .map_err(|why| format!("[undo] {key}'s glob {} {why}", at + 1))?;
                    Ok(UndoGlob {
                        glob: glob.to_owned(),
                        directory,
                    })
                })
                .collect()
        };
        Ok(Self {
            include: read(include, "include")?,
            exclude: read(exclude, "exclude")?,
        })
    }

    /// Whether `include` keeps `path`.
    fn includes(&self, path: &str, is_directory: bool) -> bool {
        self.include.iter().any(|g| g.matches(path, is_directory))
    }

    /// Whether `exclude` leaves `path`.
    fn excludes(&self, path: &str, is_directory: bool) -> bool {
        self.exclude.iter().any(|g| g.matches(path, is_directory))
    }
}

/// What a restore point's scan of one folder asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRequest {
    /// The folder, by its root workspace: never a view's, which no restore
    /// point is taken.
    pub workspace_id: WorkspaceId,
    /// What it may cost and keep.
    pub bounds: ScanBounds,
    /// Whether it begins a resumed span, its time bound then the resumed
    /// one's.
    pub resumed: bool,
    /// The person's `include` and `exclude`.
    pub undo: UndoPaths,
}

impl ScanRequest {
    /// A scan of `workspace_id` within the host's bounds, by the rules
    /// alone.
    #[must_use]
    pub fn new(workspace_id: WorkspaceId) -> Self {
        Self {
            workspace_id,
            bounds: ScanBounds::HOST,
            resumed: false,
            undo: UndoPaths::none(),
        }
    }
}

/// Whether host Git judged what the folder ignores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IgnoreJudgment {
    /// Git judged it: the folder is a repository or lies in one, and every
    /// repository nested in a folder in none was judged too.
    Judged,
    /// The folder is no repository and lies in none, and every repository
    /// nested in it was judged by its own rules: nothing is ignored, a fact
    /// of the folder **(Q3)**.
    NoRepository,
    /// Git could not judge, for all of a repository or the rest of it once
    /// it stopped answering: nothing it could not judge was stored, and the
    /// point is partial (`IGNORE_UNANSWERED`).
    Unanswered {
        /// Why, naming an ignore file by its place, never its content.
        why: String,
    },
}

/// The folder's locks a scan holds, and a restore with it: every recorded
/// folder overlapping it with its own, each folder's scan lock and then each
/// folder's publish lock, each list in the order of the folders' identities.
/// Every scan and restore takes its set in that one order and a publish takes
/// only its own publish lock, so no two wait on each other in a cycle; and a
/// scan waiting on another holds no publish lock while it waits. Dropping it
/// lets them go, and the operating system lets them go with a process that
/// ends.
#[derive(Debug)]
pub struct FolderLocks {
    _held: Vec<std::fs::File>,
    folders: Vec<WorkspaceId>,
}

impl FolderLocks {
    /// The folders whose locks it holds, in the order they were taken.
    #[must_use]
    pub fn folders(&self) -> &[WorkspaceId] {
        &self.folders
    }
}

/// Take the locks of `folders` in `dir`, the host's publish locks'
/// directory, in [`FolderLocks`]' order, waiting on each.
///
/// # Errors
///
/// Returns the I/O error opening or locking one, the ones taken let go.
pub(crate) fn lock_folders(dir: &Path, folders: &[WorkspaceId]) -> std::io::Result<FolderLocks> {
    let mut folders = folders.to_vec();
    folders.sort_by_key(ToString::to_string);
    folders.dedup();
    let mut held = Vec::with_capacity(folders.len() * 2);
    for suffix in ["scan.lock", "lock"] {
        for folder in &folders {
            held.push(super::lock_file(&dir.join(format!("{folder}.{suffix}")))?);
        }
    }
    Ok(FolderLocks {
        _held: held,
        folders,
    })
}

/// What a restore point's scan read of a folder: its state, what it kept and
/// left, and the content it stored, for its caller to commit.
///
/// It holds the folder's locks ([`FolderLocks`]) until it is dropped or
/// [`RestoreScan::release`]d: its caller commits it first, so the folder's
/// sequence is the order its scans walked.
#[derive(Debug)]
pub struct RestoreScan {
    /// The folder.
    pub workspace_id: WorkspaceId,
    /// Every entry it recorded.
    pub state: ScanState,
    /// How much of the folder it holds: `WHOLE`, or `PARTIAL` where it
    /// stopped at a bound, left content past the folder's bound or the disk
    /// floor, could not read something, or had no Git judgment.
    pub coverage: RestoreCoverage,
    /// How many paths it did not keep, by reason: one `PAST_BOUND` among
    /// them for the folder's own root whenever the walk stopped at a bound,
    /// so a scan cut short is told by its counts alone ([`reached`]).
    pub not_kept: BTreeMap<NotKept, u64>,
    /// The directories it left out, at most ten, the largest first, each
    /// with why: a large ignored one, and one holding most of what the
    /// folder's bound, the aggregate bound or the walk's bounds left.
    pub left_out: Vec<LeftOutDirectory>,
    /// Why the walk stopped short, where it did.
    pub partial: Option<Partial>,
    /// Whether Git judged what the folder ignores.
    pub ignore: IgnoreJudgment,
    /// The digests it stored new.
    pub stored: Vec<ContentDigest>,
    /// Every digest its state holds that it did not store new: what the
    /// caller's last commit checks again, since an expiry may have taken
    /// one since (`RestoreStore::commit_naming`).
    pub reused: BTreeSet<ContentDigest>,
    /// The bytes of content it stored new.
    pub stored_bytes: u64,
    /// How many files it read: every other file was judged unchanged by its
    /// identity and times.
    pub read: u64,
    /// The folder's latest stored state before it, read from the sequence:
    /// what its own state is a difference from, and what its holders move
    /// from.
    pub latest: Option<FolderState>,
    pub(crate) started_nanos: i64,
    pub(crate) memory: cache::Memory,
    pub(crate) folder: PathBuf,
    pub(crate) store: Arc<RestoreStore>,
    pub(crate) locks: Option<FolderLocks>,
    pub(crate) skipped: BTreeSet<String>,
    pub(crate) passed: BTreeSet<String>,
    pub(crate) linked: BTreeSet<String>,
}

impl RestoreScan {
    /// Whether its walk stopped at a bound before it reached the whole
    /// folder.
    #[must_use]
    pub const fn cut(&self) -> bool {
        self.partial.is_some()
    }

    /// Let the folder's locks go, once the scan is committed, giving them
    /// back for a restore that goes on holding them.
    pub fn release(&mut self) -> Option<FolderLocks> {
        self.locks.take()
    }

    /// The content of `digest` read again from the folder, where a path of
    /// its state still holds it, and staged: what the caller's last commit
    /// stores again when an expiry took a content it reused
    /// (`RestoreStore::commit_naming`). `None` where no path holds it any
    /// more.
    ///
    /// # Errors
    ///
    /// Returns the store's error staging it.
    pub fn restage(&self, digest: &ContentDigest) -> StoreResult<Option<Staged>> {
        for (path, entry) in self.state.iter() {
            if oath_store::restore::state::held(entry) != Some(digest) {
                continue;
            }
            let Ok(Some(bytes)) = scan::read_again(&self.folder, path, entry.size) else {
                continue;
            };
            if super::manifest::hash_bytes(&bytes) == *digest {
                return self.store.stage(&bytes).map(Some);
            }
        }
        Ok(None)
    }
}

/// Whether a scan reached `path`: recorded it, or found it absent where it
/// could look ("Neither scan, no change"). A path absent from `state` is judged
/// by its nearest recorded ancestor: reached where that is a directory whose
/// entries were all judged, with no reason it was not kept, every directory
/// between it and the path absent from its listing; reached where it is no
/// directory at all, a file, a link or anything else, under which nothing can
/// stand; and never where it is a directory the scan did not enter or finish.
/// With no recorded ancestor, the path's first directory lies at the folder's
/// root, reached unless the scan was `cut` short at a bound, since its root's
/// listing may not have finished. A path one scan of a span did not reach is
/// never taken for one the span added or deleted.
///
/// **Amended by the milestone's **, from a defect the plan's tests found: the
/// first build judged an absent path by its parent alone, so a directory a span
/// made, or removed, with anything in it was a change of the directory and of
/// nothing under it, its contents in no change list, and a file turned into a
/// directory listed nothing within it; an undo would have made the directory
/// again empty, or left it as holding what no change list names.
#[must_use]
pub fn reached(state: &ScanState, cut: bool, path: &str) -> bool {
    if state.get(path).is_some() {
        return true;
    }
    let mut at = path;
    while let Some((parent, _)) = at.rsplit_once('/') {
        if let Some(entry) = state.get(parent) {
            return match entry.kind {
                EntryKind::Directory | EntryKind::Secret => entry.not_kept.is_none(),
                EntryKind::File | EntryKind::Link | EntryKind::Other => true,
            };
        }
        at = parent;
    }
    !cut
}

/// A file's identity as `stat` gives it.
#[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
pub(crate) fn file_identity(stat: &rustix::fs::Stat) -> FileIdentity {
    let nanos =
        |seconds: i64, nanos: i64| seconds.saturating_mul(1_000_000_000).saturating_add(nanos);
    FileIdentity {
        device: u64::from(stat.st_dev),
        inode: u64::from(stat.st_ino),
        size: u64::try_from(stat.st_size).unwrap_or(0),
        modified_nanos: nanos(stat.st_mtime as i64, stat.st_mtime_nsec as i64),
        changed_nanos: nanos(stat.st_ctime as i64, stat.st_ctime_nsec as i64),
    }
}

/// Now, in nanoseconds since the epoch, by the kernel's clock: the clock
/// that sets a file's change time, against which the next scan judges
/// whether a file changed within the tick of the scan that recorded it.
pub(crate) fn now_nanos() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_nanos()).unwrap_or(i64::MAX)
        })
}

/// Write the cache for the folder `scan` read, naming it as `recorded`
/// (`super::WorkspaceService::remember_scan`).
pub(crate) fn remember(
    dir: &Path,
    scan: &RestoreScan,
    recorded: &oath_core::restore::WorkspaceScan,
) -> std::io::Result<()> {
    if recorded.entries != scan.state.len() as u64 {
        // Another scan's record: the next scan trusts nothing.
        cache::forget(dir, scan.workspace_id);
        return Ok(());
    }
    cache::save(
        dir,
        scan.workspace_id,
        recorded.id,
        recorded.seq,
        scan.started_nanos,
        &scan.memory,
    )
}

/// Set the folder's cache aside.
pub(crate) fn forget(dir: &Path, workspace_id: WorkspaceId) {
    cache::forget(dir, workspace_id);
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use oath_core::testing::DeterministicWorld;
    use oath_core::time::{FixedClock, Timestamp};
    use oath_store::{Database, DatabaseConfig};

    use super::*;

    /// A scan of `folder` with no Git, its store and cache in `data`.
    fn scanned(data: &Path, folder: &Path) -> RestoreScan {
        let db = Arc::new(Database::open(DatabaseConfig::new(data.join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let store = Arc::new(RestoreStore::open(data.join("restore"), db.clone(), clock).unwrap());
        let workspace_id: WorkspaceId = DeterministicWorld::new(7).next_id();
        let locks = lock_folders(data, &[workspace_id]).unwrap();
        let host = Host {
            db: &db,
            store: &store,
            git: None,
            secrets: Arc::default(),
            cache_dir: &data.join("cache"),
        };
        run(
            &host,
            folder,
            Some(locks),
            &ScanRequest {
                bounds: ScanBounds {
                    disk_floor: 0,
                    ..ScanBounds::HOST
                },
                ..ScanRequest::new(workspace_id)
            },
            Walking::Store,
            &BTreeSet::new(),
        )
        .unwrap()
    }

    fn grow(path: &Path) {
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(b"more").unwrap();
    }

    // A file grown while it is read is read once more, and kept as it then
    // stands, whole; one that goes on growing is not kept, `CHANGING`: a
    // restore point never holds a torn file.
    #[test]
    fn a_file_grown_while_it_is_read_is_never_kept_torn() {
        let data = tempfile::tempdir().unwrap();
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("grows.txt");
        std::fs::write(&file, "start").unwrap();
        let once = file.clone();
        let mut grown = false;
        scan::hooks::arm(move |_| {
            if !grown {
                grown = true;
                grow(&once);
            }
        });
        let scan = scanned(data.path(), folder.path());
        scan::hooks::disarm();
        let kept = scan.state.get("grows.txt").unwrap();
        assert_eq!(kept.not_kept, None);
        assert_eq!(kept.size, Some(9));
        assert_eq!(
            scan.store.read(kept.digest.as_ref().unwrap()).unwrap(),
            b"startmore"
        );
        let always = file.clone();
        scan::hooks::arm(move |_| grow(&always));
        let data = tempfile::tempdir().unwrap();
        let scan = scanned(data.path(), folder.path());
        scan::hooks::disarm();
        let changing = scan.state.get("grows.txt").unwrap();
        assert_eq!(changing.not_kept, Some(NotKept::Changing));
        assert!(changing.digest.is_none());
        assert!(scan.stored.is_empty(), "nothing torn is stored");
    }

    /// Whether `path`'s lock is free now, taken and let go at once.
    fn free(path: &Path) -> bool {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)
            .unwrap();
        rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_ok()
    }

    // A set of folders' locks is taken in one fixed order whatever order the
    // folders are given in: each folder's scan lock in the order of their
    // identities, then each publish lock, so no two scans or restores wait on
    // each other in a cycle, and one waiting on another holds no publish lock.
    #[test]
    fn a_folders_locks_are_taken_in_one_fixed_order() {
        let dir = tempfile::tempdir().unwrap();
        let world = DeterministicWorld::new(3);
        let mut ids: Vec<WorkspaceId> = vec![world.next_id(), world.next_id()];
        ids.sort_by_key(ToString::to_string);
        let (first, second) = (ids[0], ids[1]);
        let at = |id: WorkspaceId, suffix: &str| dir.path().join(format!("{id}.{suffix}"));
        // The first folder's scan lock held: the set, given in the other
        // order, waits on it before it takes the second's.
        let held = super::super::lock_file(&at(first, "scan.lock")).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let path = dir.path().to_path_buf();
        let taker = std::thread::spawn(move || {
            let locks = lock_folders(&path, &[second, first]).unwrap();
            tx.send(()).unwrap();
            drop(locks);
        });
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            free(&at(second, "scan.lock")),
            "the second is not taken first"
        );
        assert!(free(&at(first, "lock")));
        drop(held);
        rx.recv_timeout(Duration::from_secs(10)).unwrap();
        taker.join().unwrap();
        // The first folder's publish lock held: every scan lock is taken
        // before it, and the second's publish lock after it.
        let held = super::super::lock_file(&at(first, "lock")).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let path = dir.path().to_path_buf();
        let taker = std::thread::spawn(move || {
            let locks = lock_folders(&path, &[second, first]).unwrap();
            tx.send(()).unwrap();
            drop(locks);
        });
        std::thread::sleep(Duration::from_millis(200));
        assert!(!free(&at(first, "scan.lock")));
        assert!(!free(&at(second, "scan.lock")));
        assert!(
            free(&at(second, "lock")),
            "publish locks after the scan locks"
        );
        drop(held);
        rx.recv_timeout(Duration::from_secs(10)).unwrap();
        taker.join().unwrap();
    }

    // "Neither scan, no change", as the milestone's amended it: a path absent
    // from a scan's state is reached where its nearest recorded ancestor is a
    // directory listed whole, however deep below it, or anything that is no
    // directory; never under a directory the scan did not enter; and at the
    // folder's root only where the walk was not cut short. So a directory a
    // span made or removed lists what it holds, and a file turned into a
    // directory what it now holds.
    #[test]
    fn a_path_below_what_a_scan_listed_whole_is_reached_however_deep() {
        use oath_core::restore::{EntryState, ScanEntry};
        let directory = |not_kept| EntryState {
            kind: EntryKind::Directory,
            mode: Some(0o755),
            size: None,
            digest: None,
            link_target: None,
            identity: None,
            not_kept,
        };
        let file = EntryState {
            kind: EntryKind::File,
            mode: Some(0o644),
            size: Some(1),
            digest: Some(super::super::manifest::hash_bytes(b"x")),
            link_target: None,
            identity: None,
            not_kept: None,
        };
        let link = EntryState {
            kind: EntryKind::Link,
            mode: None,
            size: None,
            digest: None,
            link_target: Some("dir".into()),
            identity: None,
            not_kept: None,
        };
        let state = ScanState::from_entries(
            [
                ("dir", directory(None)),
                ("big", directory(Some(NotKept::Ignored))),
                ("file", file),
                ("link", link),
            ]
            .into_iter()
            .map(|(path, state)| ScanEntry {
                path: path.into(),
                state,
            }),
        )
        .unwrap();
        for cut in [false, true] {
            assert!(reached(&state, cut, "dir"));
            assert!(reached(&state, cut, "dir/x"));
            assert!(reached(&state, cut, "dir/a/b/c"), "however deep");
            assert!(
                reached(&state, cut, "file/x"),
                "nothing stands under a file"
            );
            assert!(reached(&state, cut, "link/x"), "nor under a link");
            assert!(!reached(&state, cut, "big/x"), "a directory not entered");
            assert!(!reached(&state, cut, "big/a/b"));
            assert_eq!(reached(&state, cut, "top"), !cut, "the root's listing");
            assert_eq!(reached(&state, cut, "absent/a/b"), !cut);
        }
    }

    // `include` and `exclude` are written and matched as a policy file's
    // `protected_paths` are, a path matching where it or a directory it lies
    // within does, a trailing `/` naming a directory alone; a glob that is not
    // one is refused, never quoted.
    #[test]
    fn undo_paths_match_as_protected_paths_are_matched() {
        let undo =
            UndoPaths::new(&[".toolstate/".into(), "*.md".into()], &["**/cache".into()]).unwrap();
        assert!(undo.includes(".toolstate", true));
        assert!(undo.includes(".toolstate/notes/h.md", false));
        assert!(!undo.includes(".toolstate", false), "a directory's glob");
        assert!(undo.includes("docs/a.md", false));
        assert!(!undo.includes("docs/a.rs", false));
        assert!(undo.excludes("a/b/cache", true));
        assert!(undo.excludes("a/b/cache/x", false));
        assert!(!undo.excludes("a/b/cached", false));
        let refused = UndoPaths::new(&["../x".into()], &[]).unwrap_err();
        assert!(refused.contains("include's glob 1") && !refused.contains("../x"));
        assert!(UndoPaths::new(&[], &["a//b".into()]).is_err());
    }
}
