//! The host's cache of what each file of a folder was
//! ("What each file was").
//!
//! A scan reuses a file's digest and content without reading it when its
//! device, inode, size, modification time and change time are those the
//! folder's latest stored state records, and its change time is more than
//! a tick before the scan that recorded it began. The state itself is read
//! from the folder's sequence, which is authoritative; what this cache adds
//! is what the sequence does not hold: when that scan began, Git's verdicts
//! beside the identity of every ignore file Git read for them, and each
//! large ignored directory's last measure. It is written whole after each
//! scan is recorded, in the host's state directory, and is never
//! authoritative: one missing, unreadable, or naming any scan but the
//! folder's latest is set aside, and the next scan reads every file once,
//! asks Git again and measures again.

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use oath_core::ids::{WorkspaceId, WorkspaceScanId};
use oath_core::restore::FileIdentity;

/// The form the cache is written in: one of another form is set aside.
/// Form 2 keeps Git's verdicts by directory and name; a cache of form 1 is set
/// aside, its next scan reading every file once.
const FORM: u32 = 2;

/// A large ignored directory's last measure: remembered by its device,
/// inode and change time, and left as it was measured while they stand, or
/// for a day after its change time moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Measure {
    pub(crate) device: u64,
    pub(crate) inode: u64,
    pub(crate) changed_nanos: i64,
    pub(crate) measured_nanos: i64,
    pub(crate) entries: u64,
    pub(crate) bytes: u64,
}

/// What a scan remembers for the next beyond the folder's state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Memory {
    /// Git's verdict on each path it was asked about, by the directory
    /// holding it, by its path in the folder, then by its name: whether it
    /// is ignored. Kept by directory so a scan carries a directory's
    /// verdicts over whole where they stand, rather than path by path.
    pub(crate) verdicts: HashMap<String, HashMap<String, bool>>,
    /// The identity of each ignore file Git reads for them, by a key naming
    /// the repository and the directory, `None` where there is none.
    pub(crate) ignore_files: BTreeMap<String, Option<FileIdentity>>,
    /// Each large ignored directory's last measure, by its path.
    pub(crate) measures: BTreeMap<String, Measure>,
}

/// The cache as it is written.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheFile {
    form: u32,
    workspace_id: WorkspaceId,
    scan_id: WorkspaceScanId,
    seq: u64,
    started_nanos: i64,
    memory: Memory,
}

/// What a cache naming a folder's latest scan gives the next: when that
/// scan began, and what it remembered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Remembered {
    pub(crate) started_nanos: i64,
    pub(crate) memory: Memory,
}

/// The cache's file for `workspace_id` in `dir`.
fn file(dir: &Path, workspace_id: WorkspaceId) -> PathBuf {
    dir.join(format!("{workspace_id}.json"))
}

/// The cache for `workspace_id` in `dir`, where it names the scan `scan_id`
/// at `seq` and is of this build's form: otherwise `None`, and it is set
/// aside.
pub(crate) fn load(
    dir: &Path,
    workspace_id: WorkspaceId,
    scan_id: WorkspaceScanId,
    seq: u64,
) -> Option<Remembered> {
    let bytes = std::fs::read(file(dir, workspace_id)).ok()?;
    let cache: CacheFile = serde_json::from_slice(&bytes).ok()?;
    (cache.form == FORM
        && cache.workspace_id == workspace_id
        && cache.scan_id == scan_id
        && cache.seq == seq)
        .then_some(Remembered {
            started_nanos: cache.started_nanos,
            memory: cache.memory,
        })
}

/// Write the cache for `workspace_id` in `dir` whole, naming the scan
/// `scan_id` at `seq`: to a temporary of its own and renamed over the old,
/// so a reader finds the old or the new and never part of either.
///
/// # Errors
///
/// Returns the I/O error writing it; the next scan then reads every file
/// once.
pub(crate) fn save(
    dir: &Path,
    workspace_id: WorkspaceId,
    scan_id: WorkspaceScanId,
    seq: u64,
    started_nanos: i64,
    memory: &Memory,
) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let bytes = serde_json::to_vec(&CacheFile {
        form: FORM,
        workspace_id,
        scan_id,
        seq,
        started_nanos,
        memory: memory.clone(),
    })
    .map_err(std::io::Error::other)?;
    let mut temporary = tempfile::NamedTempFile::new_in(dir)?;
    temporary.write_all(&bytes)?;
    temporary
        .persist(file(dir, workspace_id))
        .map_err(|error| error.error)?;
    Ok(())
}

/// Set the cache for `workspace_id` aside: a scan recorded with no state
/// leaves nothing for the next to trust.
pub(crate) fn forget(dir: &Path, workspace_id: WorkspaceId) {
    let _ = std::fs::remove_file(file(dir, workspace_id));
}
