//! A restore point's scan: the walk's visitor, and what it does with each
//! entry.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{AtFlags, FileType, Mode, Stat};
use rustix::io::Errno;

use oath_core::artifact::ContentDigest;
use oath_core::restore::{
    EntryKind, EntryState, FileIdentity, LeftOutDirectory, MAX_LEFT_OUT_NAMED,
    MAX_LINK_TARGET_BYTES, NotKept, PERMISSION_BITS, RestoreCoverage,
};
use oath_core::workspace::check_workspace_path;
use oath_store::repository::restore as restore_rows;
use oath_store::restore::{BATCH_BLOBS, Holding, RestoreStore, ScanState, Staged};
use oath_store::{Database, StoreError};

use super::super::git::Git;
use super::super::handles::{self, DIRECTORY, Tree};
use super::super::manifest::{self, written};
use super::super::walk::{self, Admit, Budget, Cannot, Visitor};
use super::super::{WorkspaceError, WorkspaceResult};
use super::cache::{self, Measure, Memory};
use super::judge::{self, Kind, Measured, Region};
use super::{
    FolderLocks, IgnoreJudgment, RESTORE_TEMPORARY_PREFIX, RestoreScan, ScanBounds, ScanRequest,
    UndoPaths, file_identity, now_nanos,
};
use crate::secret_paths::{SecretJudge, SecretRules};

/// A store's error met inside the walk, carried out of it as an I/O error
/// and found again after.
#[derive(Debug, thiserror::Error)]
#[error("the restore store failed during a scan")]
pub(crate) struct Stopped;

/// What a scan needs of its host.
#[derive(Debug)]
pub(crate) struct Host<'a> {
    pub(crate) db: &'a Database,
    pub(crate) store: &'a Arc<RestoreStore>,
    pub(crate) git: Option<&'a Git>,
    pub(crate) secrets: Arc<SecretRules>,
    pub(crate) cache_dir: &'a Path,
}

/// What a walk of the folder does with what it reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Walking {
    /// A restore point's scan: new content staged and stored.
    Store,
    /// A plan's walk of the folder now (step 2): every entry recorded as a scan
    /// records it, each file's digest taken, and nothing staged, stored or
    /// remembered.
    Look,
}

/// Scan the folder at `folder` for `request`, holding `locks`
/// (module documentation), storing what it reads or, as a plan's walk,
/// nothing (`walking`), and passing by the directories `pass_by` names.
///
/// # Errors
///
/// Returns the walk's I/O error that stopped it, naming the path, or the
/// store's that refused its content: the caller's restore point then holds
/// nothing (`NONE`).
pub(crate) fn run(
    host: &Host<'_>,
    folder: &Path,
    locks: Option<FolderLocks>,
    request: &ScanRequest,
    walking: Walking,
    pass_by: &BTreeSet<String>,
) -> WorkspaceResult<RestoreScan> {
    let workspace_id = request.workspace_id;
    let latest = host.store.latest_state(workspace_id)?;
    let latest_scan = restore_rows::latest_scan(&host.db.reader()?, workspace_id)?;
    // The cache is trusted only where it names the folder's latest scan,
    // and that scan stored the latest state.
    let remembered = match (&latest, latest_scan) {
        (Some(latest), Some(scan)) if scan.id == latest.scan.id => {
            cache::load(host.cache_dir, workspace_id, scan.id, scan.seq)
        }
        _ => None,
    };
    let tick = i64::try_from(request.bounds.tick.as_nanos()).unwrap_or(i64::MAX);
    let trusted_before = remembered
        .as_ref()
        .map(|remembered| remembered.started_nanos.saturating_sub(tick));
    let old = remembered.map(|remembered| remembered.memory);
    let started_nanos = now_nanos();

    let tree = Tree::open(folder)?;
    let start = rustix::fs::openat(tree.root(), c".", DIRECTORY, Mode::empty())
        .map_err(std::io::Error::from)?;
    let mut scanning = Scanning {
        tree: &tree,
        folder,
        bounds: &request.bounds,
        undo: &request.undo,
        store: host.store,
        holding: host.store.holding()?,
        git: host.git,
        previous: latest.as_ref().map(|latest| &*latest.state),
        previous_at: latest
            .as_ref()
            .map(|latest| latest.state.iter().collect())
            .unwrap_or_default(),
        previous_held: None,
        trusted_before,
        old: old.unwrap_or_default(),
        memory: Memory::default(),
        secrets: SecretJudge::new(Arc::clone(&host.secrets)),
        regions: Vec::new(),
        contexts: HashMap::new(),
        verdicts: HashMap::new(),
        entries: BTreeMap::new(),
        stack: Vec::new(),
        to_enter: HashSet::new(),
        unreadable: BTreeSet::new(),
        deferred: Vec::new(),
        secret_files: HashSet::new(),
        staged: Vec::new(),
        staged_digests: HashSet::new(),
        stored: Vec::new(),
        stored_bytes: 0,
        present: HashSet::new(),
        present_bytes: 0,
        aggregate: Aggregate::default(),
        left: BTreeMap::new(),
        large: Vec::new(),
        unrecorded: 0,
        read: 0,
        disk_low: false,
        failed: None,
        look: walking == Walking::Look,
        pass_by,
        skipped: BTreeSet::new(),
        passed: BTreeSet::new(),
        linked: BTreeSet::new(),
    };
    let root_valid = scanning.begin(judge::region_of_folder(host.git, folder));
    scanning.contexts.insert(
        String::new(),
        Context {
            region: 0,
            verdicts_valid: root_valid,
            ..Context::default()
        },
    );
    let mut budget = Budget::new(request.bounds.walk_for(request.resumed));
    let walked = walk::walk(
        "restore-scan",
        &tree,
        start,
        PathBuf::new(),
        PathBuf::new(),
        false,
        &mut budget,
        &mut scanning,
    );
    if let Some(error) = scanning.failed.take() {
        return Err(error.into());
    }
    walked?;
    let after = scanning.after_walk(&mut budget);
    if let Some(error) = scanning.failed.take() {
        return Err(error.into());
    }
    after?;
    scanning.flush().map_err(WorkspaceError::from)?;
    let cut = budget.stopped().is_some();
    let ignore = scanning.finish();
    let Scanning {
        entries,
        stored,
        stored_bytes,
        read,
        memory,
        verdicts,
        large,
        left,
        unrecorded,
        regions,
        skipped,
        passed,
        linked,
        ..
    } = scanning;
    let state = ScanState::from_map(entries)?;
    let mut not_kept: BTreeMap<NotKept, u64> = BTreeMap::new();
    for (_, entry) in state.iter() {
        if let Some(why) = entry.not_kept {
            *not_kept.entry(why).or_default() += 1;
        }
    }
    if unrecorded > 0 {
        *not_kept.entry(NotKept::OtherKind).or_default() += unrecorded;
    }
    // The folder's own root, whose listing a scan cut short may not have
    // finished: counted, so a cut scan is told by its counts alone.
    if cut {
        *not_kept.entry(NotKept::PastBound).or_default() += 1;
    }
    let unanswered = regions
        .iter()
        .any(|region| matches!(region.kind, Kind::Unanswered(_)));
    let partial_for = [
        NotKept::PastBound,
        NotKept::FolderBound,
        NotKept::DiskFloor,
        NotKept::IgnoreUnanswered,
        NotKept::Unreadable,
    ];
    let coverage = if cut || unanswered || partial_for.iter().any(|why| not_kept.contains_key(why))
    {
        RestoreCoverage::Partial
    } else {
        RestoreCoverage::Whole
    };
    let left_out = left_out(&state, large, left);
    let stored_set: HashSet<&ContentDigest> = stored.iter().collect();
    let reused = state
        .iter()
        .filter_map(|(_, entry)| oath_store::restore::state::held(entry))
        .filter(|digest| !stored_set.contains(digest))
        .cloned()
        .collect();
    let memory = Memory { verdicts, ..memory };
    Ok(RestoreScan {
        workspace_id,
        state,
        coverage,
        not_kept,
        left_out,
        partial: budget.stopped(),
        ignore,
        stored,
        reused,
        stored_bytes,
        read,
        latest,
        started_nanos,
        memory,
        folder: folder.to_path_buf(),
        store: Arc::clone(host.store),
        locks,
        skipped,
        passed,
        linked,
    })
}

/// The directories to name as left out: each large ignored one; each holding
/// most of what the aggregate bound or the folder's bound left; and each the
/// walk's bounds left unfinished, with what of it was reached. At most ten, the
/// largest first.
fn left_out(
    state: &ScanState,
    large: Vec<LeftOutDirectory>,
    left: BTreeMap<(String, NotKept), (u64, u64)>,
) -> Vec<LeftOutDirectory> {
    let mut named = large;
    for ((path, why), (entries, bytes)) in left {
        // A file at the folder's root has no directory to name but the
        // folder, which no path names.
        if !path.is_empty() {
            named.push(LeftOutDirectory {
                path,
                why,
                entries,
                bytes,
            });
        }
    }
    for (path, entry) in state.iter() {
        if entry.kind == EntryKind::Directory && entry.not_kept == Some(NotKept::PastBound) {
            let within = format!("{path}/");
            let (entries, bytes) = state
                .iter()
                .filter(|(inside, _)| inside.starts_with(&within))
                .fold((0u64, 0u64), |(entries, bytes), (_, inside)| {
                    (entries + 1, bytes + inside.size.unwrap_or(0))
                });
            named.push(LeftOutDirectory {
                path: path.to_owned(),
                why: NotKept::PastBound,
                entries,
                bytes,
            });
        }
    }
    named.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then(b.entries.cmp(&a.entries))
            .then(a.path.cmp(&b.path))
    });
    let mut seen = HashSet::new();
    named.retain(|directory| seen.insert(directory.path.clone()));
    named.truncate(MAX_LEFT_OUT_NAMED);
    named
}

/// How a directory's entries are judged: inherited by the directories it
/// holds, as the walk enters them.
#[derive(Debug, Clone, Copy, Default)]
struct Context {
    /// Which region judges it.
    region: usize,
    /// Inside an ignored directory kept whole, or one kept with no Git
    /// judgment: what every entry is not kept as past the aggregate bound.
    kept_ignored: Option<NotKept>,
    /// It, or a directory it lies within, is in `[undo] include`.
    included: bool,
    /// It, or a directory it lies within, is a secret path.
    secret: bool,
    /// Whether the verdicts the last scan was given for its entries stand:
    /// no ignore file Git reads for them changed since.
    verdicts_valid: bool,
}

/// What the scan keeps of what Git ignores in all, loose files and kept
/// directories together, taken in the walk's order.
#[derive(Debug, Default)]
struct Aggregate {
    entries: u64,
    bytes: u64,
    full: bool,
}

impl Aggregate {
    /// Take an entry of `bytes`: `false` once the bound is passed, and for
    /// every entry after.
    fn take(&mut self, bounds: &ScanBounds, bytes: u64) -> bool {
        if self.full
            || self.entries + 1 > bounds.ignored_entries
            || self.bytes.saturating_add(bytes) > bounds.ignored_bytes
        {
            self.full = true;
            return false;
        }
        self.entries += 1;
        self.bytes += bytes;
        true
    }
}

/// A file with more than one name, read only after the walk, once every
/// secret's identity is known.
#[derive(Debug)]
struct Deferred {
    path: String,
    parent: String,
    name: OsString,
    mode: u32,
    identity: FileIdentity,
}

/// How a file's read ended.
#[derive(Debug)]
enum Read {
    /// Read whole: it held still while it was read.
    Whole {
        bytes: Vec<u8>,
        identity: FileIdentity,
        mode: u32,
    },
    /// No regular file now: swapped since it was judged.
    NotRegular,
    /// Its owner cannot read it.
    Unreadable,
    /// It moved while it was read, twice.
    Changing { identity: FileIdentity, mode: u32 },
    /// Larger than a file is kept at, as it was opened.
    TooLarge { identity: FileIdentity, mode: u32 },
    /// The walk's bytes or time ran out.
    PastBound,
}

/// The scan's visitor.
struct Scanning<'a> {
    tree: &'a Tree,
    folder: &'a Path,
    bounds: &'a ScanBounds,
    undo: &'a UndoPaths,
    store: &'a Arc<RestoreStore>,
    /// Which contents the store holds, on one connection.
    holding: Holding,
    git: Option<&'a Git>,
    /// The folder's latest stored state.
    previous: Option<&'a ScanState>,
    /// Its entries by path, for the lookup of each file the walk meets.
    previous_at: HashMap<&'a str, &'a EntryState>,
    /// Every content it holds, in the store already: read from it the
    /// first time a file is read, since a scan that reads none needs none.
    previous_held: Option<HashSet<ContentDigest>>,
    /// A change time before which the latest state's identity of a file is
    /// trusted: a tick before the scan that recorded it began, `None` where
    /// that is not known and every file is read.
    trusted_before: Option<i64>,
    /// What the last scan remembered, empty where it is not trusted.
    old: Memory,
    /// What this one remembers.
    memory: Memory,
    secrets: SecretJudge,
    regions: Vec<Region>,
    contexts: HashMap<String, Context>,
    /// Git's verdicts, as [`Memory::verdicts`] keeps them.
    verdicts: HashMap<String, HashMap<String, bool>>,
    entries: BTreeMap<String, EntryState>,
    /// The directories entered and not yet left.
    stack: Vec<String>,
    /// The directories the walk was told to enter and has not.
    to_enter: HashSet<String>,
    /// The directories it could not list or enter, or whose entries it
    /// could not judge.
    unreadable: BTreeSet<String>,
    deferred: Vec<Deferred>,
    /// Every secret file with more than one name, by identity.
    secret_files: HashSet<(u64, u64)>,
    staged: Vec<Staged>,
    staged_digests: HashSet<ContentDigest>,
    stored: Vec<ContentDigest>,
    stored_bytes: u64,
    /// The folder's present content: every content its state holds, once.
    present: HashSet<ContentDigest>,
    present_bytes: u64,
    aggregate: Aggregate,
    /// What the aggregate or the folder's bound left, by the directory
    /// holding it and why.
    left: BTreeMap<(String, NotKept), (u64, u64)>,
    large: Vec<LeftOutDirectory>,
    /// Names no path can be written for, counted as `OTHER_KIND`.
    unrecorded: u64,
    read: u64,
    disk_low: bool,
    failed: Option<StoreError>,
    /// A plan's walk: nothing staged or stored.
    look: bool,
    /// The directories to pass by, by their paths in the folder: every
    /// staging directory of the folder's restores and its overlaps' that
    /// may still stand, by record and never by name (the milestone's), and any
    /// a plan's walk asks besides.
    pass_by: &'a BTreeSet<String>,
    /// Each `.git` and `.oath` the walk passed by, by its path.
    skipped: BTreeSet<String>,
    /// Each directory of `pass_by` the walk met and passed by.
    passed: BTreeSet<String>,
    /// Each regular file with more than one name, by its path.
    linked: BTreeSet<String>,
}

impl std::fmt::Debug for Scanning<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scanning")
            .field("folder", &self.folder)
            .finish_non_exhaustive()
    }
}

/// The directory `path` lies in, empty for the folder's root.
fn parent_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

/// `name` in the directory `parent`.
fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}/{name}")
    }
}

/// Whether `name` is one the host's own temporaries use, a publish's or a
/// restore's.
fn temporary_name(name: &OsStr) -> bool {
    let name = name.as_bytes();
    name.starts_with(handles::TEMPORARY_PREFIX.as_bytes())
        || name.starts_with(RESTORE_TEMPORARY_PREFIX.as_bytes())
}

/// Two identities of one file the same: it did not move.
fn same(a: &FileIdentity, b: &FileIdentity) -> bool {
    a == b
}

fn directory_entry(mode: u32, not_kept: Option<NotKept>) -> EntryState {
    EntryState {
        kind: EntryKind::Directory,
        mode: Some(mode),
        size: None,
        digest: None,
        link_target: None,
        identity: None,
        not_kept,
    }
}

fn file_entry(
    mode: u32,
    identity: FileIdentity,
    digest: Option<ContentDigest>,
    not_kept: Option<NotKept>,
) -> EntryState {
    EntryState {
        kind: EntryKind::File,
        mode: Some(mode),
        size: Some(identity.size),
        // A content not kept carries no digest.
        digest: digest.filter(|_| not_kept.is_none()),
        link_target: None,
        identity: Some(identity),
        not_kept,
    }
}

fn link_entry(target: String, not_kept: Option<NotKept>) -> EntryState {
    EntryState {
        kind: EntryKind::Link,
        mode: None,
        size: None,
        digest: None,
        link_target: Some(target),
        identity: None,
        not_kept,
    }
}

fn other_entry() -> EntryState {
    EntryState {
        kind: EntryKind::Other,
        mode: None,
        size: None,
        digest: None,
        link_target: None,
        identity: None,
        not_kept: Some(NotKept::OtherKind),
    }
}

fn secret_entry(identity: Option<FileIdentity>) -> EntryState {
    EntryState {
        kind: EntryKind::Secret,
        mode: None,
        size: None,
        digest: None,
        link_target: None,
        identity,
        not_kept: Some(NotKept::Secret),
    }
}

impl Scanning<'_> {
    /// Begin with the region judging the folder itself: whether the last
    /// scan's verdicts stand for it so far, its `info/exclude` and every
    /// `.gitignore` above the folder in its repository unchanged.
    fn begin(&mut self, region: Region) -> bool {
        let mut valid = false;
        if let Kind::Judged(asking) = &region.kind {
            let exclude = lstat_identity(asking.exclude_path());
            valid = self.stands(&region.key("@exclude"), exclude);
            self.memory
                .ignore_files
                .insert(region.key("@exclude"), exclude);
            if let Some((top, _)) = judge::enclosing(self.folder) {
                let mut dir = top.clone();
                let above = self.folder.strip_prefix(&top).into_iter().flatten();
                for (at, name) in above.enumerate() {
                    let identity = lstat_identity(&dir.join(".gitignore"));
                    let key = region.key(&format!("@above{at}"));
                    valid &= self.stands(&key, identity);
                    self.memory.ignore_files.insert(key, identity);
                    dir = dir.join(name);
                }
            }
        }
        self.regions.push(region);
        valid
    }

    /// Whether the ignore file remembered under `key` is the one there now,
    /// `identity`, and was so a tick before the last scan began.
    fn stands(&self, key: &str, identity: Option<FileIdentity>) -> bool {
        self.trusted_before.is_some()
            && self.old.ignore_files.get(key) == Some(&identity)
            && identity.is_none_or(|identity| self.trusted(&identity))
    }

    /// Whether an identity recorded with this change time can be trusted:
    /// it changed more than a tick before the scan that recorded it began.
    fn trusted(&self, identity: &FileIdentity) -> bool {
        self.trusted_before
            .is_some_and(|before| identity.changed_nanos < before)
    }

    /// Git's verdict on `path`, if it was asked or its last one stands.
    fn verdict(&self, path: &str) -> Option<bool> {
        let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
        self.verdicts
            .get(directory)
            .and_then(|verdicts| verdicts.get(name))
            .copied()
    }

    fn put(&mut self, path: String, state: EntryState) {
        self.entries.insert(path, state);
    }

    fn context(&self, directory: &str) -> Context {
        self.contexts.get(directory).copied().unwrap_or_default()
    }

    /// The directory `path` to be entered, judged by `context`.
    fn enter(&mut self, path: String, context: Context) -> bool {
        self.contexts.insert(path.clone(), context);
        self.to_enter.insert(path);
        true
    }

    /// Note what the aggregate or the folder's bound left in `directory`.
    fn left_in(&mut self, directory: &str, why: NotKept, bytes: u64) {
        let named = match why {
            NotKept::FolderBound => NotKept::FolderBound,
            _ => NotKept::Ignored,
        };
        let at = self
            .left
            .entry((directory.to_owned(), named))
            .or_insert((0, 0));
        at.0 += 1;
        at.1 += bytes;
    }

    /// Why a path of the region `context` names, untracked, would count as
    /// what Git ignores: `IGNORED` where Git says so, `IGNORE_UNANSWERED`
    /// where Git could not judge, and `None` where it is kept as any path.
    fn ignored_as(&mut self, context: Context, path: &str) -> Option<NotKept> {
        if let Some(reason) = context.kept_ignored {
            return Some(reason);
        }
        let git = self.git;
        let verdict = self.verdict(path);
        let region = &mut self.regions[context.region];
        let reason = match (&region.kind, verdict) {
            (Kind::NoRepository, _) => return None,
            (Kind::Judged(_) | Kind::Unanswered(_), Some(false)) => return None,
            (Kind::Judged(_) | Kind::Unanswered(_), Some(true)) => NotKept::Ignored,
            (_, None) => NotKept::IgnoreUnanswered,
        };
        (!region.tracks(git, path)).then_some(reason)
    }

    /// A file to keep: put aside for after the walk where it has another
    /// name, and otherwise kept.
    #[allow(clippy::too_many_arguments)]
    fn content(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        path: String,
        mode: u32,
        identity: FileIdentity,
        links: u64,
        budget: &mut Budget,
    ) -> std::io::Result<()> {
        if links > 1 {
            self.deferred.push(Deferred {
                parent: parent_of(&path).to_owned(),
                path,
                name: name.to_owned(),
                mode,
                identity,
            });
            return Ok(());
        }
        self.keep(dir, name, path, mode, identity, budget)
    }

    /// Keep the file `name` in `dir`: its digest reused, unread, where it is
    /// as the latest state recorded it and was so a tick before that scan
    /// began; read whole and stored otherwise.
    fn keep(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        path: String,
        mode: u32,
        identity: FileIdentity,
        budget: &mut Budget,
    ) -> std::io::Result<()> {
        let unchanged = self
            .previous_at
            .get(path.as_str())
            .copied()
            .filter(|previous| {
                previous.kind == EntryKind::File
                    && previous.not_kept.is_none()
                    && previous.identity == Some(identity)
                    && self.trusted(&identity)
            })
            .and_then(|previous| previous.digest.clone());
        if let Some(digest) = unchanged {
            self.hold(digest.clone(), identity.size);
            self.put(path, file_entry(mode, identity, Some(digest), None));
            return Ok(());
        }
        match self.read(dir, name, &path, budget)? {
            Read::Whole {
                bytes,
                identity,
                mode,
            } => self.store_new(path, &bytes, mode, identity)?,
            Read::NotRegular => self.put(path, other_entry()),
            Read::Unreadable => {
                self.put(
                    path,
                    file_entry(mode, identity, None, Some(NotKept::Unreadable)),
                );
            }
            Read::Changing { identity, mode } => {
                self.put(
                    path,
                    file_entry(mode, identity, None, Some(NotKept::Changing)),
                );
            }
            Read::TooLarge { identity, mode } => {
                self.put(
                    path,
                    file_entry(mode, identity, None, Some(NotKept::TooLarge)),
                );
            }
            Read::PastBound => {
                self.put(
                    path,
                    file_entry(mode, identity, None, Some(NotKept::PastBound)),
                );
            }
        }
        Ok(())
    }

    /// Read the file `name` in `dir` whole or not at all: opened without
    /// following a link and without blocking, judged a regular file on its
    /// handle, read to its size at open, and judged again on the same handle;
    /// read once more when its size, times or identity moved, and `CHANGING`
    /// when they move again.
    fn read(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        path: &str,
        budget: &mut Budget,
    ) -> std::io::Result<Read> {
        // A scan about to read a file, counted test.
        oath_core::failpoint!(
            "restore_point.file_read",
            at = self.tree.subject("restore-scan", Path::new(path))
        );
        self.read += 1;
        let (file, stat) = match walk::open_regular(dir, name) {
            Ok(Some(opened)) => opened,
            Ok(None) => return Ok(Read::NotRegular),
            Err(error)
                if matches!(
                    Errno::from_io_error(&error),
                    Some(Errno::ACCESS | Errno::PERM)
                ) =>
            {
                return Ok(Read::Unreadable);
            }
            Err(error) => return Err(walk::at(Path::new(path), error)),
        };
        let mut before = (file_identity(&stat), stat.st_mode & PERMISSION_BITS);
        for _ in 0..2 {
            let (identity, mode) = before;
            if identity.size > self.bounds.file_bytes {
                return Ok(Read::TooLarge { identity, mode });
            }
            if !budget.bytes(identity.size) {
                return Ok(Read::PastBound);
            }
            let Some(bytes) = read_within(&file, identity.size, budget)
                .map_err(|error| walk::at(Path::new(path), error))?
            else {
                return Ok(Read::PastBound);
            };
            #[cfg(test)]
            hooks::between_reads(path);
            let now = rustix::fs::fstat(&file).map_err(std::io::Error::from)?;
            let after = (file_identity(&now), now.st_mode & PERMISSION_BITS);
            if same(&identity, &after.0) && bytes.len() as u64 == identity.size {
                return Ok(Read::Whole {
                    bytes,
                    identity,
                    mode: after.1,
                });
            }
            before = after;
        }
        let (identity, mode) = before;
        Ok(Read::Changing { identity, mode })
    }

    /// Count `digest`, `size` bytes, among the folder's present content.
    fn hold(&mut self, digest: ContentDigest, size: u64) {
        if self.present.insert(digest) {
            self.present_bytes += size;
        }
    }

    /// Keep `bytes`, read whole: their content in the restore store
    /// already reused, and otherwise staged, past the folder's bound
    /// `FOLDER_BOUND` and below the disk floor `DISK_FLOOR`.
    fn store_new(
        &mut self,
        path: String,
        bytes: &[u8],
        mode: u32,
        identity: FileIdentity,
    ) -> std::io::Result<()> {
        let digest = manifest::hash_bytes(bytes);
        let size = bytes.len() as u64;
        let previous = self.previous;
        let previous_held = self.previous_held.get_or_insert_with(|| {
            previous
                .map(|previous| {
                    previous
                        .iter()
                        .filter_map(|(_, entry)| oath_store::restore::state::held(entry))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()
        });
        let known = self.present.contains(&digest)
            || self.staged_digests.contains(&digest)
            || previous_held.contains(&digest)
            || self.carry(self.holding.contains(&digest))?;
        if !known {
            if self.present_bytes.saturating_add(size) > self.bounds.folder_bytes {
                self.left_in(parent_of(&path), NotKept::FolderBound, size);
                self.put(
                    path,
                    file_entry(mode, identity, None, Some(NotKept::FolderBound)),
                );
                return Ok(());
            }
            if self.look {
                // A plan's walk stores nothing: the digest is what it needs.
                self.hold(digest.clone(), size);
                self.put(path, file_entry(mode, identity, Some(digest), None));
                return Ok(());
            }
            let free = oath_store::paths::free_bytes(self.store.root()).unwrap_or(0);
            if self.disk_low || free < self.bounds.disk_floor.saturating_add(size) {
                self.disk_low = true;
                self.put(
                    path,
                    file_entry(mode, identity, None, Some(NotKept::DiskFloor)),
                );
                return Ok(());
            }
            let staged = self.carry(self.store.stage(bytes))?;
            self.staged_digests.insert(digest.clone());
            self.staged.push(staged);
            if self.staged.len() >= BATCH_BLOBS {
                let flushed = self.flush();
                self.carry(flushed)?;
            }
        }
        self.hold(digest.clone(), size);
        self.put(path, file_entry(mode, identity, Some(digest), None));
        Ok(())
    }

    /// The store's answer, or its error kept for after the walk and the
    /// walk stopped.
    fn carry<T>(&mut self, result: Result<T, StoreError>) -> std::io::Result<T> {
        result.map_err(|error| {
            self.failed = Some(error);
            std::io::Error::other(Stopped)
        })
    }

    /// Store what is staged.
    fn flush(&mut self) -> Result<(), StoreError> {
        let staged = std::mem::take(&mut self.staged);
        if staged.is_empty() {
            return Ok(());
        }
        let stored = self.store.store_content(staged)?;
        self.stored_bytes += stored.bytes;
        self.stored.extend(stored.stored);
        Ok(())
    }

    /// An ignored directory, or one with no Git judgment, `reason` saying
    /// which: entered as any where `HEAD` tracks a path beneath it; left
    /// as it was last measured while it stands; and otherwise measured,
    /// kept whole within the bound and left whole past it.
    #[allow(clippy::too_many_arguments)]
    fn ignored_directory(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        shown: &Path,
        path: String,
        stat: &Stat,
        context: Context,
        reason: NotKept,
        budget: &mut Budget,
    ) -> std::io::Result<bool> {
        let mode = stat.st_mode & PERMISSION_BITS;
        let git = self.git;
        if self.regions[context.region].tracks_beneath(git, &path) {
            self.put(path.clone(), directory_entry(mode, None));
            return Ok(self.enter(path, context));
        }
        let identity = file_identity(stat);
        let now = now_nanos();
        let again = i64::try_from(self.bounds.remeasure_after.as_nanos()).unwrap_or(i64::MAX);
        let remembered = self.old.measures.get(&path).copied().filter(|measure| {
            measure.device == identity.device
                && measure.inode == identity.inode
                && (measure.changed_nanos == identity.changed_nanos
                    || now.saturating_sub(measure.measured_nanos) < again)
        });
        if let Some(measure) = remembered {
            self.put(path.clone(), directory_entry(mode, Some(reason)));
            self.large.push(LeftOutDirectory {
                path: path.clone(),
                why: NotKept::Ignored,
                entries: measure.entries,
                bytes: measure.bytes,
            });
            self.memory.measures.insert(path, measure);
            return Ok(false);
        }
        match judge::measure(self.tree, dir, name, shown, self.bounds, budget)? {
            Measured::Within { .. } => {
                if !self.aggregate.take(self.bounds, 0) {
                    self.left_in(parent_of(&path), reason, 0);
                    self.put(path, directory_entry(mode, Some(reason)));
                    return Ok(false);
                }
                self.put(path.clone(), directory_entry(mode, None));
                Ok(self.enter(
                    path,
                    Context {
                        kept_ignored: Some(reason),
                        ..context
                    },
                ))
            }
            Measured::Over { entries, bytes } => {
                self.put(path.clone(), directory_entry(mode, Some(reason)));
                self.large.push(LeftOutDirectory {
                    path: path.clone(),
                    why: NotKept::Ignored,
                    entries,
                    bytes,
                });
                self.memory.measures.insert(
                    path,
                    Measure {
                        device: identity.device,
                        inode: identity.inode,
                        changed_nanos: identity.changed_nanos,
                        measured_nanos: now,
                        entries,
                        bytes,
                    },
                );
                Ok(false)
            }
            Measured::PastBound => {
                self.put(path, directory_entry(mode, Some(NotKept::PastBound)));
                Ok(false)
            }
            Measured::Other => {
                self.put(path, other_entry());
                Ok(false)
            }
            Measured::Unreadable => {
                self.put(path, directory_entry(mode, Some(NotKept::Unreadable)));
                Ok(false)
            }
            Measured::Gone => Ok(false),
        }
    }

    /// After the walk: what it could not list made unreadable; each file
    /// with another name read, or taken for secret; and, where the walk
    /// stopped at a bound, every directory it left unfinished `PAST_BOUND`.
    fn after_walk(&mut self, budget: &mut Budget) -> std::io::Result<()> {
        for path in std::mem::take(&mut self.unreadable) {
            let within = format!("{path}/");
            self.entries
                .retain(|inside, _| !inside.starts_with(&within));
            if let Some(entry) = self.entries.get_mut(&path)
                && entry.kind == EntryKind::Directory
            {
                entry.not_kept = Some(NotKept::Unreadable);
            }
        }
        for deferred in std::mem::take(&mut self.deferred) {
            let Deferred {
                path,
                parent,
                name,
                mode,
                identity,
            } = deferred;
            if self
                .secret_files
                .contains(&(identity.device, identity.inode))
            {
                self.put(path, secret_entry(Some(identity)));
                continue;
            }
            match self.tree.directory(&parent)? {
                Some(dir) => self.keep(&dir, &name, path, mode, identity, budget)?,
                None => self.put(
                    path,
                    file_entry(mode, identity, None, Some(NotKept::Changing)),
                ),
            }
        }
        let unfinished: Vec<String> = if budget.stopped().is_some() {
            self.stack
                .iter()
                .filter(|path| !path.is_empty())
                .cloned()
                .chain(self.to_enter.iter().cloned())
                .collect()
        } else {
            // Told to be entered and never entered, with nothing in the
            // walk's way: gone since it was judged.
            for path in std::mem::take(&mut self.to_enter) {
                self.entries.remove(&path);
            }
            Vec::new()
        };
        for path in unfinished {
            if let Some(entry) = self.entries.get_mut(&path)
                && entry.kind == EntryKind::Directory
                && entry.not_kept.is_none()
            {
                entry.not_kept = Some(NotKept::PastBound);
            }
        }
        Ok(())
    }

    /// End every co-process, and say whether Git judged the folder: with
    /// no judgment where any region had none, as no repository where the
    /// folder lies in none, and judged otherwise.
    fn finish(&mut self) -> IgnoreJudgment {
        let mut why = None;
        let in_none = matches!(
            self.regions.first().map(|region| &region.kind),
            Some(Kind::NoRepository)
        );
        for region in &mut self.regions {
            match std::mem::replace(&mut region.kind, Kind::NoRepository) {
                Kind::Judged(asking) => {
                    // Its verdicts were answers: it is ended, not unanswered.
                    if let Err(error) = asking.finish() {
                        tracing::warn!(%error, "host Git ended badly after a restore point's scan");
                    }
                }
                Kind::Unanswered(reason) => {
                    why.get_or_insert_with(|| reason.clone());
                    region.kind = Kind::Unanswered(reason);
                }
                Kind::NoRepository => {}
            }
        }
        match why {
            Some(why) => IgnoreJudgment::Unanswered { why },
            None if in_none => IgnoreJudgment::NoRepository,
            None => IgnoreJudgment::Judged,
        }
    }
}

impl Visitor for Scanning<'_> {
    fn admit(&mut self, name: &OsStr, shown: &Path) -> Admit {
        if manifest::skipped(name) {
            self.skipped.insert(written(shown));
            return Admit::Skip;
        }
        if !self.pass_by.is_empty() {
            let path = written(shown);
            if self.pass_by.contains(&path) {
                self.passed.insert(path);
                return Admit::Skip;
            }
        }
        // The directory it is listed in was admitted, as every directory a
        // scan enters is, so its path is a workspace path and this one is
        // exactly when its name is.
        if name
            .to_str()
            .is_none_or(|name| check_workspace_path(name).is_err())
        {
            Admit::Other
        } else {
            Admit::Judge
        }
    }

    fn listed(&mut self, shown: &Path, dir: &OwnedFd, names: &[OsString]) -> std::io::Result<()> {
        let directory = written(shown);
        let mut context = self.context(&directory);
        let named = |wanted: &str| {
            names
                .iter()
                .any(|name| name.as_bytes() == wanted.as_bytes())
        };
        // A repository nested in a folder in none, judged by its own rules
        // from its own top (**[Q3]**): where its `.git` makes it one as Git
        // decides, never an empty one a sandbox left as a mount point
        // (`judge::holds_git`).
        if !directory.is_empty()
            && !context.secret
            && matches!(self.regions[context.region].kind, Kind::NoRepository)
            && named(".git")
            && judge::holds_git(dir)
        {
            let region = judge::region_of_nested(self.git, self.folder, directory.clone(), dir);
            let mut valid = false;
            if let Kind::Judged(asking) = &region.kind {
                let exclude = lstat_identity(asking.exclude_path());
                valid = self.stands(&region.key("@exclude"), exclude);
                self.memory
                    .ignore_files
                    .insert(region.key("@exclude"), exclude);
            }
            self.regions.push(region);
            context.region = self.regions.len() - 1;
            context.verdicts_valid = valid;
        }
        if self.regions[context.region].judged()
            && context.kept_ignored.is_none()
            && !context.included
            && !context.secret
        {
            let identity = if named(".gitignore") {
                rustix::fs::statat(dir, c".gitignore", AtFlags::SYMLINK_NOFOLLOW)
                    .ok()
                    .map(|stat| file_identity(&stat))
            } else {
                None
            };
            let key = self.regions[context.region].key(&directory);
            context.verdicts_valid &= self.stands(&key, identity);
            self.memory.ignore_files.insert(key, identity);
            // The verdicts the last scan was given for the directory's
            // entries, where they stand, each carried over for an entry it
            // lists still; the rest asked.
            let mut stood = if context.verdicts_valid {
                self.old.verdicts.remove(&directory).unwrap_or_default()
            } else {
                HashMap::new()
            };
            let mut verdicts = HashMap::with_capacity(names.len());
            let mut asking = Vec::new();
            for name in names {
                let Some(name) = name.to_str() else { continue };
                if manifest::skipped(OsStr::new(name)) {
                    continue;
                }
                // The directory's path is a workspace path, as every
                // directory a scan lists is (`admit`): its entry's path is
                // one exactly when its name is.
                if check_workspace_path(name).is_err() {
                    continue;
                }
                if let Some((name, verdict)) = stood.remove_entry(name) {
                    verdicts.insert(name, verdict);
                    continue;
                }
                asking.push(name);
            }
            if !asking.is_empty() {
                let region = &mut self.regions[context.region];
                let under: Vec<String> = asking
                    .iter()
                    .map(|name| region.under_top(&join(&directory, name)))
                    .collect();
                let answered = match &mut region.kind {
                    Kind::Judged(asked) => {
                        asked.ask_all(&under.iter().map(String::as_str).collect::<Vec<_>>())
                    }
                    _ => unreachable!("judged above"),
                };
                match answered {
                    Ok(answers) => {
                        for (name, ignored) in asking.into_iter().zip(answers) {
                            verdicts.insert(name.to_owned(), ignored);
                        }
                    }
                    Err(error) => region.unanswered(error.to_string()),
                }
            }
            if !verdicts.is_empty() {
                self.verdicts.insert(directory.clone(), verdicts);
            }
        }
        self.contexts.insert(directory, context);
        Ok(())
    }

    fn directory(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        shown: &Path,
        stat: &Stat,
        budget: &mut Budget,
    ) -> std::io::Result<bool> {
        let path = written(shown);
        let context = self.context(parent_of(&path));
        let mode = stat.st_mode & PERMISSION_BITS;
        if context.secret || self.secrets.is_secret(&path) {
            self.put(path.clone(), secret_entry(None));
            return Ok(self.enter(
                path,
                Context {
                    secret: true,
                    ..context
                },
            ));
        }
        if self.undo.excludes(&path, true) {
            self.put(path, directory_entry(mode, Some(NotKept::Excluded)));
            return Ok(false);
        }
        if context.included || self.undo.includes(&path, true) {
            self.put(path.clone(), directory_entry(mode, None));
            return Ok(self.enter(
                path,
                Context {
                    included: true,
                    ..context
                },
            ));
        }
        if let Some(reason) = context.kept_ignored {
            if !self.aggregate.take(self.bounds, 0) {
                self.left_in(parent_of(&path), reason, 0);
                self.put(path, directory_entry(mode, Some(reason)));
                return Ok(false);
            }
            self.put(path.clone(), directory_entry(mode, None));
            return Ok(self.enter(path, context));
        }
        let verdict = self.verdict(&path);
        let reason = match (&self.regions[context.region].kind, verdict) {
            (Kind::NoRepository, _) | (Kind::Judged(_) | Kind::Unanswered(_), Some(false)) => None,
            (_, Some(true)) => Some(NotKept::Ignored),
            (_, None) => Some(NotKept::IgnoreUnanswered),
        };
        match reason {
            None => {
                self.put(path.clone(), directory_entry(mode, None));
                Ok(self.enter(path, context))
            }
            Some(reason) => {
                self.ignored_directory(dir, name, shown, path, stat, context, reason, budget)
            }
        }
    }

    fn cannot_judge(&mut self, shown: &Path, cannot: Cannot, errno: Errno) -> bool {
        if !matches!(errno, Errno::ACCESS | Errno::PERM) {
            return false;
        }
        let path = written(shown);
        match cannot {
            Cannot::Judge => {
                let parent = parent_of(&path);
                // The folder's own root, which no entry records: the scan
                // fails, as a walk would.
                if parent.is_empty() {
                    return false;
                }
                self.unreadable.insert(parent.to_owned());
            }
            Cannot::Open | Cannot::List => {
                // The folder's own root, which no entry records: the scan
                // fails, as a walk would.
                if path.is_empty() {
                    return false;
                }
                self.to_enter.remove(&path);
                self.unreadable.insert(path);
            }
        }
        true
    }

    fn entered(&mut self, shown: &Path, _dir: &OwnedFd) -> std::io::Result<()> {
        let path = written(shown);
        self.to_enter.remove(&path);
        self.stack.push(path);
        Ok(())
    }

    fn left(&mut self, _shown: &Path, _dir: &OwnedFd) -> std::io::Result<()> {
        self.stack.pop();
        Ok(())
    }

    fn file(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        shown: &Path,
        budget: &mut Budget,
    ) -> std::io::Result<()> {
        let path = written(shown);
        let stat = match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return Ok(()),
            // Its directory closed since the walk judged it.
            Err(errno) if self.cannot_judge(shown, Cannot::Judge, errno) => return Ok(()),
            Err(errno) => return Err(walk::at(shown, errno.into())),
        };
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            // Swapped since it was judged: never read.
            self.put(path, other_entry());
            return Ok(());
        }
        let identity = file_identity(&stat);
        let mode = stat.st_mode & PERMISSION_BITS;
        let context = self.context(parent_of(&path));
        if context.secret || self.secrets.is_secret(&path) {
            if stat.st_nlink > 1 {
                self.secret_files.insert(handles::identity(&stat));
            }
            self.put(path, secret_entry(Some(identity)));
            return Ok(());
        }
        if temporary_name(name) {
            self.put(
                path,
                file_entry(mode, identity, None, Some(NotKept::OtherKind)),
            );
            return Ok(());
        }
        if self.undo.excludes(&path, false) {
            self.put(
                path,
                file_entry(mode, identity, None, Some(NotKept::Excluded)),
            );
            return Ok(());
        }
        // Past the most a file is kept at, before it counts toward what Git
        // ignores: one never kept holds none of the aggregate.
        if identity.size > self.bounds.file_bytes {
            self.put(
                path,
                file_entry(mode, identity, None, Some(NotKept::TooLarge)),
            );
            return Ok(());
        }
        if !(context.included || self.undo.includes(&path, false))
            && let Some(reason) = self.ignored_as(context, &path)
            && !self.aggregate.take(self.bounds, identity.size)
        {
            self.left_in(parent_of(&path), reason, identity.size);
            self.put(path, file_entry(mode, identity, None, Some(reason)));
            return Ok(());
        }
        #[allow(clippy::useless_conversion)]
        let links = u64::from(stat.st_nlink);
        if links > 1 {
            self.linked.insert(path.clone());
        }
        self.content(dir, name, path, mode, identity, links, budget)
    }

    fn link(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        shown: &Path,
        _real: &Path,
        _budget: &mut Budget,
    ) -> std::io::Result<Option<PathBuf>> {
        let path = written(shown);
        let context = self.context(parent_of(&path));
        if context.secret || self.secrets.is_secret(&path) {
            self.put(path, secret_entry(None));
            return Ok(None);
        }
        let target = match rustix::fs::readlinkat(dir, name, Vec::new()) {
            Ok(target) => target.into_bytes(),
            Err(Errno::NOENT) => return Ok(None),
            // Its directory closed since the walk judged it.
            Err(errno) if self.cannot_judge(shown, Cannot::Judge, errno) => return Ok(None),
            // No link now: swapped since it was judged.
            Err(Errno::INVAL) => {
                self.put(path, other_entry());
                return Ok(None);
            }
            Err(errno) => return Err(walk::at(shown, errno.into())),
        };
        let Some(target) = String::from_utf8(target)
            .ok()
            .filter(|target| !target.is_empty() && target.len() <= MAX_LINK_TARGET_BYTES)
        else {
            // A target no record can write: kept as anything else is.
            self.put(path, other_entry());
            return Ok(None);
        };
        let not_kept = if temporary_name(name) {
            Some(NotKept::OtherKind)
        } else if self.undo.excludes(&path, false) {
            Some(NotKept::Excluded)
        } else if !(context.included || self.undo.includes(&path, false))
            && let Some(reason) = self.ignored_as(context, &path)
            && !self.aggregate.take(self.bounds, 0)
        {
            self.left_in(parent_of(&path), reason, 0);
            Some(reason)
        } else {
            None
        };
        self.put(path, link_entry(target, not_kept));
        Ok(None)
    }

    fn other(&mut self, shown: &Path) -> std::io::Result<()> {
        let path = written(shown);
        self.to_enter.remove(&path);
        if check_workspace_path(&path).is_err() {
            self.unrecorded += 1;
            return Ok(());
        }
        let context = self.context(parent_of(&path));
        if context.secret || self.secrets.is_secret(&path) {
            self.put(path, secret_entry(None));
        } else {
            self.put(path, other_entry());
        }
        Ok(())
    }
}

/// The identity of what stands at `path`, by name without following a
/// link: an ignore file above the folder, in the person's directories, or
/// a repository's `info/exclude`.
fn lstat_identity(path: &Path) -> Option<FileIdentity> {
    rustix::fs::lstat(path)
        .ok()
        .map(|stat| file_identity(&stat))
}

/// Read `file` from its start to `size` bytes, in pieces, within
/// `budget`'s time: `None` once it runs out.
fn read_within(
    file: &std::fs::File,
    size: u64,
    budget: &mut Budget,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    let mut buffer = vec![0u8; 64 * 1024];
    let mut at = 0u64;
    while at < size {
        if !budget.in_time() {
            return Ok(None);
        }
        let want = usize::try_from((size - at).min(buffer.len() as u64)).unwrap_or(buffer.len());
        let read = file.read_at(&mut buffer[..want], at)?;
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..read]);
        at += read as u64;
    }
    Ok(Some(bytes))
}

/// The content at `path` in the folder at `folder` read again, through
/// handles as the scan reads it, at most `size` bytes: `None` where it is
/// no regular file now.
pub(super) fn read_again(
    folder: &Path,
    path: &str,
    size: Option<u64>,
) -> std::io::Result<Option<Vec<u8>>> {
    let tree = Tree::open(folder)?;
    let (parent, name) = match path.rsplit_once('/') {
        Some((parent, name)) => (parent, name),
        None => ("", path),
    };
    let Some(dir) = tree.directory(parent)? else {
        return Ok(None);
    };
    let Some((file, stat)) = walk::open_regular(&dir, OsStr::new(name))? else {
        return Ok(None);
    };
    let size = u64::try_from(stat.st_size)
        .unwrap_or(0)
        .min(size.unwrap_or(u64::MAX));
    let mut budget = Budget::new(walk::Bounds::HOST);
    read_within(&file, size, &mut budget)
}

/// A test's own hook between a file's read and its judgement again on its
/// handle, where it grows the file deterministically.
#[cfg(test)]
pub(super) mod hooks {
    use std::cell::RefCell;

    type Hook = Box<dyn FnMut(&str)>;

    thread_local! {
        static BETWEEN: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Run `hook` between each read and its judgement, on this thread.
    pub(in super::super) fn arm(hook: impl FnMut(&str) + 'static) {
        BETWEEN.with(|between| *between.borrow_mut() = Some(Box::new(hook)));
    }

    pub(in super::super) fn disarm() {
        BETWEEN.with(|between| *between.borrow_mut() = None);
    }

    pub(super) fn between_reads(path: &str) {
        BETWEEN.with(|between| {
            if let Some(hook) = between.borrow_mut().as_mut() {
                hook(path);
            }
        });
    }
}
