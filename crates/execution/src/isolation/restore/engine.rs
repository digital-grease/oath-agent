//! The restore's engine: the folder half of a person's restore, which the
//! runtime's restore and its recovery call (`oath_runtime`'s
//! `InProcessSessionRuntime::restore` and
//! `oath_runtime::restores::settle_folders`), building no judgment of their
//! own.
//!
//! # Staging directories
//!
//! Every temporary a restore makes lives in a directory of its own,
//! `.oath-restore.<journal>/`, made at the folder's root, mode `0700`, and at
//! the top of each other mount within the folder the plan writes on, found
//! by the kernel's mount table, so every rename between a staging directory
//! and a path stays on one filesystem and is atomic. Each is recorded on the
//! journal in a commit of its own before it is made, and probed: `probe.a`
//! renamed to `probe.b` with `RENAME_NOREPLACE`, the one flag a restore
//! renames with, a filesystem that refuses it refusing the restore before
//! anything is written ([`WorkspaceService::stage_restore`]).
//!
//! Inside, each temporary's name says its role and its path, `n` the path's
//! place in the journal's paths: `new.<n>`, a write's content; `old.<n>`, the
//! entry a write or a removal moved away; `back.<n>`, a rollback's content;
//! `undone.<n>`, the restore's own entry a rollback moved away. A `new` or
//! `back` file is made at mode `0000`, written, synced and only then given
//! its bits, so one still at `0000` is one the restore never finished.
//!
//! # Each write, looked at and done as one
//!
//! Every directory on the way is opened from the root's handle one
//! component at a time without following a link and held
//! (`handles::HELD`). A file or a link is written whole as `new.<n>`, then
//! whatever stands at the path is moved away to `old.<n>`, which takes it
//! whole, and judged there on the staging directory's handle by the fields
//! its scan records for its kind and no others (a file by type, device,
//! inode, size, permission bits and modification time; a link by type and
//! target; never the change time, which a rename moves): the expected entry
//! is followed by `new.<n>` placed onto the path, anything else renamed back
//! and the path changed. Every rename is `RENAME_NOREPLACE`. A directory is
//! removed in place, once what the plan removes under it is gone, never moved
//! away; one that holds anything else is refused `ENOTEMPTY`, the path
//! changed. Directories the restore writes into are given their owner's
//! read, write and search first where their mode refuses them, and every
//! directory's mode is set last, deepest first.
//!
//! # The order, and the rollback
//!
//! Directories loosened; removals, deepest first; directories made,
//! shallowest first, at `0700`; files and links; modes last, deepest first;
//! each directory changed synced before the restore completes. A rollback is
//! recorded `ROLLING_BACK` first, in a commit of its own, and puts every path
//! the restore wrote back to its own restore point's entry by the same
//! discipline under its own names, or, for a path whose present content the
//! own point did not keep, from its kept `old.<n>`.
//!
//! # The judgment of temporaries and paths
//!
//! What a host killed at any point leaves is read back by the rules, each
//! temporary by its own name and state first, then each path, written, not yet
//! written, in the restore's own interim state, or foreign
//! ([`WorkspaceService::judge_restore`]); a restore with nothing foreign is
//! completed, one with something foreign rolled back, and a temporary that is
//! someone's whose path holds something keeps the journal unsettled for the
//! person ([`WorkspaceService::settle_restore`]).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use oath_core::ids::RestorePointId;
use oath_core::restore::{
    EntryKind, EntryState, FolderOutcome, MAX_ROLLBACK_REASON_CHARS, PlanEntry, RestoreJournal,
    RestoreJournalStatus, RestorePlan, RestorePointStatus, staging_name,
};
use oath_core::workspace::check_workspace_path;
use oath_store::repository::restore::{self as rows, JournalChange};
use oath_store::restore::{RestoreStore, ScanState};

use super::super::handles::{self, Tree, Way};
use super::super::{WorkspaceResult, WorkspaceService, refused};
use super::{FolderLocks, file_identity};

/// The probe's two names in a staging directory.
const PROBE_A: &str = "probe.a";
const PROBE_B: &str = "probe.b";

/// The owner's read, write and search: what a directory the restore writes
/// into is given while it writes, where its mode refuses any of them, and the
/// mode a directory it makes is made at until the end.
///
/// **Judgment**: read beside write and search, since a directory is synced
/// through a handle opened to read it, which a held handle cannot be
/// ([`handles::sync_held`]); they are the three bits the quarantine gives back
/// to a directory a process closed.
const OWNER: u32 = 0o700;

/// The set-group-ID bit, which Linux gives a directory made in a directory
/// that holds it (a group-shared project folder at `02775`), whatever the
/// mode `mkdirat` is asked for and whatever the umask.
const SET_GROUP_ID: u32 = 0o2000;

/// The mode a directory the restore made stands at, read as the restore made
/// it: `OWNER` with the set-group-ID bit the kernel gave it under such a
/// parent read as `OWNER`, since the restore asked for `0700` and the bit is
/// the parent's doing, cleared when the directory is given its mode. Any other
/// mode is read as it stands, so a person's `chmod` of a directory the restore
/// made is still foreign.
fn as_made(mode: u32) -> u32 {
    if mode == OWNER | SET_GROUP_ID {
        OWNER
    } else {
        mode
    }
}

/// The bits a restore gives a file or a directory it writes from a
/// recorded entry: the permission bits without the set-user, set-group and
/// sticky bits, which a restore never sets ("What a restore does not keep").
const GIVEN: u32 = 0o777;

/// The most bytes of a temporary a judgment hashes: the most a restore
/// point keeps of one file, past which nothing of it is the restore's own.
const MAX_JUDGED_BYTES: u64 = super::super::MAX_CHANGESET_BYTES as u64;

/// One durable step of a restore's folder half, which a test of its order
/// watches in a build with the `fault-injection` feature (`observed`):
/// each staging directory recorded before it is made, each temporary's
/// content synced before it is placed, and each directory changed synced
/// before the restore completes. Each names a path relative to the folder's
/// root, `""` the root itself.
///
/// Not failpoints: a failpoint is a name the fault matrix drives through
/// the `oath` binary; these are what a step did, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A staging directory recorded on the journal.
    Recorded(String),
    /// A staging directory made.
    Made(String),
    /// A directory whose entries changed: a rename into or out of it, an
    /// unlink, a directory made or removed in it.
    Changed(String),
    /// A directory's own mode set.
    ModeSet(String),
    /// A directory synced.
    Synced(String),
    /// A temporary's content written whole and synced, by its path.
    ContentSynced(String),
    /// A temporary placed at a path.
    Placed(String),
}

/// What watches a restore's steps, in a build with the `fault-injection`
/// feature alone.
#[cfg(feature = "fault-injection")]
pub mod observed {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, PoisonError};

    use super::Step;

    type Watcher = Arc<dyn Fn(&Step) + Send + Sync>;

    static WATCHERS: Mutex<Vec<(u64, PathBuf, Watcher)>> = Mutex::new(Vec::new());
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// A watcher, let go when this is dropped.
    #[must_use = "the watcher is let go when the guard is dropped"]
    #[derive(Debug)]
    pub struct Watching(u64);

    impl Drop for Watching {
        fn drop(&mut self) {
            WATCHERS
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|(id, _, _)| *id != self.0);
        }
    }

    /// Tell `watcher` of each step a restore of the folder at `folder`
    /// makes, in the order it makes them, until the guard is dropped.
    pub fn watch(folder: &Path, watcher: impl Fn(&Step) + Send + Sync + 'static) -> Watching {
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        WATCHERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((id, folder.to_path_buf(), Arc::new(watcher)));
        Watching(id)
    }

    pub(super) fn step(folder: &Path, step: &Step) {
        let due: Vec<Watcher> = WATCHERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, at, _)| at == folder)
            .map(|(_, _, watcher)| Arc::clone(watcher))
            .collect();
        for watcher in due {
            watcher(step);
        }
    }
}

/// A temporary's role, by the first word of its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// `new.<n>`: a write's content.
    New,
    /// `old.<n>`: the entry a write or a removal moved away from its path.
    Old,
    /// `back.<n>`: the content a rollback puts back.
    Back,
    /// `undone.<n>`: the restore's own entry a rollback moved away.
    Undone,
}

impl Role {
    /// The word its temporaries' names begin with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Old => "old",
            Self::Back => "back",
            Self::Undone => "undone",
        }
    }

    const fn of(word: &str) -> Option<Self> {
        match word.as_bytes() {
            b"new" => Some(Self::New),
            b"old" => Some(Self::Old),
            b"back" => Some(Self::Back),
            b"undone" => Some(Self::Undone),
            _ => None,
        }
    }
}

/// The name of path `n`'s temporary of `role`.
#[must_use]
pub fn temporary_name(role: Role, n: usize) -> String {
    format!("{}.{n}", role.word())
}

/// What a staging directory's entry says it is, by its name alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Named {
    Probe,
    Temporary(Role, usize),
    Unknown,
}

fn read_name(name: &str) -> Named {
    if name == PROBE_A || name == PROBE_B {
        return Named::Probe;
    }
    let Some((word, number)) = name.split_once('.') else {
        return Named::Unknown;
    };
    let canonical = !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
        && (number == "0" || !number.starts_with('0'));
    match (
        Role::of(word),
        canonical.then(|| number.parse::<usize>().ok()).flatten(),
    ) {
        (Some(role), Some(n)) => Named::Temporary(role, n),
        _ => Named::Unknown,
    }
}

/// The paths a restore of `plan` may write, in the order its temporaries
/// count them: every entry it writes, in path order. What the journal records
/// with it once (`restore_journal_paths`), and what [`RestoreFolder::paths`]
/// must be.
#[must_use]
pub fn restore_paths(plan: &RestorePlan) -> Vec<String> {
    let mut paths: Vec<String> = plan
        .entries
        .iter()
        .filter(|entry| entry.written())
        .map(|entry| entry.path.clone())
        .collect();
    paths.sort();
    paths
}

/// Whether the restore's own restore point, whose opening state is `own`,
/// keeps what the folder holds at every path `plan` writes, so its rollback
/// could put each back: an entry that stands as the plan's `now` there, nothing
/// where nothing stands, and its content kept, but at a path the person named
/// to be overwritten whose present content the plan said is not kept
/// (`NOT_REDOABLE` named), whose moved entry is kept for a rollback instead.
/// The first path that is not so, and why.
///
/// # Errors
///
/// The first path its rollback could not put back, and why.
pub fn own_point_keeps(plan: &RestorePlan, own: &ScanState) -> Result<(), (String, String)> {
    for entry in plan.entries.iter().filter(|entry| entry.written()) {
        let path = entry.path.clone();
        let kept = own.get(&entry.path);
        match (&entry.now, kept) {
            (None, None) => {}
            (Some(now), Some(kept)) if now.stands_as(kept) => {
                if entry.not_kept.is_none()
                    && let Some(why) = kept.not_kept
                {
                    return Err((
                        path,
                        format!("its own restore point did not keep it ({why:?})"),
                    ));
                }
            }
            (None, Some(_)) => {
                return Err((
                    path,
                    "something stands there that the plan did not see".into(),
                ));
            }
            (Some(_), _) => {
                return Err((
                    path,
                    "its own restore point does not hold what the plan saw there".into(),
                ));
            }
        }
    }
    Ok(())
}

/// What a restore's folder half is given.
#[derive(Debug, Clone, Copy)]
pub struct RestoreFolder<'a> {
    /// The journal, by identity: read again from the store at every call,
    /// since its staging directories and its status move.
    pub journal: &'a RestoreJournal,
    /// The plan the person was shown, which the journal is made at.
    pub plan: &'a RestorePlan,
    /// The paths it may write, as the journal recorded them, in order
    /// ([`restore_paths`]).
    pub paths: &'a [String],
    /// The opening state of its own restore point, once taken: what a
    /// rollback puts back, and the modes of the directories it writes into.
    pub own: Option<&'a ScanState>,
}

impl RestoreFolder<'_> {
    /// The entry the restore's own span left at each path it writes, or
    /// none where it removes one: what the writer judgment books to the
    /// restore at its own point's close (`restore_writers::change_writers`'s
    /// `restored`).
    #[must_use]
    pub fn written(&self) -> BTreeMap<String, Option<EntryState>> {
        self.plan
            .entries
            .iter()
            .filter(|entry| entry.written())
            .map(|entry| (entry.path.clone(), entry.becomes.clone()))
            .collect()
    }

    /// The entry a rollback puts back at each path: the own point's, or
    /// none, what the writer judgment books to the restore at the close of
    /// the restore point around a rollback.
    #[must_use]
    pub fn put_back(&self) -> BTreeMap<String, Option<EntryState>> {
        self.paths
            .iter()
            .map(|path| {
                (
                    path.clone(),
                    self.own.and_then(|own| own.get(path)).cloned(),
                )
            })
            .collect()
    }
}

/// Whether a restore's staging directories stand, probed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Staging {
    /// Each recorded, made and probed.
    Ready,
    /// A filesystem it writes on refuses to rename without replacing, or
    /// a staging directory could not be made: the restore rolls back, with
    /// nothing archived and nothing written.
    Refused {
        /// Why, naming the filesystem's place in the folder.
        reason: String,
    },
}

/// A temporary a restore cannot take for its own, or its own that is the only
/// copy of what stood at a foreign path: it keeps the journal unsettled, and
/// the folder held, until the person moves it and a start settles the
/// journal (`oath doctor`'s `restore_open`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldTemporary {
    /// The temporary, relative to the folder's root.
    pub temporary: String,
    /// The path it stood at, where its name says one.
    pub path: Option<String>,
    /// Why it waits.
    pub why: String,
}

/// Why a restore's writes stopped: the path that changed, or the write that
/// failed, and the restore rolls back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stopped {
    /// The path.
    pub path: String,
    /// Why, in the host's words.
    pub why: String,
    /// Whether the disk was full: the disk's reason, which the rollback
    /// names.
    pub full_disk: bool,
}

/// What a restore's writes came to ([`WorkspaceService::complete_restore`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Completion {
    /// Every path written as the plan gives it, every mode set, every
    /// directory changed synced.
    Written,
    /// A path changed, or a write failed: the restore rolls back.
    Stopped(Stopped),
    /// Nothing written, and nothing can be: its staging could not be made, or
    /// its own restore point cannot put back what it would write. It rolls
    /// back.
    Refused {
        /// Why.
        reason: String,
    },
    /// A temporary waits for the person, or a staging directory could not
    /// be made where paths are written already: neither completed nor rolled
    /// back, the journal unsettled.
    Unsettled {
        /// What waits.
        held: Vec<HeldTemporary>,
        /// Why.
        why: String,
    },
}

/// A path a rollback left as it found it, someone having changed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftPath {
    /// The path.
    pub path: String,
    /// Why it was left.
    pub why: String,
}

/// What a rollback came to ([`WorkspaceService::roll_back_restore`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rollback {
    /// Each path left, someone having changed it, in path order: what
    /// `workspace.restore.rolled_back` names first.
    pub left: Vec<LeftPath>,
    /// What waits for the person: the journal stays `ROLLING_BACK`.
    pub held: Vec<HeldTemporary>,
    /// Each path a write failed to put back, the disk full among the
    /// causes: the journal stays `ROLLING_BACK`, and a later start
    /// continues the rollback.
    pub failed: Vec<Stopped>,
}

impl Rollback {
    /// Whether it finished: nothing waits, and every write it made was made.
    #[must_use]
    pub fn settled(&self) -> bool {
        self.held.is_empty() && self.failed.is_empty()
    }
}

/// What a temporary was judged, by its own name and state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemporaryVerdict {
    /// The restore's own probe.
    Probe,
    /// A `new.<n>` or `back.<n>` at mode `0000`: a write the restore never
    /// finished.
    Unfinished,
    /// A `new.<n>` at the plan's entry, or a `back.<n>` at the own restore
    /// point's: the restore's content whole, not placed.
    Whole,
    /// An `old.<n>` at the entry its path was expected to hold: moved away
    /// and judged the restore's own.
    Moved,
    /// An `undone.<n>` at the entry the restore wrote, in a rollback.
    Undone,
    /// Anything else: someone's.
    Someones,
}

/// One temporary, judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgedTemporary {
    /// The temporary, relative to the folder's root.
    pub temporary: String,
    /// The path its name says, where it says one.
    pub path: Option<String>,
    /// What it is.
    pub verdict: TemporaryVerdict,
}

/// The restore's own interim state at a path: never foreign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interim {
    /// A directory given its owner's read, write and search, the plan's or
    /// its found one with only those bits different.
    Loosened,
    /// A directory the restore made at `0700`, the set-group-ID bit a
    /// parent holding it gives it among it.
    Made,
    /// Absent, its entry moved away to its kept `old.<n>`, not yet
    /// replaced.
    MovedAway,
    /// Absent, the restore's entry moved away to its kept `undone.<n>` by a
    /// rollback, not yet followed by its placing.
    UndoneAway,
    /// Absent where the plan changes its kind: its removal done, its new
    /// entry not yet made.
    KindRemoved,
}

/// What stands at one path, judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathState {
    /// At the entry the plan expected, by the fields its scan records.
    Unwritten,
    /// At the entry the plan gives it.
    Written,
    /// The restore's own interim state.
    Interim(Interim),
    /// At the own restore point's entry, put back by a rollback.
    PutBack,
    /// Anything else: someone's, and why.
    Foreign(String),
}

/// One path, judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgedPath {
    /// The path.
    pub path: String,
    /// What stands there.
    pub state: PathState,
}

/// What a restore's folder holds, judged: each temporary in every staging
/// directory the journal records, then each path it may write, then each
/// directory on their way it gave its owner's bits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreJudgment {
    /// Each temporary, in its staging directory's order and then by name.
    pub temporaries: Vec<JudgedTemporary>,
    /// Each path, in the journal's order.
    pub paths: Vec<JudgedPath>,
    /// Each directory on the way that is no path of the plan, whose mode
    /// is neither the own point's nor that with its owner's bits: someone's
    /// `chmod`, which the restore never sets back.
    pub ways: Vec<LeftPath>,
}

impl RestoreJudgment {
    /// The first path, or way, judged foreign, and why.
    #[must_use]
    pub fn first_foreign(&self) -> Option<(&str, &str)> {
        self.paths
            .iter()
            .find_map(|judged| match &judged.state {
                PathState::Foreign(why) => Some((judged.path.as_str(), why.as_str())),
                _ => None,
            })
            .or_else(|| {
                self.ways
                    .first()
                    .map(|way| (way.path.as_str(), way.why.as_str()))
            })
    }

    /// Whether anything the restore wrote, or began to, stands: a path
    /// written, or in an interim state.
    #[must_use]
    pub fn anything_written(&self) -> bool {
        self.paths.iter().any(|judged| {
            matches!(
                judged.state,
                PathState::Written | PathState::Interim(_) | PathState::PutBack
            )
        })
    }

    /// The temporaries that are someone's.
    pub fn someones(&self) -> impl Iterator<Item = &JudgedTemporary> {
        self.temporaries
            .iter()
            .filter(|judged| judged.verdict == TemporaryVerdict::Someones)
    }
}

/// What settling a restore asks of the host's restore points, which the
/// runtime keeps (`oath_runtime::restores::JournalSpans`, on its
/// `RestorePoints::take_under` and `close_under`): the restore's own point taken
/// where it was not, a second around a rollback that follows its close, and
/// either closed once the folder is settled. Each commits the journal's own
/// change in the point's own commit ([`JournalChange::OwnPoint`],
/// [`JournalChange::RollbackPoint`]), under the locks the settling holds.
pub trait RestoreSpans {
    /// Take the restore's own restore point, its identity set on the journal in
    /// the point's own commit: the opening state, or why none could be taken,
    /// which rolls the restore back.
    ///
    /// # Errors
    ///
    /// The host's error that stops the settling, the journal left unsettled.
    fn take_own(
        &mut self,
        journal: &RestoreJournal,
        locks: &FolderLocks,
    ) -> WorkspaceResult<Result<ScanState, String>>;

    /// Take a second restore point of the restore, around a rollback that
    /// follows its own point's close, its identity set on the journal in the
    /// point's own commit.
    ///
    /// # Errors
    ///
    /// As [`Self::take_own`].
    fn take_around_rollback(
        &mut self,
        journal: &RestoreJournal,
        locks: &FolderLocks,
    ) -> WorkspaceResult<()>;

    /// Close the restore point `point_id` by a scan, the writes `restored`
    /// names booked to the restore.
    ///
    /// # Errors
    ///
    /// As [`Self::take_own`].
    fn close(
        &mut self,
        journal: &RestoreJournal,
        point_id: RestorePointId,
        restored: &BTreeMap<String, Option<EntryState>>,
        locks: &FolderLocks,
    ) -> WorkspaceResult<()>;
}

/// How a settling ended ([`WorkspaceService::settle_restore`]): its folder
/// half's outcome, recorded on the journal, or why it waits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settled {
    /// Completed: every path written, `WRITTEN` recorded.
    Written,
    /// Rolled back: every path the restore wrote put back but those left,
    /// `PUT_BACK` recorded.
    PutBack {
        /// The paths left, someone having changed them.
        left: Vec<LeftPath>,
        /// Why it rolled back.
        reason: String,
    },
    /// Neither: the journal unsettled, the folder held, `oath doctor`
    /// naming what waits.
    Unsettled {
        /// What waits for the person.
        held: Vec<HeldTemporary>,
        /// Why.
        why: String,
    },
}

// ── The engine ──────────────────────────────────────────────────────────────

/// One path the restore may write.
#[derive(Debug, Clone, Copy)]
struct Planned<'a> {
    n: usize,
    path: &'a str,
    entry: &'a PlanEntry,
}

impl Planned<'_> {
    fn now(&self) -> Option<&EntryState> {
        self.entry.now.as_ref()
    }

    fn becomes(&self) -> Option<&EntryState> {
        self.entry.becomes.as_ref()
    }

    /// A path whose present content the own point did not keep, named to
    /// be overwritten: its moved entry is kept until the journal settles.
    fn moved_kept(&self) -> bool {
        self.entry.not_kept.is_some()
    }
}

/// One staging directory: the top it is made at, `""` the folder's root.
#[derive(Debug)]
struct Stage {
    top: String,
    path: String,
    held: Option<OwnedFd>,
}

/// What stands at a path, read through held handles.
#[derive(Debug)]
enum At {
    /// Nothing, or a directory on the way is missing.
    Absent,
    /// Something that is no directory stands on the way.
    Blocked,
    /// This, in its held directory.
    Here {
        dir: OwnedFd,
        stat: Stat,
        target: Option<Vec<u8>>,
    },
}

/// What a temporaries' pass found that a write or a rollback goes on with.
#[derive(Debug, Default)]
struct Kept {
    /// Paths whose `old.<n>` is the restore's own, kept.
    moved: BTreeSet<usize>,
    /// Paths whose `undone.<n>` is the restore's own, kept.
    undone: BTreeSet<usize>,
    /// Temporaries someone's whose path holds something, or that name none.
    held: Vec<HeldTemporary>,
}

/// Why one write stopped.
enum Stop {
    /// A path changed.
    At(Stopped),
    /// A write failed: the disk full among the causes.
    Failed(Stopped),
    /// Something waits for the person.
    Held(HeldTemporary),
    /// A staging directory could not be made or probed, and why.
    Staging(String),
}

struct Engine<'a> {
    service: &'a WorkspaceService,
    store: &'a RestoreStore,
    tree: Tree,
    journal: RestoreJournal,
    planned: Vec<Planned<'a>>,
    by_path: BTreeMap<&'a str, usize>,
    own: Option<&'a ScanState>,
    stages: Vec<Stage>,
    /// The tops its mounts need staging directories at, read once.
    tops: Vec<String>,
    /// Directories changed, by path, synced before the restore completes.
    touched: BTreeSet<String>,
}

fn kind_of(stat: &Stat) -> FileType {
    FileType::from_raw_mode(stat.st_mode)
}

fn mode_of(stat: &Stat) -> u32 {
    stat.st_mode & 0o7777
}

fn is_directory(entry: Option<&EntryState>) -> bool {
    entry.is_some_and(|entry| entry.kind == EntryKind::Directory)
}

/// The directory `path` lies in, `""` for the folder's root.
fn parent_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn depth(path: &str) -> usize {
    path.matches('/').count()
}

/// `name` within `dir`, `""` the folder's root.
fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
    } else {
        format!("{dir}/{name}")
    }
}

/// Whether `stat` and `target` are the entry a scan recorded as `expected`,
/// by the fields it records for that kind and no others: a file by type,
/// device, inode, size, bits and modification time; a link by type and target;
/// a directory by type and mode. Never the change time.
fn found_as(stat: &Stat, target: Option<&[u8]>, expected: &EntryState) -> bool {
    match expected.kind {
        EntryKind::File => {
            let Some(identity) = expected.identity else {
                return false;
            };
            let seen = file_identity(stat);
            kind_of(stat) == FileType::RegularFile
                && Some(mode_of(stat)) == expected.mode
                && seen.device == identity.device
                && seen.inode == identity.inode
                && seen.size == identity.size
                && seen.modified_nanos == identity.modified_nanos
        }
        EntryKind::Link => {
            kind_of(stat) == FileType::Symlink
                && target.is_some()
                && target == expected.link_target.as_deref().map(str::as_bytes)
        }
        EntryKind::Directory => {
            kind_of(stat) == FileType::Directory && Some(mode_of(stat)) == expected.mode
        }
        // Never written, so never judged.
        EntryKind::Other | EntryKind::Secret => false,
    }
}

/// Whether a directory at `mode` is the restore's own interim state at a
/// path whose plan expected `now` and gives `becomes`: one it gave its owner's
/// read, write and search, at the plan's mode or its found one with only those
/// bits different; one it made at `0700`; or, in a rollback whose own point
/// found a directory there (`own`), one the rollback made at `0700` to put it
/// back. A made one is read with the set-group-ID bit a parent holding it gives
/// it ([`as_made`]).
fn interim_directory(
    now: Option<&EntryState>,
    becomes: Option<&EntryState>,
    own: Option<&EntryState>,
    mode: u32,
) -> Option<Interim> {
    let loosened = |found: u32| found | OWNER == mode;
    if (is_directory(now) && now.and_then(|n| n.mode).is_some_and(loosened))
        || (is_directory(becomes) && becomes.and_then(given).is_some_and(loosened))
    {
        return Some(Interim::Loosened);
    }
    if as_made(mode) == OWNER
        && ((is_directory(becomes) && !is_directory(now))
            || (is_directory(own) && !is_directory(becomes)))
    {
        return Some(Interim::Made);
    }
    None
}

/// The mode a restore gives an entry it writes from `entry`.
fn given(entry: &EntryState) -> Option<u32> {
    entry.mode.map(|mode| mode & GIVEN)
}

/// The digest of the regular file `name` in `dir`, read from a handle opened
/// without following a link and without blocking, at most its size when
/// opened; `None` where it is no regular file, cannot be read, or is past
/// what any restore point keeps.
fn content_of(dir: &OwnedFd, name: &str) -> Option<oath_core::artifact::ContentDigest> {
    let file = rustix::fs::openat(dir, name, handles::READ, Mode::empty()).ok()?;
    let stat = rustix::fs::fstat(&file).ok()?;
    let size = u64::try_from(stat.st_size).ok()?;
    if kind_of(&stat) != FileType::RegularFile || size > MAX_JUDGED_BYTES {
        return None;
    }
    handles::hash_open(std::fs::File::from(file), size).ok()
}

/// Whether `stat`, `target` and the content of `name` in `dir` are the
/// entry a restore writes from `entry`: a file by type, bits and content
/// digest, never by inode or time, which a placing changes; a link by its
/// target; a directory by type and the bits a restore gives.
fn given_as(
    dir: &OwnedFd,
    name: &str,
    stat: &Stat,
    target: Option<&[u8]>,
    entry: &EntryState,
) -> bool {
    match entry.kind {
        EntryKind::File => {
            kind_of(stat) == FileType::RegularFile
                && Some(mode_of(stat)) == given(entry)
                && u64::try_from(stat.st_size).ok() == entry.size
                && entry.digest.is_some()
                && content_of(dir, name).as_ref() == entry.digest.as_ref()
        }
        EntryKind::Link => {
            kind_of(stat) == FileType::Symlink
                && target.is_some()
                && target == entry.link_target.as_deref().map(str::as_bytes)
        }
        EntryKind::Directory => {
            kind_of(stat) == FileType::Directory && Some(mode_of(stat)) == given(entry)
        }
        EntryKind::Other | EntryKind::Secret => false,
    }
}

/// What `name` in `dir` is, without following it, and a link's target.
fn look(dir: &OwnedFd, name: &str) -> std::io::Result<Option<(Stat, Option<Vec<u8>>)>> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => {
            let target = if kind_of(&stat) == FileType::Symlink {
                match rustix::fs::readlinkat(dir, name, Vec::new()) {
                    Ok(target) => Some(target.into_bytes()),
                    Err(Errno::NOENT | Errno::INVAL) => return Ok(None),
                    Err(errno) => return Err(errno.into()),
                }
            } else {
                None
            };
            Ok(Some((stat, target)))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(errno) => Err(errno.into()),
    }
}

fn full_disk(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
    )
}

impl Stop {
    fn changed(path: &str, why: impl Into<String>) -> Self {
        Self::At(Stopped {
            path: path.to_owned(),
            why: why.into(),
            full_disk: false,
        })
    }

    fn failed(path: &str, what: &str, error: &std::io::Error) -> Self {
        Self::Failed(Stopped {
            path: path.to_owned(),
            why: format!("{what}: {error}"),
            full_disk: full_disk(error),
        })
    }
}

impl<'a> Engine<'a> {
    fn new(
        service: &'a WorkspaceService,
        locks: &FolderLocks,
        folder: RestoreFolder<'a>,
    ) -> WorkspaceResult<Self> {
        let store = service
            .restore
            .as_deref()
            .ok_or_else(|| refused("this host keeps no restore store"))?;
        let id = folder.journal.id;
        let journal = rows::journal(&service.db.reader()?, id)?.ok_or_else(|| {
            super::super::WorkspaceError::NotFound {
                what: "restore journal",
                id: id.to_string(),
            }
        })?;
        if !locks.folders().contains(&journal.workspace_id) {
            return Err(refused("a restore holds its own folder's locks"));
        }
        let workspace = service.live(journal.workspace_id)?;
        let root = match (&workspace.parent_workspace_id, &workspace.host_path) {
            (None, Some(path)) => PathBuf::from(path),
            _ => return Err(refused("a restore writes a folder's root alone")),
        };
        // The plan is the one the journal is made at, and the paths the
        // journal records are the paths it writes, each once, in order.
        if folder.plan.workspace_id != journal.workspace_id
            || super::plan::plan_digest(folder.plan) != journal.plan_digest
        {
            return Err(refused("a restore is made at its journal's plan alone"));
        }
        let paths = restore_paths(folder.plan);
        if paths.as_slice() != folder.paths {
            return Err(refused(
                "a restore writes the paths its journal records, in order",
            ));
        }
        let staging = staging_name(journal.id);
        let mut planned = Vec::with_capacity(paths.len());
        let mut by_path = BTreeMap::new();
        for entry in folder.plan.entries.iter().filter(|entry| entry.written()) {
            check(&entry.path, entry, &staging)?;
            by_path.insert(entry.path.as_str(), planned.len());
            planned.push(Planned {
                n: planned.len(),
                path: entry.path.as_str(),
                entry,
            });
        }
        let stages = journal
            .staging
            .iter()
            .map(|path| Stage {
                top: parent_of(path).to_owned(),
                path: path.clone(),
                held: None,
            })
            .collect();
        let tops = needed_tops(&root, &planned);
        Ok(Self {
            service,
            store,
            tree: Tree::open(&root)?,
            journal,
            planned,
            by_path,
            own: folder.own,
            stages,
            tops,
            touched: BTreeSet::new(),
        })
    }

    fn own_entry(&self, path: &str) -> Option<&'a EntryState> {
        self.own.and_then(|own| own.get(path))
    }

    /// Tell a test's watcher of `step` ([`observed`]).
    #[cfg_attr(not(feature = "fault-injection"), allow(clippy::unused_self))]
    fn step(&self, step: Step) {
        #[cfg(feature = "fault-injection")]
        observed::step(self.tree.path(), &step);
        let _ = step;
    }

    /// The directory `path` changed: synced before the restore completes.
    fn touch(&mut self, path: String) {
        self.step(Step::Changed(path.clone()));
        self.touched.insert(path);
    }

    /// The staging directory a temporary of `path` lives in: the one at the
    /// deepest top whose mount holds the path's directory, among those
    /// recorded and those its mounts need, made known here.
    fn stage_for(&mut self, path: &str) -> usize {
        for top in self.tops.clone() {
            if !self.stages.iter().any(|stage| stage.top == top) {
                let name = staging_name(self.journal.id);
                self.stages.push(Stage {
                    path: join(&top, &name),
                    top,
                    held: None,
                });
            }
        }
        let directory = parent_of(path);
        let mut best: Option<usize> = None;
        for (index, stage) in self.stages.iter().enumerate() {
            let holds = stage.top.is_empty()
                || directory == stage.top
                || directory.starts_with(&format!("{}/", stage.top));
            if holds && best.is_none_or(|b| self.stages[b].top.len() < stage.top.len()) {
                best = Some(index);
            }
        }
        best.expect("the folder's root always has its staging directory")
    }

    /// The staging directory `index`, held: recorded on the journal first
    /// where it is not, then made and probed where it does not stand, or found
    /// standing. `Err` with why where it cannot be.
    fn ensure_stage(&mut self, index: usize, fresh: bool) -> WorkspaceResult<Result<(), String>> {
        if self.stages[index].held.is_some() {
            return Ok(Ok(()));
        }
        let path = self.stages[index].path.clone();
        match self.tree.held_directory(&path)? {
            // Found standing, as a host killed after making it left it:
            // probed again before a temporary is made in it ("as the act's step
            // 4 does").
            Way::Held(held) if !fresh => {
                if let Err(why) = probe(&self.tree, &held, &path)? {
                    return Ok(Err(why));
                }
                self.stages[index].held = Some(held);
                return Ok(Ok(()));
            }
            Way::Blocked => {
                return Ok(Err(format!(
                    "something that is no directory stands at {path}, the restore's staging \
                     directory"
                )));
            }
            // Standing at the act: someone's, which the making below
            // refuses.
            Way::Held(_) | Way::Missing => {}
        }
        if !self.journal.staging.contains(&path) {
            self.journal = rows::change_journal_alone(
                &self.service.writer,
                self.journal.id,
                &JournalChange::Staging(vec![path.clone()]),
            )?;
            self.step(Step::Recorded(path.clone()));
        }
        let top = self.stages[index].top.clone();
        let Way::Held(top_held) = self.tree.held_directory(&top)? else {
            return Ok(Err(format!(
                "{top} is no directory to stage the restore in"
            )));
        };
        let name = staging_name(self.journal.id);
        match handles::make_directory(&top_held, &name, OWNER) {
            Ok(()) => {}
            Err(Errno::EXIST) => {
                return Ok(Err(format!(
                    "{path} was made by someone else, so the restore's staging directory cannot \
                     be"
                )));
            }
            Err(errno) => {
                return Ok(Err(format!(
                    "the restore's staging directory {path} could not be made: {}",
                    std::io::Error::from(errno)
                )));
            }
        }
        self.step(Step::Made(path.clone()));
        self.step(Step::Changed(top.clone()));
        self.sync_dir(&top, &top_held)?;
        let held = match rustix::fs::openat(&top_held, name.as_str(), handles::HELD, Mode::empty())
        {
            Ok(held) => held,
            Err(errno) => {
                return Ok(Err(format!(
                    "the restore's staging directory {path} could not be opened: {}",
                    std::io::Error::from(errno)
                )));
            }
        };
        if let Err(why) = probe(&self.tree, &held, &path)? {
            return Ok(Err(why));
        }
        self.stages[index].held = Some(held);
        Ok(Ok(()))
    }

    /// The staging directory held, its handle.
    fn stage_held(&self, index: usize) -> &OwnedFd {
        self.stages[index]
            .held
            .as_ref()
            .expect("a staging directory is held before a temporary is made in it")
    }

    // ── Temporaries ─────────────────────────────────────────────────────

    /// Judge every temporary in every staging directory the journal records,
    /// each by its own name and state, and, where `act`, do what its verdict
    /// says: the probe, an unfinished write and the restore's whole content
    /// removed; its own moved entries kept; someone's renamed back where its
    /// path is absent, and otherwise held.
    fn temporaries(
        &mut self,
        act: bool,
        judged: &mut Vec<JudgedTemporary>,
    ) -> WorkspaceResult<Kept> {
        let mut kept = Kept::default();
        let recorded: Vec<usize> = (0..self.stages.len())
            .filter(|index| self.journal.staging.contains(&self.stages[*index].path))
            .collect();
        for index in recorded {
            let path = self.stages[index].path.clone();
            let held = match self.tree.held_directory(&path)? {
                Way::Held(held) => held,
                Way::Missing | Way::Blocked => continue,
            };
            let readable = match handles::readable(&held) {
                Ok(readable) => readable,
                Err(errno) => {
                    kept.held.push(HeldTemporary {
                        temporary: path.clone(),
                        path: None,
                        why: format!(
                            "the staging directory cannot be read: {}",
                            std::io::Error::from(errno)
                        ),
                    });
                    continue;
                }
            };
            let mut names = Vec::new();
            for entry in rustix::fs::Dir::read_from(&readable).map_err(std::io::Error::from)? {
                let entry = entry.map_err(std::io::Error::from)?;
                let name = entry.file_name().to_bytes();
                if name == b"." || name == b".." {
                    continue;
                }
                names.push(String::from_utf8_lossy(name).into_owned());
            }
            names.sort();
            for name in names {
                let temporary = join(&path, &name);
                let (verdict, n) = self.judge_temporary(index, &held, &name)?;
                let at = n.map(|n| self.planned[n].path.to_owned());
                if act {
                    match verdict {
                        TemporaryVerdict::Probe
                        | TemporaryVerdict::Unfinished
                        | TemporaryVerdict::Whole => {
                            match rustix::fs::unlinkat(&held, name.as_str(), AtFlags::empty()) {
                                Ok(()) | Err(Errno::NOENT) => {}
                                Err(errno) => return Err(std::io::Error::from(errno).into()),
                            }
                            self.touch(path.clone());
                        }
                        TemporaryVerdict::Moved => {
                            kept.moved.insert(n.expect("a moved entry names its path"));
                        }
                        TemporaryVerdict::Undone => {
                            kept.undone
                                .insert(n.expect("an undone entry names its path"));
                        }
                        TemporaryVerdict::Someones => {
                            if let Some(held_one) =
                                self.someones_back(&held, &name, &temporary, n)?
                            {
                                kept.held.push(held_one);
                            } else {
                                self.touch(path.clone());
                            }
                        }
                    }
                }
                judged.push(JudgedTemporary {
                    temporary,
                    path: at,
                    verdict,
                });
            }
            // Not kept held: a staging directory a temporary is made in is
            // probed first (`ensure_stage`).
        }
        Ok(kept)
    }

    /// What the temporary `name` in staging directory `index` is, and the path
    /// its name says, where it says one of this directory's.
    fn judge_temporary(
        &self,
        index: usize,
        held: &OwnedFd,
        name: &str,
    ) -> WorkspaceResult<(TemporaryVerdict, Option<usize>)> {
        let Some((stat, target)) = look(held, name)? else {
            return Ok((TemporaryVerdict::Someones, None));
        };
        let (role, n) = match read_name(name) {
            Named::Probe if kind_of(&stat) == FileType::RegularFile => {
                return Ok((TemporaryVerdict::Probe, None));
            }
            Named::Temporary(role, n) if n < self.planned.len() => (role, n),
            Named::Probe | Named::Temporary(..) | Named::Unknown => {
                return Ok((TemporaryVerdict::Someones, None));
            }
        };
        let planned = self.planned[n];
        // A temporary of a path lives in that path's staging directory alone.
        if self.stage_index_for(planned.path) != Some(index) {
            return Ok((TemporaryVerdict::Someones, Some(n)));
        }
        let unfinished = kind_of(&stat) == FileType::RegularFile && mode_of(&stat) == 0;
        let verdict = match role {
            Role::New | Role::Back if unfinished => TemporaryVerdict::Unfinished,
            Role::New => match planned.becomes() {
                Some(becomes) if given_as(held, name, &stat, target.as_deref(), becomes) => {
                    TemporaryVerdict::Whole
                }
                _ => TemporaryVerdict::Someones,
            },
            Role::Back => match self.own_entry(planned.path) {
                Some(own) if given_as(held, name, &stat, target.as_deref(), own) => {
                    TemporaryVerdict::Whole
                }
                _ => TemporaryVerdict::Someones,
            },
            Role::Old => match planned.now() {
                Some(now) if found_as(&stat, target.as_deref(), now) => TemporaryVerdict::Moved,
                _ => TemporaryVerdict::Someones,
            },
            // Only a rollback moves the restore's own entry away, and a
            // rollback is recorded before its first write.
            Role::Undone if self.journal.status == RestoreJournalStatus::RollingBack => {
                match planned.becomes() {
                    Some(becomes) if given_as(held, name, &stat, target.as_deref(), becomes) => {
                        TemporaryVerdict::Undone
                    }
                    _ => TemporaryVerdict::Someones,
                }
            }
            Role::Undone => TemporaryVerdict::Someones,
        };
        Ok((verdict, Some(n)))
    }

    /// The staging directory recorded for `path`'s temporaries, as
    /// [`Self::stage_for`] chooses among those known, without making one
    /// known.
    fn stage_index_for(&self, path: &str) -> Option<usize> {
        let directory = parent_of(path);
        let mut best: Option<usize> = None;
        for (index, stage) in self.stages.iter().enumerate() {
            let holds = stage.top.is_empty()
                || directory == stage.top
                || directory.starts_with(&format!("{}/", stage.top));
            if holds && best.is_none_or(|b| self.stages[b].top.len() < stage.top.len()) {
                best = Some(index);
            }
        }
        best
    }

    /// Someone's temporary `name`: renamed back to its path with
    /// `RENAME_NOREPLACE` where the path is absent, the path then foreign;
    /// otherwise held for the person.
    fn someones_back(
        &mut self,
        held: &OwnedFd,
        name: &str,
        temporary: &str,
        n: Option<usize>,
    ) -> WorkspaceResult<Option<HeldTemporary>> {
        let Some(n) = n else {
            return Ok(Some(HeldTemporary {
                temporary: temporary.to_owned(),
                path: None,
                why: "someone's entry in the restore's staging directory, which names no path \
                      of the restore"
                    .into(),
            }));
        };
        let path = self.planned[n].path;
        let wait = |why: &str| HeldTemporary {
            temporary: temporary.to_owned(),
            path: Some(path.to_owned()),
            why: why.to_owned(),
        };
        let (way, leaf) = self.tree.held_way(path)?;
        let Way::Held(dir) = way else {
            return Ok(Some(wait(
                "someone's entry, moved away from a path whose directory is gone",
            )));
        };
        match handles::rename_noreplace(held, name, &dir, leaf) {
            Ok(()) => {
                self.touch(parent_of(path).to_owned());
                Ok(None)
            }
            Err(Errno::EXIST | Errno::NOTEMPTY) => Ok(Some(wait(
                "someone's entry, and its path holds something now: the person moves one",
            ))),
            Err(errno) => Ok(Some(wait(&format!(
                "someone's entry, which could not be put back: {}",
                std::io::Error::from(errno)
            )))),
        }
    }

    // ── Paths ───────────────────────────────────────────────────────────

    fn at(&self, path: &str) -> WorkspaceResult<At> {
        let (way, leaf) = self.tree.held_way(path)?;
        Ok(match way {
            Way::Missing => At::Absent,
            Way::Blocked => At::Blocked,
            Way::Held(dir) => match look(&dir, leaf)? {
                None => At::Absent,
                Some((stat, target)) => At::Here { dir, stat, target },
            },
        })
    }

    /// Each path judged, in the journal's order, given what the temporaries'
    /// pass kept.
    fn judge_paths(&self, kept: &Kept) -> WorkspaceResult<Vec<PathState>> {
        let rolling = self.journal.status == RestoreJournalStatus::RollingBack;
        let mut states = Vec::with_capacity(self.planned.len());
        for planned in &self.planned {
            let (now, becomes) = (planned.now(), planned.becomes());
            let at = match self.at(planned.path)? {
                // Something that is no directory on its way the plan turns
                // into one, or made one of: the path stands nowhere yet,
                // nothing being under a file.
                At::Blocked if self.kind_changed_above(planned.path) => At::Absent,
                at => at,
            };
            let state = match at {
                At::Blocked => PathState::Foreign(
                    "something that is no directory stands on its way".to_owned(),
                ),
                At::Absent => {
                    if becomes.is_none() {
                        PathState::Written
                    } else if now.is_none() {
                        PathState::Unwritten
                    } else if kept.moved.contains(&planned.n) {
                        PathState::Interim(Interim::MovedAway)
                    } else if kept.undone.contains(&planned.n) {
                        PathState::Interim(Interim::UndoneAway)
                    } else if is_directory(now) != is_directory(becomes) {
                        PathState::Interim(Interim::KindRemoved)
                    } else {
                        PathState::Foreign("gone since the plan".to_owned())
                    }
                }
                At::Here { dir, stat, target } => {
                    let leaf = planned.path.rsplit('/').next().unwrap_or(planned.path);
                    let target = target.as_deref();
                    let mode = mode_of(&stat);
                    let directory = kind_of(&stat) == FileType::Directory;
                    if becomes.is_some_and(|b| given_as(&dir, leaf, &stat, target, b)) {
                        PathState::Written
                    } else if now.is_some_and(|n| found_as(&stat, target, n)) {
                        PathState::Unwritten
                    } else if rolling
                        && self
                            .own_entry(planned.path)
                            .is_some_and(|own| given_as(&dir, leaf, &stat, target, own))
                    {
                        PathState::PutBack
                    } else if let Some(interim) = directory
                        .then(|| {
                            interim_directory(
                                now,
                                becomes,
                                rolling.then(|| self.own_entry(planned.path)).flatten(),
                                mode,
                            )
                        })
                        .flatten()
                    {
                        PathState::Interim(interim)
                    } else {
                        PathState::Foreign("changed since the plan".to_owned())
                    }
                }
            };
            states.push(state);
        }
        // A directory the plan removes or changes in kind holds only paths
        // the plan removes, each in a state these rules accept: judged
        // deepest first, so what a directory holds is judged before it.
        let mut order: Vec<usize> = (0..self.planned.len()).collect();
        order.sort_by(|a, b| {
            depth(self.planned[*b].path)
                .cmp(&depth(self.planned[*a].path))
                .then_with(|| self.planned[*b].path.cmp(self.planned[*a].path))
        });
        for index in order {
            let planned = self.planned[index];
            if !is_directory(planned.now()) || is_directory(planned.becomes()) {
                continue;
            }
            if !matches!(
                states[index],
                PathState::Unwritten | PathState::Interim(Interim::Loosened)
            ) {
                continue;
            }
            if let Some(why) = self.holds_other(planned.path, &states)? {
                states[index] = PathState::Foreign(why);
            }
        }
        Ok(states)
    }

    /// Whether a directory above `path` is one the plan changes in kind, a
    /// file or a link where a directory is to be, or the other way, so what
    /// stands on the path's way may be no directory by the plan's own doing.
    fn kind_changed_above(&self, path: &str) -> bool {
        let mut at = parent_of(path);
        while !at.is_empty() {
            if let Some(index) = self.by_path.get(at) {
                let planned = self.planned[*index];
                if planned.now().is_some()
                    && planned.becomes().is_some()
                    && is_directory(planned.now()) != is_directory(planned.becomes())
                {
                    return true;
                }
            }
            at = parent_of(at);
        }
        false
    }

    /// What the directory `path` holds that the plan does not remove, or
    /// that is in no state the rules accept: why it is foreign, or `None`.
    fn holds_other(&self, path: &str, states: &[PathState]) -> WorkspaceResult<Option<String>> {
        let Way::Held(held) = self.tree.held_directory(path)? else {
            return Ok(Some("no longer a directory".to_owned()));
        };
        let readable = match handles::readable(&held) {
            Ok(readable) => readable,
            Err(errno) => {
                return Ok(Some(format!(
                    "cannot be listed: {}",
                    std::io::Error::from(errno)
                )));
            }
        };
        for entry in rustix::fs::Dir::read_from(&readable).map_err(std::io::Error::from)? {
            let entry = entry.map_err(std::io::Error::from)?;
            let name = entry.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            let child = join(path, &String::from_utf8_lossy(name));
            let accepted = self.by_path.get(child.as_str()).is_some_and(|index| {
                self.planned[*index].becomes().is_none()
                    && !matches!(states[*index], PathState::Foreign(_))
            });
            if !accepted {
                return Ok(Some(format!(
                    "holds {child}, which the restore does not remove"
                )));
            }
        }
        Ok(None)
    }

    /// Each directory on the way of a path the restore writes that is no
    /// path of its plan, at a mode neither its own point's nor that with
    /// its owner's bits: someone's `chmod`.
    fn judge_ways(&self) -> WorkspaceResult<Vec<LeftPath>> {
        let Some(own) = self.own else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for directory in self.ways() {
            let Some(found) = own
                .get(&directory)
                .filter(|e| e.kind == EntryKind::Directory)
            else {
                continue;
            };
            let Some(mode) = found.mode else { continue };
            let now = match self.tree.held_directory(&directory)? {
                Way::Held(held) => {
                    mode_of(&rustix::fs::fstat(&held).map_err(std::io::Error::from)?)
                }
                Way::Missing | Way::Blocked => {
                    out.push(LeftPath {
                        path: directory.clone(),
                        why: "a directory on the restore's way is gone or no directory".into(),
                    });
                    continue;
                }
            };
            if now != mode && now != mode | OWNER {
                out.push(LeftPath {
                    path: directory.clone(),
                    why: "a directory on the restore's way whose mode someone changed".into(),
                });
            }
        }
        Ok(out)
    }

    /// The directories on the way of the paths the restore writes that are
    /// no path of its plan, the folder's root aside.
    fn ways(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for planned in &self.planned {
            let mut at = parent_of(planned.path);
            while !at.is_empty() {
                if !self.by_path.contains_key(at) {
                    out.insert(at.to_owned());
                }
                at = parent_of(at);
            }
        }
        out
    }

    fn judgment(&mut self, act: bool) -> WorkspaceResult<(RestoreJudgment, Kept, Vec<PathState>)> {
        let mut temporaries = Vec::new();
        let kept = self.temporaries(act, &mut temporaries)?;
        let states = self.judge_paths(&kept)?;
        let ways = self.judge_ways()?;
        let judgment = RestoreJudgment {
            temporaries,
            paths: self
                .planned
                .iter()
                .zip(&states)
                .map(|(planned, state)| JudgedPath {
                    path: planned.path.to_owned(),
                    state: state.clone(),
                })
                .collect(),
            ways,
        };
        Ok((judgment, kept, states))
    }

    // ── Writes ──────────────────────────────────────────────────────────

    /// Give the directory `path` its owner's read, write and search where
    /// its mode refuses any of them: its mode the judgment just found its found
    /// one, or the restore's own interim state.
    fn loosen(&mut self, path: &str) -> Result<(), Stop> {
        let held = match self.tree.held_directory(path) {
            Ok(Way::Held(held)) => held,
            Ok(Way::Missing | Way::Blocked) => {
                return Err(Stop::changed(path, "a directory it writes into is gone"));
            }
            Err(error) => {
                return Err(Stop::failed(
                    path,
                    "its directory could not be held",
                    &error,
                ));
            }
        };
        let mode = match rustix::fs::fstat(&held) {
            Ok(stat) => mode_of(&stat),
            Err(errno) => {
                return Err(Stop::failed(path, "its directory", &errno.into()));
            }
        };
        if mode & OWNER == OWNER {
            return Ok(());
        }
        if let Err(error) = super::super::walk::chmod_held(&held, mode | OWNER) {
            return Err(Stop::failed(
                path,
                "its directory could not be opened to write",
                &error,
            ));
        }
        Ok(())
    }

    /// Write `entry`'s content whole as `role`'s temporary of path `n` in
    /// staging directory `stage`: a file made at `0000`, written, synced and
    /// only then given its bits; a link made with its target.
    fn write_temporary(
        &mut self,
        stage: usize,
        role: Role,
        n: usize,
        entry: &EntryState,
    ) -> Result<String, Stop> {
        let path = self.planned[n].path;
        let name = temporary_name(role, n);
        let held = self.stage_held(stage);
        match entry.kind {
            EntryKind::Link => {
                let target = entry.link_target.as_deref().unwrap_or_default();
                match handles::make_link(held, &name, target) {
                    Ok(()) => Ok(name),
                    Err(Errno::EXIST) => Err(Stop::changed(
                        path,
                        "its temporary's name is taken in the staging directory",
                    )),
                    Err(errno) => Err(Stop::failed(path, "its new link", &errno.into())),
                }
            }
            EntryKind::File => {
                let digest = entry
                    .digest
                    .as_ref()
                    .ok_or_else(|| Stop::changed(path, "its content was not kept"))?;
                let content = self.store.read(digest).map_err(|error| {
                    Stop::changed(path, format!("its kept content cannot be read: {error}"))
                })?;
                let file = match rustix::fs::openat(
                    held,
                    name.as_str(),
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(file) => file,
                    Err(Errno::EXIST) => {
                        return Err(Stop::changed(
                            path,
                            "its temporary's name is taken in the staging directory",
                        ));
                    }
                    Err(errno) => return Err(Stop::failed(path, "its new file", &errno.into())),
                };
                let mut file = std::fs::File::from(file);
                let half = content.len() / 2;
                let written = (|| -> std::io::Result<()> {
                    file.write_all(&content[..half])?;
                    // Partly written at `0000`, not synced: `#n` after the
                    // nth (kill points 5, 11b and 16).
                    oath_core::failpoint!(
                        "restore.temporary_written",
                        at = self.tree.subject("restore", Path::new(path)),
                        |injected: oath_core::failpoint::Injected| injected
                            .io_error("restore.temporary_written")
                    );
                    file.write_all(&content[half..])?;
                    file.sync_all()?;
                    self.step(Step::ContentSynced(path.to_owned()));
                    rustix::fs::fchmod(&file, Mode::from_raw_mode(given(entry).unwrap_or(0)))?;
                    Ok(())
                })();
                if let Err(error) = written {
                    let _ = rustix::fs::unlinkat(held, name.as_str(), AtFlags::empty());
                    return Err(Stop::failed(
                        path,
                        "its new content could not be written",
                        &error,
                    ));
                }
                Ok(name)
            }
            EntryKind::Directory | EntryKind::Other | EntryKind::Secret => Err(Stop::changed(
                path,
                "only a file or a link is written through a temporary",
            )),
        }
    }

    /// Move what stands at path `n` away to `old.<n>` in its staging
    /// directory with `RENAME_NOREPLACE`, and judge it there by the fields
    /// its scan records for the entry the plan expected: the expected entry
    /// kept, anything else renamed back and the path changed, a refused rename
    /// back held for the person.
    fn move_away(&mut self, n: usize, stage: usize) -> Result<(), Stop> {
        let planned = self.planned[n];
        let path = planned.path;
        let expected = planned
            .now()
            .ok_or_else(|| Stop::changed(path, "nothing was expected there"))?;
        let (dir, leaf) = self.held_parent(path)?;
        let old = temporary_name(Role::Old, n);
        let held = self.stage_held(stage);
        match handles::rename_noreplace(&dir, leaf, held, &old) {
            Ok(()) => {}
            Err(Errno::NOENT) => return Err(Stop::changed(path, "gone since the plan")),
            Err(Errno::XDEV) => {
                return Err(Stop::changed(
                    path,
                    "on another filesystem than its staging directory's, a mount the kernel's \
                     table did not show",
                ));
            }
            Err(Errno::EXIST | Errno::NOTEMPTY) => {
                return Err(Stop::changed(
                    path,
                    "its temporary's name is taken in the staging directory",
                ));
            }
            Err(errno) => {
                return Err(Stop::failed(
                    path,
                    "it could not be moved away",
                    &errno.into(),
                ));
            }
        }
        self.touch(parent_of(path).to_owned());
        self.touch(self.stages[stage].path.clone());
        // Moved away, its new entry not placed: kill points 7 and 10, and,
        // with a `call` that makes the moved entry someone's first, 8. Reached
        // before the judgment, which changes nothing on disk, so a `call` here
        // also stands for someone making the path again before a rename back
        // (row 22).
        oath_core::failpoint!(
            "restore.moved_away",
            at = self.tree.subject("restore", Path::new(path))
        );
        let held = self.stage_held(stage);
        let judged = match look(held, &old) {
            Ok(Some((stat, target))) => found_as(&stat, target.as_deref(), expected),
            Ok(None) => false,
            Err(error) => return Err(Stop::failed(path, "its moved entry", &error)),
        };
        if judged {
            return Ok(());
        }
        // Someone's: renamed back, and the path changed.
        match handles::rename_noreplace(held, &old, &dir, leaf) {
            Ok(()) => Err(Stop::changed(
                path,
                "what stood there was not what the plan expected, and was put back",
            )),
            Err(_) => Err(Stop::Held(HeldTemporary {
                temporary: join(&self.stages[stage].path, &old),
                path: Some(path.to_owned()),
                why: "what stood there was not what the plan expected, and someone made the path \
                      again before it could be put back: the person moves one"
                    .into(),
            })),
        }
    }

    /// The held directory holding `path`, and its last name: a link or a
    /// file on the way, or a directory missing, makes the path changed.
    fn held_parent<'p>(&self, path: &'p str) -> Result<(OwnedFd, &'p str), Stop> {
        match self.tree.held_way(path) {
            Ok((Way::Held(dir), leaf)) => Ok((dir, leaf)),
            Ok((Way::Missing, _)) => Err(Stop::changed(path, "a directory on its way is gone")),
            Ok((Way::Blocked, _)) => Err(Stop::changed(
                path,
                "something that is no directory stands on its way",
            )),
            Err(error) => Err(Stop::failed(path, "its way could not be held", &error)),
        }
    }

    /// Place `name`, a temporary in staging directory `stage`, onto `path`
    /// with `RENAME_NOREPLACE`: refused where something has appeared there.
    fn place(&mut self, path: &str, stage: usize, name: &str) -> Result<(), Stop> {
        let (dir, leaf) = self.held_parent(path)?;
        let held = self.stage_held(stage);
        match handles::rename_noreplace(held, name, &dir, leaf) {
            Ok(()) => {
                self.step(Step::Placed(path.to_owned()));
                self.touch(parent_of(path).to_owned());
                self.touch(self.stages[stage].path.clone());
                Ok(())
            }
            Err(Errno::EXIST | Errno::NOTEMPTY) => Err(Stop::changed(
                path,
                "someone made it in the moment between its move away and its placing",
            )),
            Err(Errno::XDEV) => Err(Stop::changed(
                path,
                "on another filesystem than its staging directory's, a mount the kernel's table \
                 did not show",
            )),
            Err(errno) => Err(Stop::failed(
                path,
                "its new entry could not be placed",
                &errno.into(),
            )),
        }
    }

    /// Unlink the temporary `name` in staging directory `stage`.
    fn unlink_temporary(&mut self, stage: usize, name: &str) -> Result<(), Stop> {
        let held = self.stage_held(stage);
        match rustix::fs::unlinkat(held, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {
                self.touch(self.stages[stage].path.clone());
                Ok(())
            }
            Err(errno) => Err(Stop::failed(
                name,
                "a temporary could not be removed",
                &errno.into(),
            )),
        }
    }

    /// Remove the directory `path` in place, it standing as a directory at one
    /// of `modes`, `OWNER` among them read as a directory the restore made
    /// stands ([`as_made`]): once what the plan removes under it is gone,
    /// refused where it holds anything else.
    fn remove_in_place(&mut self, path: &str, modes: &[u32]) -> Result<(), Stop> {
        let (dir, leaf) = self.held_parent(path)?;
        match look(&dir, leaf) {
            Ok(Some((stat, _)))
                if kind_of(&stat) == FileType::Directory
                    && (modes.contains(&mode_of(&stat))
                        || modes.contains(&OWNER) && as_made(mode_of(&stat)) == OWNER) => {}
            Ok(_) => return Err(Stop::changed(path, "changed since the plan")),
            Err(error) => return Err(Stop::failed(path, "it could not be looked at", &error)),
        }
        match handles::remove_directory(&dir, leaf) {
            Ok(()) => {
                self.touch(parent_of(path).to_owned());
                Ok(())
            }
            Err(Errno::NOTEMPTY | Errno::EXIST | Errno::NOTDIR | Errno::NOENT | Errno::BUSY) => {
                Err(Stop::changed(
                    path,
                    "it holds what the restore does not remove, or changed, since the plan",
                ))
            }
            Err(errno) => Err(Stop::failed(path, "it could not be removed", &errno.into())),
        }
    }

    /// Make the directory `path` in place at `0700`, refused where something
    /// stands there.
    fn make_in_place(&mut self, path: &str) -> Result<(), Stop> {
        let (dir, leaf) = self.held_parent(path)?;
        match handles::make_directory(&dir, leaf, OWNER) {
            Ok(()) => {
                self.touch(parent_of(path).to_owned());
                Ok(())
            }
            Err(Errno::EXIST) => Err(Stop::changed(path, "someone made it since the plan")),
            Err(errno) => Err(Stop::failed(path, "it could not be made", &errno.into())),
        }
    }

    /// Set the directory `path`'s mode to `mode`, through a handle opened
    /// from its held one, and sync it.
    fn set_mode(&mut self, path: &str, mode: u32) -> Result<(), Stop> {
        let held = match self.tree.held_directory(path) {
            Ok(Way::Held(held)) => held,
            Ok(_) => return Err(Stop::changed(path, "it is gone or no directory")),
            Err(error) => return Err(Stop::failed(path, "it could not be held", &error)),
        };
        let readable = handles::readable(&held)
            .map_err(|errno| Stop::failed(path, "it could not be opened", &errno.into()))?;
        rustix::fs::fchmod(&readable, Mode::from_raw_mode(mode))
            .map_err(|errno| Stop::failed(path, "its mode could not be set", &errno.into()))?;
        self.step(Step::ModeSet(path.to_owned()));
        self.sync_dir(path, &held)
            .map_err(|error| Stop::failed(path, "it could not be synced", &error))
    }

    /// Sync the directory `path`, held as `held`, and say so.
    fn sync_dir(&self, path: &str, held: &OwnedFd) -> std::io::Result<()> {
        handles::sync_held(held)?;
        self.step(Step::Synced(path.to_owned()));
        Ok(())
    }

    /// Sync every directory the restore changed, and every staging
    /// directory, each through its own handle.
    fn sync_touched(&mut self) -> Result<(), Stop> {
        for path in std::mem::take(&mut self.touched) {
            match self.tree.held_directory(&path) {
                Ok(Way::Held(held)) => {
                    if let Err(error) = self.sync_dir(&path, &held) {
                        return Err(Stop::failed(&path, "it could not be synced", &error));
                    }
                }
                Ok(Way::Missing | Way::Blocked) => {}
                Err(error) => return Err(Stop::failed(&path, "it could not be held", &error)),
            }
        }
        Ok(())
    }

    /// Write every path not yet written, from `states`: directories loosened,
    /// removals deepest first, directories made shallowest first, files and
    /// links, then every mode deepest first, then the moved entries kept for a
    /// path the own point did not keep, every directory changed synced.
    #[allow(clippy::too_many_lines)]
    fn write(
        &mut self,
        kept: &mut Kept,
        states: &[PathState],
    ) -> WorkspaceResult<Result<(), Stop>> {
        let count = self.planned.len();
        let pending: Vec<usize> = (0..count)
            .filter(|i| !matches!(states[*i], PathState::Written))
            .collect();
        // What each path needs: removed in place or moved away first, made
        // as a directory, written as a file or a link, its mode set.
        let all = self.planned.clone();
        let removes = |i: usize| {
            let planned = all[i];
            planned.now().is_some()
                && (planned.becomes().is_none()
                    || is_directory(planned.now()) != is_directory(planned.becomes()))
                && matches!(
                    states[i],
                    PathState::Unwritten | PathState::Interim(Interim::Loosened)
                )
        };
        // Loosened: the directory each pending path is written into or
        // removed from, where its mode refuses its owner.
        let mut into: BTreeSet<String> = BTreeSet::new();
        for &i in &pending {
            let planned = self.planned[i];
            let mode_only = is_directory(planned.now())
                && is_directory(planned.becomes())
                && !matches!(states[i], PathState::Interim(Interim::KindRemoved));
            if !mode_only && !parent_of(planned.path).is_empty() {
                into.insert(parent_of(planned.path).to_owned());
            }
        }
        for directory in &into {
            // A directory the restore makes is made at `0700`, and needs
            // nothing given.
            if self.by_path.get(directory.as_str()).is_some_and(|index| {
                !is_directory(self.planned[*index].now())
                    || matches!(states[*index], PathState::Interim(Interim::KindRemoved))
            }) {
                continue;
            }
            if let Err(stop) = self.loosen(directory) {
                return Ok(Err(stop));
            }
        }

        // Removals, deepest first.
        let mut removals: Vec<usize> = pending.iter().copied().filter(|i| removes(*i)).collect();
        removals.extend(pending.iter().copied().filter(|i| {
            matches!(states[*i], PathState::Interim(Interim::MovedAway))
                && (self.planned[*i].becomes().is_none()
                    || is_directory(self.planned[*i].becomes()))
        }));
        removals.sort_by(|a, b| {
            depth(self.planned[*b].path)
                .cmp(&depth(self.planned[*a].path))
                .then_with(|| self.planned[*b].path.cmp(self.planned[*a].path))
        });
        let mut absent: BTreeSet<usize> = BTreeSet::new();
        for i in removals {
            let planned = self.planned[i];
            let path = planned.path;
            if is_directory(planned.now()) {
                let now = planned.now().and_then(|n| n.mode).unwrap_or(0);
                if let Err(stop) = self.remove_in_place(path, &[now, now | OWNER, OWNER]) {
                    return Ok(Err(stop));
                }
            } else {
                let stage = self.stage_for(path);
                if let Err(why) = self.ensure_stage(stage, false)? {
                    return Ok(Err(Stop::Staging(why)));
                }
                if !kept.moved.contains(&i) {
                    // Before the move away: the swap tests' `call`.
                    oath_core::failpoint!(
                        "restore.resolved",
                        at = self.tree.subject("restore", Path::new(path))
                    );
                    if let Err(stop) = self.move_away(i, stage) {
                        return Ok(Err(stop));
                    }
                    kept.moved.insert(i);
                }
                if !planned.moved_kept() {
                    if let Err(stop) = self.unlink_temporary(stage, &temporary_name(Role::Old, i)) {
                        return Ok(Err(stop));
                    }
                    kept.moved.remove(&i);
                }
            }
            absent.insert(i);
            // A path written, a removal among them: kill points 11, 11a
            // and 25.
            oath_core::failpoint!(
                "restore.file_written",
                at = self.tree.subject("restore", Path::new(path))
            );
        }

        // Directories made, shallowest first.
        let mut makes: Vec<usize> = pending
            .iter()
            .copied()
            .filter(|i| {
                let planned = self.planned[*i];
                is_directory(planned.becomes())
                    && (absent.contains(i)
                        || matches!(
                            states[*i],
                            PathState::Interim(Interim::KindRemoved | Interim::MovedAway)
                        )
                        || (matches!(states[*i], PathState::Unwritten) && planned.now().is_none()))
            })
            .collect();
        makes.sort_by(|a, b| {
            depth(self.planned[*a].path)
                .cmp(&depth(self.planned[*b].path))
                .then_with(|| self.planned[*a].path.cmp(self.planned[*b].path))
        });
        for i in makes {
            if let Err(stop) = self.make_in_place(self.planned[i].path) {
                return Ok(Err(stop));
            }
        }

        // Files and links, in path order.
        for &i in &pending {
            let planned = self.planned[i];
            let Some(becomes) = planned.becomes() else {
                continue;
            };
            if is_directory(Some(becomes)) {
                continue;
            }
            let path = planned.path;
            let stage = self.stage_for(path);
            if let Err(why) = self.ensure_stage(stage, false)? {
                return Ok(Err(Stop::Staging(why)));
            }
            let name = match self.write_temporary(stage, Role::New, i, becomes) {
                Ok(name) => name,
                Err(stop) => return Ok(Err(stop)),
            };
            let stands = matches!(states[i], PathState::Unwritten)
                && planned.now().is_some()
                && !absent.contains(&i);
            // Before the move away, or the placing of a path that stood
            // empty: the swap tests' `call`, kill point 6.
            oath_core::failpoint!(
                "restore.resolved",
                at = self.tree.subject("restore", Path::new(path))
            );
            // A temporary not placed is left for the rollback that
            // follows, whose judgment removes it, the restore's whole.
            if stands {
                if let Err(stop) = self.move_away(i, stage) {
                    return Ok(Err(stop));
                }
                kept.moved.insert(i);
            }
            if let Err(stop) = self.place(path, stage, &name) {
                return Ok(Err(stop));
            }
            // Placed, its `old.<n>` not yet unlinked: kill points 9 and 25.
            oath_core::failpoint!(
                "restore.file_written",
                at = self.tree.subject("restore", Path::new(path))
            );
            if kept.moved.contains(&i) && !planned.moved_kept() {
                if let Err(stop) = self.unlink_temporary(stage, &temporary_name(Role::Old, i)) {
                    return Ok(Err(stop));
                }
                kept.moved.remove(&i);
            }
        }

        // Every directory's mode, deepest first: those the plan gives, and
        // those given their owner's bits, given back.
        let mut modes: BTreeMap<String, u32> = BTreeMap::new();
        for &i in &pending {
            let planned = self.planned[i];
            if let Some(mode) = planned
                .becomes()
                .filter(|b| b.kind == EntryKind::Directory)
                .and_then(given)
            {
                modes.insert(planned.path.to_owned(), mode);
            }
        }
        for directory in self.ways() {
            let Some(mode) = self
                .own_entry(&directory)
                .filter(|e| e.kind == EntryKind::Directory)
                .and_then(|e| e.mode)
            else {
                continue;
            };
            // Given back only where it holds the bits the restore gave it:
            // a mode someone set is never set back.
            let current = match self.tree.held_directory(&directory)? {
                Way::Held(held) => Some(mode_of(
                    &rustix::fs::fstat(&held).map_err(std::io::Error::from)?,
                )),
                Way::Missing | Way::Blocked => None,
            };
            if current == Some(mode | OWNER) {
                modes.entry(directory).or_insert(mode);
            }
        }
        let mut ordered: Vec<(String, u32)> = modes.into_iter().collect();
        ordered.sort_by(|(a, _), (b, _)| depth(b).cmp(&depth(a)).then_with(|| b.cmp(a)));
        for (path, mode) in ordered {
            let current = match self.tree.held_directory(&path)? {
                Way::Held(held) => {
                    mode_of(&rustix::fs::fstat(&held).map_err(std::io::Error::from)?)
                }
                Way::Missing | Way::Blocked => {
                    return Ok(Err(Stop::changed(&path, "a directory it wrote is gone")));
                }
            };
            if current == mode {
                continue;
            }
            if let Err(stop) = self.set_mode(&path, mode) {
                return Ok(Err(stop));
            }
            // A directory's mode written: kill point 12.
            oath_core::failpoint!(
                "restore.file_written",
                at = self.tree.subject("restore", Path::new(&path))
            );
        }

        // Last, the moved entries kept for a path the own point did not
        // keep: the one loss the plan named (rows 25).
        for i in kept.moved.clone() {
            let path = self.planned[i].path;
            let stage = self.stage_for(path);
            if let Err(why) = self.ensure_stage(stage, false)? {
                return Ok(Err(Stop::Staging(why)));
            }
            if let Err(stop) = self.unlink_temporary(stage, &temporary_name(Role::Old, i)) {
                return Ok(Err(stop));
            }
            kept.moved.remove(&i);
        }
        if let Err(stop) = self.sync_touched() {
            return Ok(Err(stop));
        }
        Ok(Ok(()))
    }
}

impl Engine<'_> {
    /// Move the restore's own entry at path `n` away to `undone.<n>` with
    /// `RENAME_NOREPLACE`, and judge it there to be the entry the plan gave
    /// it: anything else renamed back and the path left, a refused rename back
    /// held for the person.
    fn move_undone(&mut self, n: usize, stage: usize) -> Result<(), Stop> {
        let planned = self.planned[n];
        let path = planned.path;
        let (dir, leaf) = self.held_parent(path)?;
        let undone = temporary_name(Role::Undone, n);
        let held = self.stage_held(stage);
        match handles::rename_noreplace(&dir, leaf, held, &undone) {
            Ok(()) => {}
            Err(Errno::NOENT) => {
                return Err(Stop::changed(path, "gone since the restore wrote it"));
            }
            Err(Errno::XDEV) => {
                return Err(Stop::changed(
                    path,
                    "on another filesystem than its staging directory's",
                ));
            }
            Err(Errno::EXIST | Errno::NOTEMPTY) => {
                return Err(Stop::changed(
                    path,
                    "its temporary's name is taken in the staging directory",
                ));
            }
            Err(errno) => {
                return Err(Stop::failed(
                    path,
                    "it could not be moved away",
                    &errno.into(),
                ));
            }
        }
        self.touch(parent_of(path).to_owned());
        self.touch(self.stages[stage].path.clone());
        // The restore's entry moved away, nothing placed: kill point 17.
        // Reached before the judgment, as `restore.moved_away` is, so a `call`
        // here also stands for someone making the path again before a rename
        // back.
        oath_core::failpoint!(
            "restore.rollback_moved_away",
            at = self.tree.subject("restore", Path::new(path))
        );
        let held = self.stage_held(stage);
        let ours = match (look(held, &undone), planned.becomes()) {
            (Ok(Some((stat, target))), Some(becomes)) => {
                given_as(held, &undone, &stat, target.as_deref(), becomes)
            }
            (Err(error), _) => return Err(Stop::failed(path, "its moved entry", &error)),
            _ => false,
        };
        if ours {
            return Ok(());
        }
        match handles::rename_noreplace(held, &undone, &dir, leaf) {
            Ok(()) => Err(Stop::changed(
                path,
                "what stood there was not what the restore wrote, and was put back",
            )),
            Err(_) => Err(Stop::Held(HeldTemporary {
                temporary: join(&self.stages[stage].path, &undone),
                path: Some(path.to_owned()),
                why: "what stood there was not what the restore wrote, and someone made the path \
                      again before it could be put back: the person moves one"
                    .into(),
            })),
        }
    }

    /// Put every path the restore wrote, or began to, back to its own
    /// restore point's entry, from `states`: directories loosened; what the own
    /// point lacks, or holds of another kind, removed deepest first;
    /// directories made again shallowest first; files and links from the
    /// restore store, or for a path whose present content the own point did not
    /// keep from its kept `old.<n>`; every mode given back deepest first. A
    /// foreign path is left and named, its own temporaries unlinked but a kept
    /// `old.<n>` that is its only copy, which waits for the person with
    /// someone's.
    #[allow(clippy::too_many_lines)]
    fn roll_back(&mut self, kept: &mut Kept, states: &[PathState]) -> WorkspaceResult<Rollback> {
        let mut out = Rollback {
            left: Vec::new(),
            held: std::mem::take(&mut kept.held),
            failed: Vec::new(),
        };
        let count = self.planned.len();
        let leave = |out: &mut Rollback, path: &str, why: &str| {
            if !out.left.iter().any(|left| left.path == path) {
                out.left.push(LeftPath {
                    path: path.to_owned(),
                    why: why.to_owned(),
                });
            }
        };
        let mut todo: Vec<usize> = Vec::new();
        for (i, state) in states.iter().enumerate().take(count) {
            let planned = self.planned[i];
            match state {
                PathState::Foreign(why) => {
                    leave(&mut out, planned.path, why);
                    self.forget_temporaries(i, kept, &mut out)?;
                }
                PathState::Unwritten | PathState::PutBack => {
                    // Its own temporaries a rollback has no use for.
                    if kept.undone.contains(&i) {
                        self.forget_temporaries(i, kept, &mut out)?;
                    }
                }
                PathState::Written | PathState::Interim(_) => {
                    if self.own.is_none() {
                        leave(
                            &mut out,
                            planned.path,
                            "the restore's own restore point was never taken, so it cannot be \
                             put back",
                        );
                    } else {
                        todo.push(i);
                    }
                }
            }
        }
        // What stands at each path now, the restore's: a directory, a file
        // or a link it wrote, or nothing.
        let all = self.planned.clone();
        let restores = |i: usize| -> Option<EntryKind> {
            match &states[i] {
                PathState::Written => all[i].becomes().map(|b| b.kind),
                PathState::Interim(Interim::Loosened | Interim::Made) => Some(EntryKind::Directory),
                _ => None,
            }
        };
        let dirness = |kind: Option<EntryKind>| kind == Some(EntryKind::Directory);
        let staging = staging_name(self.journal.id);
        let stop = |out: &mut Rollback, stop: Stop| match stop {
            Stop::At(stopped) => leave(out, &stopped.path, &stopped.why),
            Stop::Failed(stopped) => out.failed.push(stopped),
            Stop::Held(held) => out.held.push(held),
            Stop::Staging(why) => out.held.push(HeldTemporary {
                temporary: staging.clone(),
                path: None,
                why,
            }),
        };

        // Directories written into or removed from, given their owner's
        // bits where their mode refuses them.
        let mut into: BTreeSet<String> = BTreeSet::new();
        for &i in &todo {
            let planned = self.planned[i];
            let own = self.own_entry(planned.path);
            let mode_only = dirness(restores(i)) && is_directory(own);
            if !mode_only && !parent_of(planned.path).is_empty() {
                into.insert(parent_of(planned.path).to_owned());
            }
        }
        let mut loosened: BTreeSet<String> = BTreeSet::new();
        for directory in &into {
            if self.loosen(directory).is_ok() {
                loosened.insert(directory.clone());
            }
        }

        // Removals, deepest first: what the own point lacks, or holds of
        // another kind.
        let mut removals: Vec<usize> = todo
            .iter()
            .copied()
            .filter(|i| {
                let own = self.own_entry(self.planned[*i].path).map(|o| o.kind);
                let now = restores(*i);
                now.is_some() && (own.is_none() || dirness(now) != dirness(own))
                    || (kept.undone.contains(i) && own.is_none())
            })
            .collect();
        removals.sort_by(|a, b| {
            depth(self.planned[*b].path)
                .cmp(&depth(self.planned[*a].path))
                .then_with(|| self.planned[*b].path.cmp(self.planned[*a].path))
        });
        let mut done: BTreeSet<usize> = BTreeSet::new();
        let mut absent: BTreeSet<usize> = BTreeSet::new();
        for i in removals {
            let planned = self.planned[i];
            let path = planned.path;
            if dirness(restores(i)) {
                let mut modes = vec![OWNER];
                if let Some(mode) = planned.becomes().and_then(given) {
                    modes.extend([mode, mode | OWNER]);
                }
                if let Some(mode) = planned.now().and_then(|n| n.mode) {
                    modes.push(mode | OWNER);
                }
                if let Err(error) = self.remove_in_place(path, &modes) {
                    stop(&mut out, error);
                    done.insert(i);
                    continue;
                }
            } else {
                let stage = self.stage_for(path);
                if let Err(why) = self.ensure_stage(stage, false)? {
                    stop(&mut out, Stop::Staging(why));
                    done.insert(i);
                    continue;
                }
                if !kept.undone.contains(&i) {
                    if let Err(error) = self.move_undone(i, stage) {
                        stop(&mut out, error);
                        done.insert(i);
                        continue;
                    }
                    kept.undone.insert(i);
                }
                if self.own_entry(path).is_none() {
                    if let Err(error) =
                        self.unlink_temporary(stage, &temporary_name(Role::Undone, i))
                    {
                        stop(&mut out, error);
                    }
                    kept.undone.remove(&i);
                }
            }
            absent.insert(i);
            // A path put back, a removal among them: kill point 18.
            oath_core::failpoint!(
                "restore.rollback_written",
                at = self.tree.subject("restore", Path::new(path))
            );
        }

        // Directories made again, shallowest first.
        let mut makes: Vec<usize> = todo
            .iter()
            .copied()
            .filter(|i| {
                !done.contains(i)
                    && is_directory(self.own_entry(self.planned[*i].path))
                    && (absent.contains(i) || restores(*i).is_none())
            })
            .collect();
        makes.sort_by(|a, b| {
            depth(self.planned[*a].path)
                .cmp(&depth(self.planned[*b].path))
                .then_with(|| self.planned[*a].path.cmp(self.planned[*b].path))
        });
        let mut made: BTreeSet<usize> = BTreeSet::new();
        for i in makes {
            match self.make_in_place(self.planned[i].path) {
                Ok(()) => {
                    made.insert(i);
                }
                Err(error) => {
                    stop(&mut out, error);
                    done.insert(i);
                }
            }
        }

        // Files and links, in path order.
        for &i in &todo {
            let planned = self.planned[i];
            let path = planned.path;
            let Some(own) = self.own_entry(path) else {
                continue;
            };
            if own.kind == EntryKind::Directory || done.contains(&i) {
                continue;
            }
            let stage = self.stage_for(path);
            if let Err(why) = self.ensure_stage(stage, false)? {
                stop(&mut out, Stop::Staging(why));
                continue;
            }
            // What is put back: the moved entry kept, the path's own, or
            // the own point's content written again.
            let (name, back) = if kept.moved.contains(&i) {
                (temporary_name(Role::Old, i), false)
            } else if planned.moved_kept() {
                leave(
                    &mut out,
                    path,
                    "its present content was not kept, and its moved entry is gone",
                );
                continue;
            } else {
                match self.write_temporary(stage, Role::Back, i, own) {
                    Ok(name) => (name, true),
                    Err(error) => {
                        stop(&mut out, error);
                        continue;
                    }
                }
            };
            let stands = matches!(restores(i), Some(EntryKind::File | EntryKind::Link))
                && !absent.contains(&i);
            if stands && !kept.undone.contains(&i) {
                if let Err(error) = self.move_undone(i, stage) {
                    if back {
                        let _ = self.unlink_temporary(stage, &name);
                    }
                    stop(&mut out, error);
                    continue;
                }
                kept.undone.insert(i);
            }
            if let Err(error) = self.place(path, stage, &name) {
                stop(&mut out, error);
                // What it would have put back: the own point's content, or
                // a moved entry it holds stored, goes; a moved entry that
                // is the path's only copy waits for the person.
                if back || !planned.moved_kept() {
                    let _ = self.unlink_temporary(stage, &name);
                    kept.moved.remove(&i);
                } else {
                    out.held.push(HeldTemporary {
                        temporary: join(&self.stages[stage].path, &name),
                        path: Some(path.to_owned()),
                        why: "the only copy of what stood at a path someone made again: the \
                              person moves one"
                            .into(),
                    });
                }
                if kept.undone.remove(&i) {
                    let _ = self.unlink_temporary(stage, &temporary_name(Role::Undone, i));
                }
                continue;
            }
            kept.moved.remove(&i);
            // Put back, its `undone.<n>` not yet unlinked: kill point 18.
            oath_core::failpoint!(
                "restore.rollback_written",
                at = self.tree.subject("restore", Path::new(path))
            );
            if kept.undone.remove(&i)
                && let Err(error) = self.unlink_temporary(stage, &temporary_name(Role::Undone, i))
            {
                stop(&mut out, error);
            }
        }

        // Every mode given back, deepest first.
        let mut modes: BTreeMap<String, u32> = BTreeMap::new();
        for &i in &todo {
            let planned = self.planned[i];
            if done.contains(&i) {
                continue;
            }
            if let Some(own) = self
                .own_entry(planned.path)
                .filter(|o| o.kind == EntryKind::Directory)
            {
                // A directory that stood throughout is given back the mode it
                // had; one made again, the bits a restore gives.
                let mode = if made.contains(&i) {
                    given(own)
                } else {
                    own.mode
                };
                if let Some(mode) = mode {
                    modes.insert(planned.path.to_owned(), mode);
                }
            }
        }
        for directory in loosened.iter().cloned().chain(self.ways()) {
            if modes.contains_key(&directory) {
                continue;
            }
            let found = match self.by_path.get(directory.as_str()) {
                Some(index) => self.planned[*index].now(),
                None => self.own_entry(&directory),
            };
            if let Some(mode) = found
                .filter(|f| f.kind == EntryKind::Directory)
                .and_then(|f| f.mode)
            {
                // Given back only where it holds the bits the restore gave
                // it: a mode someone set is never set back.
                let current = match self.tree.held_directory(&directory)? {
                    Way::Held(held) => Some(mode_of(
                        &rustix::fs::fstat(&held).map_err(std::io::Error::from)?,
                    )),
                    Way::Missing | Way::Blocked => None,
                };
                if current == Some(mode | OWNER) {
                    modes.insert(directory, mode);
                }
            }
        }
        let mut ordered: Vec<(String, u32)> = modes.into_iter().collect();
        ordered.sort_by(|(a, _), (b, _)| depth(b).cmp(&depth(a)).then_with(|| b.cmp(a)));
        for (path, mode) in ordered {
            let current = match self.tree.held_directory(&path)? {
                Way::Held(held) => {
                    mode_of(&rustix::fs::fstat(&held).map_err(std::io::Error::from)?)
                }
                Way::Missing | Way::Blocked => continue,
            };
            if current == mode {
                continue;
            }
            if let Err(error) = self.set_mode(&path, mode) {
                stop(&mut out, error);
                continue;
            }
            // A directory's mode given back: kill point 19.
            oath_core::failpoint!(
                "restore.rollback_written",
                at = self.tree.subject("restore", Path::new(&path))
            );
        }
        if let Err(error) = self.sync_touched() {
            stop(&mut out, error);
        }
        out.left.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    /// The temporaries a rollback has no use for at path `i`: its `undone.<n>`
    /// unlinked, and its `old.<n>` too where the own point stored what it
    /// holds; one that is the path's only copy waits for the person.
    fn forget_temporaries(
        &mut self,
        i: usize,
        kept: &mut Kept,
        out: &mut Rollback,
    ) -> WorkspaceResult<()> {
        let path = self.planned[i].path;
        let stage = self.stage_for(path);
        if (kept.moved.contains(&i) || kept.undone.contains(&i))
            && let Err(why) = self.ensure_stage(stage, false)?
        {
            out.held.push(HeldTemporary {
                temporary: self.stages[stage].path.clone(),
                path: Some(path.to_owned()),
                why,
            });
            return Ok(());
        }
        if kept.undone.remove(&i) {
            let _ = self.unlink_temporary(stage, &temporary_name(Role::Undone, i));
        }
        if kept.moved.remove(&i) {
            let old = temporary_name(Role::Old, i);
            if self.planned[i].moved_kept() {
                out.held.push(HeldTemporary {
                    temporary: join(&self.stages[stage].path, &old),
                    path: Some(path.to_owned()),
                    why: "the only copy of what stood at a path someone changed since: the \
                          person moves one"
                        .into(),
                });
            } else {
                let _ = self.unlink_temporary(stage, &old);
            }
        }
        Ok(())
    }
}

impl WorkspaceService {
    /// A restore's staging directories, before its archive: one at the folder's
    /// root and one at the top of each other mount within the folder the plan
    /// writes on, found by the kernel's mount table, each recorded on the
    /// journal in a commit of its own before any is made, then made at `0700`
    /// and probed with `RENAME_NOREPLACE`. A filesystem that refuses the flag,
    /// or a staging directory that cannot be made, refuses the restore with
    /// nothing written.
    ///
    /// # Errors
    ///
    /// Returns [`super::super::WorkspaceError::Refused`] for a journal not
    /// `OPEN`, locks that are not its folder's, or a plan that is not its
    /// journal's; and the store's or the filesystem's error.
    pub fn stage_restore(
        &self,
        locks: &FolderLocks,
        folder: RestoreFolder<'_>,
    ) -> WorkspaceResult<Staging> {
        let mut engine = Engine::new(self, locks, folder)?;
        if engine.journal.status != RestoreJournalStatus::Open {
            return Err(refused("a restore is staged while its journal is open"));
        }
        let name = staging_name(engine.journal.id);
        let tops = engine.tops.clone();
        // Each recorded before it is made, in a commit of its own
        // (`ensure_stage`), so recovery always knows where to look.
        for top in tops {
            let index = match engine.stages.iter().position(|stage| stage.top == top) {
                Some(index) => index,
                None => {
                    engine.stages.push(Stage {
                        path: join(&top, &name),
                        top,
                        held: None,
                    });
                    engine.stages.len() - 1
                }
            };
            if let Err(reason) = engine.ensure_stage(index, true)? {
                return Ok(Staging::Refused { reason });
            }
        }
        Ok(Staging::Ready)
    }

    /// What a restore's folder holds, judged, changing nothing: each temporary
    /// in every staging directory its journal records, by its own name and
    /// state, then each path it may write, then each directory on their way.
    /// For recovery's and `oath doctor`'s eyes; [`Self::settle_restore`] acts
    /// on it.
    ///
    /// # Errors
    ///
    /// As [`Self::stage_restore`], but for a journal in any state.
    pub fn judge_restore(
        &self,
        locks: &FolderLocks,
        folder: RestoreFolder<'_>,
    ) -> WorkspaceResult<RestoreJudgment> {
        let mut engine = Engine::new(self, locks, folder)?;
        Ok(engine.judgment(false)?.0)
    }

    /// Write every path of the restore not yet written, at the act and at
    /// recovery alike: its temporaries judged and tidied first, then its paths;
    /// nothing written while one is foreign, while a temporary waits for the
    /// person, or while its own restore point does not keep what each path
    /// holds; then each path through its held directory, looked at and done as
    /// one.
    ///
    /// # Errors
    ///
    /// As [`Self::stage_restore`]; a write that fails is a
    /// [`Completion::Stopped`], never an error.
    pub fn complete_restore(
        &self,
        locks: &FolderLocks,
        folder: RestoreFolder<'_>,
    ) -> WorkspaceResult<Completion> {
        let mut engine = Engine::new(self, locks, folder)?;
        if engine.journal.status != RestoreJournalStatus::Open {
            return Err(refused("a restore writes only while its journal is open"));
        }
        // No restore writes a path its rollback could not put back.
        let Some(own) = folder.own else {
            return Ok(Completion::Refused {
                reason: "its own restore point was not taken".into(),
            });
        };
        if let Err((path, why)) = own_point_keeps(folder.plan, own) {
            return Ok(Completion::Refused {
                reason: format!("{path}: {why}"),
            });
        }
        let (judgment, mut kept, states) = engine.judgment(true)?;
        if !kept.held.is_empty() {
            return Ok(Completion::Unsettled {
                held: kept.held,
                why: "a temporary in its staging directory is someone's".into(),
            });
        }
        if let Some((path, why)) = judgment.first_foreign() {
            return Ok(Completion::Stopped(Stopped {
                path: path.to_owned(),
                why: why.to_owned(),
                full_disk: false,
            }));
        }
        Ok(match engine.write(&mut kept, &states)? {
            Ok(()) => Completion::Written,
            Err(Stop::At(stopped) | Stop::Failed(stopped)) => Completion::Stopped(stopped),
            // A refused rename back: the restore rolls back, and its
            // rollback, which cannot finish while the entry waits in its
            // temporary, leaves the journal unsettled.
            Err(Stop::Held(held)) => Completion::Stopped(Stopped {
                path: held.path.clone().unwrap_or_default(),
                why: held.why,
                full_disk: false,
            }),
            Err(Stop::Staging(why)) if judgment.anything_written() => Completion::Unsettled {
                held: Vec::new(),
                why,
            },
            Err(Stop::Staging(reason)) => Completion::Refused { reason },
        })
    }

    /// Record a restore's rollback decided: its journal `ROLLING_BACK` with
    /// `reason`, in a commit of its own, before the first rollback write, so a
    /// host killed during it continues it. A journal rolling back already is
    /// returned as it stands.
    ///
    /// # Errors
    ///
    /// Returns [`super::super::WorkspaceError::Refused`] for a journal
    /// settled, and the store's error.
    pub fn begin_restore_rollback(
        &self,
        journal: &RestoreJournal,
        reason: &str,
    ) -> WorkspaceResult<RestoreJournal> {
        let stored = rows::journal(&self.db.reader()?, journal.id)?.ok_or_else(|| {
            super::super::WorkspaceError::NotFound {
                what: "restore journal",
                id: journal.id.to_string(),
            }
        })?;
        match stored.status {
            RestoreJournalStatus::RollingBack => return Ok(stored),
            RestoreJournalStatus::Open => {}
            RestoreJournalStatus::Completed | RestoreJournalStatus::RolledBack => {
                return Err(refused("a settled restore is never rolled back"));
            }
        }
        let mut reason: String = reason
            .trim()
            .chars()
            .take(MAX_ROLLBACK_REASON_CHARS)
            .collect();
        if reason.is_empty() {
            reason = "the restore could not be made".into();
        }
        let stored = rows::change_journal_alone(
            &self.writer,
            journal.id,
            &JournalChange::RollingBack { reason },
        )?;
        // `ROLLING_BACK` committed, no rollback write made: kill point 15.
        oath_core::failpoint!("restore.rolling_back");
        Ok(stored)
    }

    /// Roll a restore back, its journal recorded `ROLLING_BACK` first
    /// ([`Self::begin_restore_rollback`]): its temporaries judged and tidied,
    /// then every path the restore wrote, or began to, put back to its own
    /// restore point's entry, each foreign one left and named.
    ///
    /// # Errors
    ///
    /// As [`Self::stage_restore`], and [`super::super::WorkspaceError::Refused`]
    /// for a journal not `ROLLING_BACK`; a write that fails leaves its path
    /// named, never an error.
    pub fn roll_back_restore(
        &self,
        locks: &FolderLocks,
        folder: RestoreFolder<'_>,
    ) -> WorkspaceResult<Rollback> {
        let mut engine = Engine::new(self, locks, folder)?;
        if engine.journal.status != RestoreJournalStatus::RollingBack {
            return Err(refused("a rollback is recorded before it writes"));
        }
        let (judgment, mut kept, states) = engine.judgment(true)?;
        let mut rollback = engine.roll_back(&mut kept, &states)?;
        // A directory on the way someone changed the mode of is left as it
        // is, and named.
        for way in judgment.ways {
            if !rollback.left.iter().any(|left| left.path == way.path) {
                rollback.left.push(way);
            }
        }
        rollback.left.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(rollback)
    }

    /// Remove a restore's staging directories, each empty, once it is
    /// completed or rolled back, each directory holding one synced after:
    /// whether every one is gone, one still holding a temporary that waits for
    /// the person being left.
    ///
    /// # Errors
    ///
    /// Returns [`super::super::WorkspaceError::Refused`] for locks that are
    /// not its folder's, and the store's or the filesystem's error.
    pub fn remove_restore_staging(
        &self,
        locks: &FolderLocks,
        journal: &RestoreJournal,
    ) -> WorkspaceResult<bool> {
        let journal = rows::journal(&self.db.reader()?, journal.id)?.ok_or_else(|| {
            super::super::WorkspaceError::NotFound {
                what: "restore journal",
                id: journal.id.to_string(),
            }
        })?;
        if !locks.folders().contains(&journal.workspace_id) {
            return Err(refused("a restore holds its own folder's locks"));
        }
        let workspace = self.live(journal.workspace_id)?;
        let Some(root) = workspace
            .host_path
            .filter(|_| workspace.parent_workspace_id.is_none())
        else {
            return Err(refused("a restore writes a folder's root alone"));
        };
        let tree = Tree::open(Path::new(&root))?;
        let mut all = true;
        for path in &journal.staging {
            let (way, leaf) = tree.held_way(path)?;
            let Way::Held(dir) = way else {
                continue;
            };
            match handles::remove_directory(&dir, leaf) {
                Ok(()) => {
                    #[cfg(feature = "fault-injection")]
                    observed::step(Path::new(&root), &Step::Changed(parent_of(path).to_owned()));
                    synced(Path::new(&root), parent_of(path), &dir)?;
                }
                Err(Errno::NOENT) => {}
                Err(Errno::NOTEMPTY | Errno::EXIST | Errno::NOTDIR) => all = false,
                Err(errno) => return Err(std::io::Error::from(errno).into()),
            }
        }
        Ok(all)
    }

    /// Settle a restore a host left unsettled, or carry one on: a folder
    /// outcome recorded already read as it stands; a journal `ROLLING_BACK`
    /// continued, a second restore point around it where its own point was
    /// closed before; otherwise its temporaries first, then its paths, a
    /// foreign one rolling it back, its own restore point taken where it was
    /// not and held to step 6's rule, and every path not yet written written.
    /// Its staging directories are removed, its point closed and its folder's
    /// outcome recorded on the journal, so the next start reads it rather than
    /// judging the folder again; or nothing is done where a temporary that is
    /// someone's waits for the person.
    ///
    /// # Errors
    ///
    /// As [`Self::complete_restore`] and [`Self::roll_back_restore`], and
    /// whatever `spans` returns.
    pub fn settle_restore(
        &self,
        locks: &FolderLocks,
        folder: RestoreFolder<'_>,
        spans: &mut dyn RestoreSpans,
    ) -> WorkspaceResult<Settled> {
        let journal = rows::journal(&self.db.reader()?, folder.journal.id)?.ok_or_else(|| {
            super::super::WorkspaceError::NotFound {
                what: "restore journal",
                id: folder.journal.id.to_string(),
            }
        })?;
        if !journal.status.unsettled() {
            return Err(refused("a settled restore is not settled again"));
        }
        // Recovery's folder half done already: read as recorded (row 14).
        match journal.folder_outcome {
            Some(FolderOutcome::Written) => return Ok(Settled::Written),
            Some(FolderOutcome::PutBack) => {
                return Ok(Settled::PutBack {
                    left: Vec::new(),
                    reason: journal.rollback_reason.clone().unwrap_or_default(),
                });
            }
            None => {}
        }
        // Its own restore point's opening state: given, or read from the
        // sequence where the journal names one, never taken twice.
        let mut own: Option<ScanState> = match folder.own {
            Some(own) => Some(own.clone()),
            None => self.own_state(&journal)?,
        };
        if journal.status == RestoreJournalStatus::Open {
            let reason = {
                let mut engine = Engine::new(
                    self,
                    locks,
                    RestoreFolder {
                        own: own.as_ref(),
                        ..folder
                    },
                )?;
                let (judgment, kept, _) = engine.judgment(true)?;
                let foreign = judgment
                    .first_foreign()
                    .map(|(path, why)| format!("{path}: {why}"));
                // A temporary that is someone's whose path holds something
                // waits for the person: with nothing foreign, neither
                // completed nor rolled back (row 23, the completion
                // refusing to write); with a path foreign, the rest rolled
                // back and the journal left unsettled.
                let _ = kept;
                foreign
            };
            let reason = match reason {
                Some(reason) => Some(reason),
                None if own.is_none() && journal.own_point_id.is_some() => Some(
                    "its own restore point holds nothing to put the folder back from".to_owned(),
                ),
                // Held to step 6's rule by the completion, which writes
                // nothing its own point could not put back.
                None if own.is_none() => match spans.take_own(&journal, locks)? {
                    Ok(state) => {
                        own = Some(state);
                        None
                    }
                    Err(why) => Some(why),
                },
                None => None,
            };
            let reason = match reason {
                Some(reason) => reason,
                None => {
                    let folder = RestoreFolder {
                        own: own.as_ref(),
                        ..folder
                    };
                    match self.complete_restore(locks, folder)? {
                        Completion::Written => {
                            return self.settled_written(locks, folder, spans);
                        }
                        Completion::Unsettled { held, why } => {
                            return Ok(Settled::Unsettled { held, why });
                        }
                        Completion::Stopped(stopped) => {
                            format!("{}: {}", stopped.path, stopped.why)
                        }
                        Completion::Refused { reason } => reason,
                    }
                }
            };
            self.begin_restore_rollback(&journal, &reason)?;
        }
        self.settle_rolling_back(
            locks,
            RestoreFolder {
                own: own.as_ref(),
                ..folder
            },
            spans,
        )
    }

    fn settled_written(
        &self,
        locks: &FolderLocks,
        folder: RestoreFolder<'_>,
        spans: &mut dyn RestoreSpans,
    ) -> WorkspaceResult<Settled> {
        if !self.remove_restore_staging(locks, folder.journal)? {
            return Ok(Settled::Unsettled {
                held: Vec::new(),
                why: "a staging directory could not be emptied".into(),
            });
        }
        let journal = rows::journal(&self.db.reader()?, folder.journal.id)?.ok_or_else(|| {
            super::super::WorkspaceError::NotFound {
                what: "restore journal",
                id: folder.journal.id.to_string(),
            }
        })?;
        if let Some(own) = journal.own_point_id
            && self.point_open(own)?
        {
            spans.close(&journal, own, &folder.written(), locks)?;
        }
        rows::change_journal_alone(
            &self.writer,
            journal.id,
            &JournalChange::FolderOutcome(FolderOutcome::Written),
        )?;
        Ok(Settled::Written)
    }

    fn settle_rolling_back(
        &self,
        locks: &FolderLocks,
        folder: RestoreFolder<'_>,
        spans: &mut dyn RestoreSpans,
    ) -> WorkspaceResult<Settled> {
        let mut journal =
            rows::journal(&self.db.reader()?, folder.journal.id)?.ok_or_else(|| {
                super::super::WorkspaceError::NotFound {
                    what: "restore journal",
                    id: folder.journal.id.to_string(),
                }
            })?;
        // A rollback that follows its own point's close is recorded in a
        // restore point of its own, opened before its first write and reused
        // by a later start (rows 13 and 21).
        if let Some(own) = journal.own_point_id
            && !self.point_open(own)?
            && journal.rollback_point_id.is_none()
        {
            spans.take_around_rollback(&journal, locks)?;
            journal = rows::journal(&self.db.reader()?, journal.id)?.ok_or_else(|| {
                super::super::WorkspaceError::NotFound {
                    what: "restore journal",
                    id: folder.journal.id.to_string(),
                }
            })?;
        }
        let rollback = self.roll_back_restore(locks, folder)?;
        if !rollback.settled() {
            return Ok(Settled::Unsettled {
                why: rollback
                    .held
                    .first()
                    .map(|held| held.why.clone())
                    .or_else(|| {
                        rollback
                            .failed
                            .first()
                            .map(|failed| format!("{}: {}", failed.path, failed.why))
                    })
                    .unwrap_or_default(),
                held: rollback.held,
            });
        }
        if !self.remove_restore_staging(locks, &journal)? {
            return Ok(Settled::Unsettled {
                held: Vec::new(),
                why: "a staging directory could not be emptied".into(),
            });
        }
        let point = journal
            .rollback_point_id
            .or(journal.own_point_id)
            .filter(|point| self.point_open(*point).unwrap_or(false));
        if let Some(point) = point {
            spans.close(&journal, point, &folder.put_back(), locks)?;
        }
        let journal = rows::change_journal_alone(
            &self.writer,
            journal.id,
            &JournalChange::FolderOutcome(FolderOutcome::PutBack),
        )?;
        Ok(Settled::PutBack {
            left: rollback.left,
            reason: journal.rollback_reason.unwrap_or_default(),
        })
    }

    /// The opening state of `journal`'s own restore point, read from the
    /// folder's sequence: `None` where it names none, or one whose scan
    /// stored nothing (recorded `NONE`) or whose state is gone.
    ///
    /// # Errors
    ///
    /// The store's error reading it.
    pub fn own_state(&self, journal: &RestoreJournal) -> WorkspaceResult<Option<ScanState>> {
        let Some(point_id) = journal.own_point_id else {
            return Ok(None);
        };
        let store = self
            .restore
            .as_deref()
            .ok_or_else(|| refused("this host keeps no restore store"))?;
        let reader = self.db.reader()?;
        let Some(point) = rows::point(&reader, point_id)? else {
            return Ok(None);
        };
        let Some(scan) = rows::scan(&reader, point.opened_scan_id)? else {
            return Ok(None);
        };
        if scan.state_digest.is_none() {
            return Ok(None);
        }
        match store.state_at(scan.workspace_id, scan.seq) {
            Ok(state) => Ok(Some(std::sync::Arc::unwrap_or_clone(state.state))),
            Err(oath_store::StoreError::NotFound { .. }) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Whether the restore point `point_id` is open still.
    fn point_open(&self, point_id: RestorePointId) -> WorkspaceResult<bool> {
        Ok(rows::point(&self.db.reader()?, point_id)?
            .is_some_and(|point| point.status == RestorePointStatus::Open))
    }
}

/// Sync the directory `path` of the folder at `root`, held as `held`, and
/// say so.
fn synced(root: &Path, path: &str, held: &OwnedFd) -> std::io::Result<()> {
    handles::sync_held(held)?;
    #[cfg(feature = "fault-injection")]
    observed::step(root, &Step::Synced(path.to_owned()));
    let _ = (root, path);
    Ok(())
}

/// Probe a staging directory's filesystem: `probe.a` made and renamed to
/// `probe.b` with `RENAME_NOREPLACE`, then removed. A refusal of the flag is
/// why the restore is refused; a name standing at `probe.b` is never replaced.
fn probe(tree: &Tree, held: &OwnedFd, path: &str) -> WorkspaceResult<Result<(), String>> {
    let made = rustix::fs::openat(
        held,
        PROBE_A,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(std::io::Error::from)?;
    drop(made);
    match probe_rename(tree, held, path) {
        Ok(()) => {
            rustix::fs::unlinkat(held, PROBE_B, AtFlags::empty()).map_err(std::io::Error::from)?;
            Ok(Ok(()))
        }
        Err(errno @ (Errno::INVAL | Errno::NOSYS | Errno::NOTSUP)) => {
            let _ = rustix::fs::unlinkat(held, PROBE_A, AtFlags::empty());
            let at = parent_of(path);
            Ok(Err(format!(
                "the filesystem at {} refuses to rename without replacing ({}), so a restore there \
                 cannot be made without a window; nothing was written",
                if at.is_empty() {
                    "the folder's root"
                } else {
                    at
                },
                std::io::Error::from(errno)
            )))
        }
        Err(errno) => {
            let _ = rustix::fs::unlinkat(held, PROBE_A, AtFlags::empty());
            Err(std::io::Error::from(errno).into())
        }
    }
}

fn probe_rename(tree: &Tree, held: &OwnedFd, path: &str) -> Result<(), Errno> {
    // The probe's rename, its journal open and nothing archived or written:
    // an `error` here stands for a filesystem that refuses the flag
    // (`restore.exchange_probed`).
    oath_core::failpoint!(
        "restore.exchange_probed",
        at = tree.subject("restore", Path::new(path)),
        |_injected: oath_core::failpoint::Injected| Errno::INVAL
    );
    let _ = (tree, path);
    handles::rename_noreplace(held, PROBE_A, held, PROBE_B)
}

/// The tops a restore's staging directories are made at: the folder's
/// root, and the top of each other mount within the folder that a path it
/// writes lies under, by the kernel's mount table, a bind mount of the
/// folder's own filesystem among them.
fn needed_tops(folder: &Path, planned: &[Planned<'_>]) -> Vec<String> {
    let mut tops = vec![String::new()];
    for (point, _) in super::plan::mounts_within(folder) {
        let within = format!("{point}/");
        if planned
            .iter()
            .any(|planned| planned.path.starts_with(&within))
            && !tops.contains(&point)
        {
            tops.push(point);
        }
    }
    tops
}

/// Refuse a written path a restore may never write: a `.git` or a `.oath` at
/// any depth, which `check_workspace_path` refuses with any path that is not
/// one of a folder; a path with a component named as the restore's staging
/// directories are, `staging`, at or under one of them wherever they stand, and
/// refused before the first is recorded as after; an entry of a kind it never
/// writes; a file whose content was not kept. The store refuses a journal's
/// path that is no workspace path when it records it; this holds a plan to the
/// same rule.
fn check(path: &str, entry: &PlanEntry, staging: &str) -> WorkspaceResult<()> {
    check_workspace_path(path)
        .map_err(|_| refused("a restore writes a path of the folder, never a .git or a .oath"))?;
    if path.split('/').any(|name| name == staging) {
        return Err(refused("a restore never writes in its staging directories"));
    }
    for state in [&entry.now, &entry.becomes].into_iter().flatten() {
        if matches!(state.kind, EntryKind::Other | EntryKind::Secret) {
            return Err(refused(
                "a restore never writes an entry of another kind or a secret path",
            ));
        }
    }
    if let Some(becomes) = &entry.becomes
        && becomes.kind == EntryKind::File
        && becomes.digest.is_none()
    {
        return Err(refused(
            "a restore writes a file only from its kept content",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // A plan's path is refused before anything is made where it lies in a
    // `.git` or a `.oath`, is no path of the folder, lies at or under a staging
    // directory, is of a kind no restore writes, or is a file whose content was
    // not kept.
    #[test]
    fn a_path_no_restore_writes_is_refused_by_the_check() {
        use oath_core::restore::RestoreDisposition;
        let entry = |kind: EntryKind, digest: bool| PlanEntry {
            path: String::new(),
            disposition: RestoreDisposition::Restore,
            writer: None,
            now: None,
            becomes: Some(EntryState {
                kind,
                mode: Some(0o644),
                size: Some(1),
                digest: digest.then(|| super::super::super::manifest::hash_bytes(b"x")),
                link_target: None,
                identity: None,
                not_kept: None,
            }),
            not_kept: None,
            instruction: false,
            note: None,
        };
        let file = entry(EntryKind::File, true);
        let staging = ".oath-restore.restore_1";
        assert!(check("src/a.txt", &file, staging).is_ok());
        assert!(
            check(".oath-restore.restore_2/a", &file, staging).is_ok(),
            "another restore's name is a file of the folder's"
        );
        for path in [
            ".git/config",
            "sub/.git",
            ".oath/policy.toml",
            "sub/.oath/state",
            "a/../b",
            "/abs",
            ".oath-restore.restore_1",
            "mnt/.oath-restore.restore_1/new.0",
            "deep/in/.oath-restore.restore_1",
        ] {
            assert!(check(path, &file, staging).is_err(), "{path}");
        }
        for kind in [EntryKind::Other, EntryKind::Secret] {
            assert!(check("a", &entry(kind, true), staging).is_err(), "{kind:?}");
        }
        assert!(
            check("a", &entry(EntryKind::File, false), staging).is_err(),
            "a file whose content was not kept"
        );
    }

    // The probe renames with `RENAME_NOREPLACE`, so a name standing at its
    // second name is never replaced, and is refused as the store's error rather
    // than taken for a filesystem's refusal.
    #[test]
    fn a_probe_never_replaces_what_stands_at_its_second_name() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(PROBE_B), "someone's\n").unwrap();
        let tree = Tree::open(dir.path()).unwrap();
        let Way::Held(held) = tree.held_directory("").unwrap() else {
            panic!("the root");
        };
        assert!(probe(&tree, &held, ".oath-restore.restore_x").is_err());
        assert_eq!(
            std::fs::read_to_string(dir.path().join(PROBE_B)).unwrap(),
            "someone's\n"
        );
        assert!(!dir.path().join(PROBE_A).exists(), "its own probe removed");
        std::fs::remove_file(dir.path().join(PROBE_B)).unwrap();
        assert_eq!(
            probe(&tree, &held, ".oath-restore.restore_x").unwrap(),
            Ok(())
        );
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "nothing left"
        );
    }

    // A temporary's name says its role and its path, one spelling for each, and
    // nothing else is read as one.
    #[test]
    fn a_temporarys_name_says_its_role_and_its_path_and_nothing_else_does() {
        assert_eq!(read_name("probe.a"), Named::Probe);
        assert_eq!(read_name("probe.b"), Named::Probe);
        assert_eq!(read_name("new.0"), Named::Temporary(Role::New, 0));
        assert_eq!(read_name("old.12"), Named::Temporary(Role::Old, 12));
        assert_eq!(read_name("back.3"), Named::Temporary(Role::Back, 3));
        assert_eq!(read_name("undone.4"), Named::Temporary(Role::Undone, 4));
        for name in [
            "new.01", "new.", "new", "old.1x", "probe.c", "x.1", "new.-1", "NEW.1",
        ] {
            assert_eq!(read_name(name), Named::Unknown, "{name}");
        }
        for role in [Role::New, Role::Old, Role::Back, Role::Undone] {
            assert_eq!(
                read_name(&temporary_name(role, 7)),
                Named::Temporary(role, 7)
            );
        }
    }
}
