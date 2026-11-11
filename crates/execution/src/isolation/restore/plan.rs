//! The plan: what a restore would do with each path, and why, read from
//! the spans' change lists and from the folder now, changing nothing.
//!
//! # The rule, path by path
//!
//! For each path any span of the target names, the spans that changed it
//! are taken oldest to newest. Each span's `found` must be the previous
//! span's `left`, or the path changed between them and is `CHANGED_SINCE`,
//! the gap named. Every writer of the path in those spans must be one of
//! the session's own (`FILE_TOOL`, `CHANGE_SET`, `PROCESS`, `RESTORE`), or
//! the path is `NOT_THE_AGENTS`. Then what the folder holds now is
//! compared with the newest span's `left`, and the path is put back to the
//! oldest span's `found`: `RESTORE`, or `ALREADY` where it is there now,
//! or `CHANGED_SINCE` where someone changed it since. A path no change list
//! names is never in a plan, whatever it is now: a change list never names
//! a path one of its span's scans did not reach ('s contract), so what a span
//! did not reach is never put back, nor taken for one it added or deleted.
//!
//! # What else each path is judged
//!
//! From the same walk of the folder now ([`FolderLook`]), which reads it as
//! a restore point's scan reads it and stores and records nothing: a path
//! named to be left (`LEFT`); within a directory Git takes as a repository,
//! or making one (`REPOSITORY`), by the names the file tools judge one by;
//! a secret path, a content not kept, a path the walk did not reach
//! (`NOT_KEPT`); a classified path or an editor's settings (`PROTECTED`); a
//! present content the restore's own restore point could not keep
//! (`NOT_REDOABLE`); and a directory it would remove, or change in kind,
//! that holds anything it does not remove (`NOT_EMPTIED`), a `.git` or a
//! `.oath` the walk passes by among it. Then a path whose directory would
//! not stand as one is left, since nothing can be put back under it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use oath_core::artifact::ContentDigest;
use oath_core::ids::{RestorePointId, WorkspaceId};
use oath_core::restore::{
    ChangeListEntry, ChangeWriter, EntryKind, EntryState, LeftOutDirectory, NotKept, PlanEntry,
    PlanNames, RestoreCoverage, RestoreDisposition, RestorePlan,
};
use oath_core::workspace::{FileChange, FileChangeKind};
use oath_store::restore::ScanState;

use super::{FolderLocks, IgnoreJudgment, RestoreScan, ScanRequest};

/// The most bytes of a plan's unified difference, the rest counted.
///
/// **Provisional**, number: within the answer's frame, the rest of
/// `approval.inspect`'s 256 KiB bound left to the entries.
pub const MAX_PLAN_DIFF_BYTES: usize = 128 * 1024;

/// One span of a target, as a plan reads it: its restore point, how the
/// plan names it to the person, and its change list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanSpan {
    /// Its restore point.
    pub point_id: RestorePointId,
    /// How the plan names it: its turn, or the restore whose own span it
    /// is.
    pub label: String,
    /// What it changed, each change with who could have made it.
    pub changes: Vec<ChangeListEntry>,
}

/// A walk of the folder now, as a restore point's scan walks it, storing,
/// recording and remembering nothing (step 2).
#[derive(Debug, Clone)]
pub struct FolderLook {
    /// Every entry it reached, each a scan would record so.
    pub state: ScanState,
    /// Whether its walk stopped at a bound before it reached the whole
    /// folder.
    pub cut: bool,
    /// How much of the folder it reached.
    pub coverage: RestoreCoverage,
    /// How many paths it did not keep, by reason.
    pub not_kept: BTreeMap<NotKept, u64>,
    /// The directories it left out.
    pub left_out: Vec<LeftOutDirectory>,
    /// Whether Git judged what the folder ignores.
    pub ignore: IgnoreJudgment,
    /// Every `.git` and `.oath` it passed by, as every walk does, by path.
    pub skipped: BTreeSet<String>,
    /// Every directory it was asked to pass by and met.
    pub passed: BTreeSet<String>,
    /// Every regular file with more than one name, by path.
    pub linked: BTreeSet<String>,
    /// How many files it read: every other was judged unchanged by its
    /// identity and times.
    pub read: u64,
}

impl FolderLook {
    pub(crate) fn of(scan: RestoreScan) -> Self {
        let cut = scan.cut();
        Self {
            state: scan.state,
            cut,
            coverage: scan.coverage,
            not_kept: scan.not_kept,
            left_out: scan.left_out,
            ignore: scan.ignore,
            skipped: scan.skipped,
            passed: scan.passed,
            linked: scan.linked,
            read: scan.read,
        }
    }

    /// What stands at `path` now, as the walk reached it.
    #[must_use]
    pub fn now(&self, path: &str) -> Now<'_> {
        if let Some(entry) = self.state.get(path) {
            return Now::At(entry);
        }
        // A `.git`, a `.oath` or a directory passed by on request, or a
        // path within one: what stands there the walk did not look at.
        if self.skipped.contains(path) || self.passed.contains(path) {
            return Now::Unknown(NotKept::OtherKind);
        }
        let mut at = path;
        loop {
            let Some((parent, _)) = at.rsplit_once('/') else {
                // At the folder's root, whose listing a walk cut short may
                // not have finished.
                return if self.cut {
                    Now::Unknown(NotKept::PastBound)
                } else {
                    Now::Absent
                };
            };
            if let Some(entry) = self.state.get(parent) {
                return match (entry.kind, entry.not_kept) {
                    // Under a directory entered and listed whole: absent.
                    (EntryKind::Directory, None) => Now::Absent,
                    // Under a directory not entered, and why.
                    (EntryKind::Directory | EntryKind::Secret, Some(why)) => Now::Unknown(why),
                    // Under something that is no directory: nothing can be.
                    _ => Now::Absent,
                };
            }
            if self.skipped.contains(parent) || self.passed.contains(parent) {
                return Now::Unknown(NotKept::OtherKind);
            }
            at = parent;
        }
    }
}

/// What stands at a path now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Now<'a> {
    /// Nothing: the walk listed its directory whole and found none, or its
    /// directory is no directory.
    Absent,
    /// This entry.
    At(&'a EntryState),
    /// The walk did not reach it, and why.
    Unknown(NotKept),
}

impl<'a> Now<'a> {
    const fn entry(self) -> Option<&'a EntryState> {
        match self {
            Self::At(entry) => Some(entry),
            Self::Absent | Self::Unknown(_) => None,
        }
    }
}

/// What judges a path besides its spans and the folder: whether a root
/// classifies it as protected, an editor's settings among it; whether it
/// is a secret path; and whether it is a project instruction file.
pub struct PathJudge<'a> {
    /// A classified path or an editor's settings (`PROTECTED`).
    pub protected: &'a dyn Fn(&str) -> bool,
    /// A secret path, never put back.
    pub secret: &'a dyn Fn(&str) -> bool,
    /// A project instruction file, marked in the plan.
    pub instruction: &'a dyn Fn(&str) -> bool,
}

impl std::fmt::Debug for PathJudge<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PathJudge").finish_non_exhaustive()
    }
}

/// Whether `writer` is one of the session's own: a change by one is put back, a
/// change by any other is left unless named.
#[must_use]
pub const fn own_writer(writer: ChangeWriter) -> bool {
    matches!(
        writer,
        ChangeWriter::FileTool
            | ChangeWriter::ChangeSet
            | ChangeWriter::Process
            | ChangeWriter::Restore
    )
}

/// Whether two entries, either absent, stand as one ([`EntryState::stands_as`]).
fn same(a: Option<&EntryState>, b: Option<&EntryState>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => a.stands_as(b),
        _ => false,
    }
}

fn is_directory(entry: Option<&EntryState>) -> bool {
    entry.is_some_and(|entry| entry.kind == EntryKind::Directory)
}

/// The words for who could have made a change, in a plan's note.
const fn writer_words(writer: ChangeWriter) -> &'static str {
    match writer {
        ChangeWriter::FileTool => "the agent's file tools",
        ChangeWriter::ChangeSet => "a change set the agent published",
        ChangeWriter::Process => "a process of the session",
        ChangeWriter::Restore => "a restore",
        ChangeWriter::PersonPublish => "a change set the person published",
        ChangeWriter::OtherSession => "another session",
        ChangeWriter::Host => "the host, giving back a directory's mode",
        ChangeWriter::None => "the person, or a program outside the host",
    }
}

/// The first directory, `.` for the folder itself, that putting `path`
/// back would leave a directory Git takes as a repository while it changes
/// something within it (`REPOSITORY`): judged as the file tools judge a write
/// (`super::super::handles::Resolved::repository_written`), from what the walk
/// of the folder now found in each directory on the way and from what the plan
/// would write, by the names Git takes a directory for a repository by: a
/// `HEAD`, with `objects` and `refs`, or with a `commondir`.
fn repository_written(look: &FolderLook, path: &str, writes: &BTreeSet<&str>) -> Option<String> {
    let parts: Vec<&str> = path.split('/').collect();
    (0..parts.len()).find_map(|depth| {
        let directory = parts[..depth].join("/");
        let present = |name: &str| {
            let at = if directory.is_empty() {
                name.to_owned()
            } else {
                format!("{directory}/{name}")
            };
            look.state.get(&at).is_some() || writes.contains(at.as_str())
        };
        let holds =
            present("HEAD") && ((present("objects") && present("refs")) || present("commondir"));
        holds.then(|| {
            if directory.is_empty() {
                ".".to_owned()
            } else {
                directory
            }
        })
    })
}

/// Why the restore's own restore point could not keep what stands at a
/// path now, which a restore writing over it or removing it would lose for
/// good (`NOT_REDOABLE`): a content not kept, or anything but a directory,
/// a file or a link.
fn unredoable(now: Option<&EntryState>) -> Option<NotKept> {
    let now = now?;
    match now.kind {
        EntryKind::Directory => None,
        EntryKind::Other => Some(NotKept::OtherKind),
        EntryKind::File | EntryKind::Link | EntryKind::Secret => now.not_kept,
    }
}

/// The disposition of one path whose spans, oldest first, are `changes`.
#[allow(clippy::too_many_lines)]
fn judge_path(
    path: &str,
    changes: &[(&PlanSpan, &ChangeListEntry)],
    look: &FolderLook,
    names: &PlanNames,
    judge: &PathJudge<'_>,
    writes: &BTreeSet<&str>,
) -> PlanEntry {
    let (_, first) = changes[0];
    let (last_span, last) = changes[changes.len() - 1];
    let found = first.found.as_ref();
    let left = last.left.as_ref();
    let now = look.now(path);
    let mut entry = PlanEntry {
        path: path.to_owned(),
        disposition: RestoreDisposition::Restore,
        writer: None,
        now: now.entry().cloned(),
        becomes: found.cloned(),
        not_kept: None,
        instruction: (judge.instruction)(path),
        note: None,
    };
    let leave = |entry: &mut PlanEntry, disposition: RestoreDisposition, note: Option<String>| {
        entry.disposition = disposition;
        entry.note = note;
    };
    if names.leave.contains(path) {
        leave(&mut entry, RestoreDisposition::Left, None);
        return entry;
    }
    if let Some(repository) = repository_written(look, path, writes) {
        let within = if repository == "." {
            "the folder itself, which Git takes as a repository".to_owned()
        } else {
            format!("{repository}, which Git takes as a repository")
        };
        leave(
            &mut entry,
            RestoreDisposition::Repository,
            Some(format!("within {within}")),
        );
        return entry;
    }
    let secret_kind = [found, left, now.entry()]
        .into_iter()
        .flatten()
        .any(|entry| entry.kind == EntryKind::Secret);
    if secret_kind || (judge.secret)(path) {
        entry.not_kept = Some(NotKept::Secret);
        leave(
            &mut entry,
            RestoreDisposition::NotKept,
            Some("a secret path, which is never put back".to_owned()),
        );
        return entry;
    }
    if let Now::Unknown(why) = now {
        entry.not_kept = Some(why);
        leave(
            &mut entry,
            RestoreDisposition::NotKept,
            Some("the walk of the folder now did not reach it".to_owned()),
        );
        return entry;
    }
    if let Some(why) = found.and_then(|found| found.not_kept) {
        entry.not_kept = Some(why);
        leave(
            &mut entry,
            RestoreDisposition::NotKept,
            Some(format!(
                "what {} found there was not kept",
                first_label(changes)
            )),
        );
        return entry;
    }
    // A directory the restore would remove or change in kind, whose
    // contents the walk did not enter: what it holds is not known.
    if let Some(dir) = now.entry()
        && dir.kind == EntryKind::Directory
        && let Some(why) = dir.not_kept
        && !is_directory(found)
    {
        entry.not_kept = Some(why);
        leave(
            &mut entry,
            RestoreDisposition::NotKept,
            Some("the walk of the folder now did not enter it".to_owned()),
        );
        return entry;
    }
    if same(now.entry(), found) {
        leave(&mut entry, RestoreDisposition::Already, None);
        return entry;
    }
    let overwrite = names.overwrite.contains(path);
    let include = names.include.contains(path);
    // Unbroken: each span found what the one before it left.
    for pair in changes.windows(2) {
        let ((before, earlier), (after, later)) = (pair[0], pair[1]);
        if !same(later.found.as_ref(), earlier.left.as_ref()) && !overwrite {
            leave(
                &mut entry,
                RestoreDisposition::ChangedSince,
                Some(format!(
                    "changed between {} and {}, while no span of the session ran",
                    before.label, after.label
                )),
            );
            return entry;
        }
    }
    // Only the session's own.
    for (span, change) in changes {
        if !own_writer(change.writer) && !include {
            entry.writer = Some(change.writer);
            leave(
                &mut entry,
                RestoreDisposition::NotTheAgents,
                Some(format!(
                    "changed in {} by {}",
                    span.label,
                    writer_words(change.writer)
                )),
            );
            return entry;
        }
    }
    if !same(now.entry(), left) && !overwrite {
        leave(
            &mut entry,
            RestoreDisposition::ChangedSince,
            Some(format!("changed since {} left it", last_span.label)),
        );
        return entry;
    }
    if (judge.protected)(path) && !include {
        leave(&mut entry, RestoreDisposition::Protected, None);
        return entry;
    }
    // An entry of another kind (a FIFO, a socket, a device) is never
    // written, whatever is named (as the milestone's amends the plan): a scan
    // records one by its kind alone, with no identity and no mode, so no look
    // before a write could tell it from one put there after the plan.
    if now.entry().is_some_and(|now| now.kind == EntryKind::Other) {
        entry.not_kept = Some(NotKept::OtherKind);
        leave(
            &mut entry,
            RestoreDisposition::NotRedoable,
            Some(
                "an entry of another kind stands there now, which no look before a write can \
                 judge: never written, and --overwrite cannot reach it"
                    .to_owned(),
            ),
        );
        return entry;
    }
    if let Some(why) = unredoable(now.entry()) {
        entry.not_kept = Some(why);
        if !overwrite {
            leave(
                &mut entry,
                RestoreDisposition::NotRedoable,
                Some("what stands there now could not be kept to put back on a redo".to_owned()),
            );
            return entry;
        }
        entry.note = Some(
            "named to be overwritten: what stands there now is not kept, and no redo or \
             rollback can put it back"
                .to_owned(),
        );
    }
    if changes
        .iter()
        .any(|(_, change)| change.writer == ChangeWriter::Process)
    {
        entry.writer = Some(ChangeWriter::Process);
        entry.note.get_or_insert_with(|| {
            "changed while a process of this session ran with the folder writable: a person's \
             edit then is put back with it unless named to be left"
                .to_owned()
        });
    }
    entry
}

/// How the plan names the oldest span of a path's.
fn first_label<'a>(changes: &[(&'a PlanSpan, &ChangeListEntry)]) -> &'a str {
    &changes[0].0.label
}

/// Whether a plan's entry removes what stands at its path now, a
/// directory, or changes it into something else.
fn removes_directory(entry: &PlanEntry) -> bool {
    entry.written() && is_directory(entry.now.as_ref()) && !is_directory(entry.becomes.as_ref())
}

/// `NOT_EMPTIED`: a directory the plan would remove, or change into a file or a
/// link, while the folder now holds something under it the plan does not
/// remove, is left, the directory and everything under it, the plan naming how
/// many it holds and the first by path.
fn not_emptied(entries: &mut BTreeMap<String, PlanEntry>, look: &FolderLook) {
    let removing: Vec<String> = entries
        .values()
        .filter(|entry| removes_directory(entry))
        .map(|entry| entry.path.clone())
        .collect();
    // In any order: what each directory holds is every path under it the
    // plan does not remove, however deep, so a directory left inside
    // another holds that one in turn, and each directory's own note names
    // what it holds itself.
    for directory in removing {
        let within = format!("{directory}/");
        let removed = |path: &str| {
            entries
                .get(path)
                .is_some_and(|entry| entry.written() && entry.becomes.is_none())
        };
        let mut holding: Vec<&str> = look
            .state
            .iter()
            .map(|(path, _)| path)
            .filter(|path| path.starts_with(&within) && !removed(path))
            .chain(
                look.skipped
                    .iter()
                    .chain(&look.passed)
                    .map(String::as_str)
                    .filter(|path| path.starts_with(&within)),
            )
            .collect();
        if holding.is_empty() {
            continue;
        }
        holding.sort_unstable();
        let note = format!(
            "holds {} the restore does not remove, the first {}",
            holding.len(),
            holding[0]
        );
        for entry in entries.values_mut() {
            if entry.path == directory {
                entry.disposition = RestoreDisposition::NotEmptied;
                entry.note = Some(note.clone());
            } else if entry.path.starts_with(&within) && entry.written() {
                entry.disposition = RestoreDisposition::NotEmptied;
                entry.note = Some(format!("left with {directory}"));
            }
        }
    }
}

/// A path the plan would write whose directory would not stand as a
/// directory once the plan is made, left as `CHANGED_SINCE` and never
/// written, since nothing can be put back under it: judged shallowest
/// first, so a directory left leaves what was to be made in it.
fn without_directory(entries: &mut BTreeMap<String, PlanEntry>, look: &FolderLook) {
    let paths: Vec<String> = entries.keys().cloned().collect();
    for path in paths {
        let entry = &entries[&path];
        if !entry.written() || entry.becomes.is_none() {
            continue;
        }
        let parts: Vec<&str> = path.split('/').collect();
        let missing = (1..parts.len())
            .map(|n| parts[..n].join("/"))
            .find(|directory| {
                let stands = match entries.get(directory) {
                    Some(planned) if planned.written() => is_directory(planned.becomes.as_ref()),
                    Some(planned) => is_directory(planned.now.as_ref()),
                    None => is_directory(look.now(directory).entry()),
                };
                !stands
            });
        if let Some(directory) = missing {
            let entry = entries.get_mut(&path).expect("listed");
            entry.disposition = RestoreDisposition::ChangedSince;
            entry.note = Some(format!(
                "{directory} would not stand as a directory, so nothing is put back under it"
            ));
        }
    }
}

/// What a plan does with each path the spans `spans` changed, newest span
/// first, given what the folder holds now (`look`), the names the person
/// gave and what judges a path besides (module documentation). Pure: it
/// reads only what it is given, in path order.
#[must_use]
pub fn plan_paths(
    spans: &[PlanSpan],
    look: &FolderLook,
    names: &PlanNames,
    judge: &PathJudge<'_>,
) -> Vec<PlanEntry> {
    let mut by_path: BTreeMap<&str, Vec<(&PlanSpan, &ChangeListEntry)>> = BTreeMap::new();
    for span in spans.iter().rev() {
        for change in &span.changes {
            by_path
                .entry(change.path.as_str())
                .or_default()
                .push((span, change));
        }
    }
    // What putting every path back would write: what may make a directory
    // a repository.
    let writes: BTreeSet<&str> = by_path
        .iter()
        .filter(|(_, changes)| changes[0].1.found.is_some())
        .map(|(path, _)| *path)
        .collect();
    let mut entries: BTreeMap<String, PlanEntry> = by_path
        .iter()
        .map(|(path, changes)| {
            (
                (*path).to_owned(),
                judge_path(path, changes, look, names, judge, &writes),
            )
        })
        .collect();
    not_emptied(&mut entries, look);
    without_directory(&mut entries, look);
    for entry in entries.values_mut() {
        if !entry.written() || entry.note.is_some() {
            continue;
        }
        if is_directory(entry.becomes.as_ref()) && entry.now.is_none() {
            entry.note = Some(
                "made again with its working files alone: a .git or a .oath it held, which \
                 no restore point keeps, does not come back"
                    .to_owned(),
            );
        } else if look.linked.contains(&entry.path) {
            entry.note =
                Some("has another name, which it no longer shares once it is put back".to_owned());
        }
    }
    entries.into_values().collect()
}

/// The digest a restore of `plan` is made at: BLAKE3 over its canonical form
/// ([`RestorePlan::digest_input`]), as every manifest, change set and dispatch
/// mark hashes.
#[must_use]
pub fn plan_digest(plan: &RestorePlan) -> ContentDigest {
    super::super::manifest::hash_bytes(&plan.digest_input())
}

/// What a plan of one folder asks of the host's walk of it.
#[derive(Debug, Clone)]
pub struct FolderPlanRequest {
    /// The walk of the folder now: its root, its bounds and the person's
    /// `include` and `exclude`, as a restore point's scan of it.
    pub look: ScanRequest,
    /// More directories the walk passes by, by their paths in the folder,
    /// beside every staging directory of the folder's restores and its
    /// overlaps' that may still stand, which the walk passes by whatever is
    /// asked (as the milestone's builds it).
    pub pass_by: Vec<String>,
    /// The target's spans, newest first.
    pub spans: Vec<PlanSpan>,
    /// The names the person gave.
    pub names: PlanNames,
    /// The project instruction file names the host reads.
    pub instruction_names: Vec<String>,
    /// Whether the plan carries the unified difference of the text files
    /// it would write.
    pub diff: bool,
}

/// What the host's walk of one folder gives a plan.
#[derive(Debug, Clone)]
pub struct FolderPlan {
    /// Every path's disposition, in path order.
    pub entries: Vec<PlanEntry>,
    /// The folder's filesystem, by the type the kernel's mount table names.
    pub filesystem: Option<String>,
    /// Whether a filesystem the restore writes on may refuse it.
    pub may_be_refused: bool,
    /// What the person is told of the folder's filesystems and of the walk.
    pub notes: Vec<String>,
    /// The unified difference, when asked, to its bound.
    pub diff: Option<String>,
    /// How many bytes of it are past its bound.
    pub diff_omitted: u64,
    /// The walk of the folder now.
    pub look: FolderLook,
}

/// The mount points within `folder`, each relative to it and with the type
/// the kernel's mount table names (`/proc/self/mountinfo`): a restore
/// writing on one writes on that filesystem.
pub(super) fn mounts_within(folder: &Path) -> Vec<(String, String)> {
    std::fs::read_to_string("/proc/self/mountinfo")
        .map(|table| mounts_in(&table, folder))
        .unwrap_or_default()
}

/// The mount points within `folder` a `mountinfo` table names, each with
/// its type ([`mounts_within`]).
fn mounts_in(table: &str, folder: &Path) -> Vec<(String, String)> {
    table
        .lines()
        .filter_map(|line| {
            let (head, tail) = line.split_once(" - ")?;
            let point = unescape(head.split_whitespace().nth(4)?);
            let kind = tail.split_whitespace().next()?.to_owned();
            let relative = Path::new(&point).strip_prefix(folder).ok()?;
            let relative = super::super::manifest::written(relative);
            (!relative.is_empty()).then_some((relative, kind))
        })
        .collect()
}

/// A `mountinfo` path, its spaces, tabs, newlines and backslashes written
/// as octal escapes.
fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'\\'
            && at + 4 <= bytes.len()
            && bytes[at + 1..at + 4].iter().all(u8::is_ascii_digit)
            && let Ok(value) = u8::from_str_radix(&field[at + 1..at + 4], 8)
        {
            out.push(value);
            at += 4;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether a filesystem a restore of `written` writes on may refuse it,
/// and what the plan says of them: the folder's own, whose type the mount table
/// names `folder`, and each mount within it, `mounts`, that a written path lies
/// on.
fn filesystems(
    folder: Option<&str>,
    mounts: &[(String, String)],
    written: &[&PlanEntry],
) -> (bool, Vec<String>) {
    let mut notes = Vec::new();
    let mut may_be_refused = folder.is_some_and(may_refuse);
    for (point, kind) in mounts {
        let within = format!("{point}/");
        if written
            .iter()
            .any(|entry| entry.path == *point || entry.path.starts_with(&within))
        {
            notes.push(format!(
                "the restore writes on another filesystem at {point}: {kind}"
            ));
            may_be_refused |= may_refuse(kind);
        }
    }
    if may_be_refused {
        notes.push(
            "a filesystem the restore writes on may refuse to rename without replacing, and \
             then the restore is refused with nothing written"
                .to_owned(),
        );
    }
    (may_be_refused, notes)
}

/// Whether a restore on the filesystem the mount table names `kind` may be
/// refused: a network's or a virtual machine's shared folder, or one through
/// FUSE, which may refuse `RENAME_NOREPLACE`.
fn may_refuse(kind: &str) -> bool {
    !matches!(
        oath_store::paths::judge_filesystem(kind),
        oath_store::paths::FilesystemVerdict::Local
    )
}

impl super::super::WorkspaceService {
    /// A walk of the folder `request` names, as a restore point's scan of
    /// it walks it, storing, recording and remembering nothing (step 2): under
    /// the folder's locks, taken and let go, so it reads no half-published
    /// folder.
    ///
    /// # Errors
    ///
    /// As [`Self::look_folder_holding`], and as [`Self::lock_folder`].
    pub fn look_folder(
        &self,
        request: &ScanRequest,
        pass_by: &[String],
    ) -> super::super::WorkspaceResult<FolderLook> {
        let locks = self.lock_folder(request.workspace_id)?;
        self.look_folder_holding(&locks, request, pass_by)
    }

    /// As [`Self::look_folder`], under `locks` already held: for a
    /// restore's verification of its plan.
    ///
    /// # Errors
    ///
    /// Returns [`super::super::WorkspaceError::Refused`] for a workspace
    /// that is no folder's root, for locks that are not the folder's, and
    /// for a service with no restore store; and the walk's I/O error that
    /// stopped it.
    pub fn look_folder_holding(
        &self,
        locks: &FolderLocks,
        request: &ScanRequest,
        pass_by: &[String],
    ) -> super::super::WorkspaceResult<FolderLook> {
        let (folder, host_parts) = self.scanned_folder(locks, request.workspace_id)?;
        let host = super::Host {
            db: &self.db,
            store: host_parts.0,
            git: self.git.as_ref(),
            secrets: host_parts.1,
            cache_dir: &self.restore_cache,
        };
        // The directories asked for, and every staging directory of the
        // folder's restores and its overlaps' that may still stand (as the
        // milestone's amends the walk).
        let mut pass_by: BTreeSet<String> = pass_by.iter().cloned().collect();
        pass_by.extend(self.staging_passed_by(request.workspace_id, &folder)?);
        let scan = super::run(
            &host,
            &folder,
            None,
            request,
            super::Walking::Look,
            &pass_by,
        )?;
        Ok(FolderLook::of(scan))
    }

    /// What a restore of the folder would do with each path the spans of
    /// `request` changed, read from them and from a walk of the folder now,
    /// changing nothing: the walk under the folder's locks, `held` where the
    /// caller holds them; each path judged ([`plan_paths`]) by what its root
    /// classifies, its secret paths and the host's instruction file names; the
    /// folder's filesystem and each mount within it the plan writes on; and,
    /// when asked, the unified difference of the text files it would write, to
    /// its bound.
    ///
    /// # Errors
    ///
    /// As [`Self::look_folder_holding`], and as [`Self::lock_folder`].
    pub fn plan_folder(
        &self,
        request: &FolderPlanRequest,
        held: Option<&FolderLocks>,
    ) -> super::super::WorkspaceResult<FolderPlan> {
        let taken;
        let locks = match held {
            Some(locks) => locks,
            None => {
                taken = self.lock_folder(request.look.workspace_id)?;
                &taken
            }
        };
        let look = self.look_folder_holding(locks, &request.look, &request.pass_by)?;
        let (folder, (store, secrets)) = self.scanned_folder(locks, request.look.workspace_id)?;
        let classified = self.classified(request.look.workspace_id);
        let secret_judge = std::cell::RefCell::new(crate::secret_paths::SecretJudge::new(secrets));
        let protected = |path: &str| classified.classifies(path);
        let secret = |path: &str| secret_judge.borrow_mut().is_secret(path);
        let instruction = |path: &str| {
            let leaf = path.rsplit('/').next().unwrap_or(path);
            request.instruction_names.iter().any(|name| name == leaf)
        };
        let judge = PathJudge {
            protected: &protected,
            secret: &secret,
            instruction: &instruction,
        };
        let entries = plan_paths(&request.spans, &look, &request.names, &judge);
        let filesystem = oath_store::paths::filesystem_type(&folder).ok();
        let written: Vec<&PlanEntry> = entries.iter().filter(|entry| entry.written()).collect();
        let (may_be_refused, mut notes) =
            filesystems(filesystem.as_deref(), &mounts_within(&folder), &written);
        if look.coverage != RestoreCoverage::Whole {
            notes.push(
                "the walk of the folder now did not reach all of it: a path it did not reach \
                 is not put back"
                    .to_owned(),
            );
        }
        let (diff, diff_omitted) = if request.diff {
            let (text, omitted) = difference(&folder, store, &written);
            (Some(text), omitted)
        } else {
            (None, 0)
        };
        Ok(FolderPlan {
            entries,
            filesystem,
            may_be_refused,
            notes,
            diff,
            diff_omitted,
            look,
        })
    }

    /// The folder a restore point's scan of `workspace_id` walks, under
    /// `locks`, with the restore store and the secret paths it judges by.
    #[allow(clippy::type_complexity)]
    fn scanned_folder(
        &self,
        locks: &FolderLocks,
        workspace_id: WorkspaceId,
    ) -> super::super::WorkspaceResult<(
        std::path::PathBuf,
        (
            &std::sync::Arc<oath_store::restore::RestoreStore>,
            std::sync::Arc<crate::secret_paths::SecretRules>,
        ),
    )> {
        let store = self
            .restore
            .as_ref()
            .ok_or_else(|| super::super::refused("this host keeps no restore store"))?;
        if !locks.folders().contains(&workspace_id) {
            return Err(super::super::refused("a walk holds its own folder's locks"));
        }
        let workspace = self.live(workspace_id)?;
        let folder = match (&workspace.parent_workspace_id, &workspace.host_path) {
            (None, Some(path)) => std::path::PathBuf::from(path),
            _ => {
                return Err(super::super::refused(
                    "a restore is planned in a folder's root alone",
                ));
            }
        };
        let secrets = self.secrets_of(&workspace)?;
        Ok((folder, (store, secrets)))
    }

    /// Whether `workspace_id`'s root classifies `path` as protected, an
    /// editor's settings among it whatever its policy files say: a path a
    /// restore does not write while another session's process runs with the
    /// folder writable, though the person included it.
    #[must_use]
    pub fn classifies(&self, workspace_id: WorkspaceId, path: &str) -> bool {
        self.classified(workspace_id).classifies(path)
    }

    /// What `workspace_id`'s root classifies as protected, an editor's
    /// settings among it whatever its policy files say.
    fn classified(&self, workspace_id: WorkspaceId) -> crate::protected::ClassifiedPaths {
        self.classifications
            .as_ref()
            .map_or_else(crate::protected::ClassifiedPaths::none, |classifications| {
                classifications.classified(workspace_id)
            })
    }
}

/// The unified difference of the text files `written` would write, each
/// whole file in turn, until [`MAX_PLAN_DIFF_BYTES`], and the bytes of the
/// rest: what stands now read from the folder through handles, what it
/// becomes from the restore store. A file either side of which is not text
/// is not shown.
///
/// A file whose path holds a control character, a line feed above all, is
/// counted among the bytes not shown and never written into the text: its path
/// stands raw in the difference's headers, where a line feed in it would begin
/// a header of the path's choosing, another file's or one outside the folder,
/// in what an editor shows the person before they choose Restore. The plan's
/// entries still name it, revealed.
fn difference(
    folder: &Path,
    store: &oath_store::restore::RestoreStore,
    written: &[&PlanEntry],
) -> (String, u64) {
    let mut text = String::new();
    let (mut omitted, mut unshown) = (0u64, 0u64);
    for entry in written {
        fn file(state: Option<&EntryState>) -> Option<&EntryState> {
            state.filter(|state| state.kind == EntryKind::File && state.digest.is_some())
        }
        let (was, becomes) = (file(entry.now.as_ref()), file(entry.becomes.as_ref()));
        if was.is_none() && becomes.is_none() {
            continue;
        }
        let before = match was {
            Some(state) => match super::scan::read_again(folder, &entry.path, state.size) {
                Ok(Some(bytes)) => Some(bytes),
                _ => continue,
            },
            None => None,
        };
        let after = match becomes.and_then(|state| state.digest.as_ref()) {
            Some(digest) => match store.read(digest) {
                Ok(bytes) => Some(bytes),
                Err(_) => continue,
            },
            None => None,
        };
        let text_only = |bytes: &Option<Vec<u8>>| {
            bytes
                .as_ref()
                .is_none_or(|bytes| std::str::from_utf8(bytes).is_ok())
        };
        if !text_only(&before) || !text_only(&after) {
            continue;
        }
        let change = FileChange {
            path: entry.path.clone(),
            kind: match (&before, &after) {
                (None, _) => FileChangeKind::Added,
                (_, None) => FileChangeKind::Deleted,
                _ => FileChangeKind::Modified,
            },
            base_hash: None,
            target_hash: None,
            executable: None,
            content_artifact_id: None,
        };
        let one = super::super::diff::unified(&[super::super::diff::DiffInput {
            change: &change,
            before: before.as_deref(),
            after: after.as_deref(),
        }]);
        if entry.path.chars().any(char::is_control) {
            unshown += one.len() as u64;
        } else if omitted == 0 && text.len() + one.len() <= MAX_PLAN_DIFF_BYTES {
            text.push_str(&one);
        } else {
            omitted += one.len() as u64;
        }
    }
    (text, omitted + unshown)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each mount point within the folder is read from the kernel's mount table,
    // its escaped spaces read back, with the type the table names; the folder's
    // own mount, and one beside it, are not within it.
    #[test]
    fn a_mount_within_the_folder_is_read_from_the_table() {
        let table = "22 1 0:21 / / rw - ext4 /dev/root rw\n\
                     36 22 0:32 / /home/me/work rw - ext4 /dev/root rw\n\
                     40 36 0:40 / /home/me/work/shared\\040folder rw shared:7 - nfs4 host:/x rw\n\
                     41 36 0:41 / /home/me/work/vault rw - fuse.gocryptfs vault rw\n\
                     42 22 0:42 / /home/me/workbench rw - nfs4 host:/y rw\n";
        assert_eq!(
            mounts_in(table, Path::new("/home/me/work")),
            vec![
                ("shared folder".to_owned(), "nfs4".to_owned()),
                ("vault".to_owned(), "fuse.gocryptfs".to_owned()),
            ]
        );
        assert_eq!(unescape("a\\040b\\134c"), "a b\\c");
        assert_eq!(
            unescape("a\\04"),
            "a\\04",
            "a short escape is kept as it is"
        );
    }

    // As the milestone's amends it: what stands at a path now that the
    // restore's own restore point could not keep makes writing over it
    // NOT_REDOABLE, an entry of another kind among them. The plan leaves such
    // an entry before it asks, so this holds the rule where moving that check
    // would leave it alone.
    #[test]
    fn what_the_restores_own_point_cannot_keep_is_unredoable() {
        let state = |kind, not_kept| EntryState {
            kind,
            mode: None,
            size: None,
            digest: None,
            link_target: None,
            identity: None,
            not_kept,
        };
        assert_eq!(unredoable(None), None);
        assert_eq!(unredoable(Some(&state(EntryKind::Directory, None))), None);
        assert_eq!(
            unredoable(Some(&state(EntryKind::Other, None))),
            Some(NotKept::OtherKind)
        );
        assert_eq!(unredoable(Some(&state(EntryKind::File, None))), None);
        assert_eq!(
            unredoable(Some(&state(EntryKind::File, Some(NotKept::TooLarge)))),
            Some(NotKept::TooLarge)
        );
        assert_eq!(
            unredoable(Some(&state(EntryKind::Link, Some(NotKept::Unreadable)))),
            Some(NotKept::Unreadable)
        );
    }

    fn written(path: &str) -> PlanEntry {
        PlanEntry {
            path: path.to_owned(),
            disposition: RestoreDisposition::Restore,
            writer: None,
            now: None,
            becomes: None,
            not_kept: None,
            instruction: false,
            note: None,
        }
    }

    // A plan names each other filesystem within the folder it writes on, and
    // says a restore may be refused where the folder's own, or one it writes
    // on, may refuse a rename that replaces nothing; a mount it writes nothing
    // on is not its concern.
    #[test]
    fn a_plan_says_which_filesystems_it_writes_on_may_refuse_it() {
        let shared = written("shared/a.txt");
        let local = written("src/lib.rs");
        let mounts = vec![
            ("shared".to_owned(), "nfs4".to_owned()),
            ("cache".to_owned(), "fuse.sshfs".to_owned()),
        ];
        let (refused, notes) = filesystems(Some("ext4"), &mounts, &[&shared, &local]);
        assert!(refused);
        assert!(
            notes.iter().any(|n| n.contains("at shared: nfs4")),
            "{notes:?}"
        );
        assert!(!notes.iter().any(|n| n.contains("cache")), "{notes:?}");
        assert!(notes.iter().any(|n| n.contains("may refuse")), "{notes:?}");
        let (refused, notes) = filesystems(Some("ext4"), &mounts, &[&local]);
        assert!(!refused && notes.is_empty(), "{notes:?}");
        let (refused, _) = filesystems(Some("virtiofs"), &[], &[&local]);
        assert!(refused, "the folder's own");
        let (refused, _) = filesystems(None, &[], &[&local]);
        assert!(!refused);
    }

    // A network's or a virtual machine's shared folder, and one through FUSE,
    // may refuse a rename that replaces nothing; a local filesystem does not.
    #[test]
    fn a_shared_or_fuse_filesystem_may_refuse_a_restore() {
        for kind in ["nfs4", "cifs", "9p", "virtiofs", "fuse.sshfs", "fuseblk"] {
            assert!(may_refuse(kind), "{kind}");
        }
        for kind in ["ext4", "btrfs", "xfs", "tmpfs"] {
            assert!(!may_refuse(kind), "{kind}");
        }
    }
}
