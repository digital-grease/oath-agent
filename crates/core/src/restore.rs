//! Undo of a root agent's edits: restore points, a folder's scans and the
//! restore journal.
//!
//! A **restore point** records one span of a root agent's work in its
//! folder: taken by a scan when the span begins, before its first operation,
//! and closed by a scan when it ends, what changed between being the span's,
//! each change with who could have made it. A **scan** is one in a folder's
//! sequence, its state, whole or a difference from the scan before, kept in
//! the restore store and never as an artifact. A **restore journal** is what a
//! person's restore needs in order to be completed or rolled back after an
//! interruption, as a [`crate::workspace::PublishJournal`] is for a publish.
//!
//! These are the records and their closed vocabularies, and the rules that make
//! a record hold together. Nothing here scans, stores, plans or restores:
//! `oath-execution` scans, plans and restores, and `oath-store` keeps the
//! state.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::artifact::ContentDigest;
use crate::error::DomainError;
use crate::ids::{
    ArtifactId, CheckpointId, PrincipalId, RestoreId, RestorePointId, SessionId, TurnId,
    WorkspaceId, WorkspaceScanId,
};
use crate::time::Timestamp;
use crate::workspace::check_workspace_path;

/// The most directories a restore point names as left out of it, the
/// largest first.
///
/// **Provisional**, number: ten are enough for a person to `include` or
/// `exclude` the ones that matter, and a longer list hides the first.
pub const MAX_LEFT_OUT_NAMED: usize = 10;

/// The longest link target a scan records, in bytes.
///
/// **Provisional**, number: `PATH_MAX`, beyond which no system call takes it.
pub const MAX_LINK_TARGET_BYTES: usize = 4096;

/// The prefix of a restore's staging directory's name,
/// `.oath-restore.<journal>`: every temporary a restore makes lives in one,
/// made at the folder's root and at the top of each other mount within the
/// folder it writes on.
pub const STAGING_PREFIX: &str = ".oath-restore.";

/// The name of restore `id`'s staging directories, wherever each is made.
#[must_use]
pub fn staging_name(id: RestoreId) -> String {
    format!("{STAGING_PREFIX}{id}")
}

/// The most characters a journal's `rollback_reason` holds, the event's
/// bound on the same words (`RestoreRolledBack::REASON_CHARS`).
///
/// **Provisional**: a reason names the path that changed, the archive's
/// failure or the disk's reason, in the host's words, never a file's
/// content; a thousand characters hold any of them.
pub const MAX_ROLLBACK_REASON_CHARS: usize = 1000;

/// The permission bits a scan records and a restore may give back: the
/// owner's, the group's and others' read, write and search or execute, and
/// the set-user, set-group and sticky bits, which a scan records and a
/// restore never sets. Never the file type's bits.
pub const PERMISSION_BITS: u32 = 0o7777;

/// How long a host waits, for a plan or a restore asked just after a root
/// turn ended, for the turn's span to be closed, since the close's scan
/// runs right after `turn.completed` and a plan asked before it would be
/// refused. Only a span the host itself has still to close is waited for: one a
/// turn that runs or waits holds, or one a host that stopped left, is refused
/// at once. The shell and the editor ask again for this long after a turn they
/// saw end, as they did before the host waited.
///
/// **Provisional**, number for the clients' retry: a steady-state close takes
/// well under a second and a large folder's first scan a few; a refusal that is
/// not the span's, asked so soon after a turn, is said this much later.
pub const SPAN_CLOSE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Why a restore point was taken. Restore point reasons, a closed list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RestorePointReason {
    /// A root turn began: its first span.
    TurnStarted,
    /// A root turn resumed after a wait: a span after its first.
    TurnResumed,
    /// A restore's own span, what the restore changed, which a redo puts
    /// back.
    Restore,
}

/// Where a restore point is. Restore point states, a closed list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RestorePointStatus {
    /// Its span is under way, or a dead host left it open.
    Open,
    /// Its span ended and its changes are recorded.
    Closed,
    /// Past retention: its row and its counts kept, its change list gone.
    Expired,
}

/// How much of the folder a restore point, or a scan, holds. Coverage, a closed
/// list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RestoreCoverage {
    /// Every entry the walk reached, each kept or not kept by rule.
    Whole,
    /// A bound stopped it, or Git could not judge: what it did not reach or
    /// judge is named.
    Partial,
    /// Nothing could be stored or recorded, and the span ran.
    None,
}

/// How a restore point was closed. Restore point closings, a closed list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RestorePointClosedBy {
    /// Its turn waited: `turn.waiting`.
    Waited,
    /// Its turn ended, or the restore whose span it is wrote everything:
    /// `turn.completed` or the restore's last write.
    Ended,
    /// A dead host left it open, and the next start closed it, the folder
    /// perhaps changed while no host ran.
    Recovery,
}

/// Where a scan's state is. Scan states, a closed list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WorkspaceScanStatus {
    /// Its state is in the restore store.
    Kept,
    /// Its state went with retention; its row stays, since events name it.
    Expired,
}

/// What a scan's entry is. Entry kinds, a closed list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EntryKind {
    /// A directory: its permission bits.
    Directory,
    /// A regular file: its content's digest, size, bits and identity.
    File,
    /// A symbolic link: its target's text, never followed.
    Link,
    /// A FIFO, a socket, a device, or a name that is not UTF-8: its path
    /// alone, never kept.
    Other,
    /// A secret path: its path and identity alone, never its content or its
    /// digest.
    Secret,
}

/// Why a path's content was not kept. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NotKept {
    /// A file larger than 64 MiB.
    TooLarge,
    /// A secret path.
    Secret,
    /// What Git ignores past the set rule: a large ignored directory, or past
    /// the aggregate bound.
    Ignored,
    /// A path the person's `[undo] exclude` leaves.
    Excluded,
    /// Anything but a directory, a file or a link, or a name the host's own
    /// temporaries use.
    OtherKind,
    /// A file its owner cannot read, or a directory that cannot be listed
    /// or entered.
    Unreadable,
    /// A file that would not hold still while it was read.
    Changing,
    /// Past the walk's bounds: its entries, its bytes or its time.
    PastBound,
    /// Past the folder's bound of present content.
    FolderBound,
    /// The disk below the store's floor.
    DiskFloor,
    /// Git could not judge whether it is ignored, and it was not kept under
    /// the rule that stands in for Git.
    IgnoreUnanswered,
}

impl NotKept {
    /// Whether a directory may be named as left out for this reason: a
    /// large ignored one, with the `include` line that would keep it, or one
    /// past the folder's or the walk's bound, with the `exclude` line that
    /// would leave it.
    #[must_use]
    pub const fn names_a_directory_left_out(self) -> bool {
        matches!(self, Self::Ignored | Self::FolderBound | Self::PastBound)
    }
}

/// Who could have made a change, judged for the restore point's own session at
/// its close. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ChangeWriter {
    /// The session's root agent's `patch`.
    FileTool,
    /// A publish the session's agent made.
    ChangeSet,
    /// One of the session's processes with the folder writable, or its
    /// kernel while an execution of it ran.
    Process,
    /// A restore's own write, in its own span.
    Restore,
    /// A publish the person made.
    PersonPublish,
    /// Another session of the host, or one deleted in the span.
    OtherSession,
    /// A directory mode the host's quarantine gave back.
    Host,
    /// None of these: the person, or a program outside the host.
    None,
}

/// What a restore does with one path. A plan's dispositions, a closed list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RestoreDisposition {
    /// Put back to the entry the span found.
    Restore,
    /// At it already; nothing written.
    Already,
    /// Changed since the span left it; left unless named.
    ChangedSince,
    /// Changed in the span by none of the session's own writers; left
    /// unless named.
    NotTheAgents,
    /// A classified path or an editor's settings; left unless named.
    Protected,
    /// Within a directory Git takes as a repository, or making one; never
    /// written.
    Repository,
    /// Its content was not kept, or a scan did not reach or keep it; never
    /// written.
    NotKept,
    /// Its present content cannot be kept by the restore's own restore
    /// point, so no rollback or redo could put it back; left unless named.
    NotRedoable,
    /// The person named it to be left; never written.
    Left,
    /// A directory the restore would remove, or change into a file or a
    /// link, while the folder holds something under it the restore does not
    /// remove: left, with everything under it; never written.
    NotEmptied,
}

/// What a restore undoes, and what it names. Targets, a closed list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum RestoreTarget {
    /// Undo a turn, and every later one of the session's history.
    Turn {
        /// The turn, the session's own or one it inherited.
        turn_id: TurnId,
    },
    /// Restore to before a turn: the same set, named by the turn the folder
    /// and the conversation go back to before.
    Before {
        /// The turn.
        turn_id: TurnId,
    },
    /// Redo: a restore's own span reversed.
    Restore {
        /// The restore redone.
        restore_id: RestoreId,
    },
}

/// Where a restore is. Restore journal states, a closed list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RestoreJournalStatus {
    /// Its archive, its writes or its fork may be under way.
    Open,
    /// Its rollback decided and recorded, before the first rollback write,
    /// so a host killed during it continues it rather than judging the
    /// folder as a restore going forward: a rollback once begun is only ever
    /// continued.
    RollingBack,
    /// The folder put back, and the conversation continued in its fork or,
    /// for a redo, in the original brought back.
    Completed,
    /// Every path it wrote put back, and no fork made.
    RolledBack,
}

impl RestoreJournalStatus {
    /// Whether a journal in it is **unsettled**, `OPEN` or `ROLLING_BACK`:
    /// one a restore or recovery may still write for, of which a folder has
    /// at most one, and which holds the folder and every recorded folder
    /// overlapping it.
    #[must_use]
    pub const fn unsettled(self) -> bool {
        matches!(self, Self::Open | Self::RollingBack)
    }
}

/// What recovery's folder half did with an open restore, recorded on its
/// journal so the next start does not judge the folder again. Folder outcomes,
/// a closed list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FolderOutcome {
    /// Every path written as the plan gives it.
    Written,
    /// Every path the restore wrote put back as its own restore point
    /// found it.
    PutBack,
}

macro_rules! every {
    ($ty:ty => $($variant:ident),+ $(,)?) => {
        impl $ty {
            /// Every member, for exhaustive vocabulary checks.
            #[must_use]
            pub const fn all() -> &'static [Self] {
                &[$(Self::$variant),+]
            }
        }
    };
}

every!(RestorePointReason => TurnStarted, TurnResumed, Restore);
every!(RestorePointStatus => Open, Closed, Expired);
every!(RestoreCoverage => Whole, Partial, None);
every!(RestorePointClosedBy => Waited, Ended, Recovery);
every!(WorkspaceScanStatus => Kept, Expired);
every!(EntryKind => Directory, File, Link, Other, Secret);
every!(NotKept => TooLarge, Secret, Ignored, Excluded, OtherKind, Unreadable, Changing,
    PastBound, FolderBound, DiskFloor, IgnoreUnanswered);
every!(ChangeWriter => FileTool, ChangeSet, Process, Restore, PersonPublish, OtherSession,
    Host, None);
every!(RestoreDisposition => Restore, Already, ChangedSince, NotTheAgents, Protected,
    Repository, NotKept, NotRedoable, Left, NotEmptied);
every!(RestoreJournalStatus => Open, RollingBack, Completed, RolledBack);
every!(FolderOutcome => Written, PutBack);

/// A regular file's identity as the host saw it: what lets the next scan
/// reuse its digest and content without reading it. The host's alone, never
/// shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct FileIdentity {
    /// The device it is on.
    pub device: u64,
    /// Its inode.
    pub inode: u64,
    /// Its size in bytes.
    pub size: u64,
    /// Its modification time, in nanoseconds since the epoch.
    pub modified_nanos: i64,
    /// Its change time, the kernel's, in nanoseconds since the epoch: moved
    /// by every change to the file and settable by no unprivileged process.
    pub changed_nanos: i64,
}

/// One entry as a scan recorded it, without its path: what a scan state
/// holds for a path, and what a change list holds as the entry a span found
/// and the entry it left.
///
/// Built by the scan alone; [`EntryState::validate`] holds what each kind
/// carries, so a secret's digest or a link's mode can never be stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct EntryState {
    /// What it is.
    pub kind: EntryKind,
    /// Its permission bits ([`PERMISSION_BITS`]): a directory's and a
    /// file's, never a link's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// A file's size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// A file's content digest, BLAKE3, the digest every manifest, change
    /// set and dispatch mark writes: present for a file whose content was
    /// kept, and never for a secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<ContentDigest>,
    /// A link's target's text, at most [`MAX_LINK_TARGET_BYTES`], never
    /// followed or resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
    /// A file's identity, the host's alone, never shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<FileIdentity>,
    /// Why its content was not kept, when it was not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_kept: Option<NotKept>,
}

impl EntryState {
    /// Whether `other` is this entry unchanged, as a span's scans judge a
    /// change: the same kind, mode, size, content, link target and reason it
    /// was not kept; and, for a file or a secret whose content was not kept,
    /// the same identity, so a change to one is seen though it is never
    /// restored. A file rewritten with the same content and bits is unchanged.
    #[must_use]
    pub fn same_as(&self, other: &Self) -> bool {
        if self.kind != other.kind
            || self.mode != other.mode
            || self.size != other.size
            || self.digest != other.digest
            || self.link_target != other.link_target
            || self.not_kept != other.not_kept
        {
            return false;
        }
        self.digest.is_some()
            || !matches!(self.kind, EntryKind::File | EntryKind::Secret)
            || self.identity == other.identity
    }

    /// Whether `other` stands where this entry stood, as a plan compares
    /// what a span found, what it left and what the folder holds now: the same
    /// kind, mode, size and link target; the same content where both were kept;
    /// and where either was not, for a file or a secret, the same identity.
    /// Unlike [`Self::same_as`], why a content was not kept is no difference,
    /// since a walk that stores nothing and a scan that met a bound record the
    /// one file alike by its identity.
    #[must_use]
    pub fn stands_as(&self, other: &Self) -> bool {
        if self.kind != other.kind
            || self.mode != other.mode
            || self.size != other.size
            || self.link_target != other.link_target
        {
            return false;
        }
        match (&self.digest, &other.digest) {
            (Some(a), Some(b)) => a == b,
            _ => {
                !matches!(self.kind, EntryKind::File | EntryKind::Secret)
                    || (self.identity.is_some() && self.identity == other.identity)
            }
        }
    }

    /// Refuse an entry that carries what its kind cannot: a secret's digest,
    /// a link's mode, a file whose kept content has no digest, a target too
    /// long for any system call, bits beyond the permission bits.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), DomainError> {
        let fail = |reason| {
            Err(DomainError::Malformed {
                field: "restore_entry",
                reason,
            })
        };
        if self.mode.is_some_and(|mode| mode & !PERMISSION_BITS != 0) {
            return fail("a mode is permission bits alone");
        }
        // A secret is the one kind whose not-kept reason is fixed, and the
        // one reason that is a kind: no stored record holds a secret's hash.
        if (self.kind == EntryKind::Secret) != (self.not_kept == Some(NotKept::Secret)) {
            return fail("a secret path is kind SECRET and not kept as SECRET, both or neither");
        }
        let (mode, size, digest, link) = (
            self.mode.is_some(),
            self.size.is_some(),
            self.digest.is_some(),
            self.link_target.is_some(),
        );
        match self.kind {
            EntryKind::Directory => {
                if !mode || size || digest || link || self.identity.is_some() {
                    return fail("a directory carries its mode alone");
                }
            }
            EntryKind::File => {
                if !mode || !size || link {
                    return fail("a file carries its mode and size, and no link target");
                }
                if self.not_kept.is_none() && !digest {
                    return fail("a file whose content was kept carries its digest");
                }
            }
            EntryKind::Link => {
                if mode || size || digest || self.identity.is_some() {
                    return fail("a link carries its target alone");
                }
                match &self.link_target {
                    Some(target) if !target.is_empty() && !target.contains('\0') => {
                        if target.len() > MAX_LINK_TARGET_BYTES {
                            return Err(DomainError::TooLarge {
                                field: "restore_entry.link_target",
                                limit: MAX_LINK_TARGET_BYTES as u64,
                                actual: target.len() as u64,
                            });
                        }
                    }
                    _ => return fail("a link carries a target, never empty or with a NUL"),
                }
            }
            EntryKind::Other => {
                if digest || link || self.not_kept != Some(NotKept::OtherKind) {
                    return fail("anything else is never kept, as OTHER_KIND");
                }
            }
            EntryKind::Secret => {
                if mode || size || digest || link {
                    return fail("a secret path carries its identity alone");
                }
            }
        }
        Ok(())
    }
}

/// One path of a scan's state, as the restore store keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ScanEntry {
    /// The path, relative to the folder, as the walk reached it through
    /// real directories: never within `.git` or `.oath`.
    pub path: String,
    /// What the scan recorded of it.
    #[serde(flatten)]
    pub state: EntryState,
}

impl ScanEntry {
    /// Refuse an entry at a path no scan could record, or one that does not
    /// hold together ([`EntryState::validate`]).
    ///
    /// # Errors
    ///
    /// As [`check_workspace_path`] and [`EntryState::validate`].
    pub fn validate(&self) -> Result<(), DomainError> {
        check_workspace_path(&self.path)?;
        self.state.validate()
    }
}

/// One path a span changed, in its restore point's change list: the entry the
/// span found, the entry it left, and who could have made the change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ChangeListEntry {
    /// The path, relative to the folder.
    pub path: String,
    /// What the scan that took the restore point recorded; absent for a
    /// path the span created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found: Option<EntryState>,
    /// What the scan that closed it recorded; absent for a path the span
    /// removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<EntryState>,
    /// Who could have made the change, judged once, at the close.
    pub writer: ChangeWriter,
}

impl ChangeListEntry {
    /// Refuse an entry that is no change: the same entry found and left, or
    /// neither.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`], or as [`check_workspace_path`]
    /// and [`EntryState::validate`].
    pub fn validate(&self) -> Result<(), DomainError> {
        check_workspace_path(&self.path)?;
        for state in self.found.iter().chain(&self.left) {
            state.validate()?;
        }
        if self.found == self.left {
            return Err(DomainError::Malformed {
                field: "change_list_entry",
                reason: "a change finds one entry and leaves another",
            });
        }
        Ok(())
    }
}

/// A span's changes counted, as its restore point keeps them once closed.
///
/// Each change counted once in each map: by the kind of the entry it left,
/// or for a removal the kind it found, and by its writer. **Provisional**:
/// "by kind and by writer" and no more; a change of kind is counted under what
/// it became, which is what a person undoing it sees go.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ChangeCounts {
    /// How many changes left, or for a removal found, each kind of entry.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_kind: BTreeMap<EntryKind, u64>,
    /// How many changes each writer could have made.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_writer: BTreeMap<ChangeWriter, u64>,
}

/// A directory a restore point left out, and why: a large ignored one, with the
/// `include` line that would keep it, or one past the folder's or the walk's
/// bound, with the `exclude` line that would leave it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct LeftOutDirectory {
    /// The directory, relative to the folder.
    pub path: String,
    /// Why: `IGNORED`, `FOLDER_BOUND` or `PAST_BOUND`.
    pub why: NotKept,
    /// Its entries, as far as the measure or the walk went.
    pub entries: u64,
    /// Its bytes, as far as the measure or the walk went.
    pub bytes: u64,
}

impl LeftOutDirectory {
    /// The `[undo]` line that would change it: for a large ignored directory,
    /// the `include` line that keeps it; for one past the folder's or the
    /// walk's bound, the `exclude` line that leaves it, so the rest of the
    /// folder fits. The path is written as a TOML basic string, every quote,
    /// backslash and control character escaped, so the line is safe to print
    /// and to paste into `config.toml`.
    #[must_use]
    pub fn line(&self) -> String {
        let key = match self.why {
            NotKept::Ignored => "include",
            _ => "exclude",
        };
        let glob = format!("{}/", self.path.trim_end_matches('/'));
        // JSON's string escapes are TOML's basic string's.
        let quoted = serde_json::to_string(&glob).unwrap_or_else(|_| "\"\"".to_owned());
        format!("{key} = [{quoted}]")
    }
}

/// One span of a root agent's work in its folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RestorePoint {
    /// Stable identity.
    pub id: RestorePointId,
    /// The folder, by its root workspace.
    pub workspace_id: WorkspaceId,
    /// The session whose line the span is in: for a restore's own span, the
    /// original's, the session an undo archives and a redo brings back.
    pub session_id: SessionId,
    /// The turn whose span it is; exactly one of this and `restore_id`.
    pub turn_id: Option<TurnId>,
    /// The restore whose own span it is; exactly one of this and `turn_id`.
    pub restore_id: Option<RestoreId>,
    /// Why it was taken.
    pub reason: RestorePointReason,
    /// Where it is.
    pub status: RestorePointStatus,
    /// How much of the folder it holds.
    pub coverage: RestoreCoverage,
    /// The scan that took it.
    pub opened_scan_id: WorkspaceScanId,
    /// The scan that closed it, set at its close.
    pub closed_scan_id: Option<WorkspaceScanId>,
    /// How it was closed, set at its close.
    pub closed_by: Option<RestorePointClosedBy>,
    /// A turn's first span: the runtime checkpoint before its message, or
    /// the latest earlier one when that could not be written.
    pub checkpoint_id: Option<CheckpointId>,
    /// Its changes counted by kind and by writer, set at its close.
    pub changes: Option<ChangeCounts>,
    /// Its change list in the restore store, set at its close and gone
    /// once it expires.
    pub changes_digest: Option<ContentDigest>,
    /// The directories it left out, at most [`MAX_LEFT_OUT_NAMED`], the
    /// largest first.
    pub left_out: Vec<LeftOutDirectory>,
    /// The other sessions whose turns ran in the folder, or in a folder
    /// overlapping it, during the span.
    pub overlapped_session_ids: Vec<SessionId>,
    /// When it was taken.
    pub taken_at: Timestamp,
    /// When it was closed.
    pub closed_at: Option<Timestamp>,
}

impl RestorePoint {
    /// Refuse a restore point that does not hold together: a span of a turn
    /// and of a restore, or of neither; a reason that names the other; a
    /// close half recorded; a change list on a span still open or on one
    /// expired; a checkpoint on any span but a turn's first.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] naming the rule, or
    /// [`DomainError::TooLarge`] for more directories left out than are
    /// named.
    pub fn validate(&self) -> Result<(), DomainError> {
        let fail = |reason| {
            Err(DomainError::Malformed {
                field: "restore_point",
                reason,
            })
        };
        if self.turn_id.is_some() == self.restore_id.is_some() {
            return fail("a restore point records one span of a turn or of a restore");
        }
        if (self.reason == RestorePointReason::Restore) != self.restore_id.is_some() {
            return fail("a restore's own span, and only it, is taken for RESTORE");
        }
        if self.checkpoint_id.is_some() && self.reason != RestorePointReason::TurnStarted {
            return fail("only a turn's first span names its checkpoint");
        }
        let open = self.status == RestorePointStatus::Open;
        if open != self.closed_at.is_none()
            || self.closed_at.is_none() != self.closed_scan_id.is_none()
            || self.closed_at.is_none() != self.closed_by.is_none()
        {
            return fail("a close records its scan, how it closed and when, all or none");
        }
        if open && (self.changes.is_some() || self.changes_digest.is_some()) {
            return fail("a span's changes are set at its close");
        }
        if self.status == RestorePointStatus::Expired && self.changes_digest.is_some() {
            return fail("an expired restore point's change list is gone");
        }
        if self.closed_scan_id == Some(self.opened_scan_id) {
            return fail("a restore point is closed by a scan other than the one that took it");
        }
        if self.left_out.len() > MAX_LEFT_OUT_NAMED {
            return Err(DomainError::TooLarge {
                field: "restore_point.left_out",
                limit: MAX_LEFT_OUT_NAMED as u64,
                actual: self.left_out.len() as u64,
            });
        }
        let mut named = BTreeSet::new();
        for directory in &self.left_out {
            check_workspace_path(&directory.path)?;
            if !directory.why.names_a_directory_left_out() {
                return fail("a directory is left out as IGNORED, FOLDER_BOUND or PAST_BOUND");
            }
            if !named.insert(directory.path.as_str()) {
                return fail("a directory left out is named once");
            }
        }
        let mut overlapped = BTreeSet::new();
        for session in &self.overlapped_session_ids {
            if *session == self.session_id || !overlapped.insert(*session) {
                return fail("an overlapping session is another, named once");
            }
        }
        Ok(())
    }
}

/// One scan in a folder's sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WorkspaceScan {
    /// Stable identity.
    pub id: WorkspaceScanId,
    /// The folder, by its root workspace.
    pub workspace_id: WorkspaceId,
    /// Its place in the folder's sequence, from 1.
    pub seq: u64,
    /// Whether its state is whole, or a difference from the scan before.
    pub whole: bool,
    /// Its state in the restore store; absent once expired, and for a scan
    /// that could store nothing.
    pub state_digest: Option<ContentDigest>,
    /// Where its state is.
    pub status: WorkspaceScanStatus,
    /// How much of the folder it holds.
    pub coverage: RestoreCoverage,
    /// How many paths it did not keep, by reason.
    pub not_kept: BTreeMap<NotKept, u64>,
    /// How many entries it recorded.
    pub entries: u64,
    /// The bytes of content it stored new.
    pub stored_bytes: u64,
    /// When it was taken.
    pub taken_at: Timestamp,
}

impl WorkspaceScan {
    /// Refuse a scan that does not hold together: a place before the first,
    /// a first that is a difference from nothing, a state kept for one
    /// expired, or none for a scan that stored one.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), DomainError> {
        let fail = |reason| {
            Err(DomainError::Malformed {
                field: "workspace_scan",
                reason,
            })
        };
        if self.seq == 0 {
            return fail("a folder's scans are numbered from 1");
        }
        if self.seq == 1 && !self.whole {
            return fail("a folder's first scan is whole");
        }
        match self.status {
            WorkspaceScanStatus::Expired if self.state_digest.is_some() => {
                fail("an expired scan's state is gone")
            }
            WorkspaceScanStatus::Kept
                if self.state_digest.is_none() && self.coverage != RestoreCoverage::None =>
            {
                fail("a kept scan that stored anything names its state")
            }
            _ => Ok(()),
        }
    }
}

/// What a person's restore needs in order to be completed or rolled back
/// after an interruption, as a [`crate::workspace::PublishJournal`] is a
/// publish's.
///
/// The paths it may write are recorded with it once, in the order a
/// temporary's name counts them (`restore_journal_paths`); whether each has
/// been written is read from the folder, so nothing is written to the
/// journal per path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RestoreJournal {
    /// Stable identity: the restore's.
    pub id: RestoreId,
    /// The session whose line holds the spans it reverses: the session an
    /// undo undoes, or for a redo the original, which it brings back; a redo
    /// archives the fork its target's journal names, never this session.
    pub session_id: SessionId,
    /// The folder, by its root workspace.
    pub workspace_id: WorkspaceId,
    /// The person who asked.
    pub requested_by: PrincipalId,
    /// What it undoes.
    pub target: RestoreTarget,
    /// The digest of the plan the person was shown, which it is made at.
    pub plan_digest: ContentDigest,
    /// The plan, stored whole.
    pub plan_artifact_id: ArtifactId,
    /// The restore points it undoes, newest first.
    pub point_ids: Vec<RestorePointId>,
    /// Its own span's restore point, once taken.
    pub own_point_id: Option<RestorePointId>,
    /// Recovery's folder half done, and how.
    pub folder_outcome: Option<FolderOutcome>,
    /// Its staging directories, each its path relative to the folder's
    /// root, recorded before it is made: the one place recovery looks for its
    /// temporaries, and what every scan of the folder passes by while one
    /// stands.
    pub staging: Vec<String>,
    /// Why it is rolling back, set with `ROLLING_BACK` and kept once it is
    /// `ROLLED_BACK`.
    pub rollback_reason: Option<String>,
    /// A second restore point of the restore, around a rollback that
    /// follows its own point's close, set in the same commit as that point's
    /// own rows.
    pub rollback_point_id: Option<RestorePointId>,
    /// The checkpoint the fork starts from; absent for a redo.
    pub checkpoint_id: Option<CheckpointId>,
    /// The session its completion creates, chosen at its start; absent for
    /// a redo.
    pub fork_session_id: Option<SessionId>,
    /// For a redo, the original it brings back.
    pub unarchive_session_id: Option<SessionId>,
    /// Where it is.
    pub status: RestoreJournalStatus,
    /// When it was opened.
    pub started_at: Timestamp,
    /// When it was closed.
    pub ended_at: Option<Timestamp>,
}

impl RestoreJournal {
    /// Whether it is a redo: a restore's own span reversed.
    #[must_use]
    pub const fn is_redo(&self) -> bool {
        matches!(self.target, RestoreTarget::Restore { .. })
    }

    /// Refuse a journal that does not hold together: an undo with no
    /// checkpoint or fork, a redo with either or with no session to bring
    /// back, an outcome its status contradicts, nothing undone, a rollback
    /// with no reason or a reason with no rollback, a staging directory not
    /// named for it, a restore point around a rollback that is no
    /// rollback's.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), DomainError> {
        let fail = |reason| {
            Err(DomainError::Malformed {
                field: "restore_journal",
                reason,
            })
        };
        if self.status.unsettled() != self.ended_at.is_none() {
            return fail("a journal ends exactly when it is settled");
        }
        // A rollback says why, from the commit that decides it on; a journal
        // never rolled back says nothing of one.
        match self.status {
            RestoreJournalStatus::Open | RestoreJournalStatus::Completed
                if self.rollback_reason.is_some() =>
            {
                return fail("only a rollback records why it rolls back");
            }
            RestoreJournalStatus::RollingBack if self.rollback_reason.is_none() => {
                return fail("a rollback is recorded with its reason");
            }
            _ => {}
        }
        if let Some(reason) = &self.rollback_reason {
            if reason.trim().is_empty() {
                return fail("a rollback's reason says something");
            }
            let chars = reason.chars().count();
            if chars > MAX_ROLLBACK_REASON_CHARS {
                return Err(DomainError::TooLarge {
                    field: "restore_journal.rollback_reason",
                    limit: MAX_ROLLBACK_REASON_CHARS as u64,
                    actual: chars as u64,
                });
            }
        }
        // A rollback once begun is only ever continued, and the folder it
        // puts back is never recorded written.
        match (self.status, self.folder_outcome) {
            (RestoreJournalStatus::RollingBack, Some(FolderOutcome::Written)) => {
                return fail("a rollback never stands with its folder recorded written");
            }
            (RestoreJournalStatus::Open, Some(FolderOutcome::PutBack)) => {
                return fail("a folder is put back only by a rollback recorded first");
            }
            _ => {}
        }
        let mut staged = BTreeSet::new();
        let name = staging_name(self.id);
        for staging in &self.staging {
            check_workspace_path(staging)?;
            if staging.rsplit('/').next() != Some(name.as_str()) {
                return fail("a staging directory is named for its restore");
            }
            if !staged.insert(staging.as_str()) {
                return fail("a staging directory is recorded once");
            }
        }
        if self.point_ids.is_empty() {
            return fail("a restore undoes at least one restore point");
        }
        let mut undone = BTreeSet::new();
        if !self.point_ids.iter().all(|id| undone.insert(*id)) {
            return fail("a restore point is undone once");
        }
        if self.own_point_id.is_some_and(|own| undone.contains(&own)) {
            return fail("a restore's own span is not among those it undoes");
        }
        if let Some(around) = self.rollback_point_id {
            if !matches!(
                self.status,
                RestoreJournalStatus::RollingBack | RestoreJournalStatus::RolledBack
            ) {
                return fail("a restore point around a rollback is a rollback's");
            }
            if self.own_point_id.is_none() || self.own_point_id == Some(around) {
                return fail("a rollback's restore point follows the restore's own, another");
            }
            if undone.contains(&around) {
                return fail("a rollback's restore point is not among those it undoes");
            }
        }
        if self.is_redo() {
            if self.checkpoint_id.is_some() || self.fork_session_id.is_some() {
                return fail("a redo forks nothing");
            }
            if self.unarchive_session_id.is_none() {
                return fail("a redo names the original it brings back");
            }
        } else {
            if self.checkpoint_id.is_none() || self.fork_session_id.is_none() {
                return fail("an undo names its checkpoint and its fork, chosen at its start");
            }
            if self.unarchive_session_id.is_some() {
                return fail("only a redo brings a session back");
            }
        }
        // A redo's journal is the original's, the session it brings back, so
        // only a fork must be another session.
        if self.fork_session_id == Some(self.session_id) {
            return fail("a fork is another session");
        }
        match (self.status, self.folder_outcome) {
            (RestoreJournalStatus::Completed, Some(FolderOutcome::PutBack))
            | (RestoreJournalStatus::RolledBack, Some(FolderOutcome::Written)) => {
                fail("a completed restore wrote its folder, and a rolled back one put it back")
            }
            _ => Ok(()),
        }
    }
}

/// The most operations a plan names of what cannot be undone, the rest
/// counted.
///
/// **Provisional**, number: a turn's outward calls are far fewer, and a long
/// list hides the first.
pub const MAX_CANNOT_UNDO_NAMED: usize = 50;

/// The paths a person named for a restore: to overwrite where they changed
/// since or cannot be redone, to include where the session's agent did not
/// change them or they are protected, and to leave whatever they would
/// otherwise be.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PlanNames {
    /// `--overwrite`: a `CHANGED_SINCE` or `NOT_REDOABLE` path written.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub overwrite: BTreeSet<String>,
    /// `--include`: a `NOT_THE_AGENTS` or `PROTECTED` path written.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub include: BTreeSet<String>,
    /// `--leave`: a path never written, whatever it would be.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub leave: BTreeSet<String>,
}

impl PlanNames {
    /// Refuse a name no path can be: each must be a workspace path.
    ///
    /// # Errors
    ///
    /// As [`check_workspace_path`].
    pub fn validate(&self) -> Result<(), DomainError> {
        for path in self
            .overwrite
            .iter()
            .chain(&self.include)
            .chain(&self.leave)
        {
            check_workspace_path(path)?;
        }
        Ok(())
    }
}

/// One path of a plan: what a restore would do with it and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PlanEntry {
    /// The path, relative to the folder.
    pub path: String,
    /// What the restore does with it.
    pub disposition: RestoreDisposition,
    /// Who could have made the change that leaves it, for `NOT_THE_AGENTS`;
    /// or `PROCESS`, for a path a process of the session ran writable over,
    /// the residual the plan names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer: Option<ChangeWriter>,
    /// What the folder holds there now; absent when nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now: Option<EntryState>,
    /// What it would be given: the entry the oldest undone span found,
    /// absent where the restore removes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub becomes: Option<EntryState>,
    /// Why a content was not kept, for `NOT_KEPT` and `NOT_REDOABLE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_kept: Option<NotKept>,
    /// Whether it is a project instruction file.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub instruction: bool,
    /// What the person is told of it besides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl PlanEntry {
    /// Whether the restore writes it: put back, as its disposition says or
    /// as the person named it.
    #[must_use]
    pub fn written(&self) -> bool {
        self.disposition == RestoreDisposition::Restore
    }
}

/// An operation of the undone spans whose effect reached beyond the folder,
/// which no restore undoes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct UndoneOperation {
    /// The operation.
    pub operation_id: crate::ids::OperationId,
    /// Its tool.
    pub tool: String,
    /// The capability it ran under that reached beyond the folder.
    pub capability: String,
}

/// What the archive of the session a restore archives ends, each by its
/// identity and the tool call that started it, never its command line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum ArchiveEnding {
    /// A background process.
    Process {
        /// The process.
        process_id: crate::ids::ProcessId,
        /// The tool call that started it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<crate::ids::OperationId>,
    },
    /// The session's Python kernel, saved first.
    Kernel {
        /// The kernel.
        kernel_id: crate::ids::KernelId,
    },
    /// A local server.
    Server {
        /// The server, by its integration.
        integration_id: crate::ids::ExtensionId,
    },
    /// A remote task, asked to cancel.
    RemoteTask {
        /// The remote task.
        remote_task_id: crate::ids::RemoteTaskId,
        /// The tool call that delegated it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<crate::ids::OperationId>,
    },
    /// A program agent's task, its program ended.
    ProgramTask {
        /// The program's task.
        program_task_id: crate::ids::ProgramTaskId,
        /// The tool call that delegated it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<crate::ids::OperationId>,
    },
}

/// Another process still running with the folder writable, which the
/// archive does not end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct WritableProcess {
    /// The process.
    pub process_id: crate::ids::ProcessId,
    /// The session it is of.
    pub session_id: SessionId,
}

/// What a restore would do, leave and ask, read from the restore points and
/// from the folder now, changing nothing: shown before a restore is made, which
/// is made only at its [`Self::digest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RestorePlan {
    /// The session a restore of it archives: the session undone, or for a
    /// redo the fork.
    pub session_id: SessionId,
    /// The folder, by its root workspace.
    pub workspace_id: WorkspaceId,
    /// What it undoes.
    pub target: RestoreTarget,
    /// The restore points it undoes, newest first.
    pub point_ids: Vec<RestorePointId>,
    /// The checkpoint the conversation forks from; absent for a redo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<CheckpointId>,
    /// The session holding that checkpoint: the session itself, or the
    /// ancestor whose turn it inherited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forks_from: Option<SessionId>,
    /// The turn the conversation and the folder go back to before: the
    /// target's, or an earlier one where its checkpoint was not written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns_before: Option<TurnId>,
    /// The names the person gave.
    #[serde(default)]
    pub names: PlanNames,
    /// Every path, in path order.
    pub entries: Vec<PlanEntry>,
    /// What it cannot undo: the undone spans' operations that reached
    /// beyond the folder, at most [`MAX_CANNOT_UNDO_NAMED`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cannot_undo: Vec<UndoneOperation>,
    /// How many more there were than are named.
    #[serde(default)]
    pub cannot_undo_unnamed: u64,
    /// What the archive ends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ending: Vec<ArchiveEnding>,
    /// Every other process still running with the folder writable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processes: Vec<WritableProcess>,
    /// Every other session whose turn ran in the folder during an undone
    /// span.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlapped: Vec<SessionId>,
    /// The folder's filesystem, by the type the kernel's mount table names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<String>,
    /// Whether a filesystem it writes on may refuse a restore.
    #[serde(default)]
    pub may_be_refused: bool,
    /// What the person is told plainly before they choose.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// The unified difference of the text files it would write, when asked,
    /// to its bound; never part of the digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
    /// How many bytes of the difference are past its bound.
    #[serde(default)]
    pub diff_omitted: u64,
    /// BLAKE3 over [`Self::digest_input`]: what a restore of it is made
    /// at.
    pub digest: ContentDigest,
}

/// One path as a plan's digest covers it.
#[derive(Serialize)]
struct DigestEntry<'a> {
    path: &'a str,
    disposition: RestoreDisposition,
    #[serde(skip_serializing_if = "Option::is_none")]
    now: Option<&'a EntryState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    becomes: Option<&'a EntryState>,
}

/// What a plan's digest covers.
#[derive(Serialize)]
struct DigestInput<'a> {
    form: u32,
    target: &'a RestoreTarget,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkpoint_id: Option<CheckpointId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    forks_from: Option<SessionId>,
    overwrite: &'a BTreeSet<String>,
    include: &'a BTreeSet<String>,
    leave: &'a BTreeSet<String>,
    entries: Vec<DigestEntry<'a>>,
}

impl RestorePlan {
    /// The bytes its digest is taken over, canonical JSON: its target, the
    /// checkpoint and the session the conversation forks from, the names the
    /// person gave to overwrite, include and leave, and each path's
    /// disposition, its entry now and the entry it would be given, in path
    /// order whatever order the entries are held in. Nothing else: not how the
    /// plan is listed, nor its notes, its difference or what it says cannot be
    /// undone, which describe it and decide nothing it writes.
    ///
    /// An entry is digested whole, its identity among it, so
    /// a file replaced since with the same content and bits is a folder
    /// changed since the plan, and the restore is refused rather than made
    /// over it; failing closed.
    #[must_use]
    pub fn digest_input(&self) -> Vec<u8> {
        let mut entries: Vec<DigestEntry<'_>> = self
            .entries
            .iter()
            .map(|entry| DigestEntry {
                path: &entry.path,
                disposition: entry.disposition,
                now: entry.now.as_ref(),
                becomes: entry.becomes.as_ref(),
            })
            .collect();
        entries.sort_by(|a, b| a.path.cmp(b.path));
        serde_json::to_vec(&DigestInput {
            form: 1,
            target: &self.target,
            checkpoint_id: self.checkpoint_id,
            forks_from: self.forks_from,
            overwrite: &self.names.overwrite,
            include: &self.names.include,
            leave: &self.names.leave,
            entries,
        })
        .expect("a plan's digest input serializes")
    }

    /// How many paths each disposition takes, over every path.
    #[must_use]
    pub fn counts(&self) -> BTreeMap<RestoreDisposition, u64> {
        let mut out = BTreeMap::new();
        for entry in &self.entries {
            *out.entry(entry.disposition).or_default() += 1;
        }
        out
    }

    /// The project instruction files it writes.
    #[must_use]
    pub fn instruction_files(&self) -> Vec<&str> {
        self.entries
            .iter()
            .filter(|entry| entry.instruction && entry.written())
            .map(|entry| entry.path.as_str())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact::DigestAlgorithm;

    fn digest(byte: u8) -> ContentDigest {
        ContentDigest::new(DigestAlgorithm::Blake3, vec![byte; 32]).unwrap()
    }

    fn at(seconds: i128) -> Timestamp {
        Timestamp::from_unix_nanos(seconds * 1_000_000_000).unwrap()
    }

    fn spelled<T: Serialize>(values: &[T]) -> Vec<String> {
        values
            .iter()
            .map(|v| {
                serde_json::to_value(v)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }

    // Each closed vocabulary is spelled exactly as listed here, and a value
    // outside it, or in another case, is never read.
    #[test]
    fn each_restore_vocabulary_is_closed_and_refuses_any_other_spelling() {
        fn check<T: Serialize + serde::de::DeserializeOwned>(values: &[T], spec: &[&str]) {
            assert_eq!(spelled(values), spec);
            for word in spec {
                assert!(serde_json::from_value::<T>(serde_json::json!(word)).is_ok());
                let lower = word.to_ascii_lowercase();
                assert!(
                    serde_json::from_value::<T>(serde_json::json!(lower)).is_err(),
                    "{lower}"
                );
            }
            assert!(serde_json::from_value::<T>(serde_json::json!("UNKNOWN_VALUE")).is_err());
            assert!(serde_json::from_value::<T>(serde_json::json!("")).is_err());
        }
        check(
            RestorePointReason::all(),
            &["TURN_STARTED", "TURN_RESUMED", "RESTORE"],
        );
        check(RestorePointStatus::all(), &["OPEN", "CLOSED", "EXPIRED"]);
        check(RestoreCoverage::all(), &["WHOLE", "PARTIAL", "NONE"]);
        check(
            RestorePointClosedBy::all(),
            &["WAITED", "ENDED", "RECOVERY"],
        );
        check(WorkspaceScanStatus::all(), &["KEPT", "EXPIRED"]);
        check(
            EntryKind::all(),
            &["DIRECTORY", "FILE", "LINK", "OTHER", "SECRET"],
        );
        check(
            NotKept::all(),
            &[
                "TOO_LARGE",
                "SECRET",
                "IGNORED",
                "EXCLUDED",
                "OTHER_KIND",
                "UNREADABLE",
                "CHANGING",
                "PAST_BOUND",
                "FOLDER_BOUND",
                "DISK_FLOOR",
                "IGNORE_UNANSWERED",
            ],
        );
        check(
            ChangeWriter::all(),
            &[
                "FILE_TOOL",
                "CHANGE_SET",
                "PROCESS",
                "RESTORE",
                "PERSON_PUBLISH",
                "OTHER_SESSION",
                "HOST",
                "NONE",
            ],
        );
        check(
            RestoreDisposition::all(),
            &[
                "RESTORE",
                "ALREADY",
                "CHANGED_SINCE",
                "NOT_THE_AGENTS",
                "PROTECTED",
                "REPOSITORY",
                "NOT_KEPT",
                "NOT_REDOABLE",
                "LEFT",
                "NOT_EMPTIED",
            ],
        );
        check(
            RestoreJournalStatus::all(),
            &["OPEN", "ROLLING_BACK", "COMPLETED", "ROLLED_BACK"],
        );
        check(FolderOutcome::all(), &["WRITTEN", "PUT_BACK"]);
    }

    // A target is one of three, each naming what it undoes, and one of another
    // kind or naming the wrong thing is never read.
    #[test]
    fn a_restore_target_is_a_turn_a_turn_before_or_a_restore_and_nothing_else() {
        let turn = TurnId::generate();
        let restore = RestoreId::generate();
        for (target, kind) in [
            (RestoreTarget::Turn { turn_id: turn }, "TURN"),
            (RestoreTarget::Before { turn_id: turn }, "BEFORE"),
            (
                RestoreTarget::Restore {
                    restore_id: restore,
                },
                "RESTORE",
            ),
        ] {
            let value = serde_json::to_value(target).unwrap();
            assert_eq!(value["kind"], kind);
            assert_eq!(
                serde_json::from_value::<RestoreTarget>(value).unwrap(),
                target
            );
        }
        for refused in [
            serde_json::json!({"kind": "LATEST", "turn_id": turn}),
            serde_json::json!({"kind": "turn", "turn_id": turn}),
            serde_json::json!({"kind": "RESTORE", "turn_id": turn}),
            serde_json::json!({"kind": "TURN", "restore_id": restore}),
        ] {
            assert!(
                serde_json::from_value::<RestoreTarget>(refused.clone()).is_err(),
                "{refused}"
            );
        }
    }

    fn point() -> RestorePoint {
        RestorePoint {
            id: RestorePointId::generate(),
            workspace_id: WorkspaceId::generate(),
            session_id: SessionId::generate(),
            turn_id: Some(TurnId::generate()),
            restore_id: None,
            reason: RestorePointReason::TurnStarted,
            status: RestorePointStatus::Open,
            coverage: RestoreCoverage::Whole,
            opened_scan_id: WorkspaceScanId::generate(),
            closed_scan_id: None,
            closed_by: None,
            checkpoint_id: Some(CheckpointId::generate()),
            changes: None,
            changes_digest: None,
            left_out: Vec::new(),
            overlapped_session_ids: Vec::new(),
            taken_at: at(1),
            closed_at: None,
        }
    }

    fn closed(mut point: RestorePoint) -> RestorePoint {
        point.status = RestorePointStatus::Closed;
        point.closed_scan_id = Some(WorkspaceScanId::generate());
        point.closed_by = Some(RestorePointClosedBy::Ended);
        point.closed_at = Some(at(2));
        point.changes = Some(ChangeCounts::default());
        point.changes_digest = Some(digest(4));
        point
    }

    // Exactly one of `turn_id?` and `restore_id?`, and the reason that goes
    // with it.
    #[test]
    fn a_restore_point_records_one_span_of_a_turn_or_of_a_restore() {
        assert!(point().validate().is_ok());
        let restore = RestorePoint {
            turn_id: None,
            restore_id: Some(RestoreId::generate()),
            reason: RestorePointReason::Restore,
            checkpoint_id: None,
            ..point()
        };
        assert!(restore.validate().is_ok());
        let both = RestorePoint {
            restore_id: Some(RestoreId::generate()),
            ..point()
        };
        assert!(both.validate().is_err(), "both a turn and a restore");
        let neither = RestorePoint {
            turn_id: None,
            ..point()
        };
        assert!(neither.validate().is_err(), "neither");
        let restore_named_as_turn = RestorePoint {
            reason: RestorePointReason::TurnResumed,
            ..restore.clone()
        };
        assert!(restore_named_as_turn.validate().is_err());
        let turn_named_as_restore = RestorePoint {
            reason: RestorePointReason::Restore,
            checkpoint_id: None,
            ..point()
        };
        assert!(turn_named_as_restore.validate().is_err());
    }

    // A large ignored directory left out is named with the `include` line that
    // keeps it, one past a bound with the `exclude` line that leaves it, its
    // path a TOML string escaped whole, so a name holding a quote or a
    // terminal's escape prints as text.
    #[test]
    fn a_directory_left_out_is_named_with_the_line_that_would_change_it() {
        let left = |path: &str, why| LeftOutDirectory {
            path: path.to_owned(),
            why,
            entries: 5_419,
            bytes: 142_500_000,
        };
        assert_eq!(
            left(".toolstate", NotKept::Ignored).line(),
            r#"include = [".toolstate/"]"#
        );
        assert_eq!(
            left("data/raw/", NotKept::FolderBound).line(),
            r#"exclude = ["data/raw/"]"#
        );
        assert_eq!(
            left("vendor", NotKept::PastBound).line(),
            r#"exclude = ["vendor/"]"#
        );
        let hostile = left("a\"b\u{1b}[2J", NotKept::Ignored).line();
        assert_eq!(hostile, r#"include = ["a\"b\u001b[2J/"]"#);
        assert!(!hostile.contains('\u{1b}'));
    }

    // A turn's first span alone names its checkpoint; a close is recorded
    // whole; a change list is set at the close and gone with expiry; the
    // directories left out are bounded and named once for the three reasons a
    // directory is.
    #[test]
    fn a_restore_point_closes_whole_and_names_what_it_left_out_within_its_bound() {
        let resumed = RestorePoint {
            reason: RestorePointReason::TurnResumed,
            ..point()
        };
        assert!(
            resumed.validate().is_err(),
            "a resumed span names no checkpoint"
        );
        assert!(
            RestorePoint {
                checkpoint_id: None,
                ..resumed
            }
            .validate()
            .is_ok()
        );

        assert!(closed(point()).validate().is_ok());
        let mut half = closed(point());
        half.closed_by = None;
        assert!(half.validate().is_err(), "a close records how it closed");
        let mut half = closed(point());
        half.closed_scan_id = None;
        assert!(half.validate().is_err(), "a close records its scan");
        let mut reopened = closed(point());
        reopened.status = RestorePointStatus::Open;
        assert!(reopened.validate().is_err());
        let mut same_scan = closed(point());
        same_scan.closed_scan_id = Some(same_scan.opened_scan_id);
        assert!(same_scan.validate().is_err());
        let mut early = point();
        early.changes = Some(ChangeCounts::default());
        assert!(early.validate().is_err(), "changes are set at the close");
        let mut early = point();
        early.changes_digest = Some(digest(4));
        assert!(
            early.validate().is_err(),
            "a change list is set at the close"
        );
        let mut expired = closed(point());
        expired.status = RestorePointStatus::Expired;
        assert!(
            expired.validate().is_err(),
            "an expired change list is gone"
        );
        expired.changes_digest = None;
        assert!(expired.validate().is_ok(), "its counts are kept");

        let left = |path: &str, why| LeftOutDirectory {
            path: path.into(),
            why,
            entries: 2_001,
            bytes: 1,
        };
        let mut named = point();
        named.left_out = vec![
            left("target", NotKept::Ignored),
            left("vendor", NotKept::FolderBound),
            left("data", NotKept::PastBound),
        ];
        assert!(named.validate().is_ok());
        for why in NotKept::all() {
            let mut one = point();
            one.left_out = vec![left("target", *why)];
            assert_eq!(
                one.validate().is_ok(),
                matches!(
                    why,
                    NotKept::Ignored | NotKept::FolderBound | NotKept::PastBound
                ),
                "{why:?}"
            );
        }
        let mut twice = point();
        twice.left_out = vec![
            left("target", NotKept::Ignored),
            left("target", NotKept::PastBound),
        ];
        assert!(twice.validate().is_err());
        let mut outside = point();
        outside.left_out = vec![left("../elsewhere", NotKept::Ignored)];
        assert!(outside.validate().is_err());
        let mut many = point();
        many.left_out = (0..=MAX_LEFT_OUT_NAMED)
            .map(|i| left(&format!("d{i}"), NotKept::Ignored))
            .collect();
        assert!(matches!(many.validate(), Err(DomainError::TooLarge { .. })));
        many.left_out.pop();
        assert!(many.validate().is_ok(), "exactly the bound is named");

        let mut overlapping = point();
        overlapping.overlapped_session_ids = vec![overlapping.session_id];
        assert!(
            overlapping.validate().is_err(),
            "a session overlaps another"
        );
        let other = SessionId::generate();
        overlapping.overlapped_session_ids = vec![other, other];
        assert!(overlapping.validate().is_err(), "named once");
        overlapping.overlapped_session_ids = vec![other];
        assert!(overlapping.validate().is_ok());
    }

    fn state(kind: EntryKind) -> EntryState {
        EntryState {
            kind,
            mode: None,
            size: None,
            digest: None,
            link_target: None,
            identity: None,
            not_kept: None,
        }
    }

    fn file() -> EntryState {
        EntryState {
            mode: Some(0o644),
            size: Some(3),
            digest: Some(digest(1)),
            identity: Some(FileIdentity {
                device: 1,
                inode: 2,
                size: 3,
                modified_nanos: 4,
                changed_nanos: 5,
            }),
            ..state(EntryKind::File)
        }
    }

    // Each kind carries what a scan records of it and nothing else; no secret's
    // digest is ever held, no link's mode, and no kept file without its digest.
    #[test]
    fn a_scan_entry_carries_what_its_kind_records_and_a_secret_never_its_digest() {
        assert!(file().validate().is_ok());
        let directory = EntryState {
            mode: Some(0o755),
            ..state(EntryKind::Directory)
        };
        assert!(directory.validate().is_ok());
        assert!(
            EntryState {
                mode: None,
                ..directory.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            EntryState {
                size: Some(1),
                ..directory.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            EntryState {
                mode: Some(0o10_0755),
                ..directory.clone()
            }
            .validate()
            .is_err(),
            "a mode is permission bits alone"
        );
        assert!(
            EntryState {
                mode: Some(0o4755),
                ..file()
            }
            .validate()
            .is_ok(),
            "a set-user bit is recorded, and never set by a restore"
        );
        assert!(
            EntryState {
                digest: None,
                ..file()
            }
            .validate()
            .is_err(),
            "a kept file names its digest"
        );
        assert!(
            EntryState {
                mode: None,
                ..file()
            }
            .validate()
            .is_err(),
            "a file names its mode"
        );
        assert!(
            EntryState {
                digest: None,
                not_kept: Some(NotKept::TooLarge),
                ..file()
            }
            .validate()
            .is_ok()
        );

        let link = EntryState {
            link_target: Some("../outside".into()),
            ..state(EntryKind::Link)
        };
        assert!(link.validate().is_ok(), "a target is text, never resolved");
        assert!(
            EntryState {
                mode: Some(0o777),
                ..link.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            EntryState {
                link_target: None,
                ..link.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            EntryState {
                link_target: Some(String::new()),
                ..link.clone()
            }
            .validate()
            .is_err()
        );
        let long = EntryState {
            link_target: Some("a".repeat(MAX_LINK_TARGET_BYTES + 1)),
            ..link.clone()
        };
        assert!(matches!(long.validate(), Err(DomainError::TooLarge { .. })));
        assert!(
            EntryState {
                link_target: Some("a".repeat(MAX_LINK_TARGET_BYTES)),
                ..link
            }
            .validate()
            .is_ok()
        );

        let fifo = EntryState {
            not_kept: Some(NotKept::OtherKind),
            ..state(EntryKind::Other)
        };
        assert!(fifo.validate().is_ok());
        assert!(state(EntryKind::Other).validate().is_err(), "never kept");

        let secret = EntryState {
            identity: file().identity,
            not_kept: Some(NotKept::Secret),
            ..state(EntryKind::Secret)
        };
        assert!(secret.validate().is_ok());
        assert!(
            EntryState {
                digest: Some(digest(9)),
                ..secret.clone()
            }
            .validate()
            .is_err(),
            "no stored record holds a secret's hash"
        );
        assert!(
            EntryState {
                not_kept: None,
                ..secret.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            EntryState {
                not_kept: Some(NotKept::Secret),
                digest: None,
                ..file()
            }
            .validate()
            .is_err(),
            "a secret is recorded as kind SECRET"
        );

        let entry = ScanEntry {
            path: "src/lib.rs".into(),
            state: file(),
        };
        assert!(entry.validate().is_ok());
        for path in [".git/config", "a/.oath/x", "../x", "/etc/passwd", ""] {
            let refused = ScanEntry {
                path: path.into(),
                ..entry.clone()
            };
            assert!(refused.validate().is_err(), "{path:?}");
        }
        // The state is flattened beside the path, absent fields left out.
        let value = serde_json::to_value(&entry).unwrap();
        assert_eq!(value["path"], "src/lib.rs");
        assert_eq!(value["kind"], "FILE");
        assert!(value.get("link_target").is_none());
        assert_eq!(serde_json::from_value::<ScanEntry>(value).unwrap(), entry);
    }

    // A change list's entry is a change, and its entries hold together as a
    // scan's do.
    #[test]
    fn a_change_list_entry_is_a_change_with_its_writer() {
        let created = ChangeListEntry {
            path: "notes.txt".into(),
            found: None,
            left: Some(file()),
            writer: ChangeWriter::FileTool,
        };
        assert!(created.validate().is_ok());
        let removed = ChangeListEntry {
            found: Some(file()),
            left: None,
            writer: ChangeWriter::Process,
            ..created.clone()
        };
        assert!(removed.validate().is_ok());
        assert!(
            ChangeListEntry {
                found: Some(file()),
                left: Some(file()),
                ..created.clone()
            }
            .validate()
            .is_err(),
            "the same entry found and left is no change"
        );
        assert!(
            ChangeListEntry {
                found: None,
                left: None,
                ..created.clone()
            }
            .validate()
            .is_err()
        );
        for path in [".git/HEAD", "../x", "a//b"] {
            assert!(
                ChangeListEntry {
                    path: path.into(),
                    ..created.clone()
                }
                .validate()
                .is_err(),
                "{path:?}"
            );
        }
        let mut leaked = file();
        leaked.kind = EntryKind::Secret;
        leaked.not_kept = Some(NotKept::Secret);
        assert!(
            ChangeListEntry {
                left: Some(leaked),
                ..created
            }
            .validate()
            .is_err()
        );
    }

    fn scan() -> WorkspaceScan {
        WorkspaceScan {
            id: WorkspaceScanId::generate(),
            workspace_id: WorkspaceId::generate(),
            seq: 1,
            whole: true,
            state_digest: Some(digest(2)),
            status: WorkspaceScanStatus::Kept,
            coverage: RestoreCoverage::Whole,
            not_kept: BTreeMap::from([(NotKept::Ignored, 3)]),
            entries: 10,
            stored_bytes: 100,
            taken_at: at(1),
        }
    }

    // A folder's scans are numbered from 1, its first whole, and an expired
    // scan's state is gone while its row stays.
    #[test]
    fn a_scan_is_numbered_from_one_its_first_whole_and_an_expired_one_holds_no_state() {
        assert!(scan().validate().is_ok());
        assert!(WorkspaceScan { seq: 0, ..scan() }.validate().is_err());
        assert!(
            WorkspaceScan {
                whole: false,
                ..scan()
            }
            .validate()
            .is_err()
        );
        assert!(
            WorkspaceScan {
                seq: 2,
                whole: false,
                ..scan()
            }
            .validate()
            .is_ok()
        );
        assert!(
            WorkspaceScan {
                status: WorkspaceScanStatus::Expired,
                ..scan()
            }
            .validate()
            .is_err()
        );
        assert!(
            WorkspaceScan {
                status: WorkspaceScanStatus::Expired,
                state_digest: None,
                ..scan()
            }
            .validate()
            .is_ok()
        );
        assert!(
            WorkspaceScan {
                state_digest: None,
                ..scan()
            }
            .validate()
            .is_err()
        );
        assert!(
            WorkspaceScan {
                state_digest: None,
                coverage: RestoreCoverage::None,
                ..scan()
            }
            .validate()
            .is_ok(),
            "a scan that could store nothing names no state"
        );
    }

    fn journal() -> RestoreJournal {
        RestoreJournal {
            id: RestoreId::generate(),
            session_id: SessionId::generate(),
            workspace_id: WorkspaceId::generate(),
            requested_by: PrincipalId::generate(),
            target: RestoreTarget::Turn {
                turn_id: TurnId::generate(),
            },
            plan_digest: digest(5),
            plan_artifact_id: ArtifactId::generate(),
            point_ids: vec![RestorePointId::generate()],
            own_point_id: None,
            folder_outcome: None,
            staging: Vec::new(),
            rollback_reason: None,
            rollback_point_id: None,
            checkpoint_id: Some(CheckpointId::generate()),
            fork_session_id: Some(SessionId::generate()),
            unarchive_session_id: None,
            status: RestoreJournalStatus::Open,
            started_at: at(1),
            ended_at: None,
        }
    }

    // An undo names its checkpoint and its fork, a redo the original it brings
    // back and neither of the others; a journal ends when it closes; recovery's
    // outcome never contradicts how it closed.
    #[test]
    fn a_restore_journal_names_what_its_kind_of_restore_needs_and_closes_once() {
        assert!(journal().validate().is_ok());
        let redo = RestoreJournal {
            target: RestoreTarget::Restore {
                restore_id: RestoreId::generate(),
            },
            checkpoint_id: None,
            fork_session_id: None,
            unarchive_session_id: Some(SessionId::generate()),
            ..journal()
        };
        assert!(redo.validate().is_ok());
        assert!(redo.is_redo() && !journal().is_redo());
        for refused in [
            RestoreJournal {
                checkpoint_id: None,
                ..journal()
            },
            RestoreJournal {
                fork_session_id: None,
                ..journal()
            },
            RestoreJournal {
                unarchive_session_id: Some(SessionId::generate()),
                ..journal()
            },
            RestoreJournal {
                checkpoint_id: Some(CheckpointId::generate()),
                ..redo.clone()
            },
            RestoreJournal {
                fork_session_id: Some(SessionId::generate()),
                ..redo.clone()
            },
            RestoreJournal {
                unarchive_session_id: None,
                ..redo.clone()
            },
            RestoreJournal {
                point_ids: Vec::new(),
                ..journal()
            },
            RestoreJournal {
                status: RestoreJournalStatus::Completed,
                ..journal()
            },
            RestoreJournal {
                ended_at: Some(at(2)),
                ..journal()
            },
            RestoreJournal {
                status: RestoreJournalStatus::Completed,
                ended_at: Some(at(2)),
                folder_outcome: Some(FolderOutcome::PutBack),
                ..journal()
            },
            RestoreJournal {
                status: RestoreJournalStatus::RolledBack,
                ended_at: Some(at(2)),
                folder_outcome: Some(FolderOutcome::Written),
                ..journal()
            },
        ] {
            assert!(refused.validate().is_err(), "{refused:?}");
        }
        let mut same = journal();
        same.fork_session_id = Some(same.session_id);
        assert!(same.validate().is_err());
        // A redo's journal is the original's, the session it brings back.
        let original = RestoreJournal {
            unarchive_session_id: Some(redo.session_id),
            ..redo.clone()
        };
        assert!(
            original.validate().is_ok(),
            "a redo brings its own session back"
        );
        let mut twice = journal();
        twice.point_ids.push(twice.point_ids[0]);
        assert!(twice.validate().is_err());
        let mut own = journal();
        own.own_point_id = Some(own.point_ids[0]);
        assert!(own.validate().is_err());
        let settled = RestoreJournal {
            status: RestoreJournalStatus::Completed,
            ended_at: Some(at(2)),
            folder_outcome: Some(FolderOutcome::Written),
            own_point_id: Some(RestorePointId::generate()),
            ..journal()
        };
        assert!(settled.validate().is_ok());
        assert!(
            RestoreJournal {
                status: RestoreJournalStatus::RolledBack,
                folder_outcome: Some(FolderOutcome::PutBack),
                ..settled
            }
            .validate()
            .is_ok()
        );
    }

    // `OPEN` and `ROLLING_BACK` are unsettled and open-ended; a rollback is
    // recorded with its reason, which a journal never rolled back has none of;
    // a rollback never stands with its folder written, nor a folder put back
    // before a rollback is recorded; each staging directory is named for the
    // restore and recorded once; and a restore point around a rollback is a
    // rollback's, after the restore's own and another.
    #[test]
    fn a_rollback_is_recorded_with_its_reason_and_its_staging_named_for_it() {
        assert!(RestoreJournalStatus::Open.unsettled());
        assert!(RestoreJournalStatus::RollingBack.unsettled());
        assert!(!RestoreJournalStatus::Completed.unsettled());
        assert!(!RestoreJournalStatus::RolledBack.unsettled());
        let rolling = RestoreJournal {
            status: RestoreJournalStatus::RollingBack,
            rollback_reason: Some("src/lib.rs changed since the plan".into()),
            ..journal()
        };
        assert!(rolling.validate().is_ok());
        let staged = |paths: &[&str], j: &RestoreJournal| RestoreJournal {
            staging: paths.iter().map(|p| (*p).to_owned()).collect(),
            ..j.clone()
        };
        let name = staging_name(rolling.id);
        assert!(name.starts_with(".oath-restore.restore_"), "{name}");
        assert!(
            staged(&[&name, &format!("mnt/{name}")], &rolling)
                .validate()
                .is_ok()
        );
        let around = RestoreJournal {
            own_point_id: Some(RestorePointId::generate()),
            rollback_point_id: Some(RestorePointId::generate()),
            ..rolling.clone()
        };
        assert!(around.validate().is_ok());
        let rolled = RestoreJournal {
            status: RestoreJournalStatus::RolledBack,
            ended_at: Some(at(2)),
            folder_outcome: Some(FolderOutcome::PutBack),
            ..around.clone()
        };
        assert!(rolled.validate().is_ok());
        for refused in [
            // Settled and open-ended, or unsettled and ended.
            RestoreJournal {
                ended_at: Some(at(2)),
                ..rolling.clone()
            },
            RestoreJournal {
                ended_at: None,
                ..rolled.clone()
            },
            // A rollback with no reason, a reason with no rollback.
            RestoreJournal {
                rollback_reason: None,
                ..rolling.clone()
            },
            RestoreJournal {
                rollback_reason: Some("why".into()),
                ..journal()
            },
            RestoreJournal {
                status: RestoreJournalStatus::Completed,
                ended_at: Some(at(2)),
                rollback_reason: Some("why".into()),
                ..journal()
            },
            RestoreJournal {
                rollback_reason: Some("  ".into()),
                ..rolling.clone()
            },
            RestoreJournal {
                rollback_reason: Some("x".repeat(MAX_ROLLBACK_REASON_CHARS + 1)),
                ..rolling.clone()
            },
            // The folder written while rolling back, put back while open.
            RestoreJournal {
                folder_outcome: Some(FolderOutcome::Written),
                ..rolling.clone()
            },
            RestoreJournal {
                folder_outcome: Some(FolderOutcome::PutBack),
                ..journal()
            },
            // A staging directory not named for the restore, twice, or no
            // path of the folder.
            staged(&["mnt/.oath-restore.restore_other"], &rolling),
            staged(&[&name, &name], &rolling),
            staged(&[&format!("../{name}")], &rolling),
            // A restore point around a rollback that is no rollback's, with
            // no own point, the own point itself, or one undone.
            RestoreJournal {
                status: RestoreJournalStatus::Open,
                rollback_reason: None,
                ..around.clone()
            },
            RestoreJournal {
                own_point_id: None,
                ..around.clone()
            },
            RestoreJournal {
                rollback_point_id: around.own_point_id,
                ..around.clone()
            },
            RestoreJournal {
                rollback_point_id: Some(around.point_ids[0]),
                ..around.clone()
            },
        ] {
            assert!(refused.validate().is_err(), "{refused:?}");
        }
        assert_eq!(
            RestoreJournal {
                rollback_reason: Some("x".repeat(MAX_ROLLBACK_REASON_CHARS)),
                ..rolling
            }
            .validate(),
            Ok(())
        );
    }

    #[test]
    fn every_restore_record_round_trips() {
        let point = closed(point());
        let back: RestorePoint =
            serde_json::from_value(serde_json::to_value(&point).unwrap()).unwrap();
        assert_eq!(back, point);
        let scan = scan();
        let back: WorkspaceScan =
            serde_json::from_value(serde_json::to_value(&scan).unwrap()).unwrap();
        assert_eq!(back, scan);
        let journal = journal();
        let back: RestoreJournal =
            serde_json::from_value(serde_json::to_value(&journal).unwrap()).unwrap();
        assert_eq!(back, journal);
    }

    // A span's change is what its scans judge one: kind, mode, size, content,
    // target and why a content was not kept, and a not-kept file's identity; a
    // plan compares what stands where by the same, but where a content was kept
    // on one side and not the other it compares the file's identity, and why it
    // was not kept is no difference.
    #[test]
    fn an_entry_is_unchanged_and_stands_as_another_by_what_a_scan_records() {
        let kept = file();
        let mut rewritten = file();
        rewritten.identity = Some(FileIdentity {
            changed_nanos: 99,
            ..kept.identity.unwrap()
        });
        assert!(kept.same_as(&rewritten), "the same content and bits");
        assert!(kept.stands_as(&rewritten));
        for changed in [
            EntryState {
                mode: Some(0o755),
                ..file()
            },
            EntryState {
                size: Some(4),
                ..file()
            },
            EntryState {
                digest: Some(digest(2)),
                ..file()
            },
        ] {
            assert!(
                !kept.same_as(&changed) && !kept.stands_as(&changed),
                "{changed:?}"
            );
        }
        let unkept = EntryState {
            digest: None,
            not_kept: Some(NotKept::TooLarge),
            ..file()
        };
        assert!(
            !kept.same_as(&unkept),
            "why a content was not kept is a change"
        );
        assert!(kept.stands_as(&unkept), "the same file, by its identity");
        let moved = EntryState {
            identity: rewritten.identity,
            ..unkept.clone()
        };
        assert!(!unkept.same_as(&moved) && !unkept.stands_as(&moved));
        let link = |target: &str| EntryState {
            link_target: Some(target.to_owned()),
            ..state(EntryKind::Link)
        };
        assert!(link("a").same_as(&link("a")) && link("a").stands_as(&link("a")));
        assert!(!link("a").stands_as(&link("b")));
        let directory = |mode| EntryState {
            mode: Some(mode),
            ..state(EntryKind::Directory)
        };
        assert!(directory(0o755).stands_as(&directory(0o755)));
        assert!(!directory(0o755).stands_as(&directory(0o555)));
        assert!(!directory(0o755).stands_as(&kept));
    }

    fn plan_of(entries: Vec<PlanEntry>) -> RestorePlan {
        RestorePlan {
            session_id: SessionId::from_uuid(uuid::Uuid::from_u128(1)),
            workspace_id: WorkspaceId::from_uuid(uuid::Uuid::from_u128(2)),
            target: RestoreTarget::Turn {
                turn_id: TurnId::from_uuid(uuid::Uuid::from_u128(3)),
            },
            point_ids: Vec::new(),
            checkpoint_id: Some(CheckpointId::from_uuid(uuid::Uuid::from_u128(4))),
            forks_from: Some(SessionId::from_uuid(uuid::Uuid::from_u128(1))),
            returns_before: None,
            names: PlanNames::default(),
            entries,
            cannot_undo: Vec::new(),
            cannot_undo_unnamed: 0,
            ending: Vec::new(),
            processes: Vec::new(),
            overlapped: Vec::new(),
            filesystem: None,
            may_be_refused: false,
            notes: Vec::new(),
            diff: None,
            diff_omitted: 0,
            digest: digest(0),
        }
    }

    fn planned(path: &str, disposition: RestoreDisposition) -> PlanEntry {
        PlanEntry {
            path: path.to_owned(),
            disposition,
            writer: None,
            now: Some(file()),
            becomes: None,
            not_kept: None,
            instruction: false,
            note: None,
        }
    }

    // A plan's digest covers its target, the checkpoint and the session the
    // conversation forks from, the names the person gave, and each path's
    // disposition, its entry now and the entry it would be given: a change to
    // any of them moves it; the order the entries are held in, their notes and
    // what the plan says besides do not.
    #[test]
    fn a_plans_digest_covers_what_it_writes_and_not_how_it_is_listed() {
        let entries = vec![
            planned("a.txt", RestoreDisposition::Restore),
            planned("b.txt", RestoreDisposition::ChangedSince),
        ];
        let base = plan_of(entries.clone());
        let input = base.digest_input();
        let mut reversed = plan_of(entries.iter().rev().cloned().collect());
        reversed.notes.push("said besides".into());
        reversed.entries[0].note = Some("a note".into());
        reversed.cannot_undo_unnamed = 7;
        reversed.diff = Some("a difference".into());
        assert_eq!(
            reversed.digest_input(),
            input,
            "not with the listing's order"
        );
        let mut changes: Vec<RestorePlan> = Vec::new();
        let mut other = base.clone();
        other.entries[0].disposition = RestoreDisposition::Left;
        changes.push(other);
        let mut other = base.clone();
        other.entries[1].now = None;
        changes.push(other);
        let mut other = base.clone();
        other.entries[0].becomes = Some(file());
        changes.push(other);
        let mut other = base.clone();
        other.entries[0].now = Some(EntryState {
            identity: Some(FileIdentity {
                inode: 9,
                ..file().identity.unwrap()
            }),
            ..file()
        });
        changes.push(other);
        let mut other = base.clone();
        other.checkpoint_id = Some(CheckpointId::from_uuid(uuid::Uuid::from_u128(5)));
        changes.push(other);
        let mut other = base.clone();
        other.forks_from = None;
        changes.push(other);
        let mut other = base.clone();
        other.target = RestoreTarget::Before {
            turn_id: TurnId::from_uuid(uuid::Uuid::from_u128(3)),
        };
        changes.push(other);
        for (field, name) in [
            ("overwrite", "a.txt"),
            ("include", "a.txt"),
            ("leave", "a.txt"),
        ] {
            let mut other = base.clone();
            match field {
                "overwrite" => other.names.overwrite.insert(name.into()),
                "include" => other.names.include.insert(name.into()),
                _ => other.names.leave.insert(name.into()),
            };
            changes.push(other);
        }
        for (at, changed) in changes.iter().enumerate() {
            assert_ne!(changed.digest_input(), input, "change {at}");
        }
        assert_eq!(
            base.counts(),
            BTreeMap::from([
                (RestoreDisposition::Restore, 1),
                (RestoreDisposition::ChangedSince, 1)
            ])
        );
        // The instruction files it writes, and none it leaves.
        let mut instructed = base.clone();
        for entry in &mut instructed.entries {
            entry.instruction = true;
        }
        assert_eq!(instructed.instruction_files(), vec!["a.txt"]);
    }

    #[test]
    fn a_name_given_for_a_restore_is_a_path_of_the_folder() {
        assert!(PlanNames::default().validate().is_ok());
        for bad in ["../outside", "/abs", "a/../b", ""] {
            let names = PlanNames {
                leave: BTreeSet::from([bad.to_owned()]),
                ..PlanNames::default()
            };
            assert!(names.validate().is_err(), "{bad}");
        }
    }
}
