//! What `oath doctor` checks of the store.
//!
//! The checks read the store as a stopped host left it, under the host
//! lock, so nothing they see is in flight: the database's own integrity,
//! the ledger's positions, the artifacts' content, the publish journals, and
//! every turn, model call, process and kernel a host left running; memory's
//! evidence and its derived indexes; every agent's lineage; and every
//! grant and standing rule on a wildcard on a public suffix. Each is a
//! [`Finding`] with its kind, its subject, what is wrong, and what
//! `--repair` would do about it, if anything.
//!
//! What the runtime's recovery would settle, the operations and the grants,
//! is judged by the runtime beside these, by the rules recovery itself uses.
//!
//! Nothing here records an event. The one write is
//! [`rebuild_memory_index`], `--repair`'s rebuild of derived state, which
//! invents no canonical fact.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use oath_core::artifact::{ArtifactContentState, Compression, ContentDigest, DigestAlgorithm};
use oath_core::ids::ArtifactId;
use rusqlite::Connection;

use crate::artifact::{catalog, local_cas};
use crate::db::Database;
use crate::error::{StoreError, StoreResult};
use crate::repository::{
    changeset as changeset_repo, column, inference as inference_repo, kernel as kernel_repo,
    process as process_repo, sandbox as sandbox_repo, session as session_repo,
    workspace as workspace_repo,
};

/// Whether a finding fails the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Weight {
    /// Something is wrong: `doctor` exits 1.
    Defect,
    /// A healthy store's ordinary state, listed for a person to see.
    Information,
}

impl Weight {
    /// How the report names it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Defect => "defect",
            Self::Information => "information",
        }
    }
}

/// What a finding is about. Each kind has one [`Weight`], except an
/// unresolved `UNKNOWN`, which `--strict` counts as a defect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FindingKind {
    /// `PRAGMA integrity_check` reported a problem.
    DatabaseIntegrity,
    /// `PRAGMA foreign_key_check` found a reference to nothing.
    ForeignKey,
    /// `global_seq` skips a position.
    LedgerGap,
    /// A stream's `stream_seq` skips a position.
    StreamGap,
    /// A row the checks needed could not be read.
    UnreadableRow,
    /// An `AVAILABLE` artifact whose content is not there.
    ArtifactMissing,
    /// An artifact whose content does not match its digest or size.
    ArtifactCorrupt,
    /// Content no available artifact names.
    ArtifactOrphan,
    /// A temporary an interrupted artifact write left.
    ArtifactTemporary,
    /// A temporary an interrupted publish left.
    PublishTemporary,
    /// A publish journal still `OPEN`: a partial publish.
    JournalOpen,
    /// A turn still `RUNNING` with no host to run it.
    TurnRunning,
    /// An operation a stopped host left unsettled.
    OperationUnsettled,
    /// An operation a waiting turn holds, which its turn resumes.
    OperationHeld,
    /// An operation whose outcome is `UNKNOWN` and no person has resolved.
    OperationUnknown,
    /// A model call still `STARTED` with no host to receive its answer.
    InvocationStarted,
    /// A process never ended.
    ProcessUnended,
    /// A kernel never ended.
    KernelUnended,
    /// A runtime plugin's run never stopped.
    PluginRunLive,
    /// A projection's watermark past the ledger's head: it claims to have
    /// consumed events the ledger does not hold.
    WatermarkAhead,
    /// A grant the sweep would mark `INVALID`: after a clean ending ends
    /// its own, only a host's death leaves one.
    GrantToSweep,
    /// A grant whose time passed while no host ran, which the sweep would
    /// mark `EXPIRED`: ended by the clock, not by a host's death.
    GrantLapsed,
    /// A memory's evidence, a proposal's source or a relation's event that
    /// resolves to nothing.
    EvidenceUnresolved,
    /// A derived index row whose record is gone, forgotten or no longer
    /// indexed.
    IndexStale,
    /// A record the derived text index should hold and does not.
    IndexMissing,
    /// An agent whose parent, depth or root does not agree with its
    /// parent's.
    LineageBroken,
    /// A session a person deleted, whose tombstone accounts for the ledger
    /// positions its deletion removed: a gap those positions leave is a
    /// deletion, not a defect.
    SessionDeleted,
    /// What a deletion left to finish after its commit, its artifacts'
    /// content, the evaluation store's copies or the database file's
    /// rewrite, which the next start finishes.
    DeletionUnfinished,
    /// A sandbox's cgroup no live host owns: a dead host's, on this
    /// machine, whichever data directory it served, which the next host's
    /// start ends and removes. Doctor never ends one.
    SandboxOrphaned,
    /// A folder's current kernel environment whose directory is not on
    /// this host whole, missing or there without its marker, though its
    /// record says it was made: its kernels run without it until a person makes
    /// it again.
    KernelEnvironmentMissing,
    /// A folder's current kernel environment whose directory holds another
    /// list than its record's: its kernels run without it.
    KernelEnvironmentAltered,
    /// A folder's current kernel environment compiled against another
    /// runtime, as after an upgrade: its kernels run without it until a
    /// person makes it again with `oath python add`.
    KernelEnvironmentOtherRuntime,
    /// A kernel environment's staging directory a killed `oath python add`
    /// left, whose builder is gone, which the next host's start removes.
    KernelEnvironmentTemporary,
    /// A remote MCP server's session kept in the host's state directory for
    /// an integration whose configuration is gone: no integration is
    /// recorded for it, its file is not where it was, or it no longer names
    /// an `OAUTH` binding of it. It is the person's to sign out of; doctor
    /// removes nothing.
    McpSessionOrphaned,
    /// Artifact records nothing references and nothing pins, counted with
    /// their bytes and the oldest: those a host's start would remove, past
    /// the collection's grace; those within it, expected; and those the
    /// collection examined while something referenced them, which no start
    /// examines again. Doctor removes none.
    ArtifactUnreferenced,
    /// The running kernel offers no Landlock restriction on connecting to
    /// a named Unix socket, so a socket a program outside a sandbox makes
    /// in its folder after its launch is reachable from it until it ends:
    /// the residual, which each sandbox's spec says too.
    SocketRestrictionUnavailable,
    /// A root of the host's data, state or runtime directories open to
    /// another user, or one a host refuses: a link, or another user's. A host's
    /// start tightens one open to others; doctor changes nothing.
    DataDirectoryExposed,
    /// The filesystem holding the store below the floor at which the host
    /// refuses a new turn and ends a running one.
    DiskSpaceLow,
    /// The store on a filesystem whose shared memory SQLite documents as
    /// unsafe for its write-ahead log, which the store refuses to open on,
    /// or on FUSE, where it opens and warns.
    FilesystemUnsafe,
    /// An active grant, or a standing rule not withdrawn, whose scope names
    /// a wildcard on a public suffix, `*.github.io:443`, stored before the host
    /// refused one, which the broker no longer honours.
    GrantPublicSuffix,
    /// The managed Python runtime, a folder's kernel environment or a
    /// skill's environment holding files that are `uv`'s cache's own, made
    /// before every install copied: a change to one would reach the cache and
    /// every environment made from it after. The host makes it again, whole, the
    /// next time it is used; doctor changes nothing.
    EnvironmentLinkedToCache,
    /// A deployment whose server refused something of how its turns are sent,
    /// so that they go on with less: the reasoning carried from one call to the
    /// next, or its calls as calls. Said once as it happens; doctor says it
    /// after.
    DeploymentServesLess,
    /// A restore journal a stopped host left unsettled, `OPEN` or
    /// `ROLLING_BACK`: a restore of a person's folder that a host's start
    /// completes or rolls back, or that waits for the person, its folder
    /// unreachable or a temporary in it someone's. Its folder refuses turns and
    /// prompts meanwhile.
    RestoreOpen,
    /// A blob a kept or open restore point needs that the restore store
    /// lacks, or whose content does not match its digest: undoing that
    /// restore point cannot put back what the blob held. Never repaired: a
    /// missing content would be invented.
    RestoreContentMissing,
    /// What a folder's restore points hold: how many are kept and of how
    /// many sessions, the oldest, its past versions against `keep_bytes`
    /// and its present content against `keep_present_bytes`, and every
    /// directory they leave out with the `[undo]` line that would change it.
    RestorePointsHeld,
    /// The machine's, not the store's, from here to the end of the list,
    /// each checked beside a serving daemon as well as without one: bubblewrap,
    /// or the shell that launches it, not found in the system directories, or a
    /// trivial sandbox failing for another reason than its user namespace. No
    /// command, kernel, skill or server runs.
    SandboxUnavailable,
    /// A trivial sandbox refused its user namespace: the kernel's
    /// unprivileged user namespaces turned off, or its AppArmor restriction
    /// on them, which the finding names where it is set.
    UserNamespacesRefused,
    /// What hides a secret from a sandbox was not put back once the file was
    /// replaced from outside: each program an agent has running is ended as its
    /// person saves one.
    CoverNotLaidAgain,
    /// No delegated cgroup with the memory, pids and cpu controllers by any
    /// three ways.
    CgroupUnavailable,
    /// `prlimit`, which applies a sandbox's limits inside it, not found.
    PrlimitMissing,
    /// `uv` not found in the system directories: Python, kernels and
    /// executable skills do not run.
    UvMissing,
    /// A program of the machine's that shows what only it can of a file looked at,
    /// LibreOffice or FFmpeg for one, not found.
    FileProgramMissing,
    /// The Secret Service cannot be reached, and why: keys are kept in
    /// protected files instead.
    KeyringUnreachable,
    /// The file or program a cloud identity's token or access comes from is
    /// not there: its deployment answers no call.
    CredentialSourceMissing,
    /// A declared model that its provider says reads what its entry does not say it does:
    /// what is not declared is not used.
    ModelTakesMore,
    /// Nobody can search the web for the person's agents, or whoever they named
    /// cannot be asked.
    SearchUnanswered,
    /// The person's agents cannot be asked about oath itself: the capabilities their person lists
    /// leave out reading its settings.
    SettingsUnread,
    /// The person's agents have no browser: none is installed, or the one named
    /// is not one that runs.
    BrowserUnready,
    /// A model a deployment serves that its provider is taking out of service.
    ModelLeaving,
    /// A server that reads less of its model at once than its entry declares: what is past it
    /// is cut, or refused.
    WindowServedShorter,
    /// The client socket's path longer than a Unix socket's path holds: no
    /// daemon can bind it.
    SocketPathTooLong,
    /// A declared deployment its provider's model listing could not be had
    /// from, or whose listing does not name its model, with `--deployments`.
    DeploymentUnreachable,
    /// A configured agent program that could be given no task: it is not where
    /// it should be, what its sandbox needs is missing, or nobody is signed in to
    /// it.
    ProgramAgentUnready,
    /// The `oath` on disk is not the build a serving daemon runs: a
    /// restart uses it.
    ExecutableReplaced,
    /// A configuration file a serving daemon read at its start changed,
    /// appeared or disappeared since: a restart applies it.
    ConfigurationChanged,
    /// What the person's build cache holds: its size and entries, which
    /// nothing bounds and `oath sandbox cache clear` empties.
    BuildCacheSize,
    /// A toolchain folder the person declares that no sandbox binds, and
    /// why: a program from it is not found in a sandbox, or found without
    /// its files.
    ToolchainFolderUnbound,
}

impl FindingKind {
    /// How the report names it: stable, for a reader of `--json`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DatabaseIntegrity => "database_integrity",
            Self::ForeignKey => "foreign_key",
            Self::LedgerGap => "ledger_gap",
            Self::StreamGap => "stream_gap",
            Self::UnreadableRow => "unreadable_row",
            Self::ArtifactMissing => "artifact_missing",
            Self::ArtifactCorrupt => "artifact_corrupt",
            Self::ArtifactOrphan => "artifact_orphan",
            Self::ArtifactTemporary => "artifact_temporary",
            Self::PublishTemporary => "publish_temporary",
            Self::JournalOpen => "journal_open",
            Self::TurnRunning => "turn_running",
            Self::OperationUnsettled => "operation_unsettled",
            Self::OperationHeld => "operation_held",
            Self::OperationUnknown => "operation_unknown",
            Self::InvocationStarted => "invocation_started",
            Self::ProcessUnended => "process_unended",
            Self::KernelUnended => "kernel_unended",
            Self::PluginRunLive => "plugin_run_live",
            Self::WatermarkAhead => "watermark_ahead",
            Self::GrantToSweep => "grant_to_sweep",
            Self::GrantLapsed => "grant_lapsed",
            Self::EvidenceUnresolved => "evidence_unresolved",
            Self::IndexStale => "index_stale",
            Self::IndexMissing => "index_missing",
            Self::LineageBroken => "lineage_broken",
            Self::SessionDeleted => "session_deleted",
            Self::DeletionUnfinished => "deletion_unfinished",
            Self::SandboxOrphaned => "sandbox_orphaned",
            Self::KernelEnvironmentMissing => "kernel_environment_missing",
            Self::KernelEnvironmentAltered => "kernel_environment_altered",
            Self::KernelEnvironmentOtherRuntime => "kernel_environment_other_runtime",
            Self::KernelEnvironmentTemporary => "kernel_environment_temporary",
            Self::McpSessionOrphaned => "mcp_session_orphaned",
            Self::ArtifactUnreferenced => "artifact_unreferenced",
            Self::SocketRestrictionUnavailable => "socket_restriction_unavailable",
            Self::DataDirectoryExposed => "data_directory_exposed",
            Self::DiskSpaceLow => "disk_space_low",
            Self::FilesystemUnsafe => "filesystem_unsafe",
            Self::GrantPublicSuffix => "grant_public_suffix",
            Self::EnvironmentLinkedToCache => "environment_linked_to_cache",
            Self::DeploymentServesLess => "deployment_serves_less",
            Self::RestoreOpen => "restore_open",
            Self::RestoreContentMissing => "restore_content_missing",
            Self::RestorePointsHeld => "restore_points_held",
            Self::SandboxUnavailable => "sandbox_unavailable",
            Self::CoverNotLaidAgain => "cover_not_laid_again",
            Self::UserNamespacesRefused => "user_namespaces_refused",
            Self::CgroupUnavailable => "cgroup_unavailable",
            Self::PrlimitMissing => "prlimit_missing",
            Self::UvMissing => "uv_missing",
            Self::FileProgramMissing => "file_program_missing",
            Self::KeyringUnreachable => "keyring_unreachable",
            Self::CredentialSourceMissing => "credential_source_missing",
            Self::ModelTakesMore => "model_takes_more",
            Self::SearchUnanswered => "search_unanswered",
            Self::SettingsUnread => "settings_unread",
            Self::BrowserUnready => "browser_unready",
            Self::ModelLeaving => "model_leaving",
            Self::WindowServedShorter => "window_served_shorter",
            Self::SocketPathTooLong => "socket_path_too_long",
            Self::DeploymentUnreachable => "deployment_unreachable",
            Self::ProgramAgentUnready => "program_agent_unready",
            Self::ExecutableReplaced => "executable_replaced",
            Self::ConfigurationChanged => "configuration_changed",
            Self::BuildCacheSize => "build_cache_size",
            Self::ToolchainFolderUnbound => "toolchain_folder_unbound",
        }
    }

    /// Whether it fails the check, with `--strict` or without.
    ///
    /// Content no available artifact names is information: a host that
    /// stopped between a blob's rename and its row's commit leaves exactly
    /// that, nothing canonical names it, and the next write of the same
    /// content uses it. A grant whose time passed while no host ran is
    /// information, as a lapsed approval is: nothing but the clock ended it. A
    /// session's deletion, and what one left to finish, are information: a
    /// person's act, and the next start's work. A sandbox no live host owns is
    /// information: it is the machine's, not the store's, and the next start's
    /// work. A kernel environment made for another runtime is information, the
    /// ordinary state after an upgrade, and so is a half-made one a killed
    /// `oath python add` left, the next start's work; one missing or altered is
    /// a defect. An artifact nothing references is information: a host stopped
    /// between storing it and the record naming it, and the next start past the
    /// grace removes it. A kernel without Landlock's restriction on named
    /// sockets is information: the machine's, and a residual. A root open to
    /// others is information, which the next start tightens, and so is a disk
    /// below the floor, the machine's and the person's to clear. A store on a
    /// filesystem it refuses, or on FUSE, is a defect: calls the second a
    /// warning, and of the two weights a warning that a store's log may be
    /// unsafe is read as the one that fails the check, since a FUSE filesystem
    /// may as well be a network's, and doctor cannot tell which (settles it). A
    /// grant or a standing rule on a public suffix's wildcard is information:
    /// the broker already honours neither, and only the person can say which
    /// host beneath the suffix they meant. An environment linked to `uv`'s
    /// cache is information: the host makes it again at its next use, and
    /// nothing has changed it. What a folder's restore points hold is
    /// information, for the person to lower with `[undo]`'s `keep_*` or to
    /// change with its `include` and `exclude`. Of the machine's: a sandbox, a
    /// user namespace, a cgroup and `prlimit` missing are defects, since
    /// without any no process runs, and so is a socket path no daemon can bind;
    /// `uv` missing is information, since only Python needs it, as are a
    /// keyring out of reach, whose keys go to protected files, what a cloud
    /// identity comes from, which its deployment alone needs, a deployment its
    /// listing could not be had from, and a serving daemon's replaced
    /// executable or changed configuration, which a restart applies; and what
    /// the build cache holds, the person's to clear, and a toolchain folder no
    /// sandbox binds, which only the builds that need it miss, as only Python
    /// needs `uv`.
    #[must_use]
    pub const fn weight(self, strict: bool) -> Weight {
        match self {
            Self::OperationUnknown if strict => Weight::Defect,
            Self::OperationHeld
            | Self::OperationUnknown
            | Self::GrantLapsed
            | Self::ArtifactOrphan
            | Self::ArtifactTemporary
            | Self::PublishTemporary
            | Self::SessionDeleted
            | Self::DeletionUnfinished
            | Self::SandboxOrphaned
            | Self::KernelEnvironmentOtherRuntime
            | Self::KernelEnvironmentTemporary
            | Self::McpSessionOrphaned
            | Self::ArtifactUnreferenced
            | Self::SocketRestrictionUnavailable
            | Self::DataDirectoryExposed
            | Self::DiskSpaceLow
            | Self::GrantPublicSuffix
            | Self::EnvironmentLinkedToCache
            | Self::DeploymentServesLess
            | Self::RestorePointsHeld
            | Self::UvMissing
            | Self::CoverNotLaidAgain
            | Self::FileProgramMissing
            | Self::KeyringUnreachable
            | Self::CredentialSourceMissing
            | Self::ModelTakesMore
            | Self::SearchUnanswered
            | Self::SettingsUnread
            | Self::BrowserUnready
            | Self::ModelLeaving
            | Self::WindowServedShorter
            | Self::DeploymentUnreachable
            | Self::ProgramAgentUnready
            | Self::ExecutableReplaced
            | Self::ConfigurationChanged
            | Self::BuildCacheSize
            | Self::ToolchainFolderUnbound => Weight::Information,
            _ => Weight::Defect,
        }
    }
}

/// What `--repair` does about a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repair {
    /// Removes the temporary.
    RemoveTemporary,
    /// Rebuilds the derived index from its records.
    RebuildIndex,
    /// The ordinary recovery at a host's start settles it, recording what it
    /// does as any start does.
    Recover,
}

impl Repair {
    /// How the report names it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::RemoveTemporary => "remove",
            Self::RebuildIndex => "rebuild",
            Self::Recover => "recover",
        }
    }
}

/// One thing a check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// What it is about.
    pub kind: FindingKind,
    /// What it was found in: a row, a stream, a path.
    pub subject: String,
    /// What is wrong, or what is so.
    pub detail: String,
    /// What `--repair` would do, if anything: a missing artifact, a
    /// mismatched digest and a gap in the ledger are never repaired, since
    /// repairing them would invent a canonical fact.
    pub repair: Option<Repair>,
    /// The person's folder the next host's start writes to in settling it,
    /// where it writes to one: a publish journal's target, and the folder a
    /// process's recorded sandbox could write, which recovery walks.
    /// `oath restore`'s check weighs and words a finding by it, since that
    /// folder has moved on since the backup.
    pub folder: Option<String>,
}

impl Finding {
    /// A finding.
    #[must_use]
    pub fn new(
        kind: FindingKind,
        subject: impl Into<String>,
        detail: impl Into<String>,
        repair: Option<Repair>,
    ) -> Self {
        Self {
            kind,
            subject: subject.into(),
            detail: detail.into(),
            repair,
            folder: None,
        }
    }

    /// This finding, its settling writing to `folder` ([`Self::folder`]).
    #[must_use]
    pub fn in_folder(mut self, folder: impl Into<String>) -> Self {
        self.folder = Some(folder.into());
        self
    }
}

/// The most findings of one kind listed one by one; the rest are counted in
/// one more.
///
/// **Provisional.** A store broken in one way tends to be broken in that way
/// many times, and a person needs the first of them and the count, not a
/// million lines. Large enough that an ordinary store's leftovers are all
/// listed.
pub const LISTED_PER_KIND: usize = 200;

/// Findings as they are gathered, at most [`LISTED_PER_KIND`] of a kind
/// listed and the rest counted.
#[derive(Debug, Default)]
pub struct Findings {
    listed: Vec<Finding>,
    counted: BTreeMap<FindingKind, Counted>,
}

/// One kind's count, listed or not.
#[derive(Debug, Default)]
struct Counted {
    count: usize,
    repair: Option<Repair>,
    /// How many have a [`Finding::folder`].
    in_folder: usize,
    /// How many of those were not listed, and the first one's folder.
    unlisted_in_folder: usize,
    unlisted_folder: Option<String>,
}

impl Findings {
    /// Add one.
    pub fn push(&mut self, finding: Finding) {
        let counted = self.counted.entry(finding.kind).or_insert_with(|| Counted {
            repair: finding.repair,
            ..Counted::default()
        });
        counted.count += 1;
        if finding.folder.is_some() {
            counted.in_folder += 1;
        }
        if counted.count <= LISTED_PER_KIND {
            self.listed.push(finding);
            return;
        }
        if counted.repair.is_none() {
            counted.repair = finding.repair;
        }
        if let Some(folder) = finding.folder {
            counted.unlisted_in_folder += 1;
            counted.unlisted_folder.get_or_insert(folder);
        }
    }

    /// How many of each kind were found, listed or not: the totals a report
    /// gives, which counting the list would undercount past
    /// [`LISTED_PER_KIND`].
    #[must_use]
    pub fn totals(&self) -> BTreeMap<FindingKind, usize> {
        self.counted
            .iter()
            .map(|(kind, counted)| (*kind, counted.count))
            .collect()
    }

    /// How many of each kind's [`Self::totals`] write to a folder
    /// ([`Finding::folder`]), listed or not; a kind with none is absent.
    #[must_use]
    pub fn in_folders(&self) -> BTreeMap<FindingKind, usize> {
        self.counted
            .iter()
            .filter(|(_, counted)| counted.in_folder > 0)
            .map(|(kind, counted)| (*kind, counted.in_folder))
            .collect()
    }

    /// Everything found, in the order found, with one more of each kind that
    /// had more than were listed, saying how many more, and how many of
    /// those write to a folder, the line given the first one's.
    #[must_use]
    pub fn into_vec(self) -> Vec<Finding> {
        let mut out = self.listed;
        for (kind, counted) in self.counted {
            if counted.count > LISTED_PER_KIND {
                let more = counted.count - LISTED_PER_KIND;
                let line = match counted.unlisted_folder {
                    None => Finding::new(
                        kind,
                        "more",
                        format!("and {more} more of this kind"),
                        counted.repair,
                    ),
                    Some(folder) => Finding::new(
                        kind,
                        "more",
                        format!(
                            "and {more} more of this kind, {} settled by writing to a folder, {folder} \
                             among them",
                            counted.unlisted_in_folder
                        ),
                        counted.repair,
                    )
                    .in_folder(folder),
                };
                out.push(line);
            }
        }
        out
    }
}

/// How far the artifacts check goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ArtifactDepth {
    /// Every artifact's content read and its digest computed again, by the
    /// algorithm its digest is tagged.
    #[default]
    Rehash,
    /// Only each uncompressed blob's size against its row's, and every
    /// blob's presence: `--quick`.
    Sizes,
}

/// Run every store check, in the order a reader takes them: the
/// filesystem holding the store and its free space, the database, the ledger,
/// the artifacts and their temporaries, the journals, what a host left running,
/// memory, agents, and the grants and standing rules on a public suffix's
/// wildcard.
///
/// # Errors
///
/// Returns the store's error when a check could not look: `doctor` exits 2.
pub fn examine(
    db: &Database,
    artifact_root: &Path,
    depth: ArtifactDepth,
    findings: &mut Findings,
) -> StoreResult<()> {
    let reader = db.reader()?;
    if let Some(dir) = db.path().parent().filter(|p| !p.as_os_str().is_empty()) {
        filesystem(dir, db.filesystem_reader(), findings);
        disk_space(
            dir,
            crate::paths::DISK_FLOOR_BYTES,
            db.free_space_reader(),
            findings,
        );
    }
    database(&reader, findings)?;
    ledger(&reader, findings)?;
    artifacts(&reader, artifact_root, depth, findings)?;
    journals(&reader, findings)?;
    left_running(&reader, findings)?;
    evidence(&reader, findings)?;
    index(&reader, findings)?;
    lineage(&reader, findings)?;
    public_suffix_scopes(&reader, findings)?;
    Ok(())
}

/// Work a store holds open that a host's start settles by writing to a
/// person's folder: what [`FindingKind::JournalOpen`] and
/// [`FindingKind::RestoreOpen`] report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenWork {
    /// A publish journal still `OPEN`: a change set part written.
    Publish {
        /// The journal.
        journal: oath_core::ids::PublishJournalId,
        /// What it publishes.
        changeset: oath_core::ids::ChangeSetId,
        /// Where.
        workspace: oath_core::ids::WorkspaceId,
    },
    /// An undo restore `OPEN` or `ROLLING_BACK`: a folder part restored.
    Restore {
        /// The restore.
        restore: oath_core::ids::RestoreId,
        /// The session whose folder it restores.
        session: oath_core::ids::SessionId,
    },
}

impl std::fmt::Display for OpenWork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Publish {
                journal,
                changeset,
                workspace,
            } => write!(
                f,
                "publish journal {journal}, change set {changeset}'s publish to workspace \
                 {workspace}"
            ),
            Self::Restore { restore, session } => {
                write!(f, "restore {restore} of session {session}'s folder")
            }
        }
    }
}

/// The [`OpenWork`] the store at `path` holds, oldest first, read through a
/// read-only connection waiting at most `busy` for a writer, so a backup's
/// copy and a serving host's store alike are left as they are. Read by the
/// two tables' own columns, so a store at an older schema is read too; one
/// with no undo's restore store holds no restore.
///
/// # Errors
///
/// Returns the store's error if it cannot be opened or read.
pub fn open_folder_work(path: &Path, busy: std::time::Duration) -> StoreResult<Vec<OpenWork>> {
    use crate::repository::id_from_sql;
    if !path.is_file() {
        return Err(StoreError::NotFound {
            entity: "database",
            id: path.display().to_string(),
        });
    }
    let reader = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    reader.busy_timeout(busy)?;
    let table = |name: &str| -> StoreResult<bool> {
        Ok(reader.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
            [name],
            |row| row.get(0),
        )?)
    };
    let mut open = Vec::new();
    if table("publish_journals")? {
        let mut statement = reader.prepare(
            "SELECT id, changeset_id, target_workspace_id FROM publish_journals
             WHERE status = 'OPEN' ORDER BY started_at, id",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            open.push(OpenWork::Publish {
                journal: id_from_sql("publish_journals", "id", &column::<String>(row, 0)?)?,
                changeset: id_from_sql(
                    "publish_journals",
                    "changeset_id",
                    &column::<String>(row, 1)?,
                )?,
                workspace: id_from_sql(
                    "publish_journals",
                    "target_workspace_id",
                    &column::<String>(row, 2)?,
                )?,
            });
        }
    }
    if table("restore_journals")? {
        let mut statement = reader.prepare(
            "SELECT id, session_id FROM restore_journals
             WHERE status IN ('OPEN', 'ROLLING_BACK') ORDER BY started_at, id",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            open.push(OpenWork::Restore {
                restore: id_from_sql("restore_journals", "id", &column::<String>(row, 0)?)?,
                session: id_from_sql("restore_journals", "session_id", &column::<String>(row, 1)?)?,
            });
        }
    }
    Ok(open)
}

/// A root of the host's own directories, named for the report, and where
/// it is.
#[derive(Debug, Clone)]
pub struct HostRoot<'a> {
    /// What it is: "the data directory", "the state directory", "the
    /// runtime directory".
    pub name: &'static str,
    /// Where it is.
    pub dir: &'a Path,
}

/// Each of `roots` open to another user, a link, or another user's, as
/// `data_directory_exposed`, information: the next host's start tightens one
/// open to others and refuses the rest. A root not there is not a finding.
/// Nothing is changed.
pub fn host_roots(roots: &[HostRoot<'_>], findings: &mut Findings) {
    for root in roots {
        if let Some(detail) = crate::paths::root_exposure(root.dir) {
            findings.push(Finding::new(
                FindingKind::DataDirectoryExposed,
                format!("{} {}", root.name, root.dir.display()),
                detail,
                None,
            ));
        }
    }
}

/// The store's filesystem, the type of the one holding `dir` read by
/// `read`: one the store refuses, or FUSE, as `filesystem_unsafe`. One whose
/// type cannot be read is said so, as the store refuses it too.
pub fn filesystem(dir: &Path, read: fn(&Path) -> std::io::Result<String>, findings: &mut Findings) {
    use crate::paths::FilesystemVerdict;
    let subject = format!("the store's directory {}", dir.display());
    let detail = match read(dir) {
        Err(error) => format!(
            "its filesystem's type cannot be read ({error}), so the store refuses to open there"
        ),
        Ok(kind) => match crate::paths::judge_filesystem(&kind) {
            FilesystemVerdict::Local => return,
            FilesystemVerdict::Refused(kind) => format!(
                "it is on {kind}, a network or shared filesystem whose locking SQLite's \
                 write-ahead log cannot rely on: the store refuses to open there; move the data \
                 directory to a local disk"
            ),
            FilesystemVerdict::Fuse(kind) => format!(
                "it is on {kind}, a FUSE filesystem: the store opens there and warns, since an \
                 encrypted home is often FUSE and local, but its write-ahead log is safe only if \
                 the filesystem is local to this machine"
            ),
        },
    };
    findings.push(Finding::new(
        FindingKind::FilesystemUnsafe,
        subject,
        detail,
        None,
    ));
}

/// The free space of the filesystem holding `dir`, as `free` reads it,
/// below `floor`, as `disk_space_low`: the host refuses a new turn there and
/// ends a running one at its next iteration. One that cannot be read is said
/// so, since the host refuses work then too.
pub fn disk_space(
    dir: &Path,
    floor: u64,
    free: fn(&Path) -> std::io::Result<u64>,
    findings: &mut Findings,
) {
    let subject = format!("the filesystem holding {}", dir.display());
    let detail = match free(dir) {
        Ok(bytes) if bytes >= floor => return,
        Ok(bytes) => format!(
            "{bytes} byte(s) free, below the {floor} the host keeps to record why work stops: \
             it refuses a new turn and ends a running one until there is more"
        ),
        Err(error) => {
            format!("its free space cannot be read ({error}), so the host refuses a new turn there")
        }
    };
    findings.push(Finding::new(
        FindingKind::DiskSpaceLow,
        subject,
        detail,
        None,
    ));
}

fn database(reader: &Connection, findings: &mut Findings) -> StoreResult<()> {
    let mut statement = reader.prepare("PRAGMA integrity_check")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let line: String = column(row, 0)?;
        if line != "ok" {
            findings.push(Finding::new(
                FindingKind::DatabaseIntegrity,
                "database",
                line,
                None,
            ));
        }
    }
    let mut statement = reader.prepare("PRAGMA foreign_key_check")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let table: String = column(row, 0)?;
        let rowid: Option<i64> = column(row, 1)?;
        let parent: String = column(row, 2)?;
        findings.push(Finding::new(
            FindingKind::ForeignKey,
            match rowid {
                Some(rowid) => format!("{table} row {rowid}"),
                None => table,
            },
            format!("references a row of {parent} that does not exist"),
            None,
        ));
    }
    Ok(())
}

/// Every position the ledger skips that no deletion accounts for. A
/// session's deletion removes its history and leaves a tombstone naming the
/// positions removed, so a gap those positions explain is reported once, as the
/// deletion it is, and any other gap is a finding, never repaired: repairing it
/// would invent history.
fn ledger(reader: &Connection, findings: &mut Findings) -> StoreResult<()> {
    let deleted = crate::repository::session_deletion::list_all(reader)?;
    let removed: Vec<(u64, u64)> = {
        let mut ranges: Vec<(u64, u64)> = deleted
            .iter()
            .flat_map(|d| d.removed.iter().map(|r| (r.first.get(), r.last.get())))
            .collect();
        ranges.sort_unstable();
        ranges
    };
    for deletion in &deleted {
        findings.push(Finding::new(
            FindingKind::SessionDeleted,
            format!("session {}", deletion.session_id),
            format!(
                "deleted by {} at {}; {} ledger range(s) removed with it",
                deletion.deleted_by,
                deletion.deleted_at.to_rfc3339(),
                deletion.removed.len()
            ),
            None,
        ));
    }
    {
        let mut statement = reader.prepare(
            "SELECT session_id, kind, COUNT(*) FROM session_deletion_work
             GROUP BY session_id, kind ORDER BY session_id, kind",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let session: String = column(row, 0)?;
            let kind: String = column(row, 1)?;
            let count: i64 = column(row, 2)?;
            findings.push(Finding::new(
                FindingKind::DeletionUnfinished,
                format!("session {session}"),
                match kind.as_str() {
                    "BLOB" => format!(
                        "the content of {count} removed artifact blob(s) is still to remove"
                    ),
                    "FILE" => {
                        "the database file, still to rewrite, may hold what it removed".to_owned()
                    }
                    _ => "its copies in the evaluation store are still to remove".to_owned(),
                },
                Some(Repair::Recover),
            ));
        }
    }
    let mut statement = reader.prepare(
        "SELECT previous, global_seq FROM (
             SELECT global_seq, LAG(global_seq, 1, 0) OVER (ORDER BY global_seq) AS previous
             FROM events)
         WHERE global_seq <> previous + 1",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let previous: i64 = column(row, 0)?;
        let next: i64 = column(row, 1)?;
        for (first, last) in uncovered(previous + 1, next - 1, &removed) {
            findings.push(Finding::new(
                FindingKind::LedgerGap,
                format!("global_seq {first} to {last}"),
                "events are missing from the ledger",
                None,
            ));
        }
    }
    // Positions past the last event that the ledger once assigned.
    let highest: Option<i64> =
        reader.query_row("SELECT MAX(global_seq) FROM events", [], |row| row.get(0))?;
    let assigned: Option<i64> = reader
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'events'",
            [],
            |row| row.get(0),
        )
        .or_else(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    let highest = highest.unwrap_or(0);
    if let Some(assigned) = assigned
        && assigned > highest
    {
        for (first, last) in uncovered(highest + 1, assigned, &removed) {
            findings.push(Finding::new(
                FindingKind::LedgerGap,
                format!("global_seq {first} to {last}"),
                "the latest events are missing from the ledger",
                None,
            ));
        }
    }
    // A stream's gap is a deletion's when the stream is one a deleted
    // session shares with others, and the deletion removed at least as
    // many positions between the events either side of it as the stream
    // lacks: a memory's stream keeps the events of the sessions that
    // survive and loses a deleted one's, as the system's stream and a
    // shared folder's or extension's may. A deletion removes every stream
    // the session owned whole, so a gap in any other kind is a defect.
    let mut statement = reader.prepare(
        "SELECT stream_kind, stream_id, previous, stream_seq, previous_global, global_seq FROM (
             SELECT stream_kind, stream_id, stream_seq, global_seq,
                    LAG(stream_seq, 1, 0) OVER (
                        PARTITION BY stream_kind, stream_id ORDER BY stream_seq) AS previous,
                    LAG(global_seq, 1, 0) OVER (
                        PARTITION BY stream_kind, stream_id ORDER BY stream_seq)
                        AS previous_global
             FROM events)
         WHERE stream_seq <> previous + 1",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let kind: String = column(row, 0)?;
        let id: String = column(row, 1)?;
        let previous: i64 = column(row, 2)?;
        let next: i64 = column(row, 3)?;
        let previous_global: i64 = column(row, 4)?;
        let global: i64 = column(row, 5)?;
        let missing = next - previous - 1;
        let shared = matches!(
            kind.as_str(),
            "MEMORY" | "SYSTEM" | "WORKSPACE" | "EXTENSION"
        );
        let accounted = removed_between(previous_global, global, &removed);
        if shared && missing > 0 && accounted >= u64::try_from(missing).unwrap_or(u64::MAX) {
            continue;
        }
        findings.push(Finding::new(
            FindingKind::StreamGap,
            format!("{kind}:{id}"),
            format!(
                "stream_seq {} to {} are missing from the stream",
                previous + 1,
                next - 1
            ),
            None,
        ));
    }
    // A watermark is bookkeeping and safe to reset, but one past the head
    // claims events the ledger lacks, which is the ledger's problem to explain,
    // not the projection's: reported, never repaired.
    let head: Option<i64> =
        reader.query_row("SELECT MAX(global_seq) FROM events", [], |row| row.get(0))?;
    for offset in crate::repository::projection::list_offsets(reader)? {
        let ahead = head.is_none_or(|head| {
            u64::try_from(head).is_ok_and(|head| offset.last_global_seq.get() > head)
        });
        if ahead && offset.last_global_seq.get() > 0 {
            findings.push(Finding::new(
                FindingKind::WatermarkAhead,
                format!("projection {}", offset.projector),
                format!(
                    "its watermark is at {}, past the ledger's last event",
                    offset.last_global_seq.get()
                ),
                None,
            ));
        }
    }
    Ok(())
}

/// The runs of `first` to `last` that no range of `removed`, sorted, covers.
fn uncovered(first: i64, last: i64, removed: &[(u64, u64)]) -> Vec<(i64, i64)> {
    let mut out = Vec::new();
    let mut at = first;
    for &(from, to) in removed {
        let (from, to) = (
            i64::try_from(from).unwrap_or(i64::MAX),
            i64::try_from(to).unwrap_or(i64::MAX),
        );
        if to < at || at > last {
            continue;
        }
        if from > last {
            break;
        }
        if from > at {
            out.push((at, from - 1));
        }
        at = at.max(to.saturating_add(1));
    }
    if at <= last {
        out.push((at, last));
    }
    out
}

/// How many positions strictly between `after` and `before` `removed`
/// covers.
fn removed_between(after: i64, before: i64, removed: &[(u64, u64)]) -> u64 {
    removed
        .iter()
        .map(|&(from, to)| {
            let from = i64::try_from(from).unwrap_or(i64::MAX).max(after + 1);
            let to = i64::try_from(to).unwrap_or(i64::MAX).min(before - 1);
            u64::try_from(to - from + 1).unwrap_or(0)
        })
        .sum()
}

fn artifacts(
    reader: &Connection,
    root: &Path,
    depth: ArtifactDepth,
    findings: &mut Findings,
) -> StoreResult<()> {
    let ids: Vec<String> = {
        let mut statement = reader.prepare("SELECT id FROM artifacts ORDER BY created_at, id")?;
        statement
            .query_map([], |row| row.get(0))?
            .collect::<Result<_, _>>()?
    };
    // Each blob is read once however many rows share it, streamed, and what
    // it read as is kept to judge each row against, never its content: a
    // store's whole content need not fit in memory.
    let mut blobs: BTreeMap<String, Option<Content>> = BTreeMap::new();
    let mut named: BTreeSet<String> = BTreeSet::new();
    for raw in ids {
        let artifact = match raw
            .parse::<ArtifactId>()
            .map_err(|e| StoreError::corrupt("artifacts", "id", e))
            .and_then(|id| catalog::get_with(reader, id))
        {
            Ok(Some(artifact)) => artifact,
            Ok(None) => continue,
            Err(error) => {
                findings.push(Finding::new(
                    FindingKind::UnreadableRow,
                    format!("artifact {raw}"),
                    error.to_string(),
                    None,
                ));
                continue;
            }
        };
        // A purged row keeps its record and owns no content.
        if artifact.content_state == ArtifactContentState::Purged {
            continue;
        }
        named.insert(artifact.storage_key.clone());
        let subject = format!("artifact {}", artifact.id);
        let path = local_cas::blob_path(root, &artifact.storage_key);
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) if metadata.is_file() => metadata,
            Ok(_) | Err(_) => {
                findings.push(Finding::new(
                    FindingKind::ArtifactMissing,
                    subject,
                    format!("its content is not at {}", path.display()),
                    None,
                ));
                continue;
            }
        };
        match depth {
            ArtifactDepth::Sizes => {
                // A compressed blob's length says nothing of its content's,
                // and zstd's stream encoder records no content size, so
                // only its presence is checked.
                if artifact.compression == Compression::None && metadata.len() != artifact.size {
                    findings.push(Finding::new(
                        FindingKind::ArtifactCorrupt,
                        subject,
                        format!(
                            "its content is {} bytes and its record says {}",
                            metadata.len(),
                            artifact.size
                        ),
                        None,
                    ));
                }
            }
            ArtifactDepth::Rehash => {
                let content = blobs
                    .entry(artifact.storage_key.clone())
                    .or_insert_with(|| content_of(&path, artifact.compression));
                let wrong = match content {
                    None => Some("its content cannot be read or decompressed".to_owned()),
                    Some(content) if content.size != artifact.size => Some(format!(
                        "its content is {} bytes and its record says {}",
                        content.size, artifact.size
                    )),
                    Some(content) => match content.digest(artifact.digest.algorithm()) {
                        Some(found) if found == artifact.digest => None,
                        Some(found) => Some(format!(
                            "its content's digest is {found} and its record says {}",
                            artifact.digest
                        )),
                        None => Some(format!(
                            "its digest's algorithm, {}, is not one this build computes",
                            artifact.digest.algorithm().label()
                        )),
                    },
                };
                if let Some(wrong) = wrong {
                    findings.push(Finding::new(
                        FindingKind::ArtifactCorrupt,
                        subject,
                        wrong,
                        None,
                    ));
                }
            }
        }
    }
    // Content nothing available names.
    let blobs_dir = root.join("blobs");
    for key in local_cas::stored_keys(&blobs_dir)? {
        if !named.contains(&key) {
            findings.push(Finding::new(
                FindingKind::ArtifactOrphan,
                format!("blob {key}"),
                format!(
                    "no available artifact names this content; a host's start removes it once \
                     its file is older than the collection's grace, {} hours",
                    crate::artifact::collection::GRACE.as_secs() / 3600
                ),
                None,
            ));
        }
    }
    let temporaries = local_cas::temporaries_dir(root);
    match std::fs::read_dir(&temporaries) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|e| StoreError::io(temporaries.display(), e))?;
                if entry.path().is_file() {
                    findings.push(Finding::new(
                        FindingKind::ArtifactTemporary,
                        entry.path().display().to_string(),
                        "an interrupted artifact write left it",
                        Some(Repair::RemoveTemporary),
                    ));
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(StoreError::io(temporaries.display(), error)),
    }
    Ok(())
}

/// What a blob's decompressed content read as: its length and its digest by
/// every algorithm this build computes.
struct Content {
    size: u64,
    blake3: ContentDigest,
}

impl Content {
    /// The content's digest by `algorithm`, or `None` for one this build
    /// does not compute (the check uses the algorithm a digest is tagged with
    /// and decides nothing about which).
    fn digest(&self, algorithm: DigestAlgorithm) -> Option<ContentDigest> {
        match algorithm {
            DigestAlgorithm::Blake3 => Some(self.blake3.clone()),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }
}

/// A blob's decompressed content, read through once, or `None` if it
/// cannot be read or decompressed.
fn content_of(path: &Path, compression: Compression) -> Option<Content> {
    let file = std::fs::File::open(path).ok()?;
    let mut reader: Box<dyn std::io::Read> = match compression {
        Compression::None => Box::new(file),
        Compression::Zstd => Box::new(zstd::stream::read::Decoder::new(file).ok()?),
    };
    let mut hasher = blake3::Hasher::new();
    let size = std::io::copy(&mut reader, &mut hasher).ok()?;
    let blake3 = ContentDigest::new(
        DigestAlgorithm::Blake3,
        hasher.finalize().as_bytes().to_vec(),
    )
    .expect("blake3 output is the algorithm's declared length");
    Some(Content { size, blake3 })
}

fn journals(reader: &Connection, findings: &mut Findings) -> StoreResult<()> {
    for journal in changeset_repo::list_open_journals(reader)? {
        let finding = Finding::new(
            FindingKind::JournalOpen,
            format!("publish journal {}", journal.id),
            format!(
                "change set {}'s publish to workspace {} was interrupted; recovery finishes or \
                 undoes it",
                journal.changeset_id, journal.target_workspace_id
            ),
            Some(Repair::Recover),
        );
        // The folder it writes to, where its target is one on the host.
        let folder = workspace_repo::get(reader, journal.target_workspace_id)?
            .and_then(|workspace| workspace.host_path);
        findings.push(match folder {
            Some(folder) => finding.in_folder(folder),
            None => finding,
        });
    }
    Ok(())
}

/// The folder a host's recovery walks for `process` once it ends it `LOST`,
/// where it walks one: a task's process, with its agent, whose workspace is
/// a folder on the host and whose recorded sandbox mounted it writable, as
/// `oath_execution::background::recover_protected_paths` reads them; that
/// walk sets aside, in the data directory's quarantine, every nested
/// `.git`, `.oath` and repository there its launch did not bind, judged by
/// place alone. The mount's target is not read: the store keeps no sandbox's
/// constants, and a workspace is mounted at one place alone, as the store's
/// restore writers judge a writable folder (`repository::restore_writers`);
/// read so, a mount elsewhere would be judged walked, failing toward telling
/// the person.
fn walked_folder(
    reader: &Connection,
    process: &oath_core::process::Process,
) -> StoreResult<Option<String>> {
    use oath_core::sandbox::{MountAccess, MountSource};
    let (Some(_), Some(_), Some(workspace_id)) = (
        process.task_id,
        process.owner_agent_id,
        process.workspace_id,
    ) else {
        return Ok(None);
    };
    let Some(folder) =
        workspace_repo::get(reader, workspace_id)?.and_then(|workspace| workspace.host_path)
    else {
        return Ok(None);
    };
    let Some(sandbox) = sandbox_repo::get(reader, process.sandbox_id)? else {
        return Ok(None);
    };
    let writable = sandbox.spec.mounts.iter().any(|mount| {
        mount.source == MountSource::Workspace && mount.access == MountAccess::ReadWrite
    });
    Ok(writable.then_some(folder))
}

/// What a stopped host left running: under the host lock no host runs it.
fn left_running(reader: &Connection, findings: &mut Findings) -> StoreResult<()> {
    for turn in
        session_repo::list_turns_with_status(reader, oath_core::session::TurnStatus::Running)?
    {
        findings.push(Finding::new(
            FindingKind::TurnRunning,
            format!("turn {}", turn.id),
            // Its task goes on by itself only where nothing holds it: a
            // restore, three interruptions in a row, an hour down, or an
            // embedded command each leave it for the person.
            format!(
                "session {}'s turn was running when its host stopped; recovery ends it \
                 interrupted, and its task goes on in a new turn, or, where it is held, waits \
                 for `oath session resume`",
                turn.session_id
            ),
            Some(Repair::Recover),
        ));
    }
    for invocation in inference_repo::list_started_invocations(reader)? {
        findings.push(Finding::new(
            FindingKind::InvocationStarted,
            format!("model call {}", invocation.id),
            "no answer was recorded before its host stopped; recovery ends it unknown, charging \
             nothing",
            Some(Repair::Recover),
        ));
    }
    for kernel in kernel_repo::list_running(reader)? {
        findings.push(Finding::new(
            FindingKind::KernelUnended,
            format!("kernel {}", kernel.id),
            format!(
                "session {}'s kernel was never ended; recovery ends it lost",
                kernel.session_id
            ),
            Some(Repair::Recover),
        ));
    }
    for run in crate::repository::plugin::list_live(reader)? {
        findings.push(Finding::new(
            FindingKind::PluginRunLive,
            format!("plugin run {}", run.id),
            format!(
                "{}'s run was never stopped; recovery stops it and revokes its grants",
                run.identity.qualified()
            ),
            Some(Repair::Recover),
        ));
    }
    for process in process_repo::list_unended(reader)? {
        let subject = format!("process {}", process.id);
        let program = &process.command.program;
        findings.push(match walked_folder(reader, &process)? {
            None => Finding::new(
                FindingKind::ProcessUnended,
                subject,
                format!("{program} was never ended; recovery ends it lost"),
                Some(Repair::Recover),
            ),
            Some(folder) => Finding::new(
                FindingKind::ProcessUnended,
                subject,
                format!(
                    "{program} was never ended, and could write to {folder}; recovery ends it \
                     lost and sets aside, in the data directory's quarantine, every nested \
                     .git, .oath and repository in that folder its launch did not bind, \
                     recording each and telling the session's next turn"
                ),
                Some(Repair::Recover),
            )
            .in_folder(folder),
        });
    }
    Ok(())
}

/// Every reference memory keeps to what supports it resolves.
fn evidence(reader: &Connection, findings: &mut Findings) -> StoreResult<()> {
    let checks: [(&str, &str); 3] = [
        (
            "SELECT 'memory ' || e.memory_id, e.evidence_kind, e.evidence_id
             FROM memory_evidence e
             WHERE (e.evidence_kind = 'EVENT'
                    AND NOT EXISTS (SELECT 1 FROM events v WHERE v.id = e.evidence_id))
                OR (e.evidence_kind = 'ARTIFACT'
                    AND NOT EXISTS (SELECT 1 FROM artifacts a WHERE a.id = e.evidence_id))
                OR (e.evidence_kind = 'MEMORY'
                    AND NOT EXISTS (SELECT 1 FROM memories m WHERE m.id = e.evidence_id))
             ORDER BY e.memory_id",
            "its evidence",
        ),
        (
            "SELECT 'memory proposal ' || s.proposal_id, 'EVENT', s.event_id
             FROM memory_proposal_sources s
             WHERE NOT EXISTS (SELECT 1 FROM events v WHERE v.id = s.event_id)
             ORDER BY s.proposal_id, s.position",
            "its source",
        ),
        (
            "SELECT 'memory ' || r.source_memory_id, 'EVENT', r.source_event_id
             FROM memory_relations r
             WHERE NOT EXISTS (SELECT 1 FROM events v WHERE v.id = r.source_event_id)
             ORDER BY r.source_memory_id",
            "the event recording its relation",
        ),
    ];
    for (query, what) in checks {
        let mut statement = reader.prepare(query)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let subject: String = column(row, 0)?;
            let kind: String = column(row, 1)?;
            let id: String = column(row, 2)?;
            findings.push(Finding::new(
                FindingKind::EvidenceUnresolved,
                subject,
                format!("{what}, {} {id}, does not exist", kind.to_ascii_lowercase()),
                None,
            ));
        }
    }
    Ok(())
}

/// The text index's rows that should be there: every memory not forgotten
/// and every proposal not forgotten that is still proposed or kept as a
/// shadow, each with its words.
const INDEXED: &str = "SELECT 'MEMORY', id, content FROM memories
                       WHERE forgotten_at IS NULL AND content <> ''
                       UNION ALL
                       SELECT 'PROPOSAL', id, proposed_content FROM memory_proposals
                       WHERE forgotten_at IS NULL AND status IN ('PROPOSED', 'SHADOW')
                         AND proposed_content <> ''";

/// Every derived index row resolves to its record, and every record the
/// text index should hold is in it. Vectors are written after the fact and may
/// be absent; only one whose record is gone is a finding.
fn index(reader: &Connection, findings: &mut Findings) -> StoreResult<()> {
    let expected: BTreeSet<(String, String)> = {
        let mut statement = reader.prepare(INDEXED)?;
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<_, _>>()?
    };
    let mut held: BTreeMap<(String, String), usize> = BTreeMap::new();
    {
        let mut statement = reader.prepare("SELECT owner_kind, owner_id FROM memory_fts")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            *held.entry((column(row, 0)?, column(row, 1)?)).or_default() += 1;
        }
    }
    for ((kind, id), count) in &held {
        let owner = owner(kind, id);
        if !expected.contains(&(kind.clone(), id.clone())) {
            findings.push(Finding::new(
                FindingKind::IndexStale,
                format!("text index row of {owner}"),
                "its record is gone, forgotten or no longer recalled",
                Some(Repair::RebuildIndex),
            ));
        } else if *count > 1 {
            findings.push(Finding::new(
                FindingKind::IndexStale,
                format!("text index rows of {owner}"),
                format!("it is indexed {count} times"),
                Some(Repair::RebuildIndex),
            ));
        }
    }
    for (kind, id) in &expected {
        if !held.contains_key(&(kind.clone(), id.clone())) {
            findings.push(Finding::new(
                FindingKind::IndexMissing,
                owner(kind, id),
                "it is not in the text index, so recall cannot find it by its words",
                Some(Repair::RebuildIndex),
            ));
        }
    }
    let mut statement = reader.prepare(
        "SELECT v.owner_kind, v.owner_id, v.space_id FROM memory_vectors v
         WHERE (v.owner_kind = 'MEMORY' AND NOT EXISTS (
                    SELECT 1 FROM memories m WHERE m.id = v.owner_id AND m.forgotten_at IS NULL))
            OR (v.owner_kind = 'PROPOSAL' AND NOT EXISTS (
                    SELECT 1 FROM memory_proposals p
                    WHERE p.id = v.owner_id AND p.forgotten_at IS NULL
                      AND p.status IN ('PROPOSED', 'SHADOW')))
         ORDER BY v.owner_kind, v.owner_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let kind: String = column(row, 0)?;
        let id: String = column(row, 1)?;
        let space: String = column(row, 2)?;
        findings.push(Finding::new(
            FindingKind::IndexStale,
            format!("vector of {} in space {space}", owner(&kind, &id)),
            "its record is gone, forgotten or no longer recalled",
            Some(Repair::RebuildIndex),
        ));
    }
    Ok(())
}

fn owner(kind: &str, id: &str) -> String {
    match kind {
        "MEMORY" => format!("memory {id}"),
        "PROPOSAL" => format!("memory proposal {id}"),
        other => format!("{} {id}", other.to_ascii_lowercase()),
    }
}

/// What `--repair`'s rebuild of memory's derived indexes did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rebuilt {
    /// Text index rows written.
    pub text_rows: u64,
    /// Vectors removed whose record was gone, forgotten or no longer
    /// recalled. The rest are kept: writing one needs a model (`oath memory
    /// reindex`).
    pub vectors_removed: u64,
}

/// Rebuild memory's text index from its records, in one transaction, and
/// remove every vector whose record no longer has one. Derived state only:
/// nothing canonical changes and no event is recorded.
///
/// # Errors
///
/// Returns the store's error; the transaction then changes nothing.
pub fn rebuild_memory_index(db: &Database) -> StoreResult<Rebuilt> {
    let mut writer = db.writer();
    let tx = writer.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute("DELETE FROM memory_fts", [])?;
    let text_rows = tx.execute(
        &format!("INSERT INTO memory_fts (owner_kind, owner_id, content) {INDEXED}"),
        [],
    )? as u64;
    let vectors_removed = tx.execute(
        "DELETE FROM memory_vectors
         WHERE (owner_kind = 'MEMORY' AND NOT EXISTS (
                    SELECT 1 FROM memories m WHERE m.id = owner_id AND m.forgotten_at IS NULL))
            OR (owner_kind = 'PROPOSAL' AND NOT EXISTS (
                    SELECT 1 FROM memory_proposals p
                    WHERE p.id = owner_id AND p.forgotten_at IS NULL
                      AND p.status IN ('PROPOSED', 'SHADOW')))",
        [],
    )? as u64;
    tx.commit()?;
    Ok(Rebuilt {
        text_rows,
        vectors_removed,
    })
}

/// Every agent's parent exists, its depth is its parent's plus one, and
/// its root is its parent's root; a root is its own, at depth zero.
fn lineage(reader: &Connection, findings: &mut Findings) -> StoreResult<()> {
    let mut statement = reader.prepare(
        "SELECT c.id, c.parent_agent_id, c.depth, c.root_agent_id,
                p.id, p.depth, p.root_agent_id
         FROM agents c LEFT JOIN agents p ON p.id = c.parent_agent_id
         ORDER BY c.created_at, c.id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let id: String = column(row, 0)?;
        let parent: Option<String> = column(row, 1)?;
        let depth: i64 = column(row, 2)?;
        let root: String = column(row, 3)?;
        let found: Option<String> = column(row, 4)?;
        let parent_depth: Option<i64> = column(row, 5)?;
        let parent_root: Option<String> = column(row, 6)?;
        let wrong = match (&parent, &found) {
            (None, _) if depth != 0 => Some(format!("it has no parent and its depth is {depth}")),
            (None, _) if root != id => Some(format!("it has no parent and its root is {root}")),
            (None, _) => None,
            (Some(parent), None) => Some(format!("its parent, {parent}, does not exist")),
            (Some(parent), Some(_)) => {
                let parent_depth = parent_depth.unwrap_or_default();
                let parent_root = parent_root.unwrap_or_default();
                if depth != parent_depth + 1 {
                    Some(format!(
                        "its depth is {depth} and its parent {parent}'s is {parent_depth}"
                    ))
                } else if root != parent_root {
                    Some(format!(
                        "its root is {root} and its parent {parent}'s is {parent_root}"
                    ))
                } else {
                    None
                }
            }
        };
        if let Some(wrong) = wrong {
            findings.push(Finding::new(
                FindingKind::LineageBroken,
                format!("agent {id}"),
                wrong,
                None,
            ));
        }
    }
    Ok(())
}

/// Every active grant and every standing rule not withdrawn whose scope
/// names a wildcard on a public suffix, as `grant_public_suffix`,
/// information. Each was stored before the host refused one; the broker judges
/// its scope unreadable, so the grant answers nothing and an allow on it
/// applies to nothing. Nothing is changed: only the person can say which host
/// beneath the suffix they meant, by answering again.
fn public_suffix_scopes(reader: &Connection, findings: &mut Findings) -> StoreResult<()> {
    let never = "which the broker no longer honours: anyone may register a site beneath it";
    for grant in crate::repository::grant::list_active(reader)? {
        if let Some(suffix) = grant.resource_scope.public_suffix_wildcard() {
            findings.push(Finding::new(
                FindingKind::GrantPublicSuffix,
                format!("grant {} {}", grant.id, grant.capability),
                format!(
                    "it names *.{suffix}, a wildcard on a public suffix, {never}; it answers \
                     nothing, and a host beneath the suffix is asked for again"
                ),
                None,
            ));
        }
    }
    let connect: oath_core::capability::Capability = "network.connect"
        .parse()
        .map_err(|e| StoreError::corrupt("policy_rules", "subject", e))?;
    for rule in crate::repository::policy::list_for_capability(reader, &connect)? {
        let oath_core::capability::PolicyMatcher::Capability {
            resource: oath_core::capability::ResourceMatch::Scope { resource_scope },
            ..
        } = &rule.matcher
        else {
            continue;
        };
        if rule.revoked_at.is_some() {
            continue;
        }
        if let Some(suffix) = resource_scope.public_suffix_wildcard() {
            findings.push(Finding::new(
                FindingKind::GrantPublicSuffix,
                format!("policy rule {} {}", rule.id, connect),
                format!(
                    "it names *.{suffix}, a wildcard on a public suffix, {never}; an allow on it \
                     applies to nothing, and a restriction on it to every request for \
                     {connect}"
                ),
                None,
            ));
        }
    }
    Ok(())
}

/// What `restore_points_held` measures each folder's holdings against: the
/// person's `[undo] keep_bytes` and `keep_present_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreBounds {
    /// A folder's past versions kept, in bytes of content.
    pub keep_bytes: u64,
    /// A folder's present content kept, in bytes of content.
    pub keep_present_bytes: u64,
}

/// The most restore points a `restore_content_missing` finding names; the
/// rest are counted. **Provisional**: a person needs the first few to know
/// which turns cannot be put back, and the count for the rest.
const POINTS_NAMED: usize = 5;

/// The most directories `restore_points_held` names for a folder, the
/// largest first.
const LEFT_OUT_NAMED: usize = 10;

/// The restore store's three checks, of the store rooted at `restore_root`,
/// read and never changed:
///
/// - `restore_content_missing`, a defect: each blob a kept or open restore
///   point needs, its change list and the contents it names, or, for an
///   open one, its opening state and what that state holds, that the store
///   lacks, by row or by file, or whose content does not match its digest
///   (by its size alone at `--quick`), naming the restore points it leaves
///   short; never repaired, since a missing content would be invented;
/// - `index_stale`, for a folder whose `restore_contents.holders`, a count
///   derived from its latest state, disagrees with that state: `--repair`
///   rebuilds it ([`rebuild_restore_holders`]);
/// - `restore_points_held`, information: for each folder with restore
///   points kept or open, how many and of how many sessions, the oldest,
///   its past versions against `keep_bytes`, its present content against
///   `keep_present_bytes`, and every directory they leave out, at most ten,
///   the largest first, each with why and the `[undo]` line that would
///   change it.
///
/// # Errors
///
/// Returns the store's error when the rows cannot be read.
pub fn restore_store(
    db: &std::sync::Arc<Database>,
    restore_root: &Path,
    depth: ArtifactDepth,
    bounds: &RestoreBounds,
    findings: &mut Findings,
) -> StoreResult<()> {
    use crate::repository::restore as rows;
    let clock: std::sync::Arc<dyn oath_core::time::Clock> =
        std::sync::Arc::new(oath_core::time::SystemClock);
    let store =
        crate::restore::RestoreStore::open_existing(restore_root, std::sync::Arc::clone(db), clock);
    let reader = db.reader()?;
    for folder in rows::restore_folders(&reader)? {
        let points = rows::points_in_folder(&reader, folder)?;
        restore_content(&reader, &store, &points, depth, findings)?;
        restore_holders(&reader, &store, folder, findings)?;
        restore_held(&reader, folder, &points, bounds, findings)?;
    }
    Ok(())
}

/// What a folder's kept and open restore points need of the restore store,
/// and which of them need each blob.
fn restore_needs(
    reader: &Connection,
    store: &crate::restore::RestoreStore,
    points: &[oath_core::restore::RestorePoint],
) -> StoreResult<BTreeMap<ContentDigest, BTreeSet<oath_core::ids::RestorePointId>>> {
    use crate::repository::restore as rows;
    use oath_core::restore::RestorePointStatus;
    let mut needs: BTreeMap<ContentDigest, BTreeSet<oath_core::ids::RestorePointId>> =
        BTreeMap::new();
    let mut need = |digest: ContentDigest, point| {
        needs.entry(digest).or_default().insert(point);
    };
    for point in points {
        match point.status {
            RestorePointStatus::Expired => {}
            RestorePointStatus::Closed => {
                if let Some(digest) = &point.changes_digest {
                    need(digest.clone(), point.id);
                }
                for digest in rows::point_contents(reader, point.id)? {
                    need(digest, point.id);
                }
            }
            // An open one needs its opening state to be closed, every scan
            // it is read through, and what that state holds to be put back.
            RestorePointStatus::Open => {
                let Some(opened) = rows::scan(reader, point.opened_scan_id)? else {
                    continue;
                };
                if opened.state_digest.is_none() {
                    continue;
                }
                if let Some(whole) =
                    rows::whole_at_or_before(reader, point.workspace_id, opened.seq)?
                {
                    for scan in rows::scans_for_folder(reader, point.workspace_id, whole.seq)? {
                        if scan.seq > opened.seq {
                            break;
                        }
                        if let Some(digest) = scan.state_digest {
                            need(digest, point.id);
                        }
                    }
                }
                if let Ok(state) = store.state_at(point.workspace_id, opened.seq) {
                    for digest in state.state.held().into_keys() {
                        need(digest, point.id);
                    }
                }
            }
        }
    }
    Ok(needs)
}

/// `restore_content_missing` for one folder's restore points.
fn restore_content(
    reader: &Connection,
    store: &crate::restore::RestoreStore,
    points: &[oath_core::restore::RestorePoint],
    depth: ArtifactDepth,
    findings: &mut Findings,
) -> StoreResult<()> {
    use crate::repository::restore as rows;
    for (digest, short) in restore_needs(reader, store, points)? {
        let wrong = match rows::blob(reader, &digest)? {
            None => Some("the restore store has no row for it"),
            Some(blob) => match depth {
                ArtifactDepth::Rehash => match store.read(&digest) {
                    Ok(_) => None,
                    Err(StoreError::RestoreContentGone { .. }) => {
                        Some("the restore store lacks its file")
                    }
                    Err(StoreError::RestoreContentCorrupt { .. }) => {
                        Some("its file does not match its digest")
                    }
                    Err(other) => return Err(other),
                },
                ArtifactDepth::Sizes => match std::fs::metadata(store.blob_path(&digest)) {
                    Err(_) => Some("the restore store lacks its file"),
                    Ok(metadata) if metadata.len() != blob.stored_size => {
                        Some("its file is not the size its row records")
                    }
                    Ok(_) => None,
                },
            },
        };
        let Some(wrong) = wrong else {
            continue;
        };
        let mut named: Vec<String> = short
            .iter()
            .take(POINTS_NAMED)
            .map(ToString::to_string)
            .collect();
        if short.len() > POINTS_NAMED {
            named.push(format!("and {} more", short.len() - POINTS_NAMED));
        }
        findings.push(Finding::new(
            FindingKind::RestoreContentMissing,
            format!("restore content {digest}"),
            format!(
                "{wrong}; it leaves restore point(s) {} short: undoing them cannot put back \
                 what it held, and nothing can make it again",
                named.join(", ")
            ),
            None,
        ));
    }
    Ok(())
}

/// `holders` checked against the folder's latest state, as `index_stale`.
fn restore_holders(
    reader: &Connection,
    store: &crate::restore::RestoreStore,
    folder: oath_core::ids::WorkspaceId,
    findings: &mut Findings,
) -> StoreResult<()> {
    let Some(expected) = expected_holders(store, folder)? else {
        return Ok(());
    };
    let stored: BTreeMap<ContentDigest, u64> =
        crate::repository::restore::contents_for_folder(reader, folder)?
            .into_iter()
            .map(|content| (content.digest, content.holders))
            .collect();
    let wrong = expected
        .keys()
        .chain(stored.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|digest| {
            expected.get(*digest).copied().unwrap_or(0) != stored.get(*digest).copied().unwrap_or(0)
        })
        .count();
    if wrong > 0 {
        findings.push(Finding::new(
            FindingKind::IndexStale,
            format!("restore contents of folder {folder}"),
            format!(
                "{wrong} content(s) whose holders, the paths of the folder's latest state \
                 holding each, disagree with that state"
            ),
            Some(Repair::RebuildIndex),
        ));
    }
    Ok(())
}

/// How many paths of `folder`'s latest state hold each content, as a scan
/// counts them: `None` where the latest state cannot be read, which
/// `restore_content_missing` reports.
fn expected_holders(
    store: &crate::restore::RestoreStore,
    folder: oath_core::ids::WorkspaceId,
) -> StoreResult<Option<BTreeMap<ContentDigest, u64>>> {
    match store.latest_state(folder) {
        Ok(Some(latest)) => Ok(Some(latest.state.held())),
        Ok(None) => Ok(Some(BTreeMap::new())),
        Err(
            StoreError::NotFound { .. }
            | StoreError::RestoreContentGone { .. }
            | StoreError::RestoreContentCorrupt { .. }
            | StoreError::CorruptRow { .. },
        ) => Ok(None),
        Err(other) => Err(other),
    }
}

/// `restore_points_held` for one folder.
fn restore_held(
    reader: &Connection,
    folder: oath_core::ids::WorkspaceId,
    points: &[oath_core::restore::RestorePoint],
    bounds: &RestoreBounds,
    findings: &mut Findings,
) -> StoreResult<()> {
    use crate::repository::restore as rows;
    use oath_core::restore::RestorePointStatus;
    let kept: Vec<_> = points
        .iter()
        .filter(|point| point.status != RestorePointStatus::Expired)
        .collect();
    let Some(oldest) = kept.first() else {
        return Ok(());
    };
    let sessions: BTreeSet<_> = kept.iter().map(|point| point.session_id).collect();
    let contents = rows::contents_for_folder(reader, folder)?;
    let held: BTreeSet<&ContentDigest> = contents
        .iter()
        .filter(|content| content.holders > 0)
        .map(|content| &content.digest)
        .collect();
    let size = |digest: &ContentDigest| -> StoreResult<u64> {
        Ok(rows::blob(reader, digest)?.map_or(0, |blob| blob.size))
    };
    let mut present = 0u64;
    for digest in &held {
        present = present.saturating_add(size(digest)?);
    }
    let mut needed = BTreeSet::new();
    for point in kept
        .iter()
        .filter(|point| point.status == RestorePointStatus::Closed)
    {
        needed.extend(rows::point_contents(reader, point.id)?);
    }
    let mut past = 0u64;
    for digest in needed.iter().filter(|digest| !held.contains(digest)) {
        past = past.saturating_add(size(digest)?);
    }
    // Each directory once, as its latest kept restore point measured it.
    let mut left: BTreeMap<&str, &oath_core::restore::LeftOutDirectory> = BTreeMap::new();
    for point in &kept {
        for directory in &point.left_out {
            left.insert(&directory.path, directory);
        }
    }
    let mut left: Vec<_> = left.into_values().collect();
    left.sort_by(|a, b| {
        (b.bytes, b.entries)
            .cmp(&(a.bytes, a.entries))
            .then_with(|| a.path.cmp(&b.path))
    });
    let mut detail = format!(
        "{} restore point(s) kept or open, of {} session(s), the oldest taken {}; {past} \
         byte(s) of past versions against keep_bytes {}; {present} byte(s) of present content \
         against keep_present_bytes {}",
        kept.len(),
        sessions.len(),
        oldest.taken_at.to_rfc3339(),
        bounds.keep_bytes,
        bounds.keep_present_bytes,
    );
    if !left.is_empty() {
        let named: Vec<String> = left
            .iter()
            .take(LEFT_OUT_NAMED)
            .map(|directory| {
                format!(
                    "{} ({}, {} entries and {} bytes as far as measured): {}",
                    serde_json::to_string(&directory.path).unwrap_or_default(),
                    match directory.why {
                        oath_core::restore::NotKept::Ignored => "a large ignored directory",
                        oath_core::restore::NotKept::FolderBound => "past the folder's bound",
                        _ => "past the walk's entries",
                    },
                    directory.entries,
                    directory.bytes,
                    directory.line(),
                )
            })
            .collect();
        detail.push_str(&format!("; they leave out {}", named.join("; ")));
        if left.len() > LEFT_OUT_NAMED {
            detail.push_str(&format!(
                "; and {} more directory(ies)",
                left.len() - LEFT_OUT_NAMED
            ));
        }
    }
    findings.push(Finding::new(
        FindingKind::RestorePointsHeld,
        format!("restore points of folder {folder}"),
        detail,
        None,
    ));
    Ok(())
}

/// Rebuild each folder's `restore_contents.holders`, a count derived from
/// its latest state, for `--repair`: each content's holders set to the paths of
/// that state holding it, a content no longer held released at the folder's
/// latest scan, so no open restore point taken before is left short by its
/// removal, and one held with no row recorded. Derived state only: nothing
/// canonical changes and no event is recorded, as [`rebuild_memory_index`]
/// rebuilds memory's. Run under the host lock, so no scan moves the counts
/// meanwhile. Returns how many rows changed.
///
/// # Errors
///
/// Returns the store's error; a folder's transaction then changes nothing.
pub fn rebuild_restore_holders(
    db: &std::sync::Arc<Database>,
    restore_root: &Path,
) -> StoreResult<u64> {
    use crate::repository::restore as rows;
    let clock: std::sync::Arc<dyn oath_core::time::Clock> =
        std::sync::Arc::new(oath_core::time::SystemClock);
    let store =
        crate::restore::RestoreStore::open_existing(restore_root, std::sync::Arc::clone(db), clock);
    let folders = rows::restore_folders(&db.reader()?)?;
    let mut changed = 0u64;
    for folder in folders {
        let Some(expected) = expected_holders(&store, folder)? else {
            continue;
        };
        let mut connection = db.writer();
        let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let latest = rows::latest_scan(&tx, folder)?.map_or(1, |scan| scan.seq);
        let stored: BTreeMap<ContentDigest, u64> = rows::contents_for_folder(&tx, folder)?
            .into_iter()
            .map(|content| (content.digest, content.holders))
            .collect();
        for (digest, holders) in &stored {
            let want = expected.get(digest).copied().unwrap_or(0);
            if want == *holders {
                continue;
            }
            let released = (want == 0).then_some(latest);
            tx.execute(
                "UPDATE restore_contents SET holders = ?3, released_seq = ?4
                 WHERE workspace_id = ?1 AND digest = ?2",
                rusqlite::params![
                    folder.to_string(),
                    digest.to_string(),
                    i64::try_from(want).unwrap_or(i64::MAX),
                    released.map(|seq| i64::try_from(seq).unwrap_or(i64::MAX)),
                ],
            )?;
            changed += 1;
        }
        for (digest, holders) in &expected {
            if stored.contains_key(digest) || rows::blob(&tx, digest)?.is_none() {
                continue;
            }
            tx.execute(
                "INSERT INTO restore_contents (workspace_id, digest, holders, released_seq)
                 VALUES (?1, ?2, ?3, NULL)",
                rusqlite::params![
                    folder.to_string(),
                    digest.to_string(),
                    i64::try_from(*holders).unwrap_or(i64::MAX),
                ],
            )?;
            changed += 1;
        }
        tx.commit()?;
    }
    Ok(changed)
}
