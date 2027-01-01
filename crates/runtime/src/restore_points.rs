//! Taking and closing restore points at a root turn's spans.
//!
//! A **restore point** records one span of a root agent's work in its
//! folder. A span begins at a root turn's `turn.started` and at each
//! `turn.resumed`, and ends at its `turn.waiting` or `turn.completed`; what
//! changed between the scan that took the point and the scan that closed
//! it is the span's, each change kept with who could have made it
//! (`oath_store::repository::restore_writers`).
//!
//! # The gate
//!
//! No operation of a span starts until its restore point is taken
//! (`crate::turn`, `begin_operation`): a read waits too, so one rule holds
//! without a list of which tools write. The opening scan runs on a thread
//! of its own, beside the turn's first context compilation and model call,
//! which write nothing, so in steady state it delays nothing; a resumed
//! span's held calls run before any model call, so there it is waited for
//! at once, its walk bounded at the resumed span's 15 seconds.
//!
//! # One sequence per folder, and no scan waiting on itself
//!
//! Each scan takes the folder's locks (`FolderLocks`: its scan lock and
//! its publish lock, and every overlapping folder's, in one order),
//! commits its row, its state and its restore point, tells the host's
//! cache, and lets the locks go, all on the one thread that scanned. No
//! thread ever holds a folder's locks while it asks for them again, which
//! is the one way a `flock` held by an open file waits for ever in its own
//! process: a span's close and the next span's opening, and two sessions'
//! scans of one folder in one host, each take the locks on a thread of
//! their own, the second waiting for the first to commit and let go.
//!
//! # When one cannot be taken
//!
//! A scan that cannot be stored or recorded records the restore point with
//! coverage `NONE`, a full disk counted `DISK_FLOOR`, and the span runs. A
//! store failing that far fails the turn's own commits soon after; a turn
//! refused because its safety net failed would make undo's failure stop all
//! work.
//!
//! # Who takes them
//!
//! A runtime built for a person's host, the command line's, the daemon's
//! and the editor adapter's, sets [`UndoSettings`] from `[undo]` in the
//! system's or the person's `config.toml`, on by default; one built by
//! [`crate::RuntimeConfig::new`], for an embedding, a test or an evaluation
//! lab, takes none unless asked. A child's turn, and a turn whose workspace is
//! not its session's root, takes none.

use std::collections::BTreeMap;
use std::sync::Arc;

use oath_core::event::{DomainEvent, GlobalSeq, NewEvent, StreamRef};
use oath_core::ids::{
    AgentId, CheckpointId, EventId, PrincipalId, RestoreId, RestorePointId, SessionId, TaskId,
    TurnId, WorkspaceId, WorkspaceScanId,
};
use oath_core::restore::{
    ChangeCounts, ChangeListEntry, EntryState, NotKept, RestoreCoverage, RestorePoint,
    RestorePointClosedBy, RestorePointReason, RestorePointStatus, WorkspaceScan,
    WorkspaceScanStatus,
};
use oath_core::time::{Clock, Timestamp};
use oath_execution::isolation::restore::{
    FolderLocks, RestoreScan, ScanBounds, ScanRequest, UndoPaths, reached,
};
use oath_execution::isolation::{WorkspaceError, WorkspaceService};
use oath_store::repository::restore::{self as rows, JournalChange};
use oath_store::repository::restore_writers::{self, SpanChange};
use oath_store::restore::{RestoreStore, ScanState, state};
use oath_store::{Database, DeferredCause, EventStore as _, EventWriter, StateMutation};

use crate::error::{RuntimeError, RuntimeResult};

/// How many turns and restores of a session undo keeps by default
/// (`[undo] keep_turns`). **Provisional**: undo that reaches back days of work,
/// and a bound a long session does not outgrow. Read here; applied by expiry's
/// passes.
pub const KEEP_TURNS: u32 = 50;

/// How many days undo keeps by default (`[undo] keep_days`). **Provisional**: a
/// month, past which a person reaches for their repository's history rather
/// than an agent's undo.
pub const KEEP_DAYS: u32 = 30;

/// How many bytes of a folder's past versions undo keeps by default
/// (`[undo] keep_bytes`). **Provisional**, 2 GiB.
pub const KEEP_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// What undo keeps, and whether it takes restore points at all: `[undo]`
/// as the system's and the person's `config.toml` give it, the person's
/// over the system's for each key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoSettings {
    /// Whether a restore point is taken before each span of a root turn's
    /// work. `true` by default.
    pub enabled: bool,
    /// A session's latest turns and restores kept ([`KEEP_TURNS`]).
    pub keep_turns: u32,
    /// The days kept ([`KEEP_DAYS`]).
    pub keep_days: u32,
    /// A folder's past versions kept, in bytes ([`KEEP_BYTES`]).
    pub keep_bytes: u64,
    /// A folder's present content kept, in bytes: the scan's
    /// `FOLDER_BOUND` (`oath_execution::isolation::restore::FOLDER_BOUND`),
    /// past which it stores no new content for the folder.
    pub keep_present_bytes: u64,
    /// Globs a scan keeps whatever Git says.
    pub include: Vec<String>,
    /// Globs a scan leaves, `exclude` winning.
    pub exclude: Vec<String>,
    /// The scan's other bounds: the host's ([`ScanBounds::HOST`]); a test
    /// gives smaller ones, so a rule is shown at a small bound.
    pub bounds: ScanBounds,
    /// The most blobs one expiry pass removes: the host's
    /// [`oath_store::restore::PASS_BLOBS`], no `[undo]` key; a test gives a
    /// smaller one, so what runs pass after pass is shown at a few files.
    pub pass_blobs: usize,
    /// How long a plan or a restore asked just after a root turn ended
    /// waits for this host to close the turn's span: the host's
    /// [`oath_core::restore::SPAN_CLOSE_WAIT`], no `[undo]` key; a test
    /// gives a shorter one, so the bound is shown without waiting it out.
    pub close_wait: std::time::Duration,
}

impl UndoSettings {
    /// The settings `[undo]` has with nothing given: on, bounds.
    #[must_use]
    pub fn host() -> Self {
        Self {
            enabled: true,
            keep_turns: KEEP_TURNS,
            keep_days: KEEP_DAYS,
            keep_bytes: KEEP_BYTES,
            keep_present_bytes: ScanBounds::HOST.folder_bytes,
            include: Vec::new(),
            exclude: Vec::new(),
            bounds: ScanBounds::HOST,
            pass_blobs: oath_store::restore::PASS_BLOBS,
            close_wait: oath_core::restore::SPAN_CLOSE_WAIT,
        }
    }

    /// The same settings, with `[undo]`'s keys that `keys` gives over them.
    #[must_use]
    pub fn with(mut self, keys: &UndoKeys) -> Self {
        if let Some(enabled) = keys.enabled {
            self.enabled = enabled;
        }
        if let Some(turns) = keys.keep_turns {
            self.keep_turns = turns;
        }
        if let Some(days) = keys.keep_days {
            self.keep_days = days;
        }
        if let Some(bytes) = keys.keep_bytes {
            self.keep_bytes = bytes;
        }
        if let Some(bytes) = keys.keep_present_bytes {
            self.keep_present_bytes = bytes;
        }
        if let Some(include) = &keys.include {
            self.include.clone_from(include);
        }
        if let Some(exclude) = &keys.exclude {
            self.exclude.clone_from(exclude);
        }
        self
    }

    /// The bounds a scan of a folder runs under: [`Self::bounds`], its
    /// folder's present content [`Self::keep_present_bytes`].
    #[must_use]
    pub const fn scan_bounds(&self) -> ScanBounds {
        ScanBounds {
            folder_bytes: self.keep_present_bytes,
            ..self.bounds
        }
    }

    /// The person's `include` and `exclude`, as a scan matches them.
    ///
    /// # Errors
    ///
    /// Says which glob is not one, never quoting it.
    pub fn paths(&self) -> Result<UndoPaths, String> {
        UndoPaths::new(&self.include, &self.exclude)
    }
}

impl Default for UndoSettings {
    fn default() -> Self {
        Self::host()
    }
}

/// `[undo]`'s keys as one `config.toml` gives them, each absent where it
/// gives none: read by `crate::instructions::parse_config_values` beside
/// `[instructions]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UndoKeys {
    /// `enabled`.
    pub enabled: Option<bool>,
    /// `keep_turns`.
    pub keep_turns: Option<u32>,
    /// `keep_days`.
    pub keep_days: Option<u32>,
    /// `keep_bytes`.
    pub keep_bytes: Option<u64>,
    /// `keep_present_bytes`.
    pub keep_present_bytes: Option<u64>,
    /// `include`.
    pub include: Option<Vec<String>>,
    /// `exclude`.
    pub exclude: Option<Vec<String>>,
}

/// Read a size `[undo]` gives: a count of bytes, or a string of whole
/// binary units, `"2GiB"`, `"512 MiB"`, `"64KiB"`, `"1TiB"` or `"10B"`.
/// **Provisional**: writes `"2GiB"` and `"4GiB"`; binary units alone, so no
/// size is read two ways. Never zero.
///
/// # Errors
///
/// Says why the value is not a size.
pub fn parse_size(value: &toml::Value) -> Result<u64, String> {
    let bytes = match value {
        toml::Value::Integer(n) => u64::try_from(*n).map_err(|_| "is negative".to_owned())?,
        toml::Value::String(text) => {
            let text = text.trim();
            let digits = text.chars().take_while(char::is_ascii_digit).count();
            let (number, unit) = text.split_at(digits);
            let number: u64 = number
                .parse()
                .map_err(|_| "names no whole number of bytes".to_owned())?;
            let scale: u64 = match unit.trim() {
                "" | "B" => 1,
                "KiB" => 1 << 10,
                "MiB" => 1 << 20,
                "GiB" => 1 << 30,
                "TiB" => 1 << 40,
                _ => return Err("names a unit other than B, KiB, MiB, GiB or TiB".to_owned()),
            };
            number
                .checked_mul(scale)
                .ok_or_else(|| "is too large".to_owned())?
        }
        _ => return Err("is not a size".to_owned()),
    };
    if bytes == 0 {
        return Err("is zero".to_owned());
    }
    Ok(bytes)
}

/// Whose span a restore point records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpanOf {
    /// A root turn's span, begun at its start or at a resumption.
    Turn {
        /// The turn.
        turn_id: TurnId,
        /// `TURN_STARTED` or `TURN_RESUMED`.
        reason: RestorePointReason,
        /// A turn's first span: the checkpoint before its message.
        checkpoint_id: Option<CheckpointId>,
        /// The turn's task.
        task_id: Option<TaskId>,
        /// The root agent.
        agent_id: AgentId,
    },
    /// A restore's own span, and the one around its rollback: taken and closed
    /// under the locks the restore holds ([`RestorePoints::take_under`],
    /// [`RestorePoints::close_under`]).
    Restore {
        /// The restore.
        restore_id: RestoreId,
    },
}

impl SpanOf {
    const fn reason(&self) -> RestorePointReason {
        match self {
            Self::Turn { reason, .. } => *reason,
            Self::Restore { .. } => RestorePointReason::Restore,
        }
    }

    const fn turn_id(&self) -> Option<TurnId> {
        match self {
            Self::Turn { turn_id, .. } => Some(*turn_id),
            Self::Restore { .. } => None,
        }
    }

    const fn restore_id(&self) -> Option<RestoreId> {
        match self {
            Self::Turn { .. } => None,
            Self::Restore { restore_id } => Some(*restore_id),
        }
    }

    /// An event of the span, attributed as its turn's are.
    fn event(
        &self,
        session_id: SessionId,
        principal_id: PrincipalId,
        workspace_id: WorkspaceId,
        at: Timestamp,
        payload: DomainEvent,
    ) -> oath_core::event::NewEventBuilder {
        let mut builder = NewEvent::builder(StreamRef::session(session_id), at, payload)
            .principal(principal_id)
            .session(session_id)
            .workspace(workspace_id);
        if let Self::Turn {
            turn_id,
            task_id,
            agent_id,
            ..
        } = self
        {
            builder = builder.turn(*turn_id).agent(*agent_id);
            if let Some(task_id) = task_id {
                builder = builder.task(*task_id);
            }
        }
        builder
    }
}

/// What taking one restore point names, every identity and its time
/// chosen before its scan begins, by the thread whose turn it is: so a
/// ledger's identities do not depend on how its turn and its scan
/// interleave.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Taking {
    pub(crate) point_id: RestorePointId,
    pub(crate) scan_id: WorkspaceScanId,
    pub(crate) event_id: EventId,
    pub(crate) session_id: SessionId,
    pub(crate) principal_id: PrincipalId,
    pub(crate) workspace_id: WorkspaceId,
    pub(crate) of: SpanOf,
    /// The span's `turn.started` or `turn.resumed`, which the taking is
    /// caused by; for a restore's own span, its `workspace.restore.started`
    /// or a host's `recovery.started`.
    pub(crate) caused_by: Option<EventId>,
    pub(crate) at: Timestamp,
    /// Whether the span resumes a turn: its scan's time is then the
    /// resumed span's bound.
    pub(crate) resumed: bool,
}

/// What closing one restore point names, chosen before its scan begins.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Closing {
    pub(crate) scan_id: WorkspaceScanId,
    pub(crate) event_id: EventId,
    pub(crate) closed_by: RestorePointClosedBy,
    /// The turn's `turn.waiting` or `turn.completed`, or a host's
    /// `recovery.started`.
    pub(crate) caused_by: Option<EventId>,
    pub(crate) at: Timestamp,
}

/// A restore point taken and recorded, open: what its close needs.
#[derive(Debug, Clone)]
pub(crate) struct Opened {
    pub(crate) point_id: RestorePointId,
    pub(crate) session_id: SessionId,
    pub(crate) principal_id: PrincipalId,
    pub(crate) workspace_id: WorkspaceId,
    pub(crate) of: SpanOf,
    /// The state the scan that took it recorded, `None` for a point taken
    /// with nothing (`NONE`), whose span's changes cannot be known.
    pub(crate) state: Option<Arc<ScanState>>,
    /// Whether that scan stopped at a bound before it reached the whole
    /// folder.
    pub(crate) cut: bool,
    /// The last ledger position committed before the scan that took it
    /// began (contract for `restore_writers::Span`).
    pub(crate) after: GlobalSeq,
    /// How many files the scan that took it read, none for a point read
    /// back from the store or taken with nothing: what the restore-point
    /// benchmark counts ([`MeasuredSpan`]).
    pub(crate) read: u64,
}

/// Why a scan could not be stored or recorded, as its `NONE` record says
/// it: a full disk counted `DISK_FLOOR`, and the rest in the host's log.
#[derive(Debug)]
struct Why {
    full_disk: bool,
    detail: String,
}

impl Why {
    fn of_workspace(error: &WorkspaceError) -> Self {
        let full_disk = match error {
            WorkspaceError::Io(io) => full(io.kind()),
            WorkspaceError::Store(store) => store_full(store),
            _ => false,
        };
        Self {
            full_disk,
            detail: error.to_string(),
        }
    }

    fn of_store(error: &oath_store::StoreError) -> Self {
        Self {
            full_disk: store_full(error),
            detail: error.to_string(),
        }
    }

    fn not_kept(&self) -> BTreeMap<NotKept, u64> {
        if self.full_disk {
            BTreeMap::from([(NotKept::DiskFloor, 1)])
        } else {
            BTreeMap::new()
        }
    }
}

fn full(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
    )
}

fn store_full(error: &oath_store::StoreError) -> bool {
    match error {
        oath_store::StoreError::Io { source, .. } => full(source.kind()),
        _ => false,
    }
}

/// What a close does when its scan cannot be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WhenUnscanned {
    /// A span's close: the point is closed with a scan recorded `NONE`, its
    /// changes unknown.
    CloseWithNothing,
    /// A host's start: the point is left open, logged, for the next start
    /// that reaches its folder and for `oath doctor`, and the host starts.
    LeaveOpen,
}

/// The host's restore points: the folders' scans, the restore store and the
/// ledger, shared by every turn the host runs; and the settings one of them began
/// with, which it keeps to its end, a span being closed by what it was opened by.
#[derive(Debug, Clone)]
pub(crate) struct RestorePoints {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    workspaces: Arc<WorkspaceService>,
    store: Arc<RestoreStore>,
    clock: Arc<dyn Clock>,
    settings: UndoSettings,
    paths: UndoPaths,
    live: Arc<LiveSpans>,
}

impl RestorePoints {
    /// The host's restore points, its folders scanned by `workspaces`,
    /// whose restore store is `store`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Configuration`] for an `include` or
    /// `exclude` glob that is not one.
    pub(crate) fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        workspaces: Arc<WorkspaceService>,
        store: Arc<RestoreStore>,
        clock: Arc<dyn Clock>,
        settings: UndoSettings,
    ) -> RuntimeResult<Self> {
        let paths = settings.paths().map_err(RuntimeError::Configuration)?;
        Ok(Self {
            db,
            writer,
            workspaces,
            store,
            clock,
            settings,
            paths,
            live: Arc::default(),
        })
    }

    /// The same, by `settings`: what whoever begins now is given, where what the
    /// host holds has changed since these were made.
    pub(crate) fn by(self: &Arc<Self>, settings: &UndoSettings) -> Arc<Self> {
        if self.settings == *settings {
            return Arc::clone(self);
        }
        match settings.paths() {
            Ok(paths) => Arc::new(Self {
                settings: settings.clone(),
                paths,
                ..Self::clone(self)
            }),
            // Judged as it was taken up, so none is a glob that is not one.
            Err(error) => {
                tracing::warn!(%error, "undo goes on by the settings it had");
                Arc::clone(self)
            }
        }
    }

    /// Whether a root turn's spans take restore points (`[undo] enabled`).
    pub(crate) const fn enabled(&self) -> bool {
        self.settings.enabled
    }

    /// The restore store.
    pub(crate) fn store(&self) -> &Arc<RestoreStore> {
        &self.store
    }

    /// The folders' service its scans walk, a plan's walk among them.
    pub(crate) fn workspaces(&self) -> &Arc<WorkspaceService> {
        &self.workspaces
    }

    /// The spans of root turns this host has opened and not yet closed or
    /// let go: what a plan or a restore asked as a turn ends waits on.
    pub(crate) fn live(&self) -> &Arc<LiveSpans> {
        &self.live
    }

    /// How long a plan or a restore waits for this host to close a span
    /// ([`UndoSettings::close_wait`]).
    pub(crate) const fn close_wait(&self) -> std::time::Duration {
        self.settings.close_wait
    }

    /// The identities and time of a taking, chosen now.
    pub(crate) fn taking(
        &self,
        session_id: SessionId,
        principal_id: PrincipalId,
        workspace_id: WorkspaceId,
        of: SpanOf,
        caused_by: Option<EventId>,
        resumed: bool,
    ) -> Taking {
        Taking {
            point_id: self.writer.ids().next(),
            scan_id: self.writer.ids().next(),
            event_id: self.writer.ids().next(),
            session_id,
            principal_id,
            workspace_id,
            of,
            caused_by,
            at: self.clock.now(),
            resumed,
        }
    }

    /// The identities and time of a close, chosen now.
    pub(crate) fn closing(
        &self,
        closed_by: RestorePointClosedBy,
        caused_by: Option<EventId>,
    ) -> Closing {
        Closing {
            scan_id: self.writer.ids().next(),
            event_id: self.writer.ids().next(),
            closed_by,
            caused_by,
            at: self.clock.now(),
        }
    }

    /// Begin taking a restore point on a thread of its own, beside what its
    /// turn does next: a span whose [`Span::taken`] is the gate.
    pub(crate) fn open(self: &Arc<Self>, taking: Taking) -> Span {
        // Live from before its point is taken until after it is closed: a
        // plan that finds the turn ended while its close is still to come
        // finds the span live here, whether or not its point is taken yet.
        let live = match taking.of {
            SpanOf::Turn { turn_id, .. } => Some(self.live.hold(taking.point_id, turn_id)),
            SpanOf::Restore { .. } => None,
        };
        let points = Arc::clone(self);
        Span {
            taking: Some(tokio::task::spawn_blocking(move || {
                points.take(&taking, None).0
            })),
            taken: None,
            live,
        }
    }

    /// Close `span`'s restore point once its turn's `turn.waiting` or
    /// `turn.completed` is committed (`closing.caused_by`), on a thread of
    /// its own, waiting for its taking first: a span that ended with no
    /// operation waits for its scan before its close. Then, its locks let go,
    /// the folder's expiry pass, one and bounded.
    pub(crate) async fn close(self: &Arc<Self>, mut span: Span, closing: Closing) {
        // Live until the close is committed or given up, on whichever
        // thread that happens, the expiry pass after it apart.
        let live = span.live.take();
        let Some(opened) = span.taken().await.cloned() else {
            return;
        };
        let points = Arc::clone(self);
        let closed = tokio::task::spawn_blocking(move || {
            // The span's end committed, its closing scan not recorded: a host
            // killed here leaves the point open, which the next start closes
            // `RECOVERY`.
            oath_core::failpoint!("restore_point.closing");
            let (_, closed) = points.close_point(
                &opened,
                &closing,
                &BTreeMap::new(),
                None,
                WhenUnscanned::CloseWithNothing,
            );
            drop(live);
            // Then the folder's expiry pass, the close's locks let go,
            // bounded so a turn's end waits for no more than one, caused by the
            // close it follows.
            if closed {
                points.expire(opened.workspace_id, Some(closing.event_id));
            }
        })
        .await;
        if let Err(error) = closed {
            tracing::warn!(%error, "a restore point's close did not finish; the next start closes it");
        }
    }

    /// The scan a span's restore point is taken or closed by, and a plan's
    /// walk of the folder walks as.
    pub(crate) fn request(&self, workspace_id: WorkspaceId, resumed: bool) -> ScanRequest {
        ScanRequest {
            workspace_id,
            bounds: self.settings.scan_bounds(),
            resumed,
            undo: self.paths.clone(),
        }
    }

    /// The ledger's last position now, or before the first.
    fn head(&self) -> oath_store::StoreResult<GlobalSeq> {
        Ok(oath_store::SqliteEventStore::from_writer(&self.writer)
            .head()?
            .unwrap_or(GlobalSeq::new(0)))
    }

    /// Take a restore point for `taking`: the folder's locks, the scan, and in
    /// one last commit its row, its state, what it holds, the point and
    /// `workspace.restore_point.taken`; then the cache told and the locks let
    /// go, or, under `held`, given back. A scan that cannot be stored or
    /// recorded is recorded with coverage `NONE`. Returns the point, `None`
    /// only where not even that could be recorded, and the locks given back for
    /// a caller that held them.
    pub(crate) fn take(
        &self,
        taking: &Taking,
        held: Option<FolderLocks>,
    ) -> (Option<Opened>, Option<FolderLocks>) {
        let holding = held.is_some();
        let (opened, locks) = self.take_locked(taking, held);
        // Locks it took itself go as it returns, its scan committed and the
        // cache told: none is ever held past its scan on this thread.
        (opened, locks.filter(|_| holding))
    }

    fn take_locked(
        &self,
        taking: &Taking,
        held: Option<FolderLocks>,
    ) -> (Option<Opened>, Option<FolderLocks>) {
        let locks = match held.map_or_else(|| self.workspaces.lock_folder(taking.workspace_id), Ok)
        {
            Ok(locks) => locks,
            Err(error) => {
                tracing::warn!(%error, folder = %taking.workspace_id,
                    "a restore point's folder could not be locked; it is recorded with nothing");
                return (
                    self.record_none(taking, &Why::of_workspace(&error), None),
                    None,
                );
            }
        };
        let after = match self.head() {
            Ok(after) => after,
            Err(error) => {
                return (
                    self.record_none(taking, &Why::of_store(&error), None),
                    Some(locks),
                );
            }
        };
        let request = self.request(taking.workspace_id, taking.resumed);
        let mut scan = match self.workspaces.scan_folder_holding(locks, &request) {
            Ok(scan) => scan,
            Err(error) => {
                tracing::warn!(%error, folder = %taking.workspace_id,
                    "a restore point's scan failed; it is recorded with nothing and the span runs");
                // The scan let its locks go: taken again for the record,
                // on this thread, which holds none now.
                let locks = self.workspaces.lock_folder(taking.workspace_id).ok();
                return (
                    self.record_none(taking, &Why::of_workspace(&error), None),
                    locks,
                );
            }
        };
        match self.commit_taken(taking, &scan, None) {
            Ok(recorded) => {
                if let Err(error) = self.workspaces.remember_scan(&scan, &recorded) {
                    tracing::debug!(%error, "the folder's cache was not written; the next scan reads every file once");
                }
                let opened = Opened {
                    point_id: taking.point_id,
                    session_id: taking.session_id,
                    principal_id: taking.principal_id,
                    workspace_id: taking.workspace_id,
                    of: taking.of,
                    cut: scan.cut(),
                    read: scan.read,
                    state: Some(Arc::new(std::mem::take(&mut scan.state))),
                    after,
                };
                (Some(opened), scan.release())
            }
            Err(error) => {
                tracing::warn!(%error, folder = %taking.workspace_id,
                    "a restore point's scan could not be recorded; it is recorded with nothing");
                let locks = scan.release();
                (
                    self.record_none(taking, &Why::of_store(&error), None),
                    locks,
                )
            }
        }
    }

    /// A scan's row, its state stored whole or as a difference from the
    /// folder's latest stored state (never from a scan that stored
    /// nothing), the mutations that record it and move what the folder
    /// holds (contract), and the state's blob, which the commit naming it
    /// checks again ([`Own`]).
    fn scan_record(
        &self,
        scan: &RestoreScan,
        scan_id: WorkspaceScanId,
        at: Timestamp,
        owns: &mut Vec<Own>,
    ) -> oath_store::StoreResult<(WorkspaceScan, Vec<StateMutation>)> {
        let latest = scan.latest.as_ref();
        let (whole, bytes) = state::next_blob(latest, &scan.state);
        let digest = self.put_own(bytes, owns)?;
        let seq = rows::latest_scan(&self.db.reader()?, scan.workspace_id)?
            .map_or(1, |latest| latest.seq + 1);
        let row = WorkspaceScan {
            id: scan_id,
            workspace_id: scan.workspace_id,
            seq,
            whole,
            state_digest: Some(digest),
            status: WorkspaceScanStatus::Kept,
            coverage: scan.coverage,
            not_kept: scan.not_kept.clone(),
            entries: scan.state.len() as u64,
            stored_bytes: scan.stored_bytes,
            taken_at: at,
        };
        // Moved from the latest stored state, read without a copy.
        let changes = match latest {
            Some(latest) => latest.state.holder_changes(&scan.state),
            None => ScanState::new().holder_changes(&scan.state),
        };
        let mutations = vec![
            StateMutation::InsertWorkspaceScan(Box::new(row.clone())),
            StateMutation::HoldRestoreContents {
                workspace_id: scan.workspace_id,
                seq,
                changes,
            },
        ];
        Ok((row, mutations))
    }

    /// Stage `bytes`, a scan's state or a span's change list, as a blob its
    /// commit will name, kept among `owns` so that commit stores it, with
    /// the record's other blob in one batch, and checks it again
    /// ([`Self::commit_scan`]).
    fn put_own(
        &self,
        bytes: Vec<u8>,
        owns: &mut Vec<Own>,
    ) -> oath_store::StoreResult<oath_core::artifact::ContentDigest> {
        let staged = self.store.stage(&bytes)?;
        let digest = staged.digest().clone();
        owns.push(Own {
            digest: digest.clone(),
            bytes,
            staged: Some(staged),
        });
        Ok(digest)
    }

    /// Make the last commit of `scan`'s record, `commit_naming` makes it: every
    /// content the scan reused, and every blob of `owns` the caller stored
    /// itself, checked again in the commit's transaction, and any gone staged
    /// again, from the folder or from its bytes, and the commit made again. A
    /// state or a change list the store found stored already is reused, and an
    /// expiry pass of another folder may take its row before this commit when
    /// nothing else names it; so is a content.
    fn commit_scan(
        &self,
        scan: &RestoreScan,
        owns: &mut [Own],
        event: &NewEvent,
        mutations: &[StateMutation],
    ) -> oath_store::StoreResult<()> {
        // The record's own blobs, its state and its change list, placed
        // together, each synced before its rename and its rename before
        // the commit naming it, as every blob is: one batch rather than one
        // each.
        self.store.store(
            owns.iter_mut()
                .filter_map(|own| own.staged.take())
                .collect(),
        )?;
        let owns = &*owns;
        let reused = scan.reused.iter().chain(owns.iter().map(|own| &own.digest));
        self.store.commit_naming(
            &self.writer,
            reused,
            &mut |digest| match owns.iter().find(|own| &own.digest == digest) {
                Some(own) => self.store.stage(&own.bytes).map(Some),
                None => scan.restage(digest),
            },
            &mut || vec![(event.clone(), mutations.to_vec())],
        )?;
        Ok(())
    }

    /// A scan that stored nothing, recorded `NONE` with why, next in the
    /// folder's sequence.
    fn none_record(
        &self,
        workspace_id: WorkspaceId,
        scan_id: WorkspaceScanId,
        why: &Why,
        at: Timestamp,
    ) -> oath_store::StoreResult<WorkspaceScan> {
        let seq =
            rows::latest_scan(&self.db.reader()?, workspace_id)?.map_or(1, |latest| latest.seq + 1);
        Ok(WorkspaceScan {
            id: scan_id,
            workspace_id,
            seq,
            whole: true,
            state_digest: None,
            status: WorkspaceScanStatus::Kept,
            coverage: RestoreCoverage::None,
            not_kept: why.not_kept(),
            entries: 0,
            stored_bytes: 0,
            taken_at: at,
        })
    }

    /// The restore point `taking` records, as its scan found the folder.
    fn point(
        taking: &Taking,
        coverage: RestoreCoverage,
        left_out: Vec<oath_core::restore::LeftOutDirectory>,
    ) -> RestorePoint {
        RestorePoint {
            id: taking.point_id,
            workspace_id: taking.workspace_id,
            session_id: taking.session_id,
            turn_id: taking.of.turn_id(),
            restore_id: taking.of.restore_id(),
            reason: taking.of.reason(),
            status: RestorePointStatus::Open,
            coverage,
            opened_scan_id: taking.scan_id,
            closed_scan_id: None,
            closed_by: None,
            checkpoint_id: match taking.of {
                SpanOf::Turn { checkpoint_id, .. } => checkpoint_id,
                SpanOf::Restore { .. } => None,
            },
            changes: None,
            changes_digest: None,
            left_out,
            overlapped_session_ids: Vec::new(),
            taken_at: taking.at,
            closed_at: None,
        }
    }

    /// `workspace.restore_point.taken` for `point`, opened by `scan`.
    fn taken_event(taking: &Taking, scan: &WorkspaceScan, point: &RestorePoint) -> NewEvent {
        let kept = scan
            .entries
            .saturating_sub(scan.not_kept.values().sum::<u64>().min(scan.entries));
        let ignored = point
            .left_out
            .iter()
            .filter(|directory| directory.why == NotKept::Ignored)
            .count();
        let builder = taking
            .of
            .event(
                taking.session_id,
                taking.principal_id,
                taking.workspace_id,
                taking.at,
                DomainEvent::RestorePointTaken(oath_core::event::RestorePointTaken {
                    restore_point_id: point.id,
                    workspace_id: point.workspace_id,
                    turn_id: point.turn_id,
                    restore_id: point.restore_id,
                    reason: point.reason,
                    scan_id: scan.id,
                    coverage: point.coverage,
                    kept,
                    not_kept: scan.not_kept.clone(),
                    left_out: u32::try_from(ignored).unwrap_or(u32::MAX),
                }),
            )
            .id(taking.event_id);
        match taking.caused_by {
            Some(cause) => builder.caused_by(cause).build(),
            None => builder.build(),
        }
    }

    /// Commit a taking's scan and its point, every content it reused
    /// checked again in the same transaction (`commit_naming`).
    fn commit_taken(
        &self,
        taking: &Taking,
        scan: &RestoreScan,
        journal: Option<&StateMutation>,
    ) -> oath_store::StoreResult<WorkspaceScan> {
        let mut owns = Vec::new();
        let (row, mut mutations) = self.scan_record(scan, taking.scan_id, taking.at, &mut owns)?;
        let point = Self::point(taking, scan.coverage, scan.left_out.clone());
        let event = Self::taken_event(taking, &row, &point);
        mutations.push(StateMutation::InsertRestorePoint(Box::new(point)));
        // A restore's own point, or the one around its rollback, is named
        // by its journal in the point's own commit, so no kill leaves a
        // restore's point its journal does not name.
        if let Some(change) = journal {
            mutations.push(change.clone());
        }
        self.commit_scan(scan, &mut owns, &event, &mutations)?;
        Ok(row)
    }

    /// Record `taking`'s point with coverage `NONE` and why, the span
    /// running. `None` where even that could not be recorded: the store is
    /// failing, and the span runs with no point.
    fn record_none(
        &self,
        taking: &Taking,
        why: &Why,
        journal: Option<&StateMutation>,
    ) -> Option<Opened> {
        let recorded = self
            .none_record(taking.workspace_id, taking.scan_id, why, taking.at)
            .and_then(|row| {
                let point = Self::point(taking, RestoreCoverage::None, Vec::new());
                let event = Self::taken_event(taking, &row, &point);
                let mut mutations = vec![
                    StateMutation::InsertWorkspaceScan(Box::new(row)),
                    StateMutation::InsertRestorePoint(Box::new(point)),
                ];
                // Named by its journal in its own commit, as a scan's point
                // is.
                if let Some(change) = journal {
                    mutations.push(change.clone());
                }
                self.writer.commit(event, mutations)
            });
        match recorded {
            Ok(_) => {
                tracing::warn!(reason = %why.detail, folder = %taking.workspace_id,
                    "a restore point was recorded with nothing; the span's folder cannot be put back");
                Some(Opened {
                    point_id: taking.point_id,
                    session_id: taking.session_id,
                    principal_id: taking.principal_id,
                    workspace_id: taking.workspace_id,
                    of: taking.of,
                    state: None,
                    cut: true,
                    after: GlobalSeq::new(0),
                    read: 0,
                })
            }
            Err(error) => {
                tracing::warn!(%error, reason = %why.detail, folder = %taking.workspace_id,
                    "a restore point could not be recorded at all; the span runs with none");
                None
            }
        }
    }

    /// Take a restore's own restore point, or the one around its rollback,
    /// under `locks` the restore holds from its first step to its last and goes
    /// on holding: its scan asks for no lock (`scan_folder_under`), so none is
    /// ever asked for twice on a thread that holds it. `change` is the
    /// journal's naming of the point, [`JournalChange::OwnPoint`] or
    /// [`JournalChange::RollbackPoint`], committed in the point's own commit,
    /// its scan's or, for a scan that cannot be stored, its record with
    /// nothing: so a host killed at any moment leaves either no such point or
    /// one its journal names. `None` only where not even that could be
    /// recorded, and the journal names none.
    pub(crate) fn take_under(
        &self,
        taking: &Taking,
        locks: &FolderLocks,
        change: fn(RestorePointId) -> JournalChange,
    ) -> Option<Opened> {
        let SpanOf::Restore { restore_id } = taking.of else {
            return None;
        };
        let journal = StateMutation::ChangeRestoreJournal {
            restore_id,
            change: change(taking.point_id),
        };
        let after = match self.head() {
            Ok(after) => after,
            Err(error) => return self.record_none(taking, &Why::of_store(&error), Some(&journal)),
        };
        let request = self.request(taking.workspace_id, false);
        let mut scan = match self.workspaces.scan_folder_under(locks, &request) {
            Ok(scan) => scan,
            Err(error) => {
                tracing::warn!(%error, folder = %taking.workspace_id,
                    "a restore's own restore point could not be scanned; it is recorded with nothing");
                return self.record_none(taking, &Why::of_workspace(&error), Some(&journal));
            }
        };
        match self.commit_taken(taking, &scan, Some(&journal)) {
            Ok(recorded) => {
                if let Err(error) = self.workspaces.remember_scan(&scan, &recorded) {
                    tracing::debug!(%error, "the folder's cache was not written; the next scan reads every file once");
                }
                Some(Opened {
                    point_id: taking.point_id,
                    session_id: taking.session_id,
                    principal_id: taking.principal_id,
                    workspace_id: taking.workspace_id,
                    of: taking.of,
                    cut: scan.cut(),
                    read: scan.read,
                    state: Some(Arc::new(std::mem::take(&mut scan.state))),
                    after,
                })
            }
            Err(error) => {
                tracing::warn!(%error, folder = %taking.workspace_id,
                    "a restore's own restore point could not be recorded; it is recorded with nothing");
                self.record_none(taking, &Why::of_store(&error), Some(&journal))
            }
        }
    }

    /// Close a restore's own restore point, or the one around its rollback,
    /// by a scan under `locks` the restore goes on holding, as
    /// [`Self::take_under`] takes it: `restored` the entry the restore, or
    /// its rollback, left at each path it wrote, booked to it. Whether it was
    /// closed; one that could not be is left open, for its journal's settling
    /// at a later start.
    pub(crate) fn close_under(
        &self,
        opened: &Opened,
        closing: &Closing,
        restored: &BTreeMap<String, Option<EntryState>>,
        locks: &FolderLocks,
    ) -> bool {
        let request = self.request(opened.workspace_id, false);
        let scanned = self.workspaces.scan_folder_under(locks, &request);
        let until = self.head().ok();
        let scan = match scanned {
            Ok(scan) => scan,
            Err(error) => {
                tracing::warn!(%error, point = %opened.point_id,
                    "a restore's own restore point's closing scan failed; it is closed with nothing");
                return self.close_none(opened, closing, &Why::of_workspace(&error), until);
            }
        };
        match self.commit_closed(opened, closing, restored, &scan, until) {
            Ok(recorded) => {
                if let Err(error) = self.workspaces.remember_scan(&scan, &recorded) {
                    tracing::debug!(%error, "the folder's cache was not written; the next scan reads every file once");
                }
                true
            }
            Err(error) => {
                tracing::warn!(%error, point = %opened.point_id,
                    "a restore's own restore point's close could not be recorded; it is closed with nothing");
                self.close_none(opened, closing, &Why::of_store(&error), until)
            }
        }
    }

    /// What closing the stored open restore point `point_id` needs, read
    /// from the store: a restore's own, at a host's start.
    pub(crate) fn opened(&self, point_id: RestorePointId) -> RuntimeResult<Option<Opened>> {
        let point = rows::point(&self.db.reader()?, point_id)?;
        match point {
            Some(point) if point.status == RestorePointStatus::Open => self.opened_of(&point),
            _ => Ok(None),
        }
    }

    /// Close `opened` by a scan of its folder: the span's changes, the
    /// difference between the scan that took it and this one, each with who
    /// could have made it, its change list stored and what undoing it needs,
    /// and the other sessions whose turns ran in the folder during it,
    /// committed in one last commit with the scan and
    /// `workspace.restore_point.closed`. `restored` is, for a restore's own
    /// span, the entry the restore wrote at each path it wrote. Returns the
    /// locks given back for a caller that held them, and whether the point was
    /// closed.
    pub(crate) fn close_point(
        &self,
        opened: &Opened,
        closing: &Closing,
        restored: &BTreeMap<String, Option<EntryState>>,
        held: Option<FolderLocks>,
        when_unscanned: WhenUnscanned,
    ) -> (Option<FolderLocks>, bool) {
        let holding = held.is_some();
        let (locks, closed, _) = self.close_locked(opened, closing, restored, held, when_unscanned);
        (locks.filter(|_| holding), closed)
    }

    /// As [`Self::close_point`], also saying how many files its scan read.
    fn close_locked(
        &self,
        opened: &Opened,
        closing: &Closing,
        restored: &BTreeMap<String, Option<EntryState>>,
        held: Option<FolderLocks>,
        when_unscanned: WhenUnscanned,
    ) -> (Option<FolderLocks>, bool, u64) {
        let locks = match held.map_or_else(|| self.workspaces.lock_folder(opened.workspace_id), Ok)
        {
            Ok(locks) => locks,
            Err(error) => {
                tracing::warn!(%error, point = %opened.point_id,
                    "a restore point's folder could not be locked; it is left open");
                return (None, false, 0);
            }
        };
        let request = self.request(opened.workspace_id, false);
        let scanned = self.workspaces.scan_folder_holding(locks, &request);
        let until = self.head().ok();
        let mut scan = match scanned {
            Ok(scan) => scan,
            Err(error) => {
                if when_unscanned == WhenUnscanned::LeaveOpen {
                    tracing::warn!(%error, point = %opened.point_id, folder = %opened.workspace_id,
                        "a restore point's folder could not be scanned; it is left open for the \
                         next start that reaches it");
                    return (None, false, 0);
                }
                tracing::warn!(%error, point = %opened.point_id,
                    "a restore point's closing scan failed; it is closed with nothing");
                let locks = self.workspaces.lock_folder(opened.workspace_id).ok();
                let closed = self.close_none(opened, closing, &Why::of_workspace(&error), until);
                return (locks, closed, 0);
            }
        };
        let read = scan.read;
        match self.commit_closed(opened, closing, restored, &scan, until) {
            Ok(recorded) => {
                if let Err(error) = self.workspaces.remember_scan(&scan, &recorded) {
                    tracing::debug!(%error, "the folder's cache was not written; the next scan reads every file once");
                }
                (scan.release(), true, read)
            }
            Err(error) => {
                let locks = scan.release();
                if when_unscanned == WhenUnscanned::LeaveOpen {
                    tracing::warn!(%error, point = %opened.point_id,
                        "a restore point's close could not be recorded; it is left open");
                    return (locks, false, read);
                }
                tracing::warn!(%error, point = %opened.point_id,
                    "a restore point's close could not be recorded; it is closed with nothing");
                let closed = self.close_none(opened, closing, &Why::of_store(&error), until);
                (locks, closed, read)
            }
        }
    }

    /// The writers' span of `opened`, ending at `until`.
    fn writers_span(opened: &Opened, until: Option<GlobalSeq>) -> restore_writers::Span {
        restore_writers::Span {
            session_id: opened.session_id,
            workspace_id: opened.workspace_id,
            after: opened.after,
            until,
            restore: opened.of.restore_id(),
        }
    }

    /// Commit a close: its scan, its change list and the point closed.
    fn commit_closed(
        &self,
        opened: &Opened,
        closing: &Closing,
        restored: &BTreeMap<String, Option<EntryState>>,
        scan: &RestoreScan,
        until: Option<GlobalSeq>,
    ) -> oath_store::StoreResult<WorkspaceScan> {
        let span = Self::writers_span(opened, until);
        let entries = match &opened.state {
            Some(found) => {
                let changes = span_changes(found, opened.cut, &scan.state, scan.cut());
                let reader = self.db.reader()?;
                let writers = restore_writers::change_writers(
                    &reader,
                    &span,
                    &changes
                        .iter()
                        .map(|(path, _, left)| SpanChange {
                            path,
                            left: left.as_ref(),
                        })
                        .collect::<Vec<_>>(),
                    restored,
                )?;
                changes
                    .into_iter()
                    .zip(writers)
                    .map(|((path, found, left), writer)| ChangeListEntry {
                        path,
                        found,
                        left,
                        writer,
                    })
                    .collect()
            }
            // Taken with nothing: no state to tell the span's changes by.
            None => Vec::new(),
        };
        let mut owns = Vec::new();
        let changes_digest = if entries.is_empty() {
            None
        } else {
            Some(self.put_own(state::encode_change_list(&entries)?, &mut owns)?)
        };
        let overlapped = restore_writers::overlapped_sessions(&self.db.reader()?, &span)?;
        let (row, mut mutations) =
            self.scan_record(scan, closing.scan_id, closing.at, &mut owns)?;
        let close = rows::RestorePointClose {
            point_id: opened.point_id,
            closed_scan_id: row.id,
            closed_by: closing.closed_by,
            closed_at: closing.at,
            // Never better than the point's own: the store keeps the worse
            // of the two scans', so one taken with nothing stays `NONE`.
            coverage: scan.coverage,
            changes: state::change_counts(&entries),
            changes_digest,
            needs: state::needed(&entries),
            overlapped_session_ids: overlapped,
        };
        let event = self.closed_event(opened, closing, &close);
        mutations.push(StateMutation::CloseRestorePoint(Box::new(close)));
        self.commit_scan(scan, &mut owns, &event, &mutations)?;
        Ok(row)
    }

    /// Close `opened` with a scan recorded `NONE`: its changes unknown.
    fn close_none(
        &self,
        opened: &Opened,
        closing: &Closing,
        why: &Why,
        until: Option<GlobalSeq>,
    ) -> bool {
        let recorded = self
            .none_record(opened.workspace_id, closing.scan_id, why, closing.at)
            .and_then(|row| {
                let overlapped = self.db.reader().and_then(|reader| {
                    restore_writers::overlapped_sessions(
                        &reader,
                        &Self::writers_span(opened, until),
                    )
                });
                let close = rows::RestorePointClose {
                    point_id: opened.point_id,
                    closed_scan_id: row.id,
                    closed_by: closing.closed_by,
                    closed_at: closing.at,
                    coverage: RestoreCoverage::None,
                    changes: ChangeCounts::default(),
                    changes_digest: None,
                    needs: Vec::new(),
                    overlapped_session_ids: overlapped.unwrap_or_default(),
                };
                let event = self.closed_event(opened, closing, &close);
                self.writer.commit(
                    event,
                    vec![
                        StateMutation::InsertWorkspaceScan(Box::new(row)),
                        StateMutation::CloseRestorePoint(Box::new(close)),
                    ],
                )
            });
        match recorded {
            Ok(_) => true,
            Err(error) => {
                tracing::warn!(%error, point = %opened.point_id, reason = %why.detail,
                    "a restore point could not be closed; it is left open for the next start");
                false
            }
        }
    }

    /// `workspace.restore_point.closed` for `close`.
    fn closed_event(
        &self,
        opened: &Opened,
        closing: &Closing,
        close: &rows::RestorePointClose,
    ) -> NewEvent {
        let mut builder = opened
            .of
            .event(
                opened.session_id,
                opened.principal_id,
                opened.workspace_id,
                closing.at,
                DomainEvent::RestorePointClosed(oath_core::event::RestorePointClosed {
                    restore_point_id: close.point_id,
                    scan_id: close.closed_scan_id,
                    closed_by: close.closed_by,
                    changes: close.changes.clone(),
                }),
            )
            .id(closing.event_id);
        if let Some(cause) = closing.caused_by {
            builder = builder.caused_by(cause);
        }
        builder.build()
    }

    /// A host's start, its step 8, with root turns interrupted: every restore
    /// point of a turn's span a dead host left open closed by a scan of its
    /// folder, `RECOVERY`, caused by `recovery.started`, its span judged from
    /// the `turn.started` or `turn.resumed` that began it to now, so changes
    /// the person made while no host ran are counted with it (the person may
    /// name any to be left). A restore's own span is passed by: only the
    /// settling of its restore's journal closes it (`crate::restores`). Never
    /// stops the start: a point whose folder cannot be reached, moved,
    /// unmounted or unreadable, or whose state cannot be read, is left open and
    /// logged, for the next start that reaches it and for `oath doctor`.
    /// Returns how many it closed.
    pub(crate) fn close_left_open(&self, cause: &DeferredCause) -> usize {
        let open = match self
            .db
            .reader()
            .and_then(|reader| rows::all_open_points(&reader))
        {
            Ok(open) => open,
            Err(error) => {
                tracing::warn!(%error, "the restore points a dead host left open could not be read");
                return 0;
            }
        };
        let mut closed = 0;
        for point in open {
            // A restore's own span is its restore's to close.
            if point.restore_id.is_some() {
                continue;
            }
            // Nor is any point closed over a folder a restore may have half
            // written: its journal's settling comes first.
            match self
                .db
                .reader()
                .and_then(|reader| rows::unsettled_journal_in(&reader, point.workspace_id))
            {
                Ok(false) => {}
                Ok(true) => {
                    tracing::warn!(point = %point.id, folder = %point.workspace_id,
                        "a restore point is left open while a restore of its folder is unsettled");
                    continue;
                }
                Err(error) => {
                    tracing::warn!(%error, point = %point.id,
                        "a restore point's folder's restores could not be read; it is left open");
                    continue;
                }
            }
            match self.opened_of(&point) {
                Ok(Some(opened)) => {
                    let caused_by = match cause.id() {
                        Ok(cause) => cause,
                        Err(error) => {
                            tracing::warn!(%error, "recovery's start could not be recorded");
                            return closed;
                        }
                    };
                    let closing = self.closing(RestorePointClosedBy::Recovery, caused_by);
                    if self
                        .close_point(
                            &opened,
                            &closing,
                            &BTreeMap::new(),
                            None,
                            WhenUnscanned::LeaveOpen,
                        )
                        .1
                    {
                        closed += 1;
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(%error, point = %point.id,
                        "a restore point a dead host left open could not be read; it is left open");
                }
            }
        }
        if closed > 0 {
            tracing::info!(
                count = closed,
                "closed the restore points a dead host left open"
            );
        }
        closed
    }

    /// What closing a stored open point needs: its opening scan's state,
    /// read from the sequence, and the position its span is judged from,
    /// a turn's span's or a restore's own.
    fn opened_of(&self, point: &RestorePoint) -> RuntimeResult<Option<Opened>> {
        let reader = self.db.reader()?;
        let scan = rows::scan(&reader, point.opened_scan_id)?.ok_or_else(|| {
            RuntimeError::NotFound(format!("the scan that took restore point {}", point.id))
        })?;
        let of = match (point.turn_id, point.restore_id) {
            (Some(turn_id), _) => {
                let turn = oath_store::repository::session::get_turn(&reader, turn_id)?
                    .ok_or_else(|| RuntimeError::NotFound(format!("turn {turn_id}")))?;
                SpanOf::Turn {
                    turn_id,
                    reason: point.reason,
                    checkpoint_id: point.checkpoint_id,
                    task_id: turn.task_id,
                    agent_id: turn.agent_id.unwrap_or(turn.root_agent_id),
                }
            }
            (None, Some(restore_id)) => SpanOf::Restore { restore_id },
            (None, None) => return Ok(None),
        };
        let session = oath_store::repository::session::get(&reader, point.session_id)?
            .ok_or(RuntimeError::SessionNotFound(point.session_id))?;
        let after = rows::opened_after(&reader, point.id)?.unwrap_or(GlobalSeq::new(0));
        drop(reader);
        let (state, cut) = if scan.state_digest.is_some() && point.coverage != RestoreCoverage::None
        {
            let found = self.store.state_at(point.workspace_id, scan.seq)?.state;
            let cut = stored_cut(&scan, &found);
            (Some(found), cut)
        } else {
            (None, true)
        };
        Ok(Some(Opened {
            point_id: point.id,
            session_id: point.session_id,
            principal_id: session.principal_id,
            workspace_id: point.workspace_id,
            of,
            state,
            cut,
            after,
            read: 0,
        }))
    }
}

/// Whether a stored scan stopped at a bound: the folder's own root is
/// counted once among its `PAST_BOUND`s whenever its walk was cut, beyond
/// the entries its state records so (contract).
fn stored_cut(scan: &WorkspaceScan, state: &ScanState) -> bool {
    let recorded = state
        .iter()
        .filter(|(_, entry)| entry.not_kept == Some(NotKept::PastBound))
        .count() as u64;
    scan.not_kept.get(&NotKept::PastBound).copied().unwrap_or(0) > recorded
}

/// A blob a scan's record names that its caller stored itself, its state or
/// its change list, with its bytes, so the commit naming it can check it
/// again and store it again where it is gone.
#[derive(Debug)]
pub(crate) struct Own {
    digest: oath_core::artifact::ContentDigest,
    bytes: Vec<u8>,
    /// Staged and not yet placed, until its commit places it.
    staged: Option<oath_store::restore::Staged>,
}

/// What a root turn's runner takes its restore points with (`crate::turn`):
/// the host's, and the checkpoint before the turn, which the turn's first
/// span names. A runner with none takes none: a child's, a lab's, an
/// embedding's, or a host's with `[undo] enabled = false`.
#[derive(Debug, Clone)]
pub(crate) struct TurnPoints {
    pub(crate) points: Arc<RestorePoints>,
    pub(crate) checkpoint_id: Option<CheckpointId>,
}

/// A root turn's span, its restore point being taken or taken: what the
/// gate waits on, and what its close closes.
#[derive(Debug)]
pub(crate) struct Span {
    taking: Option<tokio::task::JoinHandle<Option<Opened>>>,
    taken: Option<Option<Opened>>,
    /// Its place among this host's live spans, given up as it is closed,
    /// or as it is dropped unclosed.
    live: Option<Live>,
}

/// The spans of root turns this host has opened and not yet closed or let
/// go, each by its restore point and its turn: what a plan or a restore
/// asked just after a turn's end waits on, for at most
/// [`UndoSettings::close_wait`]. Only this host's spans are here, so a span a
/// host that stopped left open is never waited for.
#[derive(Debug, Default)]
pub(crate) struct LiveSpans {
    open: std::sync::Mutex<BTreeMap<RestorePointId, TurnId>>,
    gone: std::sync::Condvar,
}

impl LiveSpans {
    /// Hold `point_id`, a span of `turn_id`, live until the guard goes.
    fn hold(self: &Arc<Self>, point_id: RestorePointId, turn_id: TurnId) -> Live {
        self.lock().insert(point_id, turn_id);
        Live {
            spans: Arc::clone(self),
            point_id,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<RestorePointId, TurnId>> {
        self.open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Wait, at most `wait`, while a span of `turn_id` is live in this
    /// host, on the calling thread; at once where none is.
    pub(crate) fn wait_for(&self, turn_id: TurnId, wait: std::time::Duration) {
        drop(
            self.gone
                .wait_timeout_while(self.lock(), wait, |open| {
                    open.values().any(|turn| *turn == turn_id)
                })
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
    }
}

/// A span's place among [`LiveSpans`], given up as it is dropped.
#[derive(Debug)]
struct Live {
    spans: Arc<LiveSpans>,
    point_id: RestorePointId,
}

impl Drop for Live {
    fn drop(&mut self) {
        self.spans.lock().remove(&self.point_id);
        self.spans.gone.notify_all();
    }
}

impl Span {
    /// Wait until its restore point is taken, or recorded with nothing, or
    /// could not be recorded at all: the gate no operation of the span
    /// passes before.
    pub(crate) async fn taken(&mut self) -> Option<&Opened> {
        if let Some(taking) = self.taking.take() {
            let taken = match taking.await {
                Ok(taken) => taken,
                Err(error) => {
                    tracing::warn!(%error, "a restore point's taking did not finish; the span runs with none");
                    None
                }
            };
            self.taken = Some(taken);
        }
        self.taken.as_ref().and_then(Option::as_ref)
    }
}

/// Whether a span changed the entry at a path: its kind, mode, size,
/// content, link target or why it was not kept; and, for an entry whose
/// content was not kept, a file's or a secret's identity, so a change to
/// one is seen and said though never restored. A file rewritten with the same
/// content and bits is no change.
fn changed(found: &EntryState, left: &EntryState) -> bool {
    !found.same_as(left)
}

/// A span's changes, in path order: each path the scan that took its
/// restore point (`found`) and the one that closed it (`left`) both
/// reached, whose entry differs or is there in one alone ("Neither scan, no
/// change"). A path either scan did not reach, under a directory it did not
/// enter or keep, or past where a cut scan stopped, is no change at all, never
/// an addition or a deletion: so an ignored directory that crosses its bound
/// during the span changes as itself, left `IGNORED`, and nothing under it
/// reads as deleted.
pub(crate) fn span_changes(
    found: &ScanState,
    found_cut: bool,
    left: &ScanState,
    left_cut: bool,
) -> Vec<(String, Option<EntryState>, Option<EntryState>)> {
    // The two states walked together in path order, and a path that
    // differs then judged reached by both: the same paths, each compared once.
    let mut out = Vec::new();
    for (path, was, now) in found.merged(left) {
        let differs = match (was, now) {
            (Some(was), Some(now)) => changed(was, now),
            (None, None) => false,
            _ => true,
        };
        if differs && reached(found, found_cut, path) && reached(left, left_cut, path) {
            out.push((path.to_owned(), was.cloned(), now.cloned()));
        }
    }
    out
}

/// A span's restore point taken by the host's own code as a root turn's
/// runner takes one, and closed as its end closes it, for the
/// restore-point benchmark alone (tenth), which times each scan with its record
/// and counts the files each read. Nothing else calls it: a turn's spans are
/// taken by its runner ([`RestorePoints::open`]) and closed at its end
/// ([`RestorePoints::close`]).
#[doc(hidden)]
#[derive(Debug)]
pub struct MeasuredSpan {
    points: Arc<RestorePoints>,
    opened: Opened,
}

impl MeasuredSpan {
    /// Take a resumed span's restore point of `turn_id`, a root turn of
    /// `session_id` whose root agent is `agent_id`, in `workspace_id`, as
    /// its runner takes one: its locks, its scan and its one last commit.
    /// `None` where not even a point with nothing could be recorded.
    pub(crate) fn take(
        points: &Arc<RestorePoints>,
        session_id: SessionId,
        principal_id: PrincipalId,
        workspace_id: WorkspaceId,
        turn_id: TurnId,
        agent_id: AgentId,
    ) -> Option<Self> {
        let taking = points.taking(
            session_id,
            principal_id,
            workspace_id,
            SpanOf::Turn {
                turn_id,
                reason: RestorePointReason::TurnResumed,
                checkpoint_id: None,
                task_id: None,
                agent_id,
            },
            None,
            false,
        );
        let (opened, _) = points.take(&taking, None);
        opened.map(|opened| Self {
            points: Arc::clone(points),
            opened,
        })
    }

    /// How many files the scan that took it read.
    #[must_use]
    pub const fn read(&self) -> u64 {
        self.opened.read
    }

    /// Whether its scan recorded the folder's state, rather than nothing.
    #[must_use]
    pub const fn recorded(&self) -> bool {
        self.opened.state.is_some()
    }

    /// Close it as a turn's end closes its span, its scan and its one last
    /// commit, the folder's expiry pass that follows apart
    /// ([`Self::expire`]): how many files its scan read, or `None` where it
    /// was not closed.
    #[must_use]
    pub fn close(&self) -> Option<u64> {
        let closing = self.points.closing(RestorePointClosedBy::Ended, None);
        let (_, closed, read) = self.points.close_locked(
            &self.opened,
            &closing,
            &BTreeMap::new(),
            None,
            WhenUnscanned::CloseWithNothing,
        );
        closed.then_some(read)
    }

    /// The folder's expiry pass, one and bounded, as a turn's end makes it
    /// once its span is closed.
    pub fn expire(&self) {
        self.points.expire(self.opened.workspace_id, None);
    }
}

mod retention;

#[cfg(test)]
mod tests;
