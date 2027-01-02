//! The authoritative host service.
//!
//! The design lists what the daemon owns. This milestone wires the ones that exist:
//! the client protocol endpoint, the canonical database writer, the session registry,
//! worker supervision, and the artifact catalog and store. The credential store, the
//! inference broker, provider health and quota, the capability service, the
//! integration gateway, the plugin host and the global scheduler are named and built
//! by later milestones; none of them is stubbed here, because a stub in front of an
//! authority service is worse than its absence.
//!
//! # One connection, three tasks
//!
//! ```text
//! reader   ── one task per request ──▶ dispatch ──▶ outbound
//! fanout   ── durable events ─────────────────────▶ outbound
//! writer   ◀── outbound ──────────────────────────  socket
//! ```
//!
//! A request is dispatched in its own task, so a `session.prompt` that runs for
//! a minute does not stop the same client sending `session.cancel`.
//!
//! One queue preserves the order things are *put into it*, which is what an
//! attach relies on: its subscription is registered after its response is
//! queued, so the snapshot always precedes the events it is the base for. It is
//! not a claim about a prompt, whose response is queued after the turn it ran,
//! by which time the turn's own events are already through.
//!
//! # A slow client cannot block the runtime
//!
//! The queue is bounded, so a client that stops reading backs up
//! its own fan-out task, which then falls behind the event bus. The bus drops for a
//! lagging subscriber rather than blocking the writer, and the fan-out task notices
//! and catches up **from the ledger**. Durable events are never lost by a slow
//! reader, because the ledger is where they live; what a slow reader loses is the
//! chance to see them promptly.

use oath_protocol::watching::{
    BrowserEndResult, BrowserGiveBackResult, BrowserListResult, BrowserTakeOverResult,
};

use crate::watching;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use oath_core::event::{DomainEvent, EventEnvelope, GlobalSeq};
use oath_core::ids::{ExtensionId, PrincipalId, SessionId};
use oath_core::time::Clock;
use oath_protocol::command::{
    ApprovalResolveParams, ApprovalResolveResult, GrantRevokeParams, MemoryActResult,
    MemoryAnswerScopeParams, MemoryConsolidateParams, MemoryConsolidateResult, MemoryCorrectParams,
    MemoryForgetParams, MemoryPinParams, MemoryRememberParams, Method, PolicyExplainParams,
    PolicyExplainResult, ProgramTaskCancelResult, ProgramTaskReachedResult, Request, Response,
    SessionArchiveParams, SessionArchiveResult, SessionAttachParams, SessionAttachResult,
    SessionCancelParams, SessionCloseParams, SessionCloseResult, SessionCreateParams,
    SessionCreateResult, SessionDetachParams, SessionForkParams, SessionForkResult,
    SessionPauseParams, SessionPauseResult, SessionPinRouteParams, SessionPinRouteResult,
    SessionPromptParams, SessionPromptResult, SessionResumeParams, SessionSayParams,
    SessionSayResult, SessionUnarchiveParams, SessionUnarchiveResult, SessionUnpinRouteParams,
    SessionUnpinRouteResult, TaskInspectParams, TaskInspectResult, WorkspaceTrustParams,
    WorkspaceTrustResult, WorkspaceUntrustResult,
};
use oath_protocol::cursor::EventCursor;
use oath_protocol::dto::{
    AgentCancelOutcome, ArtifactSummary, ConsideredRule, PolicyVerdictSummary, RuleStanding,
    SaidTo, SessionSummary,
};
use oath_protocol::envelope::{
    ClientCapability, EventFrame, HelloResult, ProtocolVersion, ResponseEnvelope, ServerCapability,
};
use oath_protocol::error::{ProtocolError, ProtocolErrorCode};
use oath_protocol::event_name::public_name;
use oath_protocol::transport::{FrameReader, FrameWriter, Halves, Listener, Peer, listen};
use oath_runtime::host_commands::HostAuthority;
use oath_runtime::session::Said;
use oath_runtime::{Cancellation, InProcessSessionRuntime, SessionRuntime};
use oath_store::artifact::{
    ArtifactCatalog, ArtifactStore, LocalCasArtifactStore, SqliteArtifactCatalog,
};
use oath_store::repository::{
    session as session_repo, task as task_repo, workspace as workspace_repo,
};
use oath_store::{
    Database, DatabaseConfig, EventQuery, EventStore, EventWriter, SqliteEventStore, paths,
};

use crate::config::DaemonConfig;
use crate::error::{DaemonError, DaemonResult};
use crate::host_lock::{HostLock, HostRole, hold_host_lock};
use crate::processes;
use crate::registry::SessionRegistry;
use crate::snapshot;

/// How many frames a connection may fall behind before its writer is the thing
/// that waits.
///
/// **Provisional.** Bounded because unbounded is how a stalled client turns into
/// a host memory leak; this size because a turn's durable events plus a
/// response should not have to wait on a client that is merely busy drawing.
const OUTBOUND_QUEUE: usize = 512;

/// How many lines of an artifact one `artifact.get` returns.
///
/// **Provisional.** `artifact.get` a line range and no ceiling, bulk content
/// enters through bounded representations. Wide enough to fill a screen many
/// times over, narrow enough that no range a client can name produces a response
/// the transport cannot carry.
const MAX_ARTIFACT_LINES: u64 = 2_000;

/// How many of one connection's requests may be dispatched at once.
///
/// **Provisional.** No document fixes a number; what is that a client must not
/// be able to make the host unwell. Enough that a frontend can keep a prompt, a
/// cancel and an inspect in the air together, few enough that a client which
/// writes and never reads cannot grow the host's task count without limit.
const CONCURRENT_REQUESTS: usize = 16;

/// How many events one ledger catch-up read asks for.
///
/// **Provisional**, for the reason [`crate::snapshot`]'s page size is: replay
/// and fixes no page size, and a bounded read is what keeps a client catching
/// up from materialising a whole session at once.
const CATCH_UP_BATCH: u32 = 512;

/// How long a person's act on a session (an undo, an archive, a fork, a
/// deletion, a close) waits, once the session's latest root turn has ended,
/// for what its worker still does of that turn before refusing it as busy:
/// its processes' protected paths and its checkpoint, after the turn's end,
/// which a client shows the person as it happens. Before this an editor's undo asked as the turn ended was
/// refused, the session busy "with a turn or its memory", where the person
/// saw none (CI on commits, after the host's wait for the turn's span). A turn
/// that runs or waits is refused at once, as before.
///
/// **Provisional**: reading what processes changed takes some seconds over a
/// large folder; this bounds the wait well past that, and an act still refused
/// after it is one a person may ask again.
pub(crate) const AFTER_TURN_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// How often [`AFTER_TURN_WAIT`]'s wait looks again. **Provisional**:
/// short beside a person's wait, long beside one store read.
const AFTER_TURN_LOOK: std::time::Duration = std::time::Duration::from_millis(25);

/// The longest name a client may give itself at `connection.hello`, in
/// bytes. **Provisional**: the name is recorded with each answer a client
/// gives, and the store holds it to the same bound; a client's name is a word
/// or two, and 128 bytes is far past one while keeping a record from carrying
/// whatever a client sends.
const MAX_CLIENT_NAME_BYTES: usize = 128;

/// The wire name for the daemon's own shutdown notice.
///
/// **Provisional.** A graceful shutdown to "notify clients" and names no event.
/// It is transient by construction: it carries no cursor because it is not in
/// the ledger and will never be replayed, and it carries no `session_id`
/// because it concerns the host rather than a session, which is the case
/// clients to tolerate.
pub const SHUTDOWN_EVENT: oath_protocol::event_name::PublicEvent =
    oath_protocol::event_name::PublicEvent::DaemonStopping;

/// What applies another executable, and with it every file: a new daemon.
pub const RESTART_TO_APPLY: &str = "restart the daemon to apply it: `oath daemon restart`";

/// What applies a change to a daemon's configuration, which it takes up at its
/// person's word alone.
pub const RELOAD_TO_APPLY: &str = "to see what differs and take it up: `oath config reload`";

/// The files of `latest` that changed since they were read, as a client is told of them.
fn files_changed(
    latest: &oath_runtime::effective::Inspection,
) -> Vec<oath_protocol::dto::ConfigFileEntry> {
    let mut files = crate::configuration::config_inspect_result(latest).files;
    files.retain(|file| file.changed);
    files
}

/// A daemon's watch of its configuration, how often it looks, and what its
/// clients were told.
#[derive(Debug)]
struct ConfigWatch {
    watch: oath_runtime::effective::Shared,
    every: Option<std::time::Duration>,
    told: Told,
}

/// The changes a daemon's clients were told of: each file changed, by its
/// path and its bytes' digest now, and whether the executable was replaced.
#[derive(Debug, Default, PartialEq, Eq)]
struct Told {
    files: std::collections::BTreeSet<(std::path::PathBuf, Option<String>)>,
    replaced: bool,
}

/// How long a stopping daemon waits for its running turns to reach their
/// next safe boundary and end `INTERRUPTED`.
///
/// **Provisional.** Within the minute `oath daemon stop` waits for the whole
/// stop, leaving the rest of it for kernels' saves and processes' ends; a
/// turn that has not reached a boundary by then is left as a host's death
/// leaves one, and the next start's recovery ends it `INTERRUPTED` too.
pub const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(45);

/// The longest Unix socket path a host binds, in bytes: `sun_path` holds
/// 108, its last the terminating zero.
pub const SOCKET_PATH_MAX: usize = 107;

/// Refuse an endpoint the host could not bind: a Unix socket's path longer
/// than [`SOCKET_PATH_MAX`], said with its length and the way to a shorter
/// one, before anything else of a start is done.
///
/// # Errors
///
/// [`DaemonError::Configuration`] for a path too long.
pub fn check_endpoint(endpoint: &oath_protocol::transport::Endpoint) -> DaemonResult<()> {
    if let oath_protocol::transport::Endpoint::UnixSocket(path) = endpoint {
        let length = path.as_os_str().len();
        if length > SOCKET_PATH_MAX {
            return Err(DaemonError::Configuration(format!(
                "the client socket's path {} is {length} bytes, longer than the \
                 {SOCKET_PATH_MAX} a Unix socket's path can hold; set a shorter \
                 XDG_RUNTIME_DIR, or name a shorter socket with --socket",
                path.display()
            )));
        }
    }
    Ok(())
}

/// A running host.
#[derive(Debug)]
pub struct Daemon {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    events: Arc<SqliteEventStore>,
    artifacts: Arc<dyn ArtifactStore>,
    // The concrete catalog rather than `Arc<dyn ArtifactCatalog>`: the trait is
    // not `Send + Sync`, and a daemon holds its state across an await on every
    // connection it serves.
    catalog: SqliteArtifactCatalog,
    runtime: Arc<dyn SessionRuntime>,
    /// A person's acts about authority, shared with the CLI's in-process path
    /// so the two cannot differ.
    authority: HostAuthority,
    registry: SessionRegistry,
    /// The data directory's host lock, held from opening until serving ends: no
    /// embedded host runs, or recovers, beside it. Its record says which
    /// process holds it and beats each minute.
    host_lock: std::sync::Mutex<Option<HostLock>>,
    /// Whether a client's `daemon.stop` asked for the stop, answered before
    /// the wind-down began; only such a stop passes the failpoint
    /// `daemon.stop_requested`.
    stop_asked: AtomicBool,
    /// Where its deployments are declared, when its model is what
    /// `models.toml` declares: a session is created only while one is. `None`
    /// for a model its flags named, or a daemon built by a library's caller.
    declared_models: std::sync::Mutex<Option<oath_runtime::extensions::ExtensionDirectories>>,
    /// How often the stored grants are swept while serving, if at all. Set by
    /// the host after it is built.
    grant_sweep: std::sync::Mutex<Option<std::time::Duration>>,
    /// Mining's schedule while serving, if the daemon mines. Set by the host
    /// after it is built.
    mining: std::sync::Mutex<Option<MiningSchedule>>,
    /// The host's clock, which the periodic grant sweep reads.
    clock: Arc<dyn Clock>,
    /// The runtime plugins it runs, if it runs any: started when serving
    /// begins, brought into line when a person enables or disables one, stopped
    /// when it winds down.
    plugins: std::sync::Mutex<Option<Arc<oath_runtime::plugins::PluginHost>>>,
    /// The effective configuration the host read at its start, which
    /// `config.inspect` answers. Set by the host after it is built; empty until
    /// then.
    configuration: std::sync::Mutex<Arc<oath_runtime::effective::Inspection>>,
    /// Its configuration as its start read it, looked at again every
    /// interval and whenever a client asks, and the changes its clients were
    /// told of. `None` for a daemon given no files.
    watch: std::sync::Mutex<Option<ConfigWatch>>,
    /// The person's notifier, `[notify] command`, run while serving.
    notifier: std::sync::Mutex<Option<oath_runtime::notify::Notifier>>,
    server_name: String,
    connections: AtomicU64,
    live: std::sync::Mutex<Vec<Arc<Connection>>>,
    /// The caller's stop handle, adopted when serving begins.
    ///
    /// `serve_on` takes a `Shutdown` of its own channel, so the daemon's
    /// `shutdown` below and the caller's are two handles. Mirroring one onto the
    /// other with a task leaves a window: between the caller's `trigger()` and
    /// the mirror task being scheduled, dispatch still reads `false` and admits
    /// work a stopping host should refuse. Holding the caller's handle here
    /// closes it, because `triggered()` then reads the same cell the caller
    /// wrote.
    linked: std::sync::Mutex<Option<Shutdown>>,
    /// Set while the host is winding down, so dispatch can refuse new work.
    shutdown: Shutdown,
    /// How many times a subscriber fell behind the live bus and had to be caught
    /// up from the ledger.
    ///
    /// An operational number, not a defect count: makes falling behind something
    /// the host absorbs. Worth counting because a client that is always behind
    /// is a client the host is doing extra reads for.
    caught_up: AtomicU64,
}

/// A handle that asks a running daemon to stop.
#[derive(Debug, Clone)]
pub struct Shutdown {
    tx: tokio::sync::watch::Sender<bool>,
    /// Kept so the channel always has a receiver.
    ///
    /// `watch::Sender::send` fails and **discards the value** when no receiver
    /// is alive, and the only other receiver exists while `serve_on` is parked
    /// in its select. A stop asked for before the loop starts, or while it is
    /// handling an accept, would otherwise be silently lost and the service
    /// manager would escalate to a kill.
    _alive: tokio::sync::watch::Receiver<bool>,
}

impl Default for Shutdown {
    fn default() -> Self {
        Self::new()
    }
}

impl Shutdown {
    /// A handle that has not been triggered.
    #[must_use]
    pub fn new() -> Self {
        let (tx, rx) = tokio::sync::watch::channel(false);
        Self { tx, _alive: rx }
    }

    /// Ask the daemon to stop accepting work and wind down.
    pub fn trigger(&self) {
        // `send_replace` stores the value whether or not anyone is listening,
        // which is the property a stop signal needs.
        self.tx.send_replace(true);
    }

    /// Whether a stop has been asked for.
    #[must_use]
    pub fn triggered(&self) -> bool {
        *self.tx.borrow()
    }

    async fn wait(&self) {
        let mut rx = self.tx.subscribe();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                return;
            }
        }
    }
}

impl Daemon {
    /// Open the host's state and build the session runtime behind it.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError::Store`] if the database or artifact store cannot
    /// be opened, and [`DaemonError::Runtime`] if the runtime cannot be built.
    pub fn open(config: &DaemonConfig) -> DaemonResult<Arc<Self>> {
        // An endpoint it could not bind refuses the start before anything
        // is done.
        check_endpoint(&config.endpoint)?;
        let clock: Arc<dyn Clock> = oath_runtime::host_clock();
        // First: recovery below assumes no other host works here.
        let host_lock = hold_host_lock(&config.data_dir, HostRole::Daemon, Arc::clone(&clock))?;
        // The host before this one's last sign of life, read before this
        // daemon's record was written over it and carried in that record
        // until its recovery has kept it with the turns it interrupts: a start
        // that fails before then, a store refused below, leaves it to the next.
        let previous_host = host_lock.previous_host();
        let db = Arc::new(Database::open(DatabaseConfig::new(paths::database_path(
            &config.data_dir,
        )))?);
        // What the store's opening did that a person should know, in the
        // daemon's log.
        for notice in db.notices() {
            tracing::warn!(%notice, "the store");
        }
        let writer = Arc::new(EventWriter::new(
            Arc::clone(&db),
            Arc::clone(&clock),
            config.live_buffer,
        ));
        let artifacts = Arc::new(LocalCasArtifactStore::open(
            paths::artifact_root(&config.data_dir),
            Arc::clone(&db),
            Arc::clone(&clock),
        )?);
        // Before any session runs, in the order a host recovers: a daemon
        // records its recovery at every start, before it serves.
        let mut recovery = oath_runtime::recovery::HostRecovery::begin_after(
            oath_runtime::recovery::HostKind::Daemon,
            Arc::clone(&db),
            Arc::clone(&writer),
            artifacts.clone(),
            Arc::clone(&clock),
            previous_host,
            |alive_at| host_lock.keep_inherited(alive_at),
        )?
        // A restore a dead host left is settled within the host's `[undo]`.
        .with_undo(config.runtime.held.now().undo.clone())
        // And by what its policy files classify, a person's secret paths
        // among them.
        .with_policy_directories(config.runtime.policy_directories.clone())
        // And every workspace service it builds holds the checks a person
        // requires of a folder's pass, as the runtime's do.
        .with_required_checks(config.runtime.held.checks());
        recovery.before_runtime(&config.data_dir, &artifacts)?;
        // Its own socket is no session's folder, nor within one: a sandbox
        // given the folder that holds it could connect to it as the person.
        let mut runtime_config = config.runtime.clone();
        runtime_config.lives_on = true;
        // Its runtime directory, where a daemon's socket is by default, is
        // reserved wherever this host runs; a socket placed elsewhere is
        // reserved itself, and the folder it is in is not taken for the host's.
        if let oath_protocol::transport::Endpoint::UnixSocket(socket) = &config.endpoint {
            runtime_config = runtime_config.reserving(resolved(socket), "the host's client socket");
        }
        let runtime = InProcessSessionRuntime::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            artifacts.clone(),
            Arc::clone(&clock),
            runtime_config,
        )?;
        // Before the resumptions `resume_what_waited` starts.
        recovery.finish(&runtime)?;
        // Recorded on what it interrupted: carried no longer.
        if let Err(error) = host_lock.settled() {
            tracing::warn!(%error, "the host lock's record could not be written");
        }
        let plugins = runtime.plugin_host();
        // A trust change reads again whichever folder it names that this
        // daemon's sessions work in, its own or one an editor opened.
        let authority =
            HostAuthority::new(Arc::clone(&db), Arc::clone(&writer), Arc::clone(&clock))
                .reloading_roots(runtime.roots())
                .with_default_reasoning(SessionRuntime::default_reasoning(&runtime));
        let daemon = Self::assemble(
            db,
            writer,
            artifacts,
            Arc::new(runtime),
            clock,
            config.server_name.clone(),
            authority,
        );
        *daemon
            .host_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(host_lock);
        daemon.consolidate_when_idle(config.idle_consolidation);
        if config.runtime.model == oath_runtime::ModelSource::Configured {
            *daemon
                .declared_models
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(config.runtime.extension_directories.clone());
        }
        daemon.configured(Arc::clone(&config.configuration));
        if let Some(watch) = &config.watch {
            daemon.watching(watch.clone(), config.watch_every);
        }
        daemon.sweep_grants_every(config.grant_sweep);
        if let Some(every) = config.mining {
            daemon.mine_every(MiningSchedule {
                every,
                data_dir: config.data_dir.clone(),
                settings: oath_runtime::eval::mining::MiningSettings {
                    eval: oath_runtime::eval::mining::EvalDirectories::host(),
                    models: config.runtime.extension_directories.clone(),
                    policy: config.runtime.policy_directories.clone(),
                    resolver: None,
                },
            });
        }
        if let Some(plugins) = plugins {
            daemon.run_plugins_with(plugins);
        }
        // The person's notifier, with the daemon's fixed environment and
        // none of the variables it keeps for credential bindings.
        daemon.notify_with(oath_runtime::notify::Notifier::following(
            config.runtime.held.clone(),
            crate::environment::fixed(std::env::vars_os(), &std::collections::BTreeSet::new()),
            Arc::clone(&daemon.db),
        ));
        Ok(daemon)
    }

    /// Run `notifier` for each question raised and each root turn's end
    /// while serving. Takes effect when serving begins.
    pub fn notify_with(&self, notifier: oath_runtime::notify::Notifier) {
        *self
            .notifier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(notifier);
    }

    /// While serving, hand each committed event to the person's notifier,
    /// which runs for a question raised and a root turn's end. A listener that
    /// fell behind runs for none of what it missed: a notice is a courtesy, and
    /// a burst of late ones would say nothing true of now.
    fn notify_while_serving(self: &Arc<Self>, shutdown: Shutdown) {
        let Some(notifier) = self
            .notifier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        else {
            return;
        };
        let mut bus = self.writer.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = shutdown.wait() => break,
                    heard = bus.recv() => match heard {
                        Ok(event) => notifier.heard(&event),
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                            tracing::warn!(missed, "the notifier fell behind; what it missed is not notified");
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                }
            }
        });
    }

    /// Run runtime plugins through `plugins`. Takes effect when serving
    /// begins.
    pub fn run_plugins_with(&self, plugins: Arc<oath_runtime::plugins::PluginHost>) {
        *self
            .plugins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(plugins);
    }

    fn plugin_host(&self) -> Option<Arc<oath_runtime::plugins::PluginHost>> {
        self.plugins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Start the plugins that take part, once serving begins.
    fn start_plugins(&self) {
        if let Some(plugins) = self.plugin_host() {
            tokio::spawn(async move {
                if let Err(error) = plugins.start_enabled().await {
                    tracing::warn!(%error, "the enabled plugins could not be read");
                }
            });
        }
    }

    /// Sweep the stored grants every `every` while serving, or only at start
    /// for `None`. Takes effect when serving begins.
    pub fn sweep_grants_every(&self, every: Option<std::time::Duration>) {
        *self
            .grant_sweep
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = every;
    }

    /// Mine the person's sessions on `schedule` while serving. Takes effect
    /// when serving begins.
    pub fn mine_every(&self, schedule: MiningSchedule) {
        *self
            .mining
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(schedule);
    }

    /// While serving, ask whether a mining pass is due when serving begins
    /// and at the schedule's interval after, and run one when it is: the
    /// queries over every session's metadata, then drafts of what recurs.
    /// Connected clients are told when new drafts wait. A failure is logged
    /// and the next ask tries again.
    fn mine_while_serving(self: &Arc<Self>, shutdown: Shutdown) {
        let Some(schedule) = self
            .mining
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        else {
            return;
        };
        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = shutdown.wait() => return,
                    mined = daemon.mine_once(&schedule, false) => {
                        if let Err(error) = mined {
                            tracing::warn!(%error, "could not mine the sessions");
                        }
                    }
                }
                tokio::select! {
                    () = shutdown.wait() => return,
                    () = tokio::time::sleep(schedule.every) => {}
                }
            }
        });
    }

    /// One turn of mining on `schedule`: a pass when one is due, or whether
    /// or not when `force`, then drafts of what recurs, connected clients
    /// told when it leaves new drafts.
    ///
    /// # Errors
    ///
    /// Returns what reading the person's store or the evaluation store
    /// returns.
    pub async fn mine_once(
        &self,
        schedule: &MiningSchedule,
        force: bool,
    ) -> Result<oath_runtime::eval::mining::Scheduled, oath_runtime::eval::EvalError> {
        let done = oath_runtime::eval::mining::mine_and_draft(
            &schedule.data_dir,
            &schedule.settings,
            Arc::clone(&self.clock),
            force,
        )
        .await?;
        for notice in &done.notices {
            tracing::warn!(%notice, "an evaluation file was set aside");
        }
        if let Some(pass) = &done.pass {
            tracing::info!(
                sessions = pass.run.sessions,
                findings = pass.added,
                drafts = done.drafts.len(),
                "mined the sessions"
            );
        }
        if !done.drafts.is_empty() {
            self.tell_drafts_waiting(done.waiting);
        }
        Ok(done)
    }

    /// Tell every connected client that `waiting` drafts wait for the
    /// person: a notice, with no cursor, since drafts are evaluation records
    /// and never events.
    fn tell_drafts_waiting(&self, waiting: usize) {
        let notice = EventFrame {
            protocol: ProtocolVersion::CURRENT.major,
            cursor: None,
            event: oath_protocol::event_name::PublicEvent::EvalDraftsWaiting,
            session_id: None,
            turn_id: None,
            agent_id: None,
            recorded_at: None,
            data: serde_json::json!({ "waiting": waiting }),
        };
        let live: Vec<Arc<Connection>> = self
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for connection in live {
            connection.try_send_frame(&notice);
        }
    }

    /// Answer `config.inspect` with `inspection`, what the host read at its
    /// start.
    pub fn configured(&self, inspection: Arc<oath_runtime::effective::Inspection>) {
        *self
            .configuration
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = inspection;
    }

    /// Look again at what `watch` read at the host's start, every `every`
    /// while serving and whenever a client asks, and tell every attached
    /// client of each change once. `config.inspect` then answers with the
    /// latest look, each file changed since the start marked. Takes effect when
    /// serving begins.
    pub fn watching(
        &self,
        watch: oath_runtime::effective::Shared,
        every: Option<std::time::Duration>,
    ) {
        self.configured(Arc::new(watch.lock().started().clone()));
        *self
            .watch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ConfigWatch {
            watch,
            every,
            told: Told::default(),
        });
    }

    /// Whether the oath on disk at the path this daemon started from is no
    /// longer the one it runs: what its lock's record says of it, `false` for a
    /// daemon holding none.
    #[must_use]
    pub fn executable_replaced(&self) -> bool {
        self.host_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(HostLock::record)
            .is_some_and(|record| record.executable_replaced())
    }

    /// Look again at the configuration and the executable: what
    /// `config.inspect` answers with from now, and, where something changed
    /// that no client was told of, every attached client told, the frame naming
    /// each file changed since the start.
    pub fn look_again(&self) -> Arc<oath_runtime::effective::Inspection> {
        let replaced = self.executable_replaced();
        let (latest, notice) = {
            let mut guard = self
                .watch
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(watching) = guard.as_mut() else {
                drop(guard);
                return Arc::clone(
                    &self
                        .configuration
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                );
            };
            let latest = Arc::new(watching.watch.lock().look().clone());
            let now = Told {
                files: latest
                    .files
                    .iter()
                    .filter(|f| f.changed)
                    .map(|f| (f.path.clone(), f.digest.clone()))
                    .collect(),
                replaced,
            };
            let news = now.files.difference(&watching.told.files).next().is_some()
                || (now.replaced && !watching.told.replaced);
            watching.told = now;
            (latest, news)
        };
        *self
            .configuration
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::clone(&latest);
        if notice {
            self.tell_configuration(
                files_changed(&latest),
                replaced,
                if replaced {
                    RESTART_TO_APPLY
                } else {
                    RELOAD_TO_APPLY
                },
                false,
            );
        }
        latest
    }

    /// What the files say that this host does not hold; and where `params` names the digest of
    /// exactly that, hold it from now on.
    fn reload_configuration(
        &self,
        params: &oath_protocol::command::ConfigReloadParams,
    ) -> Result<oath_protocol::command::ConfigReloadResult, DaemonError> {
        // Held to its end, so that no other look falls between what was shown and what is
        // taken up.
        let mut guard = self
            .watch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(watching) = guard.as_mut() else {
            return Err(DaemonError::Configuration(
                "this host reads no configuration files".to_owned(),
            ));
        };
        let mut watch = watching.watch.lock();
        let changed = files_changed(watch.look());
        let (differs, changes) = watch.differs();
        // A start goes on without some files it cannot read. Taken up so, a file that was read
        // would be as one that is not there.
        let unread = |file: &oath_protocol::dto::ConfigFileEntry| {
            use oath_protocol::dto::{ConfigFileKind, ConfigFileState};
            file.refuses_start
                || file.state == ConfigFileState::SetAside
                || (file.kind == ConfigFileKind::Credentials && !file.reasons.is_empty())
        };
        let words = |refuses: bool| -> Vec<String> {
            (changed.iter())
                .filter(|file| unread(file) == refuses)
                .flat_map(|file| file.reasons.iter().map(|reason| reason.shown.clone()))
                .collect()
        };
        let mut result = oath_protocol::command::ConfigReloadResult {
            differs: differs
                .into_iter()
                .map(|one| oath_protocol::dto::ConfigDifference {
                    path: one.path.display().to_string(),
                    key: one.key,
                    held: one.held,
                    now: one.now,
                    overridden: one.overridden,
                })
                .collect(),
            refused: words(true),
            warned: words(false),
            changes: changes.clone(),
            taken: false,
            notices: Vec::new(),
        };
        let Some(yes) = &params.changes else {
            return Ok(result);
        };
        if *yes != changes {
            return Err(DaemonError::Runtime(oath_runtime::RuntimeError::Refused(
                "the files changed since you were shown what they say, so nothing was taken up: \
                 look again"
                    .to_owned(),
            )));
        }
        if let Some(why) = result.refused.first() {
            return Err(DaemonError::Runtime(
                oath_runtime::RuntimeError::Configuration(why.clone()),
            ));
        }
        result.notices = self.runtime.take_files().map_err(DaemonError::Runtime)?;
        result.taken = true;
        // Read while they were taken up, a file may have changed once more: it is then told as
        // changed since, as any other is.
        watch.look();
        if watch.differs().1 == changes {
            watch.hold();
            // Another oath on disk is still not the one running.
            watching.told.files.clear();
        }
        let latest = Arc::new(watch.look().clone());
        let still = watching.told.replaced;
        drop(watch);
        drop(guard);
        self.configured(latest);
        if let Err(error) = self.runtime.let_go_of_made() {
            tracing::warn!(%error, "the changes proposed to its person were not looked at again");
        }
        self.tell_configuration(changed, still, "the daemon goes by them from now on", true);
        Ok(result)
    }

    /// Tell every attached client which `files` changed since they were read, or, `taken`, were
    /// taken up: a notice, with no cursor, as `daemon.stopping` is.
    fn tell_configuration(
        &self,
        files: Vec<oath_protocol::dto::ConfigFileEntry>,
        replaced: bool,
        applies: &str,
        taken: bool,
    ) {
        let body = oath_protocol::dto::ConfigurationChanged {
            files,
            executable_replaced: replaced,
            restart: applies.to_owned(),
            taken,
        };
        if taken {
            tracing::info!(files = body.files.len(), "the configuration was taken up");
        } else {
            tracing::warn!(
                files = body.files.len(),
                executable_replaced = replaced,
                "the configuration or the executable changed since it was read"
            );
        }
        let notice = EventFrame {
            protocol: ProtocolVersion::CURRENT.major,
            cursor: None,
            event: oath_protocol::event_name::PublicEvent::DaemonConfigurationChanged,
            session_id: None,
            turn_id: None,
            agent_id: None,
            recorded_at: None,
            data: serde_json::to_value(&body).unwrap_or_default(),
        };
        let live: Vec<Arc<Connection>> = self
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for connection in live {
            connection.try_send_frame(&notice);
        }
    }

    /// Look again every interval the watch was given, while serving.
    fn watch_configuration_while_serving(self: &Arc<Self>, shutdown: Shutdown) {
        let every = self
            .watch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|w| w.every);
        let Some(every) = every else {
            return;
        };
        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = shutdown.wait() => return,
                    () = tokio::time::sleep(every) => {}
                }
                let looking = Arc::clone(&daemon);
                let _ = tokio::task::spawn_blocking(move || looking.look_again()).await;
            }
        });
    }

    /// Consolidate a session once it has gone `idle` without work, or never
    /// for `None`. Takes effect when serving begins.
    pub fn consolidate_when_idle(&self, idle: Option<std::time::Duration>) {
        self.runtime
            .held()
            .take(|held| held.idle_consolidation = idle);
    }

    /// Assemble a daemon over parts a caller already holds.
    ///
    /// The seam an embedded host and a test both use: the runtime to be
    /// embeddable, and a daemon that could only build its own runtime would
    /// make "the same core tests over both paths" impossible.
    #[must_use]
    pub fn with_parts(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        artifacts: Arc<dyn ArtifactStore>,
        runtime: Arc<dyn SessionRuntime>,
        clock: Arc<dyn Clock>,
        server_name: String,
    ) -> Arc<Self> {
        let authority =
            HostAuthority::new(Arc::clone(&db), Arc::clone(&writer), Arc::clone(&clock))
                .with_default_reasoning(runtime.default_reasoning());
        Self::assemble(
            db,
            writer,
            artifacts,
            runtime,
            clock,
            server_name,
            authority,
        )
    }

    fn assemble(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        artifacts: Arc<dyn ArtifactStore>,
        runtime: Arc<dyn SessionRuntime>,
        clock: Arc<dyn Clock>,
        server_name: String,
        authority: HostAuthority,
    ) -> Arc<Self> {
        let events = Arc::new(SqliteEventStore::from_writer(&writer));
        let catalog = SqliteArtifactCatalog::new(Arc::clone(&db));
        Arc::new(Self {
            db,
            writer,
            events,
            artifacts,
            catalog,
            runtime,
            authority,
            registry: SessionRegistry::new(Arc::clone(&clock)),
            host_lock: std::sync::Mutex::new(None),
            stop_asked: AtomicBool::new(false),
            declared_models: std::sync::Mutex::new(None),
            grant_sweep: std::sync::Mutex::new(None),
            mining: std::sync::Mutex::new(None),
            plugins: std::sync::Mutex::new(None),
            configuration: std::sync::Mutex::new(Arc::default()),
            watch: std::sync::Mutex::new(None),
            notifier: std::sync::Mutex::new(None),
            clock,
            server_name,
            connections: AtomicU64::new(0),
            live: std::sync::Mutex::new(Vec::new()),
            linked: std::sync::Mutex::new(None),
            shutdown: Shutdown::new(),
            caught_up: AtomicU64::new(0),
        })
    }

    /// The session runtime this daemon serves.
    #[must_use]
    pub fn runtime(&self) -> &Arc<dyn SessionRuntime> {
        &self.runtime
    }

    /// The session registry.
    #[must_use]
    pub const fn registry(&self) -> &SessionRegistry {
        &self.registry
    }

    /// How many times a subscriber has been caught up from the ledger.
    #[must_use]
    pub fn caught_up(&self) -> u64 {
        self.caught_up.load(Ordering::Relaxed)
    }

    /// The record the host lock held when this daemon took it: the last
    /// sign of life of the host before it, which its recovery keeps with the
    /// turns it interrupts. `None` for a daemon built with no lock, or when the
    /// lock held no record this build reads.
    #[must_use]
    pub fn previous_host(&self) -> Option<crate::host_lock::HostRecord> {
        self.host_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|lock| lock.previous().cloned())
    }

    /// Refuse a session when its model is what `models.toml` declares and
    /// neither file declares a deployment now, but in a test build that lets
    /// one be recorded ([`oath_runtime::first_run::refuses_unconfigured`]).
    fn refuse_unconfigured(&self) -> DaemonResult<()> {
        let directories = self
            .declared_models
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let Some(directories) = directories else {
            return Ok(());
        };
        if oath_runtime::first_run::refuses_unconfigured()
            && oath_runtime::models::read_declarations(&directories)?
                .deployments
                .is_empty()
        {
            return Err(DaemonError::Runtime(oath_runtime::RuntimeError::Refused(
                oath_runtime::first_run::no_model_configured(&directories),
            )));
        }
        Ok(())
    }

    /// Stop as a client's `daemon.stop` asked, once its answer is written:
    /// both handles are triggered, as a signal's stop triggers the caller's.
    fn stop_as_asked(&self) {
        self.stop_asked.store(true, Ordering::SeqCst);
        self.shutdown.trigger();
        if let Some(linked) = self
            .linked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            linked.trigger();
        }
    }

    /// The sessions whose worker holds a running continuation now.
    fn running_sessions(&self) -> Vec<SessionId> {
        let mut running: Vec<SessionId> = self
            .registry
            .live()
            .into_iter()
            .filter(|worker| worker.status() == crate::registry::WorkerStatus::Running)
            .map(|worker| worker.session_id)
            .collect();
        running.sort();
        running
    }

    /// Whether a stop has been asked for, on either handle.
    fn stopping(&self) -> bool {
        self.shutdown.triggered()
            || self
                .linked
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .is_some_and(Shutdown::triggered)
    }

    /// Serve `endpoint` until `shutdown` is triggered.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError::Transport`] if the endpoint cannot be bound or the
    /// accept loop fails.
    pub async fn serve(
        self: Arc<Self>,
        endpoint: &oath_protocol::transport::Endpoint,
        shutdown: Shutdown,
    ) -> DaemonResult<()> {
        let listener = listen(endpoint)?;
        self.serve_on(listener, shutdown).await
    }

    /// Serve an already-bound listener.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError::Transport`] if the accept loop fails.
    pub async fn serve_on(
        self: Arc<Self>,
        listener: Listener,
        shutdown: Shutdown,
    ) -> DaemonResult<()> {
        // The caller's handle drives the loop, and dispatch consults it too.
        // Adopted synchronously, before the first connection can be accepted: a
        // task that mirrors one handle onto the other would leave the window
        // between a `trigger()` and that task's next turn, during which a
        // stopping host still takes work.
        *self
            .linked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(shutdown.clone());
        tracing::info!(endpoint = %listener.describe(), "serving the client protocol");
        self.resume_what_waited();
        self.resume_when_processes_end(shutdown.clone());
        self.resume_when_signed_in(shutdown.clone());
        self.start_plugins();
        self.watch_for_idle_sessions(shutdown.clone());
        self.end_idle_kernels_while_serving(shutdown.clone());
        self.sweep_grants_while_serving(shutdown.clone());
        self.mine_while_serving(shutdown.clone());
        self.watch_configuration_while_serving(shutdown.clone());
        self.notify_while_serving(shutdown.clone());
        loop {
            tokio::select! {
                () = shutdown.wait() => break,
                accepted = listener.accept_with_peer() => match accepted {
                    Ok((halves, peer)) => {
                        // The same user as the host is the local user; anyone
                        // else is refused before a frame is read.
                        let principal = match peer {
                            Peer::LocalUser => Some(oath_core::principal::LOCAL_USER),
                            Peer::Unidentified => None,
                            Peer::OtherUser { uid } => {
                                tracing::warn!(uid, "refused a connection from another user");
                                continue;
                            }
                        };
                        let daemon = Arc::clone(&self);
                        tokio::spawn(async move { daemon.serve_connection(halves, principal).await });
                    }
                    Err(error) => {
                        // One failed accept is not a reason to abandon every
                        // other client: the daemon outlives its connections.
                        tracing::warn!(%error, "accepting a connection failed");
                    }
                },
            }
        }
        // Set here as well as by the watcher above: the watcher is a task, and
        // between its wake-up and this point a request could still be admitted.
        // By the time clients are told the host is stopping, dispatch is already
        // refusing new work.
        self.shutdown.trigger();
        self.wind_down().await;
        // Its work is over: another host may start here now.
        self.host_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        Ok(())
    }

    /// Stop accepting new work, notify clients, stop the workers.
    async fn wind_down(&self) {
        let notice = EventFrame {
            protocol: ProtocolVersion::CURRENT.major,
            cursor: None,
            event: SHUTDOWN_EVENT,
            session_id: None,
            turn_id: None,
            agent_id: None,

            recorded_at: None,
            data: serde_json::json!({}),
        };
        let connections = self
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for connection in connections {
            // Best effort, and deliberately not awaited: a client that has
            // stopped reading must not be able to hold up the host's shutdown.
            // It loses a courtesy, not a durable event.
            connection.try_send_frame(&notice);
        }
        // A continuation in flight is asked to stop at its next safe boundary.
        // What it has already done is journaled: an operation whose outcome is
        // unknown stays unsettled for the recovery pass owns, rather than being
        // guessed at here.
        //
        // Four five steps. The checkpoint is the runtime's: a continuation the
        // cancel stops checkpoints its session where its root's turn ends, and a
        // session with nothing running was checkpointed at its last quiescent
        // point already. The fifth is deferred rather than forgotten: the
        // database writer closes when the process exits, since every commit is
        // already durable on its own (`synchronous=NORMAL`) and there is no
        // buffered write for a close to flush.
        //
        // "Pause or terminate workers per policy" is an interruption: a running
        // root turn ends at its next safe boundary `INTERRUPTED`, the outcome a
        // turn whose host stopped while it ran, never `CANCELLED`, since
        // stopping the daemon is not the person cancelling their task; the next
        // start continues it as a host's death leaves one. A turn about to wait
        // waits. What a call in flight was doing is settled as a cancel settles
        // it.
        if self.stop_asked.load(Ordering::SeqCst) {
            // Answered, and nothing yet interrupted.
            oath_core::failpoint!("daemon.stop_requested");
        }
        for worker in self.registry.live() {
            worker.interrupt();
        }
        // Each turn is given its boundary, within the grace; one past it is
        // left as a host's death leaves it.
        let deadline = tokio::time::Instant::now() + STOP_GRACE;
        while !self.running_sessions().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        // Plugins are asked to stop and their runs recorded stopped, before
        // the runtime's processes end with it.
        if let Some(plugins) = self.plugin_host() {
            plugins.stop_all().await;
        }
        // Long-running processes end with their host, each recorded
        // CANCELLED.
        self.runtime.shutdown().await;
        tracing::info!("stopped");
    }

    /// Serve one connection to completion.
    async fn serve_connection(self: Arc<Self>, halves: Halves, principal: Option<PrincipalId>) {
        let (reader, writer) = halves;
        let id = self.connections.fetch_add(1, Ordering::Relaxed);
        let (outbound_tx, outbound_rx) = tokio::sync::mpsc::channel(OUTBOUND_QUEUE);
        let (attach_tx, attach_rx) = tokio::sync::mpsc::unbounded_channel();
        let connection = Arc::new(Connection {
            id,
            outbound: outbound_tx,
            attach: attach_tx,
            in_flight: Arc::new(tokio::sync::Semaphore::new(CONCURRENT_REQUESTS)),
            looks: tokio::sync::Semaphore::new(processes::WAITING_LOOKS),
            negotiated: std::sync::Mutex::new(None),
            client_name: std::sync::Mutex::new(None),
            disconnect: tokio::sync::Notify::new(),
            principal,
            attached: std::sync::Mutex::new(std::collections::HashSet::new()),
        });
        self.live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Arc::clone(&connection));

        let write_task = tokio::spawn(write_loop(writer, outbound_rx));
        let fanout = tokio::spawn(Arc::clone(&self).fan_out(
            Arc::clone(&connection),
            self.writer.subscribe(),
            self.writer.subscribe_transient(),
            attach_rx,
        ));

        tokio::select! {
            () = self.read_loop(&connection, reader) => {}
            () = connection.disconnect.notified() => {
                tracing::warn!(
                    connection = id,
                    "ending a connection whose replay could not be completed"
                );
            }
        }

        // The client is gone. Its subscription goes with it and nothing else
        // does: make a session's life independent of the frontend watching it.
        fanout.abort();
        write_task.abort();
        self.live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|live| live.id != id);
        tracing::debug!(connection = id, "client disconnected");
    }

    async fn read_loop(
        self: &Arc<Self>,
        connection: &Arc<Connection>,
        mut reader: FrameReader<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
    ) {
        loop {
            // Read leniently. Typing the frame as `CommandEnvelope` would make
            // an unknown method a deserialization failure, and the only thing a
            // reader can do with one of those is close the connection — so
            // `UNKNOWN_METHOD` would be unreachable and a client probing for a
            // feature would lose its connection instead of being answered.
            let frame = match reader.read::<serde_json::Value>().await {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                Err(error) => {
                    tracing::debug!(connection = connection.id, %error, "unreadable frame");
                    break;
                }
            };
            let Some(id) = frame
                .get("id")
                .and_then(|id| id.as_str())
                .map(str::to_owned)
            else {
                // Without an id there is nothing to answer *to*: a response
                // envelope is addressed by it.
                tracing::debug!(connection = connection.id, "a frame carried no id");
                break;
            };
            let protocol = frame
                .get("protocol")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let method = frame
                .get("method")
                .and_then(|method| method.as_str())
                .map(str::to_owned)
                .unwrap_or_default();
            let params = frame
                .get("params")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            // Bounded: one task per inbound frame with no ceiling lets a client
            // that writes and never reads grow the host's task count and memory
            // without limit. Waiting here applies backpressure to that client's
            // own socket and to nobody else's.
            let Ok(permit) = Arc::clone(&connection.in_flight).acquire_owned().await else {
                break;
            };
            let daemon = Arc::clone(self);
            let connection = Arc::clone(connection);
            tokio::spawn(async move {
                let (response, after) = daemon
                    .dispatch(&connection, &id, protocol, &method, params)
                    .await;
                connection.send_response(&response).await;
                match after {
                    // Answered once the wind-down has begun: the answer is
                    // written before the stop starts, so the client is told
                    // what it ends.
                    Some(PostResponse::Stop) => {
                        connection.written(STOP_ANSWER_WRITE).await;
                        daemon.stop_as_asked();
                    }
                    Some(action) => connection.after_response(action),
                    None => {}
                }
                drop(permit);
            });
        }
    }

    /// Answer one command.
    ///
    /// Returns the response and, where the command changes what the connection
    /// receives, the action to take *after* the response has been queued. That
    /// ordering is what puts an attach's snapshot in front of the events it is
    /// the base for.
    async fn dispatch(
        self: &Arc<Self>,
        connection: &Arc<Connection>,
        id: &str,
        protocol: u64,
        method: &str,
        params: serde_json::Value,
    ) -> (ResponseEnvelope, Option<PostResponse>) {
        if protocol != u64::from(ProtocolVersion::CURRENT.major) {
            return (
                failure(
                    id,
                    ProtocolError::new(
                        ProtocolErrorCode::ProtocolMismatch,
                        format!(
                            "this server speaks protocol {}",
                            ProtocolVersion::CURRENT.major
                        ),
                    ),
                ),
                None,
            );
        }

        let Some(known) = Method::all().iter().find(|m| m.as_str() == method).copied() else {
            // Not in this protocol's vocabulary at all, which distinct from a
            // method this build has not implemented.
            return (
                failure(
                    id,
                    ProtocolError::new(
                        ProtocolErrorCode::UnknownMethod,
                        format!(
                            "{} is not a method of protocol {}",
                            reflected(method),
                            ProtocolVersion::CURRENT.major
                        ),
                    ),
                ),
                None,
            );
        };

        // A shutting-down host takes no new work. Reads still answer, because
        // telling a client what happened is part of stopping well.
        if self.stopping() && starts_work(known) {
            return (
                failure(
                    id,
                    ProtocolError::new(
                        ProtocolErrorCode::SessionUnavailable,
                        "the host is shutting down and is not starting new work",
                    ),
                ),
                None,
            );
        }

        // Every connection negotiates, and it does so first. A per-frame major
        // check is not negotiation: it never establishes the minor and never
        // exchanges capabilities, so a connection that skipped the handshake is
        // one whose semantics were never agreed.
        if known != Method::ConnectionHello && !connection.has_negotiated() {
            return (
                failure(
                    id,
                    ProtocolError::new(
                        ProtocolErrorCode::ProtocolMismatch,
                        "this connection has not negotiated; send connection.hello first",
                    ),
                ),
                None,
            );
        }

        let typed = serde_json::json!({ "method": method, "params": params });
        let Ok(request) = serde_json::from_value::<Request>(typed) else {
            if known.has_typed_shape() {
                return (
                    failure(
                        id,
                        ProtocolError::new(
                            ProtocolErrorCode::InvalidRequest,
                            format!(
                                "{} was not given the parameters it takes",
                                reflected(method)
                            ),
                        ),
                    ),
                    None,
                );
            }
            return (
                failure(
                    id,
                    ProtocolError::not_implemented(&reflected(method), arrival(known)),
                ),
                None,
            );
        };

        match self.handle(connection, request).await {
            Ok((response, after)) => (bounded(id, &response), after),
            Err(error) => {
                tracing::warn!(%error, method, "command failed");
                (failure(id, error.to_protocol()), None)
            }
        }
    }

    async fn handle(
        self: &Arc<Self>,
        connection: &Arc<Connection>,
        request: Request,
    ) -> DaemonResult<(Response, Option<PostResponse>)> {
        match request {
            // An act on the host by its user: only an identified connection,
            // whose peer is the daemon's own user, stops it. Answered with what
            // the stop ends; the stop begins once the answer is written.
            Request::DaemonStop(_) => {
                identified(connection.principal)?;
                tracing::info!("a client asked the daemon to stop");
                Ok((
                    Response::DaemonStop(oath_protocol::command::DaemonStopResult {
                        pid: std::process::id(),
                        interrupting: self.running_sessions(),
                    }),
                    Some(PostResponse::Stop),
                ))
            }
            Request::ConnectionHello(hello) => {
                // A client speaking another major is refused rather than served
                // something it will misread. The check lives here because
                // negotiation is a command in this protocol.
                if !ProtocolVersion::CURRENT.can_serve(hello.protocol) {
                    return Err(DaemonError::ProtocolMismatch {
                        client: format!("{}.{}", hello.protocol.major, hello.protocol.minor),
                    });
                }
                // The name is recorded with what the client answers and
                // presents, so one the host could not record as given is
                // refused, and an empty one names nobody.
                if hello.client_name.len() > MAX_CLIENT_NAME_BYTES
                    || hello.client_name.chars().any(char::is_control)
                {
                    return Err(DaemonError::InvalidParams(format!(
                        "a client's name is at most {MAX_CLIENT_NAME_BYTES} bytes, with no \
                         control character"
                    )));
                }
                connection.negotiated(
                    hello.capabilities.clone(),
                    Some(hello.client_name.clone()).filter(|name| !name.is_empty()),
                );
                Ok((
                    Response::ConnectionHello(HelloResult {
                        protocol: ProtocolVersion::CURRENT,
                        server_name: self.server_name.clone(),
                        capabilities: vec![
                            ServerCapability::EventReplay,
                            ServerCapability::ArtifactFetch,
                        ],
                    }),
                    None,
                ))
            }

            Request::SessionCreate(SessionCreateParams {
                principal_id,
                objective,
                workspace,
            }) => {
                // Refused rather than honoured. Makes local identity an OS
                // question, which the host answers from the socket's
                // credentials, and a client never names the principal it acts
                // as: accepting the field would let the request pick the subject
                // its work runs under, which is authority arriving from a
                // request rather than from a grant.
                if principal_id.is_some() {
                    return Err(DaemonError::Unauthorized(
                        "this build cannot verify which principal a client may act as, \
                         so it mints one; omit principal_id"
                            .to_owned(),
                    ));
                }
                // Nothing is recorded that nothing can serve: refused, naming
                // where the host looked and `oath setup`, as `oath session new`
                // in process refuses.
                self.refuse_unconfigured()?;
                // A folder the session's agent will be granted is the
                // person's to name: a connection with no peer identity opens
                // a session on the host's own folder only.
                let workspace = match workspace {
                    Some(path) => {
                        identified(connection.principal)?;
                        let path = absolute(&path)?;
                        if !path.is_dir() {
                            return Err(DaemonError::InvalidParams(
                                "the workspace is not a directory".to_owned(),
                            ));
                        }
                        Some(path)
                    }
                    None => None,
                };
                let session_id = self
                    .runtime
                    .create_session_in(
                        None,
                        oath_runtime::session::InitialTask::new(objective),
                        workspace,
                    )
                    .await?;
                let reader = self.db.reader()?;
                let session = session_repo::get(&reader, session_id)?
                    .ok_or(DaemonError::SessionNotFound(session_id))?;
                let root_task = match session.current_task_id {
                    Some(task_id) => match (
                        task_repo::get(&reader, task_id)?,
                        task_repo::get_state(&reader, task_id)?,
                    ) {
                        (Some(task), Some(state)) => {
                            oath_protocol::dto::TaskSummary::from_domain(&task, &state)
                        }
                        // The session was committed moments ago, so this is the
                        // host disagreeing with itself rather than the client
                        // asking about something that does not exist. Reporting
                        // it as NOT_FOUND would tell the client its own new
                        // session is missing.
                        _ => {
                            return Err(DaemonError::Configuration(format!(
                                "session {session_id} was created without a readable root task"
                            )));
                        }
                    },
                    None => {
                        return Err(DaemonError::Configuration(format!(
                            "session {session_id} was created with no task in focus"
                        )));
                    }
                };
                Ok((
                    Response::SessionCreate(SessionCreateResult {
                        session: SessionSummary::from_domain(&session).in_workspace(
                            workspace_repo::of_session(&reader, session.id)?
                                .and_then(|w| w.host_path),
                        ),
                        root_task,
                    }),
                    None,
                ))
            }

            // The one listing a person's listing in process gives too, each
            // session with its objective and its last activity, one whose
            // records cannot be read named as such.
            Request::SessionList(params) => Ok((
                Response::SessionList(crate::listing::sessions(
                    &self.db,
                    self.events.as_ref(),
                    &params,
                )?),
                None,
            )),

            Request::SessionAttach(SessionAttachParams { session_id, cursor }) => {
                let mut snapshot = snapshot::build(
                    &self.db,
                    self.events.as_ref(),
                    self.artifacts.as_ref(),
                    session_id,
                    self.runtime.state_dir(),
                    self.clock.now(),
                )?;
                // The host's default level, for a session with none of its
                // own.
                if snapshot.reasoning.is_none() {
                    snapshot.reasoning = oath_protocol::dto::ReasoningSummary::in_effect(
                        None,
                        self.runtime.default_reasoning(),
                    );
                }
                // Its calls waiting for a sign-in, read after the cursor as
                // the rest is.
                snapshot.pending_sign_ins = self
                    .runtime
                    .pending_sign_ins(session_id)?
                    .into_iter()
                    .map(snapshot::pending_sign_in)
                    .collect();
                // Its folder's instruction files an agent may have changed,
                // while the folder is trusted.
                snapshot.unaccepted_instructions = snapshot::unaccepted_instructions(
                    &self.db,
                    self.artifacts.as_ref(),
                    self.clock.as_ref(),
                    session_id,
                )?;
                // Its folder's instruction files while no person trusts the
                // folder, so the person is told they are not followed.
                snapshot.untrusted_instructions =
                    self.runtime.untrusted_instructions(session_id)?;
                // The tools its agents selected that are held back.
                snapshot.held_back_tools = snapshot::held_back_tools(&self.db, session_id)?;
                // What its editor offers, whether or not its person lets it run.
                if let Some(extensions) = self.runtime.extensions() {
                    snapshot.editor_servers = extensions
                        .editor_servers(session_id)?
                        .into_iter()
                        .map(snapshot::offered_server)
                        .collect();
                }
                // Replay is the conditional half, and the client must be able
                // to read whether it was satisfiable rather than infer it from
                // an empty replay, which is what a caught-up client sees.
                let replay_available = match cursor {
                    Some(supplied) => {
                        self.can_replay_from(session_id, supplied, snapshot.cursor)?
                    }
                    None => false,
                };
                let from = if replay_available {
                    cursor.unwrap_or(EventCursor::BEGINNING)
                } else {
                    snapshot.cursor
                };
                // Its artifacts are this connection's to fetch from now,
                // before the answer is queued.
                connection.attached_to(session_id);
                Ok((
                    Response::SessionAttach(Box::new(SessionAttachResult {
                        snapshot,
                        replay_available,
                    })),
                    Some(PostResponse::Attach {
                        session_id,
                        from,
                        resumed: cursor.is_some(),
                    }),
                ))
            }

            Request::SessionDetach(SessionDetachParams { session_id }) => {
                // And no longer, before the answer is queued.
                connection.detached_from(session_id);
                Ok((
                    Response::SessionDetach,
                    Some(PostResponse::Detach { session_id }),
                ))
            }

            Request::SessionPrompt(SessionPromptParams {
                session_id,
                text,
                attachments,
                integration_prompt,
                intent,
            }) => {
                // Checked before a worker exists. `worker_for` starts one on
                // demand, so without this a client could grow the registry by
                // naming session ids nobody ever minted.
                if session_repo::get(&self.db.reader()?, session_id)?.is_none() {
                    return Err(DaemonError::SessionNotFound(session_id));
                }
                let worker = self.registry.worker_for(session_id);
                let runtime = Arc::clone(&self.runtime);
                let events = Arc::clone(&self.events);
                // Who sent it, as the socket says: a message is read for
                // "remember" only when that is the session's person.
                let principal = connection.principal;
                // What the person's editor attached, checked and stored by the
                // runtime before the message is recorded.
                let attachments = crate::given_attachments(attachments);
                // The ledger position is read *inside* the worker, after this
                // continuation has the session to itself. Reading it before the
                // queue would give two prompts arriving together the same
                // position, and both would report the first one's message.
                let (before, outcome) = worker
                    .run_turn(Cancellation::new(), |cancellation| async move {
                        let before = events.head();
                        // An MCP prompt the person invokes, which carries
                        // no attachment; the turn it starts admitted as the
                        // request declares, and unattended where it declares
                        // nothing.
                        let outcome = runtime
                            .prompt_declaring(
                                session_id,
                                &text,
                                attachments,
                                integration_prompt.map(invoked_prompt),
                                intent.map(Into::into),
                                cancellation,
                                principal,
                            )
                            .await;
                        (before, outcome)
                    })
                    .await;
                // The turn's own outcome is not an error: it reached a status
                // and a loop outcome, and both are already durable. What a
                // failed *host* call means is that nothing was recorded. Given
                // back whatever happened, so an idle session does not hold a
                // worker for the daemon's lifetime.
                self.registry.release(session_id);
                outcome?;
                Ok((
                    Response::SessionPrompt(SessionPromptResult {
                        cursor: self.message_cursor(session_id, before?)?,
                    }),
                    None,
                ))
            }

            Request::SessionSay(SessionSayParams {
                session_id,
                text,
                attachments,
                integration_prompt,
                now,
            }) => {
                let by = identified(connection.principal)?;
                // Recorded at once rather than through the session's worker,
                // whose turn is what it is said to; one that waits, and that
                // no worker is waiting beside, goes on with it behind that.
                let said = self
                    .runtime
                    .say(
                        by,
                        session_id,
                        &text,
                        crate::given_attachments(attachments),
                        integration_prompt.map(invoked_prompt),
                        now,
                    )
                    .await?;
                let (said_to, waits, cursor) = match said {
                    Said::ToTurn { waits, at, .. } => {
                        (SaidTo::Turn, waits, Some(EventCursor::from_global_seq(at)))
                    }
                    Said::Answered { waits } => (SaidTo::Question, waits, None),
                    Said::NobodyWorks => (SaidTo::Nobody, false, None),
                };
                if waits {
                    self.resume_in_background(session_id);
                }
                Ok((
                    Response::SessionSay(SessionSayResult { said_to, cursor }),
                    None,
                ))
            }

            Request::SessionOfferServers(oath_protocol::command::SessionOfferServersParams {
                session_id,
                servers,
            }) => {
                let by = identified(connection.principal)?;
                // A header's or a variable's value is held as a secret from
                // here, and never recorded.
                let held = |values: Vec<oath_protocol::command::NamedValue>| {
                    values
                        .into_iter()
                        .map(|v| (v.name, oath_core::secret::Secret::new(v.value)))
                        .collect()
                };
                let servers = servers
                    .into_iter()
                    .map(|server| match server {
                        oath_protocol::command::EditorServer::Stdio {
                            name,
                            command,
                            args,
                            env,
                        } => oath_runtime::extensions::EditorServer {
                            name,
                            transport: oath_runtime::extensions::EditorTransport::Stdio {
                                command,
                                args,
                                env: held(env),
                            },
                        },
                        oath_protocol::command::EditorServer::Http { name, url, headers } => {
                            oath_runtime::extensions::EditorServer {
                                name,
                                transport: oath_runtime::extensions::EditorTransport::Http {
                                    url,
                                    headers: held(headers),
                                },
                            }
                        }
                    })
                    .collect();
                let offered = self.runtime.offer_editor_servers(by, session_id, servers)?;
                Ok((
                    Response::SessionOfferServers(
                        oath_protocol::command::SessionOfferServersResult {
                            servers: offered.into_iter().map(snapshot::offered_server).collect(),
                        },
                    ),
                    None,
                ))
            }

            // What a person may pin a session to: the models the host routes
            // to normally, by name and nothing of where or with what
            // credential. The effective configuration and its provenance, a
            // person's to read on an identified connection: what the host read
            // at its start, its files' paths and values among it, and never a
            // credential, since none is configuration. Asked, the daemon looks
            // again first.
            Request::ConfigInspect(oath_protocol::command::ConfigInspectParams {}) => {
                identified(connection.principal)?;
                let looking = Arc::clone(self);
                let inspection = tokio::task::spawn_blocking(move || looking.look_again())
                    .await
                    .map_err(|e| {
                        DaemonError::Configuration(format!("looking at the configuration: {e}"))
                    })?;
                Ok((
                    Response::ConfigInspect(crate::configuration::config_inspect_result(
                        &inspection,
                    )),
                    None,
                ))
            }

            // What the files say that this host does not hold, and, at the
            // person's yes to exactly these, taken up. A turn at work goes on by
            // what it began with.
            Request::ConfigReload(params) => {
                identified(connection.principal)?;
                let looking = Arc::clone(self);
                let result =
                    tokio::task::spawn_blocking(move || looking.reload_configuration(&params))
                        .await
                        .map_err(|e| {
                            DaemonError::Configuration(format!("reading the configuration: {e}"))
                        })??;
                Ok((Response::ConfigReload(result), None))
            }

            // What a person's agents proposed of their settings: a read, and of one,
            // what it would do over their files as they are now.
            Request::SettingProposals(params) => {
                let by = identified(connection.principal)?;
                let asking = Arc::clone(self);
                let result = tokio::task::spawn_blocking(move || {
                    crate::proposals::asked(asking.runtime.as_ref(), by, &params)
                })
                .await
                .map_err(|e| DaemonError::Configuration(format!("reading a proposal: {e}")))??;
                Ok((Response::SettingProposals(result), None))
            }

            // Its person's answer, and nobody else's: no rule, grant or session gives
            // one, and an agent's process reaches no client's socket.
            Request::SettingAnswer(params) => {
                let by = identified(connection.principal)?;
                let asking = Arc::clone(self);
                let via = connection.client_name();
                let result = tokio::task::spawn_blocking(move || {
                    let answered =
                        crate::proposals::answered(asking.runtime.as_ref(), by, &params, via);
                    // The files say something else by now, and the host goes by
                    // it: no change its clients are to be told waits.
                    asking.look_again();
                    answered
                })
                .await
                .map_err(|e| DaemonError::Configuration(format!("answering a proposal: {e}")))??;
                Ok((Response::SettingAnswer(result), None))
            }

            // At its person's word: it sends a few short requests, which may cost them.
            Request::SettingCheck(params) => {
                let by = identified(connection.principal)?;
                let result = crate::proposals::checked(self.runtime.as_ref(), by, &params).await?;
                Ok((Response::SettingCheck(result), None))
            }

            Request::ModelStatus(oath_protocol::command::ModelStatusParams { again }) => {
                // Beside the connection's other work: a keyring may ask its person first.
                let runtime = Arc::clone(&self.runtime);
                let access = tokio::task::spawn_blocking(move || runtime.agents_access(again))
                    .await
                    .map_err(|error| {
                        DaemonError::Runtime(oath_runtime::RuntimeError::Refused(format!(
                            "who is signed in could not be read: {error}"
                        )))
                    })?;
                Ok((Response::ModelStatus(signed_in(&access)), None))
            }

            Request::ModelList(oath_protocol::command::ModelListParams {}) => {
                let takes = self.runtime.models_take();
                let models = oath_store::repository::catalog::list_models(&self.db.reader()?)?
                    .into_iter()
                    .filter(|model| {
                        model.lifecycle_status == oath_core::inference::ModelLifecycle::Active
                    })
                    .map(|model| {
                        let takes = takes.iter().find(|one| one.model == model.name);
                        oath_protocol::command::ModelEntry {
                            reasoning: takes.map_or_else(Vec::new, |one| {
                                one.reasoning.iter().copied().map(Into::into).collect()
                            }),
                            speeds: takes.map_or_else(Vec::new, |one| {
                                one.speeds.iter().copied().map(Into::into).collect()
                            }),
                            providers: takes.map_or_else(Vec::new, |one| {
                                one.providers.iter().copied().map(Into::into).collect()
                            }),
                            name: model.name,
                            family: model.family,
                            version: model.version,
                        }
                    })
                    .collect();
                Ok((
                    Response::ModelList(oath_protocol::command::ModelListResult {
                        models,
                        default_reasoning: self.runtime.default_reasoning().map(Into::into),
                    }),
                    None,
                ))
            }

            Request::SessionCancel(SessionCancelParams {
                session_id,
                reason: _,
                turn_id,
                message,
            }) => {
                let Some(message) = message else {
                    self.cancel(session_id, turn_id).await?;
                    return Ok((Response::SessionCancel, None));
                };
                let by = identified(connection.principal)?;
                let at = message.to_global_seq().ok_or_else(|| {
                    DaemonError::InvalidParams("nothing was said at the beginning".to_owned())
                })?;
                if let Some(turn) = self.runtime.take_back(by, session_id, at)? {
                    self.cancel(session_id, Some(turn)).await?;
                    self.answer_the_rest_in_background(session_id);
                }
                Ok((Response::SessionCancel, None))
            }

            Request::SessionResume(SessionResumeParams { session_id, intent }) => {
                if session_repo::get(&self.db.reader()?, session_id)?.is_none() {
                    return Err(DaemonError::SessionNotFound(session_id));
                }
                // Through the session's worker, behind anything it is doing,
                // as a prompt is. A turn still waiting on an answer, or none
                // waiting, is refused with the runtime's reason, which names
                // the approvals. A paused session is resumed first, as the
                // identified person's act, and only by them; a connection the
                // host could not identify resumes what it resumed before and no
                // pause.
                let worker = self.registry.worker_for(session_id);
                let runtime = Arc::clone(&self.runtime);
                let principal = connection.principal;
                // A turn it starts, continuing an interrupted task, is
                // admitted as the request declares, unattended where it
                // declares nothing; a connection with no person continues
                // its predecessor's.
                let intent = intent.map(Into::into);
                let resumed = worker
                    .run_turn(Cancellation::new(), |cancellation| async move {
                        runtime
                            .resume_declaring(principal, session_id, intent, cancellation)
                            .await
                            .map(|_| ())
                    })
                    .await;
                self.registry.release(session_id);
                resumed?;
                Ok((Response::SessionResume, None))
            }

            Request::SessionPause(SessionPauseParams { session_id }) => {
                let by = identified(connection.principal)?;
                if session_repo::get(&self.db.reader()?, session_id)?.is_none() {
                    return Err(DaemonError::SessionNotFound(session_id));
                }
                // Not through the session's worker, which a running turn
                // holds: the pause is a status the turn reads where it would
                // start a model call, so it reaches a turn already running.
                self.runtime.pause(by, session_id)?;
                Ok((
                    Response::SessionPause(SessionPauseResult {
                        status: oath_core::session::SessionStatus::Paused.into(),
                    }),
                    None,
                ))
            }

            Request::KernelRestart(oath_protocol::command::KernelRestartParams {
                session_id,
                clean,
            }) => {
                let by = identified(connection.principal)?;
                // Not through the session's worker, which a running turn
                // holds: a hung execution is when a person needs it, so the
                // restart reaches the kernel at once, interrupting what runs
                // in it, as a pause reaches a running turn. The runtime refuses
                // another person's session, an archived one and a deleted one.
                let restarted = self.runtime.restart_kernel(by, session_id, clean).await?;
                Ok((Response::KernelRestart(restart_result(&restarted)), None))
            }

            Request::SessionArchive(SessionArchiveParams { session_id }) => {
                let by = identified(connection.principal)?;
                if session_repo::get(&self.db.reader()?, session_id)?.is_none() {
                    return Err(DaemonError::SessionNotFound(session_id));
                }
                // Refused while the session is doing anything, as a close is,
                // after what its ended turn still does; then through its
                // worker, so nothing starts while what it holds ends.
                self.refuse_while_busy(by, session_id, "archive it").await?;
                let worker = self.registry.worker_for(session_id);
                let runtime = Arc::clone(&self.runtime);
                let archived = worker
                    .run_turn(Cancellation::new(), |cancellation| async move {
                        runtime.archive(by, session_id, cancellation).await
                    })
                    .await;
                self.registry.release(session_id);
                let archived = archived?;
                Ok((
                    Response::SessionArchive(SessionArchiveResult {
                        archived_from: archived.archived_from.into(),
                        episode_id: archived.consolidation.and_then(|c| c.episode_id),
                    }),
                    None,
                ))
            }

            Request::SessionUnarchive(SessionUnarchiveParams { session_id }) => {
                let by = identified(connection.principal)?;
                if session_repo::get(&self.db.reader()?, session_id)?.is_none() {
                    return Err(DaemonError::SessionNotFound(session_id));
                }
                // Through the worker, so it cannot race an archive still
                // ending what the session held. It restarts nothing.
                let worker = self.registry.worker_for(session_id);
                let runtime = Arc::clone(&self.runtime);
                let restored = worker
                    .run_turn(Cancellation::new(), |_| async move {
                        runtime.unarchive(by, session_id)
                    })
                    .await;
                self.registry.release(session_id);
                Ok((
                    Response::SessionUnarchive(SessionUnarchiveResult {
                        status: restored?.into(),
                    }),
                    None,
                ))
            }

            Request::SessionFork(SessionForkParams { session_id }) => {
                let by = identified(connection.principal)?;
                if session_repo::get(&self.db.reader()?, session_id)?.is_none() {
                    return Err(DaemonError::SessionNotFound(session_id));
                }
                // Refused while the parent is doing anything, as an archive
                // is: its latest checkpoint would not be its present. Then
                // through its worker, so no turn of it starts while the fork
                // reads it.
                self.refuse_while_busy(by, session_id, "fork it").await?;
                let worker = self.registry.worker_for(session_id);
                let runtime = Arc::clone(&self.runtime);
                let forked = worker
                    .run_turn(Cancellation::new(), |_| async move {
                        runtime.fork(by, session_id)
                    })
                    .await;
                self.registry.release(session_id);
                let forked = forked?;
                let reader = self.db.reader()?;
                let session = session_repo::get(&reader, forked.session_id)?
                    .ok_or(DaemonError::SessionNotFound(forked.session_id))?;
                let root_task = match (
                    task_repo::get(&reader, forked.task_id)?,
                    task_repo::get_state(&reader, forked.task_id)?,
                ) {
                    // With the taint it carried from its parent at the cut.
                    (Some(task), Some(state)) => snapshot::task_summary(&self.db, &task, &state)?,
                    _ => {
                        return Err(DaemonError::Configuration(format!(
                            "session {} was forked without a readable root task",
                            forked.session_id
                        )));
                    }
                };
                Ok((
                    Response::SessionFork(Box::new(SessionForkResult {
                        session: SessionSummary::from_domain(&session).in_workspace(
                            workspace_repo::of_session(&reader, session.id)?
                                .and_then(|w| w.host_path),
                        ),
                        root_task,
                        forked_from_task_id: forked.forked_from_task_id,
                        fork_cursor: EventCursor::from_global_seq(forked.fork_cursor.global_seq),
                    })),
                    None,
                ))
            }

            Request::SessionRestorePoints(oath_protocol::command::SessionRestorePointsParams {
                session_id,
            }) => {
                // A read of an identified connection's: a session of another
                // principal is `NOT_FOUND`.
                let by = identified(connection.principal)?;
                let listing =
                    crate::undo::answer_restore_points(Arc::clone(&self.runtime), by, session_id)
                        .await?;
                Ok((Response::SessionRestorePoints(Box::new(listing)), None))
            }

            Request::SessionGiveFile(params) => {
                // Read as its person reads it, so theirs alone to give.
                let by = identified(connection.principal)?;
                let given = self
                    .runtime
                    .give_file(
                        by,
                        params.session_id,
                        oath_runtime::given::Giving {
                            path: params.path.into(),
                            name: params.name,
                            password: params.password,
                            anyway: params.anyway,
                        },
                    )
                    .await?;
                Ok((Response::SessionGiveFile(crate::given_file(given)), None))
            }

            Request::SessionUndo(params) => {
                // The person's act on authority, its preview included,
                // which reads all a restore would touch: refused a connection
                // with no peer identity, and any principal but the session's
                // own, `NOT_FOUND`.
                let by = identified(connection.principal)?;
                let session_id = params.session_id;
                if params.plan.is_none() {
                    let plan =
                        crate::undo::answer_undo(Arc::clone(&self.runtime), by, params).await?;
                    return Ok((Response::SessionUndo(plan), None));
                }
                // The act: refused while the session is doing anything, as
                // a deletion is, after what its ended turn still does; then
                // through its worker, so no turn of it starts while its
                // folder is restored, and on a blocking thread there.
                self.refuse_while_busy(by, session_id, "undo").await?;
                let worker = self.registry.worker_for(session_id);
                let runtime = Arc::clone(&self.runtime);
                let made = worker
                    .run_turn(Cancellation::new(), |_| {
                        crate::undo::answer_undo(runtime, by, params)
                    })
                    .await;
                self.registry.release(session_id);
                Ok((Response::SessionUndo(made?), None))
            }

            Request::SessionDelete(oath_protocol::command::SessionDeleteParams {
                session_id,
                confirm,
            }) => {
                let by = identified(connection.principal)?;
                if session_repo::get(&self.db.reader()?, session_id)?.is_none() {
                    return Err(DaemonError::SessionNotFound(session_id));
                }
                // Refused while the session is doing anything, as an archive
                // is; then through its worker, so no turn of it starts while it
                // is deleted.
                self.refuse_while_busy(by, session_id, "delete it").await?;
                let worker = self.registry.worker_for(session_id);
                let runtime = Arc::clone(&self.runtime);
                let deleted = worker
                    .run_turn(Cancellation::new(), |cancellation| async move {
                        runtime.delete(by, session_id, confirm, cancellation).await
                    })
                    .await;
                self.registry.release(session_id);
                let deleted = deleted?;
                // Gone: nothing of this daemon holds it any more.
                if deleted.deleted {
                    self.registry.forget(session_id);
                }
                Ok((
                    Response::SessionDelete(Box::new(
                        oath_protocol::command::SessionDeleteResult {
                            session_id,
                            deleted: deleted.deleted,
                            removed: deleted.report.removed.into(),
                            kept: deleted.report.kept.into(),
                            beyond_recall: deleted.report.beyond_recall.into(),
                            evaluation: deleted.evaluation.map(Into::into),
                        },
                    )),
                    None,
                ))
            }

            Request::QuestionAnswer(oath_protocol::command::QuestionAnswerParams {
                question_id,
                answer,
                attachments,
            }) => {
                let by = identified(connection.principal)?;
                // Recorded at once rather than through the session's worker,
                // as a pause is, so a person answers whatever the session is
                // doing; the turn that waits on it resumes behind that, as
                // after an answered approval, and a paused session's only
                // once its person resumes it. The answer grants nothing.
                let answered = self.runtime.answer_question_giving(
                    by,
                    question_id,
                    &answer,
                    crate::given_attachments(attachments),
                )?;
                self.resume_in_background(answered.session_id);
                Ok((
                    Response::QuestionAnswer(oath_protocol::command::QuestionAnswerResult {
                        session_id: answered.session_id,
                    }),
                    None,
                ))
            }

            // The person's as an answer is, and grants as little.
            Request::QuestionDecline(oath_protocol::command::QuestionDeclineParams {
                question_id,
            }) => {
                let by = identified(connection.principal)?;
                let declined = self.runtime.decline_question(by, question_id)?;
                self.resume_in_background(declined.session_id);
                Ok((
                    Response::QuestionDecline(oath_protocol::command::QuestionAnswerResult {
                        session_id: declined.session_id,
                    }),
                    None,
                ))
            }

            Request::IntegrationSignIn(oath_protocol::command::IntegrationSignInParams {
                integration_id,
            }) => {
                let by = identified(connection.principal)?;
                // The person's consent: the host runs the sign-in and its
                // listener on `127.0.0.1`, and the client shows the address;
                // the host opens nothing. Its `integration.signed_in` wakes the
                // calls that wait.
                let started = self.runtime.start_sign_in(by, integration_id).await?;
                Ok((
                    Response::IntegrationSignIn(oath_protocol::command::IntegrationSignInResult {
                        integration_id: started.integration_id,
                        integration: started.consent.integration.clone(),
                        url: started.consent.url.clone(),
                        issuer: started.consent.issuer.clone(),
                        scopes: started.consent.scopes.clone(),
                        consent: started.consent.lines(),
                        address: started.address,
                        waits_until: started.waits_until,
                        already_started: started.already_started,
                    }),
                    None,
                ))
            }

            Request::IntegrationSignInDecline(
                oath_protocol::command::IntegrationSignInDeclineParams {
                    integration_id,
                    session_id,
                },
            ) => {
                let by = identified(connection.principal)?;
                // Recorded at once, as an answer is, and each turn it lets go
                // on resumes behind what its session is doing; a paused
                // session's only once its person resumes it.
                let declined = self
                    .runtime
                    .decline_sign_in(by, integration_id, session_id)?;
                for session_id in &declined.sessions {
                    self.resume_in_background(*session_id);
                }
                Ok((
                    Response::IntegrationSignInDecline(
                        oath_protocol::command::IntegrationSignInDeclineResult {
                            operations: declined.operations,
                            sessions: declined.sessions,
                        },
                    ),
                    None,
                ))
            }

            Request::TaskInspect(TaskInspectParams { task_id }) => {
                let Some(task) = snapshot::summarize_task(&self.db, task_id)? else {
                    return Err(DaemonError::Store(oath_store::StoreError::NotFound {
                        entity: "task",
                        id: task_id.to_string(),
                    }));
                };
                let reader = self.db.reader()?;
                let mut children = Vec::new();
                for child in task_repo::list_children(&reader, task_id)? {
                    if let Some(state) = task_repo::get_state(&reader, child.id)? {
                        children.push(snapshot::task_summary(&self.db, &child, &state)?);
                    }
                }
                Ok((
                    Response::TaskInspect(TaskInspectResult {
                        assigned_agent_id: task.assigned_agent_id,
                        task,
                        children,
                    }),
                    None,
                ))
            }

            // `Request` is `#[non_exhaustive]`: a shape added to the protocol
            // and not served here is capability information, not a defect.
            Request::ArtifactGet(params) => {
                // A working-memory note's words are never a client's to read;
                // asked for, it is as if there were none. Nor is an artifact no
                // session this connection attached names: answered as one the
                // host does not hold, before its record is read, so the answer
                // says nothing of another session's.
                let note = oath_store::repository::working_memory::holds_note(
                    &self.db.reader()?,
                    params.artifact_id,
                )?;
                let found = if note || !connection.shown(&self.db, params.artifact_id)? {
                    None
                } else {
                    self.catalog.get(params.artifact_id)?
                };
                let Some(artifact) = found else {
                    return Err(DaemonError::Store(oath_store::StoreError::NotFound {
                        entity: "artifact",
                        id: params.artifact_id.to_string(),
                    }));
                };
                // One slice a call: lines or bytes, never both, so an answer
                // stays one bounded piece.
                if params.line_range.is_some() && params.byte_range.is_some() {
                    return Err(DaemonError::InvalidParams(
                        "artifact.get takes a line_range or a byte_range, not both".to_owned(),
                    ));
                }
                let bytes = match params.byte_range {
                    Some(range) => Some(artifact_bytes(self.artifacts.as_ref(), &artifact, range)?),
                    None => None,
                };
                // One larger than is ever held, a recording its person gave, has no lines.
                if params.line_range.is_some() && artifact.size > oath_core::look::MAX_FILE_BYTES {
                    return Err(DaemonError::InvalidParams(format!(
                        "artifact {} is {}, {} bytes, which holds no lines: ask for a byte_range",
                        artifact.id, artifact.mime_type, artifact.size
                    )));
                }
                // Content is fetched in the bounded slice the caller asked for,
                // never handed over whole by default.
                let lines = match params.line_range {
                    Some((first, last)) => {
                        // Bounded by the host. A caller-chosen range is a
                        // caller-chosen response size, are about bulk content
                        // never arriving whole whoever asked for it.
                        let last = last.min(first.saturating_add(MAX_ARTIFACT_LINES - 1));
                        self.artifacts
                            .lines(params.artifact_id, first, last)?
                            .into_iter()
                            .map(|hit| hit.text)
                            .collect()
                    }
                    None => Vec::new(),
                };
                Ok((
                    Response::ArtifactGet(oath_protocol::command::ArtifactGetResult {
                        artifact: ArtifactSummary {
                            artifact_id: artifact.id,
                            mime_type: artifact.mime_type.clone(),
                            size: artifact.size,
                            // A description a client can show *without*
                            // fetching, so it is a bounded look at the content
                            // rather than a restatement of the two fields
                            // beside it.
                            preview: preview_of(self.artifacts.as_ref(), &artifact),
                        },
                        lines,
                        bytes,
                    }),
                    None,
                ))
            }

            Request::AgentCancel(params) => {
                // The person's act, recorded with the principal the host
                // identified.
                let by = identified(connection.principal)?;
                let session_id = params.session_id;
                if session_repo::get(&self.db.reader()?, session_id)?.is_none() {
                    return Err(DaemonError::SessionNotFound(session_id));
                }
                let runtime = Arc::clone(&self.runtime);
                // A child running now runs in its session's worker, so the
                // request reaches it directly; otherwise through the worker,
                // so it cannot race a resumption of the child it ends.
                let cancelled = if self.registry.running(session_id).is_some() {
                    runtime.cancel_agent(by, session_id, params.agent_id).await
                } else {
                    let worker = self.registry.worker_for(session_id);
                    let cancelled = worker
                        .run_turn(Cancellation::new(), |_| async move {
                            runtime.cancel_agent(by, session_id, params.agent_id).await
                        })
                        .await;
                    self.registry.release(session_id);
                    cancelled
                }?;
                let (outcome, status) = match cancelled {
                    oath_runtime::AgentCancellation::Cancelled(status) => {
                        // The turn waiting on it may move now.
                        self.resume_in_background(session_id);
                        (AgentCancelOutcome::Cancelled, Some(status.into()))
                    }
                    oath_runtime::AgentCancellation::Cancelling => {
                        (AgentCancelOutcome::Cancelling, None)
                    }
                    oath_runtime::AgentCancellation::AlreadyEnded(status) => {
                        (AgentCancelOutcome::AlreadyEnded, Some(status.into()))
                    }
                };
                Ok((
                    Response::AgentCancel(oath_protocol::command::AgentCancelResult {
                        outcome,
                        status,
                    }),
                    None,
                ))
            }

            // A program works beside its session's worker, whatever that does, so
            // each of these reaches it directly.
            Request::ProgramTaskTell(params) => {
                let by = identified(connection.principal)?;
                let reached = self
                    .runtime
                    .person_tells_program(by, params.program_task_id, &params.words)
                    .await?;
                self.programs_moved(params.program_task_id);
                Ok((
                    Response::ProgramTaskTell(ProgramTaskReachedResult {
                        reached: reached_by(reached),
                    }),
                    None,
                ))
            }

            Request::ProgramTaskResume(params) => {
                let by = identified(connection.principal)?;
                let with = params.with;
                let more_cost = with
                    .more_cost
                    .map(|cost| cost.parse())
                    .transpose()
                    .map_err(|e: oath_core::error::DomainError| {
                        oath_runtime::RuntimeError::Refused(e.to_string())
                    })?;
                let reached = self
                    .runtime
                    .person_resumes_program(
                        by,
                        params.program_task_id,
                        &oath_runtime::session::GoingOn {
                            more_time_ms: with.more_time_ms,
                            more_tokens: with.more_tokens,
                            more_plan_percent: with.more_plan_percent,
                            more_past_plan_tokens: with.more_past_plan_tokens,
                            more_cost,
                            model: with.model,
                            effort: with.effort,
                            when_plan_returns: with.when_plan_returns,
                            say: with.say,
                        },
                    )
                    .await?;
                self.programs_moved(params.program_task_id);
                Ok((
                    Response::ProgramTaskResume(ProgramTaskReachedResult {
                        reached: reached_by(reached),
                    }),
                    None,
                ))
            }

            Request::ProgramTaskCancel(params) => {
                let by = identified(connection.principal)?;
                let status = self
                    .runtime
                    .person_ends_program(by, params.program_task_id)
                    .await?;
                self.programs_moved(params.program_task_id);
                Ok((
                    Response::ProgramTaskCancel(ProgramTaskCancelResult {
                        status: status.into(),
                    }),
                    None,
                ))
            }

            Request::ProcessList(params) => {
                let by = identified(connection.principal)?;
                let kept = processes::of(self.runtime.as_ref())?;
                let listed = processes::list(&kept, by, &params)?;
                Ok((Response::ProcessList(listed), None))
            }
            Request::ProcessLook(params) => {
                let by = identified(connection.principal)?;
                let kept = processes::of(self.runtime.as_ref())?;
                // Held while it waits, where it may.
                let waits = connection.looks.try_acquire().ok();
                let looked = processes::look(&kept, by, &params, waits.is_some()).await?;
                Ok((Response::ProcessLook(looked), None))
            }
            Request::ProcessAct(params) => {
                let by = identified(connection.principal)?;
                let kept = processes::of(self.runtime.as_ref())?;
                let done = processes::act(&kept, by, &params).await?;
                Ok((Response::ProcessAct(done), None))
            }
            Request::ProcessType(params) => {
                let by = identified(connection.principal)?;
                let kept = processes::of(self.runtime.as_ref())?;
                let typed = processes::type_to(&kept, by, params).await?;
                Ok((Response::ProcessType(typed), None))
            }

            Request::BrowserList(params) => {
                let by = identified(connection.principal)?;
                let browsers = watching::of(self.runtime.as_ref())?
                    .at_work(params.session_id)
                    .await
                    .into_iter()
                    .map(|one| watching::summary(one, by))
                    .collect();
                Ok((Response::BrowserList(BrowserListResult { browsers }), None))
            }
            Request::BrowserLook(params) => {
                let by = identified(connection.principal)?;
                let within = watching::waits(params.wait_ms);
                let look = watching::of(self.runtime.as_ref())?
                    .look(by, params.browser_id, params.after, within)
                    .await
                    .map_err(|why| watching::not_done(&why))?;
                let browser = watching::summary(look.at_work, by);
                Ok((
                    Response::BrowserLook(watching::look(browser, look.seen)),
                    None,
                ))
            }
            Request::BrowserTakeOver(params) => {
                let by = identified(connection.principal)?;
                watching::of(self.runtime.as_ref())?
                    .take_over(by, params.browser_id)
                    .await
                    .map_err(|why| watching::not_done(&why))?;
                Ok((Response::BrowserTakeOver(BrowserTakeOverResult {}), None))
            }
            Request::BrowserGiveBack(params) => {
                let by = identified(connection.principal)?;
                let given = watching::of(self.runtime.as_ref())?
                    .give_back(by, params.browser_id, params.of_mine)
                    .await
                    .map_err(|why| watching::not_done(&why))?;
                Ok((
                    Response::BrowserGiveBack(BrowserGiveBackResult {
                        as_you_at: given.as_them_at,
                        asks_about: given.asks_about,
                    }),
                    None,
                ))
            }
            Request::BrowserInput(params) => {
                let by = identified(connection.principal)?;
                let what = watching::by_hand(params.inputs).map_err(|why| {
                    DaemonError::Runtime(oath_runtime::RuntimeError::Refused(why))
                })?;
                let felt = watching::done(
                    &watching::of(self.runtime.as_ref())?,
                    by,
                    params.browser_id,
                    what,
                )
                .await?;
                Ok((Response::BrowserInput(felt), None))
            }
            Request::BrowserEnd(params) => {
                identified(connection.principal)?;
                watching::of(self.runtime.as_ref())?
                    .end_one(params.browser_id)
                    .await
                    .map_err(|why| watching::not_done(&why))?;
                Ok((Response::BrowserEnd(BrowserEndResult {}), None))
            }

            Request::ChangesetPublish(params) => {
                // The person's act, recorded with the principal the host
                // identified, and journaled through the broker like an
                // agent's.
                let by = identified(connection.principal)?;
                let session_id = params.session_id;
                if session_repo::get(&self.db.reader()?, session_id)?.is_none() {
                    return Err(DaemonError::SessionNotFound(session_id));
                }
                // Refused while the session is doing anything, rather than
                // writing a workspace a turn is working in; otherwise through
                // its worker, so nothing starts while it publishes.
                let what = "publish its changes";
                self.refuse_while_busy(by, session_id, what).await?;
                // Whether a scan of a turn's span, a restore or another
                // publish holds the folder now, so the publish waits behind
                // it: said in the answer.
                let waited =
                    self.runtime
                        .publish_would_wait(by, session_id, params.changeset_id)?;
                let runtime = Arc::clone(&self.runtime);
                let worker = self.registry.worker_for(session_id);
                let published = worker
                    .run_turn(Cancellation::new(), |_| async move {
                        runtime
                            .publish_changeset(by, session_id, params.changeset_id)
                            .await
                    })
                    .await;
                self.registry.release(session_id);
                let (status, conflicts) = match published? {
                    oath_runtime::ChangesetPublication::Published => {
                        (oath_protocol::dto::ChangesetState::Published, Vec::new())
                    }
                    oath_runtime::ChangesetPublication::Conflicted(paths) => {
                        (oath_protocol::dto::ChangesetState::Conflicted, paths)
                    }
                };
                Ok((
                    Response::ChangesetPublish(oath_protocol::command::ChangesetPublishResult {
                        status,
                        conflicts,
                        waited,
                    }),
                    None,
                ))
            }

            Request::ChangesetReject(params) => {
                let by = identified(connection.principal)?;
                let session_id = params.session_id;
                if session_repo::get(&self.db.reader()?, session_id)?.is_none() {
                    return Err(DaemonError::SessionNotFound(session_id));
                }
                let runtime = Arc::clone(&self.runtime);
                let reason = params
                    .reason
                    .unwrap_or_else(|| "rejected by the person".to_owned());
                let worker = self.registry.worker_for(session_id);
                let rejected = worker
                    .run_turn(Cancellation::new(), |_| async move {
                        runtime
                            .reject_changeset(by, session_id, params.changeset_id, &reason)
                            .await
                    })
                    .await;
                self.registry.release(session_id);
                rejected?;
                Ok((Response::ChangesetReject, None))
            }

            Request::SessionClose(SessionCloseParams { session_id }) => {
                let by = identified(connection.principal)?;
                if session_repo::get(&self.db.reader()?, session_id)?.is_none() {
                    return Err(DaemonError::SessionNotFound(session_id));
                }
                // Refused while the session is doing anything, a turn above
                // all, rather than queued behind it; then through its worker,
                // so nothing starts while it closes.
                self.refuse_while_busy(by, session_id, "close it").await?;
                let worker = self.registry.worker_for(session_id);
                let runtime = Arc::clone(&self.runtime);
                let closed = worker
                    .run_turn(Cancellation::new(), |cancellation| async move {
                        runtime.close(by, session_id, cancellation).await
                    })
                    .await;
                self.registry.release(session_id);
                Ok((
                    Response::SessionClose(SessionCloseResult {
                        episode_id: closed?.and_then(|c| c.episode_id),
                    }),
                    None,
                ))
            }

            Request::MemoryConsolidate(MemoryConsolidateParams { session_id }) => {
                let by = identified(connection.principal)?;
                let session = session_repo::get(&self.db.reader()?, session_id)?
                    .ok_or(DaemonError::SessionNotFound(session_id))?;
                if session.principal_id != by {
                    return Err(DaemonError::Runtime(oath_runtime::RuntimeError::Refused(
                        "the session is another principal's".to_owned(),
                    )));
                }
                Ok((
                    Response::MemoryConsolidate(consolidated(
                        self.consolidate(session_id, true).await?,
                    )),
                    None,
                ))
            }

            memory @ (Request::MemoryRemember(_)
            | Request::MemoryForget(_)
            | Request::MemoryPin(_)
            | Request::MemoryCorrect(_)
            | Request::MemoryAnswerScope(_)) => {
                let host = self.runtime.memory().ok_or_else(|| {
                    DaemonError::Runtime(oath_runtime::RuntimeError::Refused(
                        "this host has no memory".to_owned(),
                    ))
                })?;
                Ok((
                    answer_memory_request(host, connection.principal, memory)?,
                    None,
                ))
            }

            Request::ExtensionFetchCard(params) => {
                let host = self.runtime.extensions().ok_or_else(|| {
                    DaemonError::Runtime(oath_runtime::RuntimeError::Refused(
                        "this host reads no extensions".to_owned(),
                    ))
                })?;
                Ok((
                    answer_extension_fetch(host, connection.principal, params).await?,
                    None,
                ))
            }

            extension @ (Request::ExtensionList(_)
            | Request::ExtensionEnable(_)
            | Request::ExtensionDisable(_)
            | Request::IntegrationToolsAccept(_)) => {
                let host = self.runtime.extensions().ok_or_else(|| {
                    DaemonError::Runtime(oath_runtime::RuntimeError::Refused(
                        "this host reads no extensions".to_owned(),
                    ))
                })?;
                let acted_on = match &extension {
                    Request::ExtensionEnable(params) => Some(params.extension_id),
                    Request::ExtensionDisable(params) => Some(params.extension_id),
                    _ => None,
                };
                let answer = answer_extension_request(host, connection.principal, extension)?;
                // Enabling and disabling act at once: a plugin's run is brought
                // into line in the background, so a plugin slow to stop holds
                // up no answer.
                if let (Some(extension_id), Some(plugins)) = (acted_on, self.plugin_host()) {
                    tokio::spawn(async move {
                        if let Err(error) = plugins.reconcile(extension_id).await {
                            tracing::warn!(%error, "a plugin's run could not be brought into line");
                        }
                    });
                }
                Ok((answer, None))
            }

            inspection @ (Request::ContextInspect(_)
            | Request::MemoryInspect(_)
            | Request::AgentInspect(_)
            | Request::ChangesetInspect(_)
            | Request::ApprovalInspect(_)
            | Request::InstructionsShow(_)) => Ok((
                crate::inspect::answer_inspect_request(
                    &self.db,
                    self.events.as_ref(),
                    &self.artifacts,
                    self.runtime.state_dir(),
                    connection.principal,
                    inspection,
                )?,
                None,
            )),

            authority @ (Request::ApprovalResolve(_)
            | Request::ApprovalPresent(_)
            | Request::PolicyExplain(_)
            | Request::WorkspaceTrust(_)
            | Request::WorkspaceUntrust(_)
            | Request::GrantRevoke(_)
            | Request::GrantList(_)
            | Request::PolicyRules(_)
            | Request::PolicyRuleRevoke(_)
            | Request::SessionPinRoute(_)
            | Request::SessionUnpinRoute(_)
            | Request::SessionSetReasoning(_)
            | Request::SessionSetSpeed(_)
            | Request::SessionSetTitle(_)
            | Request::OperationResolve(_)
            | Request::InstructionsAccept(_)) => {
                let answered = match &authority {
                    Request::ApprovalResolve(params) => Some(params.approval_id),
                    _ => None,
                };
                let response = answer_authority_request(
                    &self.authority,
                    connection.principal,
                    connection.client_name(),
                    authority,
                );
                // One whose time had passed takes no answer, and is over by being asked for one: the turn
                // that waits for it goes on without.
                if let Some(approval_id) = answered
                    && (response.is_ok() || self.has_lapsed(approval_id))
                {
                    self.resume_after_answer(approval_id);
                }
                Ok((response?, None))
            }

            other => Err(DaemonError::MethodNotServed {
                method: other.method().as_str().to_owned(),
                arrival: arrival(other.method()),
            }),
        }
    }

    /// Consolidate a session through its worker, behind anything it is
    /// doing; where nobody waits for it, until anything else is asked of the
    /// session.
    async fn consolidate(
        &self,
        session_id: SessionId,
        awaited: bool,
    ) -> DaemonResult<Option<oath_runtime::memory::Consolidation>> {
        let worker = self.registry.worker_for(session_id);
        let runtime = Arc::clone(&self.runtime);
        let work = |cancellation| async move {
            runtime.consolidate(session_id, cancellation, awaited).await
        };
        let done = if awaited {
            worker.run_turn(Cancellation::new(), work).await
        } else {
            worker.run_idle(work).await
        };
        self.registry.release(session_id);
        Ok(done?)
    }

    /// While serving, consolidate each session that has gone the idle
    /// interval without work, once per stretch of inactivity: consolidating
    /// work already consolidated does nothing. A session with a turn in hand is
    /// left for the next look.
    fn watch_for_idle_sessions(self: &Arc<Self>, shutdown: Shutdown) {
        if self.runtime.memory().is_none() {
            return;
        }
        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                // Looked for at a tenth of the interval, at most once a minute: a
                // session is consolidated within a little over the interval, and an
                // idle host does almost nothing. As it is held at each look.
                let idle = daemon.runtime.held().now().idle_consolidation;
                let minute = std::time::Duration::from_secs(60);
                let every = idle.map_or(minute, |idle| {
                    (idle / 10)
                        .min(minute)
                        .max(std::time::Duration::from_millis(10))
                });
                tokio::select! {
                    () = shutdown.wait() => return,
                    () = tokio::time::sleep(every) => {}
                }
                if let Some(idle) = idle {
                    daemon.consolidate_idle(idle).await;
                }
            }
        });
    }

    /// While serving, end each kernel no execution has used for the host's
    /// idle bound, saved first, looking each minute; its session's next
    /// execution restores it. A host that runs no kernels never looks.
    fn end_idle_kernels_while_serving(self: &Arc<Self>, shutdown: Shutdown) {
        if self.runtime.idle_kernel_look().is_none() {
            return;
        }
        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            // As often as the bound held at each look says.
            while let Some(every) = daemon.runtime.idle_kernel_look() {
                tokio::select! {
                    () = shutdown.wait() => return,
                    () = tokio::time::sleep(every) => {}
                }
                if daemon.stopping() {
                    return;
                }
                let ended = daemon.runtime.end_idle_kernels().await;
                if ended > 0 {
                    tracing::info!(
                        ended,
                        "ended kernels no execution had used for the idle bound"
                    );
                }
            }
        });
    }

    /// While serving, sweep the stored grants at the configured interval: the
    /// sweep at start is recovery's, and this keeps the ledger close behind
    /// every grant's time and bound after. A failure is logged and the next
    /// sweep tries again; the check at use enforces meanwhile.
    fn sweep_grants_while_serving(self: &Arc<Self>, shutdown: Shutdown) {
        let Some(every) = *self
            .grant_sweep
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        else {
            return;
        };
        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = shutdown.wait() => return,
                    () = tokio::time::sleep(every) => {}
                }
                match oath_runtime::grant_sweep::sweep(
                    &daemon.db,
                    &daemon.writer,
                    daemon.clock.as_ref(),
                    &oath_store::DeferredCause::none(),
                ) {
                    Ok(swept) if swept != oath_runtime::grant_sweep::Swept::default() => {
                        tracing::info!(
                            expired = swept.expired,
                            invalidated = swept.invalidated,
                            "swept the stored grants"
                        );
                    }
                    Ok(_) => {}
                    Err(error) => tracing::warn!(%error, "could not sweep the stored grants"),
                }
            }
        });
    }

    async fn consolidate_idle(&self, idle: std::time::Duration) {
        let Some(memory) = self.runtime.memory() else {
            return;
        };
        let sessions = match memory.idle_sessions(idle) {
            Ok(sessions) => sessions,
            Err(error) => {
                tracing::warn!(%error, "could not find idle sessions");
                return;
            }
        };
        for session_id in sessions {
            if self.stopping() {
                return;
            }
            if self.registry.running(session_id).is_some() {
                continue;
            }
            match self.consolidate(session_id, false).await {
                Ok(Some(done)) => tracing::info!(
                    %session_id,
                    episode = ?done.episode_id,
                    "consolidated an idle session"
                ),
                Ok(None) => {}
                // A turn waiting on an answer is not idle work to interrupt.
                Err(error) => {
                    tracing::debug!(%error, %session_id, "left an idle session for later")
                }
            }
        }
    }

    /// At start: resume every waiting turn none of whose questions is still
    /// pending. An answer given while no daemon ran, or an expiry, which the
    /// host's recovery recorded before it served, would otherwise strand the
    /// turn until someone thought to resume it. A turn a restored store held
    /// waiting is not among them once its wait is over: the start's recovery
    /// ended it `INTERRUPTED` for its person, whose task is then held
    /// `RESTORED` below.
    ///
    /// In the background, each through its session's worker. A failure is
    /// logged and the turn left waiting: `session.resume` can try again.
    ///
    /// And every task a host's death interrupted, whichever host's recovery
    /// interrupted it, below three interruptions in a row, continues in a
    /// new turn.
    fn resume_what_waited(self: &Arc<Self>) {
        let mut sessions = match self.runtime.resumable_sessions() {
            Ok(sessions) => sessions,
            Err(error) => {
                tracing::warn!(%error, "could not find waiting turns to resume");
                Vec::new()
            }
        };
        match self.runtime.continuable_sessions() {
            Ok(interrupted) => {
                if !interrupted.is_empty() {
                    tracing::info!(
                        count = interrupted.len(),
                        "continuing tasks a previous host's stop interrupted"
                    );
                }
                sessions.extend(interrupted);
            }
            Err(error) => tracing::warn!(%error, "could not find interrupted tasks to continue"),
        }
        for session_id in sessions {
            self.resume_in_background(session_id);
        }
        // And each agent program that goes on by itself when its plan returns
        // waits for that here.
        let runtime = Arc::clone(&self.runtime);
        tokio::spawn(async move {
            if let Err(error) = runtime.await_program_plans().await {
                tracing::warn!(%error, "programs waiting for their plans could not be found");
            }
        });
    }

    /// A person moved a program's task: the turn that waits for it, where one
    /// does and nothing of the session runs, may go on.
    fn programs_moved(self: &Arc<Self>, task: oath_core::ids::ProgramTaskId) {
        let session = self.db.reader().ok().and_then(|reader| {
            oath_store::repository::program_task::get(&reader, task)
                .ok()
                .flatten()
                .map(|task| task.session_id)
        });
        if let Some(session_id) = session
            && self.registry.running(session_id).is_none()
        {
            self.resume_in_background(session_id);
        }
    }

    /// Whether the time of the question `approval_id` passed before anybody answered it.
    fn has_lapsed(&self, approval_id: oath_core::ids::ApprovalRequestId) -> bool {
        (self.db.reader())
            .and_then(|reader| oath_store::repository::approval::get(&reader, approval_id))
            .is_ok_and(|asked| {
                asked.is_some_and(|asked| {
                    asked.status == oath_core::capability::ApprovalStatus::Expired
                })
            })
    }

    /// Resume the turn an answered approval was holding, once nothing else
    /// it raised is still unanswered.
    ///
    /// In the background and through the session's worker, so the resumed
    /// turn takes its place behind anything the session is already doing, as
    /// a prompt would. A refusal is not a failure here: the turn waits on
    /// another answer, or none is waiting, and either way there is nothing to
    /// do yet.
    fn resume_after_answer(self: &Arc<Self>, approval_id: oath_core::ids::ApprovalRequestId) {
        let session_id = (|| -> DaemonResult<Option<SessionId>> {
            let reader = self.db.reader()?;
            let Some(request) = oath_store::repository::approval::get(&reader, approval_id)? else {
                return Ok(None);
            };
            Ok(task_repo::get(&reader, request.task_id)?.map(|task| task.session_id))
        })();
        let Ok(Some(session_id)) = session_id else {
            return;
        };
        self.resume_in_background(session_id);
    }

    /// While serving, resume the turn a background process's end lets go on, as
    /// an answered approval's is resumed: the execution layer tells of each end
    /// once its `process.ended` has committed. A listener that fell behind
    /// resumes every session whose wait is over instead, which is what it
    /// missed: a wait written before the end it missed is among them, since the
    /// end committed before it was told, and one written after it is not left
    /// for this to find, its turn's own continuation resuming it once the wait
    /// is written (the runtime's recheck). Each resume goes through the
    /// session's worker.
    fn resume_when_processes_end(self: &Arc<Self>, shutdown: Shutdown) {
        let Some(mut endings) = self.runtime.process_endings() else {
            return;
        };
        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = shutdown.wait() => break,
                    heard = endings.recv() => match heard {
                        Ok(ending) => {
                            daemon.resume_after_process(ending.session_id, ending.process_id);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                            tracing::debug!(missed, "missed process endings; resuming every wait that is over");
                            match daemon.runtime.resumable_sessions() {
                                Ok(sessions) => {
                                    for session_id in sessions {
                                        daemon.resume_in_background(session_id);
                                    }
                                }
                                Err(error) => {
                                    tracing::warn!(%error, "could not find waiting turns to resume");
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                }
            }
        });
    }

    /// While serving, resume the turns waiting on a remote MCP server's
    /// sign-in once it is over: at once for an `integration.signed_in` this
    /// host commits, a client's sign-in, heard on its ledger's bus; and every
    /// [`SIGN_IN_POLL`] for one another process commits, a person's `oath
    /// extension login` at their terminal, or a decline. A listener that fell
    /// behind looks at once. Each resume goes through the session's worker, and
    /// one whose wait is not over is refused there.
    fn resume_when_signed_in(self: &Arc<Self>, shutdown: Shutdown) {
        let mut bus = self.writer.subscribe();
        // Held weakly, so a daemon that has stopped is let go of at once
        // rather than kept alive by its listener.
        let daemon = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut poll =
                tokio::time::interval_at(tokio::time::Instant::now() + SIGN_IN_POLL, SIGN_IN_POLL);
            poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                // What to look for: every sign-in that is over, or one
                // integration's; `None` for an event that is no sign-in.
                let look: Option<Option<ExtensionId>> = tokio::select! {
                    () = shutdown.wait() => break,
                    _ = poll.tick() => Some(None),
                    heard = bus.recv() => match heard {
                        Ok(event) => match &event.payload {
                            oath_core::event::DomainEvent::IntegrationSignedIn(signed) => {
                                Some(Some(signed.extension_id))
                            }
                            _ => None,
                        },
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => Some(None),
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                };
                let Some(integration) = look else {
                    continue;
                };
                let Some(daemon) = daemon.upgrade() else {
                    break;
                };
                if daemon.stopping() {
                    break;
                }
                match daemon.runtime.signed_in_sessions(integration) {
                    Ok(sessions) => {
                        for session_id in sessions {
                            daemon.resume_in_background(session_id);
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "could not find turns a sign-in lets go on");
                    }
                }
            }
        });
    }

    /// Resume `session_id`'s waiting turn if it waits on `process_id`, which
    /// has ended. Asked through the session's worker, behind anything the
    /// session is doing, so a turn still running when the process ended has
    /// written its wait by the time it is asked.
    fn resume_after_process(
        self: &Arc<Self>,
        session_id: SessionId,
        process_id: oath_core::ids::ProcessId,
    ) {
        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            if daemon.stopping() {
                return;
            }
            let worker = daemon.registry.worker_for(session_id);
            let runtime = Arc::clone(&daemon.runtime);
            let resumed = worker
                .run_turn(Cancellation::new(), |cancellation| async move {
                    if !runtime.waits_on_process(session_id, process_id)? {
                        return Ok(None);
                    }
                    runtime.resume(session_id, cancellation).await.map(Some)
                })
                .await;
            daemon.registry.release(session_id);
            match resumed {
                Ok(_) | Err(oath_runtime::RuntimeError::Refused(_)) => {}
                Err(error) => tracing::warn!(%error, "a waiting turn could not be resumed"),
            }
        });
    }

    /// Stop what is at work in `session_id`: everything there is, or `named` alone, where that is
    /// what a client says it means.
    async fn cancel(
        self: &Arc<Self>,
        session_id: SessionId,
        named: Option<oath_core::ids::TurnId>,
    ) -> Result<(), DaemonError> {
        // What the request means to end: the turns running or
        // waiting as it arrives, read before the signal, so a
        // turn a later prompt starts is never among them.
        let meant: Vec<oath_core::ids::TurnId> =
            session_repo::list_turns(&self.db.reader()?, session_id)?
                .into_iter()
                .filter(|turn| {
                    matches!(
                        turn.status,
                        oath_core::session::TurnStatus::Running
                            | oath_core::session::TurnStatus::Waiting
                    )
                })
                .map(|turn| turn.id)
                .collect();
        // One that has ended is left so, whatever has begun since.
        if named.is_some_and(|turn| !meant.contains(&turn)) {
            return Ok(());
        }
        // Cancelling an idle session is not an error: the client asked
        // for the session to stop working, and it is not working.
        if let Some(worker) = self.registry.running(session_id) {
            // What was asked after a turn that is named is no part of it.
            let stopped = if named.is_some() {
                usize::from(worker.cancel_running())
            } else {
                worker.cancel()
            };
            tracing::info!(%session_id, stopped, "cancelled at a client's request");
            if !meant.is_empty() {
                self.cancel_waiting_behind(session_id, meant);
            }
        } else if session_repo::get(&self.db.reader()?, session_id)?.is_some() {
            // A turn waiting on an approval runs on no worker, so a
            // signal would reach nothing. It is ended here, its
            // questions withdrawn, through the session's worker so it
            // cannot race a resumption.
            let worker = self.registry.worker_for(session_id);
            let runtime = Arc::clone(&self.runtime);
            let ended = worker
                .run_turn(Cancellation::new(), |_| async move {
                    runtime.cancel_waiting(session_id).await
                })
                .await;
            self.registry.release(session_id);
            if ended?.is_some() {
                tracing::info!(%session_id, "a waiting turn was cancelled");
            }
        }
        Ok(())
    }

    /// Have what was said beside words that were taken back be answered, once the turn that was
    /// stopped for those has ended.
    fn answer_the_rest_in_background(self: &Arc<Self>, session_id: SessionId) {
        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            if daemon.stopping() {
                return;
            }
            let worker = daemon.registry.worker_for(session_id);
            let runtime = Arc::clone(&daemon.runtime);
            let answered = worker
                .run_turn(Cancellation::new(), |cancellation| async move {
                    runtime.answer_the_rest(session_id, cancellation).await
                })
                .await;
            daemon.registry.release(session_id);
            if let Err(error) = answered {
                tracing::warn!(%error, %session_id, "what was said was not answered");
            }
        });
    }

    /// End the session's waiting turn behind whatever its worker is doing,
    /// if it is one of `meant`, the turns a client's cancel found running or
    /// waiting.
    ///
    /// A signal reaches only what checks it: a turn that began waiting after
    /// its loop last looked, its continuation still finishing what follows a
    /// turn (the curator's pass, its checkpoint), or one waiting while its
    /// worker does something else, is ended by no signal, and the cancel
    /// would be lost (found, the checkpoint at a turn's end having widened that
    /// window). It is ended here as a waiting turn on an idle worker is, behind
    /// the worker's lock so it cannot race a resumption; a turn begun since is
    /// never `meant`, so a prompt sent after the cancel is not ended by it.
    fn cancel_waiting_behind(
        self: &Arc<Self>,
        session_id: SessionId,
        meant: Vec<oath_core::ids::TurnId>,
    ) {
        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            // A host that is stopping changes nothing more: the waiting turn
            // outlives it, as any waiting turn does, and the person cancels
            // it again on the next host.
            if daemon.stopping() {
                return;
            }
            let worker = daemon.registry.worker_for(session_id);
            let runtime = Arc::clone(&daemon.runtime);
            let db = Arc::clone(&daemon.db);
            let ended = worker
                .run_turn(Cancellation::new(), |_| async move {
                    let still_waits = session_repo::list_turns(&db.reader()?, session_id)?
                        .iter()
                        .any(|turn| {
                            meant.contains(&turn.id)
                                && turn.status == oath_core::session::TurnStatus::Waiting
                        });
                    if still_waits {
                        runtime.cancel_waiting(session_id).await
                    } else {
                        Ok(None)
                    }
                })
                .await;
            daemon.registry.release(session_id);
            match ended {
                Ok(Some(_)) => tracing::info!(%session_id, "a waiting turn was cancelled"),
                Ok(None) | Err(oath_runtime::RuntimeError::Refused(_)) => {}
                Err(error) => {
                    tracing::warn!(%error, %session_id, "a waiting turn could not be cancelled");
                }
            }
        });
    }

    /// Resume `session_id`'s waiting turn through its worker, in the
    /// background. A refusal means it still waits, or nothing does.
    fn resume_in_background(self: &Arc<Self>, session_id: SessionId) {
        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            // A host that is stopping starts no turn: one resumed now would
            // run past the runtime's shutdown (found).
            if daemon.stopping() {
                return;
            }
            let worker = daemon.registry.worker_for(session_id);
            let runtime = Arc::clone(&daemon.runtime);
            let resumed = worker
                .run_turn(Cancellation::new(), |cancellation| async move {
                    runtime.resume(session_id, cancellation).await
                })
                .await;
            daemon.registry.release(session_id);
            match resumed {
                Ok(_) | Err(oath_runtime::RuntimeError::Refused(_)) => {}
                Err(error) => tracing::warn!(%error, "a waiting turn could not be resumed"),
            }
        });
    }

    /// Whether this session's history still holds the position a client handed
    /// back.
    ///
    /// Unsatisfiable cases are a cursor older than retained history and history
    /// purged. Both look the same from here: the event that position names is
    /// gone from this session.
    ///
    /// The check is against *this session's* events, not the ledger's. A cursor
    /// is handed back to be resolved against the session it was taken from, so a
    /// position drawn from somewhere else is not satisfiable here even though the
    /// ledger holds an event at that number. Accepting one would be worse than
    /// refusing it: the fan-out would start after a position this session has not
    /// reached, and every durable event it produces until the global counter
    /// passes that number would be dropped on a healthy client.
    fn can_replay_from(
        &self,
        session_id: SessionId,
        cursor: EventCursor,
        head: EventCursor,
    ) -> DaemonResult<bool> {
        let Some(seq) = cursor.to_global_seq() else {
            // The beginning is always satisfiable: nothing precedes it.
            return Ok(true);
        };
        // Compared as ledger positions, which is the server's own vocabulary.
        // The cursor is opaque on the wire and offers no ordering; crossing
        // back into a position is the explicit conversion this file is allowed
        // to make.
        if head.to_global_seq().is_none_or(|highest| seq > highest) {
            // Ahead of everything this session has ever committed.
            return Ok(false);
        }
        let previous = seq.get().checked_sub(1).filter(|value| *value > 0);
        // In the session's history: a fork's is its lineage, so a cursor at
        // one of its parent's events before the cut resolves.
        let found = self
            .events
            .read_history(session_id, previous.map(GlobalSeq::new), Some(1))?;
        Ok(found.first().is_some_and(|event| event.global_seq == seq))
    }

    /// Refuse `by`'s act on `session_id` while the session is doing
    /// anything, a turn above all; but where its latest root turn has
    /// ended, first wait, at most [`AFTER_TURN_WAIT`], for its worker to let
    /// it go after the turn, and of what it does that nobody waits for. `act`
    /// says what to do once it is idle, in the refusal's words.
    async fn refuse_while_busy(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        act: &str,
    ) -> DaemonResult<()> {
        let deadline = tokio::time::Instant::now() + AFTER_TURN_WAIT;
        while let Some(worker) = self.registry.running(session_id) {
            worker.let_go_of_idle();
            if tokio::time::Instant::now() >= deadline
                || !self.runtime.root_turn_ended(by, session_id)
            {
                return Err(DaemonError::Runtime(oath_runtime::RuntimeError::Refused(
                    format!(
                        "the session is busy, with a turn or its memory; {act} once it is idle"
                    ),
                )));
            }
            tokio::time::sleep(AFTER_TURN_LOOK).await;
        }
        Ok(())
    }

    /// The position of the user message a prompt recorded.
    ///
    /// `SessionPromptResult` carries it so a client can line its own submission
    /// up with the event stream. Found by looking forward from the position the
    /// ledger was at before the turn, which is exactly the window the prompt
    /// wrote into.
    fn message_cursor(
        &self,
        session_id: SessionId,
        before: Option<GlobalSeq>,
    ) -> DaemonResult<EventCursor> {
        let mut query = EventQuery::for_session(session_id).limit(CATCH_UP_BATCH);
        query.after_global_seq = before;
        let recorded = self
            .events
            .read(&query)?
            .into_iter()
            // A prompt that answered its session's question is recorded as
            // the answer.
            .find(|event| {
                matches!(
                    event.payload,
                    DomainEvent::UserMessageReceived(_) | DomainEvent::PersonQuestionAnswered(_)
                )
            });
        Ok(recorded.map_or_else(
            || before.map_or(EventCursor::BEGINNING, EventCursor::from_global_seq),
            |event| EventCursor::from_global_seq(event.global_seq),
        ))
    }

    /// Deliver durable events to one connection, and catch it up when it falls
    /// behind or attaches.
    async fn fan_out(
        self: Arc<Self>,
        connection: Arc<Connection>,
        mut bus: tokio::sync::broadcast::Receiver<Arc<EventEnvelope>>,
        mut transient: tokio::sync::broadcast::Receiver<Arc<oath_core::event::TransientEvent>>,
        mut attach: tokio::sync::mpsc::UnboundedReceiver<PostResponse>,
    ) {
        // Owned by this task alone, so an attach's catch-up and the live stream
        // cannot interleave into the wrong order.
        let mut attached: HashMap<SessionId, GlobalSeq> = HashMap::new();
        loop {
            // In this order when several are ready: an attach's catch-up
            // first, then streamed text, then the durable stream.
            tokio::select! {
                biased;
                action = attach.recv() => match action {
                    Some(PostResponse::Attach { session_id, from, resumed }) => {
                        let through =
                            attach_position(attached.get(&session_id).copied(), from, resumed);
                        attached.insert(session_id, through);
                        if !self.catch_up(&connection, &mut attached, session_id).await {
                            connection.disconnect.notify_one();
                            break;
                        }
                        // Said once the replay is sent, by the task that sent
                        // it, so nothing live comes before it.
                        connection.send_frame(&caught_up(session_id)).await;
                    }
                    Some(PostResponse::Detach { session_id }) => {
                        attached.remove(&session_id);
                    }
                    // The connection's task stops the host itself.
                    Some(PostResponse::Stop) => {}
                    None => break,
                },
                // A transient frame, to the session's attached clients only,
                // with no cursor. One a slow client missed is gone, which the
                // design allows: the call's completion is durable and says it
                // whole. Whatever is queued is sent before the next durable
                // frame, so the text a call streamed reaches a client before
                // the completion committed after it.
                delta = transient.recv() => match delta {
                    Ok(delta) => send_delta(&connection, &attached, &delta).await,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                        tracing::debug!(connection = connection.id, missed, "a client missed transient frames");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                },
                event = bus.recv() => match event {
                    Ok(envelope) => {
                        // Told to all, whichever session or none it was in, and nothing of it: what a client
                        // may be told of an extension is for `extension.list` to say.
                        if changes_what_extensions_offer(&envelope.payload) {
                            connection.send_frame(&extension_list_changed()).await;
                        }
                        // A session's deletion is recorded on the system
                        // stream, for no session, since the session's own
                        // events are gone; a client attached to it is told,
                        // and let go of it.
                        if let DomainEvent::SessionDeleted(deleted) = &envelope.payload {
                            if attached.remove(&deleted.session_id).is_some()
                                && let Some(mut frame) = frame_for(&self.db, self.events.as_ref(), self.runtime.state_dir(), &envelope)
                            {
                                frame.session_id = Some(deleted.session_id);
                                connection.send_frame(&frame).await;
                            }
                            continue;
                        }
                        let Some(session_id) = envelope.session_id else {
                            // Which non-session events a client receives is a
                            // subscription and authorization question leaves
                            // open, so none are sent rather than all.
                            continue;
                        };
                        let Some(through) = attached.get(&session_id).copied() else {
                            continue;
                        };
                        if envelope.global_seq <= through {
                            continue;
                        }
                        // Text a call streamed was broadcast before anything
                        // committed after it, so whatever of it is queued
                        // goes first: a client sees a call's text before its
                        // completion.
                        while let Ok(delta) = transient.try_recv() {
                            send_delta(&connection, &attached, &delta).await;
                        }
                        if let Some(frame) = frame_for(&self.db, self.events.as_ref(), self.runtime.state_dir(), &envelope) {
                            connection.send_frame(&frame).await;
                        }
                        attached.insert(session_id, envelope.global_seq);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                        // The client is slow. It missed nothing durable: the
                        // ledger has it all, and this reads the gap back.
                        tracing::debug!(connection = connection.id, missed, "catching a client up");
                        self.caught_up.fetch_add(1, Ordering::Relaxed);
                        let mut whole = true;
                        for session_id in attached.keys().copied().collect::<Vec<_>>() {
                            whole &= self.catch_up(&connection, &mut attached, session_id).await;
                        }
                        if !whole {
                            connection.disconnect.notify_one();
                            break;
                        }
                        // What extensions offer is of no session's history, and may have changed among them.
                        connection.send_frame(&extension_list_changed()).await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                },
            }
        }
    }

    /// Send everything the connection has not seen for one session.
    ///
    /// Returns whether the replay was completed. A partial replay must not be
    /// followed by live delivery: the client would receive events after the gap,
    /// advance its cursor past them, and the missing range would then be behind
    /// a cursor the server still considers satisfiable, so no later attach could
    /// ever recover it. `try_send_frame`'s own note names the same hazard from
    /// the other direction, that "a durable event dropped here would be a gap no
    /// replay could close". The caller ends the connection instead, which leaves
    /// the client holding the last cursor it was actually sent.
    #[must_use]
    async fn catch_up(
        &self,
        connection: &Arc<Connection>,
        attached: &mut HashMap<SessionId, GlobalSeq>,
        session_id: SessionId,
    ) -> bool {
        loop {
            let through = attached.get(&session_id).copied();
            // The session's history: a fork's is its lineage, its parent's
            // events up to the cut and then its own, each delivered as the
            // attached session's, and never the parent's later ones.
            let batch = match self.events.read_history(
                session_id,
                through.filter(|seq| seq.get() > 0),
                Some(CATCH_UP_BATCH),
            ) {
                Ok(batch) => batch,
                Err(error) => {
                    tracing::warn!(%error, "replaying the ledger for a client failed");
                    return false;
                }
            };
            let count = batch.len();
            for envelope in batch {
                if let Some(mut frame) = frame_for(
                    &self.db,
                    self.events.as_ref(),
                    self.runtime.state_dir(),
                    &envelope,
                ) {
                    // A frame names the session whose history it is
                    // delivered as, so an editor holding the parent open too
                    // routes it to the fork it asked for.
                    frame.session_id = Some(session_id);
                    connection.send_frame(&frame).await;
                }
                attached.insert(session_id, envelope.global_seq);
            }
            if count < CATCH_UP_BATCH as usize {
                return true;
            }
        }
    }
}

/// What a command changes about the connection once its response is queued.
#[derive(Debug, Clone, Copy)]
enum PostResponse {
    Attach {
        session_id: SessionId,
        from: EventCursor,
        /// Whether the client named a position to replay from.
        resumed: bool,
    },
    Detach {
        session_id: SessionId,
    },
    /// The host stops, once this answer is written (`daemon.stop`).
    Stop,
}

/// `path` with its directory's links resolved, as a session's folder is, so
/// the two compare; the socket itself may not exist yet.
fn resolved(path: &std::path::Path) -> std::path::PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => std::fs::canonicalize(parent)
            .map_or_else(|_| path.to_path_buf(), |parent| parent.join(name)),
        _ => path.to_path_buf(),
    }
}

/// Where a connection's delivery of a session stands once it attaches from
/// `from`: a connection already attached that names no position keeps its
/// own, so an attach made only to read the snapshot neither skips what was
/// committed and not yet sent nor sends again what was. One that names a
/// position, or attaches anew, starts there.
fn attach_position(held: Option<GlobalSeq>, from: EventCursor, resumed: bool) -> GlobalSeq {
    match held {
        Some(position) if !resumed => position,
        _ => from.to_global_seq().unwrap_or(GlobalSeq::new(0)),
    }
}

/// One client's outbound side.
#[derive(Debug)]
struct Connection {
    id: u64,
    outbound: tokio::sync::mpsc::Sender<Outbound>,
    attach: tokio::sync::mpsc::UnboundedSender<PostResponse>,
    /// How many of this connection's requests may be in flight at once.
    in_flight: Arc<tokio::sync::Semaphore>,
    /// How many of its looks at a kept program may wait for more at once.
    looks: tokio::sync::Semaphore,
    /// What the connection negotiated, once it has.
    ///
    /// Every connection negotiates protocol major, protocol minor, and both
    /// sides' capabilities. Holding the client's half is what makes the
    /// exchange an exchange rather than a discard; nothing consults it yet,
    /// presentation stays a client's business either way.
    negotiated: std::sync::Mutex<Option<Vec<ClientCapability>>>,
    /// The name the client gave itself at `connection.hello`, if it gave one:
    /// what an answer or a presentation through it records as the client. Says
    /// where an act came from and authorizes nothing.
    client_name: std::sync::Mutex<Option<String>>,
    /// Raised when the host must end this connection itself.
    ///
    /// The only user is a replay that could not be completed. Ending the
    /// connection is recovery, not a failure mode: the client still holds the
    /// cursor of the last event it was actually sent, so reconnecting and
    /// re-attaching replays the gap. Leaving it connected is what loses the
    /// events, because every later frame moves its cursor past them.
    disconnect: tokio::sync::Notify,
    /// The principal the host identified the peer as, from the socket's
    /// credentials. `None` for a transport with no peer identity, which sends
    /// no command that acts on authority.
    principal: Option<PrincipalId>,
    /// The sessions this connection has attached and not detached since:
    /// whose artifacts `artifact.get` answers it. Held here, where a request
    /// reads it, as well as in the fan-out's own positions, and changed by the
    /// attach or the detach itself before its answer is queued, so a read sent
    /// after either's answer sees it. It goes with the connection; a deleted
    /// session stays named here and names nothing, its records gone with it.
    attached: std::sync::Mutex<std::collections::HashSet<SessionId>>,
}

/// What a connection's writer is given.
#[derive(Debug)]
enum Outbound {
    /// A frame to write.
    Frame(serde_json::Value),
    /// A mark answered once every frame queued before it is written.
    Written(tokio::sync::oneshot::Sender<()>),
}

/// How long a connection's answer to `daemon.stop` is given to be written
/// before the stop goes on without it.
///
/// **Provisional**: a client that stopped reading must not hold the stop
/// up, and one reading takes a frame in far less.
const STOP_ANSWER_WRITE: std::time::Duration = std::time::Duration::from_secs(2);

impl Connection {
    async fn send_response(&self, response: &ResponseEnvelope) {
        if let Ok(value) = serde_json::to_value(response) {
            let _ = self.outbound.send(Outbound::Frame(value)).await;
        }
    }

    /// Wait, at most `within`, until every frame queued so far is written.
    async fn written(&self, within: std::time::Duration) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        if self.outbound.send(Outbound::Written(tx)).await.is_ok() {
            let _ = tokio::time::timeout(within, rx).await;
        }
    }

    /// Send a frame if the queue has room, and drop it if not.
    ///
    /// Only for frames that are not in the ledger: a durable event dropped here
    /// would be a gap no replay could close, whereas a transient notice is
    /// exactly what permits dropping for a slow client.
    fn try_send_frame(&self, frame: &EventFrame) {
        if let Ok(value) = serde_json::to_value(frame) {
            let _ = self.outbound.try_send(Outbound::Frame(value));
        }
    }

    async fn send_frame(&self, frame: &EventFrame) {
        if let Ok(value) = serde_json::to_value(frame) {
            // Awaited rather than dropped: this backs up the fan-out task, not
            // the runtime, and the bus is where the slow-client relief happens.
            let _ = self.outbound.send(Outbound::Frame(value)).await;
        }
    }

    fn after_response(&self, action: PostResponse) {
        let _ = self.attach.send(action);
    }

    /// Whether this connection has completed handshake.
    fn has_negotiated(&self) -> bool {
        self.negotiated
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    /// Record what the client said it can render, and what it called itself.
    fn negotiated(&self, capabilities: Vec<ClientCapability>, client_name: Option<String>) {
        *self
            .negotiated
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(capabilities);
        *self
            .client_name
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = client_name;
    }

    /// The name the client gave itself, if it gave one.
    fn client_name(&self) -> Option<String> {
        self.client_name
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Hold `session_id` as attached, as its attach is answered.
    fn attached_to(&self, session_id: SessionId) {
        self.attached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(session_id);
    }

    /// Stop holding `session_id` as attached.
    fn detached_from(&self, session_id: SessionId) {
        self.attached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&session_id);
    }

    /// The sessions attached now.
    fn attached_sessions(&self) -> Vec<SessionId> {
        self.attached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .copied()
            .collect()
    }

    /// Whether a session this connection has attached names `artifact_id`, as
    /// [`oath_store::artifact::named_in_session`] judges it.
    fn shown(&self, db: &Database, artifact_id: oath_core::ids::ArtifactId) -> DaemonResult<bool> {
        let reader = db.reader()?;
        for session_id in self.attached_sessions() {
            if oath_store::artifact::named_in_session(&reader, artifact_id, session_id)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

async fn write_loop(
    mut writer: FrameWriter<Box<dyn tokio::io::AsyncWrite + Send + Unpin>>,
    mut outbound: tokio::sync::mpsc::Receiver<Outbound>,
) {
    while let Some(next) = outbound.recv().await {
        let frame = match next {
            Outbound::Frame(frame) => frame,
            Outbound::Written(written) => {
                let _ = written.send(());
                continue;
            }
        };
        match writer.write(&frame).await {
            Ok(()) => {}
            // One frame that will not fit is not a reason to stop writing every
            // later one: that would leave a healthy client waiting on a socket
            // nothing will ever arrive on. Responses are size-checked before they
            // are queued, so reaching this means an event payload grew past what
            // the design allows, which is a defect to see in the log rather than
            // a connection to kill.
            Err(oath_protocol::transport::TransportError::FrameTooLarge) => {
                tracing::warn!("dropped a frame larger than the transport allows");
            }
            Err(_) => break,
        }
    }
}

/// `access`, as a client is told it.
fn signed_in(
    access: &oath_runtime::models::AgentsAccess,
) -> oath_protocol::command::ModelStatusResult {
    use oath_protocol::dto::{CredentialSort, CredentialStanding, CredentialSummary, SignedIn};
    use oath_runtime::models::{AccessKind, Standing};
    let any = |is: Standing| access.each.iter().any(|one| one.is == is);
    let state = if !access.any {
        SignedIn::NothingSet
    } else if any(Standing::Usable) {
        SignedIn::Yes
    } else if access.without {
        SignedIn::NotNeeded
    } else if any(Standing::Unread) {
        SignedIn::Unknown
    } else {
        SignedIn::No
    };
    let credentials = (access.each.iter())
        .map(|one| CredentialSummary {
            name: one.binding.clone(),
            sort: match one.kind {
                AccessKind::Key => CredentialSort::ApiKey,
                AccessKind::Plan => CredentialSort::Plan,
                AccessKind::Identity => CredentialSort::Identity,
            },
            standing: match one.is {
                Standing::Usable => CredentialStanding::Usable,
                Standing::Absent => CredentialStanding::Absent,
                Standing::Refused => CredentialStanding::Refused,
                Standing::Unread => CredentialStanding::Unread,
            },
            deployments: one.deployments.clone(),
        })
        .collect();
    oath_protocol::command::ModelStatusResult { state, credentials }
}

/// Send one streamed frame to `connection`, if it is attached to the
/// frame's session: transient, with no cursor.
async fn send_delta(
    connection: &Connection,
    attached: &HashMap<SessionId, GlobalSeq>,
    delta: &oath_core::event::TransientEvent,
) {
    if attached.contains_key(&delta.session_id())
        && let Some((event, data)) = oath_protocol::transient_body(delta)
    {
        connection
            .send_frame(&EventFrame {
                protocol: ProtocolVersion::CURRENT.major,
                cursor: None,
                event,
                session_id: Some(delta.session_id()),
                turn_id: delta.turn_id(),
                agent_id: Some(delta.agent_id()),
                recorded_at: None,
                data,
            })
            .await;
    }
}

/// What a worker that `event` begins was given to do, and where it works, joined to its frame: a child agent, or
/// an agent program.
fn join_what_was_given(
    db: &Database,
    state_dir: Option<&std::path::Path>,
    event: &DomainEvent,
    data: &mut serde_json::Value,
) -> DaemonResult<()> {
    let (task, workspace, profile) = match event {
        DomainEvent::AgentAdmitted(child) if child.parent_agent_id.is_some() => {
            let profile =
                oath_store::repository::agent::get_profile(&db.reader()?, child.profile_id)?;
            (
                child.task_id,
                child.workspace_id,
                profile.map(|profile| profile.name),
            )
        }
        DomainEvent::ProgramTaskCreated(created) => {
            let given = &created.program_task;
            (given.task_id, given.workspace_id, None)
        }
        _ => return Ok(()),
    };
    if let Some(assignment) = crate::snapshot::assignment(db, task)? {
        let folder = crate::snapshot::own_folder(db, state_dir, workspace)?;
        oath_protocol::join_assignment(data, &assignment, profile.as_deref(), folder.as_deref());
    }
    Ok(())
}

/// The wire frame for a durable event, if it has a public name. A question
/// says what the call it stalls sends: `approval.requested`'s frame joins
/// its operation's recorded arguments, read from `db` and `events`, as the
/// snapshot's pending approval does, and what each answer reaches.
fn frame_for(
    db: &Database,
    events: &dyn EventStore,
    state_dir: Option<&std::path::Path>,
    envelope: &EventEnvelope,
) -> Option<EventFrame> {
    let event = public_name(&envelope.payload)?;
    // An exposed event with no body projection is a defect, not a frame to send
    // with an empty object in it: `{}` would tell a client the event carried
    // nothing, which is a claim rather than an absence. The registry check in
    // `scripts/check_public_conformance.py` makes this unreachable, and
    // it says so out loud rather than degrading quietly if it ever is not.
    let Some(mut data) = oath_protocol::event_envelope_body(envelope) else {
        tracing::error!(%event, "an exposed event has no wire body; dropping the frame");
        return None;
    };
    if let DomainEvent::ApprovalRequested(asked) = &envelope.payload
        && let Some(operation) = asked.operation_id
    {
        // A question whose call cannot be read is still sent, saying less:
        // withholding it would leave a person nothing to answer.
        match crate::snapshot::requested_call(db, events, operation) {
            Ok(requested) => {
                oath_protocol::join_approval_arguments(
                    &envelope.payload,
                    &mut data,
                    requested.as_ref(),
                );
            }
            Err(error) => {
                tracing::warn!(%error, "a question's call could not be read for its frame");
            }
        }
    }
    // What each answer reaches, as the snapshot's question says it; one whose
    // standing scope cannot be read is sent without it, and a client offers no
    // answer it was not told the reach of but `deny`.
    if let DomainEvent::ApprovalRequested(asked) = &envelope.payload {
        match oath_execution::approval::standing_scope(db, &asked.resource_scope) {
            Ok(standing) => {
                oath_protocol::join_approval_reach(&envelope.payload, &mut data, &standing);
            }
            Err(error) => {
                tracing::warn!(%error, "a question's reach could not be read for its frame");
            }
        }
    }
    // How full its window was, for a client that shows it as each call ends.
    if let DomainEvent::InferenceInvocationCompleted(completed) = &envelope.payload {
        match oath_runtime::usage::window_of(db, completed.invocation_id) {
            Ok(Some(limit)) => oath_protocol::join_window(&envelope.payload, &mut data, limit),
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(%error, "a call's window could not be read for its frame");
            }
        }
        match oath_runtime::usage::served_by(db, completed.invocation_id) {
            Ok(Some((model, level))) => oath_protocol::join_served(&mut data, &model, level),
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(%error, "what served a call could not be read for its frame");
            }
        }
    }
    // An agent program's work is shown under its own name.
    if let Some(task) = envelope.task_id {
        match oath_runtime::inspect::program_of(db, task) {
            Ok(Some(whose)) => oath_protocol::join_program(
                &envelope.payload,
                &mut data,
                whose.program_task_id,
                &whose.program,
                &whose.objective,
            ),
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(%error, "whose work an event is could not be read for its frame");
            }
        }
    }
    if let DomainEvent::TaskStateUpdated(updated) = &envelope.payload
        && updated.changed.iter().any(|field| {
            use oath_core::task::TaskStateField as F;
            matches!(
                field,
                F::Completed | F::Current | F::Blocked | F::Unresolved
            )
        })
    {
        let state = (db.reader()).and_then(|reader| task_repo::get_state(&reader, updated.task_id));
        match state {
            Ok(state) => {
                if let Some(state) = state {
                    let progress = oath_protocol::dto::ProgressSummary::from_domain(&state);
                    oath_protocol::join_progress(&mut data, &progress);
                }
            }
            Err(error) => {
                tracing::warn!(%error, "what an agent says of its work could not be read for its frame");
            }
        }
    }
    if let Err(error) = join_what_was_given(db, state_dir, &envelope.payload, &mut data) {
        tracing::warn!(%error, "what a worker was given could not be read for its frame");
    }
    Some(EventFrame {
        protocol: ProtocolVersion::CURRENT.major,
        // A durable event, so it carries a cursor: that is how a client tells a
        // replayable frame from a live delta.
        cursor: Some(EventCursor::from_global_seq(envelope.global_seq)),
        event: event.to_owned(),
        session_id: envelope.session_id,
        turn_id: envelope.turn_id,
        agent_id: envelope.agent_id,

        recorded_at: Some(envelope.recorded_at),
        data,
    })
}

/// Whether `event` may change what `extension.list` answers of an extension that takes part.
const fn changes_what_extensions_offer(event: &DomainEvent) -> bool {
    matches!(
        event,
        DomainEvent::ExtensionEnabled(_)
            | DomainEvent::ExtensionDisabled(_)
            | DomainEvent::IntegrationCatalogUpdated(_)
    )
}

/// The notice that it may have: no session's, with no cursor, as the host's others are.
fn extension_list_changed() -> EventFrame {
    EventFrame {
        protocol: ProtocolVersion::CURRENT.major,
        cursor: None,
        event: oath_protocol::event_name::PublicEvent::ExtensionListChanged,
        session_id: None,
        turn_id: None,
        agent_id: None,
        recorded_at: None,
        data: serde_json::json!({}),
    }
}

/// The frame that tells a client the replay its attach to `session_id`
/// asked for has all been sent: transient, with no cursor and nothing in its
/// body, since it marks a point in this connection's delivery and nothing
/// the ledger holds.
fn caught_up(session_id: SessionId) -> EventFrame {
    EventFrame {
        protocol: ProtocolVersion::CURRENT.major,
        cursor: None,
        event: oath_protocol::event_name::PublicEvent::SessionCaughtUp,
        session_id: Some(session_id),
        turn_id: None,
        agent_id: None,
        recorded_at: None,
        data: serde_json::json!({}),
    }
}

/// The MCP prompt a person invokes, as the runtime takes it.
fn invoked_prompt(
    invoked: oath_protocol::command::IntegrationPromptRequest,
) -> oath_runtime::integration_prompts::PromptRequest {
    oath_runtime::integration_prompts::PromptRequest {
        integration: invoked.integration,
        prompt: invoked.prompt,
        arguments: invoked.arguments,
    }
}

fn result_of(response: &Response) -> serde_json::Value {
    serde_json::to_value(response).map_or(serde_json::Value::Null, |mut value| {
        value
            .get_mut("result")
            .map_or(serde_json::Value::Null, serde_json::Value::take)
    })
}

/// How often a serving daemon looks for a sign-in another process committed,
/// a person's `oath extension login` at their terminal or a decline there,
/// to resume the turns it lets go on.
///
/// **Provisional**: a person who has just signed in in their browser and
/// come back sees the call go on within a couple of seconds, and the look
/// is one read of the waiting turns, of which a host has few. A sign-in
/// through a client is heard at once, on the ledger's bus.
pub const SIGN_IN_POLL: std::time::Duration = std::time::Duration::from_secs(2);

/// Whether a method starts work the host would have to finish.
///
/// First step is "stop accepting new work". A read is not new work: answering
/// one while winding down is how a client learns what happened.
const fn starts_work(method: Method) -> bool {
    matches!(
        method,
        Method::SessionCreate
            | Method::SessionPrompt
            // What is said to a turn that waits has it go on.
            | Method::SessionSay
            | Method::SessionResume
            | Method::SessionFork
            // A restore writes the folder, archives a session and forks it; its
            // preview is refused with it, the method being the one judged.
            | Method::SessionUndo
            // An answer resumes the turn that waited on it.
            | Method::QuestionAnswer
            | Method::QuestionDecline
            // A sign-in runs a listener, and its end or a decline resumes
            // the turns that waited.
            | Method::IntegrationSignIn
            | Method::IntegrationSignInDecline
    )
}

/// A response envelope, or a refusal if the result will not fit a frame.
///
/// A frame larger than the transport's limit cannot be written, and silently
/// dropping it would leave the client waiting for an answer on a connection that
/// is otherwise healthy. Refusing is something a client can act on: ask for less.
fn bounded(id: &str, response: &Response) -> ResponseEnvelope {
    let envelope = ResponseEnvelope {
        protocol: ProtocolVersion::CURRENT.major,
        id: id.to_owned(),
        result: Some(result_of(response)),
        error: None,
    };
    let fits = serde_json::to_vec(&envelope)
        .is_ok_and(|bytes| bytes.len() + 1 < oath_protocol::transport::MAX_FRAME_BYTES);
    if fits {
        envelope
    } else {
        failure(
            id,
            ProtocolError::new(
                ProtocolErrorCode::InvalidRequest,
                "the result is too large to send; ask for a smaller part of it",
            ),
        )
    }
}

/// A slice of `artifact`'s bytes, as `artifact.get`'s `byte_range` answers
/// it: at most [`oath_protocol::command::ArtifactBytes::MAX_LENGTH`] bytes,
/// none past its end, so an offset at or past the end answers an empty slice;
/// base64. Bounded by the host, as a line range is: a caller-chosen length is
/// not a caller-chosen response size.
fn artifact_bytes(
    artifacts: &dyn ArtifactStore,
    artifact: &oath_core::artifact::Artifact,
    range: oath_protocol::command::ByteRange,
) -> DaemonResult<oath_protocol::command::ArtifactBytes> {
    use base64::Engine as _;
    let length = range
        .length
        .min(oath_protocol::command::ArtifactBytes::MAX_LENGTH)
        .min(artifact.size.saturating_sub(range.offset));
    let bytes = if length == 0 {
        Vec::new()
    } else {
        artifacts.range(artifact.id, range.offset, length)?
    };
    Ok(oath_protocol::command::ArtifactBytes {
        offset: range.offset,
        length: bytes.len() as u64,
        data: base64::engine::general_purpose::STANDARD.encode(&bytes),
    })
}

/// The first line or so of a text artifact, for a client that will not fetch it.
///
/// Falls back to naming the type and size, which is all there is to say about
/// something that is not text.
fn preview_of(artifacts: &dyn ArtifactStore, artifact: &oath_core::artifact::Artifact) -> String {
    let readable = artifact.mime_type.starts_with("text/")
        || artifact.mime_type == "application/json"
        || artifact.mime_type == "application/x-diff";
    if readable
        && let Ok(first) = artifacts.lines(artifact.id, 1, 1)
        && let Some(line) = first.first()
    {
        let mut preview: String = line.text.chars().take(PREVIEW_CHARS).collect();
        if line.text.chars().count() > PREVIEW_CHARS {
            preview.push('…');
        }
        return preview;
    }
    format!("{}, {} bytes", artifact.mime_type, artifact.size)
}

/// How much of an artifact a preview shows.
///
/// **Provisional.** The design asks for a bounded representation and fixes no
/// size; one terminal line is what a client can show in a list without
/// wrapping.
const PREVIEW_CHARS: usize = 120;

fn failure(id: &str, error: ProtocolError) -> ResponseEnvelope {
    let envelope = ResponseEnvelope {
        protocol: ProtocolVersion::CURRENT.major,
        id: id.to_owned(),
        result: None,
        error: Some(error),
    };
    // Size-checked like a result, and for a sharper reason: an error message can
    // quote what the client sent, so a client that sends a megabyte-long method
    // name could make its own answer too large to write. The frame would be
    // dropped, the connection would stay healthy, and a client with no request
    // timeout would wait for that id forever.
    let fits = serde_json::to_vec(&envelope)
        .is_ok_and(|bytes| bytes.len() + 1 < oath_protocol::transport::MAX_FRAME_BYTES);
    if fits {
        return envelope;
    }
    let code = envelope
        .error
        .map_or(ProtocolErrorCode::InvalidRequest, |error| error.code);
    ResponseEnvelope {
        protocol: ProtocolVersion::CURRENT.major,
        id: id.chars().take(REFLECTED_CHARS).collect(),
        result: None,
        error: Some(ProtocolError::new(
            code,
            "the request could not be answered in full; it was too large to describe",
        )),
    }
}

/// How much of a client's own words an error message repeats back.
///
/// **Provisional.** Enough to recognise what was asked, short enough that the
/// answer cannot be made unsendable by making the question long. No document
/// fixes a size; what is that a client gets an answer.
const REFLECTED_CHARS: usize = 200;

/// A client-supplied string, bounded for use in a message back to it.
fn reflected(text: &str) -> String {
    if text.chars().count() <= REFLECTED_CHARS {
        return text.to_owned();
    }
    text.chars().take(REFLECTED_CHARS).chain(['…']).collect()
}

/// Where a declared-but-unserved method arrives.
///
/// Makes `NOT_IMPLEMENTED` ordinary capability information rather than a
/// defect, and a client probing for a feature deserves to be told which
/// milestone owns it. Where one, it is named. Answer one of a person's acts
/// about authority: approving, explaining, trusting, untrusting, revoking.
///
/// Public so that a host serving no socket, the CLI running in-process, gives
/// the same answer the daemon does. `principal` is whoever the host
/// identified, never anything the request says; `None` refuses every act and
/// answers only questions.
///
/// # Errors
///
/// Returns [`DaemonError::Unauthorized`] for an act with no identified
/// principal, [`DaemonError::InvalidParams`] for a capability or path the host
/// cannot act on, [`DaemonError::MethodNotServed`] for any other request, and
/// the runtime's refusal otherwise.
pub fn answer_authority_request(
    authority: &HostAuthority,
    principal: Option<PrincipalId>,
    client: Option<String>,
    request: Request,
) -> DaemonResult<Response> {
    if request.acts_on_authority() && principal.is_none() {
        return Err(DaemonError::Unauthorized(
            "this connection has no peer identity, so it cannot act on authority".to_owned(),
        ));
    }
    match request {
        Request::ApprovalResolve(ApprovalResolveParams {
            approval_id,
            answer,
        }) => {
            let by = identified(principal)?;
            let outcome = authority.resolve_approval(by, approval_id, answer.into(), client)?;
            let (grant_id, policy_rule_id) = match outcome {
                oath_execution::ApprovalOutcome::Denied => (None, None),
                oath_execution::ApprovalOutcome::Granted { grant } => (Some(grant.id), None),
                oath_execution::ApprovalOutcome::RuleCreated { rule } => (None, Some(rule.id)),
            };
            Ok(Response::ApprovalResolve(ApprovalResolveResult {
                grant_id,
                policy_rule_id,
            }))
        }

        Request::ApprovalPresent(oath_protocol::command::ApprovalPresentParams { approval_id }) => {
            let by = identified(principal)?;
            authority.present_approval(by, approval_id, client)?;
            Ok(Response::ApprovalPresent)
        }

        Request::PolicyExplain(PolicyExplainParams {
            session_id,
            capability,
        }) => {
            let capability = capability.parse().map_err(|_| {
                DaemonError::InvalidParams(format!("`{capability}` is not a capability"))
            })?;
            let explanation = authority.explain_policy(session_id, &capability)?;
            Ok(Response::PolicyExplain(explain(&explanation)))
        }

        Request::WorkspaceTrust(WorkspaceTrustParams { path }) => {
            let by = identified(principal)?;
            let record = authority.trust_workspace(by, &absolute(&path)?)?;
            Ok(Response::WorkspaceTrust(WorkspaceTrustResult {
                trust_id: record.id,
            }))
        }

        Request::WorkspaceUntrust(WorkspaceTrustParams { path }) => {
            let by = identified(principal)?;
            let withdrawn = authority.untrust_workspace(by, &absolute(&path)?)?;
            Ok(Response::WorkspaceUntrust(WorkspaceUntrustResult {
                withdrawn: withdrawn.map(|record| record.id),
            }))
        }

        Request::GrantRevoke(GrantRevokeParams { grant_id, reason }) => {
            let by = identified(principal)?;
            authority.revoke_grant(by, grant_id, &reason)?;
            Ok(Response::GrantRevoke)
        }

        // A person seeing their own: reads, but only of an identified
        // connection, whose principal is whose they are.
        Request::GrantList(oath_protocol::command::GrantListParams { session_id }) => {
            let by = identified(principal)?;
            Ok(Response::GrantList(crate::standing::grants(
                authority, by, session_id,
            )?))
        }

        Request::PolicyRules(oath_protocol::command::PolicyRulesParams { all }) => {
            let by = identified(principal)?;
            Ok(Response::PolicyRules(crate::standing::rules(
                authority, by, all,
            )?))
        }

        Request::PolicyRuleRevoke(oath_protocol::command::PolicyRuleRevokeParams {
            rule_id,
            reason,
        }) => {
            let by = identified(principal)?;
            Ok(Response::PolicyRuleRevoke(crate::standing::withdraw(
                authority,
                by,
                rule_id,
                reason.as_deref(),
            )?))
        }

        Request::SessionPinRoute(SessionPinRouteParams { session_id, target }) => {
            let by = identified(principal)?;
            if let oath_protocol::dto::RouteTarget::Model { name } = &target
                && !oath_core::inference::valid_catalog_name(name)
            {
                return Err(DaemonError::InvalidParams(
                    "a model is named as the host's configuration names it".to_owned(),
                ));
            }
            let (kind, target) = target.to_domain();
            let (pin, changed) = authority.pin_route(by, session_id, kind, &target)?;
            Ok(Response::SessionPinRoute(SessionPinRouteResult {
                pin: shown_pin(&pin)?,
                changed,
            }))
        }

        Request::OperationResolve(oath_protocol::command::OperationResolveParams {
            operation_id,
            resolution,
        }) => {
            let by = identified(principal)?;
            let status = authority.resolve_operation(by, operation_id, resolution.into())?;
            Ok(Response::OperationResolve(
                oath_protocol::command::OperationResolveResult {
                    operation_id,
                    status: status.into(),
                },
            ))
        }

        Request::SessionUnpinRoute(SessionUnpinRouteParams { session_id }) => {
            let by = identified(principal)?;
            let unpinned = authority.unpin_route(by, session_id)?;
            Ok(Response::SessionUnpinRoute(SessionUnpinRouteResult {
                unpinned: unpinned.as_ref().map(shown_pin).transpose()?,
            }))
        }

        // The level a session's turns prefer, the person's to set.
        Request::SessionSetReasoning(oath_protocol::command::SessionSetReasoningParams {
            session_id,
            level,
        }) => {
            let by = identified(principal)?;
            let (own, changed) = authority.set_reasoning(by, session_id, level.map(Into::into))?;
            Ok(Response::SessionSetReasoning(
                oath_protocol::command::SessionSetReasoningResult {
                    reasoning: oath_protocol::dto::ReasoningSummary::in_effect(
                        own.as_ref(),
                        authority.default_reasoning(),
                    ),
                    changed,
                },
            ))
        }

        // How fast a session's calls are served, the person's to set.
        Request::SessionSetSpeed(oath_protocol::command::SessionSetSpeedParams {
            session_id,
            speed,
        }) => {
            let by = identified(principal)?;
            let (own, changed) = authority.set_speed(by, session_id, speed.map(Into::into))?;
            Ok(Response::SessionSetSpeed(
                oath_protocol::command::SessionSetSpeedResult {
                    speed: own.map(|own| own.speed.into()),
                    changed,
                },
            ))
        }

        // What a session is called, its person's word before its agent's.
        Request::SessionSetTitle(oath_protocol::command::SessionSetTitleParams {
            session_id,
            title,
        }) => {
            let by = identified(principal)?;
            if title
                .as_deref()
                .is_some_and(|title| oath_core::session::title_of(title).is_none())
            {
                return Err(DaemonError::InvalidParams(
                    "a title needs something in it that can be read".to_owned(),
                ));
            }
            let (called, changed) = authority.set_title(by, session_id, title.as_deref())?;
            Ok(Response::SessionSetTitle(
                oath_protocol::command::SessionSetTitleResult {
                    title: called.called().map(str::to_owned),
                    changed,
                },
            ))
        }

        // The person's acceptance of an instruction file an agent of this
        // host may have changed, read again and refused unless its content
        // is the digest accepted, the digest of what they were shown.
        Request::InstructionsAccept(oath_protocol::command::InstructionsAcceptParams {
            root,
            path,
            digest,
        }) => {
            let by = identified(principal)?;
            let accepted = authority.accept_instructions(by, &absolute(&root)?, &path, &digest)?;
            Ok(Response::InstructionsAccept(
                oath_protocol::command::InstructionsAcceptResult {
                    accepted: vec![oath_protocol::command::AcceptedInstruction {
                        path: accepted.path,
                        digest: accepted.digest.to_string(),
                        recorded: accepted.recorded,
                        invisible: accepted
                            .invisible
                            .into_iter()
                            .map(oath_core::text::code_point)
                            .collect(),
                    }],
                },
            ))
        }

        other => Err(DaemonError::MethodNotServed {
            method: other.method().as_str().to_owned(),
            arrival: arrival(other.method()),
        }),
    }
}

/// Answer one of a person's acts on memory: remembering, forgetting, pinning,
/// correcting, answering a scope question.
///
/// Public so that the CLI running in-process gives the answer the daemon
/// does. `principal` is whoever the host identified; `None` refuses every act.
///
/// # Errors
///
/// Returns [`DaemonError::Unauthorized`] with no identified principal,
/// [`DaemonError::InvalidParams`] for a request the host cannot act on, and
/// the runtime's refusal otherwise.
pub fn answer_memory_request(
    memory: &oath_runtime::memory::MemoryHost,
    principal: Option<PrincipalId>,
    request: Request,
) -> DaemonResult<Response> {
    use oath_runtime::memory::{ForgetTarget, Origin};
    let by = identified(principal)?;
    match request {
        Request::MemoryRemember(MemoryRememberParams {
            content,
            kind,
            scope,
            session_id,
            path,
        }) => {
            let origin = match (session_id, path) {
                (Some(session_id), _) => memory.person_in_session(by, session_id)?,
                (None, Some(path)) => Origin::person(by, memory.project_of(&absolute(&path)?)?),
                (None, None) => Origin::person(by, None),
            };
            let proposed = memory.remember(&origin, &content, kind.into(), scope.into())?;
            Ok(Response::MemoryRemember(act_result(proposed)))
        }
        Request::MemoryForget(MemoryForgetParams {
            memory_id,
            proposal_id,
        }) => {
            let target = match (memory_id, proposal_id) {
                (Some(id), None) => ForgetTarget::Memory(id),
                (None, Some(id)) => ForgetTarget::Proposal(id),
                _ => {
                    return Err(DaemonError::InvalidParams(
                        "name a memory or a proposal, not both and not neither".to_owned(),
                    ));
                }
            };
            memory.forget(&Origin::person(by, None), target)?;
            Ok(Response::MemoryForget)
        }
        Request::MemoryPin(MemoryPinParams { memory_id }) => {
            memory.pin(&Origin::person(by, None), memory_id)?;
            Ok(Response::MemoryPin)
        }
        Request::MemoryCorrect(MemoryCorrectParams { memory_id, content }) => {
            let proposed = memory.correct(&Origin::person(by, None), memory_id, &content)?;
            Ok(Response::MemoryCorrect(act_result(proposed)))
        }
        Request::MemoryAnswerScope(MemoryAnswerScopeParams {
            question_id,
            answer,
        }) => {
            let curated = memory.answer_scope(by, question_id, answer.into())?;
            Ok(Response::MemoryAnswerScope(curated_result(None, curated)))
        }
        other => Err(DaemonError::MethodNotServed {
            method: other.method().as_str().to_owned(),
            arrival: arrival(other.method()),
        }),
    }
}

/// What a candidate came to, in the protocol's words.
fn act_result(proposed: oath_runtime::memory::Proposed) -> MemoryActResult {
    use oath_runtime::memory::Proposed;
    match proposed {
        Proposed::Refused { reason } => MemoryActResult {
            outcome: oath_protocol::dto::MemoryOutcome::Refused,
            memory_id: None,
            proposal_id: None,
            question_id: None,
            reason: Some(reason),
        },
        Proposed::Recorded {
            proposal_id,
            curated,
        } => curated_result(Some(proposal_id), curated),
    }
}

fn curated_result(
    proposal_id: Option<oath_core::ids::MemoryProposalId>,
    curated: oath_runtime::memory::Curated,
) -> MemoryActResult {
    use oath_protocol::dto::MemoryOutcome;
    use oath_runtime::memory::Curated;
    let (outcome, memory_id, question_id, reason) = match curated {
        Curated::Promoted(id) => (MemoryOutcome::Remembered, Some(id), None, None),
        Curated::Merged(id) => (MemoryOutcome::Merged, Some(id), None, None),
        Curated::Superseded { memory_id, .. } => {
            (MemoryOutcome::Superseded, Some(memory_id), None, None)
        }
        Curated::Shadow | Curated::ForModel | Curated::Unchanged => {
            (MemoryOutcome::Shadow, None, None, None)
        }
        Curated::Rejected { reason } => (MemoryOutcome::Rejected, None, None, Some(reason)),
        Curated::AwaitingScope(question) => {
            (MemoryOutcome::AwaitingScope, None, Some(question), None)
        }
    };
    MemoryActResult {
        outcome,
        memory_id,
        proposal_id,
        question_id,
        reason,
    }
}

/// A consolidation, in the protocol's words.
fn consolidated(done: Option<oath_runtime::memory::Consolidation>) -> MemoryConsolidateResult {
    match done {
        Some(done) => MemoryConsolidateResult {
            consolidated: true,
            episode_id: done.episode_id,
            proposals_decided: done.proposals_decided,
            duplicates_merged: done.duplicates_merged,
            memories_expired: done.memories_expired,
        },
        None => MemoryConsolidateResult {
            consolidated: false,
            episode_id: None,
            proposals_decided: 0,
            duplicates_merged: 0,
            memories_expired: 0,
        },
    }
}

/// Answer a request about the host's extensions: listing them, which is a read,
/// and a person's enable or disable of one.
///
/// Public so that the CLI running in-process gives the answer the daemon
/// does. `principal` is whoever the host identified; `None` refuses an enable
/// or a disable.
///
/// # Errors
///
/// Returns [`DaemonError`] for an act with no identified principal, a
/// digest that does not parse, or the runtime's refusal.
pub fn answer_extension_request(
    host: &oath_runtime::extensions::ExtensionHost,
    principal: Option<PrincipalId>,
    request: Request,
) -> DaemonResult<Response> {
    use oath_protocol::command::{
        AcceptedToolEntry, ExtensionEnableParams, ExtensionEnablementResult, ExtensionListResult,
        IntegrationToolsAcceptParams, IntegrationToolsAcceptResult,
    };
    let entry_of = |extension_id| -> DaemonResult<oath_protocol::command::ExtensionEntry> {
        host.listing()?
            .into_iter()
            .find(|listed| listed.extension.id == extension_id)
            .and_then(extension_entry)
            .ok_or_else(|| {
                DaemonError::InvalidParams(format!("extension {extension_id} is not known"))
            })
    };
    match request {
        Request::ExtensionList(_) => Ok(Response::ExtensionList(ExtensionListResult {
            extensions: host
                .listing()?
                .into_iter()
                .filter_map(extension_entry)
                .collect(),
        })),
        Request::ExtensionEnable(ExtensionEnableParams {
            extension_id,
            digest,
            visibility,
            reach,
        }) => {
            let by = identified(principal)?;
            let expected = digest
                .map(|d| {
                    d.parse()
                        .map_err(|_| DaemonError::InvalidParams(format!("`{d}` is not a digest")))
                })
                .transpose()?;
            let done = match reach {
                Some(reach) => {
                    host.enable_editor_server(extension_id, by, expected.as_ref(), reach.into())?
                }
                None => host.enable(
                    extension_id,
                    by,
                    expected.as_ref(),
                    visibility.map(Into::into),
                )?,
            };
            Ok(Response::ExtensionEnable(Box::new(
                ExtensionEnablementResult {
                    extension: entry_of(done.extension.id)?,
                    lock_failure: done.lock_failure,
                },
            )))
        }
        Request::ExtensionDisable(params) => {
            let by = identified(principal)?;
            let done = host.disable(params.extension_id, by)?;
            Ok(Response::ExtensionDisable(Box::new(
                ExtensionEnablementResult {
                    extension: entry_of(done.extension.id)?,
                    lock_failure: done.lock_failure,
                },
            )))
        }
        // A person accepting an integration's held-back tools at the digest
        // they were shown.
        Request::IntegrationToolsAccept(IntegrationToolsAcceptParams {
            integration_id,
            tool,
            digest,
        }) => {
            let by = identified(principal)?;
            let digest = digest
                .parse()
                .map_err(|_| DaemonError::InvalidParams(format!("`{digest}` is not a digest")))?;
            let done = host.accept_tools(integration_id, tool.as_deref(), &digest, by)?;
            Ok(Response::IntegrationToolsAccept(
                IntegrationToolsAcceptResult {
                    integration: done.integration,
                    accepted: done
                        .tools
                        .into_iter()
                        .map(|(tool, recorded)| AcceptedToolEntry {
                            tool: tool.tool,
                            digest: tool.digest.to_string(),
                            recorded,
                        })
                        .collect(),
                },
            ))
        }
        other => Err(DaemonError::MethodNotServed {
            method: other.method().as_str().to_owned(),
            arrival: arrival(other.method()),
        }),
    }
}

/// An extension as the protocol shows it: its domain record projected.
/// `None` for a runtime plugin, which has no wire value and which the domain
/// refuses to store: the conversion invents none.
fn extension_entry(
    listed: oath_runtime::extensions::Listed,
) -> Option<oath_protocol::command::ExtensionEntry> {
    use oath_protocol::dto::{
        ExtensionKind, ExtensionOrigin, ExtensionState, IntegrationLink, ToolEffect,
    };
    let record = listed.extension;
    let identity = record.identity;
    // The tools held back, whose set a person accepts at once.
    let held: Vec<&oath_core::extension::IntegrationTool> = listed
        .tools
        .iter()
        .filter(|tool| tool.available && tool.held_back())
        .collect();
    let held_back_digest = (!held.is_empty())
        .then(|| oath_runtime::extensions::held_back_digest(held.iter().copied()).to_string());
    Some(oath_protocol::command::ExtensionEntry {
        extension_id: record.id,
        class: ExtensionKind::try_from(identity.class).ok()?,
        publisher: identity.publisher,
        name: identity.name,
        version: identity.version,
        digest: identity.digest.to_string(),
        source: ExtensionOrigin::from(record.source),
        status: ExtensionState::from(record.status),
        shown_as: listed.shown_as,
        workspace_id: record.workspace_id,
        enabled_digest: record.enabled_digest.map(|d| d.to_string()),
        installed_version: record.installed_identity.map(|i| i.version),
        found: listed.found,
        takes_part: listed.takes_part,
        transport: listed.transport.map(IntegrationLink::from),
        launch: listed.launch.map(
            |(directory, command)| oath_protocol::command::ExtensionLaunch { directory, command },
        ),
        tools: listed
            .tools
            .into_iter()
            .map(|tool| {
                // Held back, with what it was and what it is, for a person to
                // read before accepting it.
                let held_back = (tool.available && tool.held_back()).then(|| {
                    let schema = serde_json::to_string(&tool.input_schema).unwrap_or_default();
                    oath_protocol::command::HeldBackDefinition {
                        invisible: oath_core::text::invisible_in(&format!(
                            "{}{schema}",
                            tool.description
                        ))
                        .into_iter()
                        .map(oath_core::text::code_point)
                        .collect(),
                        input_schema: tool.input_schema.clone(),
                        accepted: tool.accepted.clone().map(|accepted| {
                            oath_protocol::command::AcceptedDefinition {
                                description: accepted.description,
                                input_schema: accepted.input_schema,
                            }
                        }),
                    }
                });
                oath_protocol::command::IntegrationToolEntry {
                    local_name: tool.local_name,
                    remote_name: tool.remote_name,
                    description: tool.description,
                    classification: ToolEffect::from(tool.classification),
                    available: tool.available,
                    definition_digest: tool.definition_digest.map(|d| d.to_string()),
                    held_back,
                }
            })
            .collect(),
        held_back_digest,
        session_id: record.session_id,
        url: listed.url,
        sign_in: listed
            .sign_in
            .map(|state| oath_protocol::command::IntegrationSignInEntry {
                signed_in: state.signed_in,
                current: state.current,
                issuer: state.issuer,
                scopes: state.scopes,
                access_expires_at: state.access_expires_at.and_then(|at| {
                    oath_core::time::Timestamp::from_unix_nanos(i128::from(at) * 1_000_000_000)
                        .ok()
                        .map(|t| t.to_rfc3339())
                }),
            }),
        prompts: listed
            .prompts
            .into_iter()
            .map(|prompt| oath_protocol::command::IntegrationPromptEntry {
                name: prompt.name,
                title: prompt.title,
                description: prompt.description,
                arguments: prompt
                    .arguments
                    .into_iter()
                    .map(
                        |argument| oath_protocol::command::IntegrationPromptArgumentEntry {
                            name: argument.name,
                            description: argument.description,
                            required: argument.required,
                        },
                    )
                    .collect(),
            })
            .collect(),
        resources: u32::try_from(listed.resources).unwrap_or(u32::MAX),
        declared: listed.declared.map(declared_entry),
        invisible: listed
            .invisible
            .into_iter()
            .map(oath_core::text::code_point)
            .collect(),
        program_agent: listed
            .program_agent
            .map(|agent| program_agent_entry(&agent, listed.program_lacks)),
        remote_agent: listed
            .remote_agent
            .map(|agent| oath_protocol::command::RemoteAgentEntry {
                card_url: agent.config.card_url,
                card: agent
                    .card
                    .map(|card| oath_protocol::command::RemoteAgentCardEntry {
                        name: card.name,
                        version: card.version,
                        description: card.description,
                        endpoint: card.endpoint,
                        protocol_version: card.protocol_version,
                        streaming: card.streaming,
                        digest: card.digest.to_string(),
                        fetched_at: card.fetched_at.to_rfc3339(),
                    }),
            }),
    })
}

/// Where what a person told a program is, as the wire says it.
fn reached_by(reached: oath_runtime::session::Reached) -> oath_protocol::dto::ProgramReached {
    use oath_protocol::dto::ProgramReached;
    use oath_runtime::session::Reached;
    match reached {
        Reached::Now => ProgramReached::Now,
        Reached::TakenUp => ProgramReached::TakenUp,
        Reached::Later => ProgramReached::Later,
        Reached::Ended => ProgramReached::Ended,
    }
}

/// An agent program as a person is shown it before enabling it: what it is,
/// what it may do, where it may connect, and whether its own sign-in is in its
/// sandbox with it.
fn program_agent_entry(
    agent: &oath_core::program_agent::ProgramAgent,
    lacks: Vec<String>,
) -> oath_protocol::command::ProgramAgentEntry {
    use oath_runtime::program_agents;
    let config = &agent.config;
    oath_protocol::command::ProgramAgentEntry {
        program: program_agents::called(config),
        model: config.model.clone(),
        commands: config.commands,
        commands_apart: program_agents::commands_apart(config),
        holds_sign_in: program_agents::holds_sign_in(config),
        converses: config.program.converses(),
        goes_on: program_agents::keeps_conversations(config),
        own_rules: config.own_rules,
        own_files: config.own_files.clone(),
        project_files: config.project_files.clone(),
        lacks,
        reaches: program_agents::reaches(config),
        max_running: config.max_running,
        wall_time_minutes: config.wall_time_minutes,
        pay_past_plan: config.pay_past_plan,
        past_plan_tokens: config.past_plan_tokens,
        plan_share: config.plan_share,
        task_tokens: config.task_tokens,
        task_cost: config.task_cost.map(|cost| cost.to_string()),
        keep_days: config.keep_days,
    }
}

/// What an extension declares its launched process may reach and hold,
/// resolved, as the protocol shows it: by `extension.list` and
/// `extension.enable`, and by `oath extension install` at the person's
/// terminal.
#[must_use]
pub fn declared_entry(
    reach: oath_runtime::extensions::DeclaredReach,
) -> oath_protocol::command::ExtensionDeclaredEntry {
    use oath_protocol::command::{DeclaredSecretEntry, SecretDelivery};
    use oath_runtime::extensions::DeclaredDelivery;
    let text = |destinations: &[oath_core::egress::NetworkDestination]| {
        destinations.iter().map(ToString::to_string).collect()
    };
    oath_protocol::command::ExtensionDeclaredEntry {
        network: text(&reach.network),
        local_network: text(&reach.local_network),
        env: reach
            .env
            .into_iter()
            .map(|reference| {
                let (delivery, destinations, why) = match reference.delivery {
                    DeclaredDelivery::StandIn(destinations) => {
                        (SecretDelivery::StandIn, text(&destinations), None)
                    }
                    DeclaredDelivery::Value => (SecretDelivery::Value, Vec::new(), None),
                    DeclaredDelivery::Unavailable(why) => (
                        SecretDelivery::Unavailable,
                        Vec::new(),
                        Some(why.to_owned()),
                    ),
                };
                DeclaredSecretEntry {
                    variable: reference.variable,
                    binding: reference.binding,
                    delivery,
                    destinations,
                    why,
                }
            })
            .collect(),
        destinations: text(&reach.destinations),
    }
}

/// Read a remote agent's card again and record it, as `principal`: the
/// person's act, so they see the card before enabling it. Answered by the
/// daemon and by an in-process command alike.
///
/// # Errors
///
/// Returns [`DaemonError`] for a connection with no identified principal,
/// an extension that is not a remote agent, or a card that could not be read
/// or used, saying why.
pub async fn answer_extension_fetch(
    host: &oath_runtime::extensions::ExtensionHost,
    principal: Option<PrincipalId>,
    params: oath_protocol::command::ExtensionFetchCardParams,
) -> DaemonResult<Response> {
    identified(principal)?;
    let fetched = host.fetch_card(params.extension_id).await?;
    let extension = host
        .listing()?
        .into_iter()
        .find(|listed| listed.extension.id == params.extension_id)
        .and_then(extension_entry)
        .ok_or_else(|| {
            DaemonError::InvalidParams(format!("extension {} is not known", params.extension_id))
        })?;
    let card = fetched.card;
    Ok(Response::ExtensionFetchCard(Box::new(
        oath_protocol::command::ExtensionFetchCardResult {
            extension,
            changed: fetched.recorded.changed,
            disabled: fetched.recorded.disabled,
            skills: card
                .skills
                .into_iter()
                .map(|skill| oath_protocol::command::RemoteAgentSkillEntry {
                    id: skill.id,
                    name: skill.name,
                    description: skill.description,
                })
                .collect(),
            skill_count: u32::try_from(card.skill_count).unwrap_or(u32::MAX),
            security: card.security,
        },
    )))
}

/// A pin as a client is shown it. The host records a provider pin only by
/// a provider kind's name, so one that names none is a corrupt row.
fn shown_pin(
    pin: &oath_core::session::RoutePin,
) -> DaemonResult<oath_protocol::dto::RoutePinSummary> {
    oath_protocol::dto::RoutePinSummary::from_domain(pin).ok_or_else(|| {
        DaemonError::Store(oath_store::StoreError::CorruptRow {
            table: "sessions",
            column: "route_pin",
            message: "a provider pin names no provider kind".to_owned(),
        })
    })
}

/// What a person's kernel restart did, as `kernel.restart` answers it, the one
/// projection both hosts give: the daemon over its socket, and a command-line
/// host at its terminal.
#[must_use]
pub fn restart_result(
    restarted: &oath_runtime::KernelRestarted,
) -> oath_protocol::command::KernelRestartResult {
    let saved = restarted.saved;
    oath_protocol::command::KernelRestartResult {
        kernel_id: restarted.kernel_id,
        saved: saved.is_some(),
        kept: saved.map_or(0, |saved| saved.kept),
        skipped: saved.map_or(0, |saved| saved.skipped),
        stopped: restarted.stopped,
        discarded: restarted.discarded.is_some(),
        discarded_snapshot_id: restarted.discarded,
        interrupted_operation_id: restarted.interrupted,
    }
}

fn identified(principal: Option<PrincipalId>) -> DaemonResult<PrincipalId> {
    principal.ok_or_else(|| {
        DaemonError::Unauthorized(
            "this connection has no peer identity, so it cannot act on authority".to_owned(),
        )
    })
}

/// A path a client sent, which must be absolute: the host's working
/// directory is not the client's.
fn absolute(path: &str) -> DaemonResult<std::path::PathBuf> {
    let path = std::path::PathBuf::from(path);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(DaemonError::InvalidParams(
            "a workspace path must be absolute".to_owned(),
        ))
    }
}

/// Explanation, in the protocol's words.
fn explain(explanation: &oath_runtime::host_commands::PolicyExplanation) -> PolicyExplainResult {
    use oath_execution::{PolicyVerdict, Standing};
    let verdict = match explanation.evaluation.verdict {
        PolicyVerdict::Allow { .. } => PolicyVerdictSummary::Allow,
        PolicyVerdict::Deny { .. } => PolicyVerdictSummary::Deny,
        PolicyVerdict::RequireApproval { .. } => PolicyVerdictSummary::RequireApproval,
        PolicyVerdict::NoApplicableRule => PolicyVerdictSummary::NoApplicableRule,
    };
    let considered = explanation
        .evaluation
        .considered
        .iter()
        .map(|c| {
            let (standing, by_rule_id) = match c.standing {
                Standing::Decisive => (RuleStanding::Decisive, None),
                Standing::Concurring => (RuleStanding::Concurring, None),
                Standing::Overridden { by } => (RuleStanding::Overridden, Some(by)),
                Standing::Discounted => (RuleStanding::Discounted, None),
                Standing::Satisfied { by } => (RuleStanding::Satisfied, Some(by)),
            };
            ConsideredRule {
                rule_id: c.rule_id,
                source: c.source.into(),
                effect: c.effect.into(),
                trusted: c.trusted,
                standing,
                by_rule_id,
                file: explanation
                    .rules
                    .iter()
                    .find(|r| r.id == c.rule_id)
                    .and_then(|r| r.provenance.clone()),
            }
        })
        .collect();
    PolicyExplainResult {
        verdict,
        decisive_rule_id: explanation.evaluation.verdict.decisive(),
        considered,
    }
}

/// When a declared method this build does not serve arrives. None has a
/// milestone named yet: served the last that did, `agent.inspect` and
/// `agent.cancel`.
const fn arrival(_method: Method) -> &'static str {
    "a later milestone"
}

#[cfg(test)]
mod tests {
    use super::*;

    // An attach to read a snapshot, from a connection that already follows the
    // session, leaves its delivery where it was, so nothing committed and
    // unsent is skipped and nothing sent is sent again; a replay asked for, or
    // a first attach, starts where it says.
    #[test]
    fn an_attach_without_a_position_keeps_the_one_a_connection_holds() {
        let at = |seq: u64| EventCursor::from_global_seq(GlobalSeq::new(seq));
        assert_eq!(
            attach_position(Some(GlobalSeq::new(7)), at(12), false),
            GlobalSeq::new(7)
        );
        assert_eq!(
            attach_position(Some(GlobalSeq::new(7)), at(3), true),
            GlobalSeq::new(3)
        );
        assert_eq!(attach_position(None, at(12), false), GlobalSeq::new(12));
    }
}

/// When and where a serving daemon mines.
#[derive(Debug, Clone)]
pub struct MiningSchedule {
    /// How often it asks whether a pass is due.
    pub every: std::time::Duration,
    /// The data directory whose sessions it mines.
    pub data_dir: std::path::PathBuf,
    /// The person's configuration it reads.
    pub settings: oath_runtime::eval::mining::MiningSettings,
}
