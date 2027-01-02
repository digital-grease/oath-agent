//! The process supervisor.
//!
//! Long-running processes belong to the execution runtime's process supervisor,
//! not to whatever object started them. This build's processes are one-shot,
//! but the ownership rule is the same, and it is why the supervisor rather than
//! the capability records what ran.
//!
//! # One launch, in order
//!
//! 1. **Derive the spec** from authority and digest it.
//! 2. **Prepare** it with the backend. A refusal is `sandbox.denied`, on the
//!    task's stream, naming the operation, and nothing runs.
//! 3. **Register** the process and its sandbox with `process.started`, before
//!    the launch, so there is never a process running that the store has not
//!    heard of. This is the operation journal's rule applied one level down:
//!    record the intent, then act. The operation the process is the effect of
//!    is then marked dispatched, through the caller's [`DispatchMark`], the
//!    last commit before the spawn.
//! 4. **Launch and wait**, draining both pipes, under the timeout. A timeout
//!    ends the backend's process, which ends the whole sandbox, and each pipe
//!    is then read to its end for at most [`STOPPED_DRAIN`] more, into the
//!    buffers the capture kept across the stop: what it printed before it was
//!    stopped is kept, bounded and scrubbed as any output is.
//! 5. **Record the end** with `process.ended`, which also ends the sandbox.
//!
//! A launch that fails after registration is `FAILED`, not `sandbox.denied`:
//! the process was registered, so it has a terminal status like any other.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oath_core::artifact::ArtifactKind;
use oath_core::event::{DomainEvent, NewEvent, ProcessStarted, SandboxDenied, StreamRef};
use oath_core::ids::{ProcessId, SandboxId};
use oath_core::process::{
    CommandLine, Process, ProcessLifecycleClass, ProcessStatus, SupervisorBackend,
};
use oath_core::sandbox::{Sandbox, SandboxStatus};
use oath_core::time::Clock;
use oath_store::artifact::ArtifactStore;
use oath_store::repository::process::ProcessEnd;
use oath_store::{EventWriter, StateMutation};

use crate::background::{
    Adoption, HeldError, HeldProcesses, MAX_RUNNING, Report, Starter, StreamRead, record_end,
};
use crate::capability::dispatch::DispatchMark;
use crate::capability::{CapabilityContext, ResultPayload, classify};
use crate::error::{CapabilityError, CapabilityResult};
use crate::sandbox::{
    ExtensionMount, HostBindings, ProcessSignal, SandboxBackend, SandboxRefusal, SandboxedChild,
    SystemLayout, WorkspaceAccess, derive_spec,
};

/// The most of each stream held in memory.
///
/// **Provisional.** Large results become artifacts and fixes no number, and the
/// artifact is the whole point, but the artifact is built from bytes that were
/// in memory first, so without a cap the only bound on a child's output is the
/// timeout. `head -c 1000000000 /dev/zero` took resident memory from 5 MiB to
/// 962 MiB to show the model two kilobytes. 4 MiB keeps a long build log whole
/// and makes an unbounded producer survivable.
pub const MAX_CAPTURED_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// How long a one-shot process's pipes are read on once the supervisor has
/// ended its sandbox for a timeout or a cancellation.
///
/// **Provisional**: what the pipes still hold. Once the sandbox is ended
/// nothing in it writes, and a pipe's buffer is read in microseconds; two
/// seconds is far more than that on a loaded host, and short enough that a pipe
/// something outside the sandbox held open, which would never end, costs the
/// call no more than that.
pub const STOPPED_DRAIN: Duration = Duration::from_secs(2);

/// One process to run.
pub struct Launch<'a> {
    /// Whose authority it runs under, and for which operation.
    pub context: &'a CapabilityContext,
    /// How much of the workspace it may see.
    pub access: WorkspaceAccess,
    /// The workspace root on the host.
    pub workspace_root: &'a Path,
    /// The directory to run in, inside the sandbox.
    pub cwd: String,
    /// What to run.
    pub command: CommandLine,
    /// How long to allow.
    pub timeout: Duration,
    /// Becomes `true` when the work this process serves is cancelled; the
    /// supervisor then ends the whole tree.
    pub cancel: Option<tokio::sync::watch::Receiver<bool>>,
    /// The managed Python runtime to mount read-only, for a kernel. `None` for
    /// every other process.
    pub python_runtime: Option<PathBuf>,
    /// Extension directories to mount read-only: a local MCP server's
    /// install directory. Empty for every other process.
    pub extensions: Vec<ExtensionMount>,
    /// What marks the operation this process is the effect of dispatched,
    /// once its sandbox is built and it is registered, immediately before it
    /// is spawned. `None` for a process that is no operation's effect: a
    /// kernel, or a local MCP server, whose launch serves the calls that later
    /// reach it.
    pub dispatch: Option<&'a mut dyn DispatchMark>,
    /// What is protected in its workspace when it is mounted writable: the
    /// fixed two, the paths the root's policy files classify, and whose
    /// grants leave a classified path writable.
    pub protection: crate::protected::Protection,
    /// What the process holds of its own: the identity its grants were
    /// minted for, its destinations and its secrets' values. [`Elevated::none`]
    /// for every process that asked for nothing, and always for a kernel's,
    /// which never asks; a local server's or a skill's runner's holds what its
    /// declaration was granted for that launch, launched by
    /// [`ProcessSupervisor::start_extension`].
    pub elevated: Elevated,
}

/// What a process holds of its own at its launch.
///
/// Its values are put in its launcher's environment and nowhere else: the
/// spec names each reference's variable, binding and form, never a value,
/// and what the process prints is scrubbed of each before it is kept
/// ([`crate::scrub`]). `Debug` names no value.
#[derive(Default)]
pub struct Elevated {
    /// The identity its grants were minted for, which it is registered as;
    /// `None` for a process that asked for nothing, given one at
    /// registration.
    pub process_id: Option<ProcessId>,
    /// Where its `network.connect` reaches, through the egress gateway.
    pub destinations: Vec<oath_core::egress::NetworkDestination>,
    /// Where on its person's own network its `network.lan` reaches, through the
    /// same gateway: each name, and the addresses it was asked for at.
    pub local_network: Vec<oath_core::egress::NetworkDestination>,
    /// Its references, each with what its variable holds: a value, or a
    /// stand-in.
    pub secrets: Vec<(
        oath_core::sandbox::SecretReference,
        oath_core::secret::Secret,
    )>,
    /// Its stand-ins, each with the credential it stands for, which its
    /// egress gateway alone is given.
    pub stand_ins: Vec<crate::egress::stand_in::StandIn>,
    /// The secret paths it was granted the read of, which its sandbox
    /// leaves unmasked.
    pub secret_paths: Vec<String>,
    /// The loopback and the `/tmp` it shares with the other commands of its
    /// delegated worker; `None` for a process whose own they are. Not a grant:
    /// nothing is on either but what that worker's commands put there.
    pub shared: Option<crate::sandbox::shared::Shared>,
    /// This host's tools, for an agent program given a task; `None` for every
    /// other process. Not a grant either: each call is authorized as it comes.
    pub tools: Option<crate::program_agent::tools_link::ToolsBinding>,
    /// Which pages it is for, where it is a browser the host runs; `None` for every
    /// other process. Its gateway starts with it, whatever it may reach yet, and is
    /// told more as it runs.
    pub browser: Option<oath_core::sandbox::BrowserPages>,
    /// What a browser's pages may load besides ([`crate::egress::Loads`]).
    pub loads: crate::egress::Loads,
    /// The folder a browser and its host pass files by.
    pub files: Option<PathBuf>,
    /// What its person gave a server their editor passed; `None` for every other process. Its sandbox
    /// has the person's toolchain too, which is where such a server's program is found.
    pub given: Option<crate::given::Given>,
}

impl Elevated {
    /// Nothing: a process that asked for nothing of its own.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Whether anything outside its sandbox is reached through a gateway.
    #[must_use]
    pub fn has_network(&self) -> bool {
        self.browser.is_some()
            || !(self.destinations.is_empty() && self.local_network.is_empty())
            || (self.given.as_ref()).is_some_and(|given| !given.network.is_shut())
    }

    /// Whether it holds nothing of its own.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.process_id.is_none()
            && !self.has_network()
            && self.secrets.is_empty()
            && self.stand_ins.is_empty()
            && self.secret_paths.is_empty()
            && self.given.is_none()
    }

    /// The scrubber for what a process holding these prints: each value and
    /// each stand-in, and each credential a stand-in stands for, which the
    /// process never holds and its gateway scrubs from every response
    /// besides.
    #[must_use]
    pub fn scrubber(&self) -> crate::scrub::Scrubber {
        // A server of an editor's holds nothing else.
        if let Some(given) = &self.given {
            return given.scrubber();
        }
        crate::scrub::Scrubber::for_values(
            self.secrets
                .iter()
                .map(|(_, value)| value.expose_to_send().as_bytes())
                .chain(self.stand_ins.iter().map(|s| s.credential().as_bytes())),
        )
    }
}

impl std::fmt::Debug for Elevated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Elevated")
            .field("process_id", &self.process_id)
            .field("destinations", &self.destinations)
            .field("local_network", &self.local_network)
            .field(
                "secrets",
                &self.secrets.iter().map(|(r, _)| r).collect::<Vec<_>>(),
            )
            .field("stand_ins", &self.stand_ins)
            .field("given", &self.given)
            .finish()
    }
}

impl std::fmt::Debug for Launch<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Launch")
            .field("context", &self.context)
            .field("access", &self.access)
            .field("workspace_root", &self.workspace_root)
            .field("cwd", &self.cwd)
            .field("command", &self.command)
            .field("timeout", &self.timeout)
            .field("cancel", &self.cancel)
            .field("python_runtime", &self.python_runtime)
            .field("extensions", &self.extensions)
            .field("dispatch", &self.dispatch.is_some())
            .field("protection", &self.protection)
            .field("elevated", &self.elevated)
            .finish()
    }
}

/// One runtime plugin's run to launch: an argument vector, never a shell, in a
/// sandbox of its own with no network, no workspace and a private home, its
/// package mounted read-only, and for a Python plugin the managed runtime and
/// its environment beside it.
#[derive(Debug, Clone)]
pub struct PluginLaunch {
    /// The run it launches for, and whether that run is new.
    pub run: PluginRun,
    /// What to run.
    pub command: CommandLine,
    /// The directory to run in, inside the sandbox: its package's mount.
    pub cwd: String,
    /// Its package, read-only.
    pub package: ExtensionMount,
    /// A Python plugin's environment, read-only.
    pub environment: Option<ExtensionMount>,
    /// The managed Python runtime, for a Python plugin.
    pub python_runtime: Option<PathBuf>,
}

/// Where a plugin's sandbox shows its package, read-only.
pub const PLUGIN_PACKAGE_TARGET: &str = "/opt/oath/plugin";

/// Where a Python plugin's sandbox shows its environment, read-only.
pub const PLUGIN_ENVIRONMENT_TARGET: &str = "/opt/oath/plugin-env";

/// The run a plugin's process is launched for.
#[derive(Debug, Clone)]
pub enum PluginRun {
    /// A new run, `STARTING`: recorded with `extension.plugin.started`, and
    /// its grant issued, in the commit that registers its process, so a
    /// recorded run always holds the grant it was started with.
    New {
        /// The run.
        instance: oath_core::plugin::PluginInstance,
        /// The grant it holds, minted under its enabling's rule.
        grant: Box<oath_core::capability::CapabilityGrant>,
    },
    /// A live run whose process ended, launched again after a delay: the
    /// commit that registers its new process names it as the run's.
    Relaunch(oath_core::plugin::PluginInstance),
}

impl PluginRun {
    /// The run.
    #[must_use]
    pub fn instance(&self) -> &oath_core::plugin::PluginInstance {
        match self {
            Self::New { instance, .. } | Self::Relaunch(instance) => instance,
        }
    }
}

/// Why the supervisor ended a process, when it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// It ran past its timeout.
    Timeout,
    /// The work it served was cancelled.
    Cancelled,
}

/// How a supervised process went.
#[derive(Debug)]
pub struct Supervised {
    /// The registered process.
    pub process_id: ProcessId,
    /// Its sandbox.
    pub sandbox_id: SandboxId,
    /// Its terminal status.
    pub status: ProcessStatus,
    /// Its exit code, when it exited on its own.
    pub exit_code: Option<i32>,
    /// Captured stdout.
    pub stdout: ResultPayload,
    /// Captured stderr.
    pub stderr: ResultPayload,
    /// The bytes of each stream actually produced, kept or not.
    pub produced: (u64, u64),
    /// The kept bytes of each stream, for a summary.
    pub kept: (Vec<u8>, Vec<u8>),
    /// How long it ran.
    pub duration_ms: u64,
    /// Why the supervisor ended it, if it did.
    pub stopped: Option<Stopped>,
    /// The protected paths it created that the host set aside when it
    /// ended, which its result tells the agent.
    pub protected_paths: Vec<oath_core::event::ProtectedPathFound>,
    /// The cgroup limit its sandbox reached, as its end records it, which its
    /// result tells the agent.
    pub limit_reached: Option<oath_core::process::LimitReached>,
    /// Why its covers ended it, where they did, which its result tells the
    /// agent.
    pub uncovered: Option<String>,
    /// Each toolchain folder the person declared that its sandbox did not
    /// bind, and why, which its result tells the agent, since a program
    /// from it is then not found, or found without its files.
    pub toolchain_left_out: Vec<(String, String)>,
    /// The folders of its workspace read-only to it since the person's
    /// configuration lies in them, `.` for the whole of it: told where it
    /// failed, since its own error says only that a file could not be written.
    pub read_only: Vec<String>,
}

/// The stream a process's events go on: its operation's, else its task's.
pub(crate) fn stream_of(context: &CapabilityContext) -> StreamRef {
    match context.operation {
        Some(operation) => StreamRef::operation(operation.operation_id),
        None => StreamRef::task(context.task_id),
    }
}

/// Attach a context's identities to an event about its process.
pub(crate) fn attributed(
    builder: oath_core::event::NewEventBuilder,
    context: &CapabilityContext,
) -> NewEvent {
    let builder = builder
        .principal(context.principal_id)
        .session(context.session_id)
        .task(context.task_id)
        .agent(context.agent_id)
        .workspace(context.workspace_id);
    match context.operation {
        Some(operation) => builder.caused_by(operation.requested_by),
        None => builder,
    }
    .build()
}

/// A process registered with its sandbox prepared, before it runs.
struct Registered {
    prepared: crate::sandbox::PreparedSandbox,
    process_id: ProcessId,
    sandbox_id: SandboxId,
    protected: Option<Arc<crate::protected::ProtectedWatch>>,
    egress: Option<crate::egress::EgressGateway>,
    /// Each declared toolchain folder its sandbox does not bind, and why.
    toolchain_left_out: Vec<(String, String)>,
    /// The folders the person's configuration lies in.
    read_only: Vec<String>,
}

/// A process the supervisor started and keeps
/// ([`ProcessSupervisor::start`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    /// The registered process.
    pub process_id: ProcessId,
    /// Each toolchain folder the person declared that its sandbox did not
    /// bind, and why, which its result tells the agent.
    pub toolchain_left_out: Vec<(String, String)>,
}

impl Supervised {
    /// Whether the supervisor ended it for running too long.
    #[must_use]
    pub fn timed_out(&self) -> bool {
        self.stopped == Some(Stopped::Timeout)
    }
}

/// The process supervisor.
#[derive(Debug)]
pub struct ProcessSupervisor {
    backend: Arc<dyn SandboxBackend>,
    writer: Arc<EventWriter>,
    clock: Arc<dyn Clock>,
    artifacts: Arc<dyn ArtifactStore>,
    layout: SystemLayout,
    held: Arc<HeldProcesses>,
    /// The directories no workspace binding may be or hold.
    reserved: crate::held::Held<crate::reserved::ReservedDirectories>,
    /// Where protected paths a process created are moved.
    quarantine: crate::protected::Quarantine,
    /// The writable workspaces' protected paths of the processes still
    /// running, walked again at each of their session's root turns' ends.
    watches: std::sync::Mutex<
        std::collections::HashMap<ProcessId, Arc<crate::protected::ProtectedWatch>>,
    >,
    /// The host's side of each process's egress gateway: `None` for a host
    /// that runs none, whose every process granted network is refused its
    /// sandbox.
    egress: Option<Arc<crate::egress::EgressHost>>,
    /// Where each process's masks' files are written: the system's
    /// temporary directory when `None`.
    masks: Option<PathBuf>,
    /// What the host's start found of Landlock's restriction on named
    /// sockets, and the step it applies it: `None` for a supervisor told
    /// nothing, whose specs name no `landlock?`, as a spec recorded before
    /// specs could name one does not.
    landlock: Option<crate::sandbox::landlock::Landlock>,
    /// The person's toolchain, judged as it was taken up, bound into each
    /// sandbox that runs a command or a kernel: `None` for a supervisor told of
    /// none, whose sandboxes bind no toolchain.
    toolchain: crate::held::Held<Option<Arc<crate::sandbox::toolchain::Toolchain>>>,
}

impl ProcessSupervisor {
    /// A supervisor launching through `backend`, recording through `writer`.
    #[must_use]
    pub fn new(
        backend: Arc<dyn SandboxBackend>,
        writer: Arc<EventWriter>,
        clock: Arc<dyn Clock>,
        artifacts: Arc<dyn ArtifactStore>,
    ) -> Self {
        Self {
            backend,
            writer,
            clock,
            artifacts,
            layout: SystemLayout::discover(),
            held: Arc::new(HeldProcesses::default()),
            reserved: crate::held::Held::default(),
            quarantine: crate::protected::Quarantine::none(),
            watches: std::sync::Mutex::default(),
            egress: None,
            masks: None,
            landlock: None,
            toolchain: crate::held::Held::default(),
        }
    }

    /// The same supervisor, binding `toolchain`, the person's toolchain as
    /// the host's start judged it, into each sandbox that runs a command or
    /// a kernel.
    #[must_use]
    pub fn with_toolchain(mut self, toolchain: Arc<crate::sandbox::toolchain::Toolchain>) -> Self {
        self.toolchain = crate::held::Held::new(Some(toolchain));
        self
    }

    /// Bind `toolchain` into each sandbox made from now on, and hold every one of
    /// them to `reserved`: what a person's settings taken up while the host runs
    /// come to.
    pub fn take(
        &self,
        toolchain: Option<Arc<crate::sandbox::toolchain::Toolchain>>,
        reserved: crate::reserved::ReservedDirectories,
    ) {
        self.toolchain.take(toolchain);
        self.reserved.take(reserved);
    }

    /// What one launch binds of the person's toolchain, its folders walked
    /// by the secret paths `protection`'s root names, on a blocking thread,
    /// and what it leaves out: `None` where the person declared nothing it
    /// could bind or refuse. A toolchain whose every folder was refused at
    /// the start binds nothing and still says what it left out.
    async fn place_toolchain(
        &self,
        protection: &crate::protected::Protection,
        given: Option<(Vec<PathBuf>, Vec<String>, Option<PathBuf>)>,
    ) -> Option<crate::sandbox::toolchain::Placed> {
        let toolchain = self.toolchain.now().unwrap_or_default();
        if toolchain.is_empty() && toolchain.refused().is_empty() && given.is_none() {
            return None;
        }
        let secrets = protection.classification().secrets().rules();
        let reserved = self.reserved.now();
        tokio::task::spawn_blocking(move || match given {
            Some((shown, path, home)) => {
                toolchain.place_for_a_server(&secrets, &reserved, &shown, &path, home.as_deref())
            }
            None => toolchain.place(&secrets, &reserved),
        })
        .await
        .ok()
    }

    /// The same supervisor, each sandbox's spec saying what `landlock`, the
    /// host's start's probe and its step, makes of Landlock's restriction
    /// on named sockets, and each sandbox restricted where it says
    /// `APPLIED`.
    #[must_use]
    pub fn with_landlock(mut self, landlock: crate::sandbox::landlock::Landlock) -> Self {
        self.landlock = Some(landlock);
        self
    }

    /// What the host makes of Landlock's restriction, where it was told.
    #[must_use]
    pub const fn landlock(&self) -> Option<&crate::sandbox::landlock::Landlock> {
        self.landlock.as_ref()
    }

    /// The step that applies Landlock's restriction, where it is applied.
    fn landlock_step(&self) -> Option<crate::sandbox::landlock::Step> {
        self.landlock
            .as_ref()
            .and_then(crate::sandbox::landlock::Landlock::step)
            .cloned()
    }

    /// `spec` with what the host makes of Landlock's restriction, where it
    /// was told ([`crate::sandbox::with_landlock`]).
    fn restricted(&self, spec: oath_core::sandbox::SandboxSpec) -> oath_core::sandbox::SandboxSpec {
        match &self.landlock {
            Some(landlock) => crate::sandbox::with_landlock(spec, landlock),
            None => spec,
        }
    }

    /// The same supervisor, writing each process's masks' files into a
    /// directory of its own within `dir` rather than the system's
    /// temporary directory.
    #[must_use]
    pub fn with_masks_in(mut self, dir: impl Into<PathBuf>) -> Self {
        self.masks = Some(dir.into());
        self
    }

    /// The same supervisor, running an egress gateway through `egress` for
    /// each process granted `network.connect`.
    #[must_use]
    pub fn with_egress(mut self, egress: Arc<crate::egress::EgressHost>) -> Self {
        self.egress = Some(egress);
        self
    }

    /// Its person's own network, as a process asks to reach it; none where this
    /// host runs no gateway.
    #[must_use]
    pub fn own_network(&self) -> Option<&crate::egress::own_network::OwnNetwork> {
        self.egress
            .as_deref()
            .map(crate::egress::EgressHost::own_network)
    }

    /// The same supervisor, refusing a workspace binding that is or holds one
    /// of `reserved`. The home is refused whatever is given.
    #[must_use]
    pub fn with_reserved(mut self, reserved: crate::reserved::ReservedDirectories) -> Self {
        self.reserved = crate::held::Held::new(reserved);
        self
    }

    /// The same supervisor, moving the protected paths a process creates
    /// into `quarantine`.
    #[must_use]
    pub fn with_quarantine(mut self, quarantine: crate::protected::Quarantine) -> Self {
        self.quarantine = quarantine;
        self
    }

    /// Walk again the writable workspace of each of `session`'s processes
    /// still running, quarantining what each created, and record what was
    /// found: a root turn of the session has ended, the first point at which
    /// its person may act on the folder (**Provisional**). What a held
    /// process's walk set aside is told in its report; the rest, at the
    /// session's next root turn.
    pub async fn check_protected_paths(
        &self,
        session: oath_core::ids::SessionId,
    ) -> Vec<(ProcessId, Vec<oath_core::event::ProtectedPathFound>)> {
        let watches: Vec<Arc<crate::protected::ProtectedWatch>> = {
            let mut watches = self
                .watches
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // A held or channelled process's last walk, at its end, is its
            // own task's, which leaves its watch here finished; one that
            // could not look everywhere is walked again here, as a last
            // walk.
            watches.retain(|_, w| !w.finished());
            watches
                .values()
                .filter(|w| w.context().session_id == session)
                .cloned()
                .collect()
        };
        let mut out = Vec::new();
        for watch in watches {
            let walking = Arc::clone(&watch);
            let walked = tokio::task::spawn_blocking(move || walking.check(false))
                .await
                .unwrap_or_default();
            crate::background::record_attempt(
                &self.writer,
                self.clock.as_ref(),
                watch.context(),
                watch.process_id(),
                &walked,
            );
            if walked.found.is_empty() {
                continue;
            }
            self.held.note_protected(watch.process_id(), &walked.found);
            out.push((watch.process_id(), walked.found));
        }
        out
    }

    /// Stop watching `process_id`'s workspace once its last walk looked
    /// everywhere; one that could not is kept, for the walk at its
    /// session's next root turn's end to make again.
    fn release(&self, process_id: ProcessId) {
        self.watches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|id, watch| *id != process_id || !watch.finished());
    }

    /// Stop watching `process_id`'s workspace: it never ran.
    fn unwatch(&self, process_id: ProcessId) {
        self.watches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&process_id);
    }

    /// The backend it launches through.
    #[must_use]
    pub fn backend(&self) -> &Arc<dyn SandboxBackend> {
        &self.backend
    }

    /// What runs an agent program outside any task, signed in or not, to ask it
    /// about itself or its plan: under this host's own sandbox, restriction and
    /// gateway, what it is started from below `runtime`. `None` for a host with
    /// no gateway, where no such program could reach its vendor.
    #[must_use]
    pub fn outside<'a>(
        &'a self,
        runtime: Option<&'a Path>,
    ) -> Option<crate::program_agent::sign_in::Outside<'a>> {
        Some(crate::program_agent::sign_in::Outside {
            backend: &self.backend,
            landlock: self.landlock.as_ref()?,
            egress: self.egress.as_deref()?,
            clock: &self.clock,
            runtime,
            browser: None,
        })
    }

    /// A new process's identity, from the host's identities: one a process
    /// is authorized under before it is registered, its own grants naming
    /// it.
    #[must_use]
    pub fn next_process_id(&self) -> ProcessId {
        self.writer.ids().next()
    }

    /// Run one process to completion inside a sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::SandboxDenied`] when the backend refused to
    /// launch, [`CapabilityError::Storage`] when the registration could not be
    /// recorded (and nothing ran), and [`CapabilityError::ProcessFailed`] when
    /// the registered process could not be launched or waited for. A timeout
    /// is not an error here: it is a `CANCELLED` process, which the caller
    /// reports.
    pub async fn run(&self, mut launch: Launch<'_>) -> CapabilityResult<Supervised> {
        let context = launch.context;
        // Boxed: a launch's future is held inside a turn's, polled deep in
        // a debug build's two-megabyte stack, and
        // registering grew with the walk's masks.
        let Registered {
            prepared,
            process_id,
            sandbox_id,
            protected,
            egress,
            toolchain_left_out,
            read_only,
        } = Box::pin(self.register(
            context,
            launch.access,
            launch.workspace_root,
            &launch.command,
            launch.python_runtime.as_deref(),
            &launch.extensions,
            &launch.protection,
            &launch.elevated,
            true,
        ))
        .await?;
        if let Err(error) = self.dispatch(&mut launch, process_id) {
            self.unwatch(process_id);
            return Err(error);
        }

        let began = Instant::now();
        let mut child = match self.spawn(
            &prepared,
            sandbox_id,
            &launch.cwd,
            &launch.command,
            false,
            &launch.elevated,
            Some((context, process_id)),
        ) {
            Ok(child) => child,
            Err(error) => {
                tracing::warn!(%error, "a registered process could not be launched");
                self.unwatch(process_id);
                self.ended(context, process_id, empty_end(ProcessStatus::Failed));
                return Err(CapabilityError::ProcessFailed {
                    detail: format!("{} could not be launched", launch.command.program),
                });
            }
        };
        let supervised = self
            .supervise(
                launch,
                context,
                (process_id, sandbox_id),
                began,
                &mut child,
                egress,
                protected,
            )
            .await;
        drop(child);
        self.release(process_id);
        supervised.map(|supervised| Supervised {
            toolchain_left_out,
            read_only,
            ..supervised
        })
    }

    /// End what is left of a process's sandbox and walk its workspace once
    /// more, before its end is recorded: a host that stops before the walk
    /// leaves the process unended, so the next host's recovery ends it lost and
    /// walks for it. A stop of a sandbox whose launcher has exited only waits
    /// for the rest of it to be gone.
    async fn walk_before_end(
        &self,
        child: &mut SandboxedChild,
        protected: Option<Arc<crate::protected::ProtectedWatch>>,
    ) -> Vec<oath_core::event::ProtectedPathFound> {
        if protected.is_none() {
            return Vec::new();
        }
        self.backend.stop(child).await;
        let replaced = child.replaced();
        crate::background::last_walk(protected, &replaced, &self.writer, self.clock.as_ref()).await
    }

    /// Launch a process the supervisor keeps rather than waits for: registered
    /// as `run` registers one, then held, with its standard input open.
    /// `launch.timeout` and `launch.cancel` do not apply: it runs until it
    /// exits, is stopped, or its host stops.
    ///
    /// # Errors
    ///
    /// As [`ProcessSupervisor::run`], and
    /// [`CapabilityError::InvalidArguments`] when whoever starts it already has
    /// [`crate::background::MAX_RUNNING`] running.
    pub async fn start(&self, mut launch: Launch<'_>) -> CapabilityResult<Started> {
        let context = launch.context;
        if self.held.running(Starter::from(context)) >= MAX_RUNNING {
            return Err(CapabilityError::InvalidArguments {
                detail: HeldError::TooMany.to_string(),
            });
        }
        // Boxed: a launch's future is held inside a turn's, polled deep in
        // a debug build's two-megabyte stack, and
        // registering grew with the walk's masks.
        let Registered {
            prepared,
            process_id,
            sandbox_id,
            protected,
            egress,
            toolchain_left_out,
            read_only: _,
        } = Box::pin(self.register(
            context,
            launch.access,
            launch.workspace_root,
            &launch.command,
            launch.python_runtime.as_deref(),
            &launch.extensions,
            &launch.protection,
            &launch.elevated,
            true,
        ))
        .await?;
        if let Err(error) = self.dispatch(&mut launch, process_id) {
            self.unwatch(process_id);
            return Err(error);
        }
        let child = match self.spawn(
            &prepared,
            sandbox_id,
            &launch.cwd,
            &launch.command,
            true,
            &launch.elevated,
            Some((context, process_id)),
        ) {
            Ok(child) => child,
            Err(error) => {
                tracing::warn!(%error, "a registered process could not be launched");
                self.unwatch(process_id);
                self.ended(context, process_id, empty_end(ProcessStatus::Failed));
                return Err(CapabilityError::ProcessFailed {
                    detail: format!("{} could not be launched", launch.command.program),
                });
            }
        };
        self.held.adopt(Adoption {
            process_id,
            owner: crate::background::ProcessOwner::Agent(*context),
            program: launch.command.program.clone(),
            child,
            backend: Arc::clone(&self.backend),
            writer: Arc::clone(&self.writer),
            clock: Arc::clone(&self.clock),
            artifacts: Arc::clone(&self.artifacts),
            protected,
            scrubber: launch.elevated.scrubber(),
            egress,
        });
        Ok(Started {
            process_id,
            toolchain_left_out,
        })
    }

    /// Launch a process whose standard streams are a channel: a kernel.
    /// Registered as [`ProcessSupervisor::start`] registers one, with no
    /// operation of its own, and never held among the processes the process
    /// tools reach. A kernel holds nothing of its own: a launch naming anything
    /// is refused.
    ///
    /// # Errors
    ///
    /// As [`ProcessSupervisor::run`].
    pub async fn start_channelled(
        &self,
        launch: Launch<'_>,
    ) -> CapabilityResult<crate::background::Channelled> {
        // A kernel never asks for anything of its own.
        if !launch.elevated.is_empty() {
            return Err(CapabilityError::InvalidArguments {
                detail: "a channelled process holds no grant or secret of its own".to_owned(),
            });
        }
        self.start_channel(launch, true).await
    }

    /// Launch an extension's process whose standard streams are a channel:
    /// a local MCP server, or an executable skill's runner, holding what
    /// its configuration's or manifest's declaration was granted for this
    /// launch, if anything: its own grants, minted for the identity it is
    /// registered as, its egress gateway, ended and recorded with it, and its
    /// values and stand-ins, put in its environment as an `exec`'s are, what it
    /// writes to standard error scrubbed of them as it is kept
    /// ([`crate::background::Channelled::scrubber`] is for its channel).
    ///
    /// # Errors
    ///
    /// As [`ProcessSupervisor::run`].
    pub async fn start_extension(
        &self,
        launch: Launch<'_>,
    ) -> CapabilityResult<crate::background::Channelled> {
        // An extension's own process runs no person's build: its sandbox
        // binds no toolchain ("a command or a kernel"). A server of their
        // editor's does, whose program is often found there.
        let toolchain = launch.elevated.given.is_some();
        self.start_channel(launch, toolchain).await
    }

    async fn start_channel(
        &self,
        mut launch: Launch<'_>,
        toolchain: bool,
    ) -> CapabilityResult<crate::background::Channelled> {
        let context = launch.context;
        // Boxed: a launch's future is held inside a turn's, polled deep in
        // a debug build's two-megabyte stack, and
        // registering grew with the walk's masks.
        let Registered {
            prepared,
            process_id,
            sandbox_id,
            protected,
            egress,
            // A kernel's or an extension's: no result says it, so the
            // host's log does, and `oath doctor` reports each folder a
            // launch would leave out.
            toolchain_left_out: _,
            read_only: _,
        } = Box::pin(self.register(
            context,
            launch.access,
            launch.workspace_root,
            &launch.command,
            launch.python_runtime.as_deref(),
            &launch.extensions,
            &launch.protection,
            &launch.elevated,
            toolchain,
        ))
        .await?;
        if let Err(error) = self.dispatch(&mut launch, process_id) {
            self.unwatch(process_id);
            return Err(error);
        }
        let child = match self.spawn(
            &prepared,
            sandbox_id,
            &launch.cwd,
            &launch.command,
            true,
            &launch.elevated,
            Some((context, process_id)),
        ) {
            Ok(child) => child,
            Err(error) => {
                tracing::warn!(%error, "a registered channelled process could not be launched");
                self.unwatch(process_id);
                if let Some(egress) = egress {
                    egress.finish().await;
                }
                self.ended(context, process_id, empty_end(ProcessStatus::Failed));
                return Err(CapabilityError::ProcessFailed {
                    detail: format!("{} could not be launched", launch.command.program),
                });
            }
        };
        // A browser's alone is told more as it runs.
        let gateway = egress
            .as_ref()
            .filter(|_| launch.elevated.browser.is_some())
            .map(crate::egress::EgressGateway::told);
        let channelled = crate::background::supervise_channel(Adoption {
            process_id,
            owner: crate::background::ProcessOwner::Agent(*context),
            program: launch.command.program.clone(),
            child,
            backend: Arc::clone(&self.backend),
            writer: Arc::clone(&self.writer),
            clock: Arc::clone(&self.clock),
            artifacts: Arc::clone(&self.artifacts),
            protected,
            // What it holds of its own, its values and stand-ins, scrubbed
            // from what it writes; nothing for one that holds none.
            scrubber: launch.elevated.scrubber(),
            egress,
        });
        Ok(crate::background::Channelled {
            gateway,
            ..channelled
        })
    }

    /// Launch a runtime plugin's run, its standard streams the host's
    /// channel to it. Its process and sandbox are registered as the run's, with
    /// no agent, task or workspace, on the plugin's stream, and its end is
    /// recorded there. A new run is recorded, `STARTING`, with
    /// `extension.plugin.started` in the commit that registers its process; a
    /// relaunched one is named the new process's.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::SandboxDenied`] when its sandbox cannot be
    /// built, recorded as `sandbox.denied` on the extension's stream and
    /// nothing else, [`CapabilityError::Storage`] when the registration cannot
    /// be committed, which records nothing either, and
    /// [`CapabilityError::ProcessFailed`] when it cannot be spawned, its
    /// process then ended `FAILED`.
    pub async fn start_plugin(
        &self,
        launch: PluginLaunch,
    ) -> CapabilityResult<crate::background::Channelled> {
        let instance = launch.run.instance();
        let (instance_id, extension_id) = (instance.id, instance.extension_id);
        let mut extensions = vec![launch.package.clone()];
        extensions.extend(launch.environment.clone());
        let mut spec = derive_spec(WorkspaceAccess::Hidden, false, &self.layout);
        if launch.python_runtime.is_some() {
            spec = crate::sandbox::with_python_runtime(spec);
        }
        spec = crate::sandbox::with_extensions(spec, &extensions);
        let (spec, masks) = crate::sandbox::with_covers(
            spec,
            None,
            None,
            &crate::sandbox::extension_bindings(&extensions),
            self.masks.as_deref(),
        )
        .map_err(|error| CapabilityError::ProcessFailed {
            detail: format!("what its covers are made of could not be written: {error}"),
        })?;
        // A run's sandbox is restricted as an agent's is.
        let spec = self.restricted(spec);
        let spec_digest = oath_store::artifact::content_digest(&spec.canonical_bytes());
        let bindings = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            // Hidden: the sandbox mounts no workspace, so none is bound.
            workspace_root: PathBuf::new(),
            layout: self.layout.clone(),
            python_runtime: launch.python_runtime.clone(),
            extensions: crate::sandbox::extension_bindings(&extensions),
            reserved: self.reserved.now(),
            egress: None,
            masks,
            landlock: self.landlock_step(),
            toolchain: None,
            files: None,
        };
        let prepared = match self.backend.prepare(&spec, &bindings).await {
            Ok(prepared) => prepared,
            Err(refusal) => {
                self.plugin_denied(&launch.run, extension_id, &refusal, spec_digest);
                return Err(CapabilityError::SandboxDenied {
                    reason: refusal.reason,
                });
            }
        };
        let now = self.clock.now();
        let sandbox = Sandbox {
            id: self.writer.ids().next(),
            backend: self.backend.kind(),
            workspace_id: None,
            task_id: None,
            plugin_instance_id: Some(instance_id),
            spec_digest: spec_digest.clone(),
            spec,
            status: SandboxStatus::Active,
            created_at: now,
            ended_at: None,
        };
        let sandbox_id = sandbox.id;
        let process = Process {
            by_person: false,
            applied_syscall_filter: prepared.applied_syscall_filter(),
            limit_reached: None,
            id: self.writer.ids().next(),
            owner_agent_id: None,
            task_id: None,
            workspace_id: None,
            plugin_instance_id: Some(instance_id),
            sandbox_id: sandbox.id,
            operation_id: None,
            command: launch.command.clone(),
            lifecycle_class: ProcessLifecycleClass::Attached,
            supervisor_backend: Some(SupervisorBackend::DaemonService),
            supervisor_identity: None,
            status: ProcessStatus::Running,
            started_at: now,
            ended_at: None,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
            exit_code: None,
        };
        let process_id = process.id;
        let stream = StreamRef::extension(extension_id);
        // The run and its process name each other, so a new run is recorded
        // without its process first, and then with it, after the process is
        // (`extension.plugin.started` commits with `process.started`).
        let mut batch = Vec::with_capacity(2);
        if let PluginRun::New { instance, grant } = &launch.run {
            batch.push((
                NewEvent::builder(
                    stream.clone(),
                    now,
                    DomainEvent::ExtensionPluginStarted(oath_core::event::ExtensionPluginStarted {
                        instance_id,
                        extension_id,
                        identity: instance.identity.clone(),
                    }),
                )
                .build(),
                vec![StateMutation::RecordPluginInstance(Box::new(
                    oath_core::plugin::PluginInstance {
                        process_id: None,
                        ..instance.clone()
                    },
                ))],
            ));
            batch.push((
                NewEvent::builder(
                    StreamRef::capability(grant.id),
                    grant.created_at,
                    DomainEvent::CapabilityGrantIssued(
                        oath_core::event::CapabilityGrantIssued::from(grant.as_ref()),
                    ),
                )
                .principal(grant.principal_id)
                .build(),
                vec![StateMutation::InsertCapabilityGrant(grant.clone())],
            ));
        }
        let mut launched = launch.run.instance().clone();
        launched.process_id = Some(process_id);
        batch.push((
            NewEvent::builder(
                stream,
                now,
                DomainEvent::ProcessStarted(ProcessStarted {
                    applied_syscall_filter: process.applied_syscall_filter,
                    process_id,
                    sandbox_id: sandbox.id,
                    backend: sandbox.backend,
                    spec_digest,
                    command: process.command.clone(),
                    lifecycle_class: process.lifecycle_class,
                    operation_id: None,
                }),
            )
            .build(),
            vec![
                StateMutation::InsertSandbox(Box::new(sandbox)),
                StateMutation::InsertProcess(Box::new(process)),
                StateMutation::RecordPluginInstance(Box::new(launched)),
            ],
        ));
        self.writer.commit_all(batch)?;
        let owner = crate::background::ProcessOwner::Plugin {
            instance_id,
            extension_id,
        };
        let child = match self.spawn(
            &prepared,
            sandbox_id,
            &launch.cwd,
            &launch.command,
            true,
            &Elevated::none(),
            None,
        ) {
            Ok(child) => child,
            Err(error) => {
                tracing::warn!(%error, "a registered plugin could not be launched");
                record_end(
                    &self.writer,
                    self.clock.as_ref(),
                    &owner,
                    process_id,
                    empty_end(ProcessStatus::Failed),
                );
                return Err(CapabilityError::ProcessFailed {
                    detail: format!("{} could not be launched", launch.command.program),
                });
            }
        };
        Ok(crate::background::supervise_channel(Adoption {
            process_id,
            owner,
            program: launch.command.program.clone(),
            child,
            backend: Arc::clone(&self.backend),
            writer: Arc::clone(&self.writer),
            clock: Arc::clone(&self.clock),
            artifacts: Arc::clone(&self.artifacts),
            protected: None,
            scrubber: crate::scrub::Scrubber::none(),
            egress: None,
        }))
    }

    /// Launch through the backend, holding the child so that dropping it
    /// unstopped ends its sandbox: a sandbox never outlives the host that
    /// started it. `whose` it is, for its person to be told of what becomes of
    /// its covers.
    #[allow(clippy::too_many_arguments)]
    fn spawn(
        &self,
        prepared: &crate::sandbox::PreparedSandbox,
        sandbox: SandboxId,
        cwd: &str,
        command: &CommandLine,
        stdin: bool,
        elevated: &Elevated,
        whose: Option<(&CapabilityContext, ProcessId)>,
    ) -> std::io::Result<SandboxedChild> {
        // The values go in the launcher's environment, by the backend, and
        // never on a command line.
        let given: Vec<(String, &oath_core::secret::Secret)> = (elevated.given.iter())
            .flat_map(crate::given::Given::values)
            .collect();
        let secrets: Vec<(&str, &oath_core::secret::Secret)> = elevated
            .secrets
            .iter()
            .map(|(reference, value)| (reference.variable.as_str(), value))
            .chain(given.iter().map(|(name, value)| (name.as_str(), *value)))
            .collect();
        self.backend
            .spawn_with_secrets(prepared, sandbox, cwd, command, stdin, &secrets)
            .map(|spawned| {
                let child = SandboxedChild::new(spawned, Arc::clone(&self.backend))
                    .holding_masks(prepared.masks().cloned())
                    .running(crate::sandbox::covers::told::command(command));
                if let Some((context, process_id)) = whose {
                    self.tell_of_covers(&child, context, process_id, command);
                }
                child
            })
    }

    /// Record what becomes of `child`'s covers for as long as it runs, which
    /// its person is told as it happens.
    fn tell_of_covers(
        &self,
        child: &SandboxedChild,
        context: &CapabilityContext,
        process_id: ProcessId,
        command: &CommandLine,
    ) {
        #[cfg(target_os = "linux")]
        {
            let (context, command) = (*context, crate::sandbox::covers::told::command(command));
            let (writer, clock) = (Arc::clone(&self.writer), Arc::clone(&self.clock));
            child.telling(Arc::new(move |fell| {
                let changed = crate::sandbox::covers::told::changed(
                    fell,
                    process_id,
                    context.operation.map(|operation| operation.operation_id),
                    command.clone(),
                );
                if let Err(error) = writer.commit(
                    attributed(
                        NewEvent::builder(
                            stream_of(&context),
                            clock.now(),
                            DomainEvent::SandboxCoverChanged(changed),
                        ),
                        &context,
                    ),
                    Vec::new(),
                ) {
                    tracing::error!(%error, %process_id, "could not record sandbox.cover.changed");
                }
            }));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (child, context, process_id, command);
    }

    /// Mark a registered process's operation dispatched, before it is
    /// spawned. A mark that cannot be recorded ends the record `FAILED`, since
    /// nothing is spawned.
    fn dispatch(&self, launch: &mut Launch<'_>, process_id: ProcessId) -> CapabilityResult<()> {
        let Some(mark) = launch.dispatch.as_mut() else {
            return Ok(());
        };
        mark.dispatched(Vec::new()).inspect_err(|_| {
            self.ended(launch.context, process_id, empty_end(ProcessStatus::Failed));
        })
    }

    /// The person's toolchain, and the directories nothing is shown of, as this host holds them now.
    #[must_use]
    pub fn places(
        &self,
    ) -> (
        Arc<crate::sandbox::toolchain::Toolchain>,
        crate::reserved::ReservedDirectories,
    ) {
        (
            self.toolchain.now().unwrap_or_default(),
            self.reserved.now(),
        )
    }

    /// The processes this supervisor holds.
    #[must_use]
    pub fn held(&self) -> HeldHandle<'_> {
        HeldHandle { supervisor: self }
    }

    /// End each process `owner` started that still runs holding network
    /// `task_id`'s private-data taint did not answer
    /// ([`crate::taint::network_before_taint`]), called once the task is
    /// tainted or its result about to taint it, before anything of what
    /// tainted it reaches the agent or its code. Each one's own grants are
    /// revoked first, saying why, as a disabled server's are, then it is ended
    /// at once and its end recorded `CANCELLED`, its output kept. One whose
    /// grants cannot be read is ended, failing closed. Returns those ended,
    /// which starting again asks about on the taint's account.
    pub async fn end_networks_before_taint(
        &self,
        task_id: oath_core::ids::TaskId,
        owner: Starter,
    ) -> Vec<ProcessId> {
        let database = self.writer.database();
        let mut ended = Vec::new();
        for (process_id, session_id) in self.held.running_of(owner) {
            let before = crate::taint::network_before_taint(database, task_id, process_id)
                .unwrap_or_else(|error| {
                    tracing::warn!(%error, %process_id, "a process's grants could not be read");
                    true
                });
            if !before {
                continue;
            }
            self.revoke_for_taint(task_id, session_id, process_id);
            // Ended by the host, never asked to end first, so a command
            // that exits on its signal is not recorded as its own exit.
            if self.held.end(process_id, owner).await.is_ok() {
                ended.push(process_id);
            }
        }
        ended
    }

    /// Revoke `process_id`'s own grants still active, each saying that
    /// `task_id`'s taint ended them, in one commit; one that cannot be
    /// committed is logged, the process's end invalidating them in its own.
    fn revoke_for_taint(
        &self,
        task_id: oath_core::ids::TaskId,
        session_id: oath_core::ids::SessionId,
        process_id: ProcessId,
    ) {
        let active = self.writer.database().reader().and_then(|reader| {
            oath_store::repository::grant::list_active_for_subject(
                &reader,
                oath_core::capability::GrantSubject::Process(process_id),
            )
        });
        let active = match active {
            Ok(active) => active,
            Err(error) => {
                tracing::warn!(%error, %process_id, "a process's grants could not be read");
                return;
            }
        };
        let now = self.clock.now();
        let batch: Vec<_> = active
            .into_iter()
            .map(|grant| {
                (
                    NewEvent::builder(
                        StreamRef::capability(grant.id),
                        now,
                        DomainEvent::CapabilityGrantRevoked(
                            oath_core::event::CapabilityGrantRevoked {
                                grant_id: grant.id,
                                reason: format!(
                                    "task {task_id} read private data after process \
                                     {process_id} was granted its network, and a grant from \
                                     before the taint answers nothing"
                                ),
                            },
                        ),
                    )
                    .principal(grant.principal_id)
                    .session(session_id)
                    .task(task_id)
                    .build(),
                    vec![StateMutation::RevokeCapabilityGrant { grant_id: grant.id }],
                )
            })
            .collect();
        if batch.is_empty() {
            return;
        }
        if let Err(error) = self.writer.commit_all(batch) {
            tracing::warn!(%error, %process_id, "a tainted task's process's grants could not be revoked");
        }
    }

    /// Hear of each held process's end from now on, each told once its
    /// `process.ended` has committed: how the runtime learns that a turn
    /// waiting on one may go on. An end is in the store whether or not anything
    /// listens, and a listener that falls behind is told it lagged.
    #[must_use]
    pub fn endings(&self) -> tokio::sync::broadcast::Receiver<crate::background::ProcessEnding> {
        self.held.endings()
    }

    /// End every process this supervisor holds, recording each: its host is
    /// stopping. Returns once every end is recorded.
    pub async fn shutdown(&self) {
        self.held.shutdown().await;
    }

    /// End every process this supervisor holds for `session`, recording
    /// each: the session is closing. Returns once every end is recorded.
    pub async fn shutdown_session(&self, session: oath_core::ids::SessionId) {
        self.held.shutdown_session(session).await;
    }

    /// End every process `owner` started that this supervisor holds,
    /// recording each: its work is over. Returns once every end is recorded.
    pub async fn shutdown_of(&self, owner: Starter) {
        self.held.shutdown_of(owner).await;
    }

    /// Derive, prepare and register a process and its sandbox, before anything
    /// runs (the module documentation's steps 1 to 3). A mounted workspace is
    /// walked first: a writable one's protected paths are bound read-only over
    /// it, and what the walk found is watched from then until the process ends;
    /// in either, the secret paths the process was not granted the read of are
    /// masked, from files written into a directory of the process's own that
    /// its sandbox's child holds until it ends.
    #[allow(clippy::too_many_arguments)]
    async fn register(
        &self,
        context: &CapabilityContext,
        access: WorkspaceAccess,
        workspace_root: &Path,
        command: &CommandLine,
        python_runtime: Option<&Path>,
        extensions: &[ExtensionMount],
        protection: &crate::protected::Protection,
        elevated: &Elevated,
        toolchain: bool,
    ) -> CapabilityResult<Registered> {
        let git_metadata = std::fs::symlink_metadata(workspace_root.join(".git")).is_ok();
        let mut spec = derive_spec(access, git_metadata, &self.layout);
        // What the process holds of its own: each reference by variable,
        // binding and form, and its destinations through the egress gateway,
        // which the digest covers; never a value.
        spec.secrets = elevated
            .secrets
            .iter()
            .map(|(reference, _)| reference.clone())
            .collect();
        if let Some(pages) = elevated.browser {
            spec = crate::sandbox::with_browser(spec, pages);
        }
        spec.given = elevated.given.as_ref().map(crate::given::Given::recorded);
        spec = crate::sandbox::with_gateway(
            spec,
            &elevated.destinations,
            &elevated.local_network,
            &self.layout,
        );
        if elevated.shared.is_some() {
            spec = crate::sandbox::with_shared(spec);
        }
        if elevated.tools.is_some() {
            spec = crate::sandbox::with_tools(spec);
        }
        // The person's toolchain, for a command's or a kernel's sandbox:
        // each folder judged again and walked for its secrets, and the
        // build cache.
        let placed = if toolchain {
            let given = (elevated.given.as_ref()).map(|given| {
                (
                    given.folders.clone(),
                    given.path.clone(),
                    given.home.clone(),
                )
            });
            self.place_toolchain(protection, given).await
        } else {
            None
        };
        if let Some(placed) = &placed {
            spec = crate::sandbox::with_toolchain(spec, placed);
        }
        // The identity its own grants were minted for, when it asked for
        // any; a process granted network always did.
        let gateway_process = elevated.has_network().then(|| {
            elevated
                .process_id
                .unwrap_or_else(|| self.writer.ids().next())
        });
        let base_digest = oath_store::artifact::content_digest(&spec.canonical_bytes());
        // Before a workspace is mounted, its protected paths, when it is
        // writable, and its secret paths are found through directory
        // handles; one the sandbox cannot bind without following a link
        // refuses it.
        let launch = if access == WorkspaceAccess::Hidden {
            None
        } else {
            let root = PathBuf::from(workspace_root);
            let walked_protection = protection.clone().reading(elevated.secret_paths.clone());
            let walked_context = *context;
            let writable = access == WorkspaceAccess::ReadWrite;
            let walked = tokio::task::spawn_blocking(move || {
                crate::protected::launch_walk(&root, &walked_protection, &walked_context, writable)
            })
            .await
            .map_err(|e| CapabilityError::ProcessFailed {
                detail: format!("the workspace could not be walked: {e}"),
            })?;
            match walked {
                Ok(launch) => Some(launch),
                Err(refused) => {
                    let reason = match refused {
                        crate::protected::WalkRefusal::Link(_)
                        | crate::protected::WalkRefusal::Io(_) => {
                            oath_core::sandbox::SandboxDenialReason::BackendFailed
                        }
                        _ => oath_core::sandbox::SandboxDenialReason::RestrictionUnavailable,
                    };
                    let refusal = SandboxRefusal {
                        reason,
                        detail: refused.to_string(),
                    };
                    self.denied(context, &refusal, base_digest);
                    return Err(CapabilityError::SandboxDenied { reason });
                }
            }
        };
        let masks = match self.protect(
            spec,
            launch.as_ref(),
            placed.as_ref(),
            python_runtime.is_some(),
            extensions,
        ) {
            Ok((protected, written)) => {
                spec = protected;
                written
            }
            Err(refusal) => {
                // Nothing to mask with: refused rather than run with a
                // secret path readable.
                self.denied(context, &refusal, base_digest);
                return Err(CapabilityError::SandboxDenied {
                    reason: refusal.reason,
                });
            }
        };
        // Landlock's restriction on named sockets, where the kernel offers
        // it, and otherwise said not to be.
        spec = self.restricted(spec);
        let spec_digest = oath_store::artifact::content_digest(&spec.canonical_bytes());
        // Its gateway, listening before its sandbox is built, since the
        // sandbox binds its socket; a host that runs none, or cannot make
        // one, leaves the spec unbound, and the backend refuses it
        // (row).
        let gateway = gateway_process.and_then(|process_id| {
            let host = self.egress.as_ref()?;
            let sink = Arc::new(crate::egress::LedgerSink {
                writer: Arc::clone(&self.writer),
                clock: Arc::clone(&self.clock),
                context: *context,
                process_id,
            });
            // Its stand-ins, held by its gateway alone, each asked at every
            // request whether it is still in force.
            let stand_ins = if elevated.stand_ins.is_empty() {
                crate::egress::stand_in::StandIns::none()
            } else {
                crate::egress::stand_in::StandIns::new(
                    elevated.stand_ins.clone(),
                    Arc::new(crate::egress::stand_in::StoredStandIns::new(
                        Arc::clone(self.writer.database()),
                        Arc::clone(&self.clock),
                    )),
                )
            };
            let reach = crate::egress::Reach {
                destinations: elevated.destinations.clone(),
                local_network: elevated.local_network.clone(),
                loads: elevated.loads,
                open: (elevated.given.as_ref())
                    .map(|given| given.network)
                    .unwrap_or_default(),
            };
            let clock = Arc::clone(&self.clock);
            let opened = if elevated.browser.is_some() {
                host.open_for_a_browser(process_id, reach, clock, sink)
            } else if !reach.open.is_shut() {
                let denied = crate::authority::PolicyBroker::new(
                    Arc::clone(self.writer.database()),
                    Arc::clone(&self.writer),
                    Arc::clone(&self.clock),
                    Vec::new(),
                    crate::authority::SupportedCapabilities::this_build(),
                )
                .denied_places(context);
                host.open_openly(process_id, reach, clock, sink, denied)
            } else {
                host.open_holding(process_id, reach, clock, sink, stand_ins)
            };
            match opened {
                Ok(gateway) => Some(gateway),
                Err(error) => {
                    tracing::warn!(%error, "a process's egress gateway could not be started");
                    None
                }
            }
        });
        let bindings = HostBindings {
            reader: None,
            looked_at: None,
            workspace_root: PathBuf::from(workspace_root),
            layout: self.layout.clone(),
            python_runtime: python_runtime.map(Path::to_path_buf),
            extensions: crate::sandbox::extension_bindings(extensions),
            reserved: self.reserved.now(),
            egress: gateway
                .as_ref()
                .zip(self.egress.as_deref())
                .map(|(gateway, host)| gateway.binding(host)),
            masks,
            landlock: self.landlock_step(),
            toolchain: placed
                .as_ref()
                .filter(|placed| !placed.is_empty())
                .map(crate::sandbox::toolchain::Placed::binding),
            // Its proxy, where it has one, at an address of the process's
            // own.
            shared: elevated.shared.as_ref().map(|shared| {
                gateway_process.map_or_else(|| shared.clone(), |id| shared.for_process(id))
            }),
            tools: elevated.tools.clone(),
            files: elevated.files.clone(),
        };

        let prepared = match self.backend.prepare(&spec, &bindings).await {
            Ok(prepared) => prepared,
            Err(refusal) => {
                self.denied(context, &refusal, spec_digest);
                return Err(CapabilityError::SandboxDenied {
                    reason: refusal.reason,
                });
            }
        };

        let now = self.clock.now();
        let sandbox = Sandbox {
            id: self.writer.ids().next(),
            backend: self.backend.kind(),
            workspace_id: Some(context.workspace_id),
            task_id: Some(context.task_id),
            plugin_instance_id: None,
            spec_digest: spec_digest.clone(),
            spec,
            status: SandboxStatus::Active,
            created_at: now,
            ended_at: None,
        };
        let process = Process {
            // The filter the launch applies, as the preflight showed it can:
            // a launch that could not apply it ends before its command runs, so
            // the record never says more than ran.
            by_person: false,
            applied_syscall_filter: prepared.applied_syscall_filter(),
            limit_reached: None,
            // The identity its own grants were minted for, when it asked for
            // any.
            id: gateway_process
                .or(elevated.process_id)
                .unwrap_or_else(|| self.writer.ids().next()),
            owner_agent_id: Some(context.agent_id),
            task_id: Some(context.task_id),
            workspace_id: Some(context.workspace_id),
            plugin_instance_id: None,
            sandbox_id: sandbox.id,
            operation_id: context.operation.map(|o| o.operation_id),
            command: command.clone(),
            lifecycle_class: ProcessLifecycleClass::Attached,
            // One supervisor per host runtime, which the daemon owns: global
            // daemon service. An in-process worker delegates to it.
            supervisor_backend: Some(SupervisorBackend::DaemonService),
            // `ATTACHED`: no durable identity, and deliberately no PID either.
            supervisor_identity: None,
            status: ProcessStatus::Running,
            started_at: now,
            ended_at: None,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
            exit_code: None,
        };
        let started = self.attribute(
            NewEvent::builder(
                self.stream(context),
                now,
                DomainEvent::ProcessStarted(ProcessStarted {
                    applied_syscall_filter: process.applied_syscall_filter,
                    process_id: process.id,
                    sandbox_id: sandbox.id,
                    backend: sandbox.backend,
                    spec_digest,
                    command: process.command.clone(),
                    lifecycle_class: process.lifecycle_class,
                    operation_id: process.operation_id,
                }),
            ),
            context,
        );
        let process_id = process.id;
        let sandbox_id = sandbox.id;
        self.writer.commit(
            started,
            vec![
                StateMutation::InsertSandbox(Box::new(sandbox)),
                StateMutation::InsertProcess(Box::new(process)),
            ],
        )?;
        // Only a writable mount's protected paths are watched: a read-only
        // one's process can make none.
        let read_only = (launch.as_ref()).map_or_else(Vec::new, |launch| launch.kept());
        let protected = launch.filter(|l| l.writable()).map(|launch| {
            let watch = Arc::new(crate::protected::ProtectedWatch::new(
                process_id,
                *context,
                launch,
                self.quarantine.clone(),
            ));
            self.watches
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(process_id, Arc::clone(&watch));
            watch
        });
        Ok(Registered {
            prepared,
            process_id,
            sandbox_id,
            protected,
            egress: gateway,
            toolchain_left_out: placed.map(|placed| placed.left_out).unwrap_or_default(),
            read_only,
        })
    }

    /// `spec` with `launch`'s protected paths bound read-only and its
    /// secret paths masked, the Python runtime and `extensions` laid over it,
    /// and then what all its covers are made of, written into a directory of
    /// the process's own; or why that could not be. Apart from
    /// [`Self::register`], whose future is polled deep in a turn's, so its
    /// frame stays as small as before.
    #[inline(never)]
    fn protect(
        &self,
        spec: oath_core::sandbox::SandboxSpec,
        launch: Option<&crate::protected::ProtectedLaunch>,
        placed: Option<&crate::sandbox::toolchain::Placed>,
        python: bool,
        extensions: &[ExtensionMount],
    ) -> Result<
        (
            oath_core::sandbox::SandboxSpec,
            Option<crate::sandbox::MaskFiles>,
        ),
        SandboxRefusal,
    > {
        let mut spec = match launch {
            Some(launch) => {
                crate::sandbox::with_masked(crate::sandbox::with_protected(spec, launch), launch)
            }
            None => spec,
        };
        if python {
            spec = crate::sandbox::with_python_runtime(spec);
        }
        spec = crate::sandbox::with_extensions(spec, extensions);
        crate::sandbox::with_covers(
            spec,
            launch,
            placed,
            &crate::sandbox::extension_bindings(extensions),
            self.masks.as_deref(),
        )
        .map_err(|error| SandboxRefusal {
            reason: oath_core::sandbox::SandboxDenialReason::BackendFailed,
            detail: format!("what its covers are made of could not be written: {error}"),
        })
    }

    /// Wait for a launched one-shot process, under its timeout and
    /// cancellation, and record how it ended, its egress gateway's use
    /// first.
    #[allow(clippy::too_many_arguments)]
    async fn supervise(
        &self,
        mut launch: Launch<'_>,
        context: &CapabilityContext,
        (process_id, sandbox_id): (ProcessId, SandboxId),
        began: Instant,
        child: &mut SandboxedChild,
        egress: Option<crate::egress::EgressGateway>,
        protected: Option<Arc<crate::protected::ProtectedWatch>>,
    ) -> CapabilityResult<Supervised> {
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        // Both pipes are drained concurrently with the wait. Reading one and
        // then the other deadlocks as soon as the child fills the pipe nobody
        // is reading, and waiting before reading deadlocks the same way.
        let mut cancel = launch.cancel.clone();
        let cancelled = async {
            match cancel.as_mut() {
                Some(cancel) => {
                    if cancel.wait_for(|raised| *raised).await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
                None => std::future::pending::<()>().await,
            }
        };
        // What it prints is scrubbed of its secrets' values as it is read,
        // before anything keeps it, into buffers the supervisor holds rather
        // than the reading does, so a stop keeps what was read before it.
        let scrubber = launch.elevated.scrubber();
        let out = Captured::shared(MAX_CAPTURED_OUTPUT_BYTES, scrubber.clone());
        let err = Captured::shared(MAX_CAPTURED_OUTPUT_BYTES, scrubber);
        if let Some(mark) = launch.dispatch.as_mut() {
            let (out, err) = (Arc::clone(&out), Arc::clone(&err));
            mark.printing(crate::capability::dispatch::Printing::new(move |bytes| {
                let (out, err) = (latest(&out, bytes), latest(&err, bytes));
                match (out.is_empty(), err.is_empty()) {
                    (false, false) => format!("{out}\n[stderr]\n{err}"),
                    (true, _) => err,
                    (_, true) => out,
                }
            }));
        }
        let mut reading = std::pin::pin!({
            let (out, err) = (Arc::clone(&out), Arc::clone(&err));
            async move {
                tokio::join!(capture(stdout_pipe, out), capture(stderr_pipe, err));
            }
        });
        // The reading, the wait, the timeout and a cancellation, each
        // polled on its own, so the reading is never dropped part way
        // while the wait is under way, and a stop knows whether it ended.
        let mut read = false;
        let mut exited = None;
        let waited = {
            let mut wait = std::pin::pin!(child.wait());
            let mut deadline = std::pin::pin!(tokio::time::sleep(launch.timeout));
            let mut cancelled = std::pin::pin!(cancelled);
            loop {
                if read && let Some(exited) = exited.take() {
                    break Ok(exited);
                }
                tokio::select! {
                    () = reading.as_mut(), if !read => read = true,
                    waited = wait.as_mut(), if exited.is_none() => exited = Some(waited),
                    () = deadline.as_mut() => break Err(Stopped::Timeout),
                    () = cancelled.as_mut() => break Err(Stopped::Cancelled),
                }
            }
        };

        let mut stopped = None;
        let (status, exit_code) = match waited {
            Ok(Ok(exit)) => match exit.code() {
                Some(code) => (ProcessStatus::Exited, Some(code)),
                // Signalled, and not by the supervisor, which only signals on
                // a stop and does not reach this arm.
                None => (ProcessStatus::Failed, None),
            },
            Ok(Err(error)) => {
                tracing::warn!(%error, "a registered process could not be waited for");
                self.walk_before_end(child, protected).await;
                self.ended(context, process_id, empty_end(ProcessStatus::Failed));
                return Err(CapabilityError::ProcessFailed {
                    detail: format!("{} could not be waited for", launch.command.program),
                });
            }
            Err(why) => {
                // The backend ends the sandbox and returns once nothing in it
                // is running, however it detached, so the supervisor never
                // reports a stop that is still happening. A timeout and a
                // cancellation end it the same way, and both are the
                // supervisor's doing, so both are `CANCELLED`.
                stopped = Some(why);
                self.backend.stop(child).await;
                // What the pipes still hold, read to their ends for at most
                // `STOPPED_DRAIN` more: nothing in the sandbox writes now,
                // and a pipe held open from outside it is given up on.
                if !read {
                    drain_stopped(reading.as_mut(), STOPPED_DRAIN).await;
                }
                // Its sandbox ended and its pipes read, its output and its
                // end not yet recorded: a host stopped here leaves its process
                // for the next start to end `LOST`, with no output.
                oath_core::failpoint!("exec.stopped");
                (ProcessStatus::Cancelled, None)
            }
        };
        let (out, out_total) = take_captured(&out);
        let (err, err_total) = take_captured(&err);
        let duration_ms = began.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        // What its cgroup counted: a sandbox the kernel ended at its memory
        // bound, or one refused a task, says so.
        let (status, exit_code, limit_reached) = child.events().settle(status, exit_code);

        // The command has run. Failing to store its output must not abort
        // before its end is recorded, and must not turn an effect that happened
        // into a failure: the output is kept as a bounded preview instead,
        // saying it was not stored, and the process is ended as it really
        // ended.
        let stdout = keep(&out, ArtifactKind::ProcessStdout, &self.artifacts);
        let stderr = keep(&err, ArtifactKind::ProcessStderr, &self.artifacts);
        // Its gateway ends with it, and what it reached is recorded before
        // its end.
        if let Some(egress) = egress {
            egress.finish().await;
        }
        let protected_paths = self.walk_before_end(child, protected).await;
        self.ended(
            context,
            process_id,
            ProcessEnd {
                by_person: false,
                limit_reached,
                status,
                exit_code,
                stdout_artifact_id: stdout.artifact_id(),
                stderr_artifact_id: stderr.artifact_id(),
            },
        );
        Ok(Supervised {
            process_id,
            sandbox_id,
            status,
            exit_code,
            stdout,
            stderr,
            produced: (out_total, err_total),
            kept: (out, err),
            duration_ms,
            stopped,
            protected_paths,
            limit_reached,
            uncovered: child.uncovered(),
            toolchain_left_out: Vec::new(),
            read_only: Vec::new(),
        })
    }

    /// The stream a process's events go on ([`stream_of`]).
    fn stream(&self, context: &CapabilityContext) -> StreamRef {
        stream_of(context)
    }

    /// Attach a context's identities to an event about its process
    /// ([`attributed`]).
    fn attribute(
        &self,
        builder: oath_core::event::NewEventBuilder,
        context: &CapabilityContext,
    ) -> NewEvent {
        attributed(builder, context)
    }

    /// Record a refusal to launch.
    ///
    /// A record that fails to commit does not change the answer: nothing ran
    /// either way.
    fn denied(
        &self,
        context: &CapabilityContext,
        refusal: &SandboxRefusal,
        spec_digest: oath_core::artifact::ContentDigest,
    ) {
        tracing::warn!(reason = ?refusal.reason, detail = %refusal.detail,
            "refusing to launch a process the host cannot confine");
        let event = self.attribute(
            NewEvent::builder(
                StreamRef::task(context.task_id),
                self.clock.now(),
                DomainEvent::SandboxDenied(SandboxDenied {
                    agent_id: Some(context.agent_id),
                    task_id: Some(context.task_id),
                    backend: self.backend.kind(),
                    reason: refusal.reason,
                    spec_digest: Some(spec_digest),
                    operation_id: context.operation.map(|o| o.operation_id),
                    extension_id: None,
                    plugin_instance_id: None,
                }),
            ),
            context,
        );
        if let Err(error) = self.writer.commit(event, Vec::new()) {
            tracing::warn!(%error, "could not record sandbox.denied");
        }
    }

    /// Record a runtime plugin's run refused its sandbox: on its extension's
    /// stream, as the run's own events are, naming the extension and, for a run
    /// already recorded, the run; a new run refused before its record commits
    /// has none to name. A record that fails to commit does not change the
    /// answer: nothing ran either way.
    fn plugin_denied(
        &self,
        run: &PluginRun,
        extension_id: oath_core::ids::ExtensionId,
        refusal: &SandboxRefusal,
        spec_digest: oath_core::artifact::ContentDigest,
    ) {
        tracing::warn!(reason = ?refusal.reason, detail = %refusal.detail,
            "refusing to launch a plugin the host cannot confine");
        let plugin_instance_id = match run {
            PluginRun::New { .. } => None,
            PluginRun::Relaunch(instance) => Some(instance.id),
        };
        let event = NewEvent::builder(
            StreamRef::extension(extension_id),
            self.clock.now(),
            DomainEvent::SandboxDenied(SandboxDenied {
                agent_id: None,
                task_id: None,
                backend: self.backend.kind(),
                reason: refusal.reason,
                spec_digest: Some(spec_digest),
                operation_id: None,
                extension_id: Some(extension_id),
                plugin_instance_id,
            }),
        )
        .build();
        if let Err(error) = self.writer.commit(event, Vec::new()) {
            tracing::warn!(%error, "could not record sandbox.denied");
        }
    }

    /// Record a process's end, and its sandbox's
    /// ([`crate::background::record_end`]).
    fn ended(&self, context: &CapabilityContext, process_id: ProcessId, end: ProcessEnd) {
        record_end(
            &self.writer,
            self.clock.as_ref(),
            &crate::background::ProcessOwner::Agent(*context),
            process_id,
            end,
        );
    }
}

/// What a caller may ask of the processes a supervisor holds. Each answers
/// only the agent that started the process.
#[derive(Debug)]
pub struct HeldHandle<'a> {
    supervisor: &'a ProcessSupervisor,
}

impl HeldHandle<'_> {
    /// Whether this host holds `process_id` for `owner`.
    #[must_use]
    pub fn holds(&self, process_id: ProcessId, owner: Starter) -> bool {
        self.supervisor.held.holds(process_id, owner)
    }

    /// Read both streams from the caller's cursors, at most `limit` bytes of
    /// each.
    ///
    /// # Errors
    ///
    /// Returns [`HeldError::NotFound`] for a process this agent did not start
    /// on this host.
    pub fn read(
        &self,
        process_id: ProcessId,
        owner: Starter,
        stdout_from: u64,
        stderr_from: u64,
        limit: usize,
    ) -> Result<(StreamRead, StreamRead, Report), HeldError> {
        match self
            .supervisor
            .held
            .read(process_id, owner, stdout_from, stderr_from, limit)
        {
            // Not held here: a predecessor host started it, or it ended long
            // enough ago to be let go. Its output is in its artifacts, which
            // the report names; there are no new bytes to read.
            Err(HeldError::NotFound(_)) => {
                let report = self.recorded(process_id, owner)?;
                let nothing = |from: u64| StreamRead {
                    from,
                    to: from,
                    text: String::new(),
                    skipped: 0,
                    total: 0,
                };
                Ok((nothing(stdout_from), nothing(stderr_from), report))
            }
            other => other,
        }
    }

    /// Write to standard input, then close it if `close`.
    ///
    /// # Errors
    ///
    /// As [`HeldHandle::read`], and [`HeldError::Ended`] or
    /// [`HeldError::StdinClosed`] when it cannot be written to.
    pub async fn write(
        &self,
        process_id: ProcessId,
        owner: Starter,
        data: &[u8],
        close: bool,
    ) -> Result<(), HeldError> {
        self.supervisor
            .held
            .write(process_id, owner, data, close)
            .await
    }

    /// Deliver `signal` to the command.
    ///
    /// # Errors
    ///
    /// As [`HeldHandle::read`], and [`HeldError::Ended`] or
    /// [`HeldError::Signal`].
    pub fn signal(
        &self,
        process_id: ProcessId,
        owner: Starter,
        signal: ProcessSignal,
    ) -> Result<(), HeldError> {
        self.supervisor
            .held
            .signal(self.supervisor.backend.as_ref(), process_id, owner, signal)
    }

    /// Ask it to end, end it after `grace` if it has not, and report.
    ///
    /// # Errors
    ///
    /// As [`HeldHandle::read`].
    pub async fn stop(
        &self,
        process_id: ProcessId,
        owner: Starter,
        grace: Duration,
    ) -> Result<Report, HeldError> {
        self.supervisor
            .held
            .stop(self.supervisor.backend.as_ref(), process_id, owner, grace)
            .await
    }

    /// The process `process_id` as its session's person reaches it, whoever
    /// started it; none where this host holds none by that identity. Whose
    /// session it is, is for the caller to have judged.
    #[must_use]
    pub fn of_person(&self, process_id: ProcessId) -> Option<crate::background::OfPerson> {
        self.supervisor.held.of_person(process_id)
    }

    /// Where it is.
    ///
    /// A process this host does not hold, one a predecessor started or that
    /// ended long enough ago to be let go, is answered from its record, for
    /// the agent that started it.
    ///
    /// # Errors
    ///
    /// As [`HeldHandle::read`].
    pub fn report(&self, process_id: ProcessId, owner: Starter) -> Result<Report, HeldError> {
        match self.supervisor.held.report(process_id, owner) {
            Err(HeldError::NotFound(_)) => self.recorded(process_id, owner),
            other => other,
        }
    }

    fn recorded(&self, process_id: ProcessId, owner: Starter) -> Result<Report, HeldError> {
        let process = self
            .supervisor
            .writer
            .database()
            .reader()
            .ok()
            .and_then(|reader| {
                oath_store::repository::process::get(&reader, process_id)
                    .ok()
                    .flatten()
            })
            .filter(|p| {
                p.owner_agent_id == Some(owner.agent_id)
                    && p.workspace_id == Some(owner.workspace_id)
            })
            .ok_or(HeldError::NotFound(process_id))?;
        Ok(Report {
            process_id,
            program: process.command.program,
            status: process.status,
            exit_code: process.exit_code,
            limit_reached: process.limit_reached,
            by_person: process.by_person,
            stdout_total: 0,
            stderr_total: 0,
            artifacts: process
                .stdout_artifact_id
                .into_iter()
                .chain(process.stderr_artifact_id)
                .collect(),
            protected_paths: Vec::new(),
            uncovered: None,
        })
    }
}

/// Classify captured output, falling back to a bounded inline preview when it
/// cannot be stored.
fn keep(bytes: &[u8], kind: ArtifactKind, artifacts: &Arc<dyn ArtifactStore>) -> ResultPayload {
    classify(bytes, kind, "text/plain", artifacts).unwrap_or_else(|error| {
        tracing::warn!(%error, "captured output could not be stored; keeping a preview");
        let text = String::from_utf8_lossy(bytes);
        let mut preview =
            crate::capability::truncate_on_char_boundary(&text, crate::capability::PREVIEW_BYTES)
                .to_owned();
        preview.push_str(&format!(
            "\n(the full output, {} bytes, could not be stored: {error})",
            bytes.len()
        ));
        ResultPayload::Inline { text: preview }
    })
}

const fn empty_end(status: ProcessStatus) -> ProcessEnd {
    ProcessEnd {
        by_person: false,
        limit_reached: None,
        status,
        exit_code: None,
        stdout_artifact_id: None,
        stderr_artifact_id: None,
    }
}

/// How much of the newest output is held once a stream has printed more than is
/// kept of it.
pub(crate) const NEWEST_BYTES: usize = 16 * 1024;

/// One stream's capture: what the supervisor keeps of it, across a stop. The
/// reading writes into it, and the supervisor takes from it once the reading
/// has ended or been given up on, so what was read before a timeout or a
/// cancellation is never lost with the reading.
#[derive(Debug)]
struct Captured {
    kept: Vec<u8>,
    /// The newest of what came once `kept` was full, for whoever asks what it
    /// printed last.
    newest: std::collections::VecDeque<u8>,
    total: u64,
    limit: usize,
    scrubber: crate::scrub::Scrubber,
    /// The scrubber has given up what it held: the stream's end was read,
    /// or the capture was taken.
    finished: bool,
}

/// A capture the reading and the supervisor share.
type SharedCapture = Arc<std::sync::Mutex<Captured>>;

impl Captured {
    fn shared(limit: usize, scrubber: crate::scrub::Scrubber) -> SharedCapture {
        Arc::new(std::sync::Mutex::new(Self {
            kept: Vec::new(),
            newest: std::collections::VecDeque::new(),
            total: 0,
            limit,
            scrubber,
            finished: false,
        }))
    }

    /// Keep `piece`, scrubbed, within the bound, counting it all.
    fn read(&mut self, piece: &[u8]) {
        let scrubbed = self.scrubber.feed(piece);
        self.keep(&scrubbed);
    }

    fn keep(&mut self, piece: &[u8]) {
        self.total += piece.len() as u64;
        if self.kept.len() < self.limit {
            let room = self.limit - self.kept.len();
            self.kept.extend_from_slice(&piece[..piece.len().min(room)]);
        }
        if self.kept.len() == self.limit {
            let from = piece.len().saturating_sub(NEWEST_BYTES);
            self.newest.extend(&piece[from..]);
            let over = self.newest.len().saturating_sub(NEWEST_BYTES);
            self.newest.drain(..over);
        }
    }

    /// What the scrubber still holds, given up: a value is replaced whole
    /// before the bound is applied, so the bound cuts only what the
    /// scrubber already let through. Once.
    fn finish(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        let rest = self.scrubber.finish();
        self.keep(&rest);
    }
}

/// The last of what `capture` has kept, at most `bytes` of it, from the start of a line where one
/// begins there.
fn latest(capture: &SharedCapture, bytes: usize) -> String {
    let capture = capture
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let kept: Vec<u8> = if capture.newest.is_empty() {
        let from = capture.kept.len().saturating_sub(bytes);
        capture.kept[from..].to_vec()
    } else {
        let from = capture.newest.len().saturating_sub(bytes);
        capture.newest.iter().skip(from).copied().collect()
    };
    let cut = capture.total > kept.len() as u64;
    String::from_utf8_lossy(crate::capability::dispatch::from_a_line(&kept, cut)).into_owned()
}

/// What `capture` kept, and how many bytes the stream produced in all:
/// finished first, so nothing the scrubber held back is lost when the
/// reading was given up on before the stream's end.
fn take_captured(capture: &SharedCapture) -> (Vec<u8>, u64) {
    let mut capture = capture
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    capture.finish();
    (std::mem::take(&mut capture.kept), capture.total)
}

/// Read on what a stopped process's pipes still hold, through `reading`,
/// for at most `bound` ([`STOPPED_DRAIN`]): until both reach their ends, which
/// they do at once once nothing in the sandbox is left to write, or the bound
/// passes, whichever is first. What was read either way is in the captures.
pub(crate) async fn drain_stopped(
    reading: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    bound: Duration,
) {
    if tokio::time::timeout(bound, reading).await.is_err() {
        tracing::warn!(
            seconds = bound.as_secs(),
            "a stopped process's output did not end once its sandbox had; what was read is kept"
        );
    }
}

/// Read a pipe to EOF into `into`, keeping at most its bound and counting
/// the rest.
///
/// Draining past the cap rather than stopping at it is deliberate: a child
/// whose pipe fills blocks forever and would be killed by the timeout instead
/// of finishing, which turns a chatty command into a cancelled one. The count
/// is kept so the summary can say what was dropped rather than quietly
/// presenting a prefix as the whole.
///
/// Every byte passes through the capture's scrubber first, so what is kept
/// and counted is the stream with its process's secrets replaced.
async fn capture(pipe: Option<impl tokio::io::AsyncRead + Unpin>, into: SharedCapture) {
    use tokio::io::AsyncReadExt as _;

    let lock = || {
        into.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let Some(mut pipe) = pipe else {
        lock().finish();
        return;
    };
    let mut buffer = [0u8; 8192];
    loop {
        match pipe.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(read) => lock().read(&buffer[..read]),
        }
    }
    lock().finish();
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt as _;

    // The drain's bound is two seconds.
    #[test]
    fn a_stopped_processs_pipes_are_read_on_for_two_seconds() {
        assert_eq!(STOPPED_DRAIN, Duration::from_secs(2));
    }

    // A pipe something outside the sandbox held open, which never ends, is read
    // on for the drain's bound and no longer, and what it held until then is
    // kept.
    #[tokio::test(start_paused = true)]
    async fn a_pipe_held_open_past_a_stop_is_read_for_its_bound_and_what_it_held_is_kept() {
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(b"before\n").await.unwrap();
        let out = Captured::shared(MAX_CAPTURED_OUTPUT_BYTES, crate::scrub::Scrubber::none());
        let mut reading = std::pin::pin!(capture(Some(reader), Arc::clone(&out)));
        let began = tokio::time::Instant::now();
        drain_stopped(reading.as_mut(), STOPPED_DRAIN).await;
        assert_eq!(began.elapsed(), STOPPED_DRAIN);
        assert_eq!(take_captured(&out), (b"before\n".to_vec(), 7));
        drop(writer);
    }

    // A pipe whose writers are gone, as a stopped sandbox's are, is read to its
    // end at once, never waiting out the bound.
    #[tokio::test(start_paused = true)]
    async fn a_pipe_whose_writers_are_gone_is_read_to_its_end_at_once() {
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(b"before\nafter\n").await.unwrap();
        drop(writer);
        let out = Captured::shared(MAX_CAPTURED_OUTPUT_BYTES, crate::scrub::Scrubber::none());
        let mut reading = std::pin::pin!(capture(Some(reader), Arc::clone(&out)));
        let began = tokio::time::Instant::now();
        drain_stopped(reading.as_mut(), STOPPED_DRAIN).await;
        assert!(began.elapsed() < STOPPED_DRAIN);
        assert_eq!(take_captured(&out).0, b"before\nafter\n");
    }

    // What a capture given up on at a stop holds is scrubbed, a value the
    // scrubber held back part way replaced too, and bounded, the rest counted.
    #[tokio::test(start_paused = true)]
    async fn what_a_capture_given_up_on_holds_is_scrubbed_and_bounded() {
        const VALUE: &[u8] = b"hunter2-is-the-value";
        let (mut writer, reader) = tokio::io::duplex(256);
        writer
            .write_all(b"one hunter2-is-the-value two hunter2-is")
            .await
            .unwrap();
        let out = Captured::shared(
            MAX_CAPTURED_OUTPUT_BYTES,
            crate::scrub::Scrubber::for_values([VALUE]),
        );
        let mut reading = std::pin::pin!(capture(Some(reader), Arc::clone(&out)));
        drain_stopped(reading.as_mut(), STOPPED_DRAIN).await;
        let (kept, _) = take_captured(&out);
        let kept = String::from_utf8_lossy(&kept).into_owned();
        assert!(kept.starts_with("one "), "{kept}");
        assert!(!kept.contains("hunter2"), "{kept}");
        assert!(
            kept.contains(&*String::from_utf8_lossy(crate::scrub::REDACTED)),
            "{kept}"
        );

        // What the scrubber held back, in case it began a value, is given
        // up as it was once it cannot: nothing of the stream is lost.
        let (mut writer, reader) = tokio::io::duplex(256);
        writer.write_all(b"the end: hun").await.unwrap();
        let held = Captured::shared(
            MAX_CAPTURED_OUTPUT_BYTES,
            crate::scrub::Scrubber::for_values([VALUE]),
        );
        let mut reading = std::pin::pin!(capture(Some(reader), Arc::clone(&held)));
        drain_stopped(reading.as_mut(), STOPPED_DRAIN).await;
        assert_eq!(take_captured(&held), (b"the end: hun".to_vec(), 12));
        drop(writer);

        let (mut writer, reader) = tokio::io::duplex(256);
        writer.write_all(&[b'x'; 100]).await.unwrap();
        let bounded = Captured::shared(16, crate::scrub::Scrubber::none());
        let mut reading = std::pin::pin!(capture(Some(reader), Arc::clone(&bounded)));
        drain_stopped(reading.as_mut(), STOPPED_DRAIN).await;
        assert_eq!(take_captured(&bounded), (vec![b'x'; 16], 100));
        drop(writer);
    }

    // What a process printed last is the newest of it, from a line's start, also
    // once it has printed more than is kept.
    #[test]
    fn what_was_printed_last_is_the_newest_of_it() {
        let capture = Captured::shared(16, crate::scrub::Scrubber::none());
        let mut printed = 0;
        for upto in [1, 200, 20_000] {
            while printed < upto {
                printed += 1;
                let line = format!("line {printed}\n");
                capture.lock().unwrap().keep(line.as_bytes());
            }
            let last = latest(&capture, 40);
            assert!(last.ends_with(&format!("line {upto}\n")), "{last}");
            assert!(last.starts_with("line ") && last.len() <= 40, "{last}");
        }
        assert_eq!(take_captured(&capture).0.len(), 16);
    }
}
