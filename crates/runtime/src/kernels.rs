//! Each session's persistent Python kernel.
//!
//! One kernel per session, started at its first Python execution and kept
//! while the host runs. What is recorded about it is recorded here: the
//! kernel's start (`kernel.started`, after its process's `process.started`),
//! each save of its namespace after an execution (`kernel.snapshot.created`),
//! the restore of the latest save into a kernel that starts later
//! (`kernel.restored`), and its end with why (`kernel.ended`).
//!
//! A kernel holds working state only. Losing one costs a restore: the next
//! execution starts another and gives it the latest save back.
//!
//! A person may restart a session's kernel, answered with a [`KernelRestarted`]:
//! the execution running is interrupted, the namespace saved, and the kernel ended
//! `REQUESTED`; or, asked for a clean one, the saved namespace is set aside
//! (`kernel.namespace.discarded`) and the next kernel restores none of it. The next
//! kernel starts at the next execution, as a replaced kernel's does.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use oath_core::artifact::{ArtifactKind, ContentDigest};
use oath_core::capability::PolicySetting;
use oath_core::event::{
    DomainEvent, KernelEnded, KernelNamespaceDiscarded, KernelRestored, KernelSnapshotCreated,
    KernelStarted, NewEvent, StreamRef,
};
use oath_core::ids::{
    AgentId, EventId, KernelId, KernelSnapshotId, OperationId, PrincipalId, SessionId, TaskId,
    WorkspaceId,
};
use oath_core::kernel::{
    KernelEndReason, KernelSnapshot, KernelStatus, PythonKernel, SkipReason, SkippedVariable,
};
use oath_core::kernel_environment::KernelEnvironment;
use oath_core::process::CommandLine;
use oath_core::sensitivity::RetentionClass;
use oath_core::time::Clock;
use oath_execution::python::kernel::{
    INTERRUPT_GRACE, Kernel, KernelError, Restored, SAVE_TIMEOUT,
};
use oath_execution::python::kernel_env::{
    KernelEnvironmentDir, KernelEnvironments, OnHost, SANDBOX_KERNEL_ENVIRONMENT,
    package_fingerprint,
};
use oath_execution::python::provision::{ManagedPython, Runtime};
use oath_execution::supervisor::Launch;
use oath_execution::{CapabilityContext, ProcessSupervisor, WorkspaceAccess};
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::kernel as kernel_repo;
use oath_store::{Database, DeferredCause, EventWriter, StateMutation};

use crate::error::{RuntimeError, RuntimeResult};

/// The most a saved namespace may hold.
///
/// **Provisional**. Durable values are meant to be small; large data belongs in
/// artifacts behind handles, and a variable past this is skipped `TOO_LARGE`,
/// saying so.
pub const MAX_SNAPSHOT_BYTES: u64 = 4 * 1024 * 1024;

/// How long a kernel asked to end has before it is ended. **Provisional.**
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// How long a person's restart waits, past the interrupt's own grace
/// ([`INTERRUPT_GRACE`]), for the execution it interrupted to be given up by
/// the turn running it.
///
/// **Provisional.** The turn hears the kernel's last frame, or gives the
/// kernel up as unresponsive when the grace ends, and steps aside at once;
/// one second more covers a host call told to stop that is still recording
/// its outcome. Past it the kernel is stopped without a save: for a plain
/// restart the latest save stands, and a clean one sets it aside.
///
/// The same second is added to [`SAVE_TIMEOUT`] when the restart finds an
/// execution whose code has finished, its turn saving the namespace or
/// recording what the code did: that turn is waited for as long as its save
/// may take, and never stopped part way.
const RESTART_SLACK: Duration = Duration::from_secs(1);

/// How long a person's restart waits for a host call the execution it
/// interrupts is making to be answered, before it counts the interrupt's
/// grace ([`Kernel::host_call_answered_within`]).
///
/// **Provisional**. A call told to stop is still awaited, so its operation is
/// recorded whole, and the code hears the interrupt only once it is answered. A
/// wait for a person or for a process answers at once; a join from code answers
/// once each child it runs has finished its turn, bounded by that child's wall
/// time, ten minutes by default
/// ([`crate::agents::DEFAULT_CHILD_WALL_TIME_MS`]), and the grace a child past
/// it is given to stop ([`crate::session::CHILD_STOP_GRACE`]). The restart
/// waits that long, so a plain restart during a join still saves the namespace;
/// past it, as for code that does not stop, the kernel is stopped without a
/// save. A child given a longer wall time than the default can outlast it.
const RESTART_CALL_WAIT: Duration =
    Duration::from_millis(crate::agents::DEFAULT_CHILD_WALL_TIME_MS)
        .saturating_add(crate::session::CHILD_STOP_GRACE);

/// Whose kernel, and against what.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KernelOwner {
    pub principal_id: PrincipalId,
    pub session_id: SessionId,
    pub agent_id: AgentId,
    pub task_id: TaskId,
    pub workspace_id: WorkspaceId,
}

impl KernelOwner {
    fn context(&self) -> CapabilityContext {
        CapabilityContext {
            principal_id: self.principal_id,
            agent_id: self.agent_id,
            task_id: self.task_id,
            session_id: self.session_id,
            workspace_id: self.workspace_id,
            operation: None,
        }
    }
}

/// A session's running kernel and its record.
#[derive(Debug)]
pub(crate) struct SessionKernel {
    pub record: PythonKernel,
    pub kernel: Kernel,
    /// Whose it is: what it was started for, and what its end is recorded
    /// against.
    pub owner: KernelOwner,
    /// The workspace view it was started with, fixed for its life.
    pub access: WorkspaceAccess,
    /// The digest of its folder's environment, mounted at its start and
    /// fixed for its life, or `None` for a kernel that sees the runtime's
    /// packages alone.
    pub environment: Option<ContentDigest>,
    /// A note for the next result: what the restore brought back, or why it
    /// could not.
    pub restore_note: std::sync::Mutex<Option<String>>,
    /// The execution running in it, and whether a person asked for it to be
    /// restarted: what a restart reads and waits on.
    in_use: tokio::sync::watch::Sender<KernelUse>,
}

/// What a session's kernel is doing, as a restart sees it.
#[derive(Debug, Clone, Copy, Default)]
struct KernelUse {
    /// The execution given the kernel, by its operation, until its turn is
    /// done with it: its code, then its save and its outcome.
    running: Option<OperationId>,
    /// Whether that execution's code is still running, from the moment it
    /// was given the kernel to the moment its turn reads, in the same step
    /// that clears this, whether a restart was asked for
    /// ([`InUse::finish`]). A restart that finds it so interrupts the code;
    /// one that finds the code finished interrupts nothing and waits for
    /// the turn to be done saving.
    executing: bool,
    /// A person's restart, once asked for: no execution begins in it then,
    /// since the restart holds its slot, and the one running is told.
    restart: Option<RestartAsked>,
    /// Whether the last execution to end left the kernel answering on its
    /// channel, so that it can be saved and asked to end.
    answered: bool,
    /// Whether the restart interrupted the execution that ended, as its
    /// turn read it: the code ended by the restart's interrupt, or the
    /// kernel lost while the restart waited. An execution whose code had
    /// finished before the turn read the restart was not, and its outcome
    /// stands; it is what the restart's answer names.
    interrupted: bool,
    /// Whether the turn's save of the namespace broke the kernel's channel,
    /// so that a restart waiting for that turn stops waiting and ends the
    /// kernel unsaved, rather than waiting for a turn that waits for it.
    broken: bool,
}

/// What a person's restart found running in a session's kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    /// No execution: the kernel is idle.
    Idle,
    /// An execution whose code still runs, which the restart interrupts.
    Executing(OperationId),
    /// An execution whose code has finished, its turn saving the namespace
    /// or recording the outcome: nothing to interrupt, and its outcome
    /// stands.
    Finishing(OperationId),
}

/// A person's restart, as the execution it interrupts is told of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RestartAsked {
    /// Whether they asked for a clean kernel, whose saved namespace is set
    /// aside.
    pub clean: bool,
}

impl SessionKernel {
    /// The person's restart, if one was asked for while this kernel served.
    pub(crate) fn restart_asked(&self) -> Option<RestartAsked> {
        self.in_use.borrow().restart
    }

    /// Mark a restart asked for, and say what it found running, in the one
    /// step a turn's [`InUse::finish`] also takes, so the two cannot race:
    /// an execution whose code still runs is the restart's to interrupt,
    /// and one whose code has finished is not.
    fn begin_restart(&self, clean: bool) -> Found {
        let mut found = Found::Idle;
        self.in_use.send_modify(|kernel_use| {
            kernel_use.restart = Some(RestartAsked { clean });
            found = match kernel_use.running {
                None => Found::Idle,
                Some(operation) if kernel_use.executing => Found::Executing(operation),
                Some(operation) => Found::Finishing(operation),
            };
        });
        found
    }

    /// Wait up to `limit` for the turn of the execution running to be done
    /// with the kernel, or to have broken it saving, returning what it
    /// left: `None` when it was not done in time.
    async fn stepped_aside_within(&self, limit: Duration) -> Option<KernelUse> {
        let mut watching = self.in_use.subscribe();
        match tokio::time::timeout(
            limit,
            watching.wait_for(|kernel_use| kernel_use.running.is_none() || kernel_use.broken),
        )
        .await
        {
            Ok(Ok(kernel_use)) => Some(*kernel_use),
            _ => None,
        }
    }

    /// Mark the kernel's channel broken by a save: whoever ends the kernel
    /// stops it, and a restart waiting for the turn stops waiting.
    fn broke(&self) {
        self.in_use
            .send_modify(|kernel_use| kernel_use.broken = true);
    }
}

/// An execution running in a session's kernel, from the moment it was given
/// the kernel to the moment its turn is done with it: what a person's
/// restart waits on. Dropped, the kernel is free; [`Self::finish`] says
/// whether the kernel answered to the end, which a drop without it does not
/// assume.
#[derive(Debug)]
pub(crate) struct InUse {
    session: Arc<SessionKernel>,
    answered: bool,
}

impl InUse {
    /// Say the execution's code has ended, and read whether a person asked
    /// for a restart, in one step with the restart's own reading of what it
    /// found ([`SessionKernel::begin_restart`]), so that the two agree on
    /// whether the code was interrupted.
    ///
    /// `answered` is whether the kernel still answered on its channel to the
    /// end, which an execution that returned did; `stopped_by_restart`,
    /// whether the code said the restart's interrupt ended it. A restart
    /// asked for before this interrupted the execution when the code said
    /// so or the kernel did not answer to the end; one whose code finished
    /// first, its last frame read before the interrupt reached it, was not
    /// interrupted, and its outcome stands. A restart asked for after this
    /// finds the code finished and interrupts nothing.
    pub(crate) fn finish(
        &mut self,
        answered: bool,
        stopped_by_restart: bool,
    ) -> Option<RestartAsked> {
        self.answered = answered;
        let mut restart = None;
        self.session.in_use.send_modify(|kernel_use| {
            kernel_use.executing = false;
            restart = kernel_use.restart;
            kernel_use.interrupted = restart.is_some() && (!answered || stopped_by_restart);
        });
        restart
    }

    /// Say the kernel no longer answers on its channel, its save having
    /// broken it after the code finished.
    pub(crate) fn broken(&mut self) {
        self.answered = false;
    }
}

impl Drop for InUse {
    fn drop(&mut self) {
        let answered = self.answered;
        self.session.in_use.send_modify(|kernel_use| {
            kernel_use.running = None;
            kernel_use.executing = false;
            kernel_use.answered = answered;
        });
    }
}

/// What a person's restart of a session's kernel did: its answer, which
/// `kernel.restart` carries to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelRestarted {
    /// The kernel it ended, `None` when this host ran none for the session.
    pub kernel_id: Option<KernelId>,
    /// The save it made before ending the kernel, if it made one.
    pub saved: Option<KernelSaved>,
    /// Whether the kernel was stopped without a save: it did not finish the
    /// execution it was interrupted in in time, or its turn's save broke
    /// it. For a plain restart the latest save then stands; a clean one
    /// sets it aside as [`Self::discarded`] says.
    pub stopped: bool,
    /// The save a clean restart set aside, with every save before it, if it
    /// set one aside. `None` for a plain restart, for a session that has
    /// saved nothing, and for one whose namespace was set aside already with
    /// nothing saved since, when a running kernel was still ended.
    pub discarded: Option<KernelSnapshotId>,
    /// The execution it interrupted, by its operation, if its code was
    /// still running when the restart reached it and the restart ended it;
    /// that execution ends `UNKNOWN`. `None` for an execution whose code
    /// had finished, whose outcome stands.
    pub interrupted: Option<OperationId>,
}

/// A restart's save of the namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelSaved {
    /// The save.
    pub snapshot_id: KernelSnapshotId,
    /// How many names it kept.
    pub kept: u64,
    /// How many it skipped, each with why in its record.
    pub skipped: u64,
}

/// A session's place in the host's kernels: empty, or holding its kernel.
///
/// Locked for as long as starting, restoring or replacing the kernel takes,
/// which is that session's business only; the map of slots is locked just
/// long enough to find one.
type Slot = Arc<tokio::sync::Mutex<Option<Arc<SessionKernel>>>>;

/// What a save says about itself, for the execution's result (a value that
/// could not be saved is always reported).
#[derive(Debug, Default)]
pub(crate) struct SaveReport {
    /// The save, when one was recorded.
    pub snapshot_id: Option<KernelSnapshotId>,
    /// How many names it kept.
    pub kept: u64,
    /// Names not saved, with why.
    pub skipped: Vec<SkippedVariable>,
    /// How many more names were not saved than are listed.
    pub unlisted: u64,
    /// Why nothing was saved, when nothing was.
    pub failure: Option<String>,
    /// Why the kernel was ended, when the failure was its: after a kernel's
    /// save fails part way its channel cannot be trusted. A store that failed
    /// leaves the kernel serving.
    pub ended: Option<KernelEndReason>,
}

/// Every session's kernel, on one host.
#[derive(Debug)]
pub(crate) struct PythonHost {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<dyn Clock>,
    supervisor: Arc<ProcessSupervisor>,
    roots: crate::roots::RootDirectories,
    data_dir: Option<PathBuf>,
    kernels: std::sync::Mutex<HashMap<SessionId, Slot>>,
}

impl PythonHost {
    pub(crate) fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        artifacts: Arc<dyn ArtifactStore>,
        clock: Arc<dyn Clock>,
        supervisor: Arc<ProcessSupervisor>,
        roots: crate::roots::RootDirectories,
        data_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            db,
            writer,
            artifacts,
            clock,
            supervisor,
            roots,
            data_dir,
            kernels: std::sync::Mutex::new(HashMap::new()),
        }
    }

    fn slot(&self, session_id: SessionId) -> Slot {
        let mut kernels = self
            .kernels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(kernels.entry(session_id).or_default())
    }

    /// The session's kernel, started, and restored from its latest save, if
    /// it has none running, or none running with `access`.
    ///
    /// A kernel's sandbox is fixed when it starts, and authority is decided
    /// where it is used: a kernel started under a workspace view the session's
    /// grants no longer give is replaced, its namespace saved first and
    /// restored into the new one, and ended `RESTARTED`. `caused_by` is the
    /// event that needed the kernel.
    ///
    /// The kernel is given to `execution` for as long as the returned
    /// [`InUse`] is held, marked while the session's slot is locked, so a
    /// person's restart either finds the execution running and interrupts
    /// it, or ends the kernel before the execution is given one.
    pub(crate) async fn kernel_for(
        &self,
        owner: KernelOwner,
        access: WorkspaceAccess,
        caused_by: EventId,
        execution: OperationId,
    ) -> RuntimeResult<(Arc<SessionKernel>, InUse)> {
        let slot = self.slot(owner.session_id);
        let mut held = slot.lock().await;
        // The folder's packages as a person last recorded them, read at
        // every execution: a daemon is not told of `oath python add`, and
        // the next execution of every session in the folder sees it.
        let recorded = self.recorded_environment(&owner);
        let mut wanted: Option<WantedEnvironment> = None;
        let mut packages_changed = false;
        if let Some(existing) = held.as_ref() {
            if existing.kernel.has_ended() {
                // Its process ended without being asked.
                self.record_end(existing, KernelEndReason::Crashed);
                *held = None;
            } else if existing.access == access
                && existing.environment.as_ref()
                    == recorded.as_ref().and_then(|r| r.digest.as_ref())
            {
                return Ok(Self::give(existing, execution));
            } else if existing.access == access
                && existing.environment
                    == wanted
                        .get_or_insert_with(|| self.wanted_environment(recorded.as_ref()))
                        .digest()
            {
                // The folder's record names an environment this host cannot
                // give, and the kernel runs without it, as it did.
                return Ok(Self::give(existing, execution));
            } else {
                // A changed view, or changed packages, replaces the kernel,
                // saved and restored into the next, ended `RESTARTED`.
                packages_changed = existing.access == access;
                let replaced = held.take().expect("present just above");
                let report = self.save_held(&replaced).await;
                match report.ended {
                    // Its save failed it: ended for that, and the latest save
                    // stands for the kernel that replaces it.
                    Some(reason) => {
                        replaced.kernel.stop().await;
                        self.record_end(&replaced, reason);
                    }
                    None => {
                        replaced.kernel.shutdown(SHUTDOWN_GRACE).await;
                        self.record_end(&replaced, KernelEndReason::Restarted);
                    }
                }
            }
        }
        let wanted = wanted.unwrap_or_else(|| self.wanted_environment(recorded.as_ref()));
        let started = Arc::new(self.start(owner, access, caused_by, &wanted).await?);
        if packages_changed {
            note(
                &started,
                "the folder's packages changed, so its kernel was replaced".to_owned(),
            );
        }
        *held = Some(Arc::clone(&started));
        Ok(Self::give(&started, execution))
    }

    /// The folder's current environment, if a person recorded one; one the
    /// store cannot give is none, said in the log.
    fn recorded_environment(&self, owner: &KernelOwner) -> Option<KernelEnvironment> {
        let read = self
            .db
            .reader()
            .map_err(RuntimeError::from)
            .and_then(|reader| {
                Ok(oath_store::repository::kernel_environment::current(
                    &reader,
                    owner.workspace_id,
                )?)
            });
        match read {
            Ok(record) => record,
            Err(error) => {
                tracing::warn!(%error, "the folder's packages could not be read");
                None
            }
        }
    }

    /// What a kernel starting now is given of `recorded`: its environment,
    /// when it is made for this runtime as recorded, or nothing and a note
    /// saying why. A kernel never waits for packages to be made: only a
    /// person's `oath python add` makes them.
    fn wanted_environment(&self, recorded: Option<&KernelEnvironment>) -> WantedEnvironment {
        let (Some(record), Some(data_dir)) = (recorded, self.data_dir.as_ref()) else {
            return WantedEnvironment::default();
        };
        let (Some(digest), Some(lock)) = (&record.digest, record.lock_artifact_id) else {
            return WantedEnvironment::default();
        };
        let why = match self.artifacts.get(lock) {
            Err(error) => format!("its lock could not be read ({error})"),
            Ok(bytes) => match KernelEnvironments::new(data_dir).on_host(digest, &bytes) {
                OnHost::Made(made) => {
                    return WantedEnvironment {
                        mount: Some(made),
                        lock: bytes,
                        note: None,
                    };
                }
                OnHost::OtherRuntime => "they were made for another Python runtime".to_owned(),
                OnHost::Missing => "their environment is missing on this host".to_owned(),
                OnHost::Altered => {
                    "their environment holds another list than was recorded".to_owned()
                }
            },
        };
        WantedEnvironment {
            mount: None,
            lock: Vec::new(),
            note: Some(format!(
                "the folder's packages ({}) were not given to this kernel: {why}; the person \
                 makes them again with `oath python add` in the folder",
                record.requirements.join(", ")
            )),
        }
    }

    /// Mark `session` as running `execution`, under its slot's lock.
    fn give(session: &Arc<SessionKernel>, execution: OperationId) -> (Arc<SessionKernel>, InUse) {
        session.in_use.send_modify(|kernel_use| {
            kernel_use.running = Some(execution);
            kernel_use.executing = true;
            kernel_use.interrupted = false;
        });
        (
            Arc::clone(session),
            InUse {
                session: Arc::clone(session),
                answered: false,
            },
        )
    }

    async fn start(
        &self,
        owner: KernelOwner,
        access: WorkspaceAccess,
        caused_by: EventId,
        wanted: &WantedEnvironment,
    ) -> RuntimeResult<SessionKernel> {
        let runtime = self.runtime(&owner).await?;
        let own;
        let wanted = match self.own_environment(wanted).await {
            None => wanted,
            Some(why) => {
                own = WantedEnvironment {
                    mount: None,
                    lock: Vec::new(),
                    note: Some(why),
                };
                &own
            }
        };
        let context = owner.context();
        let workspace_root = self.roots.path(owner.workspace_id).ok_or_else(|| {
            RuntimeError::Configuration("the session's workspace is not open on this host".into())
        })?;
        let channelled = self
            .supervisor
            .start_channelled(Launch {
                elevated: oath_execution::supervisor::Elevated::none(),
                context: &context,
                access,
                workspace_root: &workspace_root,
                cwd: match access {
                    WorkspaceAccess::Hidden => oath_execution::sandbox::HOME_TARGET.to_owned(),
                    _ => oath_execution::sandbox::WORKSPACE_TARGET.to_owned(),
                },
                command: CommandLine {
                    program: runtime.sandbox_interpreter(),
                    // The folder's packages after the runtime's on the
                    // path, so none can stand in for `oath` or IPython.
                    args: if wanted.mount.is_some() {
                        Runtime::kernel_arguments_with_environment()
                    } else {
                        Runtime::kernel_arguments()
                    },
                },
                timeout: Duration::MAX,
                cancel: None,
                python_runtime: Some(runtime.dir.clone()),
                // Read-only, at a fixed path; no host path in its spec.
                extensions: wanted
                    .mount
                    .iter()
                    .map(|made| {
                        oath_execution::sandbox::ExtensionMount::kernel_environment(
                            SANDBOX_KERNEL_ENVIRONMENT,
                            &made.dir,
                        )
                    })
                    .collect(),
                // A kernel's launch is no operation's effect: the execution
                // that uses it is marked when its request is written.
                dispatch: None,
                // Its root's classified paths bound read-only for its whole
                // life, no grant asked: code writes one through `oath.fs`,
                // under the file tools' own check.
                protection: oath_execution::protected::Protection::classified(
                    self.roots.classified(owner.workspace_id),
                ),
            })
            .await
            .map_err(|e| RuntimeError::Python(python_error(&e.to_string())))?;
        let process_id = channelled.process_id;
        let kernel = Kernel::connect(channelled)
            .await
            .map_err(|e| RuntimeError::Python(python_error(&e.to_string())))?;
        let record = PythonKernel {
            id: self.writer.ids().next(),
            session_id: owner.session_id,
            agent_id: owner.agent_id,
            workspace_id: owner.workspace_id,
            process_id,
            runtime_id: runtime.id.clone(),
            runtime_version: kernel.hello().runtime_version.clone(),
            // The runtime's packages and the folder's, which a changed
            // environment changes.
            package_fingerprint: package_fingerprint(
                &kernel.hello().package_fingerprint,
                wanted.digest().as_ref(),
            ),
            protocol_version: kernel.hello().protocol.clone(),
            restored_from_snapshot_id: None,
            status: KernelStatus::Running,
            started_at: self.clock.now(),
            ended_at: None,
            end_reason: None,
        };
        if let Err(error) = self.writer.commit(
            event_for(
                &owner,
                self.clock.now(),
                DomainEvent::KernelStarted(KernelStarted::from(&record)),
                Some(caused_by),
            ),
            vec![StateMutation::InsertKernel(Box::new(record.clone()))],
        ) {
            kernel.stop().await;
            return Err(error.into());
        }
        let started = SessionKernel {
            record,
            kernel,
            owner,
            access,
            environment: wanted.digest(),
            restore_note: std::sync::Mutex::new(wanted.note.clone()),
            in_use: tokio::sync::watch::channel(KernelUse::default()).0,
        };
        // A kernel whose restore broke its channel is ended, and nothing runs
        // in it: started empty instead, its first save would replace the
        // session's last good one (surfaced, never hidden).
        if let Err(error) = self.restore_latest(&started).await {
            started.kernel.stop().await;
            self.record_end(
                &started,
                ends_the_kernel(&error).unwrap_or(KernelEndReason::Crashed),
            );
            return Err(RuntimeError::Python(python_error(&format!(
                "the kernel could not be given the session's last save: {error}"
            ))));
        }
        Ok(started)
    }

    /// Why the environment `wanted` mounts is not given after all, if it is
    /// not: one found linked to `uv`'s cache is made again first, whole,
    /// before it is mounted, and one that cannot be is not mounted, failing
    /// closed.
    async fn own_environment(&self, wanted: &WantedEnvironment) -> Option<String> {
        let (Some(made), Some(data_dir)) = (wanted.mount.clone(), self.data_dir.clone()) else {
            return None;
        };
        let lock = wanted.lock.clone();
        let owned = tokio::task::spawn_blocking(move || {
            KernelEnvironments::new(&data_dir).own_for_mount(&made, &lock)
        })
        .await;
        let error = match owned {
            Ok(Ok(())) => return None,
            Ok(Err(error)) => error.to_string(),
            Err(error) => error.to_string(),
        };
        tracing::warn!(%error, "a folder's environment linked to uv's cache could not be made again");
        Some(format!(
            "the folder's packages were not given to this kernel: their environment may share \
             files with uv's cache, and could not be made again ({error}); the person makes them \
             again with `oath python add` in the folder"
        ))
    }

    /// The installed runtime, or one provisioned now if policy lets the host
    /// do that unasked.
    async fn runtime(&self, owner: &KernelOwner) -> RuntimeResult<Runtime> {
        let data_dir = self.data_dir.clone().ok_or_else(|| {
            RuntimeError::Python(python_error(
                "this host runs no Python: no data directory is set",
            ))
        })?;
        // Made again first, whole, when it is found linked to `uv`'s cache;
        // one that cannot be is not given.
        let dir = data_dir.clone();
        let installed =
            tokio::task::spawn_blocking(move || ManagedPython::new(&dir).installed_own())
                .await
                .map_err(|e| RuntimeError::Python(python_error(&e.to_string())))?
                .map_err(RuntimeError::Python)?;
        if let Some(runtime) = installed {
            return Ok(runtime);
        }
        let auto = oath_execution::setting::permits_or_not(
            &self.db,
            PolicySetting::PythonAutoInstall,
            oath_execution::setting::SettingContext {
                principal_id: owner.principal_id,
                session_id: Some(owner.session_id),
                task_id: Some(owner.task_id),
                workspace_id: Some(owner.workspace_id),
            },
        );
        if !auto {
            return Err(RuntimeError::Python(python_error(
                "the Python runtime is not installed, and policy does not let the host install it \
                 unasked; run `oath python install`",
            )));
        }
        tracing::info!("provisioning the managed Python runtime at first use");
        tokio::task::spawn_blocking(move || ManagedPython::new(&data_dir).install())
            .await
            .map_err(|e| RuntimeError::Python(python_error(&e.to_string())))?
            .map_err(RuntimeError::Python)
    }

    /// Give a kernel that just started the session's latest save back, the
    /// handles in it validated first. A save that cannot be read leaves the
    /// namespace empty, said with the next result; a kernel that fails the
    /// restore itself is the caller's to end.
    ///
    /// A fork that has saved nothing of its own starts from the save its
    /// parent's checkpoint at the cut names, by the same path and the same
    /// checks: a process handle is its own agent's, so none of the parent's
    /// holds, and an artifact handle holds when the fork's history, its
    /// lineage, references it. The parent's kernel and saves are only read.
    async fn restore_latest(&self, started: &SessionKernel) -> Result<(), KernelError> {
        let owner = &started.owner;
        let latest = match self.db.reader().map_err(RuntimeError::from).and_then(|r| {
            Ok(kernel_repo::starting_snapshot_for_session(
                &r,
                owner.session_id,
            )?)
        }) {
            Ok(Some(latest)) => latest,
            Ok(None) => return Ok(()),
            Err(error) => {
                note(
                    started,
                    format!("the saved namespace could not be read: {error}"),
                );
                return Ok(());
            }
        };
        let document = match self.artifacts.get(latest.artifact_id) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(error) => {
                note(
                    started,
                    format!("the saved namespace could not be read: {error}"),
                );
                return Ok(());
            }
        };
        let valid = self.valid_handles(owner, &document);
        match started.kernel.restore(&document, valid).await? {
            Restored {
                failure: Some(why), ..
            } => note(
                started,
                format!(
                    "a new kernel started with an empty namespace: the last save could not \
                     be read ({why})"
                ),
            ),
            restored => {
                let dropped: Vec<SkippedVariable> =
                    restored.dropped.into_iter().map(Into::into).collect();
                let committed = self.writer.commit(
                    event_for(
                        owner,
                        self.clock.now(),
                        DomainEvent::KernelRestored(KernelRestored::new(
                            started.record.id,
                            latest.id,
                            &restored.restored,
                            &dropped,
                        )),
                        None,
                    ),
                    vec![StateMutation::RestoreKernel {
                        kernel_id: started.record.id,
                        snapshot_id: latest.id,
                    }],
                );
                if let Err(error) = committed {
                    tracing::warn!(%error, "could not record kernel.restored");
                }
                let mut said = format!(
                    "a new kernel started; {} variable(s) restored from the last save",
                    restored.restored.len()
                );
                if !dropped.is_empty() {
                    said.push_str(&format!("; dropped: {}", listed(&dropped)));
                }
                note(started, said);
            }
        }
        Ok(())
    }

    /// The handles a saved document names that the host validates for
    /// `owner`, each by its kind's rule: a process this agent started; an
    /// artifact the session's events reference; a memory eligible in the
    /// session's scope now, whatever its status, so its history can still be
    /// read, and not forgotten; a child of this agent in this session, whatever
    /// its status, so its result can still be read; a task of this session that
    /// is this agent's or one of those children's; and a change set one of
    /// those children made.
    ///
    /// An allowlist, so it fails closed: a document the host cannot read, a
    /// handle it cannot parse as one kinds, a handle of another session's, or
    /// of something gone, yields nothing to restore it against, and every
    /// variable holding it is dropped `HANDLE_INVALID`.
    fn valid_handles(&self, owner: &KernelOwner, document: &str) -> Vec<(String, String)> {
        use oath_core::kernel::HostHandle;
        let Ok(reader) = self.db.reader() else {
            return Vec::new();
        };
        // This agent's children in this session, read once: what an agent,
        // task or change set handle is checked against.
        let children: Vec<oath_core::agent::AgentInstance> =
            oath_store::repository::agent::list_children(&reader, owner.agent_id)
                .unwrap_or_default()
                .into_iter()
                .filter(|child| child.session_id == owner.session_id)
                .collect();
        let situation = crate::memory::Origin {
            principal_id: owner.principal_id,
            project: Some(owner.workspace_id),
            session_id: Some(owner.session_id),
            task_id: Some(owner.task_id),
            agent_id: Some(owner.agent_id),
        }
        .situation();
        handles_in(document)
            .into_iter()
            .filter(|(kind, id)| match HostHandle::parse(kind, id) {
                Some(HostHandle::Process(id)) => oath_store::repository::process::get(&reader, id)
                    .ok()
                    .flatten()
                    .is_some_and(|p| p.owner_agent_id == Some(owner.agent_id)),
                Some(HostHandle::Artifact(id)) => {
                    oath_store::artifact::referenced_in_session(&reader, id, owner.session_id)
                        .unwrap_or(false)
                }
                Some(HostHandle::Memory(id)) => oath_store::repository::memory::get(&reader, id)
                    .ok()
                    .flatten()
                    .is_some_and(|memory| {
                        memory.forgotten_at.is_none() && memory.scope.eligible_in(&situation)
                    }),
                Some(HostHandle::Agent(id)) => children.iter().any(|child| child.id == id),
                Some(HostHandle::Task(id)) => oath_store::repository::task::get(&reader, id)
                    .ok()
                    .flatten()
                    .is_some_and(|task| {
                        task.session_id == owner.session_id
                            && task.assigned_agent_id.is_some_and(|agent| {
                                agent == owner.agent_id
                                    || children.iter().any(|child| child.id == agent)
                            })
                    }),
                Some(HostHandle::ChangeSet(id)) => {
                    oath_store::repository::changeset::get(&reader, id)
                        .ok()
                        .flatten()
                        .is_some_and(|changeset| {
                            children.iter().any(|child| {
                                child.workspace_id == Some(changeset.source_workspace_id)
                            })
                        })
                }
                None => false,
            })
            .collect()
    }

    /// Save the kernel's durable namespace and record it, and say what was not
    /// saved.
    ///
    /// A kernel whose save fails is ended: after a failure part way the
    /// channel cannot be trusted to be at a frame's start, and the latest
    /// save stands for the kernel the next execution starts. The report says
    /// so, for the execution's result.
    ///
    /// A kernel its slot no longer holds was taken by whoever is ending it,
    /// a person's restart waiting for this save among them, which then
    /// stops it and records its end; this neither stops it again nor
    /// records a second end.
    pub(crate) async fn save(&self, session: &Arc<SessionKernel>) -> SaveReport {
        let report = self.save_held(session).await;
        if let Some(reason) = report.ended {
            // Told first, so a restart holding the slot while it waits for
            // this turn stops waiting, and the slot is free for what follows.
            session.broke();
            let slot = self.slot(session.owner.session_id);
            let mut held = slot.lock().await;
            let ours = held.as_ref().is_some_and(|k| Arc::ptr_eq(k, session));
            if ours {
                *held = None;
            }
            drop(held);
            if ours {
                session.kernel.stop().await;
                self.record_end(session, reason);
            }
        }
        report
    }

    async fn save_held(&self, session: &SessionKernel) -> SaveReport {
        let failed = |why: String, ended: Option<KernelEndReason>| {
            tracing::warn!(%why, "the kernel's namespace could not be saved");
            SaveReport {
                failure: Some(why),
                ended,
                ..SaveReport::default()
            }
        };
        let saved = match session.kernel.snapshot(MAX_SNAPSHOT_BYTES).await {
            Ok(saved) => saved,
            Err(error) => {
                let reason = ends_the_kernel(&error).unwrap_or(KernelEndReason::Crashed);
                return failed(error.to_string(), Some(reason));
            }
        };
        let artifact = match self.artifacts.put(
            saved.document.as_bytes(),
            PutRequest::new(ArtifactKind::Blob, "application/json")
                .retention(RetentionClass::Durable),
        ) {
            Ok(artifact) => artifact,
            Err(error) => return failed(error.to_string(), None),
        };
        let unlisted = saved.unlisted;
        let kept = saved.variables.len() as u64;
        let skipped: Vec<SkippedVariable> = saved
            .skipped
            .into_iter()
            .take(MAX_LISTED_NAMES)
            .map(Into::into)
            .collect();
        let snapshot_id: KernelSnapshotId = self.writer.ids().next();
        let snapshot = KernelSnapshot {
            id: snapshot_id,
            kernel_id: session.record.id,
            session_id: session.owner.session_id,
            artifact_id: artifact.id,
            variables: saved.variables.into_iter().take(MAX_LISTED_NAMES).collect(),
            skipped: skipped.clone(),
            runtime_version: session.record.runtime_version.clone(),
            package_fingerprint: session.record.package_fingerprint.clone(),
            created_at: self.clock.now(),
        };
        if let Err(error) = self.writer.commit(
            event_for(
                &session.owner,
                self.clock.now(),
                DomainEvent::KernelSnapshotCreated(KernelSnapshotCreated::from(&snapshot)),
                None,
            ),
            vec![StateMutation::InsertKernelSnapshot(Box::new(snapshot))],
        ) {
            return failed(error.to_string(), None);
        }
        SaveReport {
            snapshot_id: Some(snapshot_id),
            kept,
            skipped,
            unlisted,
            failure: None,
            ended: None,
        }
    }

    /// End the session's kernel for `reason`, stopping it now rather than
    /// asking. For an unresponsive kernel, or one whose channel broke.
    pub(crate) async fn discard(&self, owner: &KernelOwner, reason: KernelEndReason) {
        let slot = self.slot(owner.session_id);
        let removed = slot.lock().await.take();
        if let Some(session) = removed {
            session.kernel.stop().await;
            self.record_end(&session, reason);
        }
    }

    /// End every kernel this host runs, each saved and then asked to end: the
    /// host is stopping.
    pub(crate) async fn shutdown(&self) {
        let slots: Vec<Slot> = self
            .kernels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain()
            .map(|(_, slot)| slot)
            .collect();
        for slot in slots {
            let Some(session) = slot.lock().await.take() else {
                continue;
            };
            if !session.kernel.has_ended() && self.save_held(&session).await.ended.is_none() {
                session.kernel.shutdown(SHUTDOWN_GRACE).await;
            } else {
                session.kernel.stop().await;
            }
            self.record_end(&session, KernelEndReason::Shutdown);
        }
    }

    /// End one session's kernel, saved and then asked to end, recorded as a
    /// host stopping records it: its session is closing.
    pub(crate) async fn close(&self, session_id: SessionId) {
        let slot = self
            .kernels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&session_id);
        let Some(slot) = slot else {
            return;
        };
        let Some(session) = slot.lock().await.take() else {
            return;
        };
        if !session.kernel.has_ended() && self.save_held(&session).await.ended.is_none() {
            session.kernel.shutdown(SHUTDOWN_GRACE).await;
        } else {
            session.kernel.stop().await;
        }
        self.record_end(&session, KernelEndReason::Shutdown);
    }

    fn record_end(&self, session: &SessionKernel, reason: KernelEndReason) {
        self.record_ending(session, KernelEnded::new(session.record.id, reason));
    }

    fn record_ending(&self, session: &SessionKernel, ended: KernelEnded) {
        let reason = ended.reason;
        if let Err(error) = self.writer.commit(
            event_for(
                &session.owner,
                self.clock.now(),
                DomainEvent::KernelEnded(ended),
                None,
            ),
            vec![StateMutation::EndKernel {
                kernel_id: session.record.id,
                reason,
            }],
        ) {
            tracing::warn!(%error, "could not record kernel.ended");
        }
    }

    /// Restart `session_id`'s kernel as `by`, its person, asked for a clean
    /// one or not. The caller has checked the session is `by`'s and has a
    /// kernel to restart: not archived, not deleted.
    ///
    /// An execution whose code still runs is interrupted
    /// (`KeyboardInterrupt`, then [`INTERRUPT_GRACE`]); the turn running it
    /// records it `UNKNOWN`, saying the person restarted the kernel. An
    /// execution whose code has finished, its turn saving the namespace or
    /// recording the outcome, is not interrupted: the restart waits for that
    /// turn as long as its save may take ([`SAVE_TIMEOUT`]), never stopping the
    /// kernel part way through it, and its outcome stands. Which of the two the
    /// restart found is read in one step with the turn's own reading of the
    /// restart ([`InUse::finish`]), so its answer and the execution's record
    /// agree.
    ///
    /// Once the turn has stepped aside, if the kernel still answers, the
    /// namespace is saved, unless `clean`, and the kernel is asked to end;
    /// one that did not end in time, or whose turn's save broke it, is
    /// stopped without a save. Either way it is ended `REQUESTED`, naming
    /// `by`, and so is one whose process ended after the restart reached
    /// it, the restart's own interrupt ending it among them: only a kernel
    /// whose process had already ended unasked when the restart reached it is
    /// ended `CRASHED`. With `clean` the latest save is set aside before the
    /// kernel ends ([`discard_namespace`]), which needs no running kernel. The
    /// next kernel starts at the session's next execution, restored by the
    /// latest-save rule. A restart starts nothing itself, and what the kernel's
    /// code started with `proc.start` goes on: those processes are the host's,
    /// not the kernel's sandbox's.
    ///
    /// The session's slot is held throughout, so no execution is given a
    /// kernel while this one ends, and the session never runs two.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a clean restart with no kernel
    /// running whose namespace was set aside already, nothing saved since,
    /// and the store's error if the discard cannot be recorded; a kernel
    /// running is ended before that error is returned.
    pub(crate) async fn restart(
        &self,
        session_id: SessionId,
        by: PrincipalId,
        clean: bool,
    ) -> RuntimeResult<KernelRestarted> {
        let slot = self.slot(session_id);
        let mut held = slot.lock().await;
        let Some(session) = held.take() else {
            return none_running(
                &self.db,
                &self.writer,
                self.clock.as_ref(),
                session_id,
                by,
                clean,
            );
        };
        if session.kernel.has_ended() {
            // Its process had ended unasked before the restart reached it:
            // nothing to interrupt, save or ask, the latest save stands,
            // and an execution in it is the turn's to record lost.
            self.record_end(&session, KernelEndReason::Crashed);
            let discarded = if clean {
                self.discard_for_restart(session_id, by)?
            } else {
                None
            };
            return Ok(KernelRestarted {
                kernel_id: Some(session.record.id),
                saved: None,
                stopped: false,
                discarded,
                interrupted: None,
            });
        }
        let (answered, interrupted) = match session.begin_restart(clean) {
            Found::Idle => (true, None),
            Found::Executing(operation) => {
                session.kernel.interrupt_for_restart();
                // The code hears the interrupt only once a call it is making
                // is answered: one still finishing after it was told to
                // stop, a join whose children finish their turns, is waited
                // for first, so the namespace can still be saved.
                session
                    .kernel
                    .host_call_answered_within(RESTART_CALL_WAIT)
                    .await;
                match session
                    .stepped_aside_within(INTERRUPT_GRACE + RESTART_SLACK)
                    .await
                {
                    Some(left) => (
                        left.answered && !left.broken,
                        left.interrupted.then_some(operation),
                    ),
                    // Still running: stopped below, and its turn then
                    // records it `UNKNOWN`.
                    None => (false, Some(operation)),
                }
            }
            Found::Finishing(_) => match session
                .stepped_aside_within(SAVE_TIMEOUT + RESTART_SLACK)
                .await
            {
                Some(left) => (left.answered && !left.broken, None),
                None => (false, None),
            },
        };
        // Its process ended once the restart reached it, the interrupt's
        // doing or not: the restart's act, recorded as it, with nothing
        // left to save or ask.
        let ended_itself = session.kernel.has_ended();
        let report = if answered && !clean && !ended_itself {
            Some(self.save_held(&session).await)
        } else {
            None
        };
        // Set aside before the kernel ends, so a host killed between the two
        // leaves the person's discard standing and the kernel recorded lost.
        let discarded = if clean {
            match self.discard_for_restart(session_id, by) {
                Ok(discarded) => discarded,
                Err(error) => {
                    if !ended_itself {
                        session.kernel.stop().await;
                    }
                    self.record_ending(&session, KernelEnded::requested(session.record.id, by));
                    return Err(error);
                }
            }
        } else {
            None
        };
        if clean {
            // Set aside, the kernel not yet ended (row).
            oath_core::failpoint!("kernel.namespace_discarded");
        }
        let saved_whole = report.as_ref().is_none_or(|report| report.ended.is_none());
        if ended_itself {
            // Nothing to ask or stop.
        } else if answered && saved_whole {
            session.kernel.shutdown(SHUTDOWN_GRACE).await;
        } else {
            session.kernel.stop().await;
        }
        self.record_ending(&session, KernelEnded::requested(session.record.id, by));
        drop(held);
        Ok(KernelRestarted {
            kernel_id: Some(session.record.id),
            saved: report.and_then(|report| {
                report.snapshot_id.map(|snapshot_id| KernelSaved {
                    snapshot_id,
                    kept: report.kept,
                    skipped: report.skipped.len() as u64 + report.unlisted,
                })
            }),
            stopped: !answered && !ended_itself,
            discarded,
            interrupted,
        })
    }

    /// A clean restart's discard with a kernel running: set aside already,
    /// with nothing saved since, is no error, since the kernel is still
    /// ended and the next starts as clean as asked.
    fn discard_for_restart(
        &self,
        session_id: SessionId,
        by: PrincipalId,
    ) -> RuntimeResult<Option<KernelSnapshotId>> {
        Ok(
            match discard_namespace(&self.db, &self.writer, self.clock.as_ref(), session_id, by)? {
                Discard::Recorded(snapshot_id) => Some(snapshot_id),
                Discard::NothingSaved | Discard::Already(_) => None,
            },
        )
    }
}

/// A restart where no kernel of the session runs on this host: a plain one
/// has nothing to do, and a clean one sets the namespace aside all the same,
/// so it works on a host whose kernels end with each command, and on one
/// that runs no Python.
///
/// # Errors
///
/// Returns [`RuntimeError::Refused`] for a clean restart whose namespace was
/// set aside already with nothing saved since, and the store's error.
pub(crate) fn none_running(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    session_id: SessionId,
    by: PrincipalId,
    clean: bool,
) -> RuntimeResult<KernelRestarted> {
    let discarded = if clean {
        match discard_namespace(db, writer, clock, session_id, by)? {
            Discard::Recorded(snapshot_id) => Some(snapshot_id),
            Discard::NothingSaved => None,
            Discard::Already(_) => return Err(already_discarded()),
        }
    } else {
        None
    };
    Ok(KernelRestarted {
        kernel_id: None,
        saved: None,
        stopped: false,
        discarded,
        interrupted: None,
    })
}

/// What setting a session's namespace aside did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Discard {
    /// The latest save, and every one before it, is set aside.
    Recorded(KernelSnapshotId),
    /// The session has saved nothing, its own or inherited: there is
    /// nothing to set aside, and the next kernel starts empty as it is.
    NothingSaved,
    /// The latest save was set aside already, and nothing saved since.
    Already(KernelSnapshotId),
}

/// The refusal of a second discard with nothing saved since: one already
/// made (`kernel_namespace_discards`' key).
fn already_discarded() -> RuntimeError {
    RuntimeError::Refused(
        "the session's saved namespace was set aside already, and nothing has been saved since; \
         the next kernel starts empty"
            .to_owned(),
    )
}

/// Set `session_id`'s saved namespace aside as `by` asked, a clean restart:
/// record `kernel.namespace.discarded` naming its latest save, its own or the
/// one its fork started from, so that the next kernel restores nothing saved at
/// or before it ([`kernel_repo::starting_snapshot_for_session`]). Nothing is
/// deleted: the saves stay as the session's artifacts. It needs no running
/// kernel, and a runtime checkpoint written after it names no save it set
/// aside.
///
/// # Errors
///
/// Returns the store's error; a save set aside already is
/// [`Discard::Already`], not an error, the store's key refusing it.
pub(crate) fn discard_namespace(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    session_id: SessionId,
    by: PrincipalId,
) -> RuntimeResult<Discard> {
    let Some(latest) = kernel_repo::last_save_for_session(&db.reader()?, session_id)? else {
        return Ok(Discard::NothingSaved);
    };
    let committed = writer.commit(
        NewEvent::builder(
            StreamRef::session(session_id),
            clock.now(),
            DomainEvent::KernelNamespaceDiscarded(KernelNamespaceDiscarded {
                session_id,
                snapshot_id: latest.id,
                discarded_by: by,
            }),
        )
        .principal(by)
        .session(session_id)
        .build(),
        vec![StateMutation::DiscardKernelNamespace {
            session_id,
            snapshot_id: latest.id,
            discarded_by: by,
        }],
    );
    match committed {
        Ok(_) => Ok(Discard::Recorded(latest.id)),
        Err(oath_store::StoreError::AlreadyExists { .. }) => Ok(Discard::Already(latest.id)),
        Err(error) => Err(error.into()),
    }
}

/// The most names a snapshot's record lists, saved or skipped, as the kernel
/// lists them. **Provisional**: the kernel's own bound, kept here because the
/// kernel runs the user's code and is not trusted to keep it.
const MAX_LISTED_NAMES: usize = 1000;

fn event_for(
    owner: &KernelOwner,
    at: oath_core::time::Timestamp,
    payload: DomainEvent,
    caused_by: Option<EventId>,
) -> NewEvent {
    let builder = NewEvent::builder(StreamRef::session(owner.session_id), at, payload)
        .principal(owner.principal_id)
        .session(owner.session_id)
        .task(owner.task_id)
        .agent(owner.agent_id)
        .workspace(owner.workspace_id);
    match caused_by {
        Some(event) => builder.caused_by(event),
        None => builder,
    }
    .build()
}

/// Skipped or dropped names, for a result: the first few, and how many.
pub(crate) fn listed(skipped: &[SkippedVariable]) -> String {
    const SHOWN: usize = 8;
    let mut names: Vec<String> = skipped
        .iter()
        .take(SHOWN)
        .map(|s| {
            let reason = match s.reason {
                SkipReason::NotDurable => "not durable",
                SkipReason::TooLarge => "too large",
                SkipReason::Unserializable => "unserializable",
                SkipReason::HandleInvalid => "handle not valid here",
            };
            format!("{} ({reason})", short(&s.name))
        })
        .collect();
    if skipped.len() > SHOWN {
        names.push(format!("and {} more", skipped.len() - SHOWN));
    }
    names.join(", ")
}

fn short(name: &str) -> String {
    match name.char_indices().nth(40) {
        Some((end, _)) => format!("{}…", &name[..end]),
        None => name.to_owned(),
    }
}

/// Record every kernel a predecessor left running as ended `HOST_LOST`: a
/// kernel does not outlive its host. Run when a host starts, before its
/// processes are recorded `LOST`, each end caused by `cause`, the host's
/// recovery.
///
/// # Errors
///
/// Returns the store's error if the kernels cannot be read.
pub fn recover_kernels(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    cause: &DeferredCause,
) -> RuntimeResult<usize> {
    let running = kernel_repo::list_running(&db.reader()?)?;
    let mut recorded = 0;
    for kernel in running {
        let event = NewEvent::builder(
            StreamRef::session(kernel.session_id),
            clock.now(),
            DomainEvent::KernelEnded(KernelEnded::new(kernel.id, KernelEndReason::HostLost)),
        )
        .session(kernel.session_id)
        .agent(kernel.agent_id)
        .workspace(kernel.workspace_id);
        let committed = writer.commit(
            match cause.id()? {
                Some(cause) => event.caused_by(cause),
                None => event,
            }
            .build(),
            vec![StateMutation::EndKernel {
                kernel_id: kernel.id,
                reason: KernelEndReason::HostLost,
            }],
        );
        match committed {
            Ok(_) => recorded += 1,
            Err(oath_store::StoreError::InvalidTransition { .. }) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(recorded)
}

/// The handles a saved document names, as `(kind, id)`: none when the host
/// cannot read it, which under the allowlist restores no handle at all.
fn handles_in(document: &str) -> Vec<(String, String)> {
    fn walk(value: &serde_json::Value, found: &mut Vec<(String, String)>) {
        match value {
            serde_json::Value::Object(map) => {
                if map.len() == 1
                    && let Some(handle) = map.get("$handle")
                {
                    let kind = handle.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                    let id = handle.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    found.push((kind.to_owned(), id.to_owned()));
                    return;
                }
                for value in map.values() {
                    walk(value, found);
                }
            }
            serde_json::Value::Array(items) => {
                for value in items {
                    walk(value, found);
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(document)
        && let Some(variables) = parsed.get("variables")
    {
        walk(variables, &mut found);
    }
    found
}

/// Add `text` to what the next result says of the kernel, after anything
/// said already.
fn note(session: &SessionKernel, text: String) {
    let mut said = session
        .restore_note
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *said = Some(match said.take() {
        Some(before) => format!("{before}; {text}"),
        None => text,
    });
}

/// What a kernel starting now is given of its folder's packages.
#[derive(Debug, Default)]
struct WantedEnvironment {
    /// The environment to mount, made for this runtime.
    mount: Option<KernelEnvironmentDir>,
    /// The list it was recorded with, which putting it in place again
    /// checks.
    lock: Vec<u8>,
    /// Why the folder's recorded packages are not given, when they are not.
    note: Option<String>,
}

impl WantedEnvironment {
    fn digest(&self) -> Option<ContentDigest> {
        self.mount.as_ref().map(|made| made.digest.clone())
    }
}

fn python_error(detail: &str) -> oath_execution::python::provision::ProvisionError {
    oath_execution::python::provision::ProvisionError::Failed {
        step: "starting the kernel",
        detail: detail.to_owned(),
    }
}

/// Whether `error` means the kernel must be replaced.
pub(crate) fn ends_the_kernel(error: &KernelError) -> Option<KernelEndReason> {
    match error {
        KernelError::Unresponsive { .. } => Some(KernelEndReason::Unresponsive),
        KernelError::Channel(_) | KernelError::Protocol(_) | KernelError::DidNotStart(_) => {
            Some(KernelEndReason::Crashed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kernel_is_ended_for_what_failed_it() {
        // The documentation reading's second finding: a save or a restore
        // that ran out of time is `UNRESPONSIVE`, not `CRASHED`.
        assert_eq!(
            ends_the_kernel(&KernelError::Unresponsive { partial: None }),
            Some(KernelEndReason::Unresponsive)
        );
        assert_eq!(
            ends_the_kernel(&KernelError::Protocol("too much".into())),
            Some(KernelEndReason::Crashed)
        );
    }

    #[test]
    fn a_documents_handles_are_found_wherever_they_sit() {
        let document = r#"{"format":"oath.kernel.snapshot/1","variables":{
            "server":{"$handle":{"kind":"process","id":"process_1"}},
            "logs":[{"$handle":{"kind":"artifact","id":"artifact_2"}}],
            "plain":{"$handle":"not a handle object", "other": 1},
            "n": 3}}"#;
        let mut found = handles_in(document);
        found.sort();
        assert_eq!(
            found,
            vec![
                ("artifact".to_owned(), "artifact_2".to_owned()),
                ("process".to_owned(), "process_1".to_owned())
            ]
        );
        assert!(handles_in("not json").is_empty());
    }
}
