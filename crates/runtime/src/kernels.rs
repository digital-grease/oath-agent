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

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use oath_core::artifact::ArtifactKind;
use oath_core::capability::PolicySetting;
use oath_core::event::{
    DomainEvent, KernelEnded, KernelRestored, KernelSnapshotCreated, KernelStarted, NewEvent,
    StreamRef,
};
use oath_core::ids::{AgentId, EventId, PrincipalId, SessionId, TaskId, WorkspaceId};
use oath_core::kernel::{
    KernelEndReason, KernelSnapshot, KernelStatus, PythonKernel, SkipReason, SkippedVariable,
};
use oath_core::process::CommandLine;
use oath_core::sensitivity::RetentionClass;
use oath_core::time::Clock;
use oath_execution::python::kernel::{Kernel, KernelError, Restored};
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
    /// A note for the next result: what the restore brought back, or why it
    /// could not.
    pub restore_note: std::sync::Mutex<Option<String>>,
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
    pub(crate) async fn kernel_for(
        &self,
        owner: KernelOwner,
        access: WorkspaceAccess,
        caused_by: EventId,
    ) -> RuntimeResult<Arc<SessionKernel>> {
        let slot = self.slot(owner.session_id);
        let mut held = slot.lock().await;
        if let Some(existing) = held.as_ref() {
            if existing.kernel.has_ended() {
                // Its process ended without being asked.
                self.record_end(existing, KernelEndReason::Crashed);
                *held = None;
            } else if existing.access == access {
                return Ok(Arc::clone(existing));
            } else {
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
        let started = Arc::new(self.start(owner, access, caused_by).await?);
        *held = Some(Arc::clone(&started));
        Ok(started)
    }

    async fn start(
        &self,
        owner: KernelOwner,
        access: WorkspaceAccess,
        caused_by: EventId,
    ) -> RuntimeResult<SessionKernel> {
        let runtime = self.runtime(&owner).await?;
        let context = owner.context();
        let workspace_root = self.roots.path(owner.workspace_id).ok_or_else(|| {
            RuntimeError::Configuration("the session's workspace is not open on this host".into())
        })?;
        let channelled = self
            .supervisor
            .start_channelled(Launch {
                context: &context,
                access,
                workspace_root: &workspace_root,
                cwd: match access {
                    WorkspaceAccess::Hidden => oath_execution::sandbox::HOME_TARGET.to_owned(),
                    _ => oath_execution::sandbox::WORKSPACE_TARGET.to_owned(),
                },
                command: CommandLine {
                    program: runtime.sandbox_interpreter(),
                    args: Runtime::kernel_arguments(),
                },
                timeout: Duration::MAX,
                cancel: None,
                python_runtime: Some(runtime.dir.clone()),
                extensions: Vec::new(),
                // A kernel's launch is no operation's effect: the execution
                // that uses it is marked when its request is written.
                dispatch: None,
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
            package_fingerprint: kernel.hello().package_fingerprint.clone(),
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
            restore_note: std::sync::Mutex::new(None),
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

    /// The installed runtime, or one provisioned now if policy lets the host
    /// do that unasked.
    async fn runtime(&self, owner: &KernelOwner) -> RuntimeResult<Runtime> {
        let data_dir = self.data_dir.clone().ok_or_else(|| {
            RuntimeError::Python(python_error(
                "this host runs no Python: no data directory is set",
            ))
        })?;
        if let Some(runtime) = ManagedPython::new(&data_dir).installed() {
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
    pub(crate) async fn save(&self, session: &Arc<SessionKernel>) -> SaveReport {
        let report = self.save_held(session).await;
        if let Some(reason) = report.ended {
            let slot = self.slot(session.owner.session_id);
            let mut held = slot.lock().await;
            if held.as_ref().is_some_and(|k| Arc::ptr_eq(k, session)) {
                *held = None;
            }
            drop(held);
            session.kernel.stop().await;
            self.record_end(session, reason);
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
        let skipped: Vec<SkippedVariable> = saved
            .skipped
            .into_iter()
            .take(MAX_LISTED_NAMES)
            .map(Into::into)
            .collect();
        let snapshot = KernelSnapshot {
            id: self.writer.ids().next(),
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
        let record = &session.record;
        if let Err(error) = self.writer.commit(
            event_for(
                &session.owner,
                self.clock.now(),
                DomainEvent::KernelEnded(KernelEnded::new(record.id, reason)),
                None,
            ),
            vec![StateMutation::EndKernel {
                kernel_id: record.id,
                reason,
            }],
        ) {
            tracing::warn!(%error, "could not record kernel.ended");
        }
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

fn note(session: &SessionKernel, text: String) {
    *session
        .restore_note
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(text);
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
        KernelError::Unresponsive => Some(KernelEndReason::Unresponsive),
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
            ends_the_kernel(&KernelError::Unresponsive),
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
