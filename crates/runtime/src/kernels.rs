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
use oath_core::ids::{AgentId, PrincipalId, SessionId, TaskId, WorkspaceId};
use oath_core::kernel::{
    KernelEndReason, KernelSnapshot, KernelStatus, PythonKernel, SkippedVariable,
};
use oath_core::process::CommandLine;
use oath_core::sensitivity::RetentionClass;
use oath_core::time::Clock;
use oath_execution::python::kernel::{Kernel, KernelError};
use oath_execution::python::provision::{ManagedPython, Runtime};
use oath_execution::supervisor::Launch;
use oath_execution::{CapabilityContext, ProcessSupervisor, WorkspaceAccess};
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::kernel as kernel_repo;
use oath_store::{Database, EventWriter, StateMutation};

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
    /// A note for the next result: what the restore brought back, or why it
    /// could not.
    pub restore_note: std::sync::Mutex<Option<String>>,
}

/// Every session's kernel, on one host.
#[derive(Debug)]
pub(crate) struct PythonHost {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<dyn Clock>,
    supervisor: Arc<ProcessSupervisor>,
    workspace_root: PathBuf,
    data_dir: Option<PathBuf>,
    kernels: tokio::sync::Mutex<HashMap<SessionId, Arc<SessionKernel>>>,
}

impl PythonHost {
    pub(crate) fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        artifacts: Arc<dyn ArtifactStore>,
        clock: Arc<dyn Clock>,
        supervisor: Arc<ProcessSupervisor>,
        workspace_root: PathBuf,
        data_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            db,
            writer,
            artifacts,
            clock,
            supervisor,
            workspace_root,
            data_dir,
            kernels: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    /// The session's kernel, started, and restored from its latest save, if
    /// it has none running.
    pub(crate) async fn kernel_for(
        &self,
        owner: KernelOwner,
        access: WorkspaceAccess,
    ) -> RuntimeResult<Arc<SessionKernel>> {
        let mut kernels = self.kernels.lock().await;
        if let Some(existing) = kernels.get(&owner.session_id) {
            if !existing.kernel.has_ended() {
                return Ok(Arc::clone(existing));
            }
            // Its process ended without being asked: record why, then start
            // another.
            let lost = kernels
                .remove(&owner.session_id)
                .expect("present just above");
            self.record_end(&owner, &lost.record, KernelEndReason::Crashed);
        }
        let started = Arc::new(self.start(owner, access).await?);
        kernels.insert(owner.session_id, Arc::clone(&started));
        Ok(started)
    }

    async fn start(
        &self,
        owner: KernelOwner,
        access: WorkspaceAccess,
    ) -> RuntimeResult<SessionKernel> {
        let runtime = self.runtime(&owner).await?;
        let context = owner.context();
        let channelled = self
            .supervisor
            .start_channelled(Launch {
                context: &context,
                access,
                workspace_root: &self.workspace_root,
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
            self.event(
                &owner,
                DomainEvent::KernelStarted(KernelStarted::from(&record)),
            ),
            vec![StateMutation::InsertKernel(Box::new(record.clone()))],
        ) {
            kernel.stop().await;
            return Err(error.into());
        }
        let started = SessionKernel {
            record,
            kernel,
            restore_note: std::sync::Mutex::new(None),
        };
        self.restore_latest(&owner, &started).await;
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
    /// handles in it validated first. A failure leaves the namespace empty and
    /// is reported with the next result, never hidden.
    async fn restore_latest(&self, owner: &KernelOwner, started: &SessionKernel) {
        let latest = match self.db.reader().map_err(RuntimeError::from).and_then(|r| {
            Ok(kernel_repo::latest_snapshot_for_session(
                &r,
                owner.session_id,
            )?)
        }) {
            Ok(Some(latest)) => latest,
            Ok(None) => return,
            Err(error) => {
                note(
                    started,
                    format!("the saved namespace could not be read: {error}"),
                );
                return;
            }
        };
        let document = match self.artifacts.get(latest.artifact_id) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(error) => {
                note(
                    started,
                    format!("the saved namespace could not be read: {error}"),
                );
                return;
            }
        };
        let invalid = self.invalid_handles(owner, &document);
        match started.kernel.restore(&document, invalid).await {
            Ok(restored) => {
                let dropped: Vec<SkippedVariable> =
                    restored.dropped.into_iter().map(Into::into).collect();
                let committed = self.writer.commit(
                    self.event(
                        owner,
                        DomainEvent::KernelRestored(KernelRestored::new(
                            started.record.id,
                            latest.id,
                            &restored.restored,
                            &dropped,
                        )),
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
                    let names: Vec<String> = dropped
                        .iter()
                        .map(|d| format!("{} ({:?})", d.name, d.reason))
                        .collect();
                    said.push_str(&format!("; dropped: {}", names.join(", ")));
                }
                note(started, said);
            }
            Err(error) => note(
                started,
                format!("a new kernel started with an empty namespace: {error}"),
            ),
        }
    }

    /// The handles a saved document names that the host does not validate
    /// for `owner`: a process another agent started or nobody did, an artifact
    /// the session's events do not reference.
    fn invalid_handles(&self, owner: &KernelOwner, document: &str) -> Vec<(String, String)> {
        let Ok(reader) = self.db.reader() else {
            // Nothing can be validated, so nothing is.
            return handles_in(document);
        };
        handles_in(document)
            .into_iter()
            .filter(|(kind, id)| {
                let valid = match kind.as_str() {
                    "process" => id
                        .parse()
                        .ok()
                        .and_then(|id| {
                            oath_store::repository::process::get(&reader, id)
                                .ok()
                                .flatten()
                        })
                        .is_some_and(|p| p.owner_agent_id == owner.agent_id),
                    "artifact" => id.parse().ok().is_some_and(|id| {
                        oath_store::artifact::referenced_in_session(&reader, id, owner.session_id)
                            .unwrap_or(false)
                    }),
                    _ => false,
                };
                !valid
            })
            .collect()
    }

    /// Save the kernel's durable namespace and record it. A save that fails is
    /// logged: the execution happened, and the previous save stands.
    pub(crate) async fn save(&self, owner: &KernelOwner, session: &SessionKernel) {
        let saved = match session.kernel.snapshot(MAX_SNAPSHOT_BYTES).await {
            Ok(saved) => saved,
            Err(error) => {
                tracing::warn!(%error, "the kernel's namespace could not be saved");
                return;
            }
        };
        let artifact = match self.artifacts.put(
            saved.document.as_bytes(),
            PutRequest::new(ArtifactKind::Blob, "application/json")
                .retention(RetentionClass::Durable),
        ) {
            Ok(artifact) => artifact,
            Err(error) => {
                tracing::warn!(%error, "the kernel's namespace could not be stored");
                return;
            }
        };
        let snapshot = KernelSnapshot {
            id: self.writer.ids().next(),
            kernel_id: session.record.id,
            session_id: owner.session_id,
            artifact_id: artifact.id,
            variables: saved.variables,
            skipped: saved.skipped.into_iter().map(Into::into).collect(),
            runtime_version: session.record.runtime_version.clone(),
            package_fingerprint: session.record.package_fingerprint.clone(),
            created_at: self.clock.now(),
        };
        if let Err(error) = self.writer.commit(
            self.event(
                owner,
                DomainEvent::KernelSnapshotCreated(KernelSnapshotCreated::from(&snapshot)),
            ),
            vec![StateMutation::InsertKernelSnapshot(Box::new(snapshot))],
        ) {
            tracing::warn!(%error, "could not record kernel.snapshot.created");
        }
    }

    /// End the session's kernel for `reason`, stopping it now rather than
    /// asking. For an unresponsive kernel, or one whose channel broke.
    pub(crate) async fn discard(&self, owner: &KernelOwner, reason: KernelEndReason) {
        let removed = self.kernels.lock().await.remove(&owner.session_id);
        if let Some(session) = removed {
            session.kernel.stop().await;
            self.record_end(owner, &session.record, reason);
        }
    }

    /// End every kernel this host runs, each asked first: the host is
    /// stopping. Each was saved after its last execution.
    pub(crate) async fn shutdown(&self) {
        let sessions: Vec<Arc<SessionKernel>> =
            self.kernels.lock().await.drain().map(|(_, k)| k).collect();
        for session in sessions {
            session.kernel.shutdown(SHUTDOWN_GRACE).await;
            let record = &session.record;
            let committed = self.writer.commit(
                NewEvent::builder(
                    StreamRef::session(record.session_id),
                    self.clock.now(),
                    DomainEvent::KernelEnded(KernelEnded {
                        kernel_id: record.id,
                        reason: KernelEndReason::Shutdown,
                    }),
                )
                .session(record.session_id)
                .agent(record.agent_id)
                .workspace(record.workspace_id)
                .build(),
                vec![StateMutation::EndKernel {
                    kernel_id: record.id,
                    reason: KernelEndReason::Shutdown,
                }],
            );
            if let Err(error) = committed {
                tracing::warn!(%error, "could not record kernel.ended");
            }
        }
    }

    fn record_end(&self, owner: &KernelOwner, record: &PythonKernel, reason: KernelEndReason) {
        if let Err(error) = self.writer.commit(
            self.event(
                owner,
                DomainEvent::KernelEnded(KernelEnded {
                    kernel_id: record.id,
                    reason,
                }),
            ),
            vec![StateMutation::EndKernel {
                kernel_id: record.id,
                reason,
            }],
        ) {
            tracing::warn!(%error, "could not record kernel.ended");
        }
    }

    fn event(&self, owner: &KernelOwner, payload: DomainEvent) -> NewEvent {
        NewEvent::builder(
            StreamRef::session(owner.session_id),
            self.clock.now(),
            payload,
        )
        .principal(owner.principal_id)
        .session(owner.session_id)
        .task(owner.task_id)
        .agent(owner.agent_id)
        .workspace(owner.workspace_id)
        .build()
    }
}

/// Record every kernel a predecessor left running as ended `HOST_LOST`: a
/// kernel does not outlive its host. Run when a host starts, before its
/// processes are recorded `LOST`.
///
/// # Errors
///
/// Returns the store's error if the kernels cannot be read.
pub fn recover_kernels(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
) -> RuntimeResult<usize> {
    let running = kernel_repo::list_running(&db.reader()?)?;
    let mut recorded = 0;
    for kernel in running {
        let committed = writer.commit(
            NewEvent::builder(
                StreamRef::session(kernel.session_id),
                clock.now(),
                DomainEvent::KernelEnded(KernelEnded {
                    kernel_id: kernel.id,
                    reason: KernelEndReason::HostLost,
                }),
            )
            .session(kernel.session_id)
            .agent(kernel.agent_id)
            .workspace(kernel.workspace_id)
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

/// The handles a saved document names, as `(kind, id)`.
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
