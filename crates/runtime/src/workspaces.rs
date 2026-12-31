//! Workspace recovery at host start.
//!
//! One entry point, called by every host before it runs a session: the daemon
//! when it opens its state, and the CLI when it runs a session in-process. A
//! host that crashed part way through publishing a change set must not serve
//! a workspace with half of it applied, so a recovery that fails stops the
//! host from starting rather than being logged and passed over. Recovery fails
//! only for a journal it can neither complete nor undo: anything else it can
//! settle, it settles, and a view it cannot check this time is left for the
//! next start.

use std::path::Path;
use std::sync::Arc;

use oath_core::time::Clock;
use oath_execution::isolation::RecoveryReport;
use oath_store::artifact::ArtifactStore;
use oath_store::{Database, DeferredCause, EventWriter};

use crate::error::RuntimeResult;

/// Record every process a previous host left running as `LOST`: nothing
/// supervised it once its host stopped. Run when a host starts, before it
/// launches anything. Returns how many processes it recorded.
///
/// Kernels first: a kernel the previous host ran is ended `HOST_LOST`
/// before its process is recorded `LOST`, so the kernel's end is never later in
/// the ledger than its process's.
///
/// # Errors
///
/// Returns the store's error if the kernels or processes cannot be read.
pub fn recover_processes(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    cause: &DeferredCause,
    data_dir: &std::path::Path,
) -> RuntimeResult<usize> {
    let kernels = crate::kernels::recover_kernels(db, writer, clock, cause)?;
    if kernels > 0 {
        tracing::info!(
            count = kernels,
            "recorded kernels a previous host left as lost"
        );
    }
    let browsers = crate::browsers::recover(db, writer, clock, cause)?;
    if browsers > 0 {
        tracing::info!(
            count = browsers,
            "recorded browsers a previous host left as lost"
        );
    }
    let lost = oath_execution::background::recover_processes(db, writer, clock, cause)?;
    if !lost.is_empty() {
        tracing::info!(
            count = lost.len(),
            "recorded processes a previous host left as lost"
        );
    }
    // Each one's workspace walked, as its own end would have walked it,
    // what it created that its launch did not bind quarantined in the data
    // directory.
    oath_execution::background::recover_protected_paths(
        db,
        writer,
        clock,
        cause,
        &lost,
        &oath_execution::protected::Quarantine::in_data_dir(data_dir),
    )?;
    Ok(lost.len())
}

/// Reconcile interrupted publishes, mark views whose directories are gone,
/// and remove directories no live view owns, under `state_dir`, through a
/// service holding `required`, as every one the runtime builds does.
///
/// # Errors
///
/// Returns [`crate::RuntimeError::Workspace`] if recovery could not finish; a
/// journal it could not reconcile stays open for the next start.
pub fn recover_workspaces(
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<dyn Clock>,
    state_dir: &Path,
    cause: &DeferredCause,
    required: &crate::required_checks::VerifySettings,
) -> RuntimeResult<RecoveryReport> {
    let service = crate::required_checks::workspace_service(
        &db, &writer, &artifacts, &clock, state_dir, required,
    )
    .map_err(oath_execution::isolation::WorkspaceError::from)?;
    // A view made for a child's or an agent program's task whose admission its
    // host did not live to commit: a copy of the project nobody was given.
    for view in oath_store::repository::workspace::list_unadmitted_views(&db.reader()?)? {
        let by = oath_execution::isolation::Attribution {
            principal_id: oath_core::principal::LOCAL_USER,
            session_id: None,
            task_id: None,
            agent_id: None,
        };
        if let Err(error) = service.discard_caused(
            view.id,
            "its host stopped before the task it was made for was admitted",
            &by,
            cause.id()?,
        ) {
            tracing::warn!(%error, view = %view.id, "a view nobody was given could not be removed");
        }
    }
    let report = service.recover(cause)?;
    if report != RecoveryReport::default() {
        tracing::info!(
            completed = report.completed.len(),
            rolled_back = report.rolled_back.len(),
            lost = report.lost.len(),
            corrupt = report.corrupt.len(),
            unverified = report.unverified.len(),
            removed = report.removed_directories,
            "recovered workspaces"
        );
    }
    Ok(report)
}
