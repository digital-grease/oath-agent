//! The process store.
//!
//! Owns `processes`. A row is inserted at `RUNNING` by `process.started` and
//! moved to a terminal status by `process.ended`, in the same commits as those
//! events. `STARTING` is never stored: a launch the host refuses registers
//! nothing.
//!
//! No PID is stored. A stored PID is not a durable process identity, so there
//! is no column one could be mistaken for.

use rusqlite::{Connection, Transaction, params};

use oath_core::Timestamp;
use oath_core::ids::{
    AgentId, ArtifactId, OperationId, ProcessId, SandboxId, SessionId, TaskId, WorkspaceId,
};
use oath_core::process::{LimitReached, Process, ProcessStatus, SupervisorIdentity};
use oath_core::sandbox::{SyscallFilter, SyscallFilterName};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "processes";
const ENTITY: &str = "process";

const COLUMNS: &str = "id, owner_agent_id, task_id, workspace_id, sandbox_id, operation_id, \
     command, lifecycle_class, supervisor_backend, supervisor_identity_backend, \
     supervisor_identity_handle, status, started_at, ended_at, stdout_artifact_id, \
     stderr_artifact_id, exit_code, plugin_instance_id, limit_reached, \
     applied_syscall_filter_name, applied_syscall_filter_version, by_person";

/// How a process ended, as `process.ended` records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessEnd {
    /// `EXITED`, `FAILED` or `CANCELLED`, or `LOST` for one a host found its
    /// predecessor left.
    pub status: ProcessStatus,
    /// The exit code, when it exited on its own.
    pub exit_code: Option<i32>,
    /// Captured stdout, when it became an artifact.
    pub stdout_artifact_id: Option<ArtifactId>,
    /// Captured stderr, likewise.
    pub stderr_artifact_id: Option<ArtifactId>,
    /// Which cgroup limit it reached, if any (migration 0035).
    pub limit_reached: Option<LimitReached>,
    /// Whether its session's person stopped it (migration 0066).
    pub by_person: bool,
}

/// Record a process.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] if it is already stored, and
/// [`StoreError::MissingReference`] if its task, sandbox, operation or an
/// output artifact is not.
pub(crate) fn insert(tx: &Transaction<'_>, process: &Process) -> StoreResult<()> {
    let (identity_backend, identity_handle) = match &process.supervisor_identity {
        Some(identity) => (
            Some(identity.backend.as_str()),
            Some(identity.handle.as_str()),
        ),
        None => (None, None),
    };
    process.validate()?;
    let (filter_name, filter_version) = match &process.applied_syscall_filter {
        Some(filter) => (Some(enum_to_sql(&filter.name)?), Some(filter.version)),
        None => (None, None),
    };
    let result = tx.execute(
        &format!(
            "INSERT INTO processes ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, \
             ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)"
        ),
        params![
            process.id.to_string(),
            process.owner_agent_id.map(|id| id.to_string()),
            process.task_id.map(|id| id.to_string()),
            process.workspace_id.map(|id| id.to_string()),
            process.sandbox_id.to_string(),
            process.operation_id.map(|id| id.to_string()),
            json_to_sql(TABLE, "command", &process.command)?,
            enum_to_sql(&process.lifecycle_class)?,
            process
                .supervisor_backend
                .map(|b| enum_to_sql(&b))
                .transpose()?,
            identity_backend,
            identity_handle,
            enum_to_sql(&process.status)?,
            process.started_at.to_rfc3339(),
            process.ended_at.map(|at| at.to_rfc3339()),
            process.stdout_artifact_id.map(|id| id.to_string()),
            process.stderr_artifact_id.map(|id| id.to_string()),
            process.exit_code,
            process.plugin_instance_id.map(|id| id.to_string()),
            process.limit_reached.map(|l| enum_to_sql(&l)).transpose()?,
            filter_name,
            filter_version,
            process.by_person,
        ],
    );
    result
        .map(|_| ())
        .map_err(|e| classify_insert_error(ENTITY, process.id.to_string(), e))
}

/// Move a live process to a terminal status, stamped with `ended_at`, and
/// return the sandbox it ran in.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] if it is not stored,
/// [`StoreError::InvalidTransition`] if it has already ended or `end.status`
/// is not terminal, and [`StoreError::MissingReference`] if an output artifact
/// is not stored.
pub(crate) fn end(
    tx: &Transaction<'_>,
    process_id: ProcessId,
    end: &ProcessEnd,
    ended_at: Timestamp,
) -> StoreResult<SandboxId> {
    let id = process_id.to_string();
    if !end.status.is_terminal() {
        return Err(StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual: "RUNNING".to_owned(),
            target: "a terminal status",
        });
    }
    let changed = tx
        .execute(
            "UPDATE processes
             SET status = ?1, ended_at = ?2, exit_code = ?3, stdout_artifact_id = ?4,
                 stderr_artifact_id = ?5, limit_reached = ?6, by_person = ?7
             WHERE id = ?8 AND ended_at IS NULL",
            params![
                enum_to_sql(&end.status)?,
                ended_at.to_rfc3339(),
                end.exit_code,
                end.stdout_artifact_id.map(|a| a.to_string()),
                end.stderr_artifact_id.map(|a| a.to_string()),
                end.limit_reached.map(|l| enum_to_sql(&l)).transpose()?,
                end.by_person,
                &id,
            ],
        )
        .map_err(|e| classify_insert_error(ENTITY, id.clone(), e))?;
    let row: Option<(String, String)> = {
        let mut statement = tx.prepare("SELECT status, sandbox_id FROM processes WHERE id = ?1")?;
        let mut rows = statement.query([&id])?;
        match rows.next()? {
            Some(row) => Some((column(row, 0)?, column(row, 1)?)),
            None => None,
        }
    };
    let Some((status, sandbox_id)) = row else {
        return Err(StoreError::NotFound { entity: ENTITY, id });
    };
    if changed != 1 {
        return Err(StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual: status,
            target: "a terminal status",
        });
    }
    id_from_sql(TABLE, "sandbox_id", &sandbox_id)
}

/// Read one process.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(connection: &Connection, process_id: ProcessId) -> StoreResult<Option<Process>> {
    let mut statement =
        connection.prepare(&format!("SELECT {COLUMNS} FROM processes WHERE id = ?1"))?;
    let mut rows = statement.query([process_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// Every process an operation ran, oldest first.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_for_operation(
    connection: &Connection,
    operation_id: OperationId,
) -> StoreResult<Vec<Process>> {
    list_where(connection, "operation_id", &operation_id.to_string())
}

/// Every process run on `task_id`, oldest first.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_for_task(connection: &Connection, task_id: TaskId) -> StoreResult<Vec<Process>> {
    list_where(connection, "task_id", &task_id.to_string())
}

/// What was run on `task_id` in the view `view`, oldest first, for a verdict to rest on: every
/// process, and the checks of each page as a run of `browser` that exited 0 where all held.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn runs_for_task(
    connection: &Connection,
    task_id: TaskId,
    view: oath_core::ids::WorkspaceId,
) -> StoreResult<Vec<Process>> {
    let mut runs = list_for_task(connection, task_id)?;
    for (checks, browser) in super::browser::checks_for_task(connection, task_id)? {
        let Some(browser) = get(connection, browser)? else {
            continue;
        };
        runs.push(Process {
            operation_id: Some(checks.operation_id),
            workspace_id: Some(view),
            command: oath_core::process::CommandLine {
                program: oath_core::browser::CHECKS.to_owned(),
                args: vec![checks.page],
            },
            status: oath_core::process::ProcessStatus::Exited,
            started_at: checks.checked_at,
            ended_at: Some(checks.checked_at),
            exit_code: Some(i32::from(!checks.held)),
            stdout_artifact_id: None,
            stderr_artifact_id: None,
            ..browser
        });
    }
    runs.sort_by_key(|run| run.started_at);
    Ok(runs)
}

/// Every process recorded as not yet ended, oldest first: what a host that
/// starts finds its predecessor left, to be recorded `LOST`.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_unended(connection: &Connection) -> StoreResult<Vec<Process>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM processes WHERE ended_at IS NULL ORDER BY started_at, id"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// A session's agents' processes not yet ended, oldest first, reached
/// through their tasks, since a process names its task and not its session:
/// what a client's snapshot lists. A plugin's run's process belongs to no
/// session and is never among them.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_unended_for_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Vec<Process>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM processes
         WHERE ended_at IS NULL
           AND task_id IN (SELECT id FROM tasks WHERE session_id = ?1)
         ORDER BY started_at, id"
    ))?;
    let mut rows = statement.query([session_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// What the tool that keeps a program running records its operations as: what tells one from a
/// command, a kernel and a server.
const KEEPS: &str = "process.start";

/// The programs a session's agents keep running in the background, oldest first, and after them
/// the latest `ended` of those that have ended, newest first.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn kept_for_session(
    connection: &Connection,
    session_id: SessionId,
    ended: u32,
) -> StoreResult<Vec<Process>> {
    let mut out = Vec::new();
    for (which, limit) in [
        ("ended_at IS NULL ORDER BY started_at, id", -1),
        (
            "ended_at IS NOT NULL ORDER BY ended_at DESC, id DESC",
            i64::from(ended),
        ),
    ] {
        let mut statement = connection.prepare(&format!(
            "SELECT {COLUMNS} FROM processes
             WHERE task_id IN (SELECT id FROM tasks WHERE session_id = ?1)
               AND operation_id IN (SELECT id FROM operations WHERE kind = ?2)
               AND {which} LIMIT ?3"
        ))?;
        let mut rows = statement.query(params![session_id.to_string(), KEEPS, limit])?;
        while let Some(row) = rows.next()? {
            out.push(from_row(row)?);
        }
    }
    Ok(out)
}

/// A program an agent keeps, or kept, running in the background, and the session it is of; none
/// for any other process.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn kept(
    connection: &Connection,
    process_id: ProcessId,
) -> StoreResult<Option<(Process, SessionId)>> {
    let mut statement = connection.prepare(
        "SELECT tasks.session_id FROM processes
         JOIN tasks ON tasks.id = processes.task_id
         JOIN operations ON operations.id = processes.operation_id
         WHERE processes.id = ?1 AND operations.kind = ?2",
    )?;
    let mut rows = statement.query([process_id.to_string(), KEEPS.to_owned()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let session = id_from_sql::<SessionId>("tasks", "session_id", &column::<String>(row, 0)?)?;
    Ok(get(connection, process_id)?.map(|process| (process, session)))
}

fn list_where(connection: &Connection, key: &str, value: &str) -> StoreResult<Vec<Process>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM processes WHERE {key} = ?1 ORDER BY started_at, id"
    ))?;
    let mut rows = statement.query([value])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<Process> {
    let supervisor_identity = match (opt_text(row, 9)?, opt_text(row, 10)?) {
        (Some(backend), Some(handle)) => Some(SupervisorIdentity { backend, handle }),
        (None, None) => None,
        _ => {
            return Err(StoreError::corrupt(
                TABLE,
                "supervisor_identity_backend",
                "a supervisor identity has both halves or neither",
            ));
        }
    };
    let applied_syscall_filter = match (opt_text(row, 19)?, column::<Option<i64>>(row, 20)?) {
        (Some(name), Some(version)) => Some(SyscallFilter {
            name: enum_from_sql::<SyscallFilterName>(TABLE, "applied_syscall_filter_name", &name)?,
            version: u32::try_from(version).map_err(|_| {
                StoreError::corrupt(
                    TABLE,
                    "applied_syscall_filter_version",
                    "a filter's version is a positive 32-bit number",
                )
            })?,
        }),
        (None, None) => None,
        _ => {
            return Err(StoreError::corrupt(
                TABLE,
                "applied_syscall_filter_name",
                "an applied filter has its name and its version, or neither",
            ));
        }
    };
    Ok(Process {
        id: id_from_sql::<ProcessId>(TABLE, "id", &column::<String>(row, 0)?)?,
        owner_agent_id: opt_id_from_sql::<AgentId>(TABLE, "owner_agent_id", opt_text(row, 1)?)?,
        task_id: opt_id_from_sql::<TaskId>(TABLE, "task_id", opt_text(row, 2)?)?,
        workspace_id: opt_id_from_sql::<WorkspaceId>(TABLE, "workspace_id", opt_text(row, 3)?)?,
        plugin_instance_id: opt_id_from_sql(TABLE, "plugin_instance_id", opt_text(row, 17)?)?,
        sandbox_id: id_from_sql::<SandboxId>(TABLE, "sandbox_id", &column::<String>(row, 4)?)?,
        operation_id: opt_id_from_sql(TABLE, "operation_id", opt_text(row, 5)?)?,
        command: json_from_sql(TABLE, "command", &column::<String>(row, 6)?)?,
        lifecycle_class: enum_from_sql(TABLE, "lifecycle_class", &column::<String>(row, 7)?)?,
        supervisor_backend: opt_text(row, 8)?
            .map(|raw| enum_from_sql(TABLE, "supervisor_backend", &raw))
            .transpose()?,
        supervisor_identity,
        status: enum_from_sql(TABLE, "status", &column::<String>(row, 11)?)?,
        started_at: timestamp_from_sql(TABLE, "started_at", &column::<String>(row, 12)?)?,
        ended_at: opt_timestamp_from_sql(TABLE, "ended_at", opt_text(row, 13)?)?,
        stdout_artifact_id: opt_id_from_sql(TABLE, "stdout_artifact_id", opt_text(row, 14)?)?,
        stderr_artifact_id: opt_id_from_sql(TABLE, "stderr_artifact_id", opt_text(row, 15)?)?,
        exit_code: column(row, 16)?,
        limit_reached: opt_text(row, 18)?
            .map(|raw| enum_from_sql(TABLE, "limit_reached", &raw))
            .transpose()?,
        applied_syscall_filter,
        by_person: column(row, 21)?,
    })
}
