//! The remote-task store.
//!
//! Owns `remote_tasks`: each task delegated to a remote agent, recorded before
//! its send leaves the host. What the remote agent names it arrives with the
//! answer to the send and never changes after; its state follows what the
//! remote agent reports until it ends, and an ended one changes no more.
//!
//! Each change reads the record, applies the change and checks the whole
//! record as the domain does before it is written, so a record the domain
//! would refuse is never stored, whatever the order of the writers.

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use oath_core::Timestamp;
use oath_core::ids::{RemoteTaskId, SessionId, TaskId};
use oath_core::remote_agent::{RemoteTask, RemoteTaskEnding, RemoteTaskState};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, opt_text,
    opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "remote_tasks";
const ENTITY: &str = "remote task";

const COLUMNS: &str = "id, integration_id, task_id, operation_id, requested_by_agent_id, \
                       session_id, remote_id, context_id, state, ending, created_at, \
                       updated_at, ended_at";

/// Record a remote task, before its send. Commits with
/// `remote_task.created`.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a malformed record,
/// [`StoreError::AlreadyExists`] if it, its task or its operation is
/// recorded, and [`StoreError::MissingReference`] if its integration, task,
/// operation, agent or session is not.
pub(crate) fn insert(tx: &Transaction<'_>, task: &RemoteTask) -> StoreResult<()> {
    task.validate()?;
    tx.execute(
        &format!(
            "INSERT INTO remote_tasks ({COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"
        ),
        params![
            task.id.to_string(),
            task.integration_id.to_string(),
            task.task_id.to_string(),
            task.operation_id.to_string(),
            task.requested_by_agent_id.to_string(),
            task.session_id.to_string(),
            task.remote_id,
            task.context_id,
            task.state.as_ref().map(enum_to_sql).transpose()?,
            task.ending.as_ref().map(enum_to_sql).transpose()?,
            task.created_at.to_rfc3339(),
            task.updated_at.to_rfc3339(),
            task.ended_at.map(|at| at.to_rfc3339()),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error(ENTITY, task.id.to_string(), e))
}

/// Record the state the remote agent reported at `now`, and its identities
/// for the task when this is the answer to its send. Commits with
/// `remote_task.updated`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown remote task,
/// [`StoreError::InvalidTransition`] for one that has ended or one whose
/// remote identity would change, and [`StoreError::Domain`] for a change
/// that leaves it malformed.
pub(crate) fn update(
    tx: &Transaction<'_>,
    remote_task_id: RemoteTaskId,
    state: RemoteTaskState,
    remote_id: Option<&str>,
    context_id: Option<&str>,
    now: Timestamp,
) -> StoreResult<()> {
    let mut task = existing(tx, remote_task_id)?;
    if task.ended_at.is_some() {
        return Err(invalid(&task, "updated"));
    }
    if let Some(remote_id) = remote_id {
        if task
            .remote_id
            .as_deref()
            .is_some_and(|known| known != remote_id)
        {
            return Err(invalid(&task, "named again"));
        }
        task.remote_id = Some(remote_id.to_owned());
    }
    if let Some(context_id) = context_id {
        if task
            .context_id
            .as_deref()
            .is_some_and(|known| known != context_id)
        {
            return Err(invalid(&task, "placed in another context"));
        }
        task.context_id = Some(context_id.to_owned());
    }
    task.state = Some(state);
    task.updated_at = now;
    write(tx, &task)
}

/// Record that the remote task ended at `now`, as `ending`, in `state` if
/// the remote agent reported one with it, named as `named` says when its
/// answer to the send already ended it. Commits with `remote_task.ended`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown remote task,
/// [`StoreError::InvalidTransition`] for one that has ended, and
/// [`StoreError::Domain`] for an ending its record contradicts.
pub(crate) fn end(
    tx: &Transaction<'_>,
    remote_task_id: RemoteTaskId,
    ending: RemoteTaskEnding,
    state: Option<RemoteTaskState>,
    named: Option<&(String, Option<String>)>,
    now: Timestamp,
) -> StoreResult<()> {
    let mut task = existing(tx, remote_task_id)?;
    if task.ended_at.is_some() {
        return Err(invalid(&task, "ended"));
    }
    if let Some((remote_id, context_id)) = named {
        if task
            .remote_id
            .as_deref()
            .is_some_and(|known| known != remote_id)
        {
            return Err(invalid(&task, "named again"));
        }
        task.remote_id = Some(remote_id.clone());
        task.context_id = context_id.clone().or(task.context_id);
    }
    if state.is_some() {
        task.state = state;
    }
    task.ending = Some(ending);
    task.ended_at = Some(now);
    task.updated_at = now;
    write(tx, &task)
}

fn existing(tx: &Transaction<'_>, remote_task_id: RemoteTaskId) -> StoreResult<RemoteTask> {
    get(tx, remote_task_id)?.ok_or_else(|| StoreError::NotFound {
        entity: ENTITY,
        id: remote_task_id.to_string(),
    })
}

fn invalid(task: &RemoteTask, target: &'static str) -> StoreError {
    StoreError::InvalidTransition {
        entity: ENTITY,
        id: task.id.to_string(),
        actual: match (task.ending, task.state) {
            (Some(ending), _) => format!("ended {}", word(&ending)),
            (None, Some(state)) => word(&state),
            (None, None) => "sent".to_owned(),
        },
        target,
    }
}

fn word<T: serde::Serialize>(value: &T) -> String {
    enum_to_sql(value).unwrap_or_else(|_| "unreadable".to_owned())
}

fn write(tx: &Transaction<'_>, task: &RemoteTask) -> StoreResult<()> {
    task.validate()?;
    tx.execute(
        "UPDATE remote_tasks
         SET remote_id = ?1, context_id = ?2, state = ?3, ending = ?4, updated_at = ?5,
             ended_at = ?6
         WHERE id = ?7",
        params![
            task.remote_id,
            task.context_id,
            task.state.as_ref().map(enum_to_sql).transpose()?,
            task.ending.as_ref().map(enum_to_sql).transpose()?,
            task.updated_at.to_rfc3339(),
            task.ended_at.map(|at| at.to_rfc3339()),
            task.id.to_string(),
        ],
    )?;
    Ok(())
}

/// One remote task.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(
    connection: &Connection,
    remote_task_id: RemoteTaskId,
) -> StoreResult<Option<RemoteTask>> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM remote_tasks WHERE id = ?1"),
            [remote_task_id.to_string()],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// The remote task the local task `task_id` carries the contract of.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn for_task(connection: &Connection, task_id: TaskId) -> StoreResult<Option<RemoteTask>> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM remote_tasks WHERE task_id = ?1"),
            [task_id.to_string()],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// The remote task its send's operation `operation_id` created.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn for_operation(
    connection: &Connection,
    operation_id: oath_core::ids::OperationId,
) -> StoreResult<Option<RemoteTask>> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM remote_tasks WHERE operation_id = ?1"),
            [operation_id.to_string()],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// A session's remote tasks, oldest first.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn for_session(connection: &Connection, session_id: SessionId) -> StoreResult<Vec<RemoteTask>> {
    list(
        connection,
        &format!(
            "SELECT {COLUMNS} FROM remote_tasks WHERE session_id = ?1 ORDER BY created_at, rowid"
        ),
        &session_id.to_string(),
    )
}

/// Every remote task not yet ended, in any session, oldest first: what a
/// host that starts settles or follows again.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn unended(connection: &Connection) -> StoreResult<Vec<RemoteTask>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM remote_tasks WHERE ended_at IS NULL ORDER BY created_at, rowid"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn list(connection: &Connection, sql: &str, key: &str) -> StoreResult<Vec<RemoteTask>> {
    let mut statement = connection.prepare(sql)?;
    let mut rows = statement.query([key])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<RemoteTask> {
    let state = opt_text(row, 8)?
        .map(|text| enum_from_sql(TABLE, "state", &text))
        .transpose()?;
    let ending = opt_text(row, 9)?
        .map(|text| enum_from_sql(TABLE, "ending", &text))
        .transpose()?;
    let task = RemoteTask {
        id: id_from_sql(TABLE, "id", &column::<String>(row, 0)?)?,
        integration_id: id_from_sql(TABLE, "integration_id", &column::<String>(row, 1)?)?,
        task_id: id_from_sql(TABLE, "task_id", &column::<String>(row, 2)?)?,
        operation_id: id_from_sql(TABLE, "operation_id", &column::<String>(row, 3)?)?,
        requested_by_agent_id: id_from_sql(
            TABLE,
            "requested_by_agent_id",
            &column::<String>(row, 4)?,
        )?,
        session_id: id_from_sql(TABLE, "session_id", &column::<String>(row, 5)?)?,
        remote_id: opt_text(row, 6)?,
        context_id: opt_text(row, 7)?,
        state,
        ending,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 10)?)?,
        updated_at: timestamp_from_sql(TABLE, "updated_at", &column::<String>(row, 11)?)?,
        ended_at: opt_timestamp_from_sql(TABLE, "ended_at", opt_text(row, 12)?)?,
    };
    task.validate()
        .map_err(|e| StoreError::corrupt(TABLE, "id", e))?;
    Ok(task)
}
