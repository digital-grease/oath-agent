//! The task store.
//!
//! (both `LOCKED`): this table is the shared durable coordination truth. An
//! agent must not reconstruct operational state from natural-language
//! transcript, and agent working memory must never become a second
//! authoritative source for it, so a task's objective, deliverable, success
//! criteria, and lifecycle state are read from here rather than recovered from
//! what was said about them.

use rusqlite::{Connection, Transaction, params};

use oath_core::Timestamp;
use oath_core::ids::{AgentId, SessionId, TaskId};
use oath_core::task::{Task, TaskStatus};

use super::{
    apply_versioned_update, classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql,
    json_from_sql, json_to_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql,
    timestamp_from_sql, u64_from_sql, u64_to_sql,
};
use crate::error::StoreResult;

const TABLE: &str = "tasks";
const ENTITY: &str = "task";

const COLUMNS: &str = "id, session_id, parent_task_id, assigned_agent_id, objective, \
                       deliverable, success_criteria, status, created_at, updated_at, \
                       completed_at, version";

/// Insert a new task.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if the task is already recorded, and
/// [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn insert(tx: &Transaction<'_>, task: &Task) -> StoreResult<()> {
    let result = tx.execute(
        "INSERT INTO tasks (id, session_id, parent_task_id, assigned_agent_id, objective,
                            deliverable, success_criteria, status, created_at, updated_at,
                            completed_at, version)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            task.id.to_string(),
            task.session_id.to_string(),
            task.parent_task_id.map(|id| id.to_string()),
            task.assigned_agent_id.map(|id| id.to_string()),
            task.objective,
            task.deliverable,
            json_to_sql(TABLE, "success_criteria", &task.success_criteria)?,
            enum_to_sql(&task.status)?,
            task.created_at.to_rfc3339(),
            task.updated_at.to_rfc3339(),
            task.completed_at.map(|at| at.to_rfc3339()),
            u64_to_sql(TABLE, "version", task.version)?,
        ],
    );
    match result {
        Ok(_) => Ok(()),
        Err(e) => Err(classify_insert_error(ENTITY, task.id.to_string(), e)),
    }
}

/// Change a task's status, checking the caller's expected version.
///
/// `completed_at` is only honoured for a terminal status; a caller that has a
/// more precise finish time than `now` (the moment a result actually landed,
/// rather than the moment it was recorded) passes it here.
///
/// # Errors
///
/// Returns [`crate::StoreError::VersionConflict`] if another writer moved first, and
/// [`crate::StoreError::NotFound`] if the task does not exist.
pub(crate) fn set_status(
    tx: &Transaction<'_>,
    task_id: TaskId,
    status: TaskStatus,
    expected_version: u64,
    now: Timestamp,
    completed_at: Option<Timestamp>,
) -> StoreResult<u64> {
    let id = task_id.to_string();
    // `completed_at` is derived from `status` rather than set independently, so
    // the row cannot claim to be unfinished while carrying a finish time, or
    // finished without one. That matters because this table is the coordination
    // truth: a reader must be able to trust the pair.
    let completed_at = status.is_terminal().then(|| completed_at.unwrap_or(now));
    apply_versioned_update(
        tx,
        ENTITY,
        TABLE,
        &id,
        expected_version,
        "UPDATE tasks SET status = ?1, updated_at = ?2, completed_at = ?3, version = version + 1
         WHERE id = ?4 AND version = ?5",
        params![
            enum_to_sql(&status)?,
            now.to_rfc3339(),
            completed_at.map(|at| at.to_rfc3339()),
            &id,
            u64_to_sql(TABLE, "version", expected_version)?
        ],
    )
}

/// Read one task.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(connection: &Connection, task_id: TaskId) -> StoreResult<Option<Task>> {
    let mut statement =
        connection.prepare(&format!("SELECT {COLUMNS} FROM tasks WHERE id = ?1"))?;
    let mut rows = statement.query([task_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// List a session's tasks, oldest first.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_for_session(connection: &Connection, session_id: SessionId) -> StoreResult<Vec<Task>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM tasks WHERE session_id = ?1 ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([session_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// The tasks delegated directly from `task_id`.
///
/// The task tree is independent of the transcript and a child may outlive the
/// model invocation that created it, so delegated work is found by walking this
/// relation rather than by re-reading what was said.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_children(connection: &Connection, task_id: TaskId) -> StoreResult<Vec<Task>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM tasks WHERE parent_task_id = ?1 ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([task_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<Task> {
    let status_raw: String = column(row, 7)?;
    Ok(Task {
        id: id_from_sql::<TaskId>(TABLE, "id", &column::<String>(row, 0)?)?,
        session_id: id_from_sql::<SessionId>(TABLE, "session_id", &column::<String>(row, 1)?)?,
        parent_task_id: opt_id_from_sql::<TaskId>(TABLE, "parent_task_id", opt_text(row, 2)?)?,
        assigned_agent_id: opt_id_from_sql::<AgentId>(
            TABLE,
            "assigned_agent_id",
            opt_text(row, 3)?,
        )?,
        objective: column(row, 4)?,
        deliverable: opt_text(row, 5)?,
        success_criteria: json_from_sql(TABLE, "success_criteria", &column::<String>(row, 6)?)?,
        status: enum_from_sql(TABLE, "status", &status_raw)?,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 8)?)?,
        updated_at: timestamp_from_sql(TABLE, "updated_at", &column::<String>(row, 9)?)?,
        completed_at: opt_timestamp_from_sql(TABLE, "completed_at", opt_text(row, 10)?)?,
        version: u64_from_sql(TABLE, "version", column::<i64>(row, 11)?)?,
    })
}
