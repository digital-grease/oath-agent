//! A task's taint.
//!
//! Owns `task_taints`: the host's record that a task read from a private
//! source, beside the task and never in its [`oath_core::task::TaskState`],
//! which the agent updates. One per task, kind and source, inserted by `task.tainted`
//! in the commit of the result that caused it. Nothing here updates or deletes
//! one: a taint is never cleared within its task, and only a session's deletion
//! removes it, with the task.

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use oath_core::ids::{ExtensionId, OperationId, TaskId};
use oath_core::task::{TaintKind, TaintSource, TaskTaint};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, opt_id_from_sql,
    opt_text, timestamp_from_sql,
};
use crate::error::StoreResult;

const TABLE: &str = "task_taints";
const ENTITY: &str = "task taint";

const COLUMNS: &str = "task_id, kind, integration_id, site, operation_id, from_task_id, tainted_at";

/// Record a task's taint. Commits with `task.tainted`.
///
/// # Errors
///
/// Returns [`crate::StoreError::Domain`] for a taint naming its own task as
/// where it passed from, [`crate::StoreError::AlreadyExists`] for a task
/// already tainted of that kind from that source, recorded once and never
/// again, and
/// [`crate::StoreError::MissingReference`] for a task, integration or
/// operation that is not recorded.
pub(crate) fn insert(tx: &Transaction<'_>, taint: &TaskTaint) -> StoreResult<()> {
    taint.validate()?;
    tx.execute(
        &format!("INSERT INTO task_taints ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"),
        params![
            taint.task_id.to_string(),
            enum_to_sql(&taint.kind)?,
            taint.source.integration().map(|id| id.to_string()),
            taint.source.site(),
            taint.operation_id.map(|id| id.to_string()),
            taint.from_task_id.map(|id| id.to_string()),
            taint.tainted_at.to_rfc3339(),
        ],
    )
    .map(|_| ())
    .map_err(|e| {
        classify_insert_error(
            ENTITY,
            format!(
                "{} {}",
                taint.task_id,
                enum_to_sql(&taint.kind).unwrap_or_default()
            ),
            e,
        )
    })
}

/// A task's first taint of `kind`, if it has one.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be
/// decoded.
pub fn get(
    connection: &Connection,
    task_id: TaskId,
    kind: TaintKind,
) -> StoreResult<Option<TaskTaint>> {
    connection
        .query_row(
            &format!(
                "SELECT {COLUMNS} FROM task_taints WHERE task_id = ?1 AND kind = ?2
                 ORDER BY tainted_at, rowid LIMIT 1"
            ),
            params![task_id.to_string(), enum_to_sql(&kind)?],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// Every taint of a task, by kind, the earliest first.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be
/// decoded.
pub fn for_task(connection: &Connection, task_id: TaskId) -> StoreResult<Vec<TaskTaint>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM task_taints WHERE task_id = ?1 ORDER BY kind, tainted_at, rowid"
    ))?;
    let mut rows = statement.query([task_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// Every taint of any task of a session, the earliest first: whether what the
/// session's history and artifacts hold may be private.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be
/// decoded.
pub fn in_session(
    connection: &Connection,
    session_id: oath_core::ids::SessionId,
) -> StoreResult<Vec<TaskTaint>> {
    let columns: Vec<String> = COLUMNS
        .split(',')
        .map(|column| format!("t.{}", column.trim()))
        .collect();
    let mut statement = connection.prepare(&format!(
        "SELECT {} FROM task_taints t JOIN tasks ON tasks.id = t.task_id
         WHERE tasks.session_id = ?1 ORDER BY t.tainted_at, t.task_id, t.kind",
        columns.join(", ")
    ))?;
    let mut rows = statement.query([session_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<TaskTaint> {
    let taint = TaskTaint {
        task_id: id_from_sql::<TaskId>(TABLE, "task_id", &column::<String>(row, 0)?)?,
        kind: enum_from_sql(TABLE, "kind", &column::<String>(row, 1)?)?,
        source: match (
            opt_id_from_sql::<ExtensionId>(TABLE, "integration_id", opt_text(row, 2)?)?,
            opt_text(row, 3)?,
        ) {
            (Some(id), None) => TaintSource::Integration(id),
            (None, Some(site)) => TaintSource::Site(site),
            _ => {
                return Err(crate::StoreError::corrupt(
                    TABLE,
                    "integration_id",
                    "a taint is a private integration's or a site's, and one of them",
                ));
            }
        },
        operation_id: opt_id_from_sql::<OperationId>(TABLE, "operation_id", opt_text(row, 4)?)?,
        from_task_id: opt_id_from_sql::<TaskId>(TABLE, "from_task_id", opt_text(row, 5)?)?,
        tainted_at: timestamp_from_sql(TABLE, "tainted_at", &column::<String>(row, 6)?)?,
    };
    taint
        .validate()
        .map_err(|e| crate::StoreError::corrupt(TABLE, "row", e))?;
    Ok(taint)
}
