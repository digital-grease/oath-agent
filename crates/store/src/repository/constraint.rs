//! The task constraint store.
//!
//! Owns `task_constraints`. A `TaskConstraint` is a runtime-discovered or
//! policy-derived restriction that must survive context compaction;
//! `task_state.active_constraint_ids` says which of them currently bind, and
//! this table holds what each one says.
//!
//! Constraints are inserted and never rewritten. A constraint that stops
//! binding is deactivated in `TaskState`, and later work that needs a stored
//! status transition adds one with its own event; nothing here can edit what a
//! constraint says, because a constraint whose content changed after the fact
//! is a restriction nobody can audit.

use rusqlite::{Connection, Transaction, params};

use oath_core::ids::{EventId, TaskConstraintId, TaskId};
use oath_core::task::TaskConstraint;

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, opt_text,
    opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::StoreResult;

const TABLE: &str = "task_constraints";
const ENTITY: &str = "task constraint";

/// The event a person's refusal is answered by, as the ledger names it.
const APPROVAL_DENIED: &str = "approval.denied";

const COLUMNS: &str =
    "id, task_id, kind, content, source_event_id, authority, status, created_at, expires_at";

/// Record a constraint.
///
/// A constraint of authority `USER_EXPLICIT` is a person's refusal, which
/// stands at the person's own standing: it is refused unless its source is an
/// `approval.denied` already recorded on its own task's stream, the person's
/// answer, which the approval desk appends in the same commit before the
/// constraint it names. So no later writer can mint one from anything but a
/// person's no.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if it is already recorded,
/// [`crate::StoreError::MissingReference`] if its task is not, and
/// [`crate::StoreError::Domain`] for a `USER_EXPLICIT` constraint whose
/// source is not its task's person's answer.
pub(crate) fn insert(tx: &Transaction<'_>, constraint: &TaskConstraint) -> StoreResult<()> {
    if constraint.is_persons() {
        // A stream's identity is its subject's, prefixed by its kind, so a
        // stream named by the task's identity is the task's own.
        let answered: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM events WHERE id = ?1 AND type = ?2 \
             AND stream_id = ?3)",
            params![
                constraint.source_event_id.to_string(),
                APPROVAL_DENIED,
                constraint.task_id.to_string(),
            ],
            |row| row.get(0),
        )?;
        if !answered {
            return Err(oath_core::error::DomainError::Malformed {
                field: "task constraint source_event_id",
                reason: "a USER_EXPLICIT constraint's source must be a person's approval.denied \
                         on its own task's stream",
            }
            .into());
        }
    }
    let result = tx.execute(
        &format!(
            "INSERT INTO task_constraints ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
        ),
        params![
            constraint.id.to_string(),
            constraint.task_id.to_string(),
            enum_to_sql(&constraint.kind)?,
            constraint.content,
            constraint.source_event_id.to_string(),
            enum_to_sql(&constraint.authority)?,
            enum_to_sql(&constraint.status)?,
            constraint.created_at.to_rfc3339(),
            constraint.expires_at.map(|at| at.to_rfc3339()),
        ],
    );
    result
        .map(|_| ())
        .map_err(|e| classify_insert_error(ENTITY, constraint.id.to_string(), e))
}

/// Read one constraint.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(
    connection: &Connection,
    constraint_id: TaskConstraintId,
) -> StoreResult<Option<TaskConstraint>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM task_constraints WHERE id = ?1"
    ))?;
    let mut rows = statement.query([constraint_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// Every constraint recorded for `task_id`, oldest first, in any status.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_for_task(connection: &Connection, task_id: TaskId) -> StoreResult<Vec<TaskConstraint>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM task_constraints WHERE task_id = ?1 ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([task_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<TaskConstraint> {
    let kind: String = column(row, 2)?;
    let authority: String = column(row, 5)?;
    let status: String = column(row, 6)?;
    Ok(TaskConstraint {
        id: id_from_sql::<TaskConstraintId>(TABLE, "id", &column::<String>(row, 0)?)?,
        task_id: id_from_sql::<TaskId>(TABLE, "task_id", &column::<String>(row, 1)?)?,
        kind: enum_from_sql(TABLE, "kind", &kind)?,
        content: column(row, 3)?,
        source_event_id: id_from_sql::<EventId>(
            TABLE,
            "source_event_id",
            &column::<String>(row, 4)?,
        )?,
        authority: enum_from_sql(TABLE, "authority", &authority)?,
        status: enum_from_sql(TABLE, "status", &status)?,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 7)?)?,
        expires_at: opt_timestamp_from_sql(TABLE, "expires_at", opt_text(row, 8)?)?,
    })
}
