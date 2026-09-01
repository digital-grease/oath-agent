//! The operation store.
//!
//! A request is not proof that an effect occurred. Every row here is therefore a
//! claim about where an effect got to, not a claim that it happened, and the
//! lifecycle columns (`requested_at`, `started_at`, `finished_at`, `status`)
//! exist precisely so the gap between asking and knowing stays visible.
//!
//! [`OperationStatus::Unknown`] is neither success nor failure and **must not be
//! blindly retried**. This module never collapses it into either: it is stored
//! as its own label and it is returned by [`list_unsettled`] alongside the
//! in-flight states, so the caller has to decide with
//! [`oath_core::operation::RecoveryStrategy::action_for`] rather than guess.
//!
//! Daemon startup inspects incomplete operations before accepting normal work.
//! [`list_unsettled`] is that scan, and the partial index
//! `operations_unsettled_idx` exists to serve it.

use rusqlite::{Connection, Transaction, params};

use oath_core::Timestamp;
use oath_core::ids::{AgentId, ArtifactId, OperationId, PrincipalId, TaskId};
use oath_core::operation::{IdempotencyKey, Operation, OperationStatus};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, opt_id_from_sql,
    opt_text, opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "operations";
const ENTITY: &str = "operation";

const COLUMNS: &str = "id, kind, principal_id, agent_id, task_id, status, idempotency_key, \
                       recovery_strategy, input_ref, output_ref, requested_at, started_at, \
                       finished_at, error";

/// The statuses an operation can be left in with its outcome still open.
///
/// Written as literals rather than bound parameters so the predicate is
/// textually identical to the one on `operations_unsettled_idx`; SQLite only
/// uses a partial index when the query's `WHERE` clause implies the index's own,
/// and a bound list would defeat that.
const UNSETTLED_STATUSES: &str = "'REQUESTED', 'AUTHORIZED', 'STARTED', 'UNKNOWN'";

/// Insert a newly requested operation.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if the operation is already recorded,
/// and [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn insert(tx: &Transaction<'_>, operation: &Operation) -> StoreResult<()> {
    let result = tx.execute(
        "INSERT INTO operations (id, kind, principal_id, agent_id, task_id, status,
                                 idempotency_key, recovery_strategy, input_ref, output_ref,
                                 requested_at, started_at, finished_at, error)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            operation.id.to_string(),
            operation.kind,
            operation.principal_id.to_string(),
            operation.agent_id.map(|id| id.to_string()),
            operation.task_id.map(|id| id.to_string()),
            enum_to_sql(&operation.status)?,
            operation
                .idempotency_key
                .as_ref()
                .map(IdempotencyKey::as_str),
            enum_to_sql(&operation.recovery_strategy)?,
            operation.input_ref.map(|id| id.to_string()),
            operation.output_ref.map(|id| id.to_string()),
            operation.requested_at.to_rfc3339(),
            operation.started_at.map(|at| at.to_rfc3339()),
            operation.finished_at.map(|at| at.to_rfc3339()),
            operation.error,
        ],
    );
    match result {
        Ok(_) => Ok(()),
        Err(e) => Err(classify_insert_error(ENTITY, operation.id.to_string(), e)),
    }
}

/// Record where an operation ended up, with its outcome detail.
///
/// This table carries no `version` column: an operation's status is advanced by
/// the one component performing the effect, so there is no second writer to race
/// with and nothing for optimistic concurrency to arbitrate. A row that is not
/// there at all is still an error, which is what the rows-affected check catches.
///
/// `error` and `finished_at` are written exactly as given, `None` included, so a
/// single call states the whole outcome instead of leaving a stale detail from
/// an earlier transition attached to a later one.
///
/// # Errors
///
/// Returns [`crate::StoreError::NotFound`] if the operation does not exist, and
/// [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn set_status(
    tx: &Transaction<'_>,
    operation_id: OperationId,
    status: OperationStatus,
    error: Option<&str>,
    finished_at: Option<Timestamp>,
) -> StoreResult<()> {
    let id = operation_id.to_string();
    let changed = tx.execute(
        "UPDATE operations SET status = ?1, error = ?2, finished_at = ?3 WHERE id = ?4",
        params![
            enum_to_sql(&status)?,
            error,
            finished_at.map(|at| at.to_rfc3339()),
            &id
        ],
    )?;
    if changed == 0 {
        return Err(StoreError::NotFound { entity: ENTITY, id });
    }
    Ok(())
}

/// Mark an operation as under way, before the effect is attempted.
///
/// Operation journal: the pre-effect commit stamps `started_at` and moves the
/// status to `STARTED` in one transaction, and only then is the effect
/// performed. Writing the two together is the whole point — it is what makes an
/// operation interrupted mid-effect discoverable by [`list_unsettled`] rather
/// than indistinguishable from one that was never attempted.
///
/// # Errors
///
/// Returns [`crate::StoreError::NotFound`] if the operation does not exist, and
/// [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn set_started(
    tx: &Transaction<'_>,
    operation_id: OperationId,
    started_at: Timestamp,
) -> StoreResult<()> {
    let id = operation_id.to_string();
    let changed = tx.execute(
        "UPDATE operations SET status = ?1, started_at = ?2 WHERE id = ?3",
        params![
            enum_to_sql(&OperationStatus::Started)?,
            started_at.to_rfc3339(),
            &id
        ],
    )?;
    if changed == 0 {
        return Err(StoreError::NotFound { entity: ENTITY, id });
    }
    Ok(())
}

/// Read one operation.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(connection: &Connection, operation_id: OperationId) -> StoreResult<Option<Operation>> {
    let mut statement =
        connection.prepare(&format!("SELECT {COLUMNS} FROM operations WHERE id = ?1"))?;
    let mut rows = statement.query([operation_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// Every operation whose outcome is still open, oldest request first.
///
/// This is the startup recovery scan. `UNKNOWN` rows are included deliberately —
/// makes them the caller's problem to reconcile, not this module's to resolve —
/// and the oldest-first order means the longest-outstanding ambiguity is surfaced
/// first.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_unsettled(connection: &Connection) -> StoreResult<Vec<Operation>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM operations WHERE status IN ({UNSETTLED_STATUSES})
         ORDER BY requested_at, id"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// Look up the operation an idempotency key already belongs to.
///
/// The key is how a retry avoids duplicating an external effect, so the answer
/// that matters is the *first* request made under it: means that request may have
/// taken effect even if nothing recorded it. The schema does not make the column
/// unique, so the ordering here, not a constraint, is what makes the answer
/// deterministic.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn find_by_idempotency_key(
    connection: &Connection,
    idempotency_key: &IdempotencyKey,
) -> StoreResult<Option<Operation>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM operations WHERE idempotency_key = ?1
         ORDER BY requested_at, id LIMIT 1"
    ))?;
    let mut rows = statement.query([idempotency_key.as_str()])?;
    rows.next()?.map(from_row).transpose()
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<Operation> {
    let status_raw: String = column(row, 5)?;
    let recovery_strategy_raw: String = column(row, 7)?;
    Ok(Operation {
        id: id_from_sql::<OperationId>(TABLE, "id", &column::<String>(row, 0)?)?,
        kind: column(row, 1)?,
        principal_id: id_from_sql::<PrincipalId>(
            TABLE,
            "principal_id",
            &column::<String>(row, 2)?,
        )?,
        agent_id: opt_id_from_sql::<AgentId>(TABLE, "agent_id", opt_text(row, 3)?)?,
        task_id: opt_id_from_sql::<TaskId>(TABLE, "task_id", opt_text(row, 4)?)?,
        status: enum_from_sql(TABLE, "status", &status_raw)?,
        idempotency_key: idempotency_key_from_sql(opt_text(row, 6)?)?,
        recovery_strategy: enum_from_sql(TABLE, "recovery_strategy", &recovery_strategy_raw)?,
        input_ref: opt_id_from_sql::<ArtifactId>(TABLE, "input_ref", opt_text(row, 8)?)?,
        output_ref: opt_id_from_sql::<ArtifactId>(TABLE, "output_ref", opt_text(row, 9)?)?,
        requested_at: timestamp_from_sql(TABLE, "requested_at", &column::<String>(row, 10)?)?,
        started_at: opt_timestamp_from_sql(TABLE, "started_at", opt_text(row, 11)?)?,
        finished_at: opt_timestamp_from_sql(TABLE, "finished_at", opt_text(row, 12)?)?,
        error: opt_text(row, 13)?,
    })
}

/// Rebuild an idempotency key, refusing a value the domain would not have minted.
///
/// The constructor is fallible, so a stored empty string is a corrupt row rather
/// than an absent key: silently reading it back as `None` would turn a retry that
/// must be deduplicated into one that looks safe to repeat.
fn idempotency_key_from_sql(raw: Option<String>) -> StoreResult<Option<IdempotencyKey>> {
    raw.map(|r| {
        IdempotencyKey::new(r).map_err(|e| StoreError::corrupt(TABLE, "idempotency_key", e))
    })
    .transpose()
}
