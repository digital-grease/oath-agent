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
//! [`oath_core::operation::settle_at_start`] rather than guess.
//!
//! Daemon startup inspects incomplete operations before accepting normal work.
//! [`list_unsettled`] is that scan, and the partial index
//! `operations_unsettled_idx` exists to serve it.

use rusqlite::{Connection, Transaction, params};

use oath_core::Timestamp;
use oath_core::ids::{AgentId, ArtifactId, OperationId, PrincipalId, TaskId};
use oath_core::operation::{IdempotencyKey, Operation, OperationResolution, OperationStatus};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, opt_id_from_sql,
    opt_text, opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "operations";
const ENTITY: &str = "operation";

const COLUMNS: &str = "id, kind, principal_id, agent_id, task_id, status, idempotency_key, \
                       recovery_strategy, input_ref, output_ref, requested_at, started_at, \
                       finished_at, error, dispatched_at, resolution, resolved_by, resolved_at";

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
                                 requested_at, started_at, finished_at, error,
                                 dispatched_at, resolution, resolved_by, resolved_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                 ?15, ?16, ?17, ?18)",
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
            operation.dispatched_at.map(|at| at.to_rfc3339()),
            operation.resolution.as_ref().map(enum_to_sql).transpose()?,
            operation.resolved_by.map(|id| id.to_string()),
            operation.resolved_at.map(|at| at.to_rfc3339()),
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
/// the one component performing the effect. That component can still be two
/// hosts, or one acting on state it read before another moved it, so the
/// update names the statuses it may move from: forward only, and never out of
/// a settled status.
///
/// `error` and `finished_at` are written exactly as given, `None` included, so a
/// single call states the whole outcome instead of leaving a stale detail from
/// an earlier transition attached to a later one.
///
/// # Errors
///
/// Returns [`crate::StoreError::NotFound`] if the operation does not exist,
/// [`crate::StoreError::InvalidTransition`] for a move that is not forward, and
/// [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn set_status(
    tx: &Transaction<'_>,
    operation_id: OperationId,
    status: OperationStatus,
    error: Option<&str>,
    finished_at: Option<Timestamp>,
) -> StoreResult<()> {
    let id = operation_id.to_string();
    // Forward only: a settled operation never moves again, and nothing returns
    // to an earlier step. A writer that read stale state, such as a resumption
    // racing another host's, is refused here rather than allowed to run a
    // completed operation a second time.
    let from: &[OperationStatus] = match status {
        OperationStatus::Requested => &[],
        OperationStatus::Authorized => &[OperationStatus::Requested],
        OperationStatus::Started => &[OperationStatus::Requested, OperationStatus::Authorized],
        // `UNKNOWN` is left only by a person's resolution, which [`resolve`]
        // writes: nothing the host observes later settles an effect it could
        // not see.
        OperationStatus::Completed
        | OperationStatus::Failed
        | OperationStatus::Cancelled
        | OperationStatus::Unknown => &[
            OperationStatus::Requested,
            OperationStatus::Authorized,
            OperationStatus::Started,
        ],
    };
    let from: Vec<String> = from.iter().map(enum_to_sql).collect::<StoreResult<_>>()?;
    let placeholders = (0..from.len())
        .map(|i| format!("?{}", i + 5))
        .collect::<Vec<_>>()
        .join(", ");
    let mut values: Vec<Box<dyn rusqlite::ToSql>> = vec![
        Box::new(enum_to_sql(&status)?),
        Box::new(error.map(str::to_owned)),
        Box::new(finished_at.map(|at| at.to_rfc3339())),
        Box::new(id.clone()),
    ];
    values.extend(
        from.into_iter()
            .map(|s| Box::new(s) as Box<dyn rusqlite::ToSql>),
    );
    let changed = if placeholders.is_empty() {
        0
    } else {
        tx.execute(
            &format!(
                "UPDATE operations SET status = ?1, error = ?2, finished_at = ?3
                 WHERE id = ?4 AND status IN ({placeholders})"
            ),
            rusqlite::params_from_iter(values.iter().map(AsRef::as_ref)),
        )?
    };
    if changed == 1 {
        return Ok(());
    }
    let actual: Option<String> = tx
        .query_row(
            "SELECT status FROM operations WHERE id = ?1",
            [&id],
            |row| row.get(0),
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    match actual {
        None => Err(StoreError::NotFound { entity: ENTITY, id }),
        Some(actual) => Err(StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual,
            target: "a later status; an operation's status moves only forward",
        }),
    }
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
/// Returns [`crate::StoreError::NotFound`] if the operation does not exist,
/// [`crate::StoreError::InvalidTransition`] if it is already under way or
/// settled, and [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn set_started(
    tx: &Transaction<'_>,
    operation_id: OperationId,
    started_at: Timestamp,
) -> StoreResult<()> {
    let id = operation_id.to_string();
    // Forward only, as [`set_status`] is: from REQUESTED or AUTHORIZED.
    let changed = tx.execute(
        "UPDATE operations SET status = ?1, started_at = ?2 WHERE id = ?3 AND status IN (?4, ?5)",
        params![
            enum_to_sql(&OperationStatus::Started)?,
            started_at.to_rfc3339(),
            &id,
            enum_to_sql(&OperationStatus::Requested)?,
            enum_to_sql(&OperationStatus::Authorized)?,
        ],
    )?;
    if changed == 0 {
        let exists: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM operations WHERE id = ?1)",
            [&id],
            |row| row.get(0),
        )?;
        if exists {
            return Err(StoreError::InvalidTransition {
                entity: ENTITY,
                id,
                actual: "a later status".to_owned(),
                target: "STARTED, which only a REQUESTED or AUTHORIZED operation may reach",
            });
        }
        return Err(StoreError::NotFound { entity: ENTITY, id });
    }
    Ok(())
}

/// Mark a started operation dispatched, immediately before its effect leaves
/// the host's hands.
///
/// The outbox's mark: an operation started and never marked was definitely
/// never sent. Only a `STARTED` operation not yet marked may be marked, so a
/// mark is never moved and never lands on an operation that already has an
/// outcome.
///
/// # Errors
///
/// Returns [`crate::StoreError::NotFound`] if the operation does not exist,
/// [`crate::StoreError::InvalidTransition`] if it is not `STARTED` or is
/// already marked, and [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn set_dispatched(
    tx: &Transaction<'_>,
    operation_id: OperationId,
    dispatched_at: Timestamp,
) -> StoreResult<()> {
    let id = operation_id.to_string();
    let changed = tx.execute(
        "UPDATE operations SET dispatched_at = ?1
         WHERE id = ?2 AND status = ?3 AND dispatched_at IS NULL",
        params![
            dispatched_at.to_rfc3339(),
            &id,
            enum_to_sql(&OperationStatus::Started)?,
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(unchanged(
        tx,
        id,
        "dispatched, which only a STARTED operation not yet marked may be",
    )?)
}

/// Settle an `UNKNOWN` operation by a person's answer.
///
/// The one move out of `UNKNOWN` there is: the status becomes what the
/// resolution says, the resolution, its principal and its time are written with
/// it, and `finished_at` is stamped, since the outcome is now settled. The
/// resolution's presence keeps that the operation was `UNKNOWN`.
///
/// # Errors
///
/// Returns [`crate::StoreError::NotFound`] if the operation does not exist,
/// [`crate::StoreError::InvalidTransition`] if it is not `UNKNOWN`, and
/// [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn resolve(
    tx: &Transaction<'_>,
    operation_id: OperationId,
    resolution: OperationResolution,
    resolved_by: PrincipalId,
    resolved_at: Timestamp,
) -> StoreResult<()> {
    let id = operation_id.to_string();
    let changed = tx.execute(
        "UPDATE operations SET status = ?1, resolution = ?2, resolved_by = ?3,
                               resolved_at = ?4, finished_at = ?4
         WHERE id = ?5 AND status = ?6",
        params![
            enum_to_sql(&resolution.status())?,
            enum_to_sql(&resolution)?,
            resolved_by.to_string(),
            resolved_at.to_rfc3339(),
            &id,
            enum_to_sql(&OperationStatus::Unknown)?,
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(unchanged(
        tx,
        id,
        "resolved, which only an UNKNOWN operation may be",
    )?)
}

/// The error for an update that changed no row: absent, or in another state.
fn unchanged(tx: &Transaction<'_>, id: String, target: &'static str) -> StoreResult<StoreError> {
    let actual: Option<String> = tx
        .query_row(
            "SELECT status FROM operations WHERE id = ?1",
            [&id],
            |row| row.get(0),
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    Ok(match actual {
        None => StoreError::NotFound { entity: ENTITY, id },
        Some(actual) => StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual,
            target,
        },
    })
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

/// Every operation whose outcome is `UNKNOWN`, oldest request first: what a
/// person is shown to settle. A resolved one is not among them, since its
/// resolution settled it.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_unknown(connection: &Connection) -> StoreResult<Vec<Operation>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM operations WHERE status = 'UNKNOWN'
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

/// The event that asked for an operation, `tool.call.requested`, if a
/// model's or a Python execution's call asked for it; a person's own act has
/// none. It names the turn the operation belongs to and the arguments it was
/// given, by which a host settles it at start.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored identity cannot be
/// decoded.
pub fn request_event(
    connection: &Connection,
    operation_id: OperationId,
) -> StoreResult<Option<oath_core::ids::EventId>> {
    // An operation's own stream begins with what its request caused,
    // `operation.authorized` or the ending of one refused: found through
    // the stream's and the identity's indexes, so a lookup costs the same
    // however long the ledger is. Only a call never authorized, which has no
    // stream yet, needs the scan of every request.
    let by_stream = "SELECT request.id FROM events AS caused
         JOIN events AS request ON request.id = caused.causation_id
         WHERE caused.stream_kind = 'OPERATION' AND caused.stream_id = ?1
           AND request.type = 'tool.call.requested'
           AND json_extract(request.payload, '$.operation_id') = ?1
         ORDER BY caused.stream_seq LIMIT 1";
    let by_scan = "SELECT id FROM events
         WHERE type = 'tool.call.requested'
           AND json_extract(payload, '$.operation_id') = ?1
         ORDER BY global_seq LIMIT 1";
    for sql in [by_stream, by_scan] {
        let id: Option<String> = connection
            .query_row(sql, [operation_id.to_string()], |row| row.get(0))
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })?;
        if let Some(id) = id {
            return id_from_sql("events", "id", &id).map(Some);
        }
    }
    Ok(None)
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
        dispatched_at: opt_timestamp_from_sql(TABLE, "dispatched_at", opt_text(row, 14)?)?,
        resolution: opt_text(row, 15)?
            .map(|raw| enum_from_sql::<OperationResolution>(TABLE, "resolution", &raw))
            .transpose()?,
        resolved_by: opt_id_from_sql::<PrincipalId>(TABLE, "resolved_by", opt_text(row, 16)?)?,
        resolved_at: opt_timestamp_from_sql(TABLE, "resolved_at", opt_text(row, 17)?)?,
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
