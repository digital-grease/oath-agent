//! The approval request store.
//!
//! Owns `approval_requests`. The design names approvals among host-owned
//! canonical state, the record. An approval is distinct from capability
//! enforcement: a row here is a question put to a principal and, once answered,
//! the answer. What the answer mints is the approval flow's business, and it is
//! committed as its own grant or rule.
//!
//! # Status and resolution are two facts
//!
//! Where a request got to (`status`) apart from what a decider decided
//! (`resolution?`), and sets `resolution?` and `resolved_at?` together, only
//! when the request is `RESOLVED`. The table's checks hold that, and `resolve`
//! is the only transition that writes a resolution. It moves a request out of
//! `PENDING` once: a second answer to the same question is refused rather than
//! overwriting the first, because the first may already have minted authority.

use rusqlite::{Connection, Transaction, params};

use oath_core::Timestamp;
use oath_core::capability::{
    ApprovalRequest, ApprovalResolution, ApprovalStatus, AskedChange, Capability, ResourceScope,
};
use oath_core::ids::{AgentId, ApprovalRequestId, ExtensionId, OperationId, PrincipalId, TaskId};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "approval_requests";
const ENTITY: &str = "approval request";

const COLUMNS: &str = "id, principal_id, requesting_agent_id, task_id, operation_id, capability, \
                       resource_scope, reason, risk, status, created_at, resolved_at, resolution, \
                       resolved_by, expires_at, extension_id, resolved_via, taint, asked_change, \
                       change_artifact_id";

/// Record a request raised to a principal.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] if the request is already recorded,
/// [`StoreError::MissingReference`] if its principal, agent, task, or
/// operation is not, and [`StoreError::Sqlite`] for any other failure,
/// including a status and resolution the table's checks refuse together.
pub(crate) fn insert(tx: &Transaction<'_>, request: &ApprovalRequest) -> StoreResult<()> {
    let result = tx.execute(
        &format!(
            "INSERT INTO approval_requests ({COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)"
        ),
        params![
            request.id.to_string(),
            request.principal_id.to_string(),
            request.requesting_agent_id.to_string(),
            request.task_id.to_string(),
            request.operation_id.map(|id| id.to_string()),
            request.capability.to_string(),
            json_to_sql(TABLE, "resource_scope", &request.resource_scope)?,
            request.reason,
            enum_to_sql(&request.risk)?,
            enum_to_sql(&request.status)?,
            request.created_at.to_rfc3339(),
            request.resolved_at.map(|at| at.to_rfc3339()),
            request.resolution.as_ref().map(enum_to_sql).transpose()?,
            request.resolved_by.map(|id| id.to_string()),
            request.expires_at.map(|at| at.to_rfc3339()),
            request.extension_id.map(|id| id.to_string()),
            request.resolved_via,
            request.taint.as_ref().map(enum_to_sql).transpose()?,
            // The artifact is named in a column of its own, which a collection of them reads.
            (request.change.as_deref())
                .map(|change| {
                    let named_apart = AskedChange {
                        diff_artifact_id: None,
                        ..change.clone()
                    };
                    json_to_sql(TABLE, "asked_change", &named_apart)
                })
                .transpose()?,
            (request.change.as_ref())
                .and_then(|change| change.diff_artifact_id)
                .map(|id| id.to_string()),
        ],
    );
    result
        .map(|_| ())
        .map_err(|e| classify_insert_error(ENTITY, request.id.to_string(), e))
}

/// Record a decider's answer to a pending request, and the client that gave
/// it, if one did.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] if the request is not recorded, and
/// [`StoreError::InvalidTransition`] if it is no longer `PENDING`: already
/// answered, expired, or cancelled.
pub(crate) fn resolve(
    tx: &Transaction<'_>,
    approval_id: ApprovalRequestId,
    resolution: ApprovalResolution,
    resolved_by: Option<PrincipalId>,
    resolved_via: Option<&str>,
    resolved_at: Timestamp,
) -> StoreResult<()> {
    let id = approval_id.to_string();
    let changed = tx.execute(
        "UPDATE approval_requests SET status = ?1, resolution = ?2, resolved_at = ?3,
                resolved_by = ?6, resolved_via = ?7
         WHERE id = ?4 AND status = ?5",
        params![
            enum_to_sql(&ApprovalStatus::Resolved)?,
            enum_to_sql(&resolution)?,
            resolved_at.to_rfc3339(),
            &id,
            enum_to_sql(&ApprovalStatus::Pending)?,
            resolved_by.map(|id| id.to_string()),
            resolved_via,
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(refused(tx, id, "RESOLVED")?)
}

/// End a pending request without an answer: it expired, or it was cancelled.
///
/// Neither carries a resolution, and neither ever acquires one, so this writes
/// the status and nothing else. `ending` must be [`ApprovalStatus::Expired`] or
/// [`ApprovalStatus::Cancelled`]; the state mutations that reach this are one
/// per ending, so the other two statuses cannot arrive here from outside the
/// crate.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] if the request is not recorded, and
/// [`StoreError::InvalidTransition`] if it is no longer `PENDING`. An answered
/// request cannot expire afterwards: the answer may already have minted
/// authority, and an expiry written over it would say nobody decided.
pub(crate) fn end_unanswered(
    tx: &Transaction<'_>,
    approval_id: ApprovalRequestId,
    ending: ApprovalStatus,
) -> StoreResult<()> {
    let target = match ending {
        ApprovalStatus::Expired => "EXPIRED",
        ApprovalStatus::Cancelled => "CANCELLED",
        // A writer bug, not a race: nothing outside this crate can ask for
        // it. Refused rather than written, because a "resolved" request with
        // no resolution is the state the table's checks exist to forbid.
        other => {
            return Err(StoreError::InvalidTransition {
                entity: ENTITY,
                id: approval_id.to_string(),
                actual: format!("asked to end as {other:?}"),
                target: "EXPIRED or CANCELLED",
            });
        }
    };
    let id = approval_id.to_string();
    let changed = tx.execute(
        "UPDATE approval_requests SET status = ?1 WHERE id = ?2 AND status = ?3",
        params![
            enum_to_sql(&ending)?,
            &id,
            enum_to_sql(&ApprovalStatus::Pending)?
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(refused(tx, id, target)?)
}

/// The error for a transition that changed no row: absent, or not pending.
fn refused(tx: &Transaction<'_>, id: String, target: &'static str) -> StoreResult<StoreError> {
    let status: Option<String> = {
        let mut statement = tx.prepare("SELECT status FROM approval_requests WHERE id = ?1")?;
        let mut rows = statement.query([&id])?;
        match rows.next()? {
            Some(row) => Some(column(row, 0)?),
            None => None,
        }
    };
    Ok(match status {
        None => StoreError::NotFound { entity: ENTITY, id },
        Some(actual) => StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual,
            target,
        },
    })
}

/// Read one request.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(
    connection: &Connection,
    approval_id: ApprovalRequestId,
) -> StoreResult<Option<ApprovalRequest>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM approval_requests WHERE id = ?1"
    ))?;
    let mut rows = statement.query([approval_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// Every request still waiting for an answer, oldest first.
///
/// The partial index `approval_requests_pending_idx` serves exactly this.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_pending(connection: &Connection) -> StoreResult<Vec<ApprovalRequest>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM approval_requests WHERE status = 'PENDING'
         ORDER BY created_at, id"
    ))?;
    collect(statement.query([])?)
}

/// Every request still pending whose `expires_at?` is at or before `now`,
/// oldest first: what an expiry sweep ends.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_lapsed(connection: &Connection, now: Timestamp) -> StoreResult<Vec<ApprovalRequest>> {
    // RFC 3339 UTC text with a fixed format compares in time order, which is
    // why every timestamp is stored that way.
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM approval_requests
         WHERE status = 'PENDING' AND expires_at IS NOT NULL AND expires_at <= ?1
         ORDER BY created_at, id"
    ))?;
    collect(statement.query([now.to_rfc3339()])?)
}

/// Every request still pending for any task of `session_id`, oldest first:
/// what a client is shown to answer (pending approvals).
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_pending_for_session(
    connection: &Connection,
    session_id: oath_core::ids::SessionId,
) -> StoreResult<Vec<ApprovalRequest>> {
    let columns = COLUMNS
        .split(", ")
        .map(|c| format!("a.{}", c.trim()))
        .collect::<Vec<_>>()
        .join(", ");
    let mut statement = connection.prepare(&format!(
        "SELECT {columns} FROM approval_requests a JOIN tasks t ON t.id = a.task_id
         WHERE t.session_id = ?1 AND a.status = 'PENDING'
         ORDER BY a.created_at, a.id"
    ))?;
    collect(statement.query([session_id.to_string()])?)
}

/// Every request raised for `task_id`, in any status, oldest first.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_for_task(
    connection: &Connection,
    task_id: TaskId,
) -> StoreResult<Vec<ApprovalRequest>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM approval_requests WHERE task_id = ?1 ORDER BY created_at, id"
    ))?;
    collect(statement.query([task_id.to_string()])?)
}

/// Every request raised for `operation_id`, in any status, oldest first:
/// the questions a call's person was asked about it.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_for_operation(
    connection: &Connection,
    operation_id: oath_core::ids::OperationId,
) -> StoreResult<Vec<ApprovalRequest>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM approval_requests WHERE operation_id = ?1 ORDER BY created_at, id"
    ))?;
    collect(statement.query([operation_id.to_string()])?)
}

fn collect(mut rows: rusqlite::Rows<'_>) -> StoreResult<Vec<ApprovalRequest>> {
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<ApprovalRequest> {
    let capability_raw: String = column(row, 5)?;
    let risk_raw: String = column(row, 8)?;
    let status_raw: String = column(row, 9)?;
    Ok(ApprovalRequest {
        id: id_from_sql::<ApprovalRequestId>(TABLE, "id", &column::<String>(row, 0)?)?,
        principal_id: id_from_sql::<PrincipalId>(
            TABLE,
            "principal_id",
            &column::<String>(row, 1)?,
        )?,
        requesting_agent_id: id_from_sql::<AgentId>(
            TABLE,
            "requesting_agent_id",
            &column::<String>(row, 2)?,
        )?,
        task_id: id_from_sql::<TaskId>(TABLE, "task_id", &column::<String>(row, 3)?)?,
        operation_id: opt_id_from_sql::<OperationId>(TABLE, "operation_id", opt_text(row, 4)?)?,
        capability: capability_raw
            .parse::<Capability>()
            .map_err(|e| StoreError::corrupt(TABLE, "capability", e))?,
        resource_scope: json_from_sql::<ResourceScope>(
            TABLE,
            "resource_scope",
            &column::<String>(row, 6)?,
        )?,
        reason: column(row, 7)?,
        risk: enum_from_sql(TABLE, "risk", &risk_raw)?,
        status: enum_from_sql(TABLE, "status", &status_raw)?,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 10)?)?,
        resolved_at: opt_timestamp_from_sql(TABLE, "resolved_at", opt_text(row, 11)?)?,
        resolution: opt_text(row, 12)?
            .map(|raw| enum_from_sql(TABLE, "resolution", &raw))
            .transpose()?,
        resolved_by: opt_id_from_sql::<PrincipalId>(TABLE, "resolved_by", opt_text(row, 13)?)?,
        expires_at: opt_timestamp_from_sql(TABLE, "expires_at", opt_text(row, 14)?)?,
        extension_id: opt_id_from_sql::<ExtensionId>(TABLE, "extension_id", opt_text(row, 15)?)?,
        resolved_via: opt_text(row, 16)?,
        // The taint it was asked for, absent on every row written before
        // migration 0039.
        taint: opt_text(row, 17)?
            .map(|raw| enum_from_sql(TABLE, "taint", &raw))
            .transpose()?,
        change: opt_text(row, 18)?
            .map(|raw| -> StoreResult<_> {
                let change: AskedChange = json_from_sql(TABLE, "asked_change", &raw)?;
                Ok(Box::new(AskedChange {
                    diff_artifact_id: opt_id_from_sql(
                        TABLE,
                        "change_artifact_id",
                        opt_text(row, 19)?,
                    )?,
                    ..change
                }))
            })
            .transpose()?,
    })
}
