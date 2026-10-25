//! The sandbox store.
//!
//! Owns `sandboxes`. A row is inserted by `process.started` and ended by
//! `process.ended`, in the same commits as those events: one sandbox confines
//! one process in this build, so the two lives coincide.
//!
//! The spec is stored whole beside its digest, and a read refuses a row whose
//! spec no longer decodes. The digest is not recomputed on read: the store does
//! not know which algorithm the writer chose to trust, and a mismatch is the
//! reader's question to ask of a row it already has.

use rusqlite::{Connection, Transaction, params};

use oath_core::Timestamp;
use oath_core::artifact::ContentDigest;
use oath_core::ids::{SandboxId, TaskId, WorkspaceId};
use oath_core::sandbox::{Sandbox, SandboxStatus};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "sandboxes";
const ENTITY: &str = "sandbox";

const COLUMNS: &str = "id, backend, workspace_id, task_id, spec_digest, spec, status, created_at, ended_at, \
     plugin_instance_id";

/// Record a sandbox.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] if it is already stored, and
/// [`StoreError::MissingReference`] if its task is not.
pub(crate) fn insert(tx: &Transaction<'_>, sandbox: &Sandbox) -> StoreResult<()> {
    sandbox.validate()?;
    let result = tx.execute(
        &format!(
            "INSERT INTO sandboxes ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"
        ),
        params![
            sandbox.id.to_string(),
            enum_to_sql(&sandbox.backend)?,
            sandbox.workspace_id.map(|id| id.to_string()),
            sandbox.task_id.map(|id| id.to_string()),
            sandbox.spec_digest.to_string(),
            json_to_sql(TABLE, "spec", &sandbox.spec)?,
            enum_to_sql(&sandbox.status)?,
            sandbox.created_at.to_rfc3339(),
            sandbox.ended_at.map(|at| at.to_rfc3339()),
            sandbox.plugin_instance_id.map(|id| id.to_string()),
        ],
    );
    result
        .map(|_| ())
        .map_err(|e| classify_insert_error(ENTITY, sandbox.id.to_string(), e))
}

/// End an active sandbox, stamped with `ended_at`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] if it is not stored, and
/// [`StoreError::InvalidTransition`] if it already ended: a second end would
/// overwrite when the first happened.
pub(crate) fn end(
    tx: &Transaction<'_>,
    sandbox_id: SandboxId,
    ended_at: Timestamp,
) -> StoreResult<()> {
    let id = sandbox_id.to_string();
    let changed = tx.execute(
        "UPDATE sandboxes SET status = 'ENDED', ended_at = ?1 WHERE id = ?2 AND status = 'ACTIVE'",
        params![ended_at.to_rfc3339(), &id],
    )?;
    if changed == 1 {
        return Ok(());
    }
    let exists: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM sandboxes WHERE id = ?1)",
        [&id],
        |row| row.get(0),
    )?;
    Err(if exists {
        StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual: "ENDED".to_owned(),
            target: "ENDED",
        }
    } else {
        StoreError::NotFound { entity: ENTITY, id }
    })
}

/// Read one sandbox.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(connection: &Connection, sandbox_id: SandboxId) -> StoreResult<Option<Sandbox>> {
    let mut statement =
        connection.prepare(&format!("SELECT {COLUMNS} FROM sandboxes WHERE id = ?1"))?;
    let mut rows = statement.query([sandbox_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// Every sandbox prepared for `task_id`, oldest first.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_for_task(connection: &Connection, task_id: TaskId) -> StoreResult<Vec<Sandbox>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM sandboxes WHERE task_id = ?1 ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([task_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<Sandbox> {
    let status: SandboxStatus = enum_from_sql(TABLE, "status", &column::<String>(row, 6)?)?;
    let ended_at = opt_timestamp_from_sql(TABLE, "ended_at", opt_text(row, 8)?)?;
    if (status == SandboxStatus::Ended) != ended_at.is_some() {
        return Err(StoreError::corrupt(
            TABLE,
            "ended_at",
            "an ended sandbox has an end time, and only an ended one does",
        ));
    }
    Ok(Sandbox {
        id: id_from_sql::<SandboxId>(TABLE, "id", &column::<String>(row, 0)?)?,
        backend: enum_from_sql(TABLE, "backend", &column::<String>(row, 1)?)?,
        workspace_id: opt_id_from_sql::<WorkspaceId>(TABLE, "workspace_id", opt_text(row, 2)?)?,
        task_id: opt_id_from_sql::<TaskId>(TABLE, "task_id", opt_text(row, 3)?)?,
        plugin_instance_id: opt_id_from_sql(TABLE, "plugin_instance_id", opt_text(row, 9)?)?,
        spec_digest: column::<String>(row, 4)?
            .parse::<ContentDigest>()
            .map_err(|e| StoreError::corrupt(TABLE, "spec_digest", e))?,
        spec: json_from_sql(TABLE, "spec", &column::<String>(row, 5)?)?,
        status,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 7)?)?,
        ended_at,
    })
}
