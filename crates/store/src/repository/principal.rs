//! The principal store.
//!
//! A principal is the authority owner on whose behalf work is performed. It is
//! never an agent, an agent profile, a model identity, or a session: those act,
//! a principal authorizes. Sessions, agents, and operations all point back
//! here, which is why this is the one table that can be read without first
//! knowing anything else.
//!
//! The row carries no `version`, because for optimistic concurrency only on
//! rows that are updated in place. This store therefore offers no versioned
//! update.

use rusqlite::{Connection, Transaction, params};

use oath_core::ids::PrincipalId;
use oath_core::principal::Principal;

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, opt_text,
    timestamp_from_sql,
};
use crate::error::StoreResult;

const TABLE: &str = "principals";
const ENTITY: &str = "principal";

const COLUMNS: &str = "id, kind, display_name, tenant_scope, status, created_at";

/// Insert a new principal.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if the principal is already recorded,
/// and [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn insert(tx: &Transaction<'_>, principal: &Principal) -> StoreResult<()> {
    let result = tx.execute(
        "INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            principal.id.to_string(),
            enum_to_sql(&principal.kind)?,
            principal.display_name.as_deref(),
            principal.tenant_scope.as_deref(),
            enum_to_sql(&principal.status)?,
            principal.created_at.to_rfc3339(),
        ],
    );
    match result {
        Ok(_) => Ok(()),
        Err(e) => Err(classify_insert_error(ENTITY, principal.id.to_string(), e)),
    }
}

/// Read one principal.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(connection: &Connection, principal_id: PrincipalId) -> StoreResult<Option<Principal>> {
    let mut statement =
        connection.prepare(&format!("SELECT {COLUMNS} FROM principals WHERE id = ?1"))?;
    let mut rows = statement.query([principal_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// List every principal, oldest first.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list(connection: &Connection) -> StoreResult<Vec<Principal>> {
    // Timestamps are fixed-width RFC 3339 text, so ordering by the column is
    // chronological; `id` breaks ties so the order is total and repeated calls
    // agree.
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM principals ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query(params![])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<Principal> {
    let kind_raw: String = column(row, 1)?;
    let status_raw: String = column(row, 4)?;
    Ok(Principal {
        id: id_from_sql::<PrincipalId>(TABLE, "id", &column::<String>(row, 0)?)?,
        kind: enum_from_sql(TABLE, "kind", &kind_raw)?,
        display_name: opt_text(row, 2)?,
        tenant_scope: opt_text(row, 3)?,
        status: enum_from_sql(TABLE, "status", &status_raw)?,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 5)?)?,
    })
}
