//! The tombstones of deleted sessions.
//!
//! Owns `session_deletions`. A deleted session's row is gone with its history,
//! and its tombstone keeps only its identity, who deleted it, when, and the
//! ledger ranges removed, which is what `oath doctor` reads to tell a
//! deletion's gap in `global_seq` from corruption. A tombstone is written once,
//! in the commit that removes the session and records `session.deleted`, and
//! never changes.

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use oath_core::checkpoint::GlobalSeqRange;
use oath_core::ids::{PrincipalId, SessionId};
use oath_core::session::SessionDeletion;

use super::{
    classify_insert_error, column, id_from_sql, json_from_sql, json_to_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "session_deletions";
const ENTITY: &str = "session deletion";

const COLUMNS: &str = "session_id, deleted_by, deleted_at, removed_ranges";

/// Record a deleted session's tombstone. Commits with `session.deleted`.
///
/// Refused while the session's row is still stored: a tombstone stands for a
/// session that is gone, and one beside a living session would excuse gaps
/// in its history that no deletion made.
///
/// # Errors
///
/// Returns [`StoreError::InvalidTransition`] while the session is stored,
/// [`StoreError::AlreadyExists`] for a second tombstone of one session, and
/// [`StoreError::MissingReference`] if the principal is not stored.
pub(crate) fn insert(tx: &Transaction<'_>, deletion: &SessionDeletion) -> StoreResult<()> {
    let id = deletion.session_id.to_string();
    let living: Option<String> = tx
        .query_row("SELECT status FROM sessions WHERE id = ?1", [&id], |row| {
            row.get(0)
        })
        .optional()?;
    if let Some(actual) = living {
        return Err(StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual,
            target: "deleted, which a session is only once its row is removed",
        });
    }
    tx.execute(
        &format!("INSERT INTO session_deletions ({COLUMNS}) VALUES (?1, ?2, ?3, ?4)"),
        params![
            &id,
            deletion.deleted_by.to_string(),
            deletion.deleted_at.to_rfc3339(),
            json_to_sql(TABLE, "removed_ranges", &deletion.removed)?,
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error(ENTITY, id, e))
}

/// A deleted session's tombstone, if it was deleted.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(connection: &Connection, session_id: SessionId) -> StoreResult<Option<SessionDeletion>> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM session_deletions WHERE session_id = ?1"),
            [session_id.to_string()],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// Every tombstone, in the order the sessions were deleted.
///
/// # Errors
///
/// As [`get`].
pub fn list_all(connection: &Connection) -> StoreResult<Vec<SessionDeletion>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM session_deletions ORDER BY deleted_at, session_id"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// Every ledger range any deletion removed, in ascending order: the gaps in
/// `global_seq` that are deletions and not corruption.
///
/// # Errors
///
/// As [`get`].
pub fn removed_ranges(connection: &Connection) -> StoreResult<Vec<GlobalSeqRange>> {
    let mut ranges: Vec<GlobalSeqRange> = list_all(connection)?
        .into_iter()
        .flat_map(|deletion| deletion.removed)
        .collect();
    ranges.sort_unstable();
    Ok(ranges)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<SessionDeletion> {
    Ok(SessionDeletion {
        session_id: id_from_sql::<SessionId>(TABLE, "session_id", &column::<String>(row, 0)?)?,
        deleted_by: id_from_sql::<PrincipalId>(TABLE, "deleted_by", &column::<String>(row, 1)?)?,
        deleted_at: timestamp_from_sql(TABLE, "deleted_at", &column::<String>(row, 2)?)?,
        removed: json_from_sql(TABLE, "removed_ranges", &column::<String>(row, 3)?)?,
    })
}
