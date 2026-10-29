//! The tombstones of deleted sessions.
//!
//! Owns `session_deletions` and `session_deletion_ranges`. A deleted session's
//! row is gone with its history, and its tombstone keeps only its identity, who
//! deleted it, when, and the ledger ranges removed, one row of
//! `session_deletion_ranges` each, which is what `oath doctor` reads to tell a
//! deletion's gap in `global_seq` from corruption. The tombstone holds every
//! range however many there are; `session.deleted` carries them only while they
//! fit in one event. A tombstone is written once, in the commit that removes
//! the session and records `session.deleted`, and never changes.

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use oath_core::checkpoint::GlobalSeqRange;
use oath_core::event::GlobalSeq;
use oath_core::ids::{PrincipalId, SessionId};
use oath_core::session::SessionDeletion;

use super::{
    classify_insert_error, column, id_from_sql, timestamp_from_sql, u64_from_sql, u64_to_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "session_deletions";
const RANGES: &str = "session_deletion_ranges";
const ENTITY: &str = "session deletion";

const COLUMNS: &str = "session_id, deleted_by, deleted_at";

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
        &format!("INSERT INTO session_deletions ({COLUMNS}) VALUES (?1, ?2, ?3)"),
        params![
            &id,
            deletion.deleted_by.to_string(),
            deletion.deleted_at.to_rfc3339(),
        ],
    )
    .map_err(|e| classify_insert_error(ENTITY, id.clone(), e))?;
    let mut statement = tx.prepare(
        "INSERT INTO session_deletion_ranges (session_id, first_seq, last_seq)
         VALUES (?1, ?2, ?3)",
    )?;
    for range in &deletion.removed {
        statement
            .execute(params![
                &id,
                u64_to_sql(RANGES, "first_seq", range.first.get())?,
                u64_to_sql(RANGES, "last_seq", range.last.get())?,
            ])
            .map_err(|e| classify_insert_error(ENTITY, id.clone(), e))?;
    }
    Ok(())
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
            |row| Ok(from_row(connection, row)),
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
        out.push(from_row(connection, row)?);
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
    read_ranges(
        connection,
        "SELECT first_seq, last_seq FROM session_deletion_ranges ORDER BY first_seq",
        [],
    )
}

/// How many ranges `session_id`'s deletion removed, the count
/// `session.deleted` carries.
///
/// # Errors
///
/// As [`get`].
pub fn range_count(connection: &Connection, session_id: SessionId) -> StoreResult<u64> {
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM session_deletion_ranges WHERE session_id = ?1",
        [session_id.to_string()],
        |row| row.get(0),
    )?;
    u64_from_sql(RANGES, "session_id", count)
}

fn read_ranges<P: rusqlite::Params>(
    connection: &Connection,
    sql: &str,
    params: P,
) -> StoreResult<Vec<GlobalSeqRange>> {
    let mut statement = connection.prepare(sql)?;
    let mut rows = statement.query(params)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let first = GlobalSeq::new(u64_from_sql(RANGES, "first_seq", column(row, 0)?)?);
        let last = GlobalSeq::new(u64_from_sql(RANGES, "last_seq", column(row, 1)?)?);
        out.push(GlobalSeqRange::new(first, last).ok_or_else(|| {
            StoreError::corrupt(RANGES, "last_seq", "a range ends before it begins")
        })?);
    }
    Ok(out)
}

fn from_row(connection: &Connection, row: &rusqlite::Row<'_>) -> StoreResult<SessionDeletion> {
    let session_id = id_from_sql::<SessionId>(TABLE, "session_id", &column::<String>(row, 0)?)?;
    Ok(SessionDeletion {
        session_id,
        deleted_by: id_from_sql::<PrincipalId>(TABLE, "deleted_by", &column::<String>(row, 1)?)?,
        deleted_at: timestamp_from_sql(TABLE, "deleted_at", &column::<String>(row, 2)?)?,
        removed: read_ranges(
            connection,
            "SELECT first_seq, last_seq FROM session_deletion_ranges
             WHERE session_id = ?1 ORDER BY first_seq",
            [session_id.to_string()],
        )?,
    })
}
