//! Projection watermarks.
//!
//! Derived projections — full-text indexes, vector indexes, analytics — track a
//! watermark and are safe to drop and rebuild. Nothing canonical lives here.
//! Every row in this table is bookkeeping about how far a projector has
//! consumed the ledger, so losing it costs a rebuild and never costs a fact.
//!
//! That is also why this table carries no `version` column: a watermark is
//! owned by the single projector that advances it, and a rebuild rewrites it
//! from scratch rather than racing another writer for it.

use rusqlite::{Connection, Transaction, params};

use oath_core::Timestamp;
use oath_core::event::GlobalSeq;

use super::{column, timestamp_from_sql, u64_from_sql, u64_to_sql};
use crate::error::StoreResult;

const TABLE: &str = "projection_offsets";

const COLUMNS: &str = "projector, last_global_seq, updated_at";

/// How far one projector has consumed the ledger.
///
/// Deliberately not `Serialize`/`Deserialize`: this is storage bookkeeping, not
/// a domain record and not a wire type, so it has no export or protocol form to
/// keep in step with the column layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionOffset {
    /// The projector's stable name, which is also its primary key.
    pub projector: String,
    /// The last committed storage position this projector has processed.
    pub last_global_seq: GlobalSeq,
    /// When the watermark last moved.
    pub updated_at: Timestamp,
}

/// Record where a projector has reached, inserting or overwriting the row.
///
/// An upsert rather than an insert-or-update pair because a rebuilt projector
/// legitimately writes a watermark it has already written before, possibly a
/// lower one, and that is a normal advance rather than a conflict to report.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`](crate::error::StoreError::CorruptRow) if
/// the watermark exceeds SQLite's signed integer range, and
/// [`crate::StoreError::Sqlite`](crate::error::StoreError::Sqlite) for any other
/// failure.
pub(crate) fn set_offset(tx: &Transaction<'_>, offset: &ProjectionOffset) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO projection_offsets (projector, last_global_seq, updated_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(projector) DO UPDATE SET
             last_global_seq = excluded.last_global_seq,
             updated_at = excluded.updated_at",
        params![
            offset.projector,
            u64_to_sql(TABLE, "last_global_seq", offset.last_global_seq.get())?,
            offset.updated_at.to_rfc3339(),
        ],
    )?;
    Ok(())
}

/// Read one projector's watermark.
///
/// `None` means the projector has never recorded progress, which is the same
/// starting point as a reset one.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`](crate::error::StoreError::CorruptRow) if
/// a stored value cannot be decoded.
pub fn get_offset(
    connection: &Connection,
    projector: &str,
) -> StoreResult<Option<ProjectionOffset>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM projection_offsets WHERE projector = ?1"
    ))?;
    let mut rows = statement.query(params![projector])?;
    rows.next()?.map(from_row).transpose()
}

/// List every recorded watermark, by projector name.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`](crate::error::StoreError::CorruptRow) if
/// a stored value cannot be decoded.
pub fn list_offsets(connection: &Connection) -> StoreResult<Vec<ProjectionOffset>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM projection_offsets ORDER BY projector"
    ))?;
    let mut rows = statement.query(params![])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// Forget a projector's progress so it rebuilds from the beginning.
///
/// Returns whether a watermark was actually removed. A projector with no row is
/// already at the beginning, so resetting an unknown one is a no-op rather than
/// an error; this keeps a rebuild safe to re-run.
///
/// # Errors
///
/// Returns [`crate::StoreError::Sqlite`](crate::error::StoreError::Sqlite) if the
/// delete fails.
pub(crate) fn reset_offset(tx: &Transaction<'_>, projector: &str) -> StoreResult<bool> {
    let removed = tx.execute(
        "DELETE FROM projection_offsets WHERE projector = ?1",
        params![projector],
    )?;
    Ok(removed > 0)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<ProjectionOffset> {
    Ok(ProjectionOffset {
        projector: column::<String>(row, 0)?,
        last_global_seq: GlobalSeq::new(u64_from_sql(
            TABLE,
            "last_global_seq",
            column::<i64>(row, 1)?,
        )?),
        updated_at: timestamp_from_sql(TABLE, "updated_at", &column::<String>(row, 2)?)?,
    })
}
