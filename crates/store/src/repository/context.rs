//! The context checkpoint store.
//!
//! Owns `context_checkpoints`. A checkpoint is inserted by
//! `context.checkpoint.created`, in the same commit, and never changes after:
//! the next compaction makes another, naming this one as its parent. Its body
//! is an artifact, so the row holds only what finds and orders a session's
//! checkpoints.

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use oath_core::checkpoint::{ContextCheckpoint, LedgerCursor};
use oath_core::event::GlobalSeq;
use oath_core::ids::{
    AgentId, ArtifactId, ContextCheckpointId, EventId, SessionId, TaskId, TurnId,
};

use super::{
    classify_insert_error, column, id_from_sql, opt_id_from_sql, opt_text, timestamp_from_sql,
    u64_from_sql, u64_to_sql,
};
use crate::error::StoreResult;

const TABLE: &str = "context_checkpoints";
const ENTITY: &str = "context checkpoint";

const COLUMNS: &str = "id, session_id, task_id, agent_id, turn_id, sequence, \
                       parent_checkpoint_id, covered_through_event_id, \
                       covered_through_global_seq, body_artifact_id, created_at";

/// Record a checkpoint. Commits with `context.checkpoint.created`.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if it is stored or its session
/// already has a checkpoint of its sequence, and
/// [`crate::StoreError::MissingReference`] if its session, parent, covered
/// event or body artifact is not stored.
pub(crate) fn insert(tx: &Transaction<'_>, checkpoint: &ContextCheckpoint) -> StoreResult<()> {
    tx.execute(
        &format!(
            "INSERT INTO context_checkpoints ({COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
        ),
        params![
            checkpoint.id.to_string(),
            checkpoint.session_id.to_string(),
            checkpoint.task_id.map(|id| id.to_string()),
            checkpoint.agent_id.map(|id| id.to_string()),
            checkpoint.turn_id.map(|id| id.to_string()),
            i64::from(checkpoint.sequence),
            checkpoint.parent_checkpoint_id.map(|id| id.to_string()),
            checkpoint.covered_through.event_id.to_string(),
            u64_to_sql(
                TABLE,
                "covered_through_global_seq",
                checkpoint.covered_through.global_seq.get()
            )?,
            checkpoint.body_artifact_id.to_string(),
            checkpoint.created_at.to_rfc3339(),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error(ENTITY, checkpoint.id.to_string(), e))
}

/// One checkpoint by identity.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(
    connection: &Connection,
    checkpoint_id: ContextCheckpointId,
) -> StoreResult<Option<ContextCheckpoint>> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM context_checkpoints WHERE id = ?1"),
            [checkpoint_id.to_string()],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// A session's latest checkpoint, the one compilation renders.
///
/// # Errors
///
/// As [`get`].
pub fn latest(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Option<ContextCheckpoint>> {
    connection
        .query_row(
            &format!(
                "SELECT {COLUMNS} FROM context_checkpoints WHERE session_id = ?1
                 ORDER BY sequence DESC LIMIT 1"
            ),
            [session_id.to_string()],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// A session's checkpoints, oldest first.
///
/// # Errors
///
/// As [`get`].
pub fn list(connection: &Connection, session_id: SessionId) -> StoreResult<Vec<ContextCheckpoint>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM context_checkpoints WHERE session_id = ?1 ORDER BY sequence"
    ))?;
    let mut rows = statement.query([session_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<ContextCheckpoint> {
    let sequence: i64 = column(row, 5)?;
    Ok(ContextCheckpoint {
        id: id_from_sql::<ContextCheckpointId>(TABLE, "id", &column::<String>(row, 0)?)?,
        session_id: id_from_sql::<SessionId>(TABLE, "session_id", &column::<String>(row, 1)?)?,
        task_id: opt_id_from_sql::<TaskId>(TABLE, "task_id", opt_text(row, 2)?)?,
        agent_id: opt_id_from_sql::<AgentId>(TABLE, "agent_id", opt_text(row, 3)?)?,
        turn_id: opt_id_from_sql::<TurnId>(TABLE, "turn_id", opt_text(row, 4)?)?,
        sequence: u32::try_from(u64_from_sql(TABLE, "sequence", sequence)?).map_err(|_| {
            crate::StoreError::CorruptRow {
                table: TABLE,
                column: "sequence",
                message: format!("{sequence} is not a sequence"),
            }
        })?,
        parent_checkpoint_id: opt_id_from_sql::<ContextCheckpointId>(
            TABLE,
            "parent_checkpoint_id",
            opt_text(row, 6)?,
        )?,
        covered_through: LedgerCursor::new(
            id_from_sql::<EventId>(
                TABLE,
                "covered_through_event_id",
                &column::<String>(row, 7)?,
            )?,
            GlobalSeq::new(u64_from_sql(
                TABLE,
                "covered_through_global_seq",
                column::<i64>(row, 8)?,
            )?),
        ),
        body_artifact_id: id_from_sql::<ArtifactId>(
            TABLE,
            "body_artifact_id",
            &column::<String>(row, 9)?,
        )?,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 10)?)?,
    })
}
