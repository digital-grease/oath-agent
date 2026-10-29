//! The runtime checkpoint store.
//!
//! Owns `runtime_checkpoints`, the table reserves for `RuntimeCheckpoint`. A
//! checkpoint is inserted by `runtime.checkpoint.created`, in the same commit,
//! at a session's quiescent point, and never changes. It accelerates resume and
//! is never authoritative over the events after its cut, so what reads one
//! replays what follows it.

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use oath_core::checkpoint::{LedgerCursor, RuntimeCheckpoint};
use oath_core::event::GlobalSeq;
use oath_core::ids::{
    ArtifactId, CheckpointId, ContextCheckpointId, EventId, SessionId, WorkspaceId,
};

use super::{
    classify_insert_error, column, id_from_sql, opt_id_from_sql, opt_text, timestamp_from_sql,
    u64_from_sql, u64_to_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "runtime_checkpoints";
const ENTITY: &str = "runtime checkpoint";

const COLUMNS: &str = "id, session_id, at_event_id, at_global_seq, task_state_version, \
                       context_checkpoint_id, workspace_snapshot_ref, memory_watermark, \
                       child_registry_watermark, kernel_snapshot_artifact, created_at, \
                       task_state_artifact";

/// Record a checkpoint. Commits with `runtime.checkpoint.created`.
///
/// The cursor's two halves are checked against the ledger before the row is
/// written: its event must be the session's and stand at its `global_seq`.
/// A mismatch is corruption, refused rather than repaired by trusting one
/// half over the other.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] if it is stored,
/// [`StoreError::MissingReference`] if its session, its cursor's event or its
/// task state's artifact is not stored, and [`StoreError::CorruptRow`] if the
/// cursor's halves disagree or name another session's event.
pub(crate) fn insert(tx: &Transaction<'_>, checkpoint: &RuntimeCheckpoint) -> StoreResult<()> {
    let at: Option<(i64, Option<String>)> = tx
        .query_row(
            "SELECT global_seq, session_id FROM events WHERE id = ?1",
            [checkpoint.at_cursor.event_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((seq, session)) = at else {
        return Err(StoreError::MissingReference {
            entity: ENTITY,
            id: checkpoint.id.to_string(),
        });
    };
    if u64_from_sql("events", "global_seq", seq)? != checkpoint.at_cursor.global_seq.get() {
        return Err(StoreError::corrupt(
            TABLE,
            "at_cursor",
            format!(
                "event {} is at {seq}, not {}",
                checkpoint.at_cursor.event_id, checkpoint.at_cursor.global_seq
            ),
        ));
    }
    if session.as_deref() != Some(checkpoint.session_id.to_string().as_str()) {
        return Err(StoreError::corrupt(
            TABLE,
            "at_cursor",
            format!(
                "event {} is not session {}'s",
                checkpoint.at_cursor.event_id, checkpoint.session_id
            ),
        ));
    }
    tx.execute(
        &format!(
            "INSERT INTO runtime_checkpoints ({COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)"
        ),
        params![
            checkpoint.id.to_string(),
            checkpoint.session_id.to_string(),
            checkpoint.at_cursor.event_id.to_string(),
            u64_to_sql(
                TABLE,
                "at_global_seq",
                checkpoint.at_cursor.global_seq.get()
            )?,
            checkpoint
                .task_state_version
                .map(|v| u64_to_sql(TABLE, "task_state_version", v))
                .transpose()?,
            checkpoint.context_checkpoint_id.map(|id| id.to_string()),
            checkpoint.workspace_snapshot_ref.map(|id| id.to_string()),
            checkpoint
                .memory_watermark
                .map(|seq| u64_to_sql(TABLE, "memory_watermark", seq.get()))
                .transpose()?,
            checkpoint
                .child_registry_watermark
                .map(|seq| u64_to_sql(TABLE, "child_registry_watermark", seq.get()))
                .transpose()?,
            checkpoint.kernel_snapshot_artifact.map(|id| id.to_string()),
            checkpoint.created_at.to_rfc3339(),
            checkpoint.task_state_artifact.map(|id| id.to_string()),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error(ENTITY, checkpoint.id.to_string(), e))
}

/// One checkpoint by identity.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(
    connection: &Connection,
    checkpoint_id: CheckpointId,
) -> StoreResult<Option<RuntimeCheckpoint>> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM runtime_checkpoints WHERE id = ?1"),
            [checkpoint_id.to_string()],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// A session's latest checkpoint, the one a resume and a fork start.
///
/// # Errors
///
/// As [`get`].
pub fn latest_for_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Option<RuntimeCheckpoint>> {
    connection
        .query_row(
            &format!(
                "SELECT {COLUMNS} FROM runtime_checkpoints WHERE session_id = ?1
                 ORDER BY at_global_seq DESC, id DESC LIMIT 1"
            ),
            [session_id.to_string()],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// A session's latest checkpoint whose cut is at or before `seq`: the one a
/// reader bounded above by `seq` may start from.
///
/// # Errors
///
/// As [`get`].
pub fn at_or_before(
    connection: &Connection,
    session_id: SessionId,
    seq: GlobalSeq,
) -> StoreResult<Option<RuntimeCheckpoint>> {
    connection
        .query_row(
            &format!(
                "SELECT {COLUMNS} FROM runtime_checkpoints
                 WHERE session_id = ?1 AND at_global_seq <= ?2
                 ORDER BY at_global_seq DESC, id DESC LIMIT 1"
            ),
            params![
                session_id.to_string(),
                u64_to_sql(TABLE, "at_global_seq", seq.get())?
            ],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// The session's last event other than a checkpoint's own
/// `runtime.checkpoint.created`: the cut a checkpoint taken now is taken at.
/// `None` for a session with no events.
///
/// A checkpoint's own event is passed by, since it records the cut and adds
/// nothing a checkpoint would hold: a second checkpoint with nothing
/// recorded since the first is at the same cut, and is not written.
///
/// # Errors
///
/// As [`get`].
pub fn session_cut(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Option<LedgerCursor>> {
    connection
        .query_row(
            "SELECT id, global_seq FROM events
             WHERE session_id = ?1 AND type <> 'runtime.checkpoint.created'
             ORDER BY global_seq DESC LIMIT 1",
            [session_id.to_string()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
        )
        .optional()?
        .map(|(id, seq)| {
            Ok(LedgerCursor::new(
                id_from_sql::<EventId>("events", "id", &id)?,
                GlobalSeq::new(u64_from_sql("events", "global_seq", seq)?),
            ))
        })
        .transpose()
}

/// The position of the session's latest memory event at or before
/// `through`: a checkpoint's `memory_watermark`. A memory event is one whose
/// type is `memory.` family, and it is the session's when it was recorded for
/// the session, as a proposal, a recall and a consolidation of it are.
///
/// # Errors
///
/// As [`get`].
pub fn memory_watermark(
    connection: &Connection,
    session_id: SessionId,
    through: GlobalSeq,
) -> StoreResult<Option<GlobalSeq>> {
    // `memory/` is the first string after every `memory.` one, so the range
    // is the family, read along `events_type_idx`'s order.
    let latest: Option<i64> = connection.query_row(
        "SELECT MAX(global_seq) FROM events
         WHERE session_id = ?1 AND global_seq <= ?2
           AND type >= 'memory.' AND type < 'memory/'",
        params![
            session_id.to_string(),
            u64_to_sql("events", "global_seq", through.get())?
        ],
        |row| row.get(0),
    )?;
    latest
        .map(|raw| u64_from_sql("events", "global_seq", raw).map(GlobalSeq::new))
        .transpose()
}

/// A session's checkpoints, oldest first: its history of quiescent points.
///
/// # Errors
///
/// As [`get`].
pub fn list_for_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Vec<RuntimeCheckpoint>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM runtime_checkpoints WHERE session_id = ?1
         ORDER BY at_global_seq, id"
    ))?;
    let mut rows = statement.query([session_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn opt_seq(
    row: &rusqlite::Row<'_>,
    index: usize,
    name: &'static str,
) -> StoreResult<Option<GlobalSeq>> {
    column::<Option<i64>>(row, index)?
        .map(|raw| u64_from_sql(TABLE, name, raw).map(GlobalSeq::new))
        .transpose()
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<RuntimeCheckpoint> {
    Ok(RuntimeCheckpoint {
        id: id_from_sql::<CheckpointId>(TABLE, "id", &column::<String>(row, 0)?)?,
        session_id: id_from_sql::<SessionId>(TABLE, "session_id", &column::<String>(row, 1)?)?,
        // Both halves, as the table's NOT NULL columns keep them.
        at_cursor: LedgerCursor::new(
            id_from_sql::<EventId>(TABLE, "at_event_id", &column::<String>(row, 2)?)?,
            GlobalSeq::new(u64_from_sql(
                TABLE,
                "at_global_seq",
                column::<i64>(row, 3)?,
            )?),
        ),
        task_state_version: column::<Option<i64>>(row, 4)?
            .map(|raw| u64_from_sql(TABLE, "task_state_version", raw))
            .transpose()?,
        context_checkpoint_id: opt_id_from_sql::<ContextCheckpointId>(
            TABLE,
            "context_checkpoint_id",
            opt_text(row, 5)?,
        )?,
        workspace_snapshot_ref: opt_id_from_sql::<WorkspaceId>(
            TABLE,
            "workspace_snapshot_ref",
            opt_text(row, 6)?,
        )?,
        memory_watermark: opt_seq(row, 7, "memory_watermark")?,
        child_registry_watermark: opt_seq(row, 8, "child_registry_watermark")?,
        kernel_snapshot_artifact: opt_id_from_sql::<ArtifactId>(
            TABLE,
            "kernel_snapshot_artifact",
            opt_text(row, 9)?,
        )?,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 10)?)?,
        task_state_artifact: opt_id_from_sql::<ArtifactId>(
            TABLE,
            "task_state_artifact",
            opt_text(row, 11)?,
        )?,
    })
}
