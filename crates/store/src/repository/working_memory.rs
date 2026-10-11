//! The working-memory store.
//!
//! Owns `working_memory`. Working memory is stored and disposable: an item is
//! read only by its own agent's context compilation, never treated as true, and
//! expired, its words removed, when its task ends. Nothing else in the host
//! reads this table.

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use oath_core::ids::{AgentId, ArtifactId, TaskId, WorkingMemoryItemId};
use oath_core::memory::{UnitInterval, WorkingMemoryItem, WorkingMemoryStatus};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, opt_text,
    opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "working_memory";
const ENTITY: &str = "working-memory item";

const COLUMNS: &str = "id, task_id, agent_id, kind, content, source_ref, priority, status, \
                       created_at, expires_at, content_artifact_id";

/// Record an item. Commits with `working_memory.item.created`.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if it is already recorded, and
/// [`crate::StoreError::MissingReference`] if its task, agent or artifact is
/// not.
pub(crate) fn insert(
    tx: &Transaction<'_>,
    item: &WorkingMemoryItem,
    content_artifact_id: ArtifactId,
) -> StoreResult<()> {
    let result = tx.execute(
        &format!(
            "INSERT INTO working_memory ({COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
        ),
        params![
            item.id.to_string(),
            item.task_id.to_string(),
            item.agent_id.to_string(),
            enum_to_sql(&item.kind)?,
            item.content,
            item.source_ref,
            item.priority.get(),
            enum_to_sql(&item.status)?,
            item.created_at.to_rfc3339(),
            item.expires_at.map(|at| at.to_rfc3339()),
            content_artifact_id.to_string(),
        ],
    );
    result
        .map(|_| ())
        .map_err(|e| classify_insert_error(ENTITY, item.id.to_string(), e))
}

/// Expire an item: its words go, its content and its `source_ref` alike,
/// and its identity stays. Commits with
/// `working_memory.item.expired`. Expiring one already expired changes
/// nothing.
///
/// # Errors
///
/// Returns [`crate::StoreError::NotFound`] if the item does not exist.
pub(crate) fn expire(tx: &Transaction<'_>, item_id: WorkingMemoryItemId) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE working_memory SET status = 'EXPIRED', content = '', source_ref = NULL WHERE id = ?1",
        params![item_id.to_string()],
    )?;
    if changed == 0 {
        return Err(StoreError::NotFound {
            entity: ENTITY,
            id: item_id.to_string(),
        });
    }
    Ok(())
}

/// One agent's active items for one task, highest priority first, then
/// newest first: what its own context compilation reads, and nothing else
/// should.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn active_for_agent(
    connection: &Connection,
    agent_id: AgentId,
    task_id: TaskId,
) -> StoreResult<Vec<WorkingMemoryItem>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM working_memory
         WHERE agent_id = ?1 AND task_id = ?2 AND status = 'ACTIVE'
         ORDER BY priority DESC, created_at DESC, id DESC"
    ))?;
    let mut rows = statement.query([agent_id.to_string(), task_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?.0);
    }
    Ok(out)
}

/// Every item of `agent_id`'s still active, with the artifact holding its
/// words: what expiry at its task's end reaches.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn active_with_artifacts(
    connection: &Connection,
    agent_id: AgentId,
) -> StoreResult<Vec<(WorkingMemoryItem, ArtifactId)>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM working_memory
         WHERE agent_id = ?1 AND status = 'ACTIVE' ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([agent_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// Whether `artifact_id` holds a working-memory note's words: an item's, or
/// the arguments of a `memory.note` call that never became one, refused or
/// never run. What every reader of artifacts refuses, so a note is shown only
/// to its own agent, and only through its compilation.
///
/// # Errors
///
/// Returns [`crate::StoreError::Sqlite`] if a table cannot be read.
pub fn holds_note(connection: &Connection, artifact_id: ArtifactId) -> StoreResult<bool> {
    Ok(connection
        .query_row(
            "SELECT 1 FROM working_memory WHERE content_artifact_id = ?1
             UNION ALL
             SELECT 1 FROM operations WHERE kind = 'memory.note' AND input_ref = ?1
             LIMIT 1",
            [artifact_id.to_string()],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// The artifacts holding the words of every `memory.note` call `agent_id`
/// made for `task_id`, whether or not it became an item: what expiry at the
/// task's end purges.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn note_artifacts(
    connection: &Connection,
    agent_id: AgentId,
    task_id: TaskId,
) -> StoreResult<Vec<ArtifactId>> {
    let mut statement = connection.prepare(
        "SELECT input_ref FROM operations
         WHERE kind = 'memory.note' AND agent_id = ?1 AND task_id = ?2 AND input_ref IS NOT NULL
         UNION
         SELECT content_artifact_id FROM working_memory WHERE agent_id = ?1 AND task_id = ?2",
    )?;
    let mut rows = statement.query([agent_id.to_string(), task_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(id_from_sql::<ArtifactId>(
            "operations",
            "input_ref",
            &column::<String>(row, 0)?,
        )?);
    }
    Ok(out)
}

/// One item, in any status.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(
    connection: &Connection,
    item_id: WorkingMemoryItemId,
) -> StoreResult<Option<WorkingMemoryItem>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM working_memory WHERE id = ?1"
    ))?;
    let mut rows = statement.query([item_id.to_string()])?;
    rows.next()?
        .map(|row| from_row(row).map(|(item, _)| item))
        .transpose()
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<(WorkingMemoryItem, ArtifactId)> {
    let priority: f64 = column(row, 6)?;
    let item = WorkingMemoryItem {
        id: id_from_sql::<WorkingMemoryItemId>(TABLE, "id", &column::<String>(row, 0)?)?,
        task_id: id_from_sql::<TaskId>(TABLE, "task_id", &column::<String>(row, 1)?)?,
        agent_id: id_from_sql::<AgentId>(TABLE, "agent_id", &column::<String>(row, 2)?)?,
        kind: enum_from_sql(TABLE, "kind", &column::<String>(row, 3)?)?,
        content: column(row, 4)?,
        source_ref: opt_text(row, 5)?,
        priority: UnitInterval::new(priority)
            .map_err(|e| StoreError::corrupt(TABLE, "priority", e.to_string()))?,
        status: enum_from_sql::<WorkingMemoryStatus>(TABLE, "status", &column::<String>(row, 7)?)?,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 8)?)?,
        expires_at: opt_timestamp_from_sql(TABLE, "expires_at", opt_text(row, 9)?)?,
    };
    let artifact =
        id_from_sql::<ArtifactId>(TABLE, "content_artifact_id", &column::<String>(row, 10)?)?;
    Ok((item, artifact))
}
