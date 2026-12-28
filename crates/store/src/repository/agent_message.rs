//! The agent-message store.
//!
//! Owns `agent_messages`: messages between a parent and one of its own
//! children, or between a remote task or a program's and the agent that
//! delegated it, keyed by recipient, with their read state. A message is immutable once sent except
//! for `read_at`, which is set once, when it first enters a context sent to its
//! recipient's model.

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use oath_core::Timestamp;
use oath_core::agent::{AgentMessage, MessageReference};
use oath_core::ids::{AgentId, AgentMessageId, TaskId};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "agent_messages";
const ENTITY: &str = "agent message";

const COLUMNS: &str = "id, from_agent_id, to_agent_id, task_id, type, body, refs, in_reply_to, \
                       priority, read_at, created_at, remote_task_id, program_task_id";

/// Record a message. Commits with `agent.message.sent`, or for one with a
/// remote task at an end `remote_task.message.received` or
/// `remote_task.message.sent`, and for one with a program's
/// `program_task.message.received` or `program_task.message.sent`.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a malformed message,
/// [`StoreError::AlreadyExists`] if it is recorded, and
/// [`StoreError::MissingReference`] if an agent, the remote task, its task or
/// the question it answers is not.
pub(crate) fn insert(tx: &Transaction<'_>, message: &AgentMessage) -> StoreResult<()> {
    message.validate()?;
    tx.execute(
        &format!(
            "INSERT INTO agent_messages ({COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"
        ),
        params![
            message.id.to_string(),
            message.from_agent_id.map(|id| id.to_string()),
            message.to_agent_id.map(|id| id.to_string()),
            message.task_id.to_string(),
            enum_to_sql(&message.r#type)?,
            message.body,
            json_to_sql(TABLE, "refs", &message.references)?,
            message.in_reply_to.map(|id| id.to_string()),
            enum_to_sql(&message.priority)?,
            message.read_at.map(|at| at.to_rfc3339()),
            message.created_at.to_rfc3339(),
            message.remote_task_id.map(|id| id.to_string()),
            message.program_task_id.map(|id| id.to_string()),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error(ENTITY, message.id.to_string(), e))
}

/// Mark a message read at `now`. Commits with `agent.message.read`. A message
/// already read keeps the moment it was first read.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown message.
pub(crate) fn mark_read(
    tx: &Transaction<'_>,
    message_id: AgentMessageId,
    now: Timestamp,
) -> StoreResult<()> {
    let id = message_id.to_string();
    let exists: Option<i64> = tx
        .query_row("SELECT 1 FROM agent_messages WHERE id = ?1", [&id], |row| {
            row.get(0)
        })
        .optional()?;
    if exists.is_none() {
        return Err(StoreError::NotFound { entity: ENTITY, id });
    }
    tx.execute(
        "UPDATE agent_messages SET read_at = ?1 WHERE id = ?2 AND read_at IS NULL",
        params![now.to_rfc3339(), &id],
    )?;
    Ok(())
}

/// Read one message.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(
    connection: &Connection,
    message_id: AgentMessageId,
) -> StoreResult<Option<AgentMessage>> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM agent_messages WHERE id = ?1"),
            [message_id.to_string()],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// A recipient's unread messages, highest priority first and oldest first
/// within a priority: the order they are compiled.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn unread_for(connection: &Connection, recipient: AgentId) -> StoreResult<Vec<AgentMessage>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM agent_messages
         WHERE to_agent_id = ?1 AND read_at IS NULL
         ORDER BY CASE priority WHEN 'HIGH' THEN 0 WHEN 'NORMAL' THEN 1 ELSE 2 END,
                  created_at, rowid"
    ))?;
    let mut rows = statement.query([recipient.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// The messages between the remote task `remote_task_id` and the agent that
/// delegated it, oldest first.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn with_remote_task(
    connection: &Connection,
    remote_task_id: oath_core::ids::RemoteTaskId,
) -> StoreResult<Vec<AgentMessage>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM agent_messages
         WHERE remote_task_id = ?1 ORDER BY created_at, rowid"
    ))?;
    let mut rows = statement.query([remote_task_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// The messages between the program's task `program_task_id` and the agent that
/// delegated it, oldest first.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn with_program_task(
    connection: &Connection,
    program_task_id: oath_core::ids::ProgramTaskId,
) -> StoreResult<Vec<AgentMessage>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM agent_messages
         WHERE program_task_id = ?1 ORDER BY created_at, rowid"
    ))?;
    let mut rows = statement.query([program_task_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// The answers to a question, oldest first.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn answers_to(
    connection: &Connection,
    question: AgentMessageId,
) -> StoreResult<Vec<AgentMessage>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM agent_messages
         WHERE in_reply_to = ?1 ORDER BY created_at, rowid"
    ))?;
    let mut rows = statement.query([question.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<AgentMessage> {
    let message = AgentMessage {
        id: id_from_sql::<AgentMessageId>(TABLE, "id", &column::<String>(row, 0)?)?,
        from_agent_id: opt_id_from_sql::<AgentId>(TABLE, "from_agent_id", opt_text(row, 1)?)?,
        to_agent_id: opt_id_from_sql::<AgentId>(TABLE, "to_agent_id", opt_text(row, 2)?)?,
        remote_task_id: opt_id_from_sql(TABLE, "remote_task_id", opt_text(row, 11)?)?,
        program_task_id: opt_id_from_sql(TABLE, "program_task_id", opt_text(row, 12)?)?,
        task_id: id_from_sql::<TaskId>(TABLE, "task_id", &column::<String>(row, 3)?)?,
        r#type: enum_from_sql(TABLE, "type", &column::<String>(row, 4)?)?,
        body: column(row, 5)?,
        references: json_from_sql::<Vec<MessageReference>>(
            TABLE,
            "refs",
            &column::<String>(row, 6)?,
        )?,
        in_reply_to: opt_id_from_sql::<AgentMessageId>(TABLE, "in_reply_to", opt_text(row, 7)?)?,
        priority: enum_from_sql(TABLE, "priority", &column::<String>(row, 8)?)?,
        read_at: opt_timestamp_from_sql(TABLE, "read_at", opt_text(row, 9)?)?,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 10)?)?,
    };
    message
        .validate()
        .map_err(|e| StoreError::corrupt(TABLE, "id", e))?;
    Ok(message)
}
