//! The person question store.
//!
//! Owns `person_questions`: a question a session's root agent put to its
//! person, inserted by `session.question.asked`, answered by
//! `session.question.answered` and withdrawn by `session.question.withdrawn`,
//! each in its event's commit. A question leaves `PENDING` once, and the table
//! holds an answer, who gave it and when exactly while it is `ANSWERED`.

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use oath_core::Timestamp;
use oath_core::ids::{AgentId, PersonQuestionId, PrincipalId, SessionId, TaskId};
use oath_core::session::{PersonQuestion, PersonQuestionStatus};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "person_questions";
const ENTITY: &str = "person question";

const COLUMNS: &str = "id, session_id, task_id, agent_id, question, choices, status, answer, \
                       answered_by, asked_at, answered_at";

/// Record a question. Commits with `session.question.asked`.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] if it is stored, and
/// [`StoreError::MissingReference`] if its session, task, agent or answerer
/// is not.
pub(crate) fn insert(tx: &Transaction<'_>, question: &PersonQuestion) -> StoreResult<()> {
    tx.execute(
        &format!(
            "INSERT INTO person_questions ({COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
        ),
        params![
            question.id.to_string(),
            question.session_id.to_string(),
            question.task_id.to_string(),
            question.agent_id.to_string(),
            question.question,
            json_to_sql(TABLE, "choices", &question.choices)?,
            enum_to_sql(&question.status)?,
            question.answer,
            question.answered_by.map(|id| id.to_string()),
            question.asked_at.to_rfc3339(),
            question.answered_at.map(|at| at.to_rfc3339()),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error(ENTITY, question.id.to_string(), e))
}

/// Record the person's answer. Commits with `session.question.answered`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown question and
/// [`StoreError::InvalidTransition`] for one no longer pending.
pub(crate) fn answer(
    tx: &Transaction<'_>,
    question_id: PersonQuestionId,
    answer: &str,
    answered_by: PrincipalId,
    now: Timestamp,
) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE person_questions
         SET status = 'ANSWERED', answer = ?1, answered_by = ?2, answered_at = ?3
         WHERE id = ?4 AND status = 'PENDING'",
        params![
            answer,
            answered_by.to_string(),
            now.to_rfc3339(),
            question_id.to_string()
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(refused(
        tx,
        question_id,
        "ANSWERED, which only a pending question becomes",
    )?)
}

/// End a pending question unanswered. Commits with
/// `session.question.withdrawn`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown question and
/// [`StoreError::InvalidTransition`] for one no longer pending.
pub(crate) fn withdraw(tx: &Transaction<'_>, question_id: PersonQuestionId) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE person_questions SET status = 'WITHDRAWN' WHERE id = ?1 AND status = 'PENDING'",
        [question_id.to_string()],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(refused(
        tx,
        question_id,
        "WITHDRAWN, which only a pending question becomes",
    )?)
}

/// The error for a transition that changed no row: an unknown question, or
/// one not pending.
fn refused(
    tx: &Transaction<'_>,
    question_id: PersonQuestionId,
    target: &'static str,
) -> StoreResult<StoreError> {
    let id = question_id.to_string();
    Ok(match get(tx, question_id)? {
        None => StoreError::NotFound { entity: ENTITY, id },
        Some(found) => StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual: enum_to_sql(&found.status)?,
            target,
        },
    })
}

/// One question by identity.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(
    connection: &Connection,
    question_id: PersonQuestionId,
) -> StoreResult<Option<PersonQuestion>> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM person_questions WHERE id = ?1"),
            [question_id.to_string()],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// A session's questions still waiting for its person, oldest first: what
/// its snapshot lists.
///
/// # Errors
///
/// As [`get`].
pub fn list_pending_for_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Vec<PersonQuestion>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM person_questions WHERE session_id = ?1 AND status = 'PENDING'
         ORDER BY asked_at, id"
    ))?;
    let mut rows = statement.query([session_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<PersonQuestion> {
    Ok(PersonQuestion {
        id: id_from_sql::<PersonQuestionId>(TABLE, "id", &column::<String>(row, 0)?)?,
        session_id: id_from_sql::<SessionId>(TABLE, "session_id", &column::<String>(row, 1)?)?,
        task_id: id_from_sql::<TaskId>(TABLE, "task_id", &column::<String>(row, 2)?)?,
        agent_id: id_from_sql::<AgentId>(TABLE, "agent_id", &column::<String>(row, 3)?)?,
        question: column(row, 4)?,
        choices: json_from_sql(TABLE, "choices", &column::<String>(row, 5)?)?,
        status: enum_from_sql::<PersonQuestionStatus>(TABLE, "status", &column::<String>(row, 6)?)?,
        answer: opt_text(row, 7)?,
        answered_by: opt_id_from_sql::<PrincipalId>(TABLE, "answered_by", opt_text(row, 8)?)?,
        asked_at: timestamp_from_sql(TABLE, "asked_at", &column::<String>(row, 9)?)?,
        answered_at: opt_timestamp_from_sql(TABLE, "answered_at", opt_text(row, 10)?)?,
    })
}
