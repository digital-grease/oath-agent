//! The setting proposal store.
//!
//! Owns `setting_proposals`: a change of its person's settings that an agent
//! proposed, inserted by `setting.proposed`, and settled by `setting.applied`,
//! `setting.dismissed` and `setting.undone`, each in its event's commit. One is
//! settled once, and only one that was applied is undone.

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use oath_core::Timestamp;
use oath_core::ids::{ArtifactId, SessionId, SettingProposalId};
use oath_core::setting::{SettingProposal, SettingProposalStatus};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "setting_proposals";
const ENTITY: &str = "setting proposal";

const COLUMNS: &str = "id, number, session_id, task_id, agent_id, keys, reach, needs, status, \
                       change_ref, shown, undo_ref, proposed_at, settled_at, begun_ref";

/// Record one. Commits with `setting.proposed`.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] if it, or another of its number, is
/// stored, and [`StoreError::MissingReference`] if what it names is not.
pub(crate) fn insert(tx: &Transaction<'_>, proposal: &SettingProposal) -> StoreResult<()> {
    tx.execute(
        &format!(
            "INSERT INTO setting_proposals ({COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)"
        ),
        params![
            proposal.id.to_string(),
            proposal.number,
            proposal.session_id.to_string(),
            proposal.task_id.to_string(),
            proposal.agent_id.to_string(),
            json_to_sql(TABLE, "keys", &proposal.keys)?,
            enum_to_sql(&proposal.reach)?,
            enum_to_sql(&proposal.needs)?,
            enum_to_sql(&proposal.status)?,
            proposal.change_ref.to_string(),
            proposal.shown.to_string(),
            proposal.undo_ref.map(|id| id.to_string()),
            proposal.proposed_at.to_rfc3339(),
            proposal.settled_at.map(|at| at.to_rfc3339()),
            proposal.begun_ref.map(|id| id.to_string()),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error(ENTITY, proposal.id.to_string(), e))
}

/// Keep `begun_ref`, what is about to be written of one, or that nothing is any
/// more. Commits with the event that says so.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown one and
/// [`StoreError::InvalidTransition`] for one that is over, or begun already.
pub(crate) fn begin(
    tx: &Transaction<'_>,
    id: SettingProposalId,
    begun_ref: Option<ArtifactId>,
) -> StoreResult<()> {
    let found = get(tx, id)?.ok_or_else(|| StoreError::NotFound {
        entity: ENTITY,
        id: id.to_string(),
    })?;
    let over = matches!(
        found.status,
        SettingProposalStatus::Undone | SettingProposalStatus::Dismissed
    );
    if over || (found.begun_ref.is_some() == begun_ref.is_some()) {
        return Err(StoreError::InvalidTransition {
            entity: ENTITY,
            id: id.to_string(),
            actual: enum_to_sql(&found.status)?,
            target: "begun, which one that is over or begun already is not",
        });
    }
    tx.execute(
        "UPDATE setting_proposals SET begun_ref = ?1 WHERE id = ?2",
        params![begun_ref.map(|id| id.to_string()), id.to_string()],
    )?;
    Ok(())
}

/// Settle one as `status`, with what undoes it where it is applied. Commits
/// with the event that says so.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown one and
/// [`StoreError::InvalidTransition`] for one that may not become that.
pub(crate) fn settle(
    tx: &Transaction<'_>,
    id: SettingProposalId,
    status: SettingProposalStatus,
    undo_ref: Option<ArtifactId>,
    now: Timestamp,
) -> StoreResult<()> {
    let found = get(tx, id)?.ok_or_else(|| StoreError::NotFound {
        entity: ENTITY,
        id: id.to_string(),
    })?;
    if !found.status.may_become(status) {
        return Err(StoreError::InvalidTransition {
            entity: ENTITY,
            id: id.to_string(),
            actual: enum_to_sql(&found.status)?,
            target: "settled so, which one that was settled is not again",
        });
    }
    let undo_ref = undo_ref.or(found.undo_ref);
    tx.execute(
        "UPDATE setting_proposals
         SET status = ?1, undo_ref = ?2, settled_at = ?3, begun_ref = NULL WHERE id = ?4",
        params![
            enum_to_sql(&status)?,
            undo_ref.map(|id| id.to_string()),
            now.to_rfc3339(),
            id.to_string()
        ],
    )?;
    Ok(())
}

/// One by identity.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(connection: &Connection, id: SettingProposalId) -> StoreResult<Option<SettingProposal>> {
    one(connection, "id = ?1", &id.to_string())
}

/// One by what its person calls it.
///
/// # Errors
///
/// As [`get`].
pub fn numbered(connection: &Connection, number: u32) -> StoreResult<Option<SettingProposal>> {
    one(connection, "number = ?1", &number)
}

fn one(
    connection: &Connection,
    by: &str,
    value: &dyn rusqlite::ToSql,
) -> StoreResult<Option<SettingProposal>> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM setting_proposals WHERE {by}"),
            [value],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// The latest that was applied before `turn` began and reaches its session,
/// where no turn it reaches that began since has completed: what a turn that
/// failed may have failed for.
///
/// # Errors
///
/// As [`get`].
pub fn applied_just_before(
    connection: &Connection,
    turn: &oath_core::session::Turn,
) -> StoreResult<Option<SettingProposal>> {
    connection
        .query_row(
            &format!(
                "SELECT {COLUMNS} FROM setting_proposals AS p
                 WHERE p.status = 'APPLIED' AND p.settled_at <= ?1
                   AND (p.reach = 'FROM_NOW_ON' OR p.session_id = ?2)
                   AND NOT EXISTS (
                       SELECT 1 FROM turns AS t
                       WHERE t.status = 'COMPLETED' AND t.started_at >= p.settled_at
                         AND (p.reach = 'FROM_NOW_ON' OR t.session_id = p.session_id))
                 ORDER BY p.settled_at DESC, p.number DESC LIMIT 1"
            ),
            params![turn.started_at.to_rfc3339(), turn.session_id.to_string()],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// Every one that something was about to be written of, as a host that died left
/// it.
///
/// # Errors
///
/// As [`get`].
pub fn begun(connection: &Connection) -> StoreResult<Vec<SettingProposal>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM setting_proposals WHERE begun_ref IS NOT NULL ORDER BY number"
    ))?;
    let rows = statement.query_map([], |row| Ok(from_row(row)))?;
    rows.map(|row| row?).collect()
}

/// Every one of `status`, or of any, of `session`, or of every one, the latest
/// proposed first, at most `most`.
///
/// # Errors
///
/// As [`get`].
pub fn list(
    connection: &Connection,
    session: Option<SessionId>,
    status: Option<SettingProposalStatus>,
    most: usize,
) -> StoreResult<Vec<SettingProposal>> {
    let status = status.as_ref().map(enum_to_sql).transpose()?;
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM setting_proposals
         WHERE (?1 IS NULL OR session_id = ?1) AND (?2 IS NULL OR status = ?2)
         ORDER BY number DESC LIMIT ?3"
    ))?;
    let rows = statement.query_map(
        params![
            session.map(|id| id.to_string()),
            status,
            i64::try_from(most).unwrap_or(i64::MAX)
        ],
        |row| Ok(from_row(row)),
    )?;
    rows.map(|row| row?).collect()
}

/// The number the next is called by: one past the highest there was.
///
/// # Errors
///
/// Returns the failure to read.
pub fn next_number(connection: &Connection) -> StoreResult<u32> {
    let highest: Option<u32> =
        connection.query_row("SELECT MAX(number) FROM setting_proposals", [], |row| {
            row.get(0)
        })?;
    Ok(highest.unwrap_or(0).saturating_add(1))
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<SettingProposal> {
    let text = |at: usize| column::<String>(row, at);
    Ok(SettingProposal {
        id: id_from_sql(TABLE, "id", &text(0)?)?,
        number: column(row, 1)?,
        session_id: id_from_sql(TABLE, "session_id", &text(2)?)?,
        task_id: id_from_sql(TABLE, "task_id", &text(3)?)?,
        agent_id: id_from_sql(TABLE, "agent_id", &text(4)?)?,
        keys: json_from_sql(TABLE, "keys", &text(5)?)?,
        reach: enum_from_sql(TABLE, "reach", &text(6)?)?,
        needs: enum_from_sql(TABLE, "needs", &text(7)?)?,
        status: enum_from_sql(TABLE, "status", &text(8)?)?,
        change_ref: id_from_sql(TABLE, "change_ref", &text(9)?)?,
        shown: json_from_sql(TABLE, "shown", &format!("\"{}\"", text(10)?))?,
        undo_ref: opt_id_from_sql(TABLE, "undo_ref", opt_text(row, 11)?)?,
        proposed_at: timestamp_from_sql(TABLE, "proposed_at", &text(12)?)?,
        settled_at: opt_timestamp_from_sql(TABLE, "settled_at", opt_text(row, 13)?)?,
        begun_ref: opt_id_from_sql(TABLE, "begun_ref", opt_text(row, 14)?)?,
    })
}
