//! The browsers the host ran for agents.
//!
//! Owns `browser_runs`: a run is inserted by `browser.started` and ended by `browser.ended`, each
//! in the same commit as its event. And `page_checks`, what the host found of a page's checks,
//! written with the outcome of the list of steps that made them.

use rusqlite::{Connection, Transaction, params};

use oath_core::Timestamp;
use oath_core::browser::{BrowserEndReason, BrowserRun, PageChecks};
use oath_core::ids::{BrowserId, SessionId, TaskId};

use super::{
    classify_insert_error, enum_from_sql, enum_to_sql, id_from_sql, opt_text,
    opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "browser_runs";
const ENTITY: &str = "browser run";
const COLUMNS: &str = "id, session_id, agent_id, task_id, pages, site, process_id, started_at, \
                       ended_at, end_reason";

/// Record a browser that was started.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a record that contradicts itself,
/// [`StoreError::AlreadyExists`] if it is stored, and [`StoreError::MissingReference`] if its
/// session, task or process is not.
pub(crate) fn insert(tx: &Transaction<'_>, run: &BrowserRun) -> StoreResult<()> {
    run.validate()?;
    tx.execute(
        &format!(
            "INSERT INTO browser_runs ({COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"
        ),
        params![
            run.id.to_string(),
            run.session_id.to_string(),
            run.agent_id.to_string(),
            run.task_id.to_string(),
            enum_to_sql(&run.pages)?,
            run.site,
            run.process_id.to_string(),
            run.started_at.to_rfc3339(),
            run.ended_at.map(|at| at.to_rfc3339()),
            run.end_reason.as_ref().map(enum_to_sql).transpose()?,
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error(ENTITY, run.id.to_string(), e))
}

/// End one, with why.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown one and [`StoreError::InvalidTransition`] for
/// one already ended.
pub(crate) fn end(
    tx: &Transaction<'_>,
    browser_id: BrowserId,
    reason: BrowserEndReason,
    now: Timestamp,
) -> StoreResult<()> {
    let id = browser_id.to_string();
    let changed = tx.execute(
        "UPDATE browser_runs SET ended_at = ?1, end_reason = ?2
         WHERE id = ?3 AND ended_at IS NULL",
        params![now.to_rfc3339(), enum_to_sql(&reason)?, &id],
    )?;
    if changed == 1 {
        return Ok(());
    }
    match get(tx, browser_id)? {
        None => Err(StoreError::NotFound { entity: ENTITY, id }),
        Some(_) => Err(StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual: "ended".to_owned(),
            target: "ended, which a browser does once",
        }),
    }
}

/// Record what was found of a page's checks.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] where the same list's of the same page are stored, and
/// [`StoreError::MissingReference`] if its operation or browser is not.
pub(crate) fn insert_checks(tx: &Transaction<'_>, checks: &PageChecks) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO page_checks (operation_id, page, browser_id, held, checked_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            checks.operation_id.to_string(),
            checks.page,
            checks.browser_id.to_string(),
            checks.held,
            checks.checked_at.to_rfc3339(),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error("page's checks", checks.operation_id.to_string(), e))
}

/// Those made on `task_id`, the first found first, each with the process of its browser.
///
/// # Errors
///
/// As [`get`].
pub fn checks_for_task(
    connection: &Connection,
    task_id: TaskId,
) -> StoreResult<Vec<(PageChecks, oath_core::ids::ProcessId)>> {
    const CHECKS: &str = "page_checks";
    let mut statement = connection.prepare(
        "SELECT c.operation_id, c.browser_id, c.page, c.held, c.checked_at, b.process_id
         FROM page_checks c JOIN browser_runs b ON b.id = c.browser_id
         JOIN operations o ON o.id = c.operation_id
         WHERE o.task_id = ?1 ORDER BY c.checked_at, c.operation_id, c.page",
    )?;
    let mut rows = statement.query([task_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let text = |at: usize| row.get::<_, String>(at);
        out.push((
            PageChecks {
                operation_id: id_from_sql(CHECKS, "operation_id", &text(0)?)?,
                browser_id: id_from_sql(CHECKS, "browser_id", &text(1)?)?,
                page: text(2)?,
                held: row.get(3)?,
                checked_at: timestamp_from_sql(CHECKS, "checked_at", &text(4)?)?,
            },
            id_from_sql(TABLE, "process_id", &text(5)?)?,
        ));
    }
    Ok(out)
}

/// Read one.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(connection: &Connection, browser_id: BrowserId) -> StoreResult<Option<BrowserRun>> {
    Ok(list(connection, "id = ?1", &browser_id.to_string())?.pop())
}

/// Those of a session, the first started first.
///
/// # Errors
///
/// As [`get`].
pub fn list_for_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Vec<BrowserRun>> {
    list(connection, "session_id = ?1", &session_id.to_string())
}

/// Every one recorded running: what a host that starts finds its predecessor left.
///
/// # Errors
///
/// As [`get`].
pub fn list_running(connection: &Connection) -> StoreResult<Vec<BrowserRun>> {
    list(connection, "ended_at IS NULL AND ?1 = ''", "")
}

fn list(connection: &Connection, those: &str, with: &str) -> StoreResult<Vec<BrowserRun>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM browser_runs WHERE {those} ORDER BY started_at, id"
    ))?;
    let mut rows = statement.query([with])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<BrowserRun> {
    let text = |at: usize| row.get::<_, String>(at);
    let run = BrowserRun {
        id: id_from_sql(TABLE, "id", &text(0)?)?,
        session_id: id_from_sql(TABLE, "session_id", &text(1)?)?,
        agent_id: id_from_sql(TABLE, "agent_id", &text(2)?)?,
        task_id: id_from_sql(TABLE, "task_id", &text(3)?)?,
        pages: enum_from_sql(TABLE, "pages", &text(4)?)?,
        site: opt_text(row, 5)?,
        process_id: id_from_sql(TABLE, "process_id", &text(6)?)?,
        started_at: timestamp_from_sql(TABLE, "started_at", &text(7)?)?,
        ended_at: opt_timestamp_from_sql(TABLE, "ended_at", opt_text(row, 8)?)?,
        end_reason: opt_text(row, 9)?
            .map(|reason| enum_from_sql(TABLE, "end_reason", &reason))
            .transpose()?,
    };
    run.validate()?;
    Ok(run)
}
