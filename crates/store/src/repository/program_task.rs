//! The program-task store.
//!
//! Owns `program_tasks`: each task given to a program agent, recorded before
//! anything starts, with the view made for it, which never changes after; its
//! process is replaced each time it is taken up again. An ended one changes
//! no more.
//!
//! Each change reads the record, applies the change and checks the whole
//! record as the domain does before it is written, so a record the domain
//! would refuse is never stored, whatever the order of the writers.

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use oath_core::Timestamp;
use oath_core::ids::{ExtensionId, OperationId, ProcessId, ProgramTaskId, SessionId, TaskId};
use oath_core::program_agent::{
    ProgramGoesOn, ProgramPause, ProgramReport, ProgramTask, ProgramTaskEnding,
};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "program_tasks";
const ENTITY: &str = "program task";

const COLUMNS: &str = "id, integration_id, task_id, operation_id, requested_by_agent_id, \
                       session_id, role, workspace_id, process_id, program_version, report, \
                       ending, created_at, started_at, ended_at, continues, model, effort, runs, \
                       worked_ms, conversation_id, pause, paused_at, paused_until, limits, goes_on";

/// Record a program's task, before anything starts. Commits with
/// `program_task.created`.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a malformed record,
/// [`StoreError::AlreadyExists`] if it, its task or its operation is
/// recorded, [`StoreError::MissingReference`] if its integration, task,
/// operation, agent, session or the task it continues is not, and
/// [`StoreError::InvalidTransition`] for one that continues a task it cannot:
/// one not ended, of another program or session, or with no conversation.
pub(crate) fn insert(tx: &Transaction<'_>, task: &ProgramTask) -> StoreResult<()> {
    task.validate()?;
    if let Some(earlier) = task.continues {
        let earlier = existing(tx, earlier)?;
        if earlier.ended_at.is_none()
            || earlier.conversation_id.is_none()
            || earlier.integration_id != task.integration_id
            || earlier.session_id != task.session_id
        {
            return Err(invalid(&earlier, "continued"));
        }
    }
    tx.execute(
        &format!(
            "INSERT INTO program_tasks ({COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)"
        ),
        params![
            task.id.to_string(),
            task.integration_id.to_string(),
            task.task_id.to_string(),
            task.operation_id.to_string(),
            task.requested_by_agent_id.to_string(),
            task.session_id.to_string(),
            enum_to_sql(&task.role)?,
            task.workspace_id.map(|id| id.to_string()),
            task.process_id.map(|id| id.to_string()),
            task.program_version,
            report_to_sql(task)?,
            task.ending.as_ref().map(enum_to_sql).transpose()?,
            task.created_at.to_rfc3339(),
            task.started_at.map(|at| at.to_rfc3339()),
            task.ended_at.map(|at| at.to_rfc3339()),
            task.continues.map(|id| id.to_string()),
            task.model,
            task.effort,
            task.runs,
            worked_to_sql(task.worked_ms),
            task.conversation_id,
            task.pause.map(|p| enum_to_sql(&p.reason)).transpose()?,
            task.pause.map(|p| p.at.to_rfc3339()),
            task.pause.and_then(|p| p.until).map(|at| at.to_rfc3339()),
            json_to_sql(TABLE, "limits", &task.limits)?,
            task.pause
                .and_then(|p| p.goes_on)
                .as_ref()
                .map(enum_to_sql)
                .transpose()?,
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error(ENTITY, task.id.to_string(), e))
}

/// Record that the program started at `now`, or was taken up again, as
/// `process_id` in the view `workspace_id`. Commits with
/// `program_task.started`. One that is running is taken up again only in the
/// conversation it has, where its host found it ended or ended it to start it
/// anew: the one host that runs it knows that its last process is gone.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown program's task,
/// [`StoreError::InvalidTransition`] for one that is running and has no
/// conversation, or has ended, or
/// taken up in another view than its own or the one it continues in, and
/// [`StoreError::Domain`] for a start that leaves it malformed.
pub(crate) fn start(
    tx: &Transaction<'_>,
    program_task_id: ProgramTaskId,
    workspace_id: oath_core::ids::WorkspaceId,
    process_id: ProcessId,
    now: Timestamp,
) -> StoreResult<()> {
    let mut task = existing(tx, program_task_id)?;
    if (task.is_running() && task.conversation_id.is_none()) || task.ended_at.is_some() {
        return Err(invalid(&task, "started"));
    }
    let own = match (task.workspace_id, task.continues) {
        (Some(view), _) => Some(view),
        (None, Some(earlier)) => existing(tx, earlier)?.workspace_id,
        (None, None) => None,
    };
    if own.is_some_and(|view| view != workspace_id) {
        return Err(invalid(&task, "started in another view"));
    }
    task.workspace_id = Some(workspace_id);
    task.process_id = Some(process_id);
    task.runs += 1;
    task.pause = None;
    task.started_at.get_or_insert(now);
    write(tx, &task)
}

/// Record that the program's conversation opened, with the model, the effort and
/// the version it says it is. Commits with `program_task.conversation.opened`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown program's task,
/// [`StoreError::InvalidTransition`] for one not running, or whose
/// conversation is another, and [`StoreError::Domain`] for a name too long.
pub(crate) fn open_conversation(
    tx: &Transaction<'_>,
    program_task_id: ProgramTaskId,
    conversation_id: &str,
    model: Option<&str>,
    effort: Option<&str>,
    program_version: Option<&str>,
) -> StoreResult<()> {
    let mut task = existing(tx, program_task_id)?;
    if !task.is_running()
        || task
            .conversation_id
            .as_deref()
            .is_some_and(|open| open != conversation_id)
    {
        return Err(invalid(&task, "opened"));
    }
    task.conversation_id = Some(conversation_id.to_owned());
    if model.is_some() {
        task.model = model.map(str::to_owned);
    }
    if effort.is_some() {
        task.effort = effort.map(str::to_owned);
    }
    task.program_version = program_version.map(str::to_owned);
    write(tx, &task)
}

/// Record what the program's task goes on with: what it may use, a model or an
/// effort in place of its own, and, paused, how it goes on. Commits with
/// `program_task.extended`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown program's task,
/// [`StoreError::InvalidTransition`] for one that has ended, or that is to go
/// on and is not paused, and [`StoreError::Domain`] for limits that
/// are none or a pause that says no end.
pub(crate) fn extend(
    tx: &Transaction<'_>,
    program_task_id: ProgramTaskId,
    limits: oath_core::program_agent::ProgramLimits,
    model: Option<&str>,
    effort: Option<&str>,
    goes_on: Option<ProgramGoesOn>,
) -> StoreResult<()> {
    let mut task = existing(tx, program_task_id)?;
    if task.ended_at.is_some() || (goes_on.is_some() && task.pause.is_none()) {
        return Err(invalid(&task, "extended"));
    }
    task.limits = limits;
    if let Some(model) = model {
        task.model = Some(model.to_owned());
    }
    if let Some(effort) = effort {
        task.effort = Some(effort.to_owned());
    }
    if let Some(pause) = &mut task.pause {
        pause.goes_on = goes_on;
    }
    write(tx, &task)
}

/// Record that the program's task, at work, has worked `worked_ms` in all and says
/// it has used what `report` says. Commits with what it did by then. Never less
/// than before: a count that comes late is passed over.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown program's task and
/// [`StoreError::InvalidTransition`] for one that is not at work.
pub(crate) fn so_far(
    tx: &Transaction<'_>,
    program_task_id: ProgramTaskId,
    worked_ms: u64,
    report: &ProgramReport,
) -> StoreResult<()> {
    let mut task = existing(tx, program_task_id)?;
    if !task.is_running() {
        return Err(invalid(&task, "counted"));
    }
    task.worked_ms = task.worked_ms.max(worked_ms);
    task.report = Some(report.clone());
    write(tx, &task)
}

/// Record that the program's task was paused, having worked `worked_ms` in all.
/// Commits with `program_task.paused`. One already paused may be paused for
/// another reason, as when its host stops while it waits.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown program's task,
/// [`StoreError::InvalidTransition`] for one that never started, has ended, or
/// worked longer than it is said to have, and [`StoreError::Domain`] for one
/// with no conversation to take up.
pub(crate) fn pause(
    tx: &Transaction<'_>,
    program_task_id: ProgramTaskId,
    pause: ProgramPause,
    worked_ms: u64,
    report: Option<&ProgramReport>,
) -> StoreResult<()> {
    let mut task = existing(tx, program_task_id)?;
    if task.started_at.is_none() || task.ended_at.is_some() || worked_ms < task.worked_ms {
        return Err(invalid(&task, "paused"));
    }
    task.pause = Some(pause);
    task.worked_ms = worked_ms;
    if report.is_some() {
        task.report = report.cloned();
    }
    write(tx, &task)
}

/// Record that the program's task ended at `now`, as `ending`, having worked
/// `worked_ms` in all, with what the program said it used if it said. Commits
/// with `program_task.ended`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown program's task,
/// [`StoreError::InvalidTransition`] for one that has ended or worked longer
/// than it is said to have, and [`StoreError::Domain`] for an ending its record
/// contradicts.
pub(crate) fn end(
    tx: &Transaction<'_>,
    program_task_id: ProgramTaskId,
    ending: ProgramTaskEnding,
    worked_ms: u64,
    report: Option<&ProgramReport>,
    now: Timestamp,
) -> StoreResult<()> {
    let mut task = existing(tx, program_task_id)?;
    if task.ended_at.is_some() || worked_ms < task.worked_ms {
        return Err(invalid(&task, "ended"));
    }
    task.pause = None;
    task.ending = Some(ending);
    task.worked_ms = worked_ms;
    if report.is_some() {
        task.report = report.cloned();
    }
    task.ended_at = Some(now);
    write(tx, &task)
}

/// Milliseconds as SQLite holds them: past its range, its greatest.
fn worked_to_sql(worked_ms: u64) -> i64 {
    i64::try_from(worked_ms).unwrap_or(i64::MAX)
}

fn existing(tx: &Transaction<'_>, program_task_id: ProgramTaskId) -> StoreResult<ProgramTask> {
    get(tx, program_task_id)?.ok_or_else(|| StoreError::NotFound {
        entity: ENTITY,
        id: program_task_id.to_string(),
    })
}

fn invalid(task: &ProgramTask, target: &'static str) -> StoreError {
    StoreError::InvalidTransition {
        entity: ENTITY,
        id: task.id.to_string(),
        actual: match (task.ending, task.pause, task.started_at) {
            (Some(ending), _, _) => format!(
                "ended {}",
                enum_to_sql(&ending).unwrap_or_else(|_| "unreadable".to_owned())
            ),
            (None, Some(_), _) => "paused".to_owned(),
            (None, None, Some(_)) => "running".to_owned(),
            (None, None, None) => "recorded".to_owned(),
        },
        target,
    }
}

fn report_to_sql(task: &ProgramTask) -> StoreResult<Option<String>> {
    task.report
        .as_ref()
        .map(|report| json_to_sql(TABLE, "report", report))
        .transpose()
}

fn write(tx: &Transaction<'_>, task: &ProgramTask) -> StoreResult<()> {
    task.validate()?;
    tx.execute(
        "UPDATE program_tasks
         SET workspace_id = ?1, process_id = ?2, program_version = ?3, report = ?4, ending = ?5,
             started_at = ?6, ended_at = ?7, model = ?8, effort = ?9, runs = ?10,
             worked_ms = ?11, conversation_id = ?12, pause = ?13, paused_at = ?14,
             paused_until = ?15, limits = ?16, goes_on = ?17
         WHERE id = ?18",
        params![
            task.workspace_id.map(|id| id.to_string()),
            task.process_id.map(|id| id.to_string()),
            task.program_version,
            report_to_sql(task)?,
            task.ending.as_ref().map(enum_to_sql).transpose()?,
            task.started_at.map(|at| at.to_rfc3339()),
            task.ended_at.map(|at| at.to_rfc3339()),
            task.model,
            task.effort,
            task.runs,
            worked_to_sql(task.worked_ms),
            task.conversation_id,
            task.pause.map(|p| enum_to_sql(&p.reason)).transpose()?,
            task.pause.map(|p| p.at.to_rfc3339()),
            task.pause.and_then(|p| p.until).map(|at| at.to_rfc3339()),
            json_to_sql(TABLE, "limits", &task.limits)?,
            task.pause
                .and_then(|p| p.goes_on)
                .as_ref()
                .map(enum_to_sql)
                .transpose()?,
            task.id.to_string(),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error(ENTITY, task.id.to_string(), e))
}

/// One program's task.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(
    connection: &Connection,
    program_task_id: ProgramTaskId,
) -> StoreResult<Option<ProgramTask>> {
    one(connection, "id", &program_task_id.to_string())
}

/// The program's task the local task `task_id` carries the contract of.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn for_task(connection: &Connection, task_id: TaskId) -> StoreResult<Option<ProgramTask>> {
    one(connection, "task_id", &task_id.to_string())
}

/// The program's task the operation `operation_id` delegated.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn for_operation(
    connection: &Connection,
    operation_id: OperationId,
) -> StoreResult<Option<ProgramTask>> {
    one(connection, "operation_id", &operation_id.to_string())
}

/// The program's task that `program_task_id` was continued by, if any: never
/// one that was to and ended before it took its conversation up.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn continued_by(
    connection: &Connection,
    program_task_id: ProgramTaskId,
) -> StoreResult<Option<ProgramTask>> {
    Ok(list(
        connection,
        &format!(
            "SELECT {COLUMNS} FROM program_tasks
             WHERE continues = ?1 AND (ended_at IS NULL OR conversation_id IS NOT NULL)"
        ),
        [program_task_id.to_string()],
    )?
    .pop())
}

/// The program's tasks that worked in the view `workspace_id`, oldest first:
/// one, and those that continued it.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn in_view(
    connection: &Connection,
    workspace_id: oath_core::ids::WorkspaceId,
) -> StoreResult<Vec<ProgramTask>> {
    list(
        connection,
        &format!(
            "SELECT {COLUMNS} FROM program_tasks WHERE workspace_id = ?1 ORDER BY created_at, rowid"
        ),
        [workspace_id.to_string()],
    )
}

/// The program's task whose process, or whose last one, is `process_id`.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn for_process(
    connection: &Connection,
    process_id: ProcessId,
) -> StoreResult<Option<ProgramTask>> {
    one(connection, "process_id", &process_id.to_string())
}

/// A session's program tasks, oldest first.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn for_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Vec<ProgramTask>> {
    list(
        connection,
        &format!(
            "SELECT {COLUMNS} FROM program_tasks WHERE session_id = ?1 ORDER BY created_at, rowid"
        ),
        [session_id.to_string()],
    )
}

/// Every program's task not yet ended, in any session, oldest first: what a
/// host that starts pauses or records lost, since each program ended with the
/// host that ran it.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn unended(connection: &Connection) -> StoreResult<Vec<ProgramTask>> {
    list(
        connection,
        &format!(
            "SELECT {COLUMNS} FROM program_tasks WHERE ended_at IS NULL ORDER BY created_at, rowid"
        ),
        [],
    )
}

/// How many tasks of the program agent `integration_id` are recorded and
/// neither paused nor ended, in any session: what its configured number at once
/// is held against.
///
/// # Errors
///
/// Returns [`StoreError::Sqlite`] if the store cannot be read.
pub fn running_of(connection: &Connection, integration_id: ExtensionId) -> StoreResult<u64> {
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM program_tasks
         WHERE ended_at IS NULL AND pause IS NULL AND integration_id = ?1",
        [integration_id.to_string()],
        |row| row.get(0),
    )?;
    Ok(u64::try_from(count).unwrap_or(0))
}

fn one(connection: &Connection, key: &str, value: &str) -> StoreResult<Option<ProgramTask>> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM program_tasks WHERE {key} = ?1"),
            [value],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

fn list<P: rusqlite::Params>(
    connection: &Connection,
    sql: &str,
    params: P,
) -> StoreResult<Vec<ProgramTask>> {
    let mut statement = connection.prepare(sql)?;
    let mut rows = statement.query(params)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn pause_from_row(row: &rusqlite::Row<'_>) -> StoreResult<Option<ProgramPause>> {
    let Some(reason) = opt_text(row, 21)? else {
        return Ok(None);
    };
    Ok(Some(ProgramPause {
        reason: enum_from_sql(TABLE, "pause", &reason)?,
        at: timestamp_from_sql(TABLE, "paused_at", &column::<String>(row, 22)?)?,
        until: opt_timestamp_from_sql(TABLE, "paused_until", opt_text(row, 23)?)?,
        goes_on: opt_text(row, 25)?
            .map(|text| enum_from_sql(TABLE, "goes_on", &text))
            .transpose()?,
    }))
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<ProgramTask> {
    let task = ProgramTask {
        id: id_from_sql(TABLE, "id", &column::<String>(row, 0)?)?,
        integration_id: id_from_sql(TABLE, "integration_id", &column::<String>(row, 1)?)?,
        task_id: id_from_sql(TABLE, "task_id", &column::<String>(row, 2)?)?,
        operation_id: id_from_sql(TABLE, "operation_id", &column::<String>(row, 3)?)?,
        requested_by_agent_id: id_from_sql(
            TABLE,
            "requested_by_agent_id",
            &column::<String>(row, 4)?,
        )?,
        session_id: id_from_sql(TABLE, "session_id", &column::<String>(row, 5)?)?,
        role: enum_from_sql(TABLE, "role", &column::<String>(row, 6)?)?,
        continues: opt_id_from_sql(TABLE, "continues", opt_text(row, 15)?)?,
        model: opt_text(row, 16)?,
        effort: opt_text(row, 17)?,
        workspace_id: opt_id_from_sql(TABLE, "workspace_id", opt_text(row, 7)?)?,
        process_id: opt_id_from_sql(TABLE, "process_id", opt_text(row, 8)?)?,
        runs: column(row, 18)?,
        worked_ms: u64::try_from(column::<i64>(row, 19)?)
            .map_err(|e| StoreError::corrupt(TABLE, "worked_ms", e))?,
        limits: json_from_sql(TABLE, "limits", &column::<String>(row, 24)?)?,
        program_version: opt_text(row, 9)?,
        conversation_id: opt_text(row, 20)?,
        pause: pause_from_row(row)?,
        report: opt_text(row, 10)?
            .map(|text| json_from_sql(TABLE, "report", &text))
            .transpose()?,
        ending: opt_text(row, 11)?
            .map(|text| enum_from_sql(TABLE, "ending", &text))
            .transpose()?,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 12)?)?,
        started_at: opt_timestamp_from_sql(TABLE, "started_at", opt_text(row, 13)?)?,
        ended_at: opt_timestamp_from_sql(TABLE, "ended_at", opt_text(row, 14)?)?,
    };
    task.validate()
        .map_err(|e| StoreError::corrupt(TABLE, "id", e))?;
    Ok(task)
}
