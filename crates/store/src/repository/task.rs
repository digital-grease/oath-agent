//! The task contract and task execution state.
//!
//! (`LOCKED`, amended by `adr/ -task-contract-and-execution-state.md`) keeps two records apart:
//! `tasks` is the durable responsibility contract, and `task_state` is mutable execution
//! progress against it.
//!
//! The split is enforced here rather than trusted: there is no function that
//! writes a contract field as an ordinary update, and no function that touches
//! both records at once. Amending a contract is `amend`, and it is the only
//! path that moves `contract_version`.

use rusqlite::{Connection, Transaction, params};

use oath_core::Timestamp;
use oath_core::ids::{AgentId, ArtifactId, BudgetId, EventId, SessionId, TaskConstraintId, TaskId};
use oath_core::task::{Task, TaskPlanRef, TaskState, TaskStatus};

use super::{
    VersionedTable, apply_versioned_update, classify_insert_error, column, enum_from_sql,
    enum_to_sql, id_from_sql, json_from_sql, json_to_sql, opt_id_from_sql, opt_text,
    opt_timestamp_from_sql, timestamp_from_sql, u64_from_sql, u64_to_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "tasks";
const ENTITY: &str = "task";

const COLUMNS: &str = "id, session_id, parent_task_id, assigned_agent_id, objective, \
                       deliverable, success_criteria, initial_constraints, budget_id, \
                       result_schema, contract_version, created_at, amended_at, \
                       context_spec, capability_request, workspace_spec, continues_task_id, \
                       forked_from_task_id";

// --------------------------------------------------------------------------------
// The contract
// --------------------------------------------------------------------------------

/// Insert a task contract.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if the task is already recorded,
/// and [`crate::StoreError::MissingReference`] if its session does not exist.
pub(crate) fn insert(tx: &Transaction<'_>, task: &Task) -> StoreResult<()> {
    let result = tx.execute(
        "INSERT INTO tasks (id, session_id, parent_task_id, assigned_agent_id, objective,
                            deliverable, success_criteria, initial_constraints, budget_id,
                            result_schema, contract_version, created_at, amended_at,
                            context_spec, capability_request, workspace_spec,
                            continues_task_id, forked_from_task_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                 ?17, ?18)",
        params![
            task.id.to_string(),
            task.session_id.to_string(),
            task.parent_task_id.map(|id| id.to_string()),
            task.assigned_agent_id.map(|id| id.to_string()),
            task.objective,
            task.deliverable,
            json_to_sql(TABLE, "success_criteria", &task.success_criteria)?,
            json_to_sql(TABLE, "initial_constraints", &task.initial_constraints)?,
            task.budget_id.map(|id| id.to_string()),
            task.result_schema
                .as_ref()
                .map(|v| json_to_sql(TABLE, "result_schema", v))
                .transpose()?,
            u64_to_sql(TABLE, "contract_version", task.contract_version)?,
            task.created_at.to_rfc3339(),
            task.amended_at.map(|t| t.to_rfc3339()),
            // Typed values, read and written whole with the contract.
            json_to_sql(TABLE, "context_spec", &task.context_spec)?,
            json_to_sql(TABLE, "capability_request", &task.capability_request)?,
            json_to_sql(TABLE, "workspace_spec", &task.workspace_spec)?,
            task.continues_task_id.map(|id| id.to_string()),
            task.forked_from_task_id.map(|id| id.to_string()),
        ],
    );
    match result {
        Ok(_) => Ok(()),
        Err(e) => Err(classify_insert_error(ENTITY, task.id.to_string(), e)),
    }
}

/// Amend a task contract.
///
/// The only path that changes what was asked. Domain model: a material change
/// to the objective, deliverable, or success criteria increments
/// `contract_version` and stamps `amended_at`. A model-produced task-state
/// proposal cannot reach this function — `StateMutation` exposes it as a
/// distinct mutation from a status change, so the two cannot be confused.
///
/// # Errors
///
/// Returns [`crate::StoreError::VersionConflict`] if the contract moved first,
/// and [`crate::StoreError::NotFound`] if the task does not exist.
pub(crate) fn amend(
    tx: &Transaction<'_>,
    task_id: TaskId,
    objective: &str,
    deliverable: Option<&str>,
    success_criteria: &[String],
    expected_contract_version: u64,
    now: Timestamp,
) -> StoreResult<u64> {
    let id = task_id.to_string();
    let changed = tx.execute(
        "UPDATE tasks SET objective = ?1, deliverable = ?2, success_criteria = ?3,
                          amended_at = ?4, contract_version = contract_version + 1
         WHERE id = ?5 AND contract_version = ?6",
        params![
            objective,
            deliverable,
            json_to_sql(TABLE, "success_criteria", &success_criteria.to_vec())?,
            now.to_rfc3339(),
            &id,
            u64_to_sql(TABLE, "contract_version", expected_contract_version)?
        ],
    )?;
    if changed == 1 {
        return Ok(expected_contract_version + 1);
    }
    let actual: Option<i64> = tx
        .query_row(
            "SELECT contract_version FROM tasks WHERE id = ?1",
            [&id],
            |row| row.get(0),
        )
        .ok();
    match actual {
        None => Err(StoreError::NotFound { entity: ENTITY, id }),
        Some(actual) => Err(StoreError::VersionConflict {
            entity: "task contract",
            id,
            expected: expected_contract_version,
            actual: u64_from_sql(TABLE, "contract_version", actual)?,
        }),
    }
}

/// Assign or reassign a task's agent.
///
/// Not a contract amendment: who does the work does not change what was asked.
///
/// # Errors
///
/// Returns [`crate::StoreError::NotFound`] if the task does not exist.
pub(crate) fn set_assigned_agent(
    tx: &Transaction<'_>,
    task_id: TaskId,
    agent_id: Option<AgentId>,
) -> StoreResult<()> {
    let id = task_id.to_string();
    let changed = tx.execute(
        "UPDATE tasks SET assigned_agent_id = ?1 WHERE id = ?2",
        params![agent_id.map(|a| a.to_string()), &id],
    )?;
    if changed == 0 {
        return Err(StoreError::NotFound { entity: ENTITY, id });
    }
    Ok(())
}

/// Read one task contract.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(connection: &Connection, task_id: TaskId) -> StoreResult<Option<Task>> {
    let mut statement =
        connection.prepare(&format!("SELECT {COLUMNS} FROM tasks WHERE id = ?1"))?;
    let mut rows = statement.query([task_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// List a session's tasks, oldest first.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_for_session(connection: &Connection, session_id: SessionId) -> StoreResult<Vec<Task>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM tasks WHERE session_id = ?1 ORDER BY created_at, id"
    ))?;
    collect(statement.query([session_id.to_string()])?)
}

/// List a task's direct children, oldest first.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_children(connection: &Connection, task_id: TaskId) -> StoreResult<Vec<Task>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM tasks WHERE parent_task_id = ?1 ORDER BY created_at, id"
    ))?;
    collect(statement.query([task_id.to_string()])?)
}

fn collect(mut rows: rusqlite::Rows<'_>) -> StoreResult<Vec<Task>> {
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<Task> {
    Ok(Task {
        context_spec: json_from_sql(TABLE, "context_spec", &column::<String>(row, 13)?)?,
        capability_request: json_from_sql(
            TABLE,
            "capability_request",
            &column::<String>(row, 14)?,
        )?,
        workspace_spec: json_from_sql(TABLE, "workspace_spec", &column::<String>(row, 15)?)?,
        id: id_from_sql::<TaskId>(TABLE, "id", &column::<String>(row, 0)?)?,
        session_id: id_from_sql::<SessionId>(TABLE, "session_id", &column::<String>(row, 1)?)?,
        parent_task_id: opt_id_from_sql::<TaskId>(TABLE, "parent_task_id", opt_text(row, 2)?)?,
        assigned_agent_id: opt_id_from_sql::<AgentId>(
            TABLE,
            "assigned_agent_id",
            opt_text(row, 3)?,
        )?,
        objective: column(row, 4)?,
        deliverable: opt_text(row, 5)?,
        success_criteria: json_from_sql(TABLE, "success_criteria", &column::<String>(row, 6)?)?,
        initial_constraints: json_from_sql(
            TABLE,
            "initial_constraints",
            &column::<String>(row, 7)?,
        )?,
        budget_id: opt_id_from_sql::<BudgetId>(TABLE, "budget_id", opt_text(row, 8)?)?,
        result_schema: opt_text(row, 9)?
            .map(|raw| json_from_sql(TABLE, "result_schema", &raw))
            .transpose()?,
        contract_version: u64_from_sql(TABLE, "contract_version", column::<i64>(row, 10)?)?,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 11)?)?,
        amended_at: opt_timestamp_from_sql(TABLE, "amended_at", opt_text(row, 12)?)?,
        continues_task_id: opt_id_from_sql::<TaskId>(
            TABLE,
            "continues_task_id",
            opt_text(row, 16)?,
        )?,
        forked_from_task_id: opt_id_from_sql::<TaskId>(
            TABLE,
            "forked_from_task_id",
            opt_text(row, 17)?,
        )?,
    })
}

// --------------------------------------------------------------------------------
// Execution state
// --------------------------------------------------------------------------------

const STATE_TABLE: &str = "task_state";
const STATE_ENTITY: &str = "task state";

const STATE_COLUMNS: &str = "task_id, version, status, current_plan_task_id, \
                             current_plan_version, active_constraint_ids, completed, current, \
                             blocked, active_files, active_symbols, active_artifacts, \
                             unresolved, updated_at, source_events, deliverable_ref";

/// Insert a task's initial execution state.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if the task already has state,
/// and [`crate::StoreError::MissingReference`] if the task does not exist.
pub(crate) fn insert_state(tx: &Transaction<'_>, state: &TaskState) -> StoreResult<()> {
    let result = tx.execute(
        "INSERT INTO task_state (task_id, version, status, current_plan_task_id,
                                 current_plan_version, active_constraint_ids, completed,
                                 current, blocked, active_files, active_symbols,
                                 active_artifacts, unresolved, updated_at, source_events,
                                 deliverable_ref)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            state.task_id.to_string(),
            u64_to_sql(STATE_TABLE, "version", state.version)?,
            enum_to_sql(&state.status)?,
            state.current_plan_ref.map(|r| r.task_id.to_string()),
            state
                .current_plan_ref
                .map(|r| u64_to_sql(STATE_TABLE, "current_plan_version", r.version))
                .transpose()?,
            json_to_sql(
                STATE_TABLE,
                "active_constraint_ids",
                &state.active_constraint_ids
            )?,
            json_to_sql(STATE_TABLE, "completed", &state.completed)?,
            json_to_sql(STATE_TABLE, "current", &state.current)?,
            json_to_sql(STATE_TABLE, "blocked", &state.blocked)?,
            json_to_sql(STATE_TABLE, "active_files", &state.active_files)?,
            json_to_sql(STATE_TABLE, "active_symbols", &state.active_symbols)?,
            json_to_sql(STATE_TABLE, "active_artifacts", &state.active_artifacts)?,
            json_to_sql(STATE_TABLE, "unresolved", &state.unresolved)?,
            state.updated_at.to_rfc3339(),
            json_to_sql(STATE_TABLE, "source_events", &state.source_events)?,
            state.deliverable_ref.map(|id| id.to_string()),
        ],
    );
    match result {
        Ok(_) => Ok(()),
        Err(e) => Err(classify_insert_error(
            STATE_ENTITY,
            state.task_id.to_string(),
            e,
        )),
    }
}

/// Move a task's execution state to a new status.
///
/// Touches no contract field: this cannot change what the task is for.
///
/// # Errors
///
/// Returns [`crate::StoreError::VersionConflict`] if another writer moved first,
/// and [`crate::StoreError::NotFound`] if the task has no state.
pub(crate) fn set_status(
    tx: &Transaction<'_>,
    task_id: TaskId,
    status: TaskStatus,
    expected_version: u64,
    now: Timestamp,
) -> StoreResult<u64> {
    let id = task_id.to_string();
    apply_versioned_update(
        tx,
        VersionedTable {
            entity: STATE_ENTITY,
            table: STATE_TABLE,
            key_column: "task_id",
        },
        &id,
        expected_version,
        "UPDATE task_state SET status = ?1, updated_at = ?2, version = version + 1
         WHERE task_id = ?3 AND version = ?4",
        params![
            enum_to_sql(&status)?,
            now.to_rfc3339(),
            &id,
            u64_to_sql(STATE_TABLE, "version", expected_version)?
        ],
    )
}

/// Point a task's execution state at a plan version.
///
/// # Errors
///
/// Returns [`crate::StoreError::VersionConflict`] or
/// [`crate::StoreError::NotFound`] as above.
pub(crate) fn set_plan_ref(
    tx: &Transaction<'_>,
    task_id: TaskId,
    plan: TaskPlanRef,
    expected_version: u64,
    now: Timestamp,
) -> StoreResult<u64> {
    let id = task_id.to_string();
    apply_versioned_update(
        tx,
        VersionedTable {
            entity: STATE_ENTITY,
            table: STATE_TABLE,
            key_column: "task_id",
        },
        &id,
        expected_version,
        "UPDATE task_state SET current_plan_task_id = ?1, current_plan_version = ?2,
                               updated_at = ?3, version = version + 1
         WHERE task_id = ?4 AND version = ?5",
        params![
            plan.task_id.to_string(),
            u64_to_sql(STATE_TABLE, "current_plan_version", plan.version)?,
            now.to_rfc3339(),
            &id,
            u64_to_sql(STATE_TABLE, "version", expected_version)?
        ],
    )
}

/// Replace a task's execution state with a validated successor.
///
/// The whole record rather than a field-by-field patch, and that is the point:
/// [`TaskState`] has no contract field to write, so a caller reaching this
/// function *cannot* amend the objective, the deliverable, or the success
/// criteria however it builds its argument. The amendment path is
/// [`super::super::StateMutation::AmendTaskContract`], and nothing a model
/// produces reaches it.
///
/// `next.version` must be exactly `expected_version + 1`. A caller that computed
/// its successor from a different base is rejected rather than silently
/// renumbered.
///
/// # Errors
///
/// Returns [`crate::StoreError::VersionConflict`] if another writer moved first
/// or if `next.version` does not follow `expected_version`,
/// [`crate::StoreError::NotFound`] if the task has no state, and
/// [`crate::StoreError::Invalid`] if `next` is for a different task.
pub(crate) fn replace_state(
    tx: &Transaction<'_>,
    next: &TaskState,
    expected_version: u64,
    now: Timestamp,
) -> StoreResult<u64> {
    if next.version != expected_version + 1 {
        return Err(StoreError::VersionConflict {
            entity: STATE_ENTITY,
            id: next.task_id.to_string(),
            expected: expected_version,
            actual: next.version,
        });
    }
    let id = next.task_id.to_string();
    apply_versioned_update(
        tx,
        VersionedTable {
            entity: STATE_ENTITY,
            table: STATE_TABLE,
            key_column: "task_id",
        },
        &id,
        expected_version,
        "UPDATE task_state SET status = ?1, current_plan_task_id = ?2, current_plan_version = ?3,
                               active_constraint_ids = ?4, completed = ?5, current = ?6,
                               blocked = ?7, active_files = ?8, active_symbols = ?9,
                               active_artifacts = ?10, unresolved = ?11, source_events = ?12,
                               updated_at = ?13, deliverable_ref = ?16, version = version + 1
         WHERE task_id = ?14 AND version = ?15",
        params![
            enum_to_sql(&next.status)?,
            next.current_plan_ref.map(|r| r.task_id.to_string()),
            next.current_plan_ref
                .map(|r| u64_to_sql(STATE_TABLE, "current_plan_version", r.version))
                .transpose()?,
            json_to_sql(
                STATE_TABLE,
                "active_constraint_ids",
                &next.active_constraint_ids
            )?,
            json_to_sql(STATE_TABLE, "completed", &next.completed)?,
            json_to_sql(STATE_TABLE, "current", &next.current)?,
            json_to_sql(STATE_TABLE, "blocked", &next.blocked)?,
            json_to_sql(STATE_TABLE, "active_files", &next.active_files)?,
            json_to_sql(STATE_TABLE, "active_symbols", &next.active_symbols)?,
            json_to_sql(STATE_TABLE, "active_artifacts", &next.active_artifacts)?,
            json_to_sql(STATE_TABLE, "unresolved", &next.unresolved)?,
            json_to_sql(STATE_TABLE, "source_events", &next.source_events)?,
            now.to_rfc3339(),
            &id,
            u64_to_sql(STATE_TABLE, "version", expected_version)?,
            next.deliverable_ref.map(|d| d.to_string()),
        ],
    )
}

/// Read a task's execution state.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_state(connection: &Connection, task_id: TaskId) -> StoreResult<Option<TaskState>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {STATE_COLUMNS} FROM task_state WHERE task_id = ?1"
    ))?;
    let mut rows = statement.query([task_id.to_string()])?;
    rows.next()?.map(state_from_row).transpose()
}

/// List tasks in a given execution status, oldest update first.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_in_status(connection: &Connection, status: TaskStatus) -> StoreResult<Vec<TaskState>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {STATE_COLUMNS} FROM task_state WHERE status = ?1 ORDER BY updated_at, task_id"
    ))?;
    let mut rows = statement.query([enum_to_sql(&status)?])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(state_from_row(row)?);
    }
    Ok(out)
}

fn state_from_row(row: &rusqlite::Row<'_>) -> StoreResult<TaskState> {
    let plan_task_id =
        opt_id_from_sql::<TaskId>(STATE_TABLE, "current_plan_task_id", opt_text(row, 3)?)?;
    let plan_version: Option<i64> = column(row, 4)?;
    let current_plan_ref = match (plan_task_id, plan_version) {
        (Some(task_id), Some(version)) => Some(TaskPlanRef {
            task_id,
            version: u64_from_sql(STATE_TABLE, "current_plan_version", version)?,
        }),
        // The table's CHECK constraint makes a half-set reference unwritable, so
        // seeing one here would mean the constraint was dropped.
        (None, None) => None,
        _ => {
            return Err(StoreError::corrupt(
                STATE_TABLE,
                "current_plan_ref",
                "exactly one half of the plan reference is set",
            ));
        }
    };

    Ok(TaskState {
        task_id: id_from_sql::<TaskId>(STATE_TABLE, "task_id", &column::<String>(row, 0)?)?,
        version: u64_from_sql(STATE_TABLE, "version", column::<i64>(row, 1)?)?,
        status: enum_from_sql(STATE_TABLE, "status", &column::<String>(row, 2)?)?,
        current_plan_ref,
        active_constraint_ids: json_from_sql::<Vec<TaskConstraintId>>(
            STATE_TABLE,
            "active_constraint_ids",
            &column::<String>(row, 5)?,
        )?,
        completed: json_from_sql(STATE_TABLE, "completed", &column::<String>(row, 6)?)?,
        current: json_from_sql(STATE_TABLE, "current", &column::<String>(row, 7)?)?,
        blocked: json_from_sql(STATE_TABLE, "blocked", &column::<String>(row, 8)?)?,
        active_files: json_from_sql(STATE_TABLE, "active_files", &column::<String>(row, 9)?)?,
        active_symbols: json_from_sql(STATE_TABLE, "active_symbols", &column::<String>(row, 10)?)?,
        active_artifacts: json_from_sql::<Vec<ArtifactId>>(
            STATE_TABLE,
            "active_artifacts",
            &column::<String>(row, 11)?,
        )?,
        unresolved: json_from_sql(STATE_TABLE, "unresolved", &column::<String>(row, 12)?)?,
        deliverable_ref: opt_id_from_sql(STATE_TABLE, "deliverable_ref", opt_text(row, 15)?)?,
        updated_at: timestamp_from_sql(STATE_TABLE, "updated_at", &column::<String>(row, 13)?)?,
        source_events: json_from_sql::<Vec<EventId>>(
            STATE_TABLE,
            "source_events",
            &column::<String>(row, 14)?,
        )?,
    })
}
