//! The budget store.
//!
//! Owns `budgets`. A budget holds limits only: what an agent spent is read from
//! the ledger, so a crash leaves no counter to reconcile. Budgets are inserted
//! and never rewritten.

use rusqlite::{Connection, Transaction, params};

use oath_core::budget::{Budget, BudgetOwner, ResourceLimits};
use oath_core::ids::{AgentId, BudgetId, SessionId, TaskId, TurnId};

use super::{
    classify_insert_error, column, id_from_sql, opt_id_from_sql, timestamp_from_sql, u64_from_sql,
    u64_to_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "budgets";
const ENTITY: &str = "budget";

const COLUMNS: &str = "id, owner_kind, owner_id, parent_budget_id, max_cost_micros, \
                       max_input_tokens, max_output_tokens, max_calls, max_tool_calls, \
                       max_wall_time_ms, max_children, max_concurrency, max_external_calls, \
                       created_at, max_no_progress_iterations";

fn opt_u64(column: &'static str, value: Option<u64>) -> StoreResult<Option<i64>> {
    value.map(|v| u64_to_sql(TABLE, column, v)).transpose()
}

/// Record a budget. Commits with the event that allocates it.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if it is already recorded, and
/// [`crate::StoreError::MissingReference`] if its parent budget is not.
pub(crate) fn insert(tx: &Transaction<'_>, budget: &Budget) -> StoreResult<()> {
    let (kind, owner) = match budget.owner {
        BudgetOwner::Session(id) => ("SESSION", id.to_string()),
        BudgetOwner::Task(id) => ("TASK", id.to_string()),
        BudgetOwner::Agent(id) => ("AGENT", id.to_string()),
        BudgetOwner::Turn(id) => ("TURN", id.to_string()),
    };
    let l = &budget.limits;
    let result = tx.execute(
        &format!(
            "INSERT INTO budgets ({COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)"
        ),
        params![
            budget.id.to_string(),
            kind,
            owner,
            budget.parent_budget_id.map(|id| id.to_string()),
            opt_u64("max_cost_micros", l.max_cost_micros)?,
            opt_u64("max_input_tokens", l.max_input_tokens)?,
            opt_u64("max_output_tokens", l.max_output_tokens)?,
            opt_u64("max_calls", l.max_calls)?,
            opt_u64("max_tool_calls", l.max_tool_calls)?,
            opt_u64("max_wall_time_ms", l.max_wall_time_ms)?,
            l.max_children,
            l.max_concurrency,
            opt_u64("max_external_calls", l.max_external_calls)?,
            budget.created_at.to_rfc3339(),
            budget.max_no_progress_iterations,
        ],
    );
    result
        .map(|_| ())
        .map_err(|e| classify_insert_error(ENTITY, budget.id.to_string(), e))
}

/// Read one budget.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(connection: &Connection, budget_id: BudgetId) -> StoreResult<Option<Budget>> {
    let mut statement =
        connection.prepare(&format!("SELECT {COLUMNS} FROM budgets WHERE id = ?1"))?;
    let mut rows = statement.query([budget_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// The budgets carved from `parent`, oldest first.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn children(connection: &Connection, parent: BudgetId) -> StoreResult<Vec<Budget>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM budgets WHERE parent_budget_id = ?1 ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([parent.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn opt_limit(
    row: &rusqlite::Row<'_>,
    index: usize,
    name: &'static str,
) -> StoreResult<Option<u64>> {
    column::<Option<i64>>(row, index)?
        .map(|v| u64_from_sql(TABLE, name, v))
        .transpose()
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<Budget> {
    let kind: String = column(row, 1)?;
    let owner_id: String = column(row, 2)?;
    let owner = match kind.as_str() {
        "SESSION" => BudgetOwner::Session(id_from_sql::<SessionId>(TABLE, "owner_id", &owner_id)?),
        "TASK" => BudgetOwner::Task(id_from_sql::<TaskId>(TABLE, "owner_id", &owner_id)?),
        "AGENT" => BudgetOwner::Agent(id_from_sql::<AgentId>(TABLE, "owner_id", &owner_id)?),
        "TURN" => BudgetOwner::Turn(id_from_sql::<TurnId>(TABLE, "owner_id", &owner_id)?),
        other => {
            return Err(StoreError::corrupt(
                TABLE,
                "owner_kind",
                format!("unknown owner kind {other}"),
            ));
        }
    };
    Ok(Budget {
        id: id_from_sql::<BudgetId>(TABLE, "id", &column::<String>(row, 0)?)?,
        owner,
        parent_budget_id: opt_id_from_sql::<BudgetId>(
            TABLE,
            "parent_budget_id",
            column::<Option<String>>(row, 3)?,
        )?,
        limits: ResourceLimits {
            max_cost_micros: opt_limit(row, 4, "max_cost_micros")?,
            max_input_tokens: opt_limit(row, 5, "max_input_tokens")?,
            max_output_tokens: opt_limit(row, 6, "max_output_tokens")?,
            max_calls: opt_limit(row, 7, "max_calls")?,
            max_tool_calls: opt_limit(row, 8, "max_tool_calls")?,
            max_wall_time_ms: opt_limit(row, 9, "max_wall_time_ms")?,
            max_children: column::<Option<u32>>(row, 10)?,
            max_concurrency: column::<Option<u32>>(row, 11)?,
            max_external_calls: opt_limit(row, 12, "max_external_calls")?,
        },
        max_no_progress_iterations: column::<Option<u32>>(row, 14)?,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 13)?)?,
    })
}
