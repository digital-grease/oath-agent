//! The agent profile and agent instance stores.
//!
//! Principal, profile, instance, task, session, grant, and lineage are separate
//! identity dimensions and must not collapse into one another. They stay
//! separate here too: a profile row is a reusable definition holding no runtime
//! state, and an instance row *references* its principal, session, task, grant,
//! and lineage instead of absorbing any of them. Nothing in this module derives
//! one dimension from another.
//!
//! The root agent is an ordinary [`AgentInstance`]. There is no root table and
//! no root flag — a root is just a row whose `parent_agent_id` is null, whose
//! `root_agent_id` is its own id, and whose `depth` is zero, so every function
//! here treats it exactly like any other agent.
//!
//! A profile requests inference *capabilities* and never names a model.
//! `inference_requirements` therefore stores
//! [`oath_core::inference::InferenceRequirements`], and there is no model column
//! in `agent_profiles` for a caller to smuggle one into.

use rusqlite::{Connection, Transaction, params};

use oath_core::Timestamp;
use oath_core::agent::{AgentInstance, AgentLineage, AgentProfile, AgentStatus};
use oath_core::ids::{
    AgentId, AgentProfileId, BudgetId, GrantId, PrincipalId, SessionId, TaskId, WorkspaceId,
};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

// --------------------------------------------------------------------------------
// Agent profiles
// --------------------------------------------------------------------------------

const PROFILE_TABLE: &str = "agent_profiles";
const PROFILE_ENTITY: &str = "agent profile";

const PROFILE_COLUMNS: &str = "id, name, version, role, epistemic_role, \
                               inference_requirements, capability_ceiling, status, created_at";

/// Insert a new profile version.
///
/// A published profile version is immutable: a change makes a new version rather
/// than editing this row. That is why this module offers no profile update at all,
/// and why `agent_profiles.version` is the profile's own monotonic number and *not*
/// the optimistic-concurrency counter that `sessions` and `tasks` carry —
/// `apply_versioned_update` must never be pointed at this table.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if the profile is already recorded,
/// which covers both keys: the profile id and the `(name, version)` pair.
/// Returns [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn insert_profile(tx: &Transaction<'_>, profile: &AgentProfile) -> StoreResult<()> {
    let result = tx.execute(
        "INSERT INTO agent_profiles (id, name, version, role, epistemic_role,
                                     inference_requirements, capability_ceiling, status,
                                     created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            profile.id.to_string(),
            profile.name,
            // A `u32` crosses the signed INTEGER boundary losslessly, so it needs
            // none of the narrowing checks the `u64` helpers exist to perform.
            profile.version,
            profile.role,
            enum_to_sql(&profile.epistemic_role)?,
            // What gets stored is a capability request. The structure is
            // versioned, read whole, and never queried field by field, so JSON
            // is the right shape for it.
            json_to_sql(
                PROFILE_TABLE,
                "inference_requirements",
                &profile.inference_requirements
            )?,
            json_to_sql(
                PROFILE_TABLE,
                "capability_ceiling",
                &profile.capability_ceiling
            )?,
            enum_to_sql(&profile.status)?,
            profile.created_at.to_rfc3339(),
        ],
    );
    match result {
        Ok(_) => Ok(()),
        Err(e) => Err(classify_insert_error(
            PROFILE_ENTITY,
            profile.id.to_string(),
            e,
        )),
    }
}

/// Read one profile version by id.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_profile(
    connection: &Connection,
    profile_id: AgentProfileId,
) -> StoreResult<Option<AgentProfile>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {PROFILE_COLUMNS} FROM agent_profiles WHERE id = ?1"
    ))?;
    let mut rows = statement.query([profile_id.to_string()])?;
    rows.next()?.map(profile_from_row).transpose()
}

/// Read one profile version by its name and version.
///
/// `(name, version)` is a unique key, so this identifies exactly one row.
/// The pair is a *separate* identity dimension from the profile id, and resolving
/// it is a lookup rather than a reconstruction.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_profile_by_name(
    connection: &Connection,
    name: &str,
    version: u32,
) -> StoreResult<Option<AgentProfile>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {PROFILE_COLUMNS} FROM agent_profiles WHERE name = ?1 AND version = ?2"
    ))?;
    let mut rows = statement.query(params![name, version])?;
    rows.next()?.map(profile_from_row).transpose()
}

/// List every profile version, by name and then version.
///
/// Superseded versions are included: a deprecated or withdrawn version keeps
/// running instances that were created from it, so hiding it here would make
/// those instances unexplainable.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_profiles(connection: &Connection) -> StoreResult<Vec<AgentProfile>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {PROFILE_COLUMNS} FROM agent_profiles ORDER BY name, version"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(profile_from_row(row)?);
    }
    Ok(out)
}

fn profile_from_row(row: &rusqlite::Row<'_>) -> StoreResult<AgentProfile> {
    Ok(AgentProfile {
        id: id_from_sql::<AgentProfileId>(PROFILE_TABLE, "id", &column::<String>(row, 0)?)?,
        name: column(row, 1)?,
        version: column(row, 2)?,
        role: column(row, 3)?,
        epistemic_role: enum_from_sql(PROFILE_TABLE, "epistemic_role", &column::<String>(row, 4)?)?,
        inference_requirements: json_from_sql(
            PROFILE_TABLE,
            "inference_requirements",
            &column::<String>(row, 5)?,
        )?,
        capability_ceiling: json_from_sql(
            PROFILE_TABLE,
            "capability_ceiling",
            &column::<String>(row, 6)?,
        )?,
        status: enum_from_sql(PROFILE_TABLE, "status", &column::<String>(row, 7)?)?,
        created_at: timestamp_from_sql(PROFILE_TABLE, "created_at", &column::<String>(row, 8)?)?,
    })
}

// --------------------------------------------------------------------------------
// Agent instances
// --------------------------------------------------------------------------------

const AGENT_TABLE: &str = "agents";
const AGENT_ENTITY: &str = "agent";

const AGENT_COLUMNS: &str = "id, profile_id, principal_id, session_id, task_id, root_agent_id, \
                             parent_agent_id, depth, status, effective_grant_id, budget_id, \
                             workspace_id, created_at, completed_at";

/// Insert a new agent instance.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if the agent is already recorded, and
/// [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn insert_agent(tx: &Transaction<'_>, agent: &AgentInstance) -> StoreResult<()> {
    let result = tx.execute(
        "INSERT INTO agents (id, profile_id, principal_id, session_id, task_id, root_agent_id,
                             parent_agent_id, depth, status, effective_grant_id, budget_id,
                             workspace_id, created_at, completed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            agent.id.to_string(),
            agent.profile_id.to_string(),
            agent.principal_id.to_string(),
            agent.session_id.to_string(),
            agent.task_id.to_string(),
            // Lineage is flattened into three columns rather than kept as one
            // opaque blob because `agents_lineage_idx` has to serve tree walks.
            // A root writes these like everyone else — its own id as the root, a
            // null parent, depth zero.
            agent.lineage.root_agent_id.to_string(),
            agent.lineage.parent_agent_id.map(|id| id.to_string()),
            agent.lineage.depth,
            enum_to_sql(&agent.status)?,
            agent.effective_grant_id.map(|id| id.to_string()),
            agent.budget_id.map(|id| id.to_string()),
            agent.workspace_id.map(|id| id.to_string()),
            agent.created_at.to_rfc3339(),
            agent.completed_at.map(|at| at.to_rfc3339()),
        ],
    );
    match result {
        Ok(_) => Ok(()),
        Err(e) => Err(classify_insert_error(AGENT_ENTITY, agent.id.to_string(), e)),
    }
}

/// Move an agent to a new status.
///
/// The `agents` table carries no `version` column — an agent's lifecycle is
/// driven by the one runtime that owns the instance — so this uses rows-affected
/// rather than an optimistic version check.
///
/// The table has no `updated_at` either, so `now` is not bookkeeping: it is the
/// completion instant used when a caller moves an agent into a terminal state
/// without naming one. [`AgentStatus::Lost`] is deliberately not terminal, so an
/// agent whose fate is unknown never has a completion time invented for it.
///
/// # Errors
///
/// Returns [`crate::StoreError::NotFound`] if the agent does not exist.
pub(crate) fn set_agent_status(
    tx: &Transaction<'_>,
    agent_id: AgentId,
    status: AgentStatus,
    now: Timestamp,
    completed_at: Option<Timestamp>,
) -> StoreResult<()> {
    let completed_at = completed_at.or_else(|| status.is_terminal().then_some(now));
    let changed = tx.execute(
        // `COALESCE` rather than a plain assignment: a later status change must
        // not erase a completion instant that was already recorded.
        "UPDATE agents SET status = ?1, completed_at = COALESCE(?2, completed_at) WHERE id = ?3",
        params![
            enum_to_sql(&status)?,
            completed_at.map(|at| at.to_rfc3339()),
            agent_id.to_string()
        ],
    )?;
    if changed == 0 {
        return Err(StoreError::NotFound {
            entity: AGENT_ENTITY,
            id: agent_id.to_string(),
        });
    }
    Ok(())
}

/// Read one agent instance.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_agent(connection: &Connection, agent_id: AgentId) -> StoreResult<Option<AgentInstance>> {
    let mut statement =
        connection.prepare(&format!("SELECT {AGENT_COLUMNS} FROM agents WHERE id = ?1"))?;
    let mut rows = statement.query([agent_id.to_string()])?;
    rows.next()?.map(agent_from_row).transpose()
}

/// List a session's agents, oldest first.
///
/// The root agent is in this list like any other; callers that want it should
/// look at lineage rather than at position.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_for_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Vec<AgentInstance>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {AGENT_COLUMNS} FROM agents WHERE session_id = ?1 ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([session_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(agent_from_row(row)?);
    }
    Ok(out)
}

/// The agents spawned directly by `parent_agent_id`.
///
/// Lineage drives capability attenuation, budget inheritance, and cancellation,
/// so the children of an agent are found by walking this stored relation — never
/// by inferring parentage from timing or transcript.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_children(
    connection: &Connection,
    parent_agent_id: AgentId,
) -> StoreResult<Vec<AgentInstance>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {AGENT_COLUMNS} FROM agents WHERE parent_agent_id = ?1 ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([parent_agent_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(agent_from_row(row)?);
    }
    Ok(out)
}

fn agent_from_row(row: &rusqlite::Row<'_>) -> StoreResult<AgentInstance> {
    // The three lineage columns are reassembled into the domain's single
    // [`AgentLineage`], so the flattening stays an indexing decision and never
    // leaks out as three loose fields a caller could set inconsistently.
    let lineage = AgentLineage {
        root_agent_id: id_from_sql::<AgentId>(
            AGENT_TABLE,
            "root_agent_id",
            &column::<String>(row, 5)?,
        )?,
        parent_agent_id: opt_id_from_sql::<AgentId>(
            AGENT_TABLE,
            "parent_agent_id",
            opt_text(row, 6)?,
        )?,
        depth: column(row, 7)?,
    };
    Ok(AgentInstance {
        id: id_from_sql::<AgentId>(AGENT_TABLE, "id", &column::<String>(row, 0)?)?,
        profile_id: id_from_sql::<AgentProfileId>(
            AGENT_TABLE,
            "profile_id",
            &column::<String>(row, 1)?,
        )?,
        principal_id: id_from_sql::<PrincipalId>(
            AGENT_TABLE,
            "principal_id",
            &column::<String>(row, 2)?,
        )?,
        session_id: id_from_sql::<SessionId>(
            AGENT_TABLE,
            "session_id",
            &column::<String>(row, 3)?,
        )?,
        task_id: id_from_sql::<TaskId>(AGENT_TABLE, "task_id", &column::<String>(row, 4)?)?,
        lineage,
        status: enum_from_sql(AGENT_TABLE, "status", &column::<String>(row, 8)?)?,
        effective_grant_id: opt_id_from_sql::<GrantId>(
            AGENT_TABLE,
            "effective_grant_id",
            opt_text(row, 9)?,
        )?,
        budget_id: opt_id_from_sql::<BudgetId>(AGENT_TABLE, "budget_id", opt_text(row, 10)?)?,
        workspace_id: opt_id_from_sql::<WorkspaceId>(
            AGENT_TABLE,
            "workspace_id",
            opt_text(row, 11)?,
        )?,
        created_at: timestamp_from_sql(AGENT_TABLE, "created_at", &column::<String>(row, 12)?)?,
        completed_at: opt_timestamp_from_sql(AGENT_TABLE, "completed_at", opt_text(row, 13)?)?,
    })
}
