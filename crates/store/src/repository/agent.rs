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

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use oath_core::Timestamp;
use oath_core::agent::{AgentInstance, AgentLineage, AgentProfile, AgentStatus};
use oath_core::ids::{
    AgentId, AgentProfileId, BudgetId, PrincipalId, SessionId, TaskId, WorkspaceId,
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
                               inference_requirements, capability_ceiling, status, created_at, \
                               instruction_refs";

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
                                     created_at, instruction_refs)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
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
            json_to_sql(PROFILE_TABLE, "instruction_refs", &profile.instruction_refs)?,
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
        instruction_refs: json_from_sql(
            PROFILE_TABLE,
            "instruction_refs",
            &column::<String>(row, 9)?,
        )?,
    })
}

// --------------------------------------------------------------------------------
// Agent instances
// --------------------------------------------------------------------------------

const AGENT_TABLE: &str = "agents";
const AGENT_ENTITY: &str = "agent";

const AGENT_COLUMNS: &str = "id, profile_id, principal_id, session_id, task_id, root_agent_id, \
                             parent_agent_id, depth, status, budget_id, \
                             workspace_id, created_at, completed_at, restart_of";

/// Insert a new agent instance.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if the agent is already recorded, and
/// [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn insert_agent(tx: &Transaction<'_>, agent: &AgentInstance) -> StoreResult<()> {
    let result = tx.execute(
        "INSERT INTO agents (id, profile_id, principal_id, session_id, task_id, root_agent_id,
                             parent_agent_id, depth, status, budget_id,
                             workspace_id, created_at, completed_at, restart_of)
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
            agent.budget_id.map(|id| id.to_string()),
            agent.workspace_id.map(|id| id.to_string()),
            agent.created_at.to_rfc3339(),
            agent.completed_at.map(|at| at.to_rfc3339()),
            agent.restart_of.map(|id| id.to_string()),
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
/// without naming one. [`AgentStatus::Lost`] is terminal: the instant recorded
/// is when the host found it lost.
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
        // `COALESCE` with the recorded instant first: a later status change
        // must neither erase nor move a completion instant already recorded.
        // An agent that has ended stays ended: a writer that raced its end, a
        // child starting as a person cancels it, is refused rather than
        // bringing it back.
        "UPDATE agents SET status = ?1, completed_at = COALESCE(completed_at, ?2)
         WHERE id = ?3 AND status NOT IN ('COMPLETED', 'FAILED', 'CANCELLED', 'LOST')",
        params![
            enum_to_sql(&status)?,
            completed_at.map(|at| at.to_rfc3339()),
            agent_id.to_string()
        ],
    )?;
    if changed == 0 {
        let actual: Option<String> = tx
            .query_row(
                "SELECT status FROM agents WHERE id = ?1",
                [agent_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        return Err(match actual {
            Some(actual) => StoreError::InvalidTransition {
                entity: AGENT_ENTITY,
                id: agent_id.to_string(),
                actual,
                target: status_word(status),
            },
            None => StoreError::NotFound {
                entity: AGENT_ENTITY,
                id: agent_id.to_string(),
            },
        });
    }
    Ok(())
}

/// A status's stored word, for a refusal.
const fn status_word(status: AgentStatus) -> &'static str {
    match status {
        AgentStatus::Created => "CREATED",
        AgentStatus::Admitted => "ADMITTED",
        AgentStatus::Starting => "STARTING",
        AgentStatus::Running => "RUNNING",
        AgentStatus::Waiting => "WAITING",
        AgentStatus::Blocked => "BLOCKED",
        AgentStatus::Completed => "COMPLETED",
        AgentStatus::Failed => "FAILED",
        AgentStatus::Cancelled => "CANCELLED",
        AgentStatus::Lost => "LOST",
    }
}

/// The instance that restarts `lost`, if one does: at most one, since
/// `restart_of` is unique.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn restart_of(connection: &Connection, lost: AgentId) -> StoreResult<Option<AgentInstance>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {AGENT_COLUMNS} FROM agents WHERE restart_of = ?1"
    ))?;
    let mut rows = statement.query([lost.to_string()])?;
    rows.next()?.map(agent_from_row).transpose()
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

/// Every child agent in the store, whatever its session, oldest first: what
/// a host reads at start to find the children its predecessor left running.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_all_children(connection: &Connection) -> StoreResult<Vec<AgentInstance>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {AGENT_COLUMNS} FROM agents WHERE parent_agent_id IS NOT NULL
         ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([])?;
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
        budget_id: opt_id_from_sql::<BudgetId>(AGENT_TABLE, "budget_id", opt_text(row, 9)?)?,
        workspace_id: opt_id_from_sql::<WorkspaceId>(
            AGENT_TABLE,
            "workspace_id",
            opt_text(row, 10)?,
        )?,
        created_at: timestamp_from_sql(AGENT_TABLE, "created_at", &column::<String>(row, 11)?)?,
        completed_at: opt_timestamp_from_sql(AGENT_TABLE, "completed_at", opt_text(row, 12)?)?,
        restart_of: opt_id_from_sql::<AgentId>(AGENT_TABLE, "restart_of", opt_text(row, 13)?)?,
    })
}

// --------------------------------------------------------------------------------
// Results
// --------------------------------------------------------------------------------

const RESULT_TABLE: &str = "agent_results";
const RESULT_ENTITY: &str = "agent result";
const FINDING_TABLE: &str = "agent_result_findings";

const RESULT_COLUMNS: &str = "id, agent_id, task_id, status, summary, evidence, artifacts, \
                              changesets, unresolved, memory_proposals, usage, artifact_id, \
                              created_at, remote_task_id, authority, program_task_id";
const FINDING_COLUMNS: &str =
    "id, claim, epistemic_type, severity, evidence_refs, unresolved_evidence, scope";

/// Record a child's result, a remote task's or a program's, and its findings.
/// Commits with `agent.result.recorded`.
///
/// # Errors
///
/// Returns [`crate::StoreError::Domain`] for a result that names more than one
/// of a child, a remote task and a program's task, or none, or the wrong
/// authority; [`crate::StoreError::AlreadyExists`] if its source already has
/// one, and [`crate::StoreError::MissingReference`] if its source, task or
/// artifact is not recorded.
pub(crate) fn insert_result(
    tx: &Transaction<'_>,
    result: &oath_core::agent::AgentResult,
) -> StoreResult<()> {
    result.validate()?;
    let inserted = tx.execute(
        &format!(
            "INSERT INTO agent_results ({RESULT_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)"
        ),
        params![
            result.id.to_string(),
            result.agent_id.map(|id| id.to_string()),
            result.task_id.to_string(),
            enum_to_sql(&result.status)?,
            result.summary,
            json_to_sql(RESULT_TABLE, "evidence", &result.evidence)?,
            json_to_sql(RESULT_TABLE, "artifacts", &result.artifacts)?,
            json_to_sql(RESULT_TABLE, "changesets", &result.changesets)?,
            json_to_sql(RESULT_TABLE, "unresolved", &result.unresolved)?,
            json_to_sql(RESULT_TABLE, "memory_proposals", &result.memory_proposals)?,
            json_to_sql(RESULT_TABLE, "usage", &result.usage)?,
            result.artifact_id.to_string(),
            result.created_at.to_rfc3339(),
            result.remote_task_id.map(|id| id.to_string()),
            enum_to_sql(&result.authority)?,
            result.program_task_id.map(|id| id.to_string()),
        ],
    );
    if let Err(e) = inserted {
        return Err(classify_insert_error(
            RESULT_ENTITY,
            result.id.to_string(),
            e,
        ));
    }
    for (ordinal, finding) in result.findings.iter().enumerate() {
        tx.execute(
            "INSERT INTO agent_result_findings (id, result_id, ordinal, claim, epistemic_type,
                                                severity, evidence_refs, unresolved_evidence, scope)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                finding.id.to_string(),
                result.id.to_string(),
                i64::try_from(ordinal).unwrap_or(i64::MAX),
                finding.claim,
                enum_to_sql(&finding.epistemic_type)?,
                finding.severity,
                json_to_sql(FINDING_TABLE, "evidence_refs", &finding.evidence_refs)?,
                finding.unresolved_evidence,
                finding.scope,
            ],
        )
        .map_err(|e| classify_insert_error("finding", finding.id.to_string(), e))?;
    }
    Ok(())
}

/// The result of `agent_id`, once it has one.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn result_for_agent(
    connection: &Connection,
    agent_id: AgentId,
) -> StoreResult<Option<oath_core::agent::AgentResult>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {RESULT_COLUMNS} FROM agent_results WHERE agent_id = ?1"
    ))?;
    let mut rows = statement.query([agent_id.to_string()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let mut result = result_from_row(row)?;
    result.findings = findings(connection, result.id)?;
    Ok(Some(result))
}

/// Whether an agent's result, a child's or a remote task's, names
/// `artifact_id`: as the result's whole, or among the artifacts it holds.
/// What such an artifact says is that agent's words.
///
/// # Errors
///
/// Returns the store's error.
pub fn result_names_artifact(
    connection: &Connection,
    artifact_id: oath_core::ids::ArtifactId,
) -> StoreResult<bool> {
    let id = artifact_id.to_string();
    Ok(connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM agent_results r
                        WHERE r.artifact_id = ?1
                           OR EXISTS (SELECT 1 FROM json_each(r.artifacts) WHERE value = ?1))",
        [&id],
        |row| row.get::<_, bool>(0),
    )?)
}

/// Whether `artifact_id` keeps what a call of `tool` came to: one made as the call's
/// own result was too long to be told whole.
///
/// # Errors
///
/// Returns the store's error.
pub fn keeps_a_result_of(
    connection: &Connection,
    artifact_id: oath_core::ids::ArtifactId,
    tool: &str,
) -> StoreResult<bool> {
    Ok(connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM artifacts a
                        JOIN events e ON e.id = a.created_by_event_id
                        JOIN operations o ON o.id = e.stream_id
                        WHERE a.id = ?1 AND o.kind = ?2)",
        [artifact_id.to_string().as_str(), tool],
        |row| row.get::<_, bool>(0),
    )?)
}

/// What an artifact offered to a child is, for a child shown less than its
/// siblings' whole reasoning: see [`offered_artifact`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferedArtifact {
    /// There is no such artifact.
    Unknown,
    /// The output of work, or what a person's message brought: what a
    /// child is offered at any level.
    Evidence,
    /// Anything else, which may hold an agent's words.
    MayHoldReasoning,
}

/// What `artifact_id` is, offered to a child shown less than its siblings'
/// whole reasoning: [`OfferedArtifact::Evidence`] only where it is the output
/// of work, a process's output, a diff, a workspace snapshot or a display, or
/// where a person's message brought it, its words, an attachment or an
/// integration's answer to the prompt it invoked; and never a result's whole
/// record or the answer a task delivered, whatever its kind. Everything else
/// may hold an agent's words: a long message, a tool call's arguments, a note,
/// a checkpoint's summary, a rendering of a model's input or output, a remote
/// agent's record. So the rule is closed: an artifact of a kind added later is
/// not offered below `FULL` until it is named here.
///
/// # Errors
///
/// Returns the store's error.
pub fn offered_artifact(
    connection: &Connection,
    artifact_id: oath_core::ids::ArtifactId,
) -> StoreResult<OfferedArtifact> {
    use oath_core::artifact::ArtifactKind;
    let id = artifact_id.to_string();
    let Some(kind) = connection
        .query_row("SELECT kind FROM artifacts WHERE id = ?1", [&id], |row| {
            row.get::<_, String>(0)
        })
        .optional()?
    else {
        return Ok(OfferedArtifact::Unknown);
    };
    let answered = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM agent_results WHERE artifact_id = ?1)
             OR EXISTS (SELECT 1 FROM task_state WHERE deliverable_ref = ?1)",
        [&id],
        |row| row.get::<_, bool>(0),
    )?;
    if answered {
        return Ok(OfferedArtifact::MayHoldReasoning);
    }
    let work = [
        ArtifactKind::ProcessStdout,
        ArtifactKind::ProcessStderr,
        ArtifactKind::Diff,
        ArtifactKind::WorkspaceSnapshot,
        ArtifactKind::Display,
    ]
    .iter()
    .map(super::enum_to_sql)
    .collect::<StoreResult<Vec<String>>>()?;
    if work.contains(&kind) {
        return Ok(OfferedArtifact::Evidence);
    }
    // A person's message names everything it brought among its references
    // (`DomainEvent::referenced_artifacts`), which its commit checks.
    let brought = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM event_artifact_refs r
                         JOIN events e ON e.global_seq = r.event_global_seq
                         WHERE r.artifact_id = ?1
                           AND e.type IN ('session.user_message.received',
                                          'turn.message.received'))",
        [&id],
        |row| row.get::<_, bool>(0),
    )?;
    Ok(if brought {
        OfferedArtifact::Evidence
    } else {
        OfferedArtifact::MayHoldReasoning
    })
}

/// The result of the remote task `remote_task_id`, once it has one.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn result_for_remote_task(
    connection: &Connection,
    remote_task_id: oath_core::ids::RemoteTaskId,
) -> StoreResult<Option<oath_core::agent::AgentResult>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {RESULT_COLUMNS} FROM agent_results WHERE remote_task_id = ?1"
    ))?;
    let mut rows = statement.query([remote_task_id.to_string()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let mut result = result_from_row(row)?;
    result.findings = findings(connection, result.id)?;
    Ok(Some(result))
}

/// The result of the program's task `program_task_id`, once it has one.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn result_for_program_task(
    connection: &Connection,
    program_task_id: oath_core::ids::ProgramTaskId,
) -> StoreResult<Option<oath_core::agent::AgentResult>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {RESULT_COLUMNS} FROM agent_results WHERE program_task_id = ?1"
    ))?;
    let mut rows = statement.query([program_task_id.to_string()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let mut result = result_from_row(row)?;
    result.findings = findings(connection, result.id)?;
    Ok(Some(result))
}

/// One result, by its identity.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_result(
    connection: &Connection,
    result_id: oath_core::ids::AgentResultId,
) -> StoreResult<Option<oath_core::agent::AgentResult>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {RESULT_COLUMNS} FROM agent_results WHERE id = ?1"
    ))?;
    let mut rows = statement.query([result_id.to_string()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let mut result = result_from_row(row)?;
    result.findings = findings(connection, result.id)?;
    Ok(Some(result))
}

fn findings(
    connection: &Connection,
    result_id: oath_core::ids::AgentResultId,
) -> StoreResult<Vec<oath_core::agent::Finding>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {FINDING_COLUMNS} FROM agent_result_findings WHERE result_id = ?1 ORDER BY ordinal"
    ))?;
    let mut rows = statement.query([result_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(oath_core::agent::Finding {
            id: id_from_sql(FINDING_TABLE, "id", &column::<String>(row, 0)?)?,
            claim: column(row, 1)?,
            epistemic_type: enum_from_sql(
                FINDING_TABLE,
                "epistemic_type",
                &column::<String>(row, 2)?,
            )?,
            severity: opt_text(row, 3)?,
            evidence_refs: json_from_sql(
                FINDING_TABLE,
                "evidence_refs",
                &column::<String>(row, 4)?,
            )?,
            unresolved_evidence: column(row, 5)?,
            scope: opt_text(row, 6)?,
        });
    }
    Ok(out)
}

fn result_from_row(row: &rusqlite::Row<'_>) -> StoreResult<oath_core::agent::AgentResult> {
    let result = oath_core::agent::AgentResult {
        id: id_from_sql(RESULT_TABLE, "id", &column::<String>(row, 0)?)?,
        agent_id: opt_id_from_sql(RESULT_TABLE, "agent_id", opt_text(row, 1)?)?,
        remote_task_id: opt_id_from_sql(RESULT_TABLE, "remote_task_id", opt_text(row, 13)?)?,
        program_task_id: opt_id_from_sql(RESULT_TABLE, "program_task_id", opt_text(row, 15)?)?,
        authority: enum_from_sql(RESULT_TABLE, "authority", &column::<String>(row, 14)?)?,
        task_id: id_from_sql(RESULT_TABLE, "task_id", &column::<String>(row, 2)?)?,
        status: enum_from_sql(RESULT_TABLE, "status", &column::<String>(row, 3)?)?,
        summary: column(row, 4)?,
        findings: Vec::new(),
        evidence: json_from_sql(RESULT_TABLE, "evidence", &column::<String>(row, 5)?)?,
        artifacts: json_from_sql(RESULT_TABLE, "artifacts", &column::<String>(row, 6)?)?,
        changesets: json_from_sql(RESULT_TABLE, "changesets", &column::<String>(row, 7)?)?,
        unresolved: json_from_sql(RESULT_TABLE, "unresolved", &column::<String>(row, 8)?)?,
        memory_proposals: json_from_sql(
            RESULT_TABLE,
            "memory_proposals",
            &column::<String>(row, 9)?,
        )?,
        usage: json_from_sql(RESULT_TABLE, "usage", &column::<String>(row, 10)?)?,
        artifact_id: id_from_sql(RESULT_TABLE, "artifact_id", &column::<String>(row, 11)?)?,
        created_at: timestamp_from_sql(RESULT_TABLE, "created_at", &column::<String>(row, 12)?)?,
    };
    result
        .validate()
        .map_err(|e| crate::StoreError::corrupt(RESULT_TABLE, "id", e))?;
    Ok(result)
}
