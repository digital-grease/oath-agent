//! The context and inference stores.
//!
//! Four tables hold the current state of one pass through the inference
//! pipeline, in the only order that pass may run:
//!
//! ```text
//! ContextDemand → RouteDecision → ContextManifest → InferenceInvocation
//! ```
//!
//! The design is what fixes that order. A demand is the pre-route estimate;
//! final compilation happens *after* a model has been chosen, which is why
//! `context_manifests.route_decision_id` is `NOT NULL` and why `insert_manifest`
//! can never be the first write of a pass.
//!
//! The manifest is the durable record of what a model was actually given. It
//! holds the chosen fragments and the budget they were chosen against — not a
//! second copy of the rendered prompt — so "what did the model actually have
//! access to?" stays answerable long after the invocation.
//!
//! A route decision keeps every candidate's score and every exclusion reason, so
//! a routing outcome can be audited rather than merely observed. That set is
//! read whole and never joined against, which is why it lives in one column.
//!
//! `provider_state_ref` is non-authoritative cached optimization state. It may
//! be discarded freely — losing one costs a context recompilation, never session
//! state — so nothing here reads it back to reconstruct anything.

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use oath_core::Timestamp;
use oath_core::context::{ContextDemand, ContextManifest};
use oath_core::ids::{
    AgentId, ArtifactId, ContextDemandId, ContextManifestId, CredentialBindingId, DeploymentId,
    InferenceIntentId, InvocationId, ModelId, RouteDecisionId, RouteLeaseId, SessionId, TaskId,
    TurnId,
};
use oath_core::inference::{
    AdmittedSpend, Billing, FinishReason, InferenceInvocation, InvocationStatus,
    ReasoningCarriedCounts, RetryReason, RouteDecision, StructuredOutputMechanism, Usage,
};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql, timestamp_from_sql,
    u64_from_sql, u64_to_sql,
};
use crate::error::{StoreError, StoreResult};

// --------------------------------------------------------------------------------
// Context demands
// --------------------------------------------------------------------------------

const DEMAND_TABLE: &str = "context_demands";
const DEMAND_ENTITY: &str = "context demand";

const DEMAND_COLUMNS: &str = "id, session_id, turn_id, agent_id, task_id, \
                              estimated_mandatory_tokens, estimated_desired_tokens, \
                              expected_output_tokens, minimum_output_capacity, \
                              structured_output_required, stable_prefix_fingerprint, \
                              cache_affinity_hint, mandatory_semantic_roles, \
                              modality_requirements, tool_requirements, created_at, \
                              local_deployment_required";

/// Insert a pre-route context demand.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if the demand is already recorded, and
/// [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn insert_demand(tx: &Transaction<'_>, demand: &ContextDemand) -> StoreResult<()> {
    let mandatory_tokens = u64_to_sql(
        DEMAND_TABLE,
        "estimated_mandatory_tokens",
        demand.estimated_mandatory_tokens,
    )?;
    let desired_tokens = u64_to_sql(
        DEMAND_TABLE,
        "estimated_desired_tokens",
        demand.estimated_desired_tokens,
    )?;
    let output_tokens = u64_to_sql(
        DEMAND_TABLE,
        "expected_output_tokens",
        demand.expected_output_tokens,
    )?;
    let minimum_output_capacity = demand
        .minimum_output_capacity
        .map(|tokens| u64_to_sql(DEMAND_TABLE, "minimum_output_capacity", tokens))
        .transpose()?;
    let mandatory_roles = json_to_sql(
        DEMAND_TABLE,
        "mandatory_semantic_roles",
        &demand.mandatory_semantic_roles,
    )?;
    let result = tx.execute(
        "INSERT INTO context_demands (id, session_id, turn_id, agent_id, task_id,
                                      estimated_mandatory_tokens, estimated_desired_tokens,
                                      expected_output_tokens, minimum_output_capacity,
                                      structured_output_required, stable_prefix_fingerprint,
                                      cache_affinity_hint, mandatory_semantic_roles,
                                      modality_requirements, tool_requirements, created_at,
                                      local_deployment_required)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            demand.id.to_string(),
            demand.session_id.to_string(),
            demand.turn_id.map(|id| id.to_string()),
            demand.agent_id.map(|id| id.to_string()),
            demand.task_id.map(|id| id.to_string()),
            mandatory_tokens,
            desired_tokens,
            output_tokens,
            minimum_output_capacity,
            // SQLite has no boolean type; rusqlite renders `bool` as the 0/1
            // INTEGER the STRICT column insists on.
            demand.structured_output_required,
            demand.stable_prefix_fingerprint.as_deref(),
            demand.cache_affinity_hint.map(|id| id.to_string()),
            mandatory_roles,
            json_to_sql(
                DEMAND_TABLE,
                "modality_requirements",
                &demand.modality_requirements
            )?,
            json_to_sql(DEMAND_TABLE, "tool_requirements", &demand.tool_requirements)?,
            demand.created_at.to_rfc3339(),
            // Migration 0040's column, `0` on every demand before it.
            demand.local_deployment_required,
        ],
    );
    match result {
        Ok(_) => Ok(()),
        Err(e) => Err(classify_insert_error(
            DEMAND_ENTITY,
            demand.id.to_string(),
            e,
        )),
    }
}

/// Read one context demand.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_demand(
    connection: &Connection,
    demand_id: ContextDemandId,
) -> StoreResult<Option<ContextDemand>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {DEMAND_COLUMNS} FROM context_demands WHERE id = ?1"
    ))?;
    let mut rows = statement.query([demand_id.to_string()])?;
    rows.next()?.map(demand_from_row).transpose()
}

fn demand_from_row(row: &rusqlite::Row<'_>) -> StoreResult<ContextDemand> {
    let minimum_output_capacity = column::<Option<i64>>(row, 8)?
        .map(|tokens| u64_from_sql(DEMAND_TABLE, "minimum_output_capacity", tokens))
        .transpose()?;
    Ok(ContextDemand {
        id: id_from_sql::<ContextDemandId>(DEMAND_TABLE, "id", &column::<String>(row, 0)?)?,
        session_id: id_from_sql::<SessionId>(
            DEMAND_TABLE,
            "session_id",
            &column::<String>(row, 1)?,
        )?,
        turn_id: opt_id_from_sql::<TurnId>(DEMAND_TABLE, "turn_id", opt_text(row, 2)?)?,
        agent_id: opt_id_from_sql::<AgentId>(DEMAND_TABLE, "agent_id", opt_text(row, 3)?)?,
        task_id: opt_id_from_sql::<TaskId>(DEMAND_TABLE, "task_id", opt_text(row, 4)?)?,
        estimated_mandatory_tokens: u64_from_sql(
            DEMAND_TABLE,
            "estimated_mandatory_tokens",
            column::<i64>(row, 5)?,
        )?,
        estimated_desired_tokens: u64_from_sql(
            DEMAND_TABLE,
            "estimated_desired_tokens",
            column::<i64>(row, 6)?,
        )?,
        expected_output_tokens: u64_from_sql(
            DEMAND_TABLE,
            "expected_output_tokens",
            column::<i64>(row, 7)?,
        )?,
        minimum_output_capacity,
        structured_output_required: column::<bool>(row, 9)?,
        stable_prefix_fingerprint: opt_text(row, 10)?,
        cache_affinity_hint: opt_id_from_sql::<RouteDecisionId>(
            DEMAND_TABLE,
            "cache_affinity_hint",
            opt_text(row, 11)?,
        )?,
        mandatory_semantic_roles: json_from_sql(
            DEMAND_TABLE,
            "mandatory_semantic_roles",
            &column::<String>(row, 12)?,
        )?,
        modality_requirements: json_from_sql(
            DEMAND_TABLE,
            "modality_requirements",
            &column::<String>(row, 13)?,
        )?,
        tool_requirements: json_from_sql(
            DEMAND_TABLE,
            "tool_requirements",
            &column::<String>(row, 14)?,
        )?,
        created_at: timestamp_from_sql(DEMAND_TABLE, "created_at", &column::<String>(row, 15)?)?,
        local_deployment_required: column::<bool>(row, 16)?,
    })
}

// --------------------------------------------------------------------------------
// Route decisions
// --------------------------------------------------------------------------------

const ROUTE_TABLE: &str = "route_decisions";
const ROUTE_ENTITY: &str = "route decision";

const ROUTE_COLUMNS: &str = "id, inference_intent_id, selected_model_id, \
                             selected_deployment_id, selected_credential_binding_id, \
                             candidate_scores, exclusions, reasoning_effort, route_lease_id, \
                             policy_version, created_at, fallback_step, reasoning_asked";

/// Insert a route decision.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if the decision is already recorded,
/// and [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn insert_route(tx: &Transaction<'_>, route: &RouteDecision) -> StoreResult<()> {
    let credential_binding_id = route
        .selected_credential_binding_id
        .map(|id| id.to_string());
    let result = tx.execute(
        "INSERT INTO route_decisions (id, inference_intent_id, selected_model_id,
                                      selected_deployment_id, selected_credential_binding_id,
                                      candidate_scores, exclusions, reasoning_effort,
                                      route_lease_id, policy_version, created_at,
                                      fallback_step, reasoning_asked)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            route.id.to_string(),
            route.inference_intent_id.to_string(),
            route.selected_model_id.to_string(),
            route.selected_deployment_id.to_string(),
            credential_binding_id,
            json_to_sql(ROUTE_TABLE, "candidate_scores", &route.candidate_scores)?,
            // The rejected candidates and their reasons are written alongside
            // the winner, because a decision that records only its outcome
            // cannot be audited afterwards.
            json_to_sql(ROUTE_TABLE, "exclusions", &route.exclusions)?,
            enum_to_sql(&route.reasoning_effort)?,
            route.route_lease_id.map(|id| id.to_string()),
            route.policy_version.as_str(),
            route.created_at.to_rfc3339(),
            route.fallback_step.map(|s| enum_to_sql(&s)).transpose()?,
            route.reasoning_asked.map(|l| enum_to_sql(&l)).transpose()?,
        ],
    );
    match result {
        Ok(_) => Ok(()),
        Err(e) => Err(classify_insert_error(ROUTE_ENTITY, route.id.to_string(), e)),
    }
}

/// Read one route decision.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_route(
    connection: &Connection,
    route_decision_id: RouteDecisionId,
) -> StoreResult<Option<RouteDecision>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {ROUTE_COLUMNS} FROM route_decisions WHERE id = ?1"
    ))?;
    let mut rows = statement.query([route_decision_id.to_string()])?;
    rows.next()?.map(route_from_row).transpose()
}

fn route_from_row(row: &rusqlite::Row<'_>) -> StoreResult<RouteDecision> {
    Ok(RouteDecision {
        id: id_from_sql::<RouteDecisionId>(ROUTE_TABLE, "id", &column::<String>(row, 0)?)?,
        inference_intent_id: id_from_sql::<InferenceIntentId>(
            ROUTE_TABLE,
            "inference_intent_id",
            &column::<String>(row, 1)?,
        )?,
        selected_model_id: id_from_sql::<ModelId>(
            ROUTE_TABLE,
            "selected_model_id",
            &column::<String>(row, 2)?,
        )?,
        selected_deployment_id: id_from_sql::<DeploymentId>(
            ROUTE_TABLE,
            "selected_deployment_id",
            &column::<String>(row, 3)?,
        )?,
        selected_credential_binding_id: opt_id_from_sql::<CredentialBindingId>(
            ROUTE_TABLE,
            "selected_credential_binding_id",
            opt_text(row, 4)?,
        )?,
        candidate_scores: json_from_sql(
            ROUTE_TABLE,
            "candidate_scores",
            &column::<String>(row, 5)?,
        )?,
        exclusions: json_from_sql(ROUTE_TABLE, "exclusions", &column::<String>(row, 6)?)?,
        reasoning_effort: enum_from_sql(
            ROUTE_TABLE,
            "reasoning_effort",
            &column::<String>(row, 7)?,
        )?,
        route_lease_id: opt_id_from_sql::<RouteLeaseId>(
            ROUTE_TABLE,
            "route_lease_id",
            opt_text(row, 8)?,
        )?,
        policy_version: column::<String>(row, 9)?,
        created_at: timestamp_from_sql(ROUTE_TABLE, "created_at", &column::<String>(row, 10)?)?,
        fallback_step: opt_text(row, 11)?
            .map(|raw| enum_from_sql(ROUTE_TABLE, "fallback_step", &raw))
            .transpose()?,
        reasoning_asked: opt_text(row, 12)?
            .map(|raw| enum_from_sql(ROUTE_TABLE, "reasoning_asked", &raw))
            .transpose()?,
    })
}

// --------------------------------------------------------------------------------
// Context manifests
// --------------------------------------------------------------------------------

const MANIFEST_TABLE: &str = "context_manifests";
const MANIFEST_ENTITY: &str = "context manifest";

const MANIFEST_COLUMNS: &str = "id, session_id, turn_id, agent_id, task_id, \
                                context_demand_id, route_decision_id, \
                                model_constraints_fingerprint, context_limit, input_budget, \
                                output_reserve, selected_fragments, excluded_candidates, \
                                created_at, excluded_candidates_coverage, optional_budget";

/// Insert a context manifest.
///
/// A manifest names the route it was compiled against, so the route decision it
/// points at must already be stored.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if the manifest is already recorded,
/// and [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn insert_manifest(tx: &Transaction<'_>, manifest: &ContextManifest) -> StoreResult<()> {
    let result = tx.execute(
        "INSERT INTO context_manifests (id, session_id, turn_id, agent_id, task_id,
                                        context_demand_id, route_decision_id,
                                        model_constraints_fingerprint, context_limit,
                                        input_budget, output_reserve, selected_fragments,
                                        excluded_candidates, created_at,
                                        excluded_candidates_coverage, optional_budget)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            manifest.id.to_string(),
            manifest.session_id.to_string(),
            manifest.turn_id.map(|id| id.to_string()),
            manifest.agent_id.map(|id| id.to_string()),
            manifest.task_id.map(|id| id.to_string()),
            manifest.context_demand_id.to_string(),
            manifest.route_decision_id.to_string(),
            manifest.model_constraints_fingerprint.as_str(),
            u64_to_sql(MANIFEST_TABLE, "context_limit", manifest.context_limit)?,
            u64_to_sql(MANIFEST_TABLE, "input_budget", manifest.input_budget)?,
            u64_to_sql(MANIFEST_TABLE, "output_reserve", manifest.output_reserve)?,
            // What was kept and what was dropped are both part of the record.
            // The compiler may sample the excluded set, but it is stored as it
            // was given rather than trimmed here.
            json_to_sql(
                MANIFEST_TABLE,
                "selected_fragments",
                &manifest.selected_fragments
            )?,
            json_to_sql(
                MANIFEST_TABLE,
                "excluded_candidates",
                &manifest.excluded_candidates
            )?,
            manifest.created_at.to_rfc3339(),
            enum_to_sql(&manifest.excluded_candidates_coverage)?,
            manifest
                .optional_budget
                .map(|budget| u64_to_sql(MANIFEST_TABLE, "optional_budget", budget))
                .transpose()?,
        ],
    );
    match result {
        Ok(_) => Ok(()),
        Err(e) => Err(classify_insert_error(
            MANIFEST_ENTITY,
            manifest.id.to_string(),
            e,
        )),
    }
}

/// Read one context manifest.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_manifest(
    connection: &Connection,
    manifest_id: ContextManifestId,
) -> StoreResult<Option<ContextManifest>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {MANIFEST_COLUMNS} FROM context_manifests WHERE id = ?1"
    ))?;
    let mut rows = statement.query([manifest_id.to_string()])?;
    rows.next()?.map(manifest_from_row).transpose()
}

/// Every manifest compiled during one turn, oldest first.
///
/// A turn may invoke a model many times and each invocation compiles its own
/// context, so this is the per-turn answer to what the models were given.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_manifests_for_turn(
    connection: &Connection,
    turn_id: TurnId,
) -> StoreResult<Vec<ContextManifest>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {MANIFEST_COLUMNS} FROM context_manifests WHERE turn_id = ?1
         ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([turn_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(manifest_from_row(row)?);
    }
    Ok(out)
}

/// A session's most recent manifest, an agent's or a host workload's.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn latest_manifest_for_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Option<ContextManifest>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {MANIFEST_COLUMNS} FROM context_manifests WHERE session_id = ?1
         ORDER BY created_at DESC, rowid DESC LIMIT 1"
    ))?;
    let mut rows = statement.query([session_id.to_string()])?;
    rows.next()?.map(manifest_from_row).transpose()
}

fn manifest_from_row(row: &rusqlite::Row<'_>) -> StoreResult<ContextManifest> {
    Ok(ContextManifest {
        id: id_from_sql::<ContextManifestId>(MANIFEST_TABLE, "id", &column::<String>(row, 0)?)?,
        session_id: id_from_sql::<SessionId>(
            MANIFEST_TABLE,
            "session_id",
            &column::<String>(row, 1)?,
        )?,
        turn_id: opt_id_from_sql::<TurnId>(MANIFEST_TABLE, "turn_id", opt_text(row, 2)?)?,
        agent_id: opt_id_from_sql::<AgentId>(MANIFEST_TABLE, "agent_id", opt_text(row, 3)?)?,
        task_id: opt_id_from_sql::<TaskId>(MANIFEST_TABLE, "task_id", opt_text(row, 4)?)?,
        context_demand_id: id_from_sql::<ContextDemandId>(
            MANIFEST_TABLE,
            "context_demand_id",
            &column::<String>(row, 5)?,
        )?,
        // Never optional. A manifest that predates routing is unrepresentable
        // in the domain type as well as in the column.
        route_decision_id: id_from_sql::<RouteDecisionId>(
            MANIFEST_TABLE,
            "route_decision_id",
            &column::<String>(row, 6)?,
        )?,
        model_constraints_fingerprint: column::<String>(row, 7)?,
        context_limit: u64_from_sql(MANIFEST_TABLE, "context_limit", column::<i64>(row, 8)?)?,
        input_budget: u64_from_sql(MANIFEST_TABLE, "input_budget", column::<i64>(row, 9)?)?,
        output_reserve: u64_from_sql(MANIFEST_TABLE, "output_reserve", column::<i64>(row, 10)?)?,
        selected_fragments: json_from_sql(
            MANIFEST_TABLE,
            "selected_fragments",
            &column::<String>(row, 11)?,
        )?,
        excluded_candidates: json_from_sql(
            MANIFEST_TABLE,
            "excluded_candidates",
            &column::<String>(row, 12)?,
        )?,
        excluded_candidates_coverage: enum_from_sql(
            MANIFEST_TABLE,
            "excluded_candidates_coverage",
            &column::<String>(row, 14)?,
        )?,
        optional_budget: column::<Option<i64>>(row, 15)?
            .map(|budget| u64_from_sql(MANIFEST_TABLE, "optional_budget", budget))
            .transpose()?,
        created_at: timestamp_from_sql(MANIFEST_TABLE, "created_at", &column::<String>(row, 13)?)?,
    })
}

// --------------------------------------------------------------------------------
// Inference invocations
// --------------------------------------------------------------------------------

const INVOCATION_TABLE: &str = "inference_invocations";
const INVOCATION_ENTITY: &str = "inference invocation";

const INVOCATION_COLUMNS: &str = "id, route_decision_id, context_manifest_id, status, \
                                  started_at, completed_at, usage, finish_reason, \
                                  provider_request_id, provider_response_id, \
                                  provider_state_ref, structured_output_mechanism, \
                                  output_schema_artifact_ref, output_schema_digest, \
                                  attempt_index, retry_of_invocation_id, retry_reason, \
                                  error_class, reasoning_items_carried, \
                                  reasoning_items_withheld, admitted_input_tokens, \
                                  admitted_output_tokens, admitted_cost_micros, billing, \
                                  continues_invocation_id";

/// Insert an invocation as it starts.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if the invocation is already recorded,
/// and [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn insert_invocation(
    tx: &Transaction<'_>,
    invocation: &InferenceInvocation,
) -> StoreResult<()> {
    let finish_reason = invocation
        .finish_reason
        .map(|r| enum_to_sql(&r))
        .transpose()?;
    let provider_state_ref = invocation
        .provider_state_ref
        .as_ref()
        .map(|state| json_to_sql(INVOCATION_TABLE, "provider_state_ref", state))
        .transpose()?;
    // Absent together when the invocation asked for no schema, which is the
    // ordinary case.
    let mechanism = invocation
        .structured_output_mechanism
        .map(|m| enum_to_sql(&m))
        .transpose()?;
    let result = tx.execute(
        "INSERT INTO inference_invocations (id, route_decision_id, context_manifest_id, status,
                                            started_at, completed_at, usage, finish_reason,
                                            provider_request_id, provider_response_id,
                                            provider_state_ref, structured_output_mechanism,
                                            output_schema_artifact_ref, output_schema_digest,
                                            attempt_index, retry_of_invocation_id, retry_reason,
                                            error_class, reasoning_items_carried,
                                            reasoning_items_withheld, admitted_input_tokens,
                                            admitted_output_tokens, admitted_cost_micros,
                                            billing, continues_invocation_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                 ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25)",
        params![
            invocation.id.to_string(),
            invocation.route_decision_id.to_string(),
            invocation.context_manifest_id.to_string(),
            enum_to_sql(&invocation.status)?,
            invocation.started_at.to_rfc3339(),
            invocation.completed_at.map(|t| t.to_rfc3339()),
            json_to_sql(INVOCATION_TABLE, "usage", &invocation.usage)?,
            finish_reason,
            invocation.provider_request_id.as_deref(),
            invocation.provider_response_id.as_deref(),
            provider_state_ref,
            mechanism,
            invocation
                .output_schema_artifact_ref
                .map(|id| id.to_string()),
            invocation.output_schema_digest.as_deref(),
            i64::from(invocation.attempt_index),
            invocation.retry_of_invocation_id.map(|id| id.to_string()),
            invocation
                .retry_reason
                .map(|r| enum_to_sql(&r))
                .transpose()?,
            invocation
                .error_class
                .map(|r| enum_to_sql(&r))
                .transpose()?,
            invocation
                .reasoning_carried
                .map(|counts| i64::from(counts.items())),
            invocation
                .reasoning_carried
                .map(|counts| i64::from(counts.withheld())),
            invocation
                .admitted
                .map(|admitted| u64_to_sql(
                    INVOCATION_TABLE,
                    "admitted_input_tokens",
                    admitted.input_tokens
                ))
                .transpose()?,
            invocation
                .admitted
                .map(|admitted| u64_to_sql(
                    INVOCATION_TABLE,
                    "admitted_output_tokens",
                    admitted.output_tokens
                ))
                .transpose()?,
            invocation
                .admitted
                .and_then(|admitted| admitted.cost_micros)
                .map(|cost| u64_to_sql(INVOCATION_TABLE, "admitted_cost_micros", cost))
                .transpose()?,
            invocation.billing.map(|b| enum_to_sql(&b)).transpose()?,
            invocation.continues_invocation_id.map(|id| id.to_string()),
        ],
    );
    match result {
        Ok(_) => Ok(()),
        Err(e) => Err(classify_insert_error(
            INVOCATION_ENTITY,
            invocation.id.to_string(),
            e,
        )),
    }
}

/// Record an invocation's terminal state.
///
/// The `inference_invocations` table carries no `version` column — an invocation
/// is finished once, by the caller that started it — so this uses rows-affected
/// rather than an optimistic version check.
///
/// `provider_state_ref` is deliberately left alone. Cached provider continuation
/// state is not part of the outcome, and a caller that has already discarded it
/// must not have that discard undone here. How much of its turn's reasoning
/// state it carried is recorded, as counts: what the state was is never written.
/// What it was billed is recorded; what it was admitted, written as it
/// started, is left as it is.
///
/// # Errors
///
/// Returns [`crate::StoreError::NotFound`] if the invocation does not exist.
#[allow(clippy::too_many_arguments)]
pub(crate) fn complete_invocation(
    tx: &Transaction<'_>,
    invocation_id: InvocationId,
    status: InvocationStatus,
    completed_at: Timestamp,
    usage: Usage,
    finish_reason: Option<FinishReason>,
    structured_output_mechanism: Option<StructuredOutputMechanism>,
    error_class: Option<RetryReason>,
    reasoning_carried: Option<ReasoningCarriedCounts>,
    billing: Option<Billing>,
) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE inference_invocations
         SET status = ?1, completed_at = ?2, usage = ?3, finish_reason = ?4,
             structured_output_mechanism = ?5, error_class = ?7,
             reasoning_items_carried = ?8, reasoning_items_withheld = ?9, billing = ?10
         WHERE id = ?6",
        params![
            enum_to_sql(&status)?,
            completed_at.to_rfc3339(),
            json_to_sql(INVOCATION_TABLE, "usage", &usage)?,
            finish_reason.map(|r| enum_to_sql(&r)).transpose()?,
            structured_output_mechanism
                .map(|m| enum_to_sql(&m))
                .transpose()?,
            invocation_id.to_string(),
            error_class.map(|r| enum_to_sql(&r)).transpose()?,
            reasoning_carried.map(|counts| i64::from(counts.items())),
            reasoning_carried.map(|counts| i64::from(counts.withheld())),
            billing.map(|b| enum_to_sql(&b)).transpose()?,
        ],
    )?;
    if changed == 0 {
        return Err(StoreError::NotFound {
            entity: INVOCATION_ENTITY,
            id: invocation_id.to_string(),
        });
    }
    Ok(())
}

/// Read one invocation.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_invocation(
    connection: &Connection,
    invocation_id: InvocationId,
) -> StoreResult<Option<InferenceInvocation>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {INVOCATION_COLUMNS} FROM inference_invocations WHERE id = ?1"
    ))?;
    let mut rows = statement.query([invocation_id.to_string()])?;
    rows.next()?.map(invocation_from_row).transpose()
}

/// Every invocation still `STARTED`, oldest first: what a host that starts
/// ends `UNKNOWN`, since the call that was waiting for it stopped with its
/// predecessor.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_started_invocations(connection: &Connection) -> StoreResult<Vec<InferenceInvocation>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {INVOCATION_COLUMNS} FROM inference_invocations WHERE status = ?1
         ORDER BY started_at, id"
    ))?;
    let mut rows = statement.query([enum_to_sql(&InvocationStatus::Started)?])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(invocation_from_row(row)?);
    }
    Ok(out)
}

/// Every invocation made during one turn, oldest first, each with the
/// window its context manifest named: what a turn's usage is summed. An
/// invocation is reached from its turn only through its manifest.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_invocations_for_turn(
    connection: &Connection,
    turn_id: TurnId,
) -> StoreResult<Vec<(InferenceInvocation, u64)>> {
    let columns = INVOCATION_COLUMNS
        .split(", ")
        .map(|column| format!("i.{}", column.trim()))
        .collect::<Vec<_>>()
        .join(", ");
    let mut statement = connection.prepare(&format!(
        "SELECT {columns}, m.context_limit FROM inference_invocations i
         JOIN context_manifests m ON m.id = i.context_manifest_id
         WHERE m.turn_id = ?1
         ORDER BY i.started_at, i.rowid"
    ))?;
    let mut rows = statement.query([turn_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let limit = u64_from_sql(MANIFEST_TABLE, "context_limit", column::<i64>(row, 25)?)?;
        out.push((invocation_from_row(row)?, limit));
    }
    Ok(out)
}

/// The window the context manifest of `invocation_id` named; `None` for one that is not stored, or has
/// none.
///
/// # Errors
///
/// As [`list_invocations_for_turn`].
pub fn window_of(connection: &Connection, invocation_id: InvocationId) -> StoreResult<Option<u64>> {
    connection
        .query_row(
            "SELECT m.context_limit FROM inference_invocations i
             JOIN context_manifests m ON m.id = i.context_manifest_id
             WHERE i.id = ?1",
            [invocation_id.to_string()],
            |row| Ok(column::<i64>(row, 0)),
        )
        .optional()?
        .map(|limit| u64_from_sql(MANIFEST_TABLE, "context_limit", limit?))
        .transpose()
}

/// What `invocation_id` was served by: its model's configured name, and how hard that was asked to think;
/// `None` for a call that is not stored.
///
/// # Errors
///
/// As [`list_invocations_for_turn`].
pub fn served_by(
    connection: &Connection,
    invocation_id: InvocationId,
) -> StoreResult<Option<(String, oath_core::inference::ReasoningIntensity)>> {
    connection
        .query_row(
            "SELECT m.name, d.reasoning_effort FROM inference_invocations i
             JOIN route_decisions d ON d.id = i.route_decision_id
             JOIN models m ON m.id = d.selected_model_id
             WHERE i.id = ?1",
            [invocation_id.to_string()],
            |row| Ok((column::<String>(row, 0), column::<String>(row, 1))),
        )
        .optional()?
        .map(|(model, level)| {
            let level = enum_from_sql(ROUTE_TABLE, "reasoning_effort", &level?)?;
            Ok((model?, level))
        })
        .transpose()
}

fn invocation_from_row(row: &rusqlite::Row<'_>) -> StoreResult<InferenceInvocation> {
    let finish_reason = opt_text(row, 7)?
        .map(|raw| enum_from_sql(INVOCATION_TABLE, "finish_reason", &raw))
        .transpose()?;
    // A missing handle is ordinary, not damage. It is read back only so a live
    // route can reuse it, never to rebuild session state.
    let provider_state_ref = opt_text(row, 10)?
        .map(|raw| json_from_sql(INVOCATION_TABLE, "provider_state_ref", &raw))
        .transpose()?;
    let mechanism = opt_text(row, 11)?
        .map(|raw| enum_from_sql(INVOCATION_TABLE, "structured_output_mechanism", &raw))
        .transpose()?;
    Ok(InferenceInvocation {
        id: id_from_sql::<InvocationId>(INVOCATION_TABLE, "id", &column::<String>(row, 0)?)?,
        route_decision_id: id_from_sql::<RouteDecisionId>(
            INVOCATION_TABLE,
            "route_decision_id",
            &column::<String>(row, 1)?,
        )?,
        context_manifest_id: id_from_sql::<ContextManifestId>(
            INVOCATION_TABLE,
            "context_manifest_id",
            &column::<String>(row, 2)?,
        )?,
        status: enum_from_sql(INVOCATION_TABLE, "status", &column::<String>(row, 3)?)?,
        started_at: timestamp_from_sql(INVOCATION_TABLE, "started_at", &column::<String>(row, 4)?)?,
        completed_at: opt_timestamp_from_sql(INVOCATION_TABLE, "completed_at", opt_text(row, 5)?)?,
        usage: json_from_sql(INVOCATION_TABLE, "usage", &column::<String>(row, 6)?)?,
        finish_reason,
        provider_request_id: opt_text(row, 8)?,
        provider_response_id: opt_text(row, 9)?,
        provider_state_ref,
        structured_output_mechanism: mechanism,
        output_schema_artifact_ref: opt_text(row, 12)?
            .map(|raw| {
                id_from_sql::<ArtifactId>(INVOCATION_TABLE, "output_schema_artifact_ref", &raw)
            })
            .transpose()?,
        output_schema_digest: opt_text(row, 13)?,
        attempt_index: u32::try_from(column::<i64>(row, 14)?)
            .map_err(|e| StoreError::corrupt(INVOCATION_TABLE, "attempt_index", e))?,
        retry_of_invocation_id: opt_text(row, 15)?
            .map(|raw| {
                id_from_sql::<InvocationId>(INVOCATION_TABLE, "retry_of_invocation_id", &raw)
            })
            .transpose()?,
        retry_reason: opt_text(row, 16)?
            .map(|raw| enum_from_sql(INVOCATION_TABLE, "retry_reason", &raw))
            .transpose()?,
        error_class: opt_text(row, 17)?
            .map(|raw| enum_from_sql(INVOCATION_TABLE, "error_class", &raw))
            .transpose()?,
        reasoning_carried: reasoning_carried_from_row(row, 18)?,
        admitted: admitted_from_row(row, 20)?,
        billing: opt_text(row, 23)?
            .map(|raw| enum_from_sql(INVOCATION_TABLE, "billing", &raw))
            .transpose()?,
        continues_invocation_id: opt_text(row, 24)?
            .map(|raw| {
                id_from_sql::<InvocationId>(INVOCATION_TABLE, "continues_invocation_id", &raw)
            })
            .transpose()?,
    })
}

/// What an invocation was admitted to spend, from the three columns starting
/// at `at`: none where its tokens are NULL, damage where one count is and the
/// other is not, or where a count is negative, which the table's checks also
/// hold.
fn admitted_from_row(row: &rusqlite::Row<'_>, at: usize) -> StoreResult<Option<AdmittedSpend>> {
    let count = |name: &'static str, value: i64| u64_from_sql(INVOCATION_TABLE, name, value);
    let input = column::<Option<i64>>(row, at)?;
    let output = column::<Option<i64>>(row, at + 1)?;
    let cost = column::<Option<i64>>(row, at + 2)?;
    match (input, output) {
        (None, None) if cost.is_none() => Ok(None),
        (Some(input), Some(output)) => Ok(Some(AdmittedSpend {
            input_tokens: count("admitted_input_tokens", input)?,
            output_tokens: count("admitted_output_tokens", output)?,
            cost_micros: cost
                .map(|cost| count("admitted_cost_micros", cost))
                .transpose()?,
            searches: None,
        })),
        _ => Err(StoreError::corrupt(
            INVOCATION_TABLE,
            "admitted_output_tokens",
            "recorded without the count it is part of",
        )),
    }
}

/// The counts of the reasoning an invocation carried, from the two columns
/// starting at `at`: none where both are NULL, damage where one is and the
/// other is not, or where they break the counts' rules, which the table's
/// checks also hold.
fn reasoning_carried_from_row(
    row: &rusqlite::Row<'_>,
    at: usize,
) -> StoreResult<Option<ReasoningCarriedCounts>> {
    let carried = column::<Option<i64>>(row, at)?;
    let withheld = column::<Option<i64>>(row, at + 1)?;
    match (carried, withheld) {
        (None, None) => Ok(None),
        (Some(carried), Some(withheld)) if carried >= 1 && (0..=carried).contains(&withheld) => {
            let count = |column: &'static str, value: i64| {
                usize::try_from(value).map_err(|e| StoreError::corrupt(INVOCATION_TABLE, column, e))
            };
            Ok(ReasoningCarriedCounts::new(
                count("reasoning_items_carried", carried)?,
                count("reasoning_items_withheld", withheld)?,
            ))
        }
        (Some(_), Some(_)) => Err(StoreError::corrupt(
            INVOCATION_TABLE,
            "reasoning_items_withheld",
            "carries none, or withholds more than it carried",
        )),
        _ => Err(StoreError::corrupt(
            INVOCATION_TABLE,
            "reasoning_items_withheld",
            "recorded without the count it is part of",
        )),
    }
}
