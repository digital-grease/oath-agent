//! The model catalog and route leases.
//!
//! Owns `models`, `deployments`, `capability_claims` and `route_leases`. A
//! model and a deployment are declared in configuration and recorded when the
//! host is built; each is found by its configured name, which is its identity
//! across starts. One no longer declared is kept, so what used it stays
//! explicable. A model's claims are rows of their own and are read back onto
//! it. A declaration's claims, `DECLARED`, are recorded with the model or the
//! deployment that carries them and replace an earlier declaration's, so a
//! claim taken out of the file is taken out of the record; a probe's are
//! recorded one by one. Health has no table: it is a host's observation.

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use oath_core::ids::{
    AgentId, CredentialBindingId, CredentialPoolId, DeploymentId, ModelId, RouteLeaseId, SessionId,
    TaskId,
};
use oath_core::inference::{
    CapabilityClaim, CapabilityClaimSource, ClaimSubject, DeploymentDescriptor, DeploymentStatus,
    LeaseEndReason, ModelDescriptor, RouteLease,
};
use oath_core::time::Timestamp;

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql, timestamp_from_sql,
    u64_from_sql, u64_to_sql,
};
use crate::error::{StoreError, StoreResult};

const MODELS: &str = "models";
const DEPLOYMENTS: &str = "deployments";
const CLAIMS: &str = "capability_claims";
const LEASES: &str = "route_leases";

const MODEL_COLUMNS: &str = "id, name, family, version, provider_agnostic_name, modalities, \
                             context_limit, output_limit, benchmark_scores, lifecycle_status, \
                             config_digest";

const DEPLOYMENT_COLUMNS: &str = "id, name, model_id, provider, endpoint, region, \
                                  credential_binding_id, credential_pool_id, service_tier, \
                                  context_override, slots, local_network, pricing, policy_tags, \
                                  workloads, status, config_digest, provider_model";

const LEASE_COLUMNS: &str = "id, session_id, agent_id, task_id, workload_class, model_id, \
                             deployment_id, started_at, ended_at, end_reason";

// --------------------------------------------------------------------------------
// Models
// --------------------------------------------------------------------------------

/// Record a model as declared, or what changed in it. Commits with
/// `inference.model.recorded`. The `DECLARED` claims it carries replace its
/// stored ones; any other it carries, read back from a probe, is not written
/// here.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] for a name another model has, and
/// [`StoreError::Domain`] for a declared claim of another subject.
pub(crate) fn record_model(tx: &Transaction<'_>, model: &ModelDescriptor) -> StoreResult<()> {
    let declared: Vec<CapabilityClaim> = model
        .capability_claims
        .iter()
        .filter(|c| c.source == CapabilityClaimSource::Declared)
        .cloned()
        .collect();
    tx.execute(
        &format!(
            "INSERT INTO models ({MODEL_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name, family = excluded.family, version = excluded.version,
                provider_agnostic_name = excluded.provider_agnostic_name,
                modalities = excluded.modalities, context_limit = excluded.context_limit,
                output_limit = excluded.output_limit,
                benchmark_scores = excluded.benchmark_scores,
                lifecycle_status = excluded.lifecycle_status,
                config_digest = excluded.config_digest"
        ),
        params![
            model.id.to_string(),
            model.name,
            model.family,
            model.version,
            model.provider_agnostic_name,
            json_to_sql(MODELS, "modalities", &model.modalities)?,
            u64_to_sql(MODELS, "context_limit", model.context_limit)?,
            u64_to_sql(MODELS, "output_limit", model.output_limit)?,
            json_to_sql(MODELS, "benchmark_scores", &model.benchmark_scores)?,
            enum_to_sql(&model.lifecycle_status)?,
            model.config_digest,
        ],
    )
    .map_err(|e| classify_insert_error("model", model.name.clone(), e))?;
    replace_declared(tx, ClaimSubject::Model { model_id: model.id }, &declared)
}

/// The model with a configured name, its claims read onto it.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn find_model(connection: &Connection, name: &str) -> StoreResult<Option<ModelDescriptor>> {
    let found = connection
        .query_row(
            &format!("SELECT {MODEL_COLUMNS} FROM models WHERE name = ?1"),
            [name],
            |row| Ok(model_from_row(row)),
        )
        .optional()?
        .transpose()?;
    found
        .map(|model| with_claims(connection, model))
        .transpose()
}

/// One model, its claims read onto it.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_model(connection: &Connection, id: ModelId) -> StoreResult<Option<ModelDescriptor>> {
    let found = connection
        .query_row(
            &format!("SELECT {MODEL_COLUMNS} FROM models WHERE id = ?1"),
            [id.to_string()],
            |row| Ok(model_from_row(row)),
        )
        .optional()?
        .transpose()?;
    found
        .map(|model| with_claims(connection, model))
        .transpose()
}

/// Every model, by name.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_models(connection: &Connection) -> StoreResult<Vec<ModelDescriptor>> {
    let mut statement =
        connection.prepare(&format!("SELECT {MODEL_COLUMNS} FROM models ORDER BY name"))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(model_from_row(row)?);
    }
    out.into_iter()
        .map(|model| with_claims(connection, model))
        .collect()
}

fn with_claims(
    connection: &Connection,
    mut model: ModelDescriptor,
) -> StoreResult<ModelDescriptor> {
    model.capability_claims = claims(connection, ClaimSubject::Model { model_id: model.id })?;
    Ok(model)
}

fn model_from_row(row: &rusqlite::Row<'_>) -> StoreResult<ModelDescriptor> {
    Ok(ModelDescriptor {
        id: id_from_sql::<ModelId>(MODELS, "id", &column::<String>(row, 0)?)?,
        name: column(row, 1)?,
        family: column(row, 2)?,
        version: column(row, 3)?,
        provider_agnostic_name: opt_text(row, 4)?,
        modalities: json_from_sql(MODELS, "modalities", &column::<String>(row, 5)?)?,
        context_limit: u64_from_sql(MODELS, "context_limit", column(row, 6)?)?,
        output_limit: u64_from_sql(MODELS, "output_limit", column(row, 7)?)?,
        capability_claims: Vec::new(),
        benchmark_scores: json_from_sql(MODELS, "benchmark_scores", &column::<String>(row, 8)?)?,
        lifecycle_status: enum_from_sql(MODELS, "lifecycle_status", &column::<String>(row, 9)?)?,
        config_digest: opt_text(row, 10)?,
    })
}

// --------------------------------------------------------------------------------
// Deployments
// --------------------------------------------------------------------------------

/// Record a deployment as declared, or what changed in it, its price among
/// them, with its declaration's claims replacing an earlier one's. Commits
/// with `inference.deployment.recorded`.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] for a name another deployment has,
/// [`StoreError::MissingReference`] for an unknown model or binding, and
/// [`StoreError::Domain`] for a claim that is not a declaration of it.
pub(crate) fn record_deployment(
    tx: &Transaction<'_>,
    deployment: &DeploymentDescriptor,
    declared_claims: &[CapabilityClaim],
) -> StoreResult<()> {
    let pricing = deployment
        .pricing
        .as_ref()
        .map(|p| json_to_sql(DEPLOYMENTS, "pricing", p))
        .transpose()?;
    tx.execute(
        &format!(
            "INSERT INTO deployments ({DEPLOYMENT_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                     ?18)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name, model_id = excluded.model_id,
                provider = excluded.provider, provider_model = excluded.provider_model,
                endpoint = excluded.endpoint,
                region = excluded.region,
                credential_binding_id = excluded.credential_binding_id,
                credential_pool_id = excluded.credential_pool_id,
                service_tier = excluded.service_tier,
                context_override = excluded.context_override, slots = excluded.slots,
                local_network = excluded.local_network, pricing = excluded.pricing,
                policy_tags = excluded.policy_tags, workloads = excluded.workloads,
                status = excluded.status, config_digest = excluded.config_digest"
        ),
        params![
            deployment.id.to_string(),
            deployment.name,
            deployment.model_id.to_string(),
            enum_to_sql(&deployment.provider)?,
            deployment.endpoint,
            deployment.region,
            deployment.credential_binding_id.map(|id| id.to_string()),
            deployment.credential_pool_id.map(|id| id.to_string()),
            deployment.service_tier,
            deployment
                .context_override
                .map(|n| u64_to_sql(DEPLOYMENTS, "context_override", n))
                .transpose()?,
            deployment.slots.map(i64::from),
            i64::from(deployment.local_network),
            pricing,
            json_to_sql(DEPLOYMENTS, "policy_tags", &deployment.policy_tags)?,
            json_to_sql(DEPLOYMENTS, "workloads", &deployment.workloads)?,
            enum_to_sql(&deployment.status)?,
            deployment.config_digest,
            deployment.provider_model,
        ],
    )
    .map_err(|e| classify_insert_error("deployment", deployment.name.clone(), e))?;
    replace_declared(
        tx,
        ClaimSubject::Deployment {
            deployment_id: deployment.id,
        },
        declared_claims,
    )
}

/// Replace `subject`'s `DECLARED` claims with `declared`: a declaration says
/// all it claims, so what it no longer says is no longer claimed. A probe's
/// and a verification's are left as they are.
fn replace_declared(
    tx: &Transaction<'_>,
    subject: ClaimSubject,
    declared: &[CapabilityClaim],
) -> StoreResult<()> {
    if declared
        .iter()
        .any(|c| c.subject != subject || c.source != CapabilityClaimSource::Declared)
    {
        return Err(oath_core::error::DomainError::Malformed {
            field: "capability_claim.subject",
            reason: "a declaration claims only of what it declares, and only DECLARED",
        }
        .into());
    }
    let (kind, id) = subject_to_sql(subject);
    tx.execute(
        "DELETE FROM capability_claims
         WHERE subject_kind = ?1 AND subject_id = ?2 AND source = 'DECLARED'",
        params![kind, id],
    )?;
    for claim in declared {
        record_claim(tx, claim)?;
    }
    Ok(())
}

/// Mark a deployment no longer declared `UNAVAILABLE`. Commits with
/// `inference.deployment.unavailable`. Marking one already unavailable
/// changes nothing.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown deployment.
pub(crate) fn mark_unavailable(tx: &Transaction<'_>, id: DeploymentId) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE deployments SET status = ?1 WHERE id = ?2",
        params![enum_to_sql(&DeploymentStatus::Unavailable)?, id.to_string()],
    )?;
    if changed == 1 {
        Ok(())
    } else {
        Err(StoreError::NotFound {
            entity: "deployment",
            id: id.to_string(),
        })
    }
}

/// The deployment with a configured name.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn find_deployment(
    connection: &Connection,
    name: &str,
) -> StoreResult<Option<DeploymentDescriptor>> {
    connection
        .query_row(
            &format!("SELECT {DEPLOYMENT_COLUMNS} FROM deployments WHERE name = ?1"),
            [name],
            |row| Ok(deployment_from_row(row)),
        )
        .optional()?
        .transpose()
}

/// One deployment.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_deployment(
    connection: &Connection,
    id: DeploymentId,
) -> StoreResult<Option<DeploymentDescriptor>> {
    connection
        .query_row(
            &format!("SELECT {DEPLOYMENT_COLUMNS} FROM deployments WHERE id = ?1"),
            [id.to_string()],
            |row| Ok(deployment_from_row(row)),
        )
        .optional()?
        .transpose()
}

/// Every deployment, by name, available or not.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_deployments(connection: &Connection) -> StoreResult<Vec<DeploymentDescriptor>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {DEPLOYMENT_COLUMNS} FROM deployments ORDER BY name"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(deployment_from_row(row)?);
    }
    Ok(out)
}

fn deployment_from_row(row: &rusqlite::Row<'_>) -> StoreResult<DeploymentDescriptor> {
    Ok(DeploymentDescriptor {
        id: id_from_sql::<DeploymentId>(DEPLOYMENTS, "id", &column::<String>(row, 0)?)?,
        name: column(row, 1)?,
        model_id: id_from_sql::<ModelId>(DEPLOYMENTS, "model_id", &column::<String>(row, 2)?)?,
        provider: enum_from_sql(DEPLOYMENTS, "provider", &column::<String>(row, 3)?)?,
        endpoint: column(row, 4)?,
        region: opt_text(row, 5)?,
        credential_binding_id: opt_id_from_sql::<CredentialBindingId>(
            DEPLOYMENTS,
            "credential_binding_id",
            opt_text(row, 6)?,
        )?,
        credential_pool_id: opt_id_from_sql::<CredentialPoolId>(
            DEPLOYMENTS,
            "credential_pool_id",
            opt_text(row, 7)?,
        )?,
        service_tier: opt_text(row, 8)?,
        context_override: column::<Option<i64>>(row, 9)?
            .map(|n| u64_from_sql(DEPLOYMENTS, "context_override", n))
            .transpose()?,
        slots: column::<Option<i64>>(row, 10)?
            .map(|n| u32::try_from(n).map_err(|e| StoreError::corrupt(DEPLOYMENTS, "slots", e)))
            .transpose()?,
        local_network: column::<i64>(row, 11)? != 0,
        pricing: opt_text(row, 12)?
            .map(|raw| json_from_sql(DEPLOYMENTS, "pricing", &raw))
            .transpose()?,
        policy_tags: json_from_sql(DEPLOYMENTS, "policy_tags", &column::<String>(row, 13)?)?,
        workloads: json_from_sql(DEPLOYMENTS, "workloads", &column::<String>(row, 14)?)?,
        status: enum_from_sql(DEPLOYMENTS, "status", &column::<String>(row, 15)?)?,
        config_digest: opt_text(row, 16)?,
        provider_model: column(row, 17)?,
    })
}

// --------------------------------------------------------------------------------
// Capability claims
// --------------------------------------------------------------------------------

fn subject_to_sql(subject: ClaimSubject) -> (&'static str, String) {
    match subject {
        ClaimSubject::Model { model_id } => ("MODEL", model_id.to_string()),
        ClaimSubject::Deployment { deployment_id } => ("DEPLOYMENT", deployment_id.to_string()),
    }
}

/// Record a claim, replacing its subject's earlier claim of the same
/// capability and source. Commits with `inference.capability.recorded`.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a verified claim with no suite version,
/// or another with one.
pub(crate) fn record_claim(tx: &Transaction<'_>, claim: &CapabilityClaim) -> StoreResult<()> {
    let verified = claim.source == CapabilityClaimSource::Verified;
    if verified != claim.test_version.is_some() {
        return Err(oath_core::error::DomainError::Malformed {
            field: "capability_claim.test_version",
            reason: "only a contract suite's pass names a suite version, and it always does",
        }
        .into());
    }
    let (kind, id) = subject_to_sql(claim.subject);
    tx.execute(
        "INSERT INTO capability_claims
             (subject_kind, subject_id, capability, value, source, observed_at, test_version)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(subject_kind, subject_id, capability, source) DO UPDATE SET
             value = excluded.value, observed_at = excluded.observed_at,
             test_version = excluded.test_version",
        params![
            kind,
            id,
            claim.capability,
            json_to_sql(CLAIMS, "value", &claim.value)?,
            enum_to_sql(&claim.source)?,
            claim.observed_at.to_rfc3339(),
            claim.test_version,
        ],
    )?;
    Ok(())
}

/// Delete `subject`'s verified claim of `capability`. Commits with
/// `inference.capability.withdrawn`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] when it has none: only a verification
/// held is withdrawn.
pub(crate) fn withdraw_verified_claim(
    tx: &Transaction<'_>,
    subject: ClaimSubject,
    capability: &str,
) -> StoreResult<()> {
    let (kind, id) = subject_to_sql(subject);
    let deleted = tx.execute(
        "DELETE FROM capability_claims
         WHERE subject_kind = ?1 AND subject_id = ?2 AND capability = ?3 AND source = ?4",
        params![
            kind,
            id,
            capability,
            enum_to_sql(&CapabilityClaimSource::Verified)?,
        ],
    )?;
    if deleted == 0 {
        return Err(StoreError::NotFound {
            entity: "verified capability claim",
            id: format!("{id} {capability}"),
        });
    }
    Ok(())
}

/// A subject's claims, by capability and then source, strongest last.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn claims(connection: &Connection, subject: ClaimSubject) -> StoreResult<Vec<CapabilityClaim>> {
    let (kind, id) = subject_to_sql(subject);
    let mut statement = connection.prepare(
        "SELECT capability, value, source, observed_at, test_version FROM capability_claims
         WHERE subject_kind = ?1 AND subject_id = ?2
         ORDER BY capability,
                  CASE source WHEN 'DECLARED' THEN 0 WHEN 'DISCOVERED' THEN 1 ELSE 2 END",
    )?;
    let mut rows = statement.query(params![kind, id])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(CapabilityClaim {
            subject,
            capability: column(row, 0)?,
            value: json_from_sql(CLAIMS, "value", &column::<String>(row, 1)?)?,
            source: enum_from_sql(CLAIMS, "source", &column::<String>(row, 2)?)?,
            observed_at: timestamp_from_sql(CLAIMS, "observed_at", &column::<String>(row, 3)?)?,
            test_version: opt_text(row, 4)?,
        });
    }
    Ok(out)
}

// --------------------------------------------------------------------------------
// Route leases
// --------------------------------------------------------------------------------

/// Record a lease as it begins. Commits with `inference.route.lease.started`.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a lease recorded as already ended, and
/// [`StoreError::MissingReference`] for an unknown session, model or
/// deployment.
pub(crate) fn start_lease(tx: &Transaction<'_>, lease: &RouteLease) -> StoreResult<()> {
    if lease.ended_at.is_some() || lease.end_reason.is_some() {
        return Err(oath_core::error::DomainError::Malformed {
            field: "route_lease.ended_at",
            reason: "a lease begins open",
        }
        .into());
    }
    tx.execute(
        &format!(
            "INSERT INTO route_leases ({LEASE_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL)"
        ),
        params![
            lease.id.to_string(),
            lease.session_id.to_string(),
            lease.agent_id.map(|id| id.to_string()),
            lease.task_id.map(|id| id.to_string()),
            enum_to_sql(&lease.workload_class)?,
            lease.model_id.to_string(),
            lease.deployment_id.to_string(),
            lease.started_at.to_rfc3339(),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error("route lease", lease.id.to_string(), e))
}

/// End an open lease. Commits with `inference.route.lease.ended`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for a lease that is unknown or already
/// ended: a lease ends once.
pub(crate) fn end_lease(
    tx: &Transaction<'_>,
    id: RouteLeaseId,
    ended_at: Timestamp,
    reason: LeaseEndReason,
) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE route_leases SET ended_at = ?1, end_reason = ?2
         WHERE id = ?3 AND ended_at IS NULL",
        params![ended_at.to_rfc3339(), enum_to_sql(&reason)?, id.to_string()],
    )?;
    if changed == 1 {
        Ok(())
    } else {
        Err(StoreError::NotFound {
            entity: "open route lease",
            id: id.to_string(),
        })
    }
}

/// One lease.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_lease(connection: &Connection, id: RouteLeaseId) -> StoreResult<Option<RouteLease>> {
    connection
        .query_row(
            &format!("SELECT {LEASE_COLUMNS} FROM route_leases WHERE id = ?1"),
            [id.to_string()],
            |row| Ok(lease_from_row(row)),
        )
        .optional()?
        .transpose()
}

/// Every open lease, oldest first: at a host's start, those a stopped host
/// left.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn open_leases(connection: &Connection) -> StoreResult<Vec<RouteLease>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {LEASE_COLUMNS} FROM route_leases WHERE ended_at IS NULL
         ORDER BY started_at, id"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(lease_from_row(row)?);
    }
    Ok(out)
}

/// Every lease `agent_id` has held, open or ended, oldest first: the
/// models it was routed.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn leases_of_agent(connection: &Connection, agent_id: AgentId) -> StoreResult<Vec<RouteLease>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {LEASE_COLUMNS} FROM route_leases WHERE agent_id = ?1
         ORDER BY started_at, id"
    ))?;
    let mut rows = statement.query(params![agent_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(lease_from_row(row)?);
    }
    Ok(out)
}

/// The open lease an agent holds for a task, or for a turn with no task;
/// with no agent, the curator's for `workload`.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn open_lease_for(
    connection: &Connection,
    session_id: SessionId,
    agent_id: Option<AgentId>,
    task_id: Option<TaskId>,
    workload: oath_core::inference::WorkloadClass,
) -> StoreResult<Option<RouteLease>> {
    connection
        .query_row(
            &format!(
                "SELECT {LEASE_COLUMNS} FROM route_leases
                 WHERE ended_at IS NULL AND session_id = ?1
                   AND agent_id IS ?2 AND task_id IS ?3 AND workload_class = ?4
                 ORDER BY started_at DESC, id DESC LIMIT 1"
            ),
            params![
                session_id.to_string(),
                agent_id.map(|id| id.to_string()),
                task_id.map(|id| id.to_string()),
                enum_to_sql(&workload)?,
            ],
            |row| Ok(lease_from_row(row)),
        )
        .optional()?
        .transpose()
}

fn lease_from_row(row: &rusqlite::Row<'_>) -> StoreResult<RouteLease> {
    Ok(RouteLease {
        id: id_from_sql::<RouteLeaseId>(LEASES, "id", &column::<String>(row, 0)?)?,
        session_id: id_from_sql::<SessionId>(LEASES, "session_id", &column::<String>(row, 1)?)?,
        agent_id: opt_id_from_sql::<AgentId>(LEASES, "agent_id", opt_text(row, 2)?)?,
        task_id: opt_id_from_sql::<TaskId>(LEASES, "task_id", opt_text(row, 3)?)?,
        workload_class: enum_from_sql(LEASES, "workload_class", &column::<String>(row, 4)?)?,
        model_id: id_from_sql::<ModelId>(LEASES, "model_id", &column::<String>(row, 5)?)?,
        deployment_id: id_from_sql::<DeploymentId>(
            LEASES,
            "deployment_id",
            &column::<String>(row, 6)?,
        )?,
        started_at: timestamp_from_sql(LEASES, "started_at", &column::<String>(row, 7)?)?,
        ended_at: opt_timestamp_from_sql(LEASES, "ended_at", opt_text(row, 8)?)?,
        end_reason: opt_text(row, 9)?
            .map(|raw| enum_from_sql(LEASES, "end_reason", &raw))
            .transpose()?,
    })
}
