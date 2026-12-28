//! The grant store.
//!
//! The design names `GrantStore` among the logical stores that stay distinct
//! however they are stored. This module owns the `capability_grants` table and
//! nothing else knows its layout.
//!
//! # What a row is, and is not
//!
//! A row is a grant the host minted and what has happened to it since. It is
//! not proof the grant may be used now. "Authority is checked against current
//! policy at use time", a persisted grant is not trusted merely because it existed
//! before a crash. Deciding whether a grant authorizes anything is the broker's
//! job, in `oath-execution`; this store only remembers.
//!
//! # Transitions are one-way and conditional
//!
//! A grant leaves `ACTIVE` once, and never returns. Each transition is an
//! `UPDATE ... WHERE status = 'ACTIVE'`, which SQLite applies atomically inside
//! the writer's transaction, so two commits racing to spend one one-use grant
//! cannot both succeed: the loser changes no row and gets
//! [`StoreError::InvalidTransition`]. That is sixth invariant, "one-use grant
//! cannot be reused", held by storage rather than by a caller remembering to check
//! first. The table carries no `version` column for the same reason: there is
//! nothing for optimistic concurrency to arbitrate that the condition does not
//! already.

use rusqlite::{Connection, Transaction, params};

use oath_core::Timestamp;
use oath_core::capability::{
    CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime, GrantStatus,
    GrantSubject, ResourceScope,
};
use oath_core::ids::{
    AgentId, ApprovalRequestId, GrantId, OperationId, PolicyRuleId, PrincipalId, ProcessId,
};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql, timestamp_from_sql,
    u64_from_sql, u64_to_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "capability_grants";
const ENTITY: &str = "capability grant";

const COLUMNS: &str = "id, principal_id, subject_kind, subject_id, capability, resource_scope, \
                       max_bytes, max_operations, read_only, rate_limit_per_minute, \
                       issuer_kind, issuer_id, reason, parent_grant_id, lifetime, \
                       delegation_allowed, delegation_max_depth, created_at, expires_at, \
                       consumed_at, status, held_for_operation_id";

/// Record a newly minted grant.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] if the grant is already recorded,
/// [`StoreError::MissingReference`] if its principal or parent is not, and
/// [`StoreError::Sqlite`] for any other failure, including a row the table's
/// consistency checks refuse.
pub(crate) fn insert(tx: &Transaction<'_>, grant: &CapabilityGrant) -> StoreResult<()> {
    let (subject_kind, subject_id) = subject_to_sql(grant.subject)?;
    let (issuer_kind, issuer_id) = issuer_to_sql(grant.issued_by)?;
    let constraints = grant.constraints;
    let result = tx.execute(
        &format!(
            "INSERT INTO capability_grants ({COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19, ?20, ?21, ?22)"
        ),
        params![
            grant.id.to_string(),
            grant.principal_id.to_string(),
            subject_kind,
            subject_id,
            grant.capability.to_string(),
            json_to_sql(TABLE, "resource_scope", &grant.resource_scope)?,
            constraints
                .max_bytes
                .map(|v| u64_to_sql(TABLE, "max_bytes", v))
                .transpose()?,
            constraints
                .max_operations
                .map(|v| u64_to_sql(TABLE, "max_operations", v))
                .transpose()?,
            constraints.read_only,
            constraints.rate_limit_per_minute,
            issuer_kind,
            issuer_id,
            grant.reason,
            grant.parent_grant_id.map(|id| id.to_string()),
            enum_to_sql(&grant.lifetime)?,
            grant.delegation_policy.allowed,
            grant.delegation_policy.max_depth,
            grant.created_at.to_rfc3339(),
            grant.expires_at.map(|at| at.to_rfc3339()),
            grant.consumed_at.map(|at| at.to_rfc3339()),
            enum_to_sql(&grant.status)?,
            grant.held_for_operation_id.map(|id| id.to_string()),
        ],
    );
    result
        .map(|_| ())
        .map_err(|e| classify_insert_error(ENTITY, grant.id.to_string(), e))
}

/// Spend a one-use grant.
///
/// Only an `ACTIVE` [`GrantLifetime::OneUse`] grant can be consumed. `CONSUMED`
/// is "a one-use grant that has been spent"; a task or session grant that
/// reached this path would be one a caller thought was single-use, and marking
/// it spent would quietly revoke it instead.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] if the grant is not recorded, and
/// [`StoreError::InvalidTransition`] if it is not an active one-use grant,
/// including because another commit spent it first.
pub(crate) fn consume(
    tx: &Transaction<'_>,
    grant_id: GrantId,
    consumed_at: Timestamp,
) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE capability_grants SET status = ?1, consumed_at = ?2
         WHERE id = ?3 AND status = ?4 AND lifetime = ?5",
        params![
            enum_to_sql(&GrantStatus::Consumed)?,
            consumed_at.to_rfc3339(),
            grant_id.to_string(),
            enum_to_sql(&GrantStatus::Active)?,
            enum_to_sql(&GrantLifetime::OneUse)?,
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(refused(tx, grant_id, "CONSUMED")?)
}

/// Hold an active one-use grant held for none for `operation_id`, the
/// operation now the only one that may spend it.
///
/// Conditional, as every transition here is: of two commits racing to hold
/// one grant, the loser changes no row and is refused, so two requests are
/// never both authorized by one answer.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] if the grant is not recorded, and
/// [`StoreError::InvalidTransition`] if it is not an active one-use grant
/// held for none, including because another commit held it first.
pub(crate) fn hold(
    tx: &Transaction<'_>,
    grant_id: GrantId,
    operation_id: OperationId,
) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE capability_grants SET held_for_operation_id = ?1
         WHERE id = ?2 AND status = ?3 AND lifetime = ?4 AND held_for_operation_id IS NULL",
        params![
            operation_id.to_string(),
            grant_id.to_string(),
            enum_to_sql(&GrantStatus::Active)?,
            enum_to_sql(&GrantLifetime::OneUse)?,
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(refused(tx, grant_id, "HELD")?)
}

/// Release an active one-use grant from `operation_id`, which held it, so
/// that it is held for none: recovery's, for a call its host's death left
/// unsent.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] if the grant is not recorded, and
/// [`StoreError::InvalidTransition`] if it is not an active grant held for
/// `operation_id`.
pub(crate) fn release(
    tx: &Transaction<'_>,
    grant_id: GrantId,
    operation_id: OperationId,
) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE capability_grants SET held_for_operation_id = NULL
         WHERE id = ?1 AND status = ?2 AND held_for_operation_id = ?3",
        params![
            grant_id.to_string(),
            enum_to_sql(&GrantStatus::Active)?,
            operation_id.to_string(),
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(refused(tx, grant_id, "RELEASED")?)
}

/// Every `ACTIVE` one-use grant held for `operation_id`, oldest first: what
/// the operation's dispatch spends and its ending settles.
///
/// One-use grants alone: a process's own `OPERATION` grant names the
/// operation it was minted for in the same column, and lives until its
/// process ends, so no dispatch spends it and no ending of the operation
/// settles it.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_held_for(
    connection: &Connection,
    operation_id: OperationId,
) -> StoreResult<Vec<CapabilityGrant>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM capability_grants
         WHERE held_for_operation_id = ?1 AND status = 'ACTIVE' AND lifetime = 'ONE_USE'
         ORDER BY created_at, id"
    ))?;
    collect(statement.query([operation_id.to_string()])?)
}

/// Withdraw an active grant.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] if the grant is not recorded, and
/// [`StoreError::InvalidTransition`] if it is no longer active. Revoking a grant
/// that already expired or was spent is refused rather than overwriting that
/// history with a revocation that never took effect.
pub(crate) fn revoke(tx: &Transaction<'_>, grant_id: GrantId) -> StoreResult<()> {
    end(tx, grant_id, GrantStatus::Revoked, "REVOKED")
}

/// Mark an active grant past its time `EXPIRED`, as the grant sweep does.
///
/// # Errors
///
/// As [`revoke`]: only an `ACTIVE` grant moves.
pub(crate) fn expire(tx: &Transaction<'_>, grant_id: GrantId) -> StoreResult<()> {
    end(tx, grant_id, GrantStatus::Expired, "EXPIRED")
}

/// Mark an active grant whose bound has ended `INVALID`, as the grant sweep
/// does.
///
/// # Errors
///
/// As [`revoke`]: only an `ACTIVE` grant moves.
pub(crate) fn invalidate(tx: &Transaction<'_>, grant_id: GrantId) -> StoreResult<()> {
    end(tx, grant_id, GrantStatus::Invalid, "INVALID")
}

/// Move an active grant to a terminal status, refusing any other.
fn end(
    tx: &Transaction<'_>,
    grant_id: GrantId,
    status: GrantStatus,
    target: &'static str,
) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE capability_grants SET status = ?1 WHERE id = ?2 AND status = ?3",
        params![
            enum_to_sql(&status)?,
            grant_id.to_string(),
            enum_to_sql(&GrantStatus::Active)?,
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(refused(tx, grant_id, target)?)
}

/// The error for a transition that changed no row: absent, or in the wrong state.
fn refused(
    tx: &Transaction<'_>,
    grant_id: GrantId,
    target: &'static str,
) -> StoreResult<StoreError> {
    let id = grant_id.to_string();
    let found: Option<(String, String)> = {
        let mut statement =
            tx.prepare("SELECT status, lifetime FROM capability_grants WHERE id = ?1")?;
        let mut rows = statement.query([&id])?;
        match rows.next()? {
            Some(row) => Some((column(row, 0)?, column(row, 1)?)),
            None => None,
        }
    };
    Ok(match found {
        None => StoreError::NotFound { entity: ENTITY, id },
        // An active grant refused consumption is refused for its lifetime, and
        // saying so is the difference between "someone spent it" and "it was
        // never spendable".
        Some((status, lifetime)) if status == "ACTIVE" => StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual: format!("an ACTIVE {lifetime} grant"),
            target,
        },
        Some((status, _)) => StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual: status,
            target,
        },
    })
}

/// Read one grant.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(connection: &Connection, grant_id: GrantId) -> StoreResult<Option<CapabilityGrant>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM capability_grants WHERE id = ?1"
    ))?;
    let mut rows = statement.query([grant_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// Every `ACTIVE` grant held by `subject`, oldest first.
///
/// `ACTIVE` is the stored status and nothing more. A grant listed here may
/// still have lapsed by its `expires_at`, belong to a task that has ended, or
/// sit under a revoked parent; the broker decides that at use time. The order
/// is the order the grants were minted in, so a caller that takes the first
/// match gets the same answer from the same history.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_active_for_subject(
    connection: &Connection,
    subject: GrantSubject,
) -> StoreResult<Vec<CapabilityGrant>> {
    let (subject_kind, subject_id) = subject_to_sql(subject)?;
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM capability_grants
         WHERE subject_kind = ?1 AND subject_id = ?2 AND status = 'ACTIVE'
         ORDER BY created_at, id"
    ))?;
    collect(statement.query(params![subject_kind, subject_id])?)
}

/// Every grant derived directly from `parent`, oldest first, in any status.
///
/// Revocation propagates down this relation, and a revoker needs
/// the children that are already spent or revoked too, to know that there is
/// nothing left to do for them.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_children(
    connection: &Connection,
    parent: GrantId,
) -> StoreResult<Vec<CapabilityGrant>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM capability_grants WHERE parent_grant_id = ?1
         ORDER BY created_at, id"
    ))?;
    collect(statement.query([parent.to_string()])?)
}

/// Every `ACTIVE` grant, oldest first.
///
/// Startup expires invalid grants and does not trust a persisted one merely
/// because it exists. This is the scan that work starts from, and the partial
/// index `capability_grants_active_idx` serves it.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_active(connection: &Connection) -> StoreResult<Vec<CapabilityGrant>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM capability_grants WHERE status = 'ACTIVE'
         ORDER BY created_at, id"
    ))?;
    collect(statement.query([])?)
}

fn collect(mut rows: rusqlite::Rows<'_>) -> StoreResult<Vec<CapabilityGrant>> {
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<CapabilityGrant> {
    let capability_raw: String = column(row, 4)?;
    let lifetime_raw: String = column(row, 14)?;
    let status_raw: String = column(row, 20)?;
    Ok(CapabilityGrant {
        id: id_from_sql::<GrantId>(TABLE, "id", &column::<String>(row, 0)?)?,
        principal_id: id_from_sql::<PrincipalId>(
            TABLE,
            "principal_id",
            &column::<String>(row, 1)?,
        )?,
        subject: subject_from_sql(&column::<String>(row, 2)?, &column::<String>(row, 3)?)?,
        capability: capability_raw
            .parse()
            .map_err(|e| StoreError::corrupt(TABLE, "capability", e))?,
        resource_scope: json_from_sql::<ResourceScope>(
            TABLE,
            "resource_scope",
            &column::<String>(row, 5)?,
        )?,
        constraints: constraints_from_row(TABLE, row, 6)?,
        issued_by: issuer_from_sql(&column::<String>(row, 10)?, &column::<String>(row, 11)?)?,
        reason: column(row, 12)?,
        parent_grant_id: opt_id_from_sql::<GrantId>(TABLE, "parent_grant_id", opt_text(row, 13)?)?,
        lifetime: enum_from_sql(TABLE, "lifetime", &lifetime_raw)?,
        delegation_policy: DelegationPolicy {
            allowed: column(row, 15)?,
            max_depth: column(row, 16)?,
        },
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 17)?)?,
        expires_at: opt_timestamp_from_sql(TABLE, "expires_at", opt_text(row, 18)?)?,
        consumed_at: opt_timestamp_from_sql(TABLE, "consumed_at", opt_text(row, 19)?)?,
        held_for_operation_id: opt_id_from_sql::<OperationId>(
            TABLE,
            "held_for_operation_id",
            opt_text(row, 21)?,
        )?,
        status: enum_from_sql(TABLE, "status", &status_raw)?,
    })
}

/// Read the four constraint columns that start at `first`.
///
/// Shared with the policy store, whose rules carry the same bounds in the same
/// column order.
pub(crate) fn constraints_from_row(
    table: &'static str,
    row: &rusqlite::Row<'_>,
    first: usize,
) -> StoreResult<GrantConstraints> {
    Ok(GrantConstraints {
        max_bytes: row
            .get::<_, Option<i64>>(first)?
            .map(|v| u64_from_sql(table, "max_bytes", v))
            .transpose()?,
        max_operations: row
            .get::<_, Option<i64>>(first + 1)?
            .map(|v| u64_from_sql(table, "max_operations", v))
            .transpose()?,
        read_only: column(row, first + 2)?,
        rate_limit_per_minute: column(row, first + 3)?,
    })
}

/// The stored `(kind, id)` pair for a subject.
///
/// Spelled out rather than taken from serde: [`GrantSubject`] is
/// `#[non_exhaustive]`, and a subject kind this store has no column encoding
/// for must fail the write rather than be stored under a guessed label.
fn subject_to_sql(subject: GrantSubject) -> StoreResult<(&'static str, String)> {
    match subject {
        GrantSubject::Agent(id) => Ok(("AGENT", id.to_string())),
        GrantSubject::Process(id) => Ok(("PROCESS", id.to_string())),
        GrantSubject::SkillInvocation(id) => Ok(("SKILL_INVOCATION", id.to_string())),
        // Two identities in one column: both are canonical text without a
        // `/`, so the pair is read back unambiguously.
        GrantSubject::IntegrationSession {
            integration_id,
            session_id,
        } => Ok((
            "INTEGRATION_SESSION",
            format!("{integration_id}/{session_id}"),
        )),
        GrantSubject::PluginInstance(id) => Ok(("PLUGIN_INSTANCE", id.to_string())),
        GrantSubject::ProgramTask(id) => Ok(("PROGRAM_TASK", id.to_string())),
        other => Err(StoreError::corrupt(
            TABLE,
            "subject_kind",
            format!("no storage encoding for {other:?}"),
        )),
    }
}

fn subject_from_sql(kind: &str, id: &str) -> StoreResult<GrantSubject> {
    match kind {
        "AGENT" => Ok(GrantSubject::Agent(id_from_sql::<AgentId>(
            TABLE,
            "subject_id",
            id,
        )?)),
        "PROCESS" => Ok(GrantSubject::Process(id_from_sql::<ProcessId>(
            TABLE,
            "subject_id",
            id,
        )?)),
        "SKILL_INVOCATION" => Ok(GrantSubject::SkillInvocation(id_from_sql::<
            oath_core::ids::OperationId,
        >(
            TABLE, "subject_id", id
        )?)),
        "INTEGRATION_SESSION" => {
            let (integration, session) = id.split_once('/').ok_or_else(|| {
                StoreError::corrupt(TABLE, "subject_id", "not an integration and a session")
            })?;
            Ok(GrantSubject::IntegrationSession {
                integration_id: id_from_sql::<oath_core::ids::ExtensionId>(
                    TABLE,
                    "subject_id",
                    integration,
                )?,
                session_id: id_from_sql::<oath_core::ids::SessionId>(TABLE, "subject_id", session)?,
            })
        }
        "PROGRAM_TASK" => Ok(GrantSubject::ProgramTask(id_from_sql::<
            oath_core::ids::ProgramTaskId,
        >(
            TABLE, "subject_id", id
        )?)),
        "PLUGIN_INSTANCE" => Ok(GrantSubject::PluginInstance(id_from_sql::<
            oath_core::ids::PluginInstanceId,
        >(
            TABLE, "subject_id", id
        )?)),
        other => Err(StoreError::corrupt(
            TABLE,
            "subject_kind",
            format!("unknown subject kind {other:?}"),
        )),
    }
}

fn issuer_to_sql(issuer: GrantIssuer) -> StoreResult<(&'static str, String)> {
    match issuer {
        GrantIssuer::Policy { rule_id } => Ok(("POLICY", rule_id.to_string())),
        GrantIssuer::Approval { approval_id } => Ok(("APPROVAL", approval_id.to_string())),
        GrantIssuer::Delegation { parent_grant_id } => {
            Ok(("DELEGATION", parent_grant_id.to_string()))
        }
        other => Err(StoreError::corrupt(
            TABLE,
            "issuer_kind",
            format!("no storage encoding for {other:?}"),
        )),
    }
}

fn issuer_from_sql(kind: &str, id: &str) -> StoreResult<GrantIssuer> {
    match kind {
        "POLICY" => Ok(GrantIssuer::Policy {
            rule_id: id_from_sql::<PolicyRuleId>(TABLE, "issuer_id", id)?,
        }),
        "APPROVAL" => Ok(GrantIssuer::Approval {
            approval_id: id_from_sql::<ApprovalRequestId>(TABLE, "issuer_id", id)?,
        }),
        "DELEGATION" => Ok(GrantIssuer::Delegation {
            parent_grant_id: id_from_sql::<GrantId>(TABLE, "issuer_id", id)?,
        }),
        other => Err(StoreError::corrupt(
            TABLE,
            "issuer_kind",
            format!("unknown issuer kind {other:?}"),
        )),
    }
}
