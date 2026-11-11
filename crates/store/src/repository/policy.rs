//! The policy rule store.
//!
//! Owns `policy_rules`. A rule here is standing policy: it lets the host mint
//! grants and it authorizes nothing itself. How rules combine is restrictive
//! merge, which lives in `oath-execution` and reads rules through this module;
//! nothing here ranks, merges, or discounts one.
//!
//! Rules are inserted, and the only update is withdrawal: `revoked_at` set by
//! `policy.rule.revoked`, once. A withdrawn rule is kept, because decisions that
//! cited it must still resolve.
//!
//! A rule read from a policy file records the file as its `provenance` and a
//! content digest this module computes ([`file_rule_digest`]), so loading an
//! unchanged file finds its rules rather than recording them again.

use rusqlite::{Connection, Transaction, params};

use oath_core::capability::{
    Capability, PolicyMatcher, PolicyRule, PolicyScope, PolicySetting, ResourceMatch,
};
use oath_core::ids::{
    ApprovalRequestId, PolicyRuleId, PrincipalId, SessionId, TaskId, WorkspaceId,
};

use super::grant::constraints_from_row;
use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, timestamp_from_sql, u64_to_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "policy_rules";
const ENTITY: &str = "policy rule";

const COLUMNS: &str = "id, scope_kind, scope_id, effect, subject, resource_match, \
                       max_bytes, max_operations, read_only, rate_limit_per_minute, \
                       source, priority, trusted, created_at, approved_by, subject_kind, \
                       provenance, revoked_at, file_rule_digest";

/// The digest of a file rule's content: what it says, and whose authority
/// and which scope it says it with, but not its identity or times, which a
/// reload does not change.
///
/// Trust is not in the digest because it is stored beside it, in its own
/// column, and the loader compares the two together: a rule is the same rule
/// across loads only when its digest and its trust both match. A rule whose
/// root was trusted or untrusted since is withdrawn and recorded again as a new
/// row, so a decision's citation names the trust it was evaluated with.
#[must_use]
pub fn file_rule_digest(rule: &PolicyRule) -> String {
    let canonical = serde_json::json!({
        "scope": rule.scope,
        "effect": rule.effect,
        "matcher": rule.matcher,
        "constraints": rule.constraints,
        "source": rule.source,
        "priority": rule.priority,
        "provenance": rule.provenance,
    });
    format!(
        "blake3:{}",
        blake3::hash(canonical.to_string().as_bytes()).to_hex()
    )
}

/// Record a policy rule.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] if the rule is already recorded, and
/// [`StoreError::Sqlite`] for any other failure.
pub(crate) fn insert(tx: &Transaction<'_>, rule: &PolicyRule) -> StoreResult<()> {
    let (scope_kind, scope_id) = scope_to_sql(rule.scope)?;
    let constraints = rule.constraints;
    // A capability over a resource, or a setting with none.
    let (subject_kind, subject, resource_match) = match &rule.matcher {
        PolicyMatcher::Capability {
            capability,
            resource,
        } => (
            "CAPABILITY",
            capability.to_string(),
            json_to_sql(TABLE, "resource_match", resource)?,
        ),
        PolicyMatcher::Setting { setting } => {
            ("SETTING", setting.name().to_owned(), "null".to_owned())
        }
    };
    let result = tx.execute(
        &format!(
            "INSERT INTO policy_rules ({COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19)"
        ),
        params![
            rule.id.to_string(),
            scope_kind,
            scope_id,
            enum_to_sql(&rule.effect)?,
            subject,
            resource_match,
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
            enum_to_sql(&rule.source)?,
            rule.priority,
            rule.trusted,
            rule.created_at.to_rfc3339(),
            rule.approved_by.map(|id| id.to_string()),
            subject_kind,
            rule.provenance,
            rule.revoked_at.map(|at| at.to_rfc3339()),
            rule.provenance.as_ref().map(|_| file_rule_digest(rule)),
        ],
    );
    result
        .map(|_| ())
        .map_err(|e| classify_insert_error(ENTITY, rule.id.to_string(), e))
}

/// Read one rule.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(connection: &Connection, rule_id: PolicyRuleId) -> StoreResult<Option<PolicyRule>> {
    let mut statement =
        connection.prepare(&format!("SELECT {COLUMNS} FROM policy_rules WHERE id = ?1"))?;
    let mut rows = statement.query([rule_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// Every rule that speaks about `capability`, in any scope, oldest first.
///
/// All of them, trusted or not and whatever their scope. Which ones bind a
/// given request, and what each is worth, is the merge's question; a store
/// that pre-filtered would decide part of it out of sight, explain needs to see
/// the rules that matched and were discounted as well as the ones that won.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_for_capability(
    connection: &Connection,
    capability: &Capability,
) -> StoreResult<Vec<PolicyRule>> {
    list_for_subject(connection, "CAPABILITY", &capability.to_string())
}

/// Every rule that speaks about `setting`, in any scope, oldest first.
///
/// All of them, for the reason [`list_for_capability`] gives.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_for_setting(
    connection: &Connection,
    setting: PolicySetting,
) -> StoreResult<Vec<PolicyRule>> {
    list_for_subject(connection, "SETTING", setting.name())
}

fn list_for_subject(
    connection: &Connection,
    kind: &str,
    subject: &str,
) -> StoreResult<Vec<PolicyRule>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM policy_rules WHERE subject_kind = ?1 AND subject = ?2
         ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([kind, subject])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<PolicyRule> {
    let effect_raw: String = column(row, 3)?;
    let subject_raw: String = column(row, 4)?;
    let source_raw: String = column(row, 10)?;
    let matcher = match column::<String>(row, 15)?.as_str() {
        "CAPABILITY" => PolicyMatcher::Capability {
            capability: subject_raw
                .parse::<Capability>()
                .map_err(|e| StoreError::corrupt(TABLE, "subject", e))?,
            resource: json_from_sql::<ResourceMatch>(
                TABLE,
                "resource_match",
                &column::<String>(row, 5)?,
            )?,
        },
        // A setting this build does not know is a corrupt row, never a rule
        // about nothing.
        "SETTING" => PolicyMatcher::Setting {
            setting: PolicySetting::from_name(&subject_raw).ok_or_else(|| {
                StoreError::corrupt(TABLE, "subject", format!("unknown setting {subject_raw:?}"))
            })?,
        },
        other => {
            return Err(StoreError::corrupt(
                TABLE,
                "subject_kind",
                format!("unknown subject kind {other:?}"),
            ));
        }
    };
    Ok(PolicyRule {
        id: id_from_sql::<PolicyRuleId>(TABLE, "id", &column::<String>(row, 0)?)?,
        scope: scope_from_sql(&column::<String>(row, 1)?, opt_text(row, 2)?)?,
        effect: enum_from_sql(TABLE, "effect", &effect_raw)?,
        matcher,
        constraints: constraints_from_row(TABLE, row, 6)?,
        source: enum_from_sql(TABLE, "source", &source_raw)?,
        priority: column(row, 11)?,
        trusted: column(row, 12)?,
        approved_by: opt_id_from_sql::<ApprovalRequestId>(
            TABLE,
            "approved_by",
            opt_text(row, 14)?,
        )?,
        provenance: opt_text(row, 16)?,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 13)?)?,
        revoked_at: opt_text(row, 17)?
            .map(|at| timestamp_from_sql(TABLE, "revoked_at", &at))
            .transpose()?,
    })
}

/// Withdraw a rule, stamping `revoked_at`. Commits with `policy.rule.revoked`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown rule and
/// [`StoreError::InvalidTransition`] for one already withdrawn, so a second
/// withdrawal cannot move the first one's time.
pub(crate) fn revoke(
    tx: &Transaction<'_>,
    rule_id: PolicyRuleId,
    now: oath_core::time::Timestamp,
) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE policy_rules SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
        params![now.to_rfc3339(), rule_id.to_string()],
    )?;
    if changed == 1 {
        return Ok(());
    }
    if get(tx, rule_id)?.is_none() {
        return Err(StoreError::NotFound {
            entity: ENTITY,
            id: rule_id.to_string(),
        });
    }
    Err(StoreError::InvalidTransition {
        entity: ENTITY,
        id: rule_id.to_string(),
        actual: "withdrawn".to_owned(),
        target: "withdrawn",
    })
}

/// Every rule read from a policy file and not withdrawn, oldest first.
///
/// What a reload compares the files against: a rule here that no file still
/// contains is withdrawn.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_file_rules_in_force(connection: &Connection) -> StoreResult<Vec<PolicyRule>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM policy_rules
         WHERE provenance IS NOT NULL AND revoked_at IS NULL
         ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// Every rule not withdrawn, whatever it speaks about, oldest first: what
/// a sign-in as another account to a remote MCP server reads the standing
/// answers given for it from, and the policy files' rules that still apply
/// to it. Which rules those are is the caller's to judge from each rule's
/// matcher.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_in_force(connection: &Connection) -> StoreResult<Vec<PolicyRule>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM policy_rules WHERE revoked_at IS NULL ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// Every rule, withdrawn or not, whatever it speaks about, oldest first:
/// what a person's listing of their standing rules reads, withdrawn ones
/// shown when asked for. Whose each is, is the caller's to judge from its
/// scope.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_all(connection: &Connection) -> StoreResult<Vec<PolicyRule>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM policy_rules ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// The stored `(kind, id)` pair for a scope. `GLOBAL` names no instance.
fn scope_to_sql(scope: PolicyScope) -> StoreResult<(&'static str, Option<String>)> {
    Ok(match scope {
        PolicyScope::Global => ("GLOBAL", None),
        PolicyScope::Principal { principal_id } => ("PRINCIPAL", Some(principal_id.to_string())),
        PolicyScope::Workspace { workspace_id } => ("WORKSPACE", Some(workspace_id.to_string())),
        PolicyScope::Task { task_id } => ("TASK", Some(task_id.to_string())),
        PolicyScope::Session { session_id } => ("SESSION", Some(session_id.to_string())),
    })
}

fn scope_from_sql(kind: &str, id: Option<String>) -> StoreResult<PolicyScope> {
    let required = |id: Option<String>| {
        id.ok_or_else(|| {
            StoreError::corrupt(TABLE, "scope_id", format!("{kind} names no instance"))
        })
    };
    match kind {
        "GLOBAL" => match id {
            None => Ok(PolicyScope::Global),
            Some(id) => Err(StoreError::corrupt(
                TABLE,
                "scope_id",
                format!("GLOBAL names no instance, found {id:?}"),
            )),
        },
        "PRINCIPAL" => Ok(PolicyScope::Principal {
            principal_id: id_from_sql::<PrincipalId>(TABLE, "scope_id", &required(id)?)?,
        }),
        "WORKSPACE" => Ok(PolicyScope::Workspace {
            workspace_id: id_from_sql::<WorkspaceId>(TABLE, "scope_id", &required(id)?)?,
        }),
        "TASK" => Ok(PolicyScope::Task {
            task_id: id_from_sql::<TaskId>(TABLE, "scope_id", &required(id)?)?,
        }),
        "SESSION" => Ok(PolicyScope::Session {
            session_id: id_from_sql::<SessionId>(TABLE, "scope_id", &required(id)?)?,
        }),
        other => Err(StoreError::corrupt(
            TABLE,
            "scope_kind",
            format!("unknown scope kind {other:?}"),
        )),
    }
}
