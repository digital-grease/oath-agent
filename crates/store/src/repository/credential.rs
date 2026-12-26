//! The credential-binding store.
//!
//! Owns `credential_bindings`: where the credential of an integration, a
//! deployment, an exporter's destination or a process is read from, and never
//! the material. A binding is declared in configuration and stored when the
//! host is built; one no longer declared is kept, `REVOKED`, so what an earlier
//! call used stays named.
//!
//! From migration 0035 a binding for processes, recorded `process:<name>`, also
//! holds the destinations its stand-in may be swapped at, or that it was
//! declared for revealing; from 0036, the form its stand-in's credential takes
//! in a request; and from 0051 a deployment's binding may be a
//! `CLOUD_IDENTITY`, its one source a federation or a program, neither a
//! secret.

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use oath_core::ids::{CredentialBindingId, PrincipalId};
use oath_core::inference::{CredentialBinding, CredentialStatus};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "credential_bindings";
const ENTITY: &str = "credential binding";

const COLUMNS: &str = "id, name, credential_type, provider_or_integration, principal_id, \
                       storage_ref, policy_tags, status, destinations, reveal, injection";

/// Record a binding as declared, or what changed in it. Commits with
/// `credential.binding.recorded`.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a binding with no name, or whose
/// process half does not hold together
/// ([`CredentialBinding::validate`]),
/// [`StoreError::AlreadyExists`] for a name another binding has, and
/// [`StoreError::MissingReference`] for an unknown principal.
pub(crate) fn record(tx: &Transaction<'_>, binding: &CredentialBinding) -> StoreResult<()> {
    if binding.name.is_empty() {
        return Err(oath_core::error::DomainError::Malformed {
            field: "credential_binding.name",
            reason: "a binding has a name an integration's configuration names",
        }
        .into());
    }
    binding.validate()?;
    tx.execute(
        &format!(
            "INSERT INTO credential_bindings ({COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name, credential_type = excluded.credential_type,
                provider_or_integration = excluded.provider_or_integration,
                principal_id = excluded.principal_id, storage_ref = excluded.storage_ref,
                policy_tags = excluded.policy_tags, status = excluded.status,
                destinations = excluded.destinations, reveal = excluded.reveal,
                injection = excluded.injection"
        ),
        params![
            binding.id.to_string(),
            binding.name,
            enum_to_sql(&binding.credential_type)?,
            binding.provider_or_integration,
            binding.principal_id.to_string(),
            json_to_sql(TABLE, "storage_ref", &binding.storage_ref)?,
            json_to_sql(TABLE, "policy_tags", &binding.policy_tags)?,
            enum_to_sql(&binding.status)?,
            json_to_sql(TABLE, "destinations", &binding.destinations)?,
            binding.reveal,
            binding
                .injection
                .as_ref()
                .map(|injection| json_to_sql(TABLE, "injection", injection))
                .transpose()?,
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error(ENTITY, binding.name.clone(), e))
}

/// Mark a binding `REVOKED`. Commits with `credential.binding.revoked`.
/// Revoking one already revoked changes nothing.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown binding.
pub(crate) fn revoke(tx: &Transaction<'_>, binding_id: CredentialBindingId) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE credential_bindings SET status = ?1 WHERE id = ?2",
        params![
            enum_to_sql(&CredentialStatus::Revoked)?,
            binding_id.to_string()
        ],
    )?;
    if changed == 1 {
        Ok(())
    } else {
        Err(StoreError::NotFound {
            entity: ENTITY,
            id: binding_id.to_string(),
        })
    }
}

/// The binding with a name.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn find(connection: &Connection, name: &str) -> StoreResult<Option<CredentialBinding>> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM credential_bindings WHERE name = ?1"),
            [name],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// The binding with an identity.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(
    connection: &Connection,
    id: CredentialBindingId,
) -> StoreResult<Option<CredentialBinding>> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM credential_bindings WHERE id = ?1"),
            [id.to_string()],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// Every binding, by name.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list(connection: &Connection) -> StoreResult<Vec<CredentialBinding>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM credential_bindings ORDER BY name"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<CredentialBinding> {
    Ok(CredentialBinding {
        id: id_from_sql::<CredentialBindingId>(TABLE, "id", &column::<String>(row, 0)?)?,
        name: column(row, 1)?,
        credential_type: enum_from_sql(TABLE, "credential_type", &column::<String>(row, 2)?)?,
        provider_or_integration: column(row, 3)?,
        principal_id: id_from_sql::<PrincipalId>(
            TABLE,
            "principal_id",
            &column::<String>(row, 4)?,
        )?,
        storage_ref: json_from_sql(TABLE, "storage_ref", &column::<String>(row, 5)?)?,
        policy_tags: json_from_sql(TABLE, "policy_tags", &column::<String>(row, 6)?)?,
        status: enum_from_sql(TABLE, "status", &column::<String>(row, 7)?)?,
        destinations: json_from_sql(TABLE, "destinations", &column::<String>(row, 8)?)?,
        reveal: column(row, 9)?,
        injection: column::<Option<String>>(row, 10)?
            .map(|text| json_from_sql(TABLE, "injection", &text))
            .transpose()?,
    })
}
