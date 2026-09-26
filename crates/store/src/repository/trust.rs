//! The workspace trust store.
//!
//! Owns `workspace_trust`. Keyed by the repository subject rather than by a
//! workspace, because trust is granted to a repository and a workspace is a
//! per-session view of one.
//!
//! **Absence is untrusted.** A repository with no record in force is one whose
//! `ALLOW` is ignored and whose `DENY` is honoured, not one awaiting a decision.
//! [`find_in_force`] returning `None` is therefore an answer, and the caller
//! must read it as "untrusted".
//!
//! Revocation stamps `revoked_at` and keeps the row. Who trusted what and when
//! is the audit question the record exists to answer, and the partial unique
//! index over unrevoked rows is what lets a repository be trusted again
//! without erasing that it once was.

use rusqlite::{Connection, Transaction, params};

use oath_core::Timestamp;
use oath_core::ids::{PrincipalId, WorkspaceTrustId};
use oath_core::workspace::{WorkspaceTrust, WorkspaceTrustSubject};

use super::{
    classify_insert_error, column, id_from_sql, opt_text, opt_timestamp_from_sql,
    timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "workspace_trust";
const ENTITY: &str = "workspace trust";

const COLUMNS: &str = "id, subject_kind, subject_value, granted_by, granted_at, revoked_at";

/// Record trust in a repository.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] if the record is already stored, or if
/// the repository already has a record in force: one subject, one standing
/// trust. Returns [`StoreError::MissingReference`] if the granting principal
/// is not recorded.
pub(crate) fn insert(tx: &Transaction<'_>, trust: &WorkspaceTrust) -> StoreResult<()> {
    let (kind, value) = subject_to_sql(&trust.subject);
    let result = tx.execute(
        &format!("INSERT INTO workspace_trust ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6)"),
        params![
            trust.id.to_string(),
            kind,
            value,
            trust.granted_by.to_string(),
            trust.granted_at.to_rfc3339(),
            trust.revoked_at.map(|at| at.to_rfc3339()),
        ],
    );
    result
        .map(|_| ())
        .map_err(|e| classify_insert_error(ENTITY, trust.id.to_string(), e))
}

/// Withdraw trust, stamped with `revoked_at`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] if the record is not stored, and
/// [`StoreError::InvalidTransition`] if it was already revoked: a second
/// revocation would overwrite the date trust actually ended.
pub(crate) fn revoke(
    tx: &Transaction<'_>,
    trust_id: WorkspaceTrustId,
    revoked_at: Timestamp,
) -> StoreResult<()> {
    let id = trust_id.to_string();
    let changed = tx.execute(
        "UPDATE workspace_trust SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
        params![revoked_at.to_rfc3339(), &id],
    )?;
    if changed == 1 {
        return Ok(());
    }
    let exists: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM workspace_trust WHERE id = ?1)",
        [&id],
        |row| row.get(0),
    )?;
    Err(if exists {
        StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual: "REVOKED".to_owned(),
            target: "REVOKED",
        }
    } else {
        StoreError::NotFound { entity: ENTITY, id }
    })
}

/// Read one record.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(
    connection: &Connection,
    trust_id: WorkspaceTrustId,
) -> StoreResult<Option<WorkspaceTrust>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM workspace_trust WHERE id = ?1"
    ))?;
    let mut rows = statement.query([trust_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// The record currently trusting `subject`, if there is one.
///
/// `None` means untrusted, never "unknown".
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn find_in_force(
    connection: &Connection,
    subject: &WorkspaceTrustSubject,
) -> StoreResult<Option<WorkspaceTrust>> {
    let (kind, value) = subject_to_sql(subject);
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM workspace_trust
         WHERE subject_kind = ?1 AND subject_value = ?2 AND revoked_at IS NULL"
    ))?;
    let mut rows = statement.query(params![kind, value])?;
    rows.next()?.map(from_row).transpose()
}

/// Every record ever made for `subject`, revoked ones included, oldest first.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn history(
    connection: &Connection,
    subject: &WorkspaceTrustSubject,
) -> StoreResult<Vec<WorkspaceTrust>> {
    let (kind, value) = subject_to_sql(subject);
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM workspace_trust
         WHERE subject_kind = ?1 AND subject_value = ?2 ORDER BY granted_at, id"
    ))?;
    let mut rows = statement.query(params![kind, value])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn subject_to_sql(subject: &WorkspaceTrustSubject) -> (&'static str, &str) {
    match subject {
        WorkspaceTrustSubject::RepositoryPath { path } => ("REPOSITORY_PATH", path),
        WorkspaceTrustSubject::RepositoryIdentity { identity } => ("REPOSITORY_IDENTITY", identity),
        WorkspaceTrustSubject::RepositoryRevision { revision } => ("REPOSITORY_REVISION", revision),
    }
}

/// Rebuild a subject through its validating constructors.
///
/// A stored subject the constructors would refuse is a corrupt row, never
/// trust in something nobody could have named.
fn subject_from_sql(kind: &str, value: String) -> StoreResult<WorkspaceTrustSubject> {
    let built = match kind {
        "REPOSITORY_PATH" => WorkspaceTrustSubject::repository_path(value),
        "REPOSITORY_IDENTITY" => WorkspaceTrustSubject::repository_identity(value),
        "REPOSITORY_REVISION" => WorkspaceTrustSubject::repository_revision(value),
        other => {
            return Err(StoreError::corrupt(
                TABLE,
                "subject_kind",
                format!("unknown trust subject {other:?}"),
            ));
        }
    };
    built.map_err(|e| StoreError::corrupt(TABLE, "subject_value", e))
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<WorkspaceTrust> {
    Ok(WorkspaceTrust {
        id: id_from_sql::<WorkspaceTrustId>(TABLE, "id", &column::<String>(row, 0)?)?,
        subject: subject_from_sql(&column::<String>(row, 1)?, column(row, 2)?)?,
        granted_by: id_from_sql::<PrincipalId>(TABLE, "granted_by", &column::<String>(row, 3)?)?,
        granted_at: timestamp_from_sql(TABLE, "granted_at", &column::<String>(row, 4)?)?,
        revoked_at: opt_timestamp_from_sql(TABLE, "revoked_at", opt_text(row, 5)?)?,
    })
}
