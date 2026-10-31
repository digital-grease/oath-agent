//! Packages a person added for a folder's kernels.
//!
//! Owns `kernel_environments`. Each row is one person's act on one folder, a
//! root workspace; the folder's current environment is the row not replaced. A
//! new row names the row it replaces, and the store refuses it unless that row
//! is still the folder's current one, so two acts at once cannot both take its
//! place and neither's packages are lost in silence.

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use oath_core::artifact::ContentDigest;
use oath_core::ids::{ArtifactId, KernelEnvironmentId, PrincipalId, WorkspaceId};
use oath_core::kernel_environment::KernelEnvironment;

use super::{
    classify_insert_error, column, id_from_sql, json_from_sql, json_to_sql, opt_id_from_sql,
    opt_text, opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "kernel_environments";
const ENTITY: &str = "kernel environment";

const COLUMNS: &str = "id, workspace_id, requirements, lock_artifact_id, digest, runtime_version, \
                       replaces, recorded_by, recorded_at, replaced_at";

/// Record `environment` as its folder's, marking the one it replaces
/// replaced at its time.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a record of the wrong shape or a
/// workspace that is not a root; [`StoreError::InvalidTransition`] when the
/// folder's current record is not the one `environment` says it replaces,
/// another act having recorded one meanwhile, or the folder having one
/// when it says it replaces none; and [`StoreError::MissingReference`] for a
/// workspace, artifact or principal that is not recorded.
pub(crate) fn insert(tx: &Transaction<'_>, environment: &KernelEnvironment) -> StoreResult<()> {
    environment.validate()?;
    let root: Option<bool> = tx
        .query_row(
            "SELECT parent_workspace_id IS NULL FROM workspaces WHERE id = ?1",
            [environment.workspace_id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    match root {
        None => {
            return Err(StoreError::MissingReference {
                entity: ENTITY,
                id: environment.id.to_string(),
            });
        }
        Some(false) => {
            return Err(StoreError::Domain(
                oath_core::error::DomainError::Malformed {
                    field: "KernelEnvironment.workspace_id",
                    reason: "a kernel environment is a folder's, and a folder is a root workspace",
                },
            ));
        }
        Some(true) => {}
    }
    let current = current_id(tx, environment.workspace_id)?;
    if current != environment.replaces {
        return Err(StoreError::InvalidTransition {
            entity: ENTITY,
            id: environment.id.to_string(),
            actual: match current {
                Some(id) => format!("not current: the folder's is {id}"),
                None => "not current: the folder has none".to_owned(),
            },
            target: "CURRENT",
        });
    }
    if let Some(replaced) = current {
        tx.execute(
            "UPDATE kernel_environments SET replaced_at = ?1 WHERE id = ?2 AND replaced_at IS NULL",
            params![environment.recorded_at.to_rfc3339(), replaced.to_string()],
        )?;
    }
    tx.execute(
        &format!("INSERT INTO kernel_environments ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)"),
        params![
            environment.id.to_string(),
            environment.workspace_id.to_string(),
            json_to_sql(TABLE, "requirements", &environment.requirements)?,
            environment.lock_artifact_id.map(|id| id.to_string()),
            environment.digest.as_ref().map(ToString::to_string),
            environment.runtime_version,
            environment.replaces.map(|id| id.to_string()),
            environment.recorded_by.to_string(),
            environment.recorded_at.to_rfc3339(),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error(ENTITY, environment.id.to_string(), e))
}

fn current_id(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> StoreResult<Option<KernelEnvironmentId>> {
    let raw: Option<String> = connection
        .query_row(
            "SELECT id FROM kernel_environments WHERE workspace_id = ?1 AND replaced_at IS NULL",
            [workspace_id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    raw.map(|raw| id_from_sql(TABLE, "id", &raw)).transpose()
}

/// The folder's current environment, if a person ever recorded one: what
/// every kernel working in the folder sees. One with no requirements says
/// they see none.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn current(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> StoreResult<Option<KernelEnvironment>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM kernel_environments WHERE workspace_id = ?1 AND replaced_at IS NULL"
    ))?;
    let mut rows = statement.query([workspace_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// One record.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(
    connection: &Connection,
    id: KernelEnvironmentId,
) -> StoreResult<Option<KernelEnvironment>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM kernel_environments WHERE id = ?1"
    ))?;
    let mut rows = statement.query([id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// Every folder's current environment that holds requirements, oldest
/// first: what `oath doctor` looks for on disk.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_current(connection: &Connection) -> StoreResult<Vec<KernelEnvironment>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM kernel_environments
         WHERE replaced_at IS NULL AND digest IS NOT NULL ORDER BY recorded_at, id"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// Every record a folder ever had, oldest first.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn history(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> StoreResult<Vec<KernelEnvironment>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM kernel_environments WHERE workspace_id = ?1
         ORDER BY recorded_at, id"
    ))?;
    let mut rows = statement.query([workspace_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<KernelEnvironment> {
    let digest: Option<ContentDigest> = opt_text(row, 4)?
        .map(|raw| {
            raw.parse()
                .map_err(|e| StoreError::corrupt(TABLE, "digest", format!("{raw:?}: {e}")))
        })
        .transpose()?;
    let record = KernelEnvironment {
        id: id_from_sql(TABLE, "id", &column::<String>(row, 0)?)?,
        workspace_id: id_from_sql::<WorkspaceId>(
            TABLE,
            "workspace_id",
            &column::<String>(row, 1)?,
        )?,
        requirements: json_from_sql(TABLE, "requirements", &column::<String>(row, 2)?)?,
        lock_artifact_id: opt_id_from_sql::<ArtifactId>(
            TABLE,
            "lock_artifact_id",
            opt_text(row, 3)?,
        )?,
        digest,
        runtime_version: column(row, 5)?,
        replaces: opt_id_from_sql(TABLE, "replaces", opt_text(row, 6)?)?,
        recorded_by: id_from_sql::<PrincipalId>(TABLE, "recorded_by", &column::<String>(row, 7)?)?,
        recorded_at: timestamp_from_sql(TABLE, "recorded_at", &column::<String>(row, 8)?)?,
        replaced_at: opt_timestamp_from_sql(TABLE, "replaced_at", opt_text(row, 9)?)?,
    };
    // A stored list the record's rules refuse is a corrupt row, never
    // packages nobody could have added.
    record
        .validate()
        .map_err(|e| StoreError::corrupt(TABLE, "requirements", e))?;
    Ok(record)
}
