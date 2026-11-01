//! Project instruction files.
//!
//! Owns `instruction_files`: a trusted folder's instruction files as the host
//! last read them, and whether that content is accepted. One per folder and
//! path, the folder by its root workspace, never a view, since a child reads
//! instruction files from the person's folder and not its own. A session's
//! deletion touches none, the rows being the folder's.

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use oath_core::artifact::ContentDigest;
use oath_core::ids::{PrincipalId, WorkspaceId};
use oath_core::workspace::InstructionFile;

use super::{
    classify_insert_error, column, id_from_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql,
    timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "instruction_files";
const ENTITY: &str = "instruction file";

const COLUMNS: &str = "workspace_id, path, digest, accepted, accepted_by, accepted_at, read_at";

/// Record a folder's instruction file as last read, or what changed in it.
/// Commits with `workspace.instruction.accepted` when the content is
/// accepted.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a record of the wrong shape or a
/// workspace that is not a root, and [`StoreError::MissingReference`] for a
/// workspace or principal that is not recorded.
pub(crate) fn record(tx: &Transaction<'_>, file: &InstructionFile) -> StoreResult<()> {
    file.validate()?;
    let root: Option<bool> = tx
        .query_row(
            "SELECT parent_workspace_id IS NULL FROM workspaces WHERE id = ?1",
            [file.workspace_id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    match root {
        None => {
            return Err(StoreError::MissingReference {
                entity: ENTITY,
                id: file.workspace_id.to_string(),
            });
        }
        Some(false) => {
            return Err(StoreError::Domain(
                oath_core::error::DomainError::Malformed {
                    field: "InstructionFile.workspace_id",
                    reason: "an instruction file is a folder's, and a folder is a root workspace",
                },
            ));
        }
        Some(true) => {}
    }
    tx.execute(
        &format!(
            "INSERT INTO instruction_files ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(workspace_id, path) DO UPDATE SET
                digest = excluded.digest, accepted = excluded.accepted,
                accepted_by = excluded.accepted_by, accepted_at = excluded.accepted_at,
                read_at = excluded.read_at"
        ),
        params![
            file.workspace_id.to_string(),
            file.path,
            file.digest.to_string(),
            file.accepted,
            file.accepted_by.map(|id| id.to_string()),
            file.accepted_at.map(|at| at.to_rfc3339()),
            file.read_at.to_rfc3339(),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error(ENTITY, format!("{} {}", file.workspace_id, file.path), e))
}

/// A folder's instruction file at `path`, if the host ever read it.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(
    connection: &Connection,
    workspace_id: WorkspaceId,
    path: &str,
) -> StoreResult<Option<InstructionFile>> {
    connection
        .query_row(
            &format!(
                "SELECT {COLUMNS} FROM instruction_files WHERE workspace_id = ?1 AND path = ?2"
            ),
            params![workspace_id.to_string(), path],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// Every instruction file of a folder, by path.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn for_workspace(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> StoreResult<Vec<InstructionFile>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM instruction_files WHERE workspace_id = ?1 ORDER BY path"
    ))?;
    let mut rows = statement.query([workspace_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<InstructionFile> {
    let file = InstructionFile {
        workspace_id: id_from_sql::<WorkspaceId>(
            TABLE,
            "workspace_id",
            &column::<String>(row, 0)?,
        )?,
        path: column(row, 1)?,
        digest: column::<String>(row, 2)?
            .parse::<ContentDigest>()
            .map_err(|e| StoreError::corrupt(TABLE, "digest", e))?,
        accepted: column(row, 3)?,
        accepted_by: opt_id_from_sql::<PrincipalId>(TABLE, "accepted_by", opt_text(row, 4)?)?,
        accepted_at: opt_timestamp_from_sql(TABLE, "accepted_at", opt_text(row, 5)?)?,
        read_at: timestamp_from_sql(TABLE, "read_at", &column::<String>(row, 6)?)?,
    };
    file.validate()
        .map_err(|e| StoreError::corrupt(TABLE, "row", e))?;
    Ok(file)
}
