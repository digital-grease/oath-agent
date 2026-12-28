//! The workspace store.
//!
//! Owns `workspaces`: roots and views alike. A row is inserted by
//! `workspace.created` and a view is ended by `workspace.ended`, in the same
//! commits as those events.
//!
//! A root is one row per canonical host directory, and the table's unique
//! index on `host_path` is what makes it so: two sessions opening one
//! directory at once cannot both insert a root, and the loser finds the
//! winner's.

use rusqlite::{Connection, Transaction, params};

use oath_core::Timestamp;
use oath_core::ids::{AgentId, ArtifactId, SessionId, WorkspaceId};
use oath_core::workspace::{Workspace, WorkspaceStatus};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, opt_id_from_sql,
    opt_text, opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "workspaces";
const ENTITY: &str = "workspace";

const COLUMNS: &str = "id, backend, host_path, base_ref, base_manifest_artifact_id, \
                       parent_workspace_id, mode, owner_agent_id, status, created_at, ended_at";

/// Record a workspace.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a record that contradicts its kind,
/// [`StoreError::AlreadyExists`] if it, or a root for the same directory, is
/// already stored, and [`StoreError::MissingReference`] if its parent or base
/// manifest is not.
pub(crate) fn insert(tx: &Transaction<'_>, workspace: &Workspace) -> StoreResult<()> {
    workspace.validate()?;
    let result = tx.execute(
        &format!(
            "INSERT INTO workspaces ({COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
        ),
        params![
            workspace.id.to_string(),
            enum_to_sql(&workspace.backend)?,
            workspace.host_path,
            workspace.base_ref,
            workspace.base_manifest_artifact_id.map(|id| id.to_string()),
            workspace.parent_workspace_id.map(|id| id.to_string()),
            enum_to_sql(&workspace.mode)?,
            workspace.owner_agent_id.map(|id| id.to_string()),
            enum_to_sql(&workspace.status)?,
            workspace.created_at.to_rfc3339(),
            workspace.ended_at.map(|at| at.to_rfc3339()),
        ],
    );
    result
        .map(|_| ())
        .map_err(|e| classify_insert_error(ENTITY, workspace.id.to_string(), e))
}

/// End a view, moving it to `status` and stamping `ended_at`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown workspace, and
/// [`StoreError::InvalidTransition`] for a root, a view already ended, or a
/// status that ends nothing.
pub(crate) fn end(
    tx: &Transaction<'_>,
    workspace_id: WorkspaceId,
    status: WorkspaceStatus,
    now: Timestamp,
) -> StoreResult<()> {
    let id = workspace_id.to_string();
    let current = get(tx, workspace_id)?.ok_or_else(|| StoreError::NotFound {
        entity: ENTITY,
        id: id.clone(),
    })?;
    // `PUBLISHED` is terminal and not an ending this build enters: a change
    // set carries publishing state, not its view.
    if !status.is_terminal()
        || status == WorkspaceStatus::Published
        || current.is_root()
        || current.status.is_terminal()
    {
        return Err(StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual: enum_to_sql(&current.status)?,
            target: "a terminal status",
        });
    }
    tx.execute(
        "UPDATE workspaces SET status = ?1, ended_at = ?2 WHERE id = ?3",
        params![enum_to_sql(&status)?, now.to_rfc3339(), id],
    )?;
    Ok(())
}

/// Read one workspace.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(connection: &Connection, workspace_id: WorkspaceId) -> StoreResult<Option<Workspace>> {
    let mut statement =
        connection.prepare(&format!("SELECT {COLUMNS} FROM workspaces WHERE id = ?1"))?;
    let mut rows = statement.query([workspace_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// The root `session_id` works in: its root agent's.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn of_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Option<Workspace>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM workspaces WHERE id = (
             SELECT a.workspace_id FROM sessions s JOIN agents a ON a.id = s.root_agent_id
             WHERE s.id = ?1)"
    ))?;
    let mut rows = statement.query([session_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// The root recorded for a canonical host directory, if there is one.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn find_root(connection: &Connection, host_path: &str) -> StoreResult<Option<Workspace>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM workspaces WHERE host_path = ?1 AND parent_workspace_id IS NULL"
    ))?;
    let mut rows = statement.query([host_path])?;
    rows.next()?.map(from_row).transpose()
}

/// Every folder's root directory on the host, as recorded: what `oath doctor
/// --redact` replaces by a digest of it wherever a finding names it.
///
/// # Errors
///
/// Returns the store's error.
pub fn root_paths(connection: &Connection) -> StoreResult<Vec<String>> {
    // A root is exactly a workspace with a path (the table's own check).
    let mut statement = connection.prepare(
        "SELECT DISTINCT host_path FROM workspaces WHERE host_path IS NOT NULL ORDER BY host_path",
    )?;
    let rows = statement.query_map([], |row| row.get::<_, Option<String>>(0))?;
    Ok(rows
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .collect())
}

/// Every view not yet ended, oldest first: what recovery validates at start.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_live_views(connection: &Connection) -> StoreResult<Vec<Workspace>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM workspaces
         WHERE parent_workspace_id IS NOT NULL AND ended_at IS NULL
         ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// Every view not yet ended that no agent works in and no agent program's task
/// was given, oldest first: one its host made for a task whose admission it did
/// not live to commit.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_unadmitted_views(connection: &Connection) -> StoreResult<Vec<Workspace>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM workspaces
         WHERE parent_workspace_id IS NOT NULL AND ended_at IS NULL
           AND id NOT IN (SELECT workspace_id FROM agents WHERE workspace_id IS NOT NULL)
           AND id NOT IN (SELECT workspace_id FROM program_tasks WHERE workspace_id IS NOT NULL)
         ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// Every view ended with `status`, oldest first.
///
/// Recovery reads the `CORRUPT` ones: their directories are kept for a person
/// to inspect, so they are not swept as unowned.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_views_ended_as(
    connection: &Connection,
    status: WorkspaceStatus,
) -> StoreResult<Vec<Workspace>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM workspaces
         WHERE parent_workspace_id IS NOT NULL AND status = ?1
         ORDER BY created_at, id"
    ))?;
    let mut rows = statement.query([enum_to_sql(&status)?])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<Workspace> {
    let workspace = Workspace {
        id: id_from_sql::<WorkspaceId>(TABLE, "id", &column::<String>(row, 0)?)?,
        backend: enum_from_sql(TABLE, "backend", &column::<String>(row, 1)?)?,
        host_path: opt_text(row, 2)?,
        base_ref: opt_text(row, 3)?,
        base_manifest_artifact_id: opt_id_from_sql::<ArtifactId>(
            TABLE,
            "base_manifest_artifact_id",
            opt_text(row, 4)?,
        )?,
        parent_workspace_id: opt_id_from_sql::<WorkspaceId>(
            TABLE,
            "parent_workspace_id",
            opt_text(row, 5)?,
        )?,
        mode: enum_from_sql(TABLE, "mode", &column::<String>(row, 6)?)?,
        owner_agent_id: opt_id_from_sql::<AgentId>(TABLE, "owner_agent_id", opt_text(row, 7)?)?,
        status: enum_from_sql(TABLE, "status", &column::<String>(row, 8)?)?,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 9)?)?,
        ended_at: opt_timestamp_from_sql(TABLE, "ended_at", opt_text(row, 10)?)?,
    };
    // A row the domain would refuse is corrupt, not a workspace.
    workspace
        .validate()
        .map_err(|e| StoreError::corrupt(TABLE, "id", e))?;
    Ok(workspace)
}
