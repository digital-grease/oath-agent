//! Project instruction files.
//!
//! Owns `instruction_files`: a trusted folder's instruction files as the host
//! last read them, and whether that content is accepted. One per folder and
//! path, the folder by its root workspace, never a view, since a child reads
//! instruction files from the person's folder and not its own. A session's
//! deletion touches none, the rows being the folder's.

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use oath_core::artifact::ContentDigest;
use oath_core::event::GlobalSeq;
use oath_core::ids::{PrincipalId, WorkspaceId};
use oath_core::workspace::{InstructionFile, InstructionWriter};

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
/// accepted, and with `workspace.instruction.changed` when a read found it
/// changed while an agent of this host could have written it.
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

/// Every instruction file of a folder whose content is not accepted, by
/// path: what the snapshot lists for a person to accept.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn unaccepted(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> StoreResult<Vec<InstructionFile>> {
    Ok(for_workspace(connection, workspace_id)?
        .into_iter()
        .filter(|file| !file.accepted)
        .collect())
}

/// Where the latest acceptance of a folder's file at `path` was committed,
/// a person's or the host's: the position from which an agent's write
/// makes a changed file not accepted. `None` when none was ever recorded. Each
/// acceptance is decided and committed in one transaction
/// ([`crate::EventWriter::commit_deciding`]), with the read it accepts, so its
/// position is the read's: nothing is committed between them.
///
/// # Errors
///
/// Returns the store's error if the ledger cannot be read.
pub fn last_accepted(
    connection: &Connection,
    workspace_id: WorkspaceId,
    path: &str,
) -> StoreResult<Option<GlobalSeq>> {
    let seq: Option<i64> = connection.query_row(
        "SELECT MAX(global_seq) FROM events
         WHERE type = 'workspace.instruction.accepted'
           AND stream_kind = 'WORKSPACE' AND stream_id = ?1
           AND json_extract(payload, '$.path') = ?2",
        params![workspace_id.to_string(), path],
        |row| row.get(0),
    )?;
    Ok(seq
        .and_then(|seq| u64::try_from(seq).ok())
        .map(GlobalSeq::new))
}

/// Each folder whose agents could reach the file at `path` of the folder
/// whose root workspace is `workspace_id`, with the file's path in it: the
/// folder itself, every folder that holds it, and every folder within it
/// that holds the file. Folders are compared by the canonical paths their roots
/// were recorded with, so `/repo` and `/repo/sub` are two folders over the same
/// files, and a session in either can write the other's instruction files. A
/// link inside a folder leads nowhere outside it: a file tool resolves none
/// that leaves its root, and a sandbox mounts its folder alone.
fn reaching(
    connection: &Connection,
    workspace_id: WorkspaceId,
    path: &str,
) -> StoreResult<Vec<(String, String)>> {
    let folder = workspace_id.to_string();
    let mut out = vec![(folder.clone(), path.to_owned())];
    let host: Option<String> = connection
        .query_row(
            "SELECT host_path FROM workspaces WHERE id = ?1 AND parent_workspace_id IS NULL",
            [&folder],
            |row| row.get(0),
        )
        .optional()?
        .flatten();
    let Some(host) = host else {
        return Ok(out);
    };
    let file = std::path::Path::new(&host).join(path);
    let mut statement = connection.prepare(
        "SELECT id, host_path FROM workspaces
         WHERE parent_workspace_id IS NULL AND host_path IS NOT NULL AND id != ?1",
    )?;
    let mut rows = statement.query([&folder])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let root: String = row.get(1)?;
        if let Ok(within) = file.strip_prefix(&root)
            && !within.as_os_str().is_empty()
        {
            out.push((id, within.to_string_lossy().into_owned()));
        }
    }
    Ok(out)
}

/// What of this host could have written `path` in the folder whose root
/// workspace is `workspace_id`, after the ledger position `after`, or ever
/// when `None`, the first found, or `None` when nothing could have.
///
/// "Could have written" is judged in the folder and in every folder that
/// overlaps it and holds the file (`reaching`), each with the file's
/// path in it, and is anything that was writing at `after` or began
/// after it: a change set holding the path whose publish into a folder
/// began after it, or is publishing still; a process of a folder,
/// mounting it writable, not ended by then; a session of this host
/// deleted after it, whose records are gone with it; or a root agent's
/// `patch` in a folder that started and had not ended by then, whatever
/// path it names. A patch reaches the file it names through any link in
/// its folder, and the link may be gone by the time the file is read, so
/// what a patch names never says what it wrote; like a writable process,
/// any patch counts, failing closed (**judgment**). A child's own writes
/// are to its view, and reach the folder only in a published change set.
///
/// # Errors
///
/// Returns the store's error if the records cannot be read, and
/// [`StoreError::CorruptRow`] for a sandbox's spec that cannot be decoded.
pub fn writers_since(
    connection: &Connection,
    workspace_id: WorkspaceId,
    path: &str,
    after: Option<GlobalSeq>,
) -> StoreResult<Option<InstructionWriter>> {
    let after = after.map_or(0, |seq| i64::try_from(seq.get()).unwrap_or(i64::MAX));
    let any = |sql: &str, values: &[&dyn rusqlite::ToSql]| -> StoreResult<bool> {
        Ok(connection
            .query_row(sql, values, |_| Ok(()))
            .optional()?
            .is_some())
    };
    let folders = reaching(connection, workspace_id, path)?;
    // A change set holding the path, published into a folder: its
    // publish's start is enough, a publish interrupted after writing some
    // files being recovered, not undone; one publishing still was writing
    // at `after` whenever it began. Publishing follows no link
    // (handles), so the path it holds is the file it writes.
    for (folder, path) in &folders {
        if any(
            "SELECT 1 FROM events e
             JOIN workspace_changesets c ON c.id = json_extract(e.payload, '$.changeset_id')
             JOIN workspace_file_changes f ON f.changeset_id = c.id
             WHERE e.type IN ('changeset.publish.started', 'changeset.published')
               AND e.global_seq > ?1 AND c.target_workspace_id = ?2 AND f.path = ?3
             LIMIT 1",
            &[&after, folder, path],
        )? || any(
            "SELECT 1 FROM workspace_changesets c
             JOIN workspace_file_changes f ON f.changeset_id = c.id
             WHERE c.status = 'PUBLISHING' AND c.target_workspace_id = ?1 AND f.path = ?2
             LIMIT 1",
            &[folder, path],
        )? {
            return Ok(Some(InstructionWriter::ChangeSet));
        }
    }
    // A process of a folder, mounting it writable, not ended by `after`:
    // one still running, or one whose end is recorded after it. Every end
    // is recorded, a process lost with its host's included, so these are
    // all that ran after it; the ends after `after` are found through the
    // ledger's type index, never by a lookup per process.
    let mut statement = connection.prepare(
        "SELECT s.spec FROM processes p JOIN sandboxes s ON s.id = p.sandbox_id
         WHERE s.workspace_id = ?1
           AND (p.ended_at IS NULL OR p.id IN (
               SELECT json_extract(e.payload, '$.process_id') FROM events e
               WHERE e.type = 'process.ended' AND e.global_seq > ?2))",
    )?;
    for (folder, _) in &folders {
        let mut rows = statement.query(params![folder, after])?;
        while let Some(row) = rows.next()? {
            let spec: oath_core::sandbox::SandboxSpec =
                serde_json::from_str(&row.get::<_, String>(0)?)
                    .map_err(|e| StoreError::corrupt("sandboxes", "spec", e))?;
            if spec.mounts.iter().any(|mount| {
                mount.source == oath_core::sandbox::MountSource::Workspace
                    && mount.access == oath_core::sandbox::MountAccess::ReadWrite
            }) {
                return Ok(Some(InstructionWriter::Process));
            }
        }
    }
    // A session deleted since: what its agents did went with it.
    if any(
        "SELECT 1 FROM events WHERE type = 'session.deleted' AND global_seq > ?1 LIMIT 1",
        &[&after],
    )? {
        return Ok(Some(InstructionWriter::DeletedSession));
    }
    // A root agent's `patch` in a folder that started, and had not ended
    // by `after`: one running still, or one whose end is recorded after it,
    // however long before `after` it was asked for, so a call held for an
    // approval across an acceptance and run after it counts. A call
    // refused before it started wrote nothing. Every call, the model's or
    // code's, is an operation whose kind is its tool's name.
    for (folder, _) in &folders {
        if any(
            "SELECT 1 FROM operations o
             JOIN events e ON e.agent_id = o.agent_id AND e.type = 'tool.call.requested'
                 AND json_extract(e.payload, '$.operation_id') = o.id
             JOIN sessions s ON s.id = e.session_id AND s.root_agent_id = e.agent_id
             WHERE o.kind = 'patch' AND o.started_at IS NOT NULL AND e.workspace_id = ?2
               AND (o.status IN ('REQUESTED', 'AUTHORIZED', 'STARTED')
                    OR o.id IN (
                        SELECT json_extract(t.payload, '$.operation_id') FROM events t
                        WHERE t.type IN ('operation.completed', 'operation.failed',
                                         'operation.cancelled', 'operation.unknown')
                          AND t.global_seq > ?1))
             LIMIT 1",
            &[&after, folder],
        )? {
            return Ok(Some(InstructionWriter::FileTool));
        }
    }
    Ok(None)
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
