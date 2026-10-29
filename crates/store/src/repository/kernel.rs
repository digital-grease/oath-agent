//! The Python kernel store.
//!
//! Owns `python_kernels`, `kernel_snapshots` and `kernel_snapshot_variables`. A
//! kernel is inserted by `kernel.started` and ended by `kernel.ended`; a
//! snapshot is inserted by `kernel.snapshot.created`; a restore stamps its
//! kernel by `kernel.restored`; `kernel_namespace_discards`, a discard inserted
//! by `kernel.namespace.discarded`. Each in the same commit as its event.
//!
//! At most one kernel of a session runs, and the table's partial unique index
//! is what makes it so: two hosts starting a kernel for one session at once
//! cannot both record one.

use rusqlite::{Connection, Transaction, params};

use oath_core::Timestamp;
use oath_core::ids::{
    AgentId, ArtifactId, KernelId, KernelSnapshotId, PrincipalId, ProcessId, SessionId, WorkspaceId,
};
use oath_core::kernel::{
    KernelEndReason, KernelNamespaceDiscard, KernelSnapshot, KernelStatus, PythonKernel,
    SkipReason, SkippedVariable,
};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, opt_id_from_sql,
    opt_text, opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "python_kernels";
const ENTITY: &str = "python kernel";
const SNAPSHOT_TABLE: &str = "kernel_snapshots";
const SNAPSHOT_ENTITY: &str = "kernel snapshot";

const COLUMNS: &str = "id, session_id, agent_id, workspace_id, process_id, runtime_id, \
                       runtime_version, package_fingerprint, protocol_version, \
                       restored_from_snapshot_id, status, started_at, ended_at, end_reason";

/// Record a kernel that announced itself.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a record that contradicts itself,
/// [`StoreError::AlreadyExists`] if it is stored or its session already has a
/// running kernel, and [`StoreError::MissingReference`] if its session or
/// process is not stored.
pub(crate) fn insert(tx: &Transaction<'_>, kernel: &PythonKernel) -> StoreResult<()> {
    kernel.validate()?;
    tx.execute(
        &format!(
            "INSERT INTO python_kernels ({COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)"
        ),
        params![
            kernel.id.to_string(),
            kernel.session_id.to_string(),
            kernel.agent_id.to_string(),
            kernel.workspace_id.to_string(),
            kernel.process_id.to_string(),
            kernel.runtime_id,
            kernel.runtime_version,
            kernel.package_fingerprint,
            kernel.protocol_version,
            kernel.restored_from_snapshot_id.map(|id| id.to_string()),
            enum_to_sql(&kernel.status)?,
            kernel.started_at.to_rfc3339(),
            kernel.ended_at.map(|at| at.to_rfc3339()),
            kernel.end_reason.as_ref().map(enum_to_sql).transpose()?,
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error(ENTITY, kernel.id.to_string(), e))
}

/// End a running kernel, with why.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown kernel and
/// [`StoreError::InvalidTransition`] for one already ended: a kernel ends once.
pub(crate) fn end(
    tx: &Transaction<'_>,
    kernel_id: KernelId,
    reason: KernelEndReason,
    now: Timestamp,
) -> StoreResult<()> {
    let id = kernel_id.to_string();
    let changed = tx.execute(
        "UPDATE python_kernels SET status = 'ENDED', ended_at = ?1, end_reason = ?2
         WHERE id = ?3 AND status = 'RUNNING'",
        params![now.to_rfc3339(), enum_to_sql(&reason)?, &id],
    )?;
    if changed == 1 {
        return Ok(());
    }
    match get(tx, kernel_id)? {
        None => Err(StoreError::NotFound { entity: ENTITY, id }),
        Some(_) => Err(StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual: "ENDED".to_owned(),
            target: "ENDED, which a kernel reaches once",
        }),
    }
}

/// Record that a running kernel was restored from `snapshot_id`, a save of
/// its own session.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown kernel or snapshot,
/// [`StoreError::InvalidTransition`] for a kernel not running or already
/// restored, and [`StoreError::Domain`] for a snapshot of another session.
pub(crate) fn restore(
    tx: &Transaction<'_>,
    kernel_id: KernelId,
    snapshot_id: KernelSnapshotId,
) -> StoreResult<()> {
    let id = kernel_id.to_string();
    let kernel = get(tx, kernel_id)?.ok_or_else(|| StoreError::NotFound {
        entity: ENTITY,
        id: id.clone(),
    })?;
    let snapshot = get_snapshot(tx, snapshot_id)?.ok_or_else(|| StoreError::NotFound {
        entity: SNAPSHOT_ENTITY,
        id: snapshot_id.to_string(),
    })?;
    // Its own session's save, or, for a fork that has made none, the save
    // its parent's checkpoint at the cut names: never another session's
    // otherwise.
    if snapshot.session_id != kernel.session_id
        && starting_snapshot_for_session(tx, kernel.session_id)?
            .is_none_or(|inherited| inherited.id != snapshot.id)
    {
        return Err(StoreError::Domain(oath_core::DomainError::Malformed {
            field: "PythonKernel.restored_from_snapshot_id",
            reason: "a kernel is restored only from a save of its own session, or from the save \
                     its fork started from",
        }));
    }
    let changed = tx.execute(
        "UPDATE python_kernels SET restored_from_snapshot_id = ?1
         WHERE id = ?2 AND status = 'RUNNING' AND restored_from_snapshot_id IS NULL",
        params![snapshot_id.to_string(), &id],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(StoreError::InvalidTransition {
        entity: ENTITY,
        id,
        actual: enum_to_sql(&kernel.status)?,
        target: "restored, which only a running kernel not yet restored may be",
    })
}

/// Read one kernel.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(connection: &Connection, kernel_id: KernelId) -> StoreResult<Option<PythonKernel>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM python_kernels WHERE id = ?1"
    ))?;
    let mut rows = statement.query([kernel_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// The session's running kernel, if it has one.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn running_for_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Option<PythonKernel>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM python_kernels WHERE session_id = ?1 AND status = 'RUNNING'"
    ))?;
    let mut rows = statement.query([session_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// Every kernel recorded running, oldest first: what a host that starts
/// finds its predecessor left (`HOST_LOST`).
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_running(connection: &Connection) -> StoreResult<Vec<PythonKernel>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM python_kernels WHERE status = 'RUNNING' ORDER BY started_at, id"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<PythonKernel> {
    let status_raw: String = column(row, 10)?;
    Ok(PythonKernel {
        id: id_from_sql::<KernelId>(TABLE, "id", &column::<String>(row, 0)?)?,
        session_id: id_from_sql::<SessionId>(TABLE, "session_id", &column::<String>(row, 1)?)?,
        agent_id: id_from_sql::<AgentId>(TABLE, "agent_id", &column::<String>(row, 2)?)?,
        workspace_id: id_from_sql::<WorkspaceId>(
            TABLE,
            "workspace_id",
            &column::<String>(row, 3)?,
        )?,
        process_id: id_from_sql::<ProcessId>(TABLE, "process_id", &column::<String>(row, 4)?)?,
        runtime_id: column(row, 5)?,
        runtime_version: column(row, 6)?,
        package_fingerprint: column(row, 7)?,
        protocol_version: column(row, 8)?,
        restored_from_snapshot_id: opt_id_from_sql::<KernelSnapshotId>(
            TABLE,
            "restored_from_snapshot_id",
            opt_text(row, 9)?,
        )?,
        status: enum_from_sql::<KernelStatus>(TABLE, "status", &status_raw)?,
        started_at: timestamp_from_sql(TABLE, "started_at", &column::<String>(row, 11)?)?,
        ended_at: opt_timestamp_from_sql(TABLE, "ended_at", opt_text(row, 12)?)?,
        end_reason: opt_text(row, 13)?
            .map(|raw| enum_from_sql::<KernelEndReason>(TABLE, "end_reason", &raw))
            .transpose()?,
    })
}

// --------------------------------------------------------------------------------
// Snapshots
// --------------------------------------------------------------------------------

const SNAPSHOT_COLUMNS: &str =
    "id, kernel_id, session_id, artifact_id, runtime_version, package_fingerprint, created_at";

/// Record a saved namespace and the names it saved and skipped.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a snapshot that contradicts itself,
/// [`StoreError::AlreadyExists`] if it is stored, and
/// [`StoreError::MissingReference`] if its kernel, session or artifact is not.
pub(crate) fn insert_snapshot(tx: &Transaction<'_>, snapshot: &KernelSnapshot) -> StoreResult<()> {
    snapshot.validate()?;
    tx.execute(
        &format!(
            "INSERT INTO kernel_snapshots ({SNAPSHOT_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
        ),
        params![
            snapshot.id.to_string(),
            snapshot.kernel_id.to_string(),
            snapshot.session_id.to_string(),
            snapshot.artifact_id.to_string(),
            snapshot.runtime_version,
            snapshot.package_fingerprint,
            snapshot.created_at.to_rfc3339(),
        ],
    )
    .map_err(|e| classify_insert_error(SNAPSHOT_ENTITY, snapshot.id.to_string(), e))?;
    let id = snapshot.id.to_string();
    let mut ordinal: i64 = 0;
    for name in &snapshot.variables {
        tx.execute(
            "INSERT INTO kernel_snapshot_variables
                 (snapshot_id, ordinal, name, saved, type_name, reason)
             VALUES (?1, ?2, ?3, 1, NULL, NULL)",
            params![&id, ordinal, name],
        )
        .map_err(|e| classify_insert_error(SNAPSHOT_ENTITY, id.clone(), e))?;
        ordinal += 1;
    }
    for skipped in &snapshot.skipped {
        tx.execute(
            "INSERT INTO kernel_snapshot_variables
                 (snapshot_id, ordinal, name, saved, type_name, reason)
             VALUES (?1, ?2, ?3, 0, ?4, ?5)",
            params![
                &id,
                ordinal,
                skipped.name,
                skipped.type_name,
                enum_to_sql(&skipped.reason)?
            ],
        )
        .map_err(|e| classify_insert_error(SNAPSHOT_ENTITY, id.clone(), e))?;
        ordinal += 1;
    }
    Ok(())
}

/// Read one snapshot, with every name it saved and skipped.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_snapshot(
    connection: &Connection,
    snapshot_id: KernelSnapshotId,
) -> StoreResult<Option<KernelSnapshot>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {SNAPSHOT_COLUMNS} FROM kernel_snapshots WHERE id = ?1"
    ))?;
    let mut rows = statement.query([snapshot_id.to_string()])?;
    match rows.next()? {
        Some(row) => Ok(Some(snapshot_from_row(connection, row)?)),
        None => Ok(None),
    }
}

/// The session's latest save, which a kernel that starts is restored from.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn latest_snapshot_for_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Option<KernelSnapshot>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {SNAPSHOT_COLUMNS} FROM kernel_snapshots WHERE session_id = ?1
         ORDER BY created_at DESC, rowid DESC LIMIT 1"
    ))?;
    let mut rows = statement.query([session_id.to_string()])?;
    match rows.next()? {
        Some(row) => Ok(Some(snapshot_from_row(connection, row)?)),
        None => Ok(None),
    }
}

/// The save `artifact_id` holds, if a kernel made one: what a checkpoint's
/// `kernel_snapshot_artifact` names.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn snapshot_for_artifact(
    connection: &Connection,
    artifact_id: ArtifactId,
) -> StoreResult<Option<KernelSnapshot>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {SNAPSHOT_COLUMNS} FROM kernel_snapshots WHERE artifact_id = ?1
         ORDER BY created_at DESC, rowid DESC LIMIT 1"
    ))?;
    let mut rows = statement.query([artifact_id.to_string()])?;
    match rows.next()? {
        Some(row) => Ok(Some(snapshot_from_row(connection, row)?)),
        None => Ok(None),
    }
}

/// The save a kernel of `session_id` starting now is restored from: the
/// session's own latest, or, for a fork that has made none, the save its
/// parent's checkpoint at the fork's cut names, which a fork of a fork
/// names in turn; and never one a person's clean restart set aside, nor any
/// saved before it. `None` when none holds: the kernel starts empty.
///
/// The latest-save rule, read wherever a save is chosen to start from: a
/// kernel's restore, a runtime checkpoint's `kernel_snapshot_artifact`, and
/// so a fork's start, which inherits a discard as it inherits the save. A
/// discard deletes nothing: the saves it set aside stay as the session's
/// artifacts, and a save made after it is restored again.
///
/// The parent's save is read, never changed: the parent's kernel and its
/// saves are its own.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn starting_snapshot_for_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Option<KernelSnapshot>> {
    let Some(latest) = last_save_for_session(connection, session_id)? else {
        return Ok(None);
    };
    if set_aside(connection, session_id, &latest)? {
        return Ok(None);
    }
    Ok(Some(latest))
}

/// The session's latest save, its own or, for a fork that has made none,
/// the one it started from, whether or not a discard set it aside: the save
/// a clean restart names. [`starting_snapshot_for_session`] is the one a kernel
/// restores.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn last_save_for_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Option<KernelSnapshot>> {
    if let Some(own) = latest_snapshot_for_session(connection, session_id)? {
        return Ok(Some(own));
    }
    inherited_snapshot_for_session(connection, session_id)
}

/// Whether `save`, `session_id`'s latest, is set aside: saved at or
/// before a save one of the session's discards names.
///
/// A discard names the session's latest save when it is made, its own or
/// the one its fork started from, so a save of the session's own made after
/// a discard of the inherited one is after it. Every discard counts, not
/// only the latest, so a discard naming an older save, which the store
/// admits, undoes none before it. An inherited save under any discard of
/// the session is set aside, failing closed: it is the latest only while the
/// session has saved nothing of its own. Two saves of one session are
/// ordered as the latest is found, by when each was made and then by
/// insertion.
fn set_aside(
    connection: &Connection,
    session_id: SessionId,
    save: &KernelSnapshot,
) -> StoreResult<bool> {
    if save.session_id != session_id {
        let any: bool = connection.query_row(
            "SELECT EXISTS (SELECT 1 FROM kernel_namespace_discards WHERE session_id = ?1)",
            [session_id.to_string()],
            |row| row.get(0),
        )?;
        return Ok(any);
    }
    let at_or_before: bool = connection.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM kernel_namespace_discards d
             JOIN kernel_snapshots named ON named.id = d.snapshot_id
             JOIN kernel_snapshots save ON save.id = ?2
             WHERE d.session_id = ?1
               AND (named.id = save.id
                    OR (named.session_id = save.session_id
                        AND (save.created_at < named.created_at
                             OR (save.created_at = named.created_at
                                 AND save.rowid <= named.rowid)))))",
        params![session_id.to_string(), save.id.to_string()],
        |row| row.get(0),
    )?;
    Ok(at_or_before)
}

/// The save a fork started from: the one its parent's checkpoint at the
/// fork's cut names, which a fork of a fork names in turn. `None` for a
/// session forked from nothing, or from a checkpoint that names no save.
fn inherited_snapshot_for_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Option<KernelSnapshot>> {
    let Some(session) = super::session::get(connection, session_id)? else {
        return Ok(None);
    };
    let (Some(parent), Some(cut)) = (session.parent_session_id, session.fork_cursor) else {
        return Ok(None);
    };
    // The checkpoint the fork started from is the parent's at its cut.
    let Some(checkpoint) =
        super::runtime_checkpoint::at_or_before(connection, parent, cut.global_seq)?
            .filter(|checkpoint| checkpoint.at_cursor == cut)
    else {
        return Ok(None);
    };
    match checkpoint.kernel_snapshot_artifact {
        Some(artifact_id) => snapshot_for_artifact(connection, artifact_id),
        None => Ok(None),
    }
}

// --------------------------------------------------------------------------------
// Discards
// --------------------------------------------------------------------------------

const DISCARD_TABLE: &str = "kernel_namespace_discards";
const DISCARD_ENTITY: &str = "kernel namespace discard";

/// Record that `by` set `session_id`'s saved namespace aside at
/// `snapshot_id`, its latest save. Commits with `kernel.namespace.discarded`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown snapshot,
/// [`StoreError::Domain`] for a save that is neither the session's own nor
/// the one its fork started from, [`StoreError::AlreadyExists`] for a save
/// already set aside, and [`StoreError::MissingReference`] for an unknown
/// session or principal.
pub(crate) fn discard(
    tx: &Transaction<'_>,
    session_id: SessionId,
    snapshot_id: KernelSnapshotId,
    by: PrincipalId,
    now: Timestamp,
) -> StoreResult<()> {
    let snapshot = get_snapshot(tx, snapshot_id)?.ok_or_else(|| StoreError::NotFound {
        entity: SNAPSHOT_ENTITY,
        id: snapshot_id.to_string(),
    })?;
    if snapshot.session_id != session_id
        && inherited_snapshot_for_session(tx, session_id)?
            .is_none_or(|inherited| inherited.id != snapshot.id)
    {
        return Err(StoreError::Domain(oath_core::DomainError::Malformed {
            field: "KernelNamespaceDiscard.snapshot_id",
            reason: "a discard names a save of its own session, or the save its fork started from",
        }));
    }
    tx.execute(
        "INSERT INTO kernel_namespace_discards (session_id, snapshot_id, discarded_by, discarded_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            session_id.to_string(),
            snapshot_id.to_string(),
            by.to_string(),
            now.to_rfc3339(),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error(DISCARD_ENTITY, format!("{session_id}/{snapshot_id}"), e))
}

/// The session's latest discard, if a person ever set its namespace aside.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn latest_discard_for_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Option<KernelNamespaceDiscard>> {
    let mut statement = connection.prepare(
        "SELECT session_id, snapshot_id, discarded_by, discarded_at
         FROM kernel_namespace_discards WHERE session_id = ?1
         ORDER BY discarded_at DESC, rowid DESC LIMIT 1",
    )?;
    let mut rows = statement.query([session_id.to_string()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    Ok(Some(KernelNamespaceDiscard {
        session_id: id_from_sql::<SessionId>(
            DISCARD_TABLE,
            "session_id",
            &column::<String>(row, 0)?,
        )?,
        snapshot_id: id_from_sql::<KernelSnapshotId>(
            DISCARD_TABLE,
            "snapshot_id",
            &column::<String>(row, 1)?,
        )?,
        discarded_by: id_from_sql::<PrincipalId>(
            DISCARD_TABLE,
            "discarded_by",
            &column::<String>(row, 2)?,
        )?,
        discarded_at: timestamp_from_sql(
            DISCARD_TABLE,
            "discarded_at",
            &column::<String>(row, 3)?,
        )?,
    }))
}

fn snapshot_from_row(
    connection: &Connection,
    row: &rusqlite::Row<'_>,
) -> StoreResult<KernelSnapshot> {
    let id = id_from_sql::<KernelSnapshotId>(SNAPSHOT_TABLE, "id", &column::<String>(row, 0)?)?;
    let mut variables = Vec::new();
    let mut skipped = Vec::new();
    let mut statement = connection.prepare(
        "SELECT name, saved, type_name, reason FROM kernel_snapshot_variables
         WHERE snapshot_id = ?1 ORDER BY ordinal",
    )?;
    let mut names = statement.query([id.to_string()])?;
    while let Some(name_row) = names.next()? {
        let name: String = column(name_row, 0)?;
        let saved: i64 = column(name_row, 1)?;
        if saved == 1 {
            variables.push(name);
        } else {
            let reason_raw: String = column(name_row, 3)?;
            skipped.push(SkippedVariable {
                name,
                type_name: opt_text(name_row, 2)?.unwrap_or_default(),
                reason: enum_from_sql::<SkipReason>(
                    "kernel_snapshot_variables",
                    "reason",
                    &reason_raw,
                )?,
            });
        }
    }
    Ok(KernelSnapshot {
        id,
        kernel_id: id_from_sql::<KernelId>(
            SNAPSHOT_TABLE,
            "kernel_id",
            &column::<String>(row, 1)?,
        )?,
        session_id: id_from_sql::<SessionId>(
            SNAPSHOT_TABLE,
            "session_id",
            &column::<String>(row, 2)?,
        )?,
        artifact_id: id_from_sql::<ArtifactId>(
            SNAPSHOT_TABLE,
            "artifact_id",
            &column::<String>(row, 3)?,
        )?,
        variables,
        skipped,
        runtime_version: column(row, 4)?,
        package_fingerprint: column(row, 5)?,
        created_at: timestamp_from_sql(SNAPSHOT_TABLE, "created_at", &column::<String>(row, 6)?)?,
    })
}
