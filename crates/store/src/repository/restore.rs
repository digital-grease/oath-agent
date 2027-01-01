//! The restore store's rows: undo's records.
//!
//! Owns migration 0044's eight tables: `workspace_scans`, a folder's
//! sequence of scans; `restore_points`, each span of a root agent's work in
//! its folder; `restore_blobs`, one row per content, scan state or change
//! list the restore store holds, by digest; `restore_contents`, what a
//! folder's latest state holds; `restore_point_contents`, what a closed
//! restore point's change list needs; and `restore_journals` with
//! `restore_journal_points` and `restore_journal_paths`, a person's restore.
//!
//! The bare repositories: each table's rows written and read whole, each
//! record validated as it is written. And what the restore store
//! ([`crate::restore`]) writes and judges by: a blob's row,
//! written under the writer in a batch's transaction, and removed only when no
//! row names its digest ([`names_blob`]); what a folder's latest state holds of
//! each content, `holders` and `released_seq?`, moved by each scan's difference
//! (`hold`); a restore point's close with its counts, its change list and the
//! contents that list needs ([`RestorePointClose`]); a folder's sequence of
//! scans read in order; and which contents a folder may let go
//! ([`removable_contents`]), the rule expiry applies. Taking and closing
//! restore points at a turn's spans, and a person's restore, are the
//! runtime's.

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use oath_core::Timestamp;
use oath_core::artifact::{Compression, ContentDigest};
use oath_core::ids::{
    ArtifactId, CheckpointId, PrincipalId, RestoreId, RestorePointId, SessionId, TurnId,
    WorkspaceId, WorkspaceScanId,
};
use oath_core::restore::{
    ChangeCounts, FolderOutcome, RestoreCoverage, RestoreJournal, RestoreJournalStatus,
    RestorePoint, RestorePointClosedBy, RestorePointReason, RestorePointStatus, RestoreTarget,
    WorkspaceScan, WorkspaceScanStatus,
};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql, timestamp_from_sql,
    u64_from_sql, u64_to_sql,
};
use crate::error::{StoreError, StoreResult};

/// One blob the restore store holds, by its row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreBlob {
    /// Its content's digest, by which it is stored and found.
    pub digest: ContentDigest,
    /// Its content's size in bytes.
    pub size: u64,
    /// Its size as stored, compressed or not.
    pub stored_size: u64,
    /// How it is stored.
    pub compression: Compression,
    /// When its row was committed.
    pub stored_at: Timestamp,
}

/// What a folder's latest state holds of one content: a derived count on the
/// restore store's own rows, never on an artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreContent {
    /// The folder, by its root workspace.
    pub workspace_id: WorkspaceId,
    /// The content.
    pub digest: ContentDigest,
    /// How many paths of the folder's latest state hold it.
    pub holders: u64,
    /// The scan at which its holders last fell to none.
    pub released_seq: Option<u64>,
}

const SCANS: &str = "workspace_scans";
const POINTS: &str = "restore_points";
const BLOBS: &str = "restore_blobs";
const CONTENTS: &str = "restore_contents";
const JOURNALS: &str = "restore_journals";

const SCAN_COLUMNS: &str = "id, workspace_id, seq, whole, state_digest, status, coverage, \
                            not_kept, entries, stored_bytes, taken_at";

const POINT_COLUMNS: &str = "id, workspace_id, session_id, turn_id, restore_id, reason, status, \
                             coverage, opened_scan_id, closed_scan_id, closed_by, checkpoint_id, \
                             changes, changes_digest, left_out, overlapped_session_ids, \
                             taken_at, closed_at";

const JOURNAL_COLUMNS: &str = "id, session_id, workspace_id, requested_by, target, \
                               target_turn_id, target_restore_id, plan_digest, \
                               plan_artifact_id, own_point_id, folder_outcome, checkpoint_id, \
                               fork_session_id, unarchive_session_id, status, started_at, \
                               ended_at, staging, rollback_reason, rollback_point_id";

/// Record a blob's row, its file already renamed into place and synced.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] for a digest stored already.
pub(crate) fn insert_blob(tx: &Transaction<'_>, blob: &RestoreBlob) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO restore_blobs (digest, size, stored_size, compression, stored_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            blob.digest.to_string(),
            u64_to_sql(BLOBS, "size", blob.size)?,
            u64_to_sql(BLOBS, "stored_size", blob.stored_size)?,
            enum_to_sql(&blob.compression)?,
            blob.stored_at.to_rfc3339(),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error("restore blob", blob.digest.to_string(), e))
}

/// One blob's row by its digest.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn blob(connection: &Connection, digest: &ContentDigest) -> StoreResult<Option<RestoreBlob>> {
    connection
        .query_row(
            "SELECT digest, size, stored_size, compression, stored_at
             FROM restore_blobs WHERE digest = ?1",
            [digest.to_string()],
            |row| {
                Ok((|| -> StoreResult<RestoreBlob> {
                    Ok(RestoreBlob {
                        digest: digest_from_sql(BLOBS, "digest", &column::<String>(row, 0)?)?,
                        size: u64_from_sql(BLOBS, "size", column(row, 1)?)?,
                        stored_size: u64_from_sql(BLOBS, "stored_size", column(row, 2)?)?,
                        compression: enum_from_sql(
                            BLOBS,
                            "compression",
                            &column::<String>(row, 3)?,
                        )?,
                        stored_at: timestamp_from_sql(
                            BLOBS,
                            "stored_at",
                            &column::<String>(row, 4)?,
                        )?,
                    })
                })())
            },
        )
        .optional()?
        .transpose()
}

/// Record what a folder's latest state holds of one content.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] for a folder and digest recorded
/// already, and [`StoreError::MissingReference`] for a blob or a folder not
/// stored.
pub(crate) fn insert_content(tx: &Transaction<'_>, content: &RestoreContent) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO restore_contents (workspace_id, digest, holders, released_seq)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            content.workspace_id.to_string(),
            content.digest.to_string(),
            u64_to_sql(CONTENTS, "holders", content.holders)?,
            content
                .released_seq
                .map(|seq| u64_to_sql(CONTENTS, "released_seq", seq))
                .transpose()?,
        ],
    )
    .map(|_| ())
    .map_err(|e| {
        classify_insert_error(
            "restore content",
            format!("{} {}", content.workspace_id, content.digest),
            e,
        )
    })
}

/// What a folder's latest state holds of one content.
///
/// # Errors
///
/// As [`blob`].
pub fn content(
    connection: &Connection,
    workspace_id: WorkspaceId,
    digest: &ContentDigest,
) -> StoreResult<Option<RestoreContent>> {
    connection
        .query_row(
            "SELECT holders, released_seq FROM restore_contents
             WHERE workspace_id = ?1 AND digest = ?2",
            [workspace_id.to_string(), digest.to_string()],
            |row| {
                Ok((|| -> StoreResult<RestoreContent> {
                    Ok(RestoreContent {
                        workspace_id,
                        digest: digest.clone(),
                        holders: u64_from_sql(CONTENTS, "holders", column(row, 0)?)?,
                        released_seq: row
                            .get::<_, Option<i64>>(1)?
                            .map(|seq| u64_from_sql(CONTENTS, "released_seq", seq))
                            .transpose()?,
                    })
                })())
            },
        )
        .optional()?
        .transpose()
}

/// Record a scan, validated first. Commits with the restore point it takes
/// or closes.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a scan that does not hold together,
/// [`StoreError::AlreadyExists`] for one stored or a place in the folder's
/// sequence taken, and [`StoreError::MissingReference`] for a folder or a
/// state not stored.
pub(crate) fn insert_scan(tx: &Transaction<'_>, scan: &WorkspaceScan) -> StoreResult<()> {
    scan.validate()?;
    tx.execute(
        &format!(
            "INSERT INTO workspace_scans ({SCAN_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
        ),
        params![
            scan.id.to_string(),
            scan.workspace_id.to_string(),
            u64_to_sql(SCANS, "seq", scan.seq)?,
            scan.whole,
            scan.state_digest.as_ref().map(ToString::to_string),
            enum_to_sql(&scan.status)?,
            enum_to_sql(&scan.coverage)?,
            json_to_sql(SCANS, "not_kept", &scan.not_kept)?,
            u64_to_sql(SCANS, "entries", scan.entries)?,
            u64_to_sql(SCANS, "stored_bytes", scan.stored_bytes)?,
            scan.taken_at.to_rfc3339(),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error("workspace scan", scan.id.to_string(), e))
}

/// One scan by identity.
///
/// # Errors
///
/// As [`blob`].
pub fn scan(
    connection: &Connection,
    scan_id: WorkspaceScanId,
) -> StoreResult<Option<WorkspaceScan>> {
    connection
        .query_row(
            &format!("SELECT {SCAN_COLUMNS} FROM workspace_scans WHERE id = ?1"),
            [scan_id.to_string()],
            |row| Ok(scan_from_row(row)),
        )
        .optional()?
        .transpose()
}

fn scan_from_row(row: &rusqlite::Row<'_>) -> StoreResult<WorkspaceScan> {
    Ok(WorkspaceScan {
        id: id_from_sql(SCANS, "id", &column::<String>(row, 0)?)?,
        workspace_id: id_from_sql(SCANS, "workspace_id", &column::<String>(row, 1)?)?,
        seq: u64_from_sql(SCANS, "seq", column(row, 2)?)?,
        whole: column(row, 3)?,
        state_digest: opt_digest_from_sql(SCANS, "state_digest", opt_text(row, 4)?)?,
        status: enum_from_sql::<WorkspaceScanStatus>(SCANS, "status", &column::<String>(row, 5)?)?,
        coverage: enum_from_sql::<RestoreCoverage>(SCANS, "coverage", &column::<String>(row, 6)?)?,
        not_kept: json_from_sql(SCANS, "not_kept", &column::<String>(row, 7)?)?,
        entries: u64_from_sql(SCANS, "entries", column(row, 8)?)?,
        stored_bytes: u64_from_sql(SCANS, "stored_bytes", column(row, 9)?)?,
        taken_at: timestamp_from_sql(SCANS, "taken_at", &column::<String>(row, 10)?)?,
    })
}

/// Record a restore point, validated first. Commits with
/// `workspace.restore_point.taken`.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a restore point that does not hold
/// together, [`StoreError::AlreadyExists`] for one stored, and
/// [`StoreError::MissingReference`] for a folder, session, turn, restore,
/// scan, checkpoint or change list not stored.
pub(crate) fn insert_point(tx: &Transaction<'_>, point: &RestorePoint) -> StoreResult<()> {
    point.validate()?;
    tx.execute(
        &format!(
            "INSERT INTO restore_points ({POINT_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18)"
        ),
        params![
            point.id.to_string(),
            point.workspace_id.to_string(),
            point.session_id.to_string(),
            point.turn_id.map(|id| id.to_string()),
            point.restore_id.map(|id| id.to_string()),
            enum_to_sql(&point.reason)?,
            enum_to_sql(&point.status)?,
            enum_to_sql(&point.coverage)?,
            point.opened_scan_id.to_string(),
            point.closed_scan_id.map(|id| id.to_string()),
            point.closed_by.as_ref().map(enum_to_sql).transpose()?,
            point.checkpoint_id.map(|id| id.to_string()),
            point
                .changes
                .as_ref()
                .map(|changes| json_to_sql(POINTS, "changes", changes))
                .transpose()?,
            point.changes_digest.as_ref().map(ToString::to_string),
            json_to_sql(POINTS, "left_out", &point.left_out)?,
            json_to_sql(
                POINTS,
                "overlapped_session_ids",
                &point.overlapped_session_ids
            )?,
            point.taken_at.to_rfc3339(),
            point.closed_at.map(|at| at.to_rfc3339()),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error("restore point", point.id.to_string(), e))
}

/// One restore point by identity.
///
/// # Errors
///
/// As [`blob`].
pub fn point(
    connection: &Connection,
    point_id: RestorePointId,
) -> StoreResult<Option<RestorePoint>> {
    connection
        .query_row(
            &format!("SELECT {POINT_COLUMNS} FROM restore_points WHERE id = ?1"),
            [point_id.to_string()],
            |row| Ok(point_from_row(row)),
        )
        .optional()?
        .transpose()
}

/// A session's restore points, oldest first.
///
/// # Errors
///
/// As [`blob`].
pub fn points_for_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Vec<RestorePoint>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {POINT_COLUMNS} FROM restore_points WHERE session_id = ?1 ORDER BY taken_at, id"
    ))?;
    let mut rows = statement.query([session_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(point_from_row(row)?);
    }
    Ok(out)
}

fn point_from_row(row: &rusqlite::Row<'_>) -> StoreResult<RestorePoint> {
    Ok(RestorePoint {
        id: id_from_sql(POINTS, "id", &column::<String>(row, 0)?)?,
        workspace_id: id_from_sql(POINTS, "workspace_id", &column::<String>(row, 1)?)?,
        session_id: id_from_sql(POINTS, "session_id", &column::<String>(row, 2)?)?,
        turn_id: opt_id_from_sql::<TurnId>(POINTS, "turn_id", opt_text(row, 3)?)?,
        restore_id: opt_id_from_sql::<RestoreId>(POINTS, "restore_id", opt_text(row, 4)?)?,
        reason: enum_from_sql::<RestorePointReason>(POINTS, "reason", &column::<String>(row, 5)?)?,
        status: enum_from_sql::<RestorePointStatus>(POINTS, "status", &column::<String>(row, 6)?)?,
        coverage: enum_from_sql::<RestoreCoverage>(POINTS, "coverage", &column::<String>(row, 7)?)?,
        opened_scan_id: id_from_sql(POINTS, "opened_scan_id", &column::<String>(row, 8)?)?,
        closed_scan_id: opt_id_from_sql::<WorkspaceScanId>(
            POINTS,
            "closed_scan_id",
            opt_text(row, 9)?,
        )?,
        closed_by: opt_text(row, 10)?
            .map(|raw| enum_from_sql::<RestorePointClosedBy>(POINTS, "closed_by", &raw))
            .transpose()?,
        checkpoint_id: opt_id_from_sql::<CheckpointId>(
            POINTS,
            "checkpoint_id",
            opt_text(row, 11)?,
        )?,
        changes: opt_text(row, 12)?
            .map(|raw| json_from_sql(POINTS, "changes", &raw))
            .transpose()?,
        changes_digest: opt_digest_from_sql(POINTS, "changes_digest", opt_text(row, 13)?)?,
        left_out: json_from_sql(POINTS, "left_out", &column::<String>(row, 14)?)?,
        overlapped_session_ids: json_from_sql(
            POINTS,
            "overlapped_session_ids",
            &column::<String>(row, 15)?,
        )?,
        taken_at: timestamp_from_sql(POINTS, "taken_at", &column::<String>(row, 16)?)?,
        closed_at: opt_timestamp_from_sql(POINTS, "closed_at", opt_text(row, 17)?)?,
    })
}

/// Record the contents a closed restore point's change list needs.
///
/// # Errors
///
/// Returns [`StoreError::MissingReference`] for a restore point or a blob
/// not stored.
pub(crate) fn insert_point_contents(
    tx: &Transaction<'_>,
    point_id: RestorePointId,
    digests: &[ContentDigest],
) -> StoreResult<()> {
    let mut statement = tx.prepare(
        "INSERT OR IGNORE INTO restore_point_contents (restore_point_id, digest) VALUES (?1, ?2)",
    )?;
    for digest in digests {
        statement
            .execute(params![point_id.to_string(), digest.to_string()])
            .map_err(|e| classify_insert_error("restore point content", point_id.to_string(), e))?;
    }
    Ok(())
}

/// The contents a restore point's change list needs, by digest.
///
/// # Errors
///
/// As [`blob`].
pub fn point_contents(
    connection: &Connection,
    point_id: RestorePointId,
) -> StoreResult<Vec<ContentDigest>> {
    let mut statement = connection.prepare(
        "SELECT digest FROM restore_point_contents WHERE restore_point_id = ?1 ORDER BY digest",
    )?;
    let mut rows = statement.query([point_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(digest_from_sql(
            "restore_point_contents",
            "digest",
            &column::<String>(row, 0)?,
        )?);
    }
    Ok(out)
}

/// Record a restore's journal, validated first, with the restore points it
/// undoes and the paths it may write, each once. Commits with
/// `workspace.restore.started`.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a journal that does not hold
/// together, [`StoreError::AlreadyExists`] for one stored, for a path named
/// twice or for a folder with a restore open already, and
/// [`StoreError::MissingReference`] for a session, folder, person, turn,
/// restore, plan, checkpoint or restore point not stored.
pub(crate) fn insert_journal(
    tx: &Transaction<'_>,
    journal: &RestoreJournal,
    paths: &[String],
) -> StoreResult<()> {
    journal.validate()?;
    for path in paths {
        oath_core::workspace::check_workspace_path(path)?;
    }
    let id = journal.id.to_string();
    let (target, target_turn, target_restore) = match journal.target {
        RestoreTarget::Turn { turn_id } => ("TURN", Some(turn_id.to_string()), None),
        RestoreTarget::Before { turn_id } => ("BEFORE", Some(turn_id.to_string()), None),
        RestoreTarget::Restore { restore_id } => ("RESTORE", None, Some(restore_id.to_string())),
    };
    tx.execute(
        &format!(
            "INSERT INTO restore_journals ({JOURNAL_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19, ?20)"
        ),
        params![
            id,
            journal.session_id.to_string(),
            journal.workspace_id.to_string(),
            journal.requested_by.to_string(),
            target,
            target_turn,
            target_restore,
            journal.plan_digest.to_string(),
            journal.plan_artifact_id.to_string(),
            journal.own_point_id.map(|p| p.to_string()),
            journal
                .folder_outcome
                .as_ref()
                .map(enum_to_sql)
                .transpose()?,
            journal.checkpoint_id.map(|c| c.to_string()),
            journal.fork_session_id.map(|s| s.to_string()),
            journal.unarchive_session_id.map(|s| s.to_string()),
            enum_to_sql(&journal.status)?,
            journal.started_at.to_rfc3339(),
            journal.ended_at.map(|at| at.to_rfc3339()),
            json_to_sql(JOURNALS, "staging", &journal.staging)?,
            journal.rollback_reason,
            journal.rollback_point_id.map(|p| p.to_string()),
        ],
    )
    .map_err(|e| classify_insert_error("restore journal", id.clone(), e))?;
    let mut statement = tx.prepare(
        "INSERT INTO restore_journal_points (journal_id, ordinal, restore_point_id)
         VALUES (?1, ?2, ?3)",
    )?;
    for (ordinal, point) in journal.point_ids.iter().enumerate() {
        statement
            .execute(params![id, ordinal_to_sql(ordinal)?, point.to_string()])
            .map_err(|e| classify_insert_error("restore journal point", id.clone(), e))?;
    }
    let mut statement = tx.prepare(
        "INSERT INTO restore_journal_paths (journal_id, ordinal, path) VALUES (?1, ?2, ?3)",
    )?;
    for (ordinal, path) in paths.iter().enumerate() {
        statement
            .execute(params![id, ordinal_to_sql(ordinal)?, path])
            .map_err(|e| classify_insert_error("restore journal path", id.clone(), e))?;
    }
    Ok(())
}

/// One restore's journal by identity, with the restore points it undoes in
/// their order.
///
/// # Errors
///
/// As [`blob`].
pub fn journal(
    connection: &Connection,
    restore_id: RestoreId,
) -> StoreResult<Option<RestoreJournal>> {
    let Some(mut journal) = connection
        .query_row(
            &format!("SELECT {JOURNAL_COLUMNS} FROM restore_journals WHERE id = ?1"),
            [restore_id.to_string()],
            |row| Ok(journal_from_row(row)),
        )
        .optional()?
        .transpose()?
    else {
        return Ok(None);
    };
    let mut statement = connection.prepare(
        "SELECT restore_point_id FROM restore_journal_points WHERE journal_id = ?1
         ORDER BY ordinal",
    )?;
    let mut rows = statement.query([restore_id.to_string()])?;
    while let Some(row) = rows.next()? {
        journal.point_ids.push(id_from_sql(
            "restore_journal_points",
            "restore_point_id",
            &column::<String>(row, 0)?,
        )?);
    }
    Ok(Some(journal))
}

/// The paths a restore may write, in the order its temporaries count them.
///
/// # Errors
///
/// As [`blob`].
pub fn journal_paths(connection: &Connection, restore_id: RestoreId) -> StoreResult<Vec<String>> {
    let mut statement = connection
        .prepare("SELECT path FROM restore_journal_paths WHERE journal_id = ?1 ORDER BY ordinal")?;
    let mut rows = statement.query([restore_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(column(row, 0)?);
    }
    Ok(out)
}

fn journal_from_row(row: &rusqlite::Row<'_>) -> StoreResult<RestoreJournal> {
    let target = column::<String>(row, 4)?;
    let turn = opt_id_from_sql::<TurnId>(JOURNALS, "target_turn_id", opt_text(row, 5)?)?;
    let restore = opt_id_from_sql::<RestoreId>(JOURNALS, "target_restore_id", opt_text(row, 6)?)?;
    let target = match (target.as_str(), turn, restore) {
        ("TURN", Some(turn_id), None) => RestoreTarget::Turn { turn_id },
        ("BEFORE", Some(turn_id), None) => RestoreTarget::Before { turn_id },
        ("RESTORE", None, Some(restore_id)) => RestoreTarget::Restore { restore_id },
        (other, ..) => {
            return Err(StoreError::corrupt(
                JOURNALS,
                "target",
                format!("{other:?} does not name what it undoes"),
            ));
        }
    };
    Ok(RestoreJournal {
        id: id_from_sql(JOURNALS, "id", &column::<String>(row, 0)?)?,
        session_id: id_from_sql::<SessionId>(JOURNALS, "session_id", &column::<String>(row, 1)?)?,
        workspace_id: id_from_sql::<WorkspaceId>(
            JOURNALS,
            "workspace_id",
            &column::<String>(row, 2)?,
        )?,
        requested_by: id_from_sql::<PrincipalId>(
            JOURNALS,
            "requested_by",
            &column::<String>(row, 3)?,
        )?,
        target,
        plan_digest: digest_from_sql(JOURNALS, "plan_digest", &column::<String>(row, 7)?)?,
        plan_artifact_id: id_from_sql::<ArtifactId>(
            JOURNALS,
            "plan_artifact_id",
            &column::<String>(row, 8)?,
        )?,
        point_ids: Vec::new(),
        own_point_id: opt_id_from_sql(JOURNALS, "own_point_id", opt_text(row, 9)?)?,
        folder_outcome: opt_text(row, 10)?
            .map(|raw| enum_from_sql::<FolderOutcome>(JOURNALS, "folder_outcome", &raw))
            .transpose()?,
        checkpoint_id: opt_id_from_sql(JOURNALS, "checkpoint_id", opt_text(row, 11)?)?,
        fork_session_id: opt_id_from_sql(JOURNALS, "fork_session_id", opt_text(row, 12)?)?,
        unarchive_session_id: opt_id_from_sql(
            JOURNALS,
            "unarchive_session_id",
            opt_text(row, 13)?,
        )?,
        status: enum_from_sql::<RestoreJournalStatus>(
            JOURNALS,
            "status",
            &column::<String>(row, 14)?,
        )?,
        started_at: timestamp_from_sql(JOURNALS, "started_at", &column::<String>(row, 15)?)?,
        ended_at: opt_timestamp_from_sql(JOURNALS, "ended_at", opt_text(row, 16)?)?,
        staging: json_from_sql(JOURNALS, "staging", &column::<String>(row, 17)?)?,
        rollback_reason: opt_text(row, 18)?,
        rollback_point_id: opt_id_from_sql(JOURNALS, "rollback_point_id", opt_text(row, 19)?)?,
    })
}

/// One change a restore's journal takes before it settles, each from the states
/// that allow it and checked whole after it ([`RestoreJournal::validate`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalChange {
    /// Its staging directories, each recorded before it is made, in a commit
    /// of its own: appended, one recorded already passed by, while the journal
    /// is unsettled.
    Staging(Vec<String>),
    /// Its own span's restore point, from `OPEN` and once, a point the
    /// restore's own: set in the same commit as that point's own rows, so a
    /// host killed at any moment leaves no own point the journal does not
    /// name.
    OwnPoint(RestorePointId),
    /// Its rollback decided: `ROLLING_BACK` with the reason, from `OPEN`, in a
    /// commit of its own before the first rollback write.
    RollingBack {
        /// Why, in the host's words: the path that changed, the archive's
        /// failure or the disk's reason.
        reason: String,
    },
    /// A second restore point of the restore, around a rollback that
    /// follows the own point's close: from `ROLLING_BACK` and once, in the same
    /// commit as that point's own rows.
    RollbackPoint(RestorePointId),
    /// Recovery's folder half done, and how: once, `WRITTEN` from `OPEN` and
    /// `PUT_BACK` from `ROLLING_BACK`, so the next start reads it rather than
    /// judging the folder again.
    FolderOutcome(FolderOutcome),
    /// Settled, committed with the restore's last event: `COMPLETED` from
    /// `OPEN`, its folder written, with `workspace.restored`; `ROLLED_BACK`
    /// from `ROLLING_BACK`, with `workspace.restore.rolled_back`. Its end
    /// recorded, and nothing changes it after.
    Settled {
        /// `COMPLETED` or `ROLLED_BACK`.
        status: RestoreJournalStatus,
        /// When it settled.
        ended_at: Timestamp,
    },
}

/// Apply `change` to restore `restore_id`'s journal, within a commit.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for a journal or restore point not
/// stored, [`StoreError::InvalidTransition`] for a journal settled or in a
/// state the change does not leave from, or a change made already, and
/// [`StoreError::Domain`] for a journal that would not hold together or a
/// restore point that is not the restore's own.
pub(crate) fn change_journal(
    tx: &Transaction<'_>,
    restore_id: RestoreId,
    change: &JournalChange,
) -> StoreResult<()> {
    let Some(mut journal) = journal(tx, restore_id)? else {
        return Err(StoreError::NotFound {
            entity: "restore journal",
            id: restore_id.to_string(),
        });
    };
    let refuse = |target: &'static str, actual: &RestoreJournal| {
        Err(StoreError::InvalidTransition {
            entity: "restore journal",
            id: restore_id.to_string(),
            actual: format!("{:?}", actual.status),
            target,
        })
    };
    let restores = |tx: &Transaction<'_>, point_id: RestorePointId| -> StoreResult<()> {
        match point(tx, point_id)? {
            None => Err(StoreError::NotFound {
                entity: "restore point",
                id: point_id.to_string(),
            }),
            Some(point) if point.restore_id == Some(restore_id) => Ok(()),
            Some(_) => Err(StoreError::Domain(
                oath_core::error::DomainError::Malformed {
                    field: "restore_journal",
                    reason: "a restore names a restore point of its own span alone",
                },
            )),
        }
    };
    match change {
        JournalChange::Staging(paths) => {
            for path in paths {
                if !journal.staging.contains(path) {
                    journal.staging.push(path.clone());
                }
            }
        }
        JournalChange::OwnPoint(point_id) => {
            if journal.status != RestoreJournalStatus::Open || journal.own_point_id.is_some() {
                return refuse("given its own restore point", &journal);
            }
            restores(tx, *point_id)?;
            journal.own_point_id = Some(*point_id);
        }
        JournalChange::RollingBack { reason } => {
            if journal.status != RestoreJournalStatus::Open {
                return refuse("rolling back", &journal);
            }
            journal.status = RestoreJournalStatus::RollingBack;
            journal.rollback_reason = Some(reason.clone());
        }
        JournalChange::RollbackPoint(point_id) => {
            if journal.status != RestoreJournalStatus::RollingBack
                || journal.rollback_point_id.is_some()
            {
                return refuse("given a restore point around its rollback", &journal);
            }
            restores(tx, *point_id)?;
            journal.rollback_point_id = Some(*point_id);
        }
        JournalChange::FolderOutcome(outcome) => {
            let from = match outcome {
                FolderOutcome::Written => RestoreJournalStatus::Open,
                FolderOutcome::PutBack => RestoreJournalStatus::RollingBack,
            };
            if journal.folder_outcome.is_some() || journal.status != from {
                return refuse("given its folder's outcome", &journal);
            }
            journal.folder_outcome = Some(*outcome);
        }
        JournalChange::Settled { status, ended_at } => {
            let from = match status {
                RestoreJournalStatus::Completed => RestoreJournalStatus::Open,
                RestoreJournalStatus::RolledBack => RestoreJournalStatus::RollingBack,
                RestoreJournalStatus::Open | RestoreJournalStatus::RollingBack => {
                    return refuse("settled as unsettled", &journal);
                }
            };
            if journal.status != from {
                return refuse("settled", &journal);
            }
            journal.status = *status;
            journal.ended_at = Some(*ended_at);
        }
    }
    journal.validate()?;
    let changed = tx.execute(
        "UPDATE restore_journals SET staging = ?2, own_point_id = ?3, status = ?4,
             rollback_reason = ?5, rollback_point_id = ?6, folder_outcome = ?7, ended_at = ?8
         WHERE id = ?1 AND status IN ('OPEN', 'ROLLING_BACK')",
        params![
            restore_id.to_string(),
            json_to_sql(JOURNALS, "staging", &journal.staging)?,
            journal.own_point_id.map(|p| p.to_string()),
            enum_to_sql(&journal.status)?,
            journal.rollback_reason,
            journal.rollback_point_id.map(|p| p.to_string()),
            journal
                .folder_outcome
                .as_ref()
                .map(enum_to_sql)
                .transpose()?,
            journal.ended_at.map(|at| at.to_rfc3339()),
        ],
    )?;
    if changed != 1 {
        return refuse("changed once settled", &journal);
    }
    Ok(())
}

/// Apply `change` to restore `restore_id`'s journal in a commit of its own,
/// with no event: what the folder half of a restore records as it goes, its
/// staging directories, its rollback decided and its folder's outcome, none
/// of which the ledger's events name (step 9). The restore's start and its end
/// are its events. Returns the journal as it now stands.
///
/// # Errors
///
/// As the change's own ([`JournalChange`]), and the store's that refused
/// the commit.
pub fn change_journal_alone(
    writer: &crate::EventWriter,
    restore_id: RestoreId,
    change: &JournalChange,
) -> StoreResult<RestoreJournal> {
    let (journal, _) = writer.commit_within(|tx| {
        change_journal(tx, restore_id, change)?;
        let journal = journal(tx, restore_id)?.ok_or_else(|| StoreError::NotFound {
            entity: "restore journal",
            id: restore_id.to_string(),
        })?;
        Ok((journal, Vec::new()))
    })?;
    Ok(journal)
}

/// Every restore journal of the folders `workspace_ids`, oldest first: what
/// a scan of one of them passes by, each journal's staging directories
/// that still stand, and what a host's start settles.
///
/// # Errors
///
/// As [`blob`].
pub fn journals_in(
    connection: &Connection,
    workspace_ids: &[WorkspaceId],
) -> StoreResult<Vec<RestoreJournal>> {
    let mut statement = connection.prepare(
        "SELECT id FROM restore_journals WHERE workspace_id = ?1 ORDER BY started_at, id",
    )?;
    let mut ids = Vec::new();
    for workspace_id in workspace_ids {
        let mut rows = statement.query([workspace_id.to_string()])?;
        while let Some(row) = rows.next()? {
            ids.push(id_from_sql::<RestoreId>(
                JOURNALS,
                "id",
                &column::<String>(row, 0)?,
            )?);
        }
    }
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(journal) = journal(connection, id)? {
            out.push(journal);
        }
    }
    Ok(out)
}

/// Every unsettled restore journal, `OPEN` or `ROLLING_BACK`, in any folder,
/// oldest first: what a host's start settles.
///
/// # Errors
///
/// As [`blob`].
pub fn unsettled_journals(connection: &Connection) -> StoreResult<Vec<RestoreJournal>> {
    let mut statement = connection.prepare(
        "SELECT id FROM restore_journals WHERE status IN ('OPEN', 'ROLLING_BACK')
         ORDER BY started_at, id",
    )?;
    let mut rows = statement.query([])?;
    let mut ids = Vec::new();
    while let Some(row) = rows.next()? {
        ids.push(id_from_sql::<RestoreId>(
            JOURNALS,
            "id",
            &column::<String>(row, 0)?,
        )?);
    }
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(journal) = journal(connection, id)? {
            out.push(journal);
        }
    }
    Ok(out)
}

/// Move what a folder's latest state holds of each content by a scan's
/// difference: each `(digest, delta)` the number of paths that came to hold it,
/// or let it go, at the scan `seq`. A content whose holders fall to none is
/// released at `seq`, and one held again is no longer released, so
/// `released_seq?` is present exactly when no path holds it, as the table's
/// check keeps it. Commits with the scan.
///
/// # Errors
///
/// Returns [`StoreError::InvalidTransition`] for a content let go by more
/// paths than held it, or let go by a folder that never held it, and
/// [`StoreError::MissingReference`] for a content first held whose blob is
/// not stored.
pub(crate) fn hold(
    tx: &Transaction<'_>,
    workspace_id: WorkspaceId,
    seq: u64,
    changes: &[(ContentDigest, i64)],
) -> StoreResult<()> {
    if seq == 0 {
        return Err(StoreError::Domain(
            oath_core::error::DomainError::Malformed {
                field: "restore_contents.released_seq",
                reason: "a folder's scans are numbered from 1",
            },
        ));
    }
    for (digest, delta) in changes {
        if *delta == 0 {
            continue;
        }
        let held = content(tx, workspace_id, digest)?;
        let now = i128::from(held.as_ref().map_or(0, |c| c.holders)) + i128::from(*delta);
        let holders = u64::try_from(now).map_err(|_| StoreError::InvalidTransition {
            entity: "restore content",
            id: format!("{workspace_id} {digest}"),
            actual: format!("held by {} paths", held.as_ref().map_or(0, |c| c.holders)),
            target: "let go by more paths than held it",
        })?;
        let released_seq = (holders == 0).then_some(seq);
        match held {
            None => insert_content(
                tx,
                &RestoreContent {
                    workspace_id,
                    digest: digest.clone(),
                    holders,
                    released_seq,
                },
            )?,
            Some(_) => {
                tx.execute(
                    "UPDATE restore_contents SET holders = ?3, released_seq = ?4
                     WHERE workspace_id = ?1 AND digest = ?2",
                    params![
                        workspace_id.to_string(),
                        digest.to_string(),
                        u64_to_sql(CONTENTS, "holders", holders)?,
                        released_seq
                            .map(|seq| u64_to_sql(CONTENTS, "released_seq", seq))
                            .transpose()?,
                    ],
                )?;
            }
        }
    }
    Ok(())
}

/// Every content a folder's latest state holds or held, by digest.
///
/// # Errors
///
/// As [`blob`].
pub fn contents_for_folder(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> StoreResult<Vec<RestoreContent>> {
    // One statement, each row read as `content` reads it.
    let mut statement = connection.prepare(
        "SELECT digest, holders, released_seq FROM restore_contents
         WHERE workspace_id = ?1 ORDER BY digest",
    )?;
    let mut rows = statement.query([workspace_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(RestoreContent {
            workspace_id,
            digest: digest_from_sql(CONTENTS, "digest", &column::<String>(row, 0)?)?,
            holders: u64_from_sql(CONTENTS, "holders", column(row, 1)?)?,
            released_seq: row
                .get::<_, Option<i64>>(2)?
                .map(|seq| u64_from_sql(CONTENTS, "released_seq", seq))
                .transpose()?,
        });
    }
    Ok(out)
}

/// Whether any row of the restore store names `digest`: what a folder's
/// latest state holds, what a closed restore point needs, a scan's state
/// or a restore point's change list. A blob's row and its file go only once
/// none does.
///
/// # Errors
///
/// Returns the store's error if the rows cannot be read.
pub fn names_blob(connection: &Connection, digest: &ContentDigest) -> StoreResult<bool> {
    Ok(connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM restore_contents WHERE digest = ?1)
             OR EXISTS (SELECT 1 FROM restore_point_contents WHERE digest = ?1)
             OR EXISTS (SELECT 1 FROM workspace_scans WHERE state_digest = ?1)
             OR EXISTS (SELECT 1 FROM restore_points WHERE changes_digest = ?1)",
        [digest.to_string()],
        |row| row.get(0),
    )?)
}

/// Remove `digest`'s blob row when no row names it, inside the writer's
/// transaction; whether it was removed. Its file is the caller's to unlink
/// once this commits, under the writer still.
///
/// # Errors
///
/// Returns the store's error if the rows cannot be read or written.
pub(crate) fn remove_blob_row(tx: &Transaction<'_>, digest: &ContentDigest) -> StoreResult<bool> {
    if names_blob(tx, digest)? {
        return Ok(false);
    }
    Ok(tx.execute(
        "DELETE FROM restore_blobs WHERE digest = ?1",
        [digest.to_string()],
    )? > 0)
}

/// Of `digests`, those with no blob row, in the order given: what a scan's
/// last commit finds gone of the contents it reused.
///
/// # Errors
///
/// Returns the store's error if the rows cannot be read.
///
/// Asked in one statement, the digests given as one array, so a scan of
/// fifty thousand files that reused as many checks them all at once rather
/// than by as many statements: each is looked up in `restore_blobs` by its key,
/// the same lookup one by one made.
pub fn missing_blobs<'a>(
    connection: &Connection,
    digests: impl IntoIterator<Item = &'a ContentDigest>,
) -> StoreResult<Vec<ContentDigest>> {
    let digests: Vec<&ContentDigest> = digests.into_iter().collect();
    if digests.is_empty() {
        return Ok(Vec::new());
    }
    let mut asked = String::with_capacity(digests.len() * 74 + 2);
    asked.push('[');
    for (n, digest) in digests.iter().enumerate() {
        if n > 0 {
            asked.push(',');
        }
        // A digest's text is `<algorithm>:<hex>`, which JSON writes as it
        // is.
        asked.push('"');
        asked.push_str(&digest.to_string());
        asked.push('"');
    }
    asked.push(']');
    let mut statement = connection.prepare(
        "SELECT CAST(asked.key AS INTEGER) FROM json_each(?1) AS asked
         WHERE NOT EXISTS (SELECT 1 FROM restore_blobs WHERE digest = asked.value)
         ORDER BY asked.key",
    )?;
    let mut rows = statement.query([asked])?;
    let mut gone = Vec::new();
    while let Some(row) = rows.next()? {
        let at: i64 = row.get(0)?;
        let digest = usize::try_from(at)
            .ok()
            .and_then(|at| digests.get(at))
            .ok_or_else(|| {
                StoreError::corrupt("restore_blobs", "digest", "a digest asked of none given")
            })?;
        gone.push((*digest).clone());
    }
    Ok(gone)
}

/// The contents a folder may let go now, at most `limit`, by digest: no path of
/// its latest state holds it, no kept restore point of the folder needs it, and
/// it was released before the oldest restore point still open on the folder was
/// taken, so a content an open restore point found, and another session's close
/// let go of, is never removed under it. Expiry applies it;
/// the restore store re-judges each under the writer before it removes one
/// ([`crate::restore::RestoreStore::remove_contents`]).
///
/// # Errors
///
/// Returns the store's error if the rows cannot be read.
pub fn removable_contents(
    connection: &Connection,
    workspace_id: WorkspaceId,
    limit: usize,
) -> StoreResult<Vec<ContentDigest>> {
    let mut statement =
        connection.prepare(&format!("{REMOVABLE_ALL} ORDER BY c.digest LIMIT ?2"))?;
    let found: Vec<String> = statement
        .query_map(
            params![
                workspace_id.to_string(),
                i64::try_from(limit).unwrap_or(i64::MAX)
            ],
            |row| row.get(0),
        )?
        .collect::<Result<_, _>>()?;
    found
        .iter()
        .map(|raw| digest_from_sql(CONTENTS, "digest", raw))
        .collect()
}

/// Whether `digest` is still one the folder may let go, judged inside the
/// writer's transaction as [`removable_contents`] judges it.
pub(crate) fn content_removable(
    tx: &Transaction<'_>,
    workspace_id: WorkspaceId,
    digest: &ContentDigest,
) -> StoreResult<bool> {
    Ok(tx
        .query_row(
            &format!("{REMOVABLE_ALL} AND c.digest = ?2"),
            params![workspace_id.to_string(), digest.to_string()],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// The rule of [`removable_contents`]: held by no path, needed by no kept
/// restore point of the folder, released before the oldest open one was
/// taken (its opening scan's place in the sequence), or at any time when
/// none is open. Held by no path is `released_seq` present, which the
/// table holds exactly when `holders` is 0: a held content's is `NULL`,
/// which no comparison passes, so the release's own comparison below is
/// the rule's first half.
const REMOVABLE_ALL: &str = "SELECT c.digest FROM restore_contents c
     WHERE c.workspace_id = ?1
       AND NOT EXISTS (
           SELECT 1 FROM restore_point_contents pc
           JOIN restore_points p ON p.id = pc.restore_point_id
           WHERE pc.digest = c.digest AND p.workspace_id = c.workspace_id
             AND p.status <> 'EXPIRED')
       AND c.released_seq < COALESCE(
           (SELECT MIN(s.seq) FROM restore_points p
            JOIN workspace_scans s ON s.id = p.opened_scan_id
            WHERE p.workspace_id = c.workspace_id AND p.status = 'OPEN'),
           9223372036854775807)";

/// Remove what a folder holds of `digest`, its `restore_contents` row,
/// inside the writer's transaction.
pub(crate) fn remove_content_row(
    tx: &Transaction<'_>,
    workspace_id: WorkspaceId,
    digest: &ContentDigest,
) -> StoreResult<bool> {
    Ok(tx.execute(
        "DELETE FROM restore_contents WHERE workspace_id = ?1 AND digest = ?2",
        params![workspace_id.to_string(), digest.to_string()],
    )? > 0)
}

/// A folder's scans in their sequence, from `from` on.
///
/// # Errors
///
/// As [`blob`].
pub fn scans_for_folder(
    connection: &Connection,
    workspace_id: WorkspaceId,
    from: u64,
) -> StoreResult<Vec<WorkspaceScan>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {SCAN_COLUMNS} FROM workspace_scans
         WHERE workspace_id = ?1 AND seq >= ?2 ORDER BY seq"
    ))?;
    let mut rows = statement.query(params![
        workspace_id.to_string(),
        u64_to_sql(SCANS, "seq", from)?
    ])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(scan_from_row(row)?);
    }
    Ok(out)
}

/// A folder's scan at its place `seq` in the sequence.
///
/// # Errors
///
/// As [`blob`].
pub fn scan_at(
    connection: &Connection,
    workspace_id: WorkspaceId,
    seq: u64,
) -> StoreResult<Option<WorkspaceScan>> {
    connection
        .query_row(
            &format!(
                "SELECT {SCAN_COLUMNS} FROM workspace_scans WHERE workspace_id = ?1 AND seq = ?2"
            ),
            params![workspace_id.to_string(), u64_to_sql(SCANS, "seq", seq)?],
            |row| Ok(scan_from_row(row)),
        )
        .optional()?
        .transpose()
}

/// A folder's latest scan, the last of its sequence.
///
/// # Errors
///
/// As [`blob`].
pub fn latest_scan(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> StoreResult<Option<WorkspaceScan>> {
    connection
        .query_row(
            &format!(
                "SELECT {SCAN_COLUMNS} FROM workspace_scans WHERE workspace_id = ?1
                 ORDER BY seq DESC LIMIT 1"
            ),
            [workspace_id.to_string()],
            |row| Ok(scan_from_row(row)),
        )
        .optional()?
        .transpose()
}

/// The latest scan of a folder at or before `seq` whose state is whole and
/// kept: where reading the state at `seq` starts.
///
/// # Errors
///
/// As [`blob`].
pub fn whole_at_or_before(
    connection: &Connection,
    workspace_id: WorkspaceId,
    seq: u64,
) -> StoreResult<Option<WorkspaceScan>> {
    connection
        .query_row(
            &format!(
                "SELECT {SCAN_COLUMNS} FROM workspace_scans
                 WHERE workspace_id = ?1 AND seq <= ?2 AND whole = 1
                   AND status = 'KEPT' AND state_digest IS NOT NULL
                 ORDER BY seq DESC LIMIT 1"
            ),
            params![workspace_id.to_string(), u64_to_sql(SCANS, "seq", seq)?],
            |row| Ok(scan_from_row(row)),
        )
        .optional()?
        .transpose()
}

/// The latest scan of a folder that stored a state still kept: where its
/// latest state is read, and the start of what expiry keeps where no restore
/// point of the folder is open.
///
/// # Errors
///
/// As [`blob`].
pub fn latest_stored_scan(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> StoreResult<Option<WorkspaceScan>> {
    connection
        .query_row(
            &format!(
                "SELECT {SCAN_COLUMNS} FROM workspace_scans
                 WHERE workspace_id = ?1 AND status = 'KEPT' AND state_digest IS NOT NULL
                 ORDER BY seq DESC LIMIT 1"
            ),
            [workspace_id.to_string()],
            |row| Ok(scan_from_row(row)),
        )
        .optional()?
        .transpose()
}

/// Every restore point of a folder, of every session and state, oldest
/// first: what retention judges.
///
/// # Errors
///
/// As [`blob`].
pub fn points_in_folder(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> StoreResult<Vec<RestorePoint>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {POINT_COLUMNS} FROM restore_points WHERE workspace_id = ?1
         ORDER BY taken_at, id"
    ))?;
    let mut rows = statement.query([workspace_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(point_from_row(row)?);
    }
    Ok(out)
}

/// Every folder the restore store holds anything of, a scan, a content or
/// a restore point, by its root workspace: what a host's start passes over
/// for expiry.
///
/// # Errors
///
/// As [`blob`].
pub fn restore_folders(connection: &Connection) -> StoreResult<Vec<WorkspaceId>> {
    let mut statement = connection.prepare(
        "SELECT workspace_id FROM workspace_scans
         UNION SELECT workspace_id FROM restore_contents
         UNION SELECT workspace_id FROM restore_points
         ORDER BY 1",
    )?;
    let found: Vec<String> = statement
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    found
        .iter()
        .map(|raw| id_from_sql(SCANS, "workspace_id", raw))
        .collect()
}

/// Every blob row no row of the restore store names, by digest, with when
/// it was stored: a batch's rows a killed scan left, or a scan's still
/// being written, named only by its last commit. Only the orphans' removal at a
/// host's start reads it, past the grace.
///
/// # Errors
///
/// As [`blob`].
pub fn unnamed_blobs(connection: &Connection) -> StoreResult<Vec<(ContentDigest, Timestamp)>> {
    let mut statement = connection.prepare(
        "SELECT b.digest, b.stored_at FROM restore_blobs b
         WHERE NOT EXISTS (SELECT 1 FROM restore_contents c WHERE c.digest = b.digest)
           AND NOT EXISTS (SELECT 1 FROM restore_point_contents pc WHERE pc.digest = b.digest)
           AND NOT EXISTS (SELECT 1 FROM workspace_scans s WHERE s.state_digest = b.digest)
           AND NOT EXISTS (SELECT 1 FROM restore_points p WHERE p.changes_digest = b.digest)
         ORDER BY b.digest",
    )?;
    let found: Vec<(String, String)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    found
        .iter()
        .map(|(digest, at)| {
            Ok((
                digest_from_sql(BLOBS, "digest", digest)?,
                timestamp_from_sql(BLOBS, "stored_at", at)?,
            ))
        })
        .collect()
}

/// A restore point's close, set once from `OPEN`: the scan that closed it and
/// how, its changes counted by kind and by writer, its change list in the
/// restore store, the contents that list needs, which `restore_point_contents`
/// names, and the sessions whose turns overlapped its span. Commits with
/// `workspace.restore_point.closed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePointClose {
    /// The restore point.
    pub point_id: RestorePointId,
    /// The scan that closed it.
    pub closed_scan_id: WorkspaceScanId,
    /// How it closed.
    pub closed_by: RestorePointClosedBy,
    /// When.
    pub closed_at: Timestamp,
    /// How much of the folder its closing scan held; never more than its
    /// opening scan's, since a change neither reached is not one.
    pub coverage: RestoreCoverage,
    /// Its changes counted.
    pub changes: ChangeCounts,
    /// Its change list, absent when it changed nothing.
    pub changes_digest: Option<ContentDigest>,
    /// Each content the change list's found entries hold, which undoing it
    /// needs.
    pub needs: Vec<ContentDigest>,
    /// The other sessions whose turns ran in the folder during the span.
    pub overlapped_session_ids: Vec<SessionId>,
}

/// Close an open restore point, validated whole first, and record what its
/// change list needs.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for a restore point not stored,
/// [`StoreError::InvalidTransition`] for one not open, and
/// [`StoreError::Domain`] for a close that does not hold together.
pub(crate) fn close_point(tx: &Transaction<'_>, close: &RestorePointClose) -> StoreResult<()> {
    let Some(mut closed) = point(tx, close.point_id)? else {
        return Err(StoreError::NotFound {
            entity: "restore point",
            id: close.point_id.to_string(),
        });
    };
    if closed.status != RestorePointStatus::Open {
        return Err(StoreError::InvalidTransition {
            entity: "restore point",
            id: close.point_id.to_string(),
            actual: format!("{:?}", closed.status),
            target: "closed",
        });
    }
    if close.changes_digest.is_none() && !close.needs.is_empty() {
        return Err(StoreError::Domain(
            oath_core::error::DomainError::Malformed {
                field: "restore_point.changes_digest",
                reason: "a span whose change list needs content keeps its change list",
            },
        ));
    }
    closed.status = RestorePointStatus::Closed;
    closed.closed_scan_id = Some(close.closed_scan_id);
    closed.closed_by = Some(close.closed_by);
    closed.closed_at = Some(close.closed_at);
    closed.coverage = closed.coverage.max(close.coverage);
    closed.changes = Some(close.changes.clone());
    closed.changes_digest = close.changes_digest.clone();
    closed.overlapped_session_ids = close.overlapped_session_ids.clone();
    closed.validate()?;
    tx.execute(
        "UPDATE restore_points SET status = 'CLOSED', closed_scan_id = ?2, closed_by = ?3,
             closed_at = ?4, coverage = ?5, changes = ?6, changes_digest = ?7,
             overlapped_session_ids = ?8
         WHERE id = ?1 AND status = 'OPEN'",
        params![
            close.point_id.to_string(),
            close.closed_scan_id.to_string(),
            enum_to_sql(&close.closed_by)?,
            close.closed_at.to_rfc3339(),
            enum_to_sql(&closed.coverage)?,
            json_to_sql(POINTS, "changes", &close.changes)?,
            close.changes_digest.as_ref().map(ToString::to_string),
            json_to_sql(
                POINTS,
                "overlapped_session_ids",
                &close.overlapped_session_ids
            )?,
        ],
    )?;
    insert_point_contents(tx, close.point_id, &close.needs)
}

/// The open restore points of a folder, oldest first.
///
/// # Errors
///
/// As [`blob`].
pub fn open_points(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> StoreResult<Vec<RestorePoint>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {POINT_COLUMNS} FROM restore_points
         WHERE workspace_id = ?1 AND status = 'OPEN' ORDER BY taken_at, id"
    ))?;
    let mut rows = statement.query([workspace_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(point_from_row(row)?);
    }
    Ok(out)
}

/// Every restore point still open, in any folder, oldest first: what a
/// host's start reads at its step 8, closing a turn's span's and passing by a
/// restore's own, which only the settling of its restore's journal closes.
///
/// # Errors
///
/// As [`blob`].
pub fn all_open_points(connection: &Connection) -> StoreResult<Vec<RestorePoint>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {POINT_COLUMNS} FROM restore_points WHERE status = 'OPEN' ORDER BY taken_at, id"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(point_from_row(row)?);
    }
    Ok(out)
}

/// Whether a restore journal of the folder whose root workspace is
/// `workspace_id`, or of a recorded folder that holds it or that it holds,
/// is still unsettled, neither `COMPLETED` nor `ROLLED_BACK`: its folder
/// may be half written, and a host's start closes no restore point there
/// until the journal is settled.
///
/// # Errors
///
/// As [`blob`].
pub fn unsettled_journal_in(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> StoreResult<bool> {
    let mut folders = super::instruction::overlapping_folders(connection, workspace_id)?;
    folders.push(workspace_id);
    let among = folders
        .iter()
        .map(|folder| format!("'{folder}'"))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(connection
        .query_row(
            &format!(
                "SELECT 1 FROM restore_journals WHERE workspace_id IN ({among})
                   AND status NOT IN ('COMPLETED', 'ROLLED_BACK') LIMIT 1"
            ),
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// The ledger position of what caused `point_id`'s
/// `workspace.restore_point.taken`, its span's `turn.started` or
/// `turn.resumed`: committed before the scan that took the point began, so
/// a span judged from it holds everything the scan's own start would, and
/// more (the bound a host's start judges a point it closes by). `None` where
/// neither event can be read.
///
/// # Errors
///
/// As [`blob`].
pub fn opened_after(
    connection: &Connection,
    point_id: RestorePointId,
) -> StoreResult<Option<oath_core::event::GlobalSeq>> {
    let seq: Option<i64> = connection
        .query_row(
            "SELECT c.global_seq FROM events t JOIN events c ON c.id = t.causation_id
             WHERE t.type = 'workspace.restore_point.taken'
               AND json_extract(t.payload, '$.restore_point_id') = ?1
             LIMIT 1",
            [point_id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    Ok(seq
        .and_then(|seq| u64::try_from(seq).ok())
        .map(oath_core::event::GlobalSeq::new))
}

/// A session's restore points, each with the ledger position of its
/// `workspace.restore_point.taken`, in that order: the spans of the
/// session's line, as a plan reads them against a fork's cut and a
/// checkpoint's. A point whose taking cannot be read has no position, and the
/// caller refuses to plan through it.
///
/// # Errors
///
/// As [`blob`].
pub fn points_taken_in_session(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Vec<(RestorePoint, Option<oath_core::event::GlobalSeq>)>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {POINT_COLUMNS},
                (SELECT e.global_seq FROM events e
                 WHERE e.type = 'workspace.restore_point.taken'
                   AND json_extract(e.payload, '$.restore_point_id') = restore_points.id
                 LIMIT 1)
         FROM restore_points WHERE session_id = ?1"
    ))?;
    let mut rows = statement.query([session_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let seq: Option<i64> = row.get(18)?;
        out.push((
            point_from_row(row)?,
            seq.and_then(|seq| u64::try_from(seq).ok())
                .map(oath_core::event::GlobalSeq::new),
        ));
    }
    out.sort_by_key(|(point, seq)| (seq.is_none(), *seq, point.taken_at, point.id));
    Ok(out)
}

/// One operation of a turn, as a plan reads what cannot be undone: its tool,
/// the capabilities it was authorized for, and whether it started, so had an
/// effect at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnOperation {
    /// The operation.
    pub operation_id: oath_core::ids::OperationId,
    /// Its tool, as the model or the code asked for it; its kind where no
    /// call names it.
    pub tool: String,
    /// The capabilities its `operation.authorized` names.
    pub capabilities: Vec<String>,
    /// Whether it started.
    pub started: bool,
}

/// Every operation authorized in `turn_id`, in the order of its
/// authorization (`operation.authorized`, which names its turn).
///
/// # Errors
///
/// As [`blob`], and [`StoreError::CorruptRow`] for a payload that cannot be
/// decoded.
pub fn turn_operations(
    connection: &Connection,
    turn_id: TurnId,
) -> StoreResult<Vec<TurnOperation>> {
    let mut statement = connection.prepare(
        "SELECT a.payload,
                (SELECT json_extract(c.payload, '$.tool_name') FROM events c
                 WHERE c.type = 'tool.call.requested'
                   AND json_extract(c.payload, '$.operation_id')
                       = json_extract(a.payload, '$.operation_id')
                 LIMIT 1),
                (SELECT o.kind FROM operations o
                 WHERE o.id = json_extract(a.payload, '$.operation_id')),
                EXISTS (SELECT 1 FROM events s
                        WHERE s.type = 'operation.started'
                          AND json_extract(s.payload, '$.operation_id')
                              = json_extract(a.payload, '$.operation_id'))
         FROM events a
         WHERE a.type = 'operation.authorized' AND a.turn_id = ?1
         ORDER BY a.global_seq",
    )?;
    let mut rows = statement.query([turn_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let payload: String = row.get(0)?;
        let authorized: oath_core::event::OperationAuthorized = serde_json::from_str(&payload)
            .map_err(|e| StoreError::corrupt("events", "payload", e))?;
        let tool: Option<String> = row.get(1)?;
        let kind: Option<String> = row.get(2)?;
        out.push(TurnOperation {
            operation_id: authorized.operation_id,
            tool: tool.or(kind).unwrap_or_default(),
            capabilities: authorized
                .capabilities
                .iter()
                .map(ToString::to_string)
                .collect(),
            started: row.get(3)?,
        });
    }
    Ok(out)
}

/// Every process still running whose sandbox mounts a folder writable, in
/// the folder whose root workspace is `workspace_id` or in a recorded
/// folder that holds it or that it holds, with the session it is of, by
/// its task or its agent: what a plan names as still running with the
/// folder writable. A process of no session, a plugin's, mounts no workspace
/// and is never among them.
///
/// # Errors
///
/// As [`blob`], and [`StoreError::CorruptRow`] for a sandbox's spec that
/// cannot be decoded.
pub fn writable_processes(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> StoreResult<Vec<(oath_core::ids::ProcessId, Option<SessionId>)>> {
    let mut folders = super::instruction::overlapping_folders(connection, workspace_id)?;
    folders.push(workspace_id);
    let among = folders
        .iter()
        .map(|folder| format!("'{folder}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut statement = connection.prepare(&format!(
        "SELECT p.id, s.spec,
                COALESCE((SELECT t.session_id FROM tasks t WHERE t.id = p.task_id),
                         (SELECT a.session_id FROM agents a WHERE a.id = p.owner_agent_id))
         FROM processes p JOIN sandboxes s ON s.id = p.sandbox_id
         WHERE p.ended_at IS NULL AND s.workspace_id IN ({among})
         ORDER BY p.started_at, p.id"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let spec: oath_core::sandbox::SandboxSpec = serde_json::from_str(&row.get::<_, String>(1)?)
            .map_err(|e| StoreError::corrupt("sandboxes", "spec", e))?;
        let writable = spec.mounts.iter().any(|mount| {
            mount.source == oath_core::sandbox::MountSource::Workspace
                && mount.access == oath_core::sandbox::MountAccess::ReadWrite
        });
        if !writable {
            continue;
        }
        let id: String = row.get(0)?;
        let session: Option<String> = row.get(2)?;
        out.push((
            id_from_sql(POINTS, "process", &id)?,
            opt_id_from_sql::<SessionId>(POINTS, "session", session)?,
        ));
    }
    Ok(out)
}

fn ordinal_to_sql(ordinal: usize) -> StoreResult<i64> {
    i64::try_from(ordinal)
        .map_err(|_| StoreError::corrupt(JOURNALS, "ordinal", format!("{ordinal} is too large")))
}

fn digest_from_sql(
    table: &'static str,
    column: &'static str,
    raw: &str,
) -> StoreResult<ContentDigest> {
    raw.parse()
        .map_err(|e| StoreError::corrupt(table, column, format!("{raw:?}: {e}")))
}

fn opt_digest_from_sql(
    table: &'static str,
    column: &'static str,
    raw: Option<String>,
) -> StoreResult<Option<ContentDigest>> {
    raw.map(|r| digest_from_sql(table, column, &r)).transpose()
}

/// The folders `workspace_id`, and every recorded folder that holds it or
/// that it holds, quoted for an `IN` list.
fn folder_set(connection: &Connection, workspace_id: WorkspaceId) -> StoreResult<String> {
    let mut folders = super::instruction::overlapping_folders(connection, workspace_id)?;
    folders.push(workspace_id);
    Ok(folders
        .iter()
        .map(|folder| format!("'{folder}'"))
        .collect::<Vec<_>>()
        .join(", "))
}

/// The unsettled restore journal of the folder `workspace_id`, or of a
/// recorded folder that holds it or that it holds, `OPEN` or `ROLLING_BACK`,
/// if one is: while it stands, the folder and its overlaps are refused to
/// every turn and prompt and to a further restore.
///
/// # Errors
///
/// As [`blob`].
pub fn unsettled_journal_of(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> StoreResult<Option<RestoreJournal>> {
    let among = folder_set(connection, workspace_id)?;
    let id: Option<String> = connection
        .query_row(
            &format!(
                "SELECT id FROM restore_journals WHERE workspace_id IN ({among})
                   AND status IN ('OPEN', 'ROLLING_BACK') ORDER BY started_at, id LIMIT 1"
            ),
            [],
            |row| row.get(0),
        )
        .optional()?;
    match id {
        Some(id) => journal(connection, id_from_sql(JOURNALS, "id", &id)?),
        None => Ok(None),
    }
}

/// A root turn running in the folder `workspace_id`, or in a recorded
/// folder that holds it or that it holds: its span's agent may be writing,
/// and no restore is made there. The first such turn, with its session.
///
/// # Errors
///
/// As [`blob`].
pub fn turn_running_in(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> StoreResult<Option<(SessionId, TurnId)>> {
    let among = folder_set(connection, workspace_id)?;
    let found: Option<(String, String)> = connection
        .query_row(
            &format!(
                "SELECT t.session_id, t.id FROM turns t
                 JOIN sessions s ON s.id = t.session_id
                 JOIN agents a ON a.id = s.root_agent_id
                 WHERE t.status = 'RUNNING' AND (t.agent_id IS NULL OR t.agent_id = t.root_agent_id)
                   AND a.workspace_id IN ({among})
                 ORDER BY t.started_at, t.id LIMIT 1"
            ),
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    found
        .map(|(session, turn)| {
            Ok((
                id_from_sql("turns", "session_id", &session)?,
                id_from_sql("turns", "id", &turn)?,
            ))
        })
        .transpose()
}

/// The restore `session_id`'s latest `session.archived` names, where it
/// names one: the restore whose archive learns nothing, and which a
/// rollback of it unarchives (step 9). `None` for a session never archived, or
/// archived by its person.
///
/// # Errors
///
/// As [`blob`].
pub fn archived_by(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Option<RestoreId>> {
    let named: Option<Option<String>> = connection
        .query_row(
            "SELECT json_extract(payload, '$.restore_id') FROM events
             WHERE session_id = ?1 AND type = 'session.archived'
             ORDER BY global_seq DESC LIMIT 1",
            [session_id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    named
        .flatten()
        .map(|id| id_from_sql(JOURNALS, "id", &id))
        .transpose()
}

/// Every session whose conversation `session_id` goes on with by a completed undo or redo, itself not among
/// them: those each archived as it was made, and theirs in turn.
///
/// # Errors
///
/// As [`blob`].
pub fn goes_on_from(connection: &Connection, session_id: SessionId) -> StoreResult<Vec<SessionId>> {
    let mut statement = connection.prepare(
        "SELECT e.session_id FROM restore_journals r
         JOIN events e ON e.type = 'session.archived'
             AND json_extract(e.payload, '$.restore_id') = r.id
         WHERE r.status = 'COMPLETED'
             AND (r.fork_session_id = ?1 OR r.unarchive_session_id = ?1)
         ORDER BY e.global_seq",
    )?;
    let mut found = vec![session_id];
    let mut next = 0;
    while let Some(at) = found.get(next).copied() {
        next += 1;
        let mut rows = statement.query([at.to_string()])?;
        while let Some(row) = rows.next()? {
            let raw: Option<String> = column(row, 0)?;
            let Some(raw) = raw else { continue };
            let one = id_from_sql::<SessionId>(JOURNALS, "session_id", &raw)?;
            if !found.contains(&one) {
                found.push(one);
            }
        }
    }
    found.remove(0);
    Ok(found)
}

/// The undo whose fork `session_id` is, if it is one: the restore a fork's
/// first turn is told. A fork is made only by its undo's completion, so the
/// journal is `COMPLETED` wherever the session exists.
///
/// # Errors
///
/// As [`blob`].
pub fn forked_by(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Option<RestoreJournal>> {
    let id: Option<String> = connection
        .query_row(
            "SELECT id FROM restore_journals WHERE fork_session_id = ?1
             ORDER BY started_at, id LIMIT 1",
            [session_id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    match id {
        Some(id) => journal(connection, id_from_sql(JOURNALS, "id", &id)?),
        None => Ok(None),
    }
}

/// Where a session's conversation continues, once a restore archived it
/// (`continued_in?`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Continuation {
    /// The session that continues it.
    In(SessionId),
    /// A session reached on the way was deleted, so where it continues is
    /// not known: the listing says which.
    Deleted(SessionId),
}

/// Where `session_id`'s conversation continues, defined exactly: start at the
/// session; while it is archived and its latest `session.archived` names a
/// `COMPLETED` restore, step to the session that restore continued in (an
/// undo's fork, or the original a redo brought back); stop at the first session
/// no completed restore archived, which is the answer. `None` for a session no
/// completed restore archived, and for one that is not there;
/// [`Continuation::Deleted`] when a session reached on the way was deleted. A
/// line that comes back to a session it passed, which no host's restores make,
/// is `None`, failing closed rather than naming a session that does not
/// continue it.
///
/// # Errors
///
/// As [`blob`].
pub fn continued_in(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Option<Continuation>> {
    let mut seen = vec![session_id];
    let mut at = session_id;
    loop {
        let Some(session) = super::session::get(connection, at)? else {
            return Ok((at != session_id).then_some(Continuation::Deleted(at)));
        };
        if session.status != oath_core::session::SessionStatus::Archived {
            break;
        }
        let Some(restore_id) = archived_by(connection, at)? else {
            break;
        };
        let Some(restore) = journal(connection, restore_id)? else {
            break;
        };
        if restore.status != RestoreJournalStatus::Completed {
            break;
        }
        let next = if restore.is_redo() {
            restore.unarchive_session_id
        } else {
            restore.fork_session_id
        };
        let Some(next) = next else {
            break;
        };
        if seen.contains(&next) {
            return Ok(None);
        }
        seen.push(next);
        at = next;
    }
    Ok((at != session_id).then_some(Continuation::In(at)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::artifact::DigestAlgorithm;

    fn store() -> Connection {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "foreign_keys", "ON")
            .unwrap();
        crate::migration::apply_all(&connection).unwrap();
        connection
            .execute(
                "INSERT INTO workspaces (id, backend, host_path, mode, status, created_at)
                 VALUES (?1, 'HOST_DIRECTORY', '/home/user/project', 'LIVE_RW', 'READY',
                         '2026-11-04T00:00:00Z')",
                [folder().to_string()],
            )
            .unwrap();
        connection
    }

    fn folder() -> WorkspaceId {
        "workspace_01920000-0000-7000-8000-000000000001"
            .parse()
            .unwrap()
    }

    fn digest(byte: u8) -> ContentDigest {
        ContentDigest::new(DigestAlgorithm::Blake3, vec![byte; 32]).unwrap()
    }

    fn a_blob(byte: u8) -> RestoreBlob {
        RestoreBlob {
            digest: digest(byte),
            size: 100,
            stored_size: 40,
            compression: Compression::Zstd,
            stored_at: Timestamp::parse_rfc3339("2026-11-04T00:00:00Z").unwrap(),
        }
    }

    // A blob's row is one per digest, read back as written, and what a folder
    // holds of a content names a blob that is stored, once per folder and
    // digest.
    #[test]
    fn a_restore_blob_and_what_a_folder_holds_of_it_read_back_once_per_digest() {
        let mut connection = store();
        let tx = connection.transaction().unwrap();
        insert_blob(&tx, &a_blob(1)).unwrap();
        assert!(matches!(
            insert_blob(&tx, &a_blob(1)),
            Err(StoreError::AlreadyExists { .. })
        ));
        let held = RestoreContent {
            workspace_id: folder(),
            digest: digest(1),
            holders: 2,
            released_seq: None,
        };
        insert_content(&tx, &held).unwrap();
        assert!(matches!(
            insert_content(&tx, &held),
            Err(StoreError::AlreadyExists { .. })
        ));
        let released = RestoreContent {
            digest: digest(2),
            holders: 0,
            released_seq: Some(7),
            ..held.clone()
        };
        assert!(
            insert_content(&tx, &released).is_err(),
            "no content names a blob that is not stored"
        );
        insert_blob(&tx, &a_blob(2)).unwrap();
        insert_content(&tx, &released).unwrap();
        tx.commit().unwrap();
        assert_eq!(blob(&connection, &digest(1)).unwrap(), Some(a_blob(1)));
        assert_eq!(blob(&connection, &digest(3)).unwrap(), None);
        assert_eq!(
            content(&connection, folder(), &digest(1)).unwrap(),
            Some(held)
        );
        assert_eq!(
            content(&connection, folder(), &digest(2)).unwrap(),
            Some(released)
        );
        // A compression outside the artifact store's own is never stored.
        assert!(
            connection
                .execute(
                    "UPDATE restore_blobs SET compression = 'gzip' WHERE digest = ?1",
                    [digest(1).to_string()],
                )
                .is_err()
        );
    }

    // What a closed restore point's change list needs is recorded once per
    // content, each a blob that is stored.
    #[test]
    fn a_restore_points_contents_are_stored_blobs_each_named_once() {
        let mut connection = store();
        let point: RestorePointId = "restore_point_01920000-0000-7000-8000-000000000002"
            .parse()
            .unwrap();
        // The restore point itself, planted with references unchecked: its
        // own record's rules are the integration tests'.
        connection
            .pragma_update(None, "foreign_keys", "OFF")
            .unwrap();
        connection
            .execute(
                "INSERT INTO restore_points (id, workspace_id, session_id, turn_id, reason,
                     status, coverage, opened_scan_id, closed_scan_id, closed_by, changes,
                     taken_at, closed_at)
                 VALUES (?1, ?2, 'session_x', 'turn_x', 'TURN_RESUMED', 'CLOSED', 'WHOLE',
                         'scan_a', 'scan_b', 'ENDED', '{}', '2026-11-04T00:00:00Z',
                         '2026-11-04T00:00:01Z')",
                [point.to_string(), folder().to_string()],
            )
            .unwrap();
        connection
            .pragma_update(None, "foreign_keys", "ON")
            .unwrap();
        let tx = connection.transaction().unwrap();
        insert_blob(&tx, &a_blob(1)).unwrap();
        insert_blob(&tx, &a_blob(2)).unwrap();
        assert!(
            insert_point_contents(&tx, point, &[digest(9)]).is_err(),
            "a content that is not stored"
        );
        insert_point_contents(&tx, point, &[digest(2), digest(1), digest(2)]).unwrap();
        tx.commit().unwrap();
        assert_eq!(
            point_contents(&connection, point).unwrap(),
            vec![digest(1), digest(2)]
        );
    }
}
