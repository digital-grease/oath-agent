//! The change-set and publish-journal store.
//!
//! Owns `workspace_changesets`, `workspace_file_changes`,
//! `workspace_changeset_tests`, `publish_journals` and
//! `publish_journal_backups`.
//!
//! It also owns `changeset_verifications`, every verifier's verdict.
//!
//! A change set is immutable once inserted except for its status and the
//! revision its last pass pinned, and every status move here is a conditional
//! update from the states it may leave, so two writers racing to publish,
//! reject or conflict one change set cannot both succeed. A journal is inserted
//! with every backup, before any file changes, and closed once.

use rusqlite::{Connection, Transaction, params};

use oath_core::Timestamp;
use oath_core::artifact::ContentDigest;
use oath_core::ids::{
    AgentId, AgentResultId, ArtifactId, ChangeSetId, ChangeSetVerificationId, OperationId,
    ProcessId, PublishJournalId, WorkspaceId,
};
use oath_core::workspace::{
    ChangeSetStatus, ChangeSetVerification, FileChange, PublishBackup, PublishJournal,
    PublishJournalStatus, Verdict, VerificationEvidence, WorkspaceChangeSet,
};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "workspace_changesets";
const ENTITY: &str = "change set";
const JOURNAL_TABLE: &str = "publish_journals";
const JOURNAL_ENTITY: &str = "publish journal";

/// Record a change set with its file changes and test artifacts.
///
/// # Errors
///
/// Returns [`StoreError::Domain`] for a change set that names a path twice or
/// holds a bad change, [`StoreError::AlreadyExists`] if it is stored, and
/// [`StoreError::MissingReference`] if a workspace or artifact it names is not.
pub(crate) fn insert(tx: &Transaction<'_>, changeset: &WorkspaceChangeSet) -> StoreResult<()> {
    changeset.validate()?;
    let id = changeset.id.to_string();
    tx.execute(
        "INSERT INTO workspace_changesets
             (id, source_workspace_id, target_workspace_id, base_ref, diff_artifact_id,
              status, created_at, reviewed_revision, excluded_paths)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            &id,
            changeset.source_workspace_id.to_string(),
            changeset.target_workspace_id.to_string(),
            changeset.base_ref,
            changeset.diff_artifact_id.to_string(),
            enum_to_sql(&changeset.status)?,
            changeset.created_at.to_rfc3339(),
            changeset.reviewed_revision,
            json_to_sql(TABLE, "excluded_paths", &changeset.excluded_paths)?,
        ],
    )
    .map_err(|e| classify_insert_error(ENTITY, id.clone(), e))?;
    for change in &changeset.file_changes {
        tx.execute(
            "INSERT INTO workspace_file_changes
                 (changeset_id, path, kind, base_hash, target_hash, executable,
                  content_artifact_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &id,
                change.path,
                enum_to_sql(&change.kind)?,
                change.base_hash.as_ref().map(ToString::to_string),
                change.target_hash.as_ref().map(ToString::to_string),
                change.executable,
                change.content_artifact_id.map(|a| a.to_string()),
            ],
        )
        .map_err(|e| classify_insert_error(ENTITY, id.clone(), e))?;
    }
    for (position, artifact) in changeset.test_artifact_ids.iter().enumerate() {
        tx.execute(
            "INSERT INTO workspace_changeset_tests (changeset_id, position, artifact_id)
             VALUES (?1, ?2, ?3)",
            params![
                &id,
                i64::try_from(position).unwrap_or(i64::MAX),
                artifact.to_string()
            ],
        )
        .map_err(|e| classify_insert_error(ENTITY, id.clone(), e))?;
    }
    Ok(())
}

/// Read one change set, its file changes in path order.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(
    connection: &Connection,
    changeset_id: ChangeSetId,
) -> StoreResult<Option<WorkspaceChangeSet>> {
    let id = changeset_id.to_string();
    let mut statement = connection.prepare(
        "SELECT id, source_workspace_id, target_workspace_id, base_ref, diff_artifact_id,
                status, created_at, reviewed_revision, excluded_paths
         FROM workspace_changesets WHERE id = ?1",
    )?;
    let mut rows = statement.query([&id])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let mut changeset = WorkspaceChangeSet {
        id: id_from_sql::<ChangeSetId>(TABLE, "id", &column::<String>(row, 0)?)?,
        source_workspace_id: id_from_sql::<WorkspaceId>(
            TABLE,
            "source_workspace_id",
            &column::<String>(row, 1)?,
        )?,
        target_workspace_id: id_from_sql::<WorkspaceId>(
            TABLE,
            "target_workspace_id",
            &column::<String>(row, 2)?,
        )?,
        base_ref: column(row, 3)?,
        diff_artifact_id: id_from_sql::<ArtifactId>(
            TABLE,
            "diff_artifact_id",
            &column::<String>(row, 4)?,
        )?,
        file_changes: Vec::new(),
        test_artifact_ids: Vec::new(),
        status: enum_from_sql(TABLE, "status", &column::<String>(row, 5)?)?,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 6)?)?,
        reviewed_revision: opt_text(row, 7)?,
        excluded_paths: json_from_sql(TABLE, "excluded_paths", &column::<String>(row, 8)?)?,
    };
    drop(rows);
    changeset.file_changes = file_changes(connection, &id)?;
    let mut tests = connection.prepare(
        "SELECT artifact_id FROM workspace_changeset_tests
         WHERE changeset_id = ?1 ORDER BY position",
    )?;
    let mut rows = tests.query([&id])?;
    while let Some(row) = rows.next()? {
        changeset.test_artifact_ids.push(id_from_sql::<ArtifactId>(
            "workspace_changeset_tests",
            "artifact_id",
            &column::<String>(row, 0)?,
        )?);
    }
    changeset
        .validate()
        .map_err(|e| StoreError::corrupt(TABLE, "id", e))?;
    Ok(Some(changeset))
}

fn file_changes(connection: &Connection, changeset_id: &str) -> StoreResult<Vec<FileChange>> {
    const FILES: &str = "workspace_file_changes";
    let digest = |raw: Option<String>, name| {
        raw.map(|raw| {
            raw.parse::<ContentDigest>()
                .map_err(|e| StoreError::corrupt(FILES, name, e))
        })
        .transpose()
    };
    let mut statement = connection.prepare(
        "SELECT path, kind, base_hash, target_hash, executable, content_artifact_id
         FROM workspace_file_changes WHERE changeset_id = ?1 ORDER BY path",
    )?;
    let mut rows = statement.query([changeset_id])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(FileChange {
            path: column(row, 0)?,
            kind: enum_from_sql(FILES, "kind", &column::<String>(row, 1)?)?,
            base_hash: digest(opt_text(row, 2)?, "base_hash")?,
            target_hash: digest(opt_text(row, 3)?, "target_hash")?,
            executable: column(row, 4)?,
            content_artifact_id: opt_id_from_sql::<ArtifactId>(
                FILES,
                "content_artifact_id",
                opt_text(row, 5)?,
            )?,
        });
    }
    Ok(out)
}

/// Move a change set from one of `from` to `to`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown change set and
/// [`StoreError::InvalidTransition`] if it is not in one of `from`.
pub(crate) fn transition(
    tx: &Transaction<'_>,
    changeset_id: ChangeSetId,
    from: &[ChangeSetStatus],
    to: ChangeSetStatus,
    target: &'static str,
) -> StoreResult<()> {
    let id = changeset_id.to_string();
    let current: Option<String> = tx
        .query_row(
            "SELECT status FROM workspace_changesets WHERE id = ?1",
            [&id],
            |row| row.get(0),
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    let Some(current) = current else {
        return Err(StoreError::NotFound { entity: ENTITY, id });
    };
    let status: ChangeSetStatus = enum_from_sql(TABLE, "status", &current)?;
    if !from.contains(&status) {
        return Err(StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual: current,
            target,
        });
    }
    let changed = tx.execute(
        "UPDATE workspace_changesets SET status = ?1 WHERE id = ?2 AND status = ?3",
        params![enum_to_sql(&to)?, &id, current],
    )?;
    debug_assert_eq!(changed, 1, "the row was read in this transaction");
    Ok(())
}

/// The change sets made in `source_workspace_id`, oldest first: a child's
/// view yields at most one, made when its task completed.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_for_source(
    connection: &Connection,
    source_workspace_id: WorkspaceId,
) -> StoreResult<Vec<WorkspaceChangeSet>> {
    let ids: Vec<String> = {
        let mut statement = connection.prepare(
            "SELECT id FROM workspace_changesets WHERE source_workspace_id = ?1
             ORDER BY created_at, rowid",
        )?;
        let rows = statement.query_map([source_workspace_id.to_string()], |row| row.get(0))?;
        rows.collect::<Result<_, _>>()?
    };
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let id = id_from_sql::<ChangeSetId>(TABLE, "id", &id)?;
        if let Some(changeset) = get(connection, id)? {
            out.push(changeset);
        }
    }
    Ok(out)
}

const VERIFICATIONS: &str = "changeset_verifications";

/// Record a verifier's verdict. Commits with `changeset.verified` and the
/// verifier's result.
///
/// A pass moves a `CREATED` or `REVIEWED` change set to `REVIEWED` and pins
/// the verdict's revision; on a change set rejected, conflicted, publishing
/// or published meanwhile it is recorded and changes nothing, and so is a
/// fail, whatever the status.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown change set,
/// [`StoreError::AlreadyExists`] if the verdict or a verdict from the same
/// result is stored, and [`StoreError::MissingReference`] if the verifier or
/// its result is not.
pub(crate) fn record_verification(
    tx: &Transaction<'_>,
    verification: &ChangeSetVerification,
) -> StoreResult<()> {
    let changeset = verification.changeset_id.to_string();
    let status: Option<String> = tx
        .query_row(
            "SELECT status FROM workspace_changesets WHERE id = ?1",
            [&changeset],
            |row| row.get(0),
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    let Some(status) = status else {
        return Err(StoreError::NotFound {
            entity: ENTITY,
            id: changeset,
        });
    };
    let id = verification.id.to_string();
    tx.execute(
        "INSERT INTO changeset_verifications
             (id, changeset_id, verifier_agent_id, result_id, verdict, target_revision,
              created_at, program_task_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            &id,
            &changeset,
            verification.verifier_agent_id.to_string(),
            verification.result_id.to_string(),
            enum_to_sql(&verification.verdict)?,
            verification.target_revision,
            verification.created_at.to_rfc3339(),
            verification.program_task_id.map(|id| id.to_string()),
        ],
    )
    .map_err(|e| classify_insert_error("change-set verification", id.clone(), e))?;
    // What the host found of its checks, in the same commit.
    for evidence in &verification.evidence {
        tx.execute(
            "INSERT INTO changeset_verification_evidence
                 (verification_id, check_index, operation_id, process_id, exit_code,
                  stdout_artifact_id, stderr_artifact_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &id,
                evidence.check,
                evidence.operation_id.to_string(),
                evidence.process_id.to_string(),
                evidence.exit_code,
                evidence.stdout_artifact_id.map(|a| a.to_string()),
                evidence.stderr_artifact_id.map(|a| a.to_string()),
            ],
        )
        .map_err(|e| classify_insert_error("verification evidence", id.clone(), e))?;
    }
    let status: ChangeSetStatus = enum_from_sql(TABLE, "status", &status)?;
    if verification.verdict == Verdict::Pass
        && matches!(status, ChangeSetStatus::Created | ChangeSetStatus::Reviewed)
    {
        tx.execute(
            "UPDATE workspace_changesets SET status = 'REVIEWED', reviewed_revision = ?1
             WHERE id = ?2",
            params![verification.target_revision, &changeset],
        )?;
    }
    Ok(())
}

/// Whose work a change set is: what made it in a view of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Maker {
    /// A child agent.
    Child(Box<oath_core::agent::AgentInstance>),
    /// An agent program, on a task it was given.
    Program(Box<oath_core::program_agent::ProgramTask>),
}

impl Maker {
    /// The child, where one made it.
    #[must_use]
    pub fn agent_id(&self) -> Option<AgentId> {
        match self {
            Self::Child(child) => Some(child.id),
            Self::Program(_) => None,
        }
    }

    /// The program's task, where a program made it.
    #[must_use]
    pub fn program_task_id(&self) -> Option<oath_core::ids::ProgramTaskId> {
        match self {
            Self::Child(_) => None,
            Self::Program(task) => Some(task.id),
        }
    }

    /// The task it was made for.
    #[must_use]
    pub fn task_id(&self) -> oath_core::ids::TaskId {
        match self {
            Self::Child(child) => child.task_id,
            Self::Program(task) => task.task_id,
        }
    }

    /// The agent that delegated that task.
    #[must_use]
    pub fn delegated_by(&self) -> Option<AgentId> {
        match self {
            Self::Child(child) => child.lineage.parent_agent_id,
            Self::Program(task) => Some(task.requested_by_agent_id),
        }
    }

    /// The session it was made in.
    #[must_use]
    pub fn session_id(&self) -> oath_core::ids::SessionId {
        match self {
            Self::Child(child) => child.session_id,
            Self::Program(task) => task.session_id,
        }
    }

    /// Whether its work is over.
    #[must_use]
    pub fn has_ended(&self) -> bool {
        match self {
            Self::Child(child) => child.status.is_terminal(),
            Self::Program(task) => task.ended_at.is_some(),
        }
    }
}

/// Who made `changeset`: the program whose task its view was made for, the last
/// of those that had worked in it by then, or the agent the view is; `None` for
/// one whose view no agent of a delegation made.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn maker(
    connection: &Connection,
    changeset: &WorkspaceChangeSet,
) -> StoreResult<Option<Maker>> {
    let programs = super::program_task::in_view(connection, changeset.source_workspace_id)?;
    if let Some(task) = programs
        .into_iter()
        .rfind(|task| task.created_at <= changeset.created_at)
    {
        return Ok(Some(Maker::Program(Box::new(task))));
    }
    let owner = super::workspace::get(connection, changeset.source_workspace_id)?
        .and_then(|view| view.owner_agent_id);
    Ok(match owner {
        Some(owner) => super::agent::get_agent(connection, owner)?
            .filter(|agent| agent.lineage.depth > 0)
            .map(|agent| Maker::Child(Box::new(agent))),
        None => None,
    })
}

/// Every verdict on a change set, oldest first.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn verifications(
    connection: &Connection,
    changeset_id: ChangeSetId,
) -> StoreResult<Vec<ChangeSetVerification>> {
    let mut statement = connection.prepare(
        "SELECT id, changeset_id, verifier_agent_id, result_id, verdict, target_revision,
                created_at, program_task_id
         FROM changeset_verifications WHERE changeset_id = ?1
         ORDER BY created_at, rowid",
    )?;
    let mut rows = statement.query([changeset_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(ChangeSetVerification {
            id: id_from_sql::<ChangeSetVerificationId>(
                VERIFICATIONS,
                "id",
                &column::<String>(row, 0)?,
            )?,
            changeset_id: id_from_sql::<ChangeSetId>(
                VERIFICATIONS,
                "changeset_id",
                &column::<String>(row, 1)?,
            )?,
            verifier_agent_id: id_from_sql::<AgentId>(
                VERIFICATIONS,
                "verifier_agent_id",
                &column::<String>(row, 2)?,
            )?,
            program_task_id: opt_id_from_sql(VERIFICATIONS, "program_task_id", opt_text(row, 7)?)?,
            result_id: id_from_sql::<AgentResultId>(
                VERIFICATIONS,
                "result_id",
                &column::<String>(row, 3)?,
            )?,
            verdict: enum_from_sql(VERIFICATIONS, "verdict", &column::<String>(row, 4)?)?,
            target_revision: column(row, 5)?,
            evidence: Vec::new(),
            created_at: timestamp_from_sql(
                VERIFICATIONS,
                "created_at",
                &column::<String>(row, 6)?,
            )?,
        });
    }
    for verification in &mut out {
        verification.evidence = evidence(connection, verification.id)?;
    }
    Ok(out)
}

const EVIDENCE: &str = "changeset_verification_evidence";

/// What the host found of one verdict's checks, in the order of its checks.
/// Empty for a verdict with none, which every verdict before migration 0049 is.
fn evidence(
    connection: &Connection,
    verification_id: ChangeSetVerificationId,
) -> StoreResult<Vec<VerificationEvidence>> {
    let mut statement = connection.prepare(
        "SELECT check_index, operation_id, process_id, exit_code, stdout_artifact_id,
                stderr_artifact_id
         FROM changeset_verification_evidence WHERE verification_id = ?1
         ORDER BY check_index",
    )?;
    let mut rows = statement.query([verification_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(VerificationEvidence {
            check: column(row, 0)?,
            operation_id: id_from_sql::<OperationId>(
                EVIDENCE,
                "operation_id",
                &column::<String>(row, 1)?,
            )?,
            process_id: id_from_sql::<ProcessId>(
                EVIDENCE,
                "process_id",
                &column::<String>(row, 2)?,
            )?,
            exit_code: column(row, 3)?,
            stdout_artifact_id: opt_id_from_sql::<ArtifactId>(
                EVIDENCE,
                "stdout_artifact_id",
                column(row, 4)?,
            )?,
            stderr_artifact_id: opt_id_from_sql::<ArtifactId>(
                EVIDENCE,
                "stderr_artifact_id",
                column(row, 5)?,
            )?,
        });
    }
    Ok(out)
}

/// Record a publish journal with every backup.
///
/// # Errors
///
/// Returns [`StoreError::AlreadyExists`] if it is stored or the change set
/// already has an open journal, and [`StoreError::MissingReference`] if a
/// record it names is not stored.
pub(crate) fn insert_journal(tx: &Transaction<'_>, journal: &PublishJournal) -> StoreResult<()> {
    let id = journal.id.to_string();
    if journal.status != PublishJournalStatus::Open || journal.ended_at.is_some() {
        return Err(StoreError::InvalidTransition {
            entity: JOURNAL_ENTITY,
            id,
            actual: enum_to_sql(&journal.status)?,
            target: "OPEN, the only status a journal is written in",
        });
    }
    tx.execute(
        "INSERT INTO publish_journals
             (id, changeset_id, target_workspace_id, operation_id, status, started_at, ended_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
        params![
            &id,
            journal.changeset_id.to_string(),
            journal.target_workspace_id.to_string(),
            journal.operation_id.to_string(),
            enum_to_sql(&journal.status)?,
            journal.started_at.to_rfc3339(),
        ],
    )
    .map_err(|e| classify_insert_error(JOURNAL_ENTITY, id.clone(), e))?;
    for backup in &journal.backups {
        oath_core::workspace::check_workspace_path(&backup.path)?;
        // A mode describes a saved file; with nothing saved there is no file
        // whose permissions a rollback could restore.
        if backup.mode.is_some() && backup.backup_artifact_id.is_none() {
            return Err(oath_core::error::DomainError::Malformed {
                field: "publish_backup.mode",
                reason: "a mode without a backup",
            }
            .into());
        }
        tx.execute(
            "INSERT INTO publish_journal_backups (journal_id, path, backup_artifact_id, mode)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                &id,
                backup.path,
                backup.backup_artifact_id.map(|a| a.to_string()),
                backup.mode
            ],
        )
        .map_err(|e| classify_insert_error(JOURNAL_ENTITY, id.clone(), e))?;
    }
    Ok(())
}

/// Close an open journal as `status`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown journal and
/// [`StoreError::InvalidTransition`] for one already closed or a status that
/// closes nothing.
pub(crate) fn close_journal(
    tx: &Transaction<'_>,
    journal_id: PublishJournalId,
    changeset_id: ChangeSetId,
    status: PublishJournalStatus,
    now: Timestamp,
) -> StoreResult<()> {
    let id = journal_id.to_string();
    if status == PublishJournalStatus::Open {
        return Err(StoreError::InvalidTransition {
            entity: JOURNAL_ENTITY,
            id,
            actual: "OPEN".to_owned(),
            target: "COMPLETED or ROLLED_BACK",
        });
    }
    // Only the change set's own journal: the mutation that closes it names
    // both, and a pair that does not belong together closes nothing.
    let changed = tx.execute(
        "UPDATE publish_journals SET status = ?1, ended_at = ?2
         WHERE id = ?3 AND changeset_id = ?4 AND status = 'OPEN'",
        params![
            enum_to_sql(&status)?,
            now.to_rfc3339(),
            &id,
            changeset_id.to_string()
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    match get_journal(tx, journal_id)? {
        None => Err(StoreError::NotFound {
            entity: JOURNAL_ENTITY,
            id,
        }),
        Some(journal) => Err(StoreError::InvalidTransition {
            entity: JOURNAL_ENTITY,
            id,
            actual: enum_to_sql(&journal.status)?,
            target: "closed",
        }),
    }
}

/// Read one journal, its backups in path order.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_journal(
    connection: &Connection,
    journal_id: PublishJournalId,
) -> StoreResult<Option<PublishJournal>> {
    let mut statement = connection.prepare(&format!("{JOURNAL_SELECT} WHERE id = ?1"))?;
    let mut rows = statement.query([journal_id.to_string()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let journal = journal_from_row(row)?;
    drop(rows);
    Ok(Some(with_backups(connection, journal)?))
}

/// Every journal still open, oldest first: what recovery reconciles at start.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_open_journals(connection: &Connection) -> StoreResult<Vec<PublishJournal>> {
    let mut statement = connection.prepare(&format!(
        "{JOURNAL_SELECT} WHERE status = 'OPEN' ORDER BY started_at, id"
    ))?;
    let mut rows = statement.query([])?;
    let mut journals = Vec::new();
    while let Some(row) = rows.next()? {
        journals.push(journal_from_row(row)?);
    }
    drop(rows);
    journals
        .into_iter()
        .map(|journal| with_backups(connection, journal))
        .collect()
}

/// The journal an operation opened, if it opened one: what settles a
/// publish its host's death interrupted. One operation opens at most
/// one.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn journal_for_operation(
    connection: &Connection,
    operation_id: OperationId,
) -> StoreResult<Option<PublishJournal>> {
    let mut statement = connection.prepare(&format!(
        "{JOURNAL_SELECT} WHERE operation_id = ?1 ORDER BY started_at, id LIMIT 1"
    ))?;
    let mut rows = statement.query([operation_id.to_string()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let journal = journal_from_row(row)?;
    drop(rows);
    Ok(Some(with_backups(connection, journal)?))
}

const JOURNAL_SELECT: &str = "SELECT id, changeset_id, target_workspace_id, operation_id, \
                              status, started_at, ended_at FROM publish_journals";

fn journal_from_row(row: &rusqlite::Row<'_>) -> StoreResult<PublishJournal> {
    Ok(PublishJournal {
        id: id_from_sql::<PublishJournalId>(JOURNAL_TABLE, "id", &column::<String>(row, 0)?)?,
        changeset_id: id_from_sql::<ChangeSetId>(
            JOURNAL_TABLE,
            "changeset_id",
            &column::<String>(row, 1)?,
        )?,
        target_workspace_id: id_from_sql::<WorkspaceId>(
            JOURNAL_TABLE,
            "target_workspace_id",
            &column::<String>(row, 2)?,
        )?,
        operation_id: id_from_sql::<OperationId>(
            JOURNAL_TABLE,
            "operation_id",
            &column::<String>(row, 3)?,
        )?,
        backups: Vec::new(),
        status: enum_from_sql(JOURNAL_TABLE, "status", &column::<String>(row, 4)?)?,
        started_at: timestamp_from_sql(JOURNAL_TABLE, "started_at", &column::<String>(row, 5)?)?,
        ended_at: opt_timestamp_from_sql(JOURNAL_TABLE, "ended_at", opt_text(row, 6)?)?,
    })
}

fn with_backups(
    connection: &Connection,
    mut journal: PublishJournal,
) -> StoreResult<PublishJournal> {
    const BACKUPS: &str = "publish_journal_backups";
    let mut statement = connection.prepare(
        "SELECT path, backup_artifact_id, mode FROM publish_journal_backups
         WHERE journal_id = ?1 ORDER BY path",
    )?;
    let mut rows = statement.query([journal.id.to_string()])?;
    while let Some(row) = rows.next()? {
        journal.backups.push(PublishBackup {
            path: column(row, 0)?,
            backup_artifact_id: opt_id_from_sql::<ArtifactId>(
                BACKUPS,
                "backup_artifact_id",
                opt_text(row, 1)?,
            )?,
            mode: column::<Option<u32>>(row, 2)?,
        });
    }
    Ok(journal)
}
