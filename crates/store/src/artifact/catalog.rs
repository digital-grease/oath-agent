//! Artifact metadata in SQLite.
//!
//! Bytes live outside SQLite; SQLite holds identity, digest, size, mime,
//! storage key, sensitivity, retention, and the creating event.

use rusqlite::{Connection, Transaction, TransactionBehavior, params};

use oath_core::Timestamp;
use oath_core::artifact::{Artifact, ArtifactKind, Compression, ContentDigest, StorageBackend};
use oath_core::ids::{ArtifactId, EventId};
use oath_core::sensitivity::{RetentionClass, Sensitivity};

use crate::error::{StoreError, StoreResult};
use crate::repository::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, timestamp_from_sql, u64_from_sql, u64_to_sql,
};

const TABLE: &str = "artifacts";
const ENTITY: &str = "artifact";

const COLUMNS: &str = "id, kind, mime_type, size, digest, compression, sensitivity, \
                       storage_backend, storage_key, encryption, retention_class, \
                       created_by_event_id, created_at, content_state, purged_at";

/// An artifact eligible for collection, with the reason it qualified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcCandidate {
    /// Which artifact.
    pub artifact_id: ArtifactId,
    /// Where its bytes live.
    pub storage_key: String,
    /// Its retention class.
    pub retention_class: RetentionClass,
    /// Whether any other catalog row still points at the same blob.
    pub blob_shared: bool,
}

/// Artifact metadata storage.
///
/// A distinct interface from the byte store: the catalog could move to another
/// database while blobs move to object storage, or the reverse, without either
/// knowing.
pub trait ArtifactCatalog {
    /// Record an artifact's metadata.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::AlreadyExists`] if the identity is taken.
    fn record(&self, artifact: &Artifact) -> StoreResult<()>;

    /// Read one artifact's metadata.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
    fn get(&self, artifact_id: ArtifactId) -> StoreResult<Option<Artifact>>;

    /// How many catalog rows point at `storage_key`.
    ///
    /// Content addressing means several public identities may share one blob
    /// (artifact store), so a blob may only be unlinked when this reaches zero.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::Sqlite`] if the query fails.
    fn references_to_blob(&self, storage_key: &str) -> StoreResult<u64>;

    /// Remove an artifact's metadata.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::NotFound`] if there is no such artifact.
    fn forget(&self, artifact_id: ArtifactId) -> StoreResult<Artifact>;

    /// Artifacts no event references and no policy pins.
    ///
    /// Baseline and artifact store: collection is conservative. An artifact qualifies
    /// only when nothing references it, including an operation in any state, and it
    /// is not pinned. Collection deletes the record, and deleting a referenced record
    /// would leave the reference pointing at nothing. `blob_shared` counts only
    /// records that still hold content.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
    fn collectable(&self, limit: u32) -> StoreResult<Vec<GcCandidate>>;
}

/// The SQLite-backed [`ArtifactCatalog`].
#[derive(Debug)]
pub struct SqliteArtifactCatalog {
    db: std::sync::Arc<crate::db::Database>,
}

impl SqliteArtifactCatalog {
    /// Build a catalog over `db`.
    #[must_use]
    pub fn new(db: std::sync::Arc<crate::db::Database>) -> Self {
        Self { db }
    }
}

/// Insert an artifact row inside an existing transaction.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if the identity is taken.
pub(crate) fn insert(tx: &Transaction<'_>, artifact: &Artifact) -> StoreResult<()> {
    let result = tx.execute(
        "INSERT INTO artifacts (id, kind, mime_type, size, digest, compression, sensitivity,
                                storage_backend, storage_key, encryption, retention_class,
                                created_by_event_id, created_at, content_state, purged_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            artifact.id.to_string(),
            enum_to_sql(&artifact.kind)?,
            artifact.mime_type,
            u64_to_sql(TABLE, "size", artifact.size)?,
            artifact.digest.to_string(),
            enum_to_sql(&artifact.compression)?,
            enum_to_sql(&artifact.sensitivity)?,
            enum_to_sql(&artifact.storage_backend)?,
            artifact.storage_key,
            artifact
                .encryption
                .as_ref()
                .map(|e| json_to_sql(TABLE, "encryption", e))
                .transpose()?,
            enum_to_sql(&artifact.retention_class)?,
            artifact.created_by_event_id.map(|id| id.to_string()),
            artifact.created_at.to_rfc3339(),
            enum_to_sql(&artifact.content_state)?,
            artifact.purged_at.map(|t| t.to_rfc3339()),
        ],
    );
    match result {
        Ok(_) => Ok(()),
        Err(e) => Err(classify_insert_error(ENTITY, artifact.id.to_string(), e)),
    }
}

impl ArtifactCatalog for SqliteArtifactCatalog {
    fn record(&self, artifact: &Artifact) -> StoreResult<()> {
        let mut connection = self.db.writer();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert(&tx, artifact)?;
        tx.commit()?;
        Ok(())
    }

    fn get(&self, artifact_id: ArtifactId) -> StoreResult<Option<Artifact>> {
        let connection = self.db.reader()?;
        get_with(&connection, artifact_id)
    }

    fn references_to_blob(&self, storage_key: &str) -> StoreResult<u64> {
        let connection = self.db.reader()?;
        // Only rows that still hold their content share the blob: a purged
        // row's key no longer holds bytes for anyone.
        let count: i64 = connection.query_row(
            "SELECT COUNT(*) FROM artifacts
             WHERE storage_key = ?1 AND content_state = 'AVAILABLE'",
            [storage_key],
            |row| row.get(0),
        )?;
        u64_from_sql(TABLE, "count", count)
    }

    fn forget(&self, artifact_id: ArtifactId) -> StoreResult<Artifact> {
        let mut connection = self.db.writer();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let artifact = get_with(&tx, artifact_id)?.ok_or_else(|| StoreError::NotFound {
            entity: ENTITY,
            id: artifact_id.to_string(),
        })?;
        refuse_if_referenced(&tx, artifact_id)?;
        tx.execute(
            "DELETE FROM artifacts WHERE id = ?1",
            [artifact_id.to_string()],
        )?;
        tx.commit()?;
        Ok(artifact)
    }

    fn collectable(&self, limit: u32) -> StoreResult<Vec<GcCandidate>> {
        let connection = self.db.reader()?;
        // `PINNED` artifacts are never collected automatically; an artifact
        // referenced by any event is retained because that event is evidence
        // and would otherwise point at nothing.
        //
        // The third clause is the one: an output schema an invocation was
        // validated against is retained for as long as that invocation is.
        // Re-validating an old invocation is the reason the reference exists,
        // and collecting the schema out from under it would leave a record
        // claiming a validation nobody can reproduce. Stated against
        // `inference_invocations` directly rather than relying on the
        // completion event's reference, because the invariant is about the
        // invocation being retained and this is what says so.
        //
        // Collection deletes the record, so it takes only what nothing
        // references, including a settled operation. Retention of a referenced
        // artifact is a content purge, never a collection.
        let mut statement = connection.prepare(
            "SELECT a.id, a.storage_key, a.retention_class,
                    (SELECT COUNT(*) FROM artifacts b
                     WHERE b.storage_key = a.storage_key
                       AND b.content_state = 'AVAILABLE') AS shares
             FROM artifacts a
             WHERE a.retention_class != 'PINNED'
               AND NOT EXISTS (
                   SELECT 1 FROM event_artifact_refs r WHERE r.artifact_id = a.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM operations o
                   WHERE o.input_ref = a.id OR o.output_ref = a.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM inference_invocations i
                   WHERE i.output_schema_artifact_ref = a.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM workspaces w WHERE w.base_manifest_artifact_id = a.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM workspace_changesets c WHERE c.diff_artifact_id = a.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM workspace_file_changes f WHERE f.content_artifact_id = a.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM workspace_changeset_tests t WHERE t.artifact_id = a.id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM publish_journal_backups b WHERE b.backup_artifact_id = a.id
               )
             ORDER BY a.created_at
             LIMIT ?1",
        )?;
        let mut rows = statement.query([limit])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(GcCandidate {
                artifact_id: id_from_sql::<ArtifactId>(TABLE, "id", &column::<String>(row, 0)?)?,
                storage_key: column(row, 1)?,
                retention_class: enum_from_sql(
                    TABLE,
                    "retention_class",
                    &column::<String>(row, 2)?,
                )?,
                blob_shared: column::<i64>(row, 3)? > 1,
            });
        }
        Ok(out)
    }
}

/// Read one artifact's metadata from any connection or transaction.
pub(crate) fn get_with(
    connection: &Connection,
    artifact_id: ArtifactId,
) -> StoreResult<Option<Artifact>> {
    let mut statement =
        connection.prepare(&format!("SELECT {COLUMNS} FROM artifacts WHERE id = ?1"))?;
    let mut rows = statement.query([artifact_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<Artifact> {
    let digest_raw: String = column(row, 4)?;
    Ok(Artifact {
        id: id_from_sql::<ArtifactId>(TABLE, "id", &column::<String>(row, 0)?)?,
        kind: enum_from_sql::<ArtifactKind>(TABLE, "kind", &column::<String>(row, 1)?)?,
        mime_type: column(row, 2)?,
        size: u64_from_sql(TABLE, "size", column::<i64>(row, 3)?)?,
        digest: digest_raw
            .parse::<ContentDigest>()
            .map_err(|e| StoreError::corrupt(TABLE, "digest", e))?,
        compression: enum_from_sql::<Compression>(
            TABLE,
            "compression",
            &column::<String>(row, 5)?,
        )?,
        sensitivity: enum_from_sql::<Sensitivity>(
            TABLE,
            "sensitivity",
            &column::<String>(row, 6)?,
        )?,
        storage_backend: enum_from_sql::<StorageBackend>(
            TABLE,
            "storage_backend",
            &column::<String>(row, 7)?,
        )?,
        storage_key: column(row, 8)?,
        encryption: opt_text(row, 9)?
            .map(|raw| json_from_sql(TABLE, "encryption", &raw))
            .transpose()?,
        retention_class: enum_from_sql::<RetentionClass>(
            TABLE,
            "retention_class",
            &column::<String>(row, 10)?,
        )?,
        created_by_event_id: opt_id_from_sql::<EventId>(
            TABLE,
            "created_by_event_id",
            opt_text(row, 11)?,
        )?,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 12)?)?,
        content_state: enum_from_sql(TABLE, "content_state", &column::<String>(row, 13)?)?,
        purged_at: opt_text(row, 14)?
            .map(|raw| timestamp_from_sql(TABLE, "purged_at", &raw))
            .transpose()?,
    })
}

/// Whether any retained record still references the artifact.
///
/// An event's reference, an operation's input or output in any state, an
/// invocation's output schema, and what a workspace, a change set or a publish journal stores
/// as an artifact: a view's base manifest, a change set's diff, file contents and test
/// output, and a journal's backups. Collecting any of those would leave a change set that
/// cannot be published or a publish that cannot be undone. A referenced artifact may have its
/// content purged but never its record deleted, because the reference would then point at
/// nothing.
pub(crate) fn is_referenced(connection: &Connection, artifact_id: ArtifactId) -> StoreResult<bool> {
    let id = artifact_id.to_string();
    let referenced: i64 = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM event_artifact_refs WHERE artifact_id = ?1)
             OR EXISTS (SELECT 1 FROM operations WHERE input_ref = ?1 OR output_ref = ?1)
             OR EXISTS (SELECT 1 FROM inference_invocations
                        WHERE output_schema_artifact_ref = ?1)
             OR EXISTS (SELECT 1 FROM workspaces WHERE base_manifest_artifact_id = ?1)
             OR EXISTS (SELECT 1 FROM workspace_changesets WHERE diff_artifact_id = ?1)
             OR EXISTS (SELECT 1 FROM workspace_file_changes WHERE content_artifact_id = ?1)
             OR EXISTS (SELECT 1 FROM workspace_changeset_tests WHERE artifact_id = ?1)
             OR EXISTS (SELECT 1 FROM publish_journal_backups WHERE backup_artifact_id = ?1)",
        [&id],
        |row| row.get(0),
    )?;
    Ok(referenced != 0)
}

/// Refuse to delete a referenced artifact's record.
pub(crate) fn refuse_if_referenced(
    connection: &Connection,
    artifact_id: ArtifactId,
) -> StoreResult<()> {
    if is_referenced(connection, artifact_id)? {
        return Err(StoreError::InvalidTransition {
            entity: ENTITY,
            id: artifact_id.to_string(),
            actual: "referenced".to_owned(),
            target: "deleted; purge its content instead",
        });
    }
    Ok(())
}

/// Read an artifact row inside an existing transaction.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub(crate) fn get_in_tx(
    tx: &Transaction<'_>,
    artifact_id: ArtifactId,
) -> StoreResult<Option<Artifact>> {
    get_with(tx, artifact_id)
}

/// The current time, for callers that only have a catalog.
pub(crate) fn now_from(clock: &dyn oath_core::time::Clock) -> Timestamp {
    clock.now()
}
