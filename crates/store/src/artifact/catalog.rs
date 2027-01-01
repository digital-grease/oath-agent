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
                       created_by_event_id, created_at, content_state, purged_at, shown_by_yes";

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

    /// Artifacts nothing references and no policy pins, oldest first.
    ///
    /// Baseline and artifact store: collection is conservative. An artifact qualifies only when
    /// nothing the one walk reads references it ([`crate::artifact::references`]), an operation
    /// in any state included, and it is not pinned. It judges no grace: the collection at a
    /// host's start does ([`crate::artifact::collection`]). Collection deletes the record, and
    /// deleting a referenced record would leave the reference pointing at nothing. `blob_shared`
    /// counts only records that still hold content.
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
                                created_by_event_id, created_at, content_state, purged_at,
                                shown_by_yes)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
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
            artifact.shown_by_yes,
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
        // `PINNED` artifacts are never collected automatically; anything the
        // walk finds referencing an artifact keeps it, an event because it
        // is evidence, an operation in any state, and an output schema an
        // invocation was validated against for as long as the invocation is:
        // collection deletes the record, and deleting a referenced record would
        // leave the reference pointing at nothing. Retention of a referenced
        // artifact is a content purge, never a collection. One walk judges, as
        // it judges a session's deletion and the collection at a host's start.
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut out = Vec::new();
        let mut after: Option<(String, String)> = None;
        while out.len() < limit {
            let page: Vec<(String, String, String, String, i64)> = {
                let mut statement = connection.prepare(
                    "SELECT a.id, a.created_at, a.storage_key, a.retention_class,
                            (SELECT COUNT(*) FROM artifacts b
                             WHERE b.storage_key = a.storage_key
                               AND b.content_state = 'AVAILABLE')
                     FROM artifacts a
                     WHERE a.retention_class != 'PINNED'
                       AND (?1 IS NULL OR a.created_at > ?1 OR (a.created_at = ?1 AND a.id > ?2))
                     ORDER BY a.created_at, a.id
                     LIMIT ?3",
                )?;
                let rows = statement.query_map(
                    params![
                        after.as_ref().map(|(at, _)| at.clone()),
                        after.as_ref().map(|(_, id)| id.clone()),
                        i64::try_from(PAGE).unwrap_or(i64::MAX),
                    ],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )?;
                rows.collect::<Result<_, _>>()?
            };
            let Some(last) = page.last() else {
                break;
            };
            after = Some((last.1.clone(), last.0.clone()));
            let ids: std::collections::BTreeSet<String> =
                page.iter().map(|row| row.0.clone()).collect();
            let referenced = super::walk::referenced_beside(&connection, &ids, &[])?;
            for (id, _, storage_key, retention_class, shares) in page {
                if referenced.contains(&id) || out.len() >= limit {
                    continue;
                }
                out.push(GcCandidate {
                    artifact_id: id_from_sql::<ArtifactId>(TABLE, "id", &id)?,
                    storage_key,
                    retention_class: enum_from_sql(TABLE, "retention_class", &retention_class)?,
                    blob_shared: shares > 1,
                });
            }
        }
        Ok(out)
    }
}

/// How many artifacts [`ArtifactCatalog::collectable`] judges at once.
const PAGE: usize = 1_000;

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
        shown_by_yes: column(row, 15)?,
    })
}

/// Refuse to delete a referenced artifact's record: anything the one walk
/// finds keeps it (`super::walk`), since its reference would then point
/// at nothing.
pub(crate) fn refuse_if_referenced(
    connection: &Connection,
    artifact_id: ArtifactId,
) -> StoreResult<()> {
    if super::walk::is_referenced(connection, artifact_id)? {
        return Err(StoreError::InvalidTransition {
            entity: ENTITY,
            id: artifact_id.to_string(),
            actual: "referenced".to_owned(),
            target: "deleted; purge its content instead",
        });
    }
    Ok(())
}

/// Refuse, as [`refuse_if_referenced`], to delete an artifact that anything
/// but its own attribution references: for one stored under an event whose
/// record was never committed (`super::ArtifactStore::delete_unrecorded`).
pub(crate) fn refuse_if_referenced_beside_attribution(
    connection: &Connection,
    artifact_id: ArtifactId,
) -> StoreResult<()> {
    let ids = std::iter::once(artifact_id.to_string()).collect();
    if !super::walk::referenced_beside(connection, &ids, &[super::walk::Place::Attribution])?
        .is_empty()
    {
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
