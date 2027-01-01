//! Content-addressed artifact bytes on the local filesystem.
//!
//! The design fixes the write flow:
//!
//! ```text
//! temporary file → hash/compress → fsync/close → atomic rename → catalog commit
//! ```
//!
//! The rename is what makes a crash safe: a partially written artifact is a file
//! under `tmp/` that recovery deletes, never a catalog row pointing at truncated
//! bytes.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::artifact::{
    Artifact, ArtifactContentState, ArtifactKind, Compression, ContentDigest, DigestAlgorithm,
    StorageBackend,
};
use oath_core::ids::{ArtifactId, EventId};
use oath_core::ids::{IdSource, SystemIds};
use oath_core::sensitivity::{RetentionClass, Sensitivity};
use oath_core::time::Clock;

use super::catalog;
use crate::db::Database;
use rusqlite::{TransactionBehavior, params};

use crate::error::{StoreError, StoreResult};

/// How many rows that still hold their content point at `storage_key`.
///
/// A purged row keeps its key and no longer owns the bytes, so it does not keep
/// a shared blob alive.
pub(crate) fn available_sharers(tx: &rusqlite::Connection, storage_key: &str) -> StoreResult<i64> {
    Ok(tx.query_row(
        "SELECT COUNT(*) FROM artifacts WHERE storage_key = ?1 AND content_state = 'AVAILABLE'",
        [storage_key],
        |row| row.get(0),
    )?)
}

/// The strictest sensitivity that still participates in deduplication.
///
/// "Sensitive artifacts may disable deduplication if equality leakage matters."
/// Anything above this ceiling gets a storage key unique to its artifact
/// identity, so the mere existence of a shared blob cannot reveal that two
/// artifacts have identical content.
pub const DEDUP_SENSITIVITY_CEILING: Sensitivity = Sensitivity::Sensitive;

/// Everything needed to store one artifact.
#[derive(Debug, Clone)]
pub struct PutRequest {
    /// What the artifact holds.
    pub kind: ArtifactKind,
    /// Media type of the decompressed content.
    pub mime_type: String,
    /// Handling classification.
    pub sensitivity: Sensitivity,
    /// Whether its person's yes lets a model look at it wherever that model
    /// is ([`Artifact::shown_by_yes`]).
    pub shown_by_yes: bool,
    /// Retention policy class.
    pub retention_class: RetentionClass,
    /// The event this artifact belongs to, when the caller already knows it.
    pub created_by_event_id: Option<EventId>,
    /// Use this identity instead of minting one.
    ///
    /// Minting reads the wall clock, which would make an artifact put the one
    /// operation in the store that a fixed clock could not reproduce. A
    /// deterministic test supplies the id; ordinary callers leave this `None`.
    pub id: Option<ArtifactId>,
}

impl PutRequest {
    /// A request for ordinary, non-sensitive bytes.
    #[must_use]
    pub fn new(kind: ArtifactKind, mime_type: impl Into<String>) -> Self {
        Self {
            kind,
            mime_type: mime_type.into(),
            sensitivity: Sensitivity::Normal,
            shown_by_yes: false,
            retention_class: RetentionClass::Standard,
            created_by_event_id: None,
            id: None,
        }
    }

    /// Store under a caller-supplied identity, for reproducible tests.
    #[must_use]
    pub fn with_id(mut self, id: ArtifactId) -> Self {
        self.id = Some(id);
        self
    }

    /// Classify the content.
    #[must_use]
    pub fn sensitivity(mut self, sensitivity: Sensitivity) -> Self {
        self.sensitivity = sensitivity;
        self
    }

    /// Let a model look at it wherever that model is, where `yes`: its
    /// person's, or that of what it is made of.
    #[must_use]
    pub const fn shown_by_yes(mut self, yes: bool) -> Self {
        self.shown_by_yes = yes;
        self
    }

    /// Set the retention class.
    #[must_use]
    pub fn retention(mut self, retention_class: RetentionClass) -> Self {
        self.retention_class = retention_class;
        self
    }

    /// Attribute the artifact to the event that produced it.
    #[must_use]
    pub fn created_by(mut self, event_id: EventId) -> Self {
        self.created_by_event_id = Some(event_id);
        self
    }
}

/// One line matching an artifact search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    /// One-based line number.
    pub line_number: u64,
    /// The line's text.
    pub text: String,
}

/// Storing and retrieving artifact bytes.
///
/// Deliberately narrow (artifact store) and deliberately range-aware: the point
/// of the artifact store is that a caller can look at part of a large object
/// without pulling all of it into memory or into model context.
pub trait ArtifactStore: std::fmt::Debug + Send + Sync {
    /// Store bytes and record the artifact.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::Io`] if the bytes cannot be written.
    fn put(&self, bytes: &[u8], request: PutRequest) -> StoreResult<Artifact>;

    /// Store all there is to read `from`, a piece at a time, so that none of it need be held:
    /// what is too large to. A store that cannot, holds it.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::Io`] if it cannot be read or written.
    fn put_from(&self, from: &mut dyn Read, request: PutRequest) -> StoreResult<Artifact> {
        let mut bytes = Vec::new();
        from.read_to_end(&mut bytes)
            .map_err(|error| StoreError::io("what was given to be stored", error))?;
        self.put(&bytes, request)
    }

    /// An artifact's content held open, to be read where it is: for one kept as it is, which
    /// whatever is compact already is. Nothing for one kept otherwise, which is read whole.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::NotFound`] if there is no such artifact.
    fn held_open(&self, artifact_id: ArtifactId) -> StoreResult<Option<std::fs::File>> {
        let _ = artifact_id;
        Ok(None)
    }

    /// Read an artifact's decompressed bytes.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::NotFound`] if there is no such artifact.
    fn get(&self, artifact_id: ArtifactId) -> StoreResult<Vec<u8>>;

    /// Read a byte range of an artifact's decompressed content.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::NotFound`] if there is no such artifact.
    fn range(&self, artifact_id: ArtifactId, start: u64, len: u64) -> StoreResult<Vec<u8>>;

    /// Read a one-based, inclusive line range of a text artifact.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::NotFound`] if there is no such artifact.
    fn lines(&self, artifact_id: ArtifactId, first: u64, last: u64) -> StoreResult<Vec<SearchHit>>;

    /// Find lines containing `needle`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::NotFound`] if there is no such artifact.
    fn search(
        &self,
        artifact_id: ArtifactId,
        needle: &str,
        limit: usize,
    ) -> StoreResult<Vec<SearchHit>>;

    /// Whether the artifact's bytes are present.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::Sqlite`] if the catalog cannot be read.
    fn exists(&self, artifact_id: ArtifactId) -> StoreResult<bool>;

    /// Recompute the digest and compare it with the recorded one.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::ArtifactCorrupt`] if the bytes have changed.
    fn verify(&self, artifact_id: ArtifactId) -> StoreResult<()>;

    /// Remove an artifact's content and keep its record.
    ///
    /// The ordinary purge: retention and user deletion of anything still
    /// referenced. The record is marked purged and stamped, its identity,
    /// digest and metadata remain, and every reference still resolves. Reads of
    /// its content then fail with [`crate::StoreError::ArtifactPurged`]. The
    /// blob is unlinked once no available artifact shares it. Purging an
    /// already purged artifact returns it unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::NotFound`] if there is no such artifact.
    fn purge_content(&self, artifact_id: ArtifactId) -> StoreResult<Artifact>;

    /// Remove an artifact entirely, unlinking its blob when nothing else
    /// shares it.
    ///
    /// Only for an artifact nothing references: deleting a referenced record
    /// would leave the reference pointing at nothing. The record of a
    /// referenced artifact is deleted only with the history that references it.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::NotFound`] if there is no such artifact,
    /// and [`crate::StoreError::InvalidTransition`] if anything references it.
    fn delete(&self, artifact_id: ArtifactId) -> StoreResult<()>;

    /// Remove an artifact stored for a record that was never committed, as
    /// [`Self::delete`] does, when its only reference is its own
    /// attribution to `created_by`, the event it was stored under.
    ///
    /// Attribution points from the artifact to an event, so removing the
    /// artifact leaves nothing pointing at nothing; it is read as a
    /// reference so that the collection keeps, failing closed, what a host
    /// killed before its record leaves. The host that stored it and saw its
    /// record fail knows it was never named, and removes it at once. Anything
    /// else the walk finds keeps it, as does an attribution to another event or
    /// to none. A store that cannot tell refuses, as `delete` does.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::NotFound`] if there is no such artifact,
    /// and [`crate::StoreError::InvalidTransition`] if it is not attributed
    /// to `created_by` or anything else references it.
    fn delete_unrecorded(&self, artifact_id: ArtifactId, created_by: EventId) -> StoreResult<()> {
        let _ = created_by;
        self.delete(artifact_id)
    }

    /// Unlink the blobs a session's deletion removed artifacts from, each
    /// once no available artifact shares it, and record the work done. Run
    /// right after a deletion commits and, for one a stopped host left, at the
    /// next start; work already done is done again harmlessly. Returns how many
    /// blobs were unlinked.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::Io`] if a blob cannot be removed, which
    /// leaves its work for the next run.
    fn finish_deletions(&self) -> StoreResult<usize>;
}

/// A content-addressed store rooted at a directory.
#[derive(Debug)]
pub struct LocalCasArtifactStore {
    root: PathBuf,
    db: Arc<Database>,
    clock: Arc<dyn Clock>,
    ids: Arc<dyn IdSource>,
}

impl LocalCasArtifactStore {
    /// Open (creating if absent) a store rooted at `root`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::Io`] if the directory layout cannot be created.
    pub fn open(
        root: impl Into<PathBuf>,
        db: Arc<Database>,
        clock: Arc<dyn Clock>,
    ) -> StoreResult<Self> {
        let root = root.into();
        for dir in [root.join("blobs"), root.join("tmp")] {
            std::fs::create_dir_all(&dir).map_err(|e| StoreError::io(dir.display(), e))?;
        }
        Ok(Self::open_existing(root, db, clock))
    }

    /// Open a store over `root` as it is, creating nothing: for a reader
    /// that must not change what it looks at, as `oath doctor` must not.
    /// Content under a directory that is missing reads as not found.
    #[must_use]
    pub fn open_existing(
        root: impl Into<PathBuf>,
        db: Arc<Database>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            root: root.into(),
            db,
            clock,
            ids: Arc::new(SystemIds),
        }
    }

    /// The same store, minting artifact identities from `ids`.
    #[must_use]
    pub fn with_ids(mut self, ids: Arc<dyn IdSource>) -> Self {
        self.ids = ids;
        self
    }

    /// The store's root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Delete abandoned temporary files left by an interrupted write.
    ///
    /// Artifact store: "Recovery cleans abandoned temporaries." Safe to call at
    /// startup because a temporary file is never referenced by the catalog.
    ///
    /// # Errors
    ///
    /// Returns [`crate::StoreError::Io`] if the temporary directory cannot be read.
    pub fn clean_temporaries(&self) -> StoreResult<usize> {
        let tmp = temporaries_dir(&self.root);
        let entries = std::fs::read_dir(&tmp).map_err(|e| StoreError::io(tmp.display(), e))?;
        let mut removed = 0;
        for entry in entries {
            let entry = entry.map_err(|e| StoreError::io(tmp.display(), e))?;
            if entry.path().is_file() {
                std::fs::remove_file(entry.path())
                    .map_err(|e| StoreError::io(entry.path().display(), e))?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    fn blob_path(&self, storage_key: &str) -> PathBuf {
        blob_path(&self.root, storage_key)
    }

    /// Where the artifact `id` is written before it is in place.
    fn temporary(&self, id: ArtifactId) -> PathBuf {
        self.root
            .join("tmp")
            .join(id.as_uuid().simple().to_string())
    }

    /// Record the artifact `id`, of `size` bytes whose digest is `digest`, its content put in
    /// place by `place`, from where it may be written first to where it stays, where no other
    /// artifact's is there already.
    fn recorded(
        &self,
        request: PutRequest,
        id: ArtifactId,
        digest: ContentDigest,
        size: u64,
        compression: Compression,
        place: impl FnOnce(&Path, &Path) -> StoreResult<()>,
    ) -> StoreResult<Artifact> {
        let hex = digest.to_hex();
        let extension = match compression {
            Compression::None => "bin",
            Compression::Zstd => "zst",
        };

        // Content addressing lets two artifacts share a blob. Above the
        // sensitivity ceiling that sharing would itself leak that two artifacts
        // are byte-identical, so the key is made unique instead.
        let storage_key = if request.sensitivity > DEDUP_SENSITIVITY_CEILING {
            format!("{}/{hex}.{}.{extension}", &hex[..2], id.as_uuid().simple())
        } else {
            format!("{}/{hex}.{extension}", &hex[..2])
        };

        let target = self.blob_path(&storage_key);

        // The writer lock is taken *before* the existence check and held across
        // the catalog commit. Deciding not to write the blob and then committing
        // a row that points at it are one decision: a concurrent `delete` that
        // unlinked the blob in between would leave a committed artifact with no
        // bytes. Blob writes therefore serialize with database writes, which
        // costs throughput on large artifacts and buys the invariant that a
        // catalog row always has content behind it.
        let mut connection = self.db.writer();
        // And the write transaction, before the check too: a host's
        // collection, which judges a blob no record names and unlinks it
        // inside a write of its own, cannot take a blob this put has decided
        // to reuse, even from another process, a person's `oath python add`
        // holding no host lock.
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;

        if !target.exists() {
            let temp = self.temporary(id);
            // Written, renamed and made durable, or nothing left of it: a
            // temporary or a blob a failed write leaves is removed here, so
            // a full disk leaves nothing half-written, and the next start's
            // cleaning and collection find what an abort leaves.
            if let Err(error) = place(&temp, &target) {
                let _ = std::fs::remove_file(&temp);
                return Err(error);
            }
        }

        let artifact = Artifact {
            id,
            kind: request.kind,
            mime_type: request.mime_type,
            size,
            digest,
            compression,
            sensitivity: request.sensitivity,
            shown_by_yes: request.shown_by_yes,
            storage_backend: StorageBackend::LocalCas,
            storage_key,
            // Encryption at rest is not implemented; the column exists so a
            // later backend can record it without a schema change (02).
            encryption: None,
            retention_class: request.retention_class,
            created_by_event_id: request.created_by_event_id,
            created_at: catalog::now_from(self.clock.as_ref()),
            content_state: ArtifactContentState::Available,
            purged_at: None,
        };

        catalog::insert(&tx, &artifact)?;
        tx.commit()?;
        drop(connection);

        Ok(artifact)
    }

    fn load_metadata(&self, artifact_id: ArtifactId) -> StoreResult<Artifact> {
        let connection = self.db.reader()?;
        let artifact =
            catalog::get_with(&connection, artifact_id)?.ok_or_else(|| StoreError::NotFound {
                entity: "artifact",
                id: artifact_id.to_string(),
            })?;
        // Every content read goes through here, so a purged artifact cannot be
        // read by any of them, even where another record's blob still sits
        // at the same key.
        if artifact.content_state == ArtifactContentState::Purged {
            return Err(StoreError::ArtifactPurged {
                artifact_id: artifact_id.to_string(),
            });
        }
        Ok(artifact)
    }

    fn read_content(&self, artifact: &Artifact) -> StoreResult<Vec<u8>> {
        let path = self.blob_path(&artifact.storage_key);
        let raw = std::fs::read(&path).map_err(|e| self.missing_bytes(artifact, &path, e))?;
        match artifact.compression {
            Compression::None => Ok(raw),
            Compression::Zstd => zstd::stream::decode_all(raw.as_slice())
                .map_err(|e| StoreError::io(path.display(), e)),
        }
    }

    /// The error for bytes that could not be read.
    ///
    /// Metadata is read without the writer lock, so a purge can commit and
    /// unlink between that read and this one. Such a read reports the purge,
    /// as it would have a moment earlier, rather than a bare IO error.
    fn missing_bytes(&self, artifact: &Artifact, path: &Path, error: std::io::Error) -> StoreError {
        if error.kind() == std::io::ErrorKind::NotFound
            && let Ok(connection) = self.db.reader()
            && let Ok(Some(now)) = catalog::get_with(&connection, artifact.id)
            && now.content_state == ArtifactContentState::Purged
        {
            return StoreError::ArtifactPurged {
                artifact_id: artifact.id.to_string(),
            };
        }
        StoreError::io(path.display(), error)
    }

    fn text_of(&self, artifact_id: ArtifactId) -> StoreResult<String> {
        let artifact = self.load_metadata(artifact_id)?;
        let bytes = self.read_content(&artifact)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// [`ArtifactStore::delete`], or, with `unrecorded`, its
    /// [`ArtifactStore::delete_unrecorded`]: its own attribution to that
    /// event aside, and only that one.
    fn delete_where(
        &self,
        artifact_id: ArtifactId,
        unrecorded: Option<EventId>,
    ) -> StoreResult<()> {
        let mut connection = self.db.writer();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let artifact =
            catalog::get_in_tx(&tx, artifact_id)?.ok_or_else(|| StoreError::NotFound {
                entity: "artifact",
                id: artifact_id.to_string(),
            })?;
        match unrecorded {
            None => catalog::refuse_if_referenced(&tx, artifact_id)?,
            Some(created_by) => {
                if artifact.created_by_event_id != Some(created_by) {
                    return Err(StoreError::InvalidTransition {
                        entity: "artifact",
                        id: artifact_id.to_string(),
                        actual: "not attributed to the event it was stored under".to_owned(),
                        target: "deleted as never recorded",
                    });
                }
                catalog::refuse_if_referenced_beside_attribution(&tx, artifact_id)?;
            }
        }
        tx.execute(
            "DELETE FROM artifacts WHERE id = ?1",
            [artifact_id.to_string()],
        )?;
        let remaining = available_sharers(&tx, &artifact.storage_key)?;
        tx.commit()?;

        // The blob is unlinked only once nothing else points at it, and while
        // the writer lock is still held; otherwise a concurrent `put` could
        // observe the blob, skip writing it, and commit a row pointing at a file
        // this call is about to remove.
        //
        // Unlinking after the commit rather than before is deliberate: a crash
        // in between leaves an orphan file, which the collector can reclaim,
        // whereas the reverse order would leave a catalog row pointing at
        // nothing, which it could not.
        if remaining == 0 {
            let path = self.blob_path(&artifact.storage_key);
            if path.exists() {
                std::fs::remove_file(&path).map_err(|e| StoreError::io(path.display(), e))?;
            }
        }
        drop(connection);
        Ok(())
    }
}

/// Write `encoded` to `temp` and sync it, and put it in place ([`place_blob`]).
fn write_blob(root: &Path, temp: &Path, target: &Path, encoded: &[u8]) -> StoreResult<()> {
    let mut file = std::fs::File::create(temp).map_err(|e| StoreError::io(temp.display(), e))?;
    file.write_all(encoded)
        .map_err(|e| StoreError::io(temp.display(), e))?;
    place_blob(root, temp, &file, target)
}

/// Write all there is to read `from` to `temp` and sync it, so that nothing waits for the
/// disk once it is put in place: its digest, and how many bytes it is.
fn written_from(
    from: &mut dyn Read,
    temp: &Path,
) -> StoreResult<(blake3::Hash, u64, std::fs::File)> {
    /// A piece of it.
    const PIECE: usize = 1024 * 1024;
    let failed = |error| StoreError::io(temp.display(), error);
    let mut file = std::fs::File::create(temp).map_err(failed)?;
    let (mut hasher, mut size) = (blake3::Hasher::new(), 0);
    let mut piece = vec![0; PIECE];
    loop {
        let read = match from.read(&mut piece) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(failed(error)),
        };
        hasher.update(&piece[..read]);
        file.write_all(&piece[..read]).map_err(failed)?;
        size += read as u64;
    }
    file.sync_all().map_err(failed)?;
    Ok((hasher.finalize(), size, file))
}

/// Sync `file`, written whole to `temp`, rename it to `target`, and sync
/// the directory it is in, and that directory's parent when the directory
/// was made for it, before the caller commits the record naming it: a
/// rename a crash forgets would leave a record whose content is gone, and
/// a shard directory whose entry is forgotten would lose every blob in it
/// (as the account store and the publish's handles already sync theirs). A blob
/// in place whose record cannot follow, a full disk's at
/// `artifact.blob_stored`, is removed again: nothing names it.
fn place_blob(root: &Path, temp: &Path, file: &std::fs::File, target: &Path) -> StoreResult<()> {
    let shard = target.parent().expect("blob paths always have a parent");
    let blobs = root.join("blobs");
    let made_shard = match std::fs::create_dir(shard) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(shard).map_err(|e| StoreError::io(shard.display(), e))?;
            true
        }
        Err(error) => return Err(StoreError::io(shard.display(), error)),
    };

    // fsync before rename: a rename that lands before the data does
    // would leave a catalog row pointing at an empty file after a crash.
    file.sync_all()
        .map_err(|e| StoreError::io(temp.display(), e))?;
    // Written whole to its temporary, and not yet in place; a full disk
    // here refuses the artifact.
    oath_core::failpoint!(
        "artifact.temporary_written",
        |injected: oath_core::failpoint::Injected| {
            StoreError::io(
                temp.display(),
                injected.io_error("artifact.temporary_written"),
            )
        }
    );

    std::fs::rename(temp, target).map_err(|e| StoreError::io(target.display(), e))?;
    // In place, and its directory not yet synced: a crash may forget it.
    oath_core::failpoint!("artifact.renamed", at = target.to_string_lossy());
    let durable = sync_directory(shard).and_then(|()| {
        if made_shard {
            sync_directory(&blobs)
        } else {
            Ok(())
        }
    });
    let stored = durable.and_then(|()| blob_stored(target));
    if stored.is_err() {
        let _ = std::fs::remove_file(target);
    }
    stored
}

/// A blob in place and durable, and its catalog row not committed: a full
/// disk here refuses the artifact, and its blob is removed.
fn blob_stored(target: &Path) -> StoreResult<()> {
    oath_core::failpoint!(
        "artifact.blob_stored",
        at = target.to_string_lossy(),
        |injected: oath_core::failpoint::Injected| {
            StoreError::io(target.display(), injected.io_error("artifact.blob_stored"))
        }
    );
    // Named only by the point, which a build without failpoints has not.
    let _ = target;
    Ok(())
}

/// Sync the directory `dir`, so the entries made in it survive a crash.
fn sync_directory(dir: &Path) -> StoreResult<()> {
    std::fs::File::open(dir)
        .and_then(|handle| handle.sync_all())
        .map_err(|e| StoreError::io(dir.display(), e))?;
    // Synced: the entries a blob's write made in it are durable.
    oath_core::failpoint!("artifact.directory_synced", at = dir.to_string_lossy());
    Ok(())
}

/// Where the store rooted at `root` keeps the blob `storage_key` names.
pub(crate) fn blob_path(root: &Path, storage_key: &str) -> PathBuf {
    root.join("blobs").join(storage_key)
}

/// Every blob's storage key under `blobs`: `<two hex digits>/<name>`.
pub(crate) fn stored_keys(blobs: &Path) -> StoreResult<Vec<String>> {
    let mut keys = Vec::new();
    let shards = match std::fs::read_dir(blobs) {
        Ok(shards) => shards,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(keys),
        Err(error) => return Err(StoreError::io(blobs.display(), error)),
    };
    for shard in shards {
        let shard = shard.map_err(|e| StoreError::io(blobs.display(), e))?;
        if !shard.path().is_dir() {
            continue;
        }
        let prefix = shard.file_name().to_string_lossy().into_owned();
        for blob in std::fs::read_dir(shard.path())
            .map_err(|e| StoreError::io(shard.path().display(), e))?
        {
            let blob = blob.map_err(|e| StoreError::io(shard.path().display(), e))?;
            if blob.path().is_file() {
                keys.push(format!("{prefix}/{}", blob.file_name().to_string_lossy()));
            }
        }
    }
    keys.sort();
    Ok(keys)
}

/// The directory a store rooted at `root` writes its temporaries in, which
/// recovery empties.
pub(crate) fn temporaries_dir(root: &Path) -> PathBuf {
    root.join("tmp")
}

/// The zstd level used for compressible artifacts.
///
/// **Provisional.** Artifact store text, logs, JSON, and diffs "should usually
/// use zstd" and fixes no level. Level 3 is zstd's own default and the usual
/// speed/ratio balance; artifacts here are written once and read rarely, so a
/// higher level would trade write latency on the hot path for space that is not
/// yet scarce. Revisit when artifact volume is measurable.
pub(crate) const ZSTD_LEVEL: i32 = 3;

/// Whether compressing this media type is worth the CPU.
///
/// Artifact store: text, logs, JSON, and diffs should usually use zstd, and
/// already-efficient formats should not be recompressed.
fn should_compress(mime_type: &str, size: usize) -> bool {
    // **Provisional.** The design fixes the rule but not a threshold. Below
    // roughly this size a zstd frame's own header can cost more than it saves,
    // and the artifact stays byte-addressable — an uncompressed blob supports a
    // real seek in `ArtifactStore::range`, while a compressed one must be
    // decompressed whole. Revisit with real artifact size distributions.
    const MIN_WORTH_COMPRESSING: usize = 512;
    if size < MIN_WORTH_COMPRESSING {
        return false;
    }
    if mime_type.starts_with("text/") {
        return true;
    }
    matches!(
        mime_type,
        "application/json"
            | "application/x-ndjson"
            | "application/x-patch"
            | "application/xml"
            | "application/javascript"
            | "application/sql"
    )
}

/// The digest this store records for `bytes`.
///
/// Exposed so that a caller comparing a hash against a stored artifact's — a
/// patch precondition, say — uses the same algorithm the store used. Two
/// implementations of "the hash of these bytes" would agree until the day they
/// did not, and the failure would look like a spurious conflict.
///
/// # Panics
///
/// Never: `blake3::hash` returns exactly [`DigestAlgorithm::Blake3`]'s output
/// length, which is the only thing [`ContentDigest::new`] rejects.
#[must_use]
pub fn content_digest(bytes: &[u8]) -> ContentDigest {
    digest_of(*blake3::hash(bytes).as_bytes())
}

/// The digest this store records for what has the BLAKE3 digest `digest`, which its caller
/// took a piece at a time.
///
/// # Panics
///
/// Never, as [`content_digest`].
#[must_use]
pub fn digest_of(digest: [u8; 32]) -> ContentDigest {
    ContentDigest::new(DigestAlgorithm::Blake3, digest.to_vec())
        .expect("blake3 output is the algorithm's declared length")
}

impl ArtifactStore for LocalCasArtifactStore {
    fn put(&self, bytes: &[u8], request: PutRequest) -> StoreResult<Artifact> {
        let digest = content_digest(bytes);
        let compression = if should_compress(&request.mime_type, bytes.len()) {
            Compression::Zstd
        } else {
            Compression::None
        };
        let id = request.id.unwrap_or_else(|| self.ids.next());
        self.recorded(
            request,
            id,
            digest,
            bytes.len() as u64,
            compression,
            |temp, target| {
                let encoded = match compression {
                    Compression::None => bytes.to_vec(),
                    Compression::Zstd => zstd::stream::encode_all(bytes, ZSTD_LEVEL)
                        .map_err(|e| StoreError::io(temp.display(), e))?,
                };
                write_blob(&self.root, temp, target, &encoded)
            },
        )
    }

    fn put_from(&self, from: &mut dyn Read, request: PutRequest) -> StoreResult<Artifact> {
        let id = request.id.unwrap_or_else(|| self.ids.next());
        let temp = self.temporary(id);
        // Written and digested before the writer is held, since it may take minutes; what is
        // here already, or cannot be recorded, is then let go of.
        let stored = written_from(from, &temp).and_then(|(hash, size, file)| {
            let digest = digest_of(*hash.as_bytes());
            self.recorded(
                request,
                id,
                digest,
                size,
                Compression::None,
                |temp, target| place_blob(&self.root, temp, &file, target),
            )
        });
        let _ = std::fs::remove_file(&temp);
        stored
    }

    fn held_open(&self, artifact_id: ArtifactId) -> StoreResult<Option<std::fs::File>> {
        let artifact = self.load_metadata(artifact_id)?;
        if artifact.compression != Compression::None {
            return Ok(None);
        }
        let path = self.blob_path(&artifact.storage_key);
        std::fs::File::open(&path)
            .map(Some)
            .map_err(|error| self.missing_bytes(&artifact, &path, error))
    }

    fn get(&self, artifact_id: ArtifactId) -> StoreResult<Vec<u8>> {
        let artifact = self.load_metadata(artifact_id)?;
        self.read_content(&artifact)
    }

    fn range(&self, artifact_id: ArtifactId, start: u64, len: u64) -> StoreResult<Vec<u8>> {
        let artifact = self.load_metadata(artifact_id)?;
        match artifact.compression {
            // Uncompressed blobs support a real seek.
            Compression::None => {
                let path = self.blob_path(&artifact.storage_key);
                let mut file = std::fs::File::open(&path)
                    .map_err(|e| self.missing_bytes(&artifact, &path, e))?;
                std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(start))
                    .map_err(|e| StoreError::io(path.display(), e))?;
                // Clamp against what the artifact actually holds before
                // allocating. `len` comes from the caller, and allocating it
                // unconditionally lets `range(id, 0, 1 << 40)` on an 11-byte
                // artifact abort the process: `handle_alloc_error` does not
                // unwind, so nothing upstream could contain it.
                let available = artifact.size.saturating_sub(start);
                let want = usize::try_from(len.min(available)).unwrap_or(usize::MAX);

                let mut buffer = Vec::with_capacity(want);
                // `read_to_end` over a `take`, not a single `read`: one `read`
                // may return fewer bytes than asked for, which would silently
                // truncate the slice.
                std::io::Read::take(file, want as u64)
                    .read_to_end(&mut buffer)
                    .map_err(|e| StoreError::io(path.display(), e))?;
                Ok(buffer)
            }
            // Zstd frames are not seekable, so a range means decompress-then-slice.
            // Acceptable while artifacts are process logs and diffs; a seekable
            // frame format is the fix if artifact sizes ever make it matter.
            Compression::Zstd => {
                let all = self.read_content(&artifact)?;
                let start = usize::try_from(start).unwrap_or(usize::MAX).min(all.len());
                let end = start.saturating_add(usize::try_from(len).unwrap_or(usize::MAX));
                Ok(all[start..end.min(all.len())].to_vec())
            }
        }
    }

    fn lines(&self, artifact_id: ArtifactId, first: u64, last: u64) -> StoreResult<Vec<SearchHit>> {
        let text = self.text_of(artifact_id)?;
        Ok(text
            .lines()
            .enumerate()
            .map(|(i, line)| (i as u64 + 1, line))
            .filter(|(n, _)| *n >= first && *n <= last)
            .map(|(line_number, text)| SearchHit {
                line_number,
                text: text.to_owned(),
            })
            .collect())
    }

    fn search(
        &self,
        artifact_id: ArtifactId,
        needle: &str,
        limit: usize,
    ) -> StoreResult<Vec<SearchHit>> {
        let text = self.text_of(artifact_id)?;
        Ok(text
            .lines()
            .enumerate()
            .filter(|(_, line)| line.contains(needle))
            .take(limit)
            .map(|(i, line)| SearchHit {
                line_number: i as u64 + 1,
                text: line.to_owned(),
            })
            .collect())
    }

    fn exists(&self, artifact_id: ArtifactId) -> StoreResult<bool> {
        match self.load_metadata(artifact_id) {
            Ok(artifact) => Ok(self.blob_path(&artifact.storage_key).exists()),
            Err(StoreError::NotFound { .. } | StoreError::ArtifactPurged { .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn verify(&self, artifact_id: ArtifactId) -> StoreResult<()> {
        let artifact = self.load_metadata(artifact_id)?;
        // A piece at a time: it may be gigabytes.
        let path = self.blob_path(&artifact.storage_key);
        let failed = |error| StoreError::io(path.display(), error);
        let file = std::fs::File::open(&path)
            .map_err(|error| self.missing_bytes(&artifact, &path, error))?;
        let mut hasher = blake3::Hasher::new();
        match artifact.compression {
            Compression::None => hasher.update_reader(file).map(drop),
            Compression::Zstd => zstd::stream::read::Decoder::new(file)
                .and_then(|content| hasher.update_reader(content).map(drop)),
        }
        .map_err(failed)?;
        let recomputed = ContentDigest::new(
            artifact.digest.algorithm(),
            hasher.finalize().as_bytes().to_vec(),
        )?;
        if recomputed == artifact.digest && hasher.count() == artifact.size {
            Ok(())
        } else {
            Err(StoreError::ArtifactCorrupt {
                artifact_id: artifact_id.to_string(),
            })
        }
    }

    fn purge_content(&self, artifact_id: ArtifactId) -> StoreResult<Artifact> {
        let mut connection = self.db.writer();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let artifact =
            catalog::get_in_tx(&tx, artifact_id)?.ok_or_else(|| StoreError::NotFound {
                entity: "artifact",
                id: artifact_id.to_string(),
            })?;
        if artifact.content_state == ArtifactContentState::Purged {
            // Already purged, but the unlink may not have happened: it runs
            // after the commit, so a crash or a failed `remove_file` leaves the
            // bytes behind a row that says they are gone, and nothing else
            // sweeps blobs. A retry finishes the job rather than reporting
            // success over content that is still on disk.
            let remaining = available_sharers(&tx, &artifact.storage_key)?;
            drop(tx);
            if remaining == 0 {
                let path = self.blob_path(&artifact.storage_key);
                if path.exists() {
                    std::fs::remove_file(&path).map_err(|e| StoreError::io(path.display(), e))?;
                }
            }
            drop(connection);
            return Ok(artifact);
        }
        let purged_at = catalog::now_from(self.clock.as_ref());
        tx.execute(
            "UPDATE artifacts SET content_state = 'PURGED', purged_at = ?2 WHERE id = ?1",
            params![artifact_id.to_string(), purged_at.to_rfc3339()],
        )?;
        let remaining = available_sharers(&tx, &artifact.storage_key)?;
        tx.commit()?;

        // As in `delete`: unlinked after the commit and under the writer lock,
        // so a concurrent `put` cannot decide to reuse a blob about to go, and
        // a crash in between leaves bytes behind a purged row rather than an
        // available row with no bytes. Purging again finishes the unlink.
        if remaining == 0 {
            let path = self.blob_path(&artifact.storage_key);
            if path.exists() {
                std::fs::remove_file(&path).map_err(|e| StoreError::io(path.display(), e))?;
            }
        }
        drop(connection);
        Ok(Artifact {
            content_state: ArtifactContentState::Purged,
            purged_at: Some(purged_at),
            ..artifact
        })
    }

    fn delete(&self, artifact_id: ArtifactId) -> StoreResult<()> {
        self.delete_where(artifact_id, None)
    }

    fn delete_unrecorded(&self, artifact_id: ArtifactId, created_by: EventId) -> StoreResult<()> {
        self.delete_where(artifact_id, Some(created_by))
    }

    fn finish_deletions(&self) -> StoreResult<usize> {
        // Under the writer lock throughout, as `delete` unlinks: a `put` of
        // the same content cannot decide to reuse a blob about to go, and
        // one that already did shares it, which keeps it.
        let mut connection = self.db.writer();
        let keys = crate::deletion::pending_blobs(&connection)?;
        let mut unlinked = 0;
        for key in &keys {
            let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if available_sharers(&tx, key)? == 0 {
                let path = self.blob_path(key);
                if path.exists() {
                    std::fs::remove_file(&path).map_err(|e| StoreError::io(path.display(), e))?;
                    unlinked += 1;
                }
            }
            tx.execute(
                "DELETE FROM session_deletion_work WHERE kind = 'BLOB' AND subject = ?1",
                [key],
            )?;
            tx.commit()?;
        }
        drop(connection);
        Ok(unlinked)
    }
}
