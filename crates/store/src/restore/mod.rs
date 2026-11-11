//! The restore store: undo's copy of each folder's content, kept to put
//! back, outside the artifact record model.
//!
//! A content-addressed store of its own under the data directory,
//! `restore/<two hex>/<digest>`, beside the artifact store's `artifacts/`.
//! A **blob** is one content, a scan's state or a span's change list, by
//! its BLAKE3 digest, compressed with zstd when it is valid UTF-8 and not
//! otherwise (**Provisional**: rule, applied to source code, which is mostly
//! text), with a row in `restore_blobs`. No event names a blob and no artifact
//! is one: what history names is a restore point's and a scan's rows, which
//! outlive their content.
//!
//! **Durable before its row**, as an artifact's blob is (M21): written to
//! `restore/tmp`, synced, renamed into place, its shard directory synced and a
//! new shard directory's parent synced too, and only then its row committed.
//! **Off the writer, in batches:** the costly part, hashing, compressing,
//! writing and syncing each temporary ([`RestoreStore::stage`]), takes no lock
//! of the store's; under the store's writer, one `IMMEDIATE` transaction for
//! each batch of at most [`BATCH_BLOBS`] renames each temporary whose digest
//! has no row into place, syncs each shard it touched and each new shard's
//! parent once, and inserts the rows ([`RestoreStore::store`]); a digest whose
//! row exists by then is reused and its temporary removed. The caller's own
//! rows commit last ([`RestoreStore::commit_naming`]), every digest it reused
//! rather than stored checked again in that transaction, since a removal may
//! have taken it since; any gone is staged and stored again and the last
//! transaction made again. A blob's row goes only when no row names its digest,
//! and its file only after that commits, under the writer still
//! ([`RestoreStore::remove_contents`]), so no removal unlinks a blob a scan has
//! just renamed into place, and no scan reuses one a removal has decided to
//! remove. Contrast `LocalCasArtifactStore::put`, which decides and writes
//! inside its transaction: right for one artifact, and unchanged.
//!
//! **Backup**: a consistent backup takes the restore store with the store,
//! every blob a row names ([`backup_files`]), or leaves out every restore
//! table's row and every restore blob together ([`leave_out_of_backup`]), its
//! restore points then reading `EXPIRED` where an event names one. Which a
//! person gets is backup.

pub mod expiry;
pub mod state;

use std::collections::BTreeSet;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::{Connection, TransactionBehavior};

use oath_core::artifact::{Compression, ContentDigest};
use oath_core::event::{EventEnvelope, NewEvent};
use oath_core::ids::WorkspaceId;
use oath_core::restore::{ChangeListEntry, WorkspaceScanStatus};
use oath_core::time::Clock;

use crate::db::Database;
use crate::error::{StoreError, StoreResult};
use crate::event::{EventWriter, StateMutation};
use crate::repository::restore::{self as rows, RestoreBlob};

pub use expiry::{Expired, Orphans, PASS_BLOBS, Retention};
pub use state::{FolderState, ScanState, StateBlobContent, StateDifference};

/// The most blobs one transaction under the writer renames into place and
/// records.
///
/// **Provisional**, number: a folder's first scan of tens of thousands of files
/// would otherwise hold the writer for every rename and up to 256 shard syncs
/// at once, which is not small; at 2,000 a batch's renames and syncs are a
/// short hold, and every other commit of the host waits at most that.
pub const BATCH_BLOBS: usize = 2_000;

/// How many times a caller's last commit is made again when contents it
/// reused were removed under it, each time storing them again.
///
/// **Provisional**: a removal takes a content only when no row names it,
/// which a scan's own commit ends at once, so a second attempt is all a
/// real race needs; eight leave room and still end a loop that never
/// settles with a refusal rather than a hang.
pub const COMMIT_ATTEMPTS: usize = 8;

/// The directory of temporaries, under the store's root.
const TEMPORARIES: &str = "tmp";

/// One step of a blob's write, which a test of the store's durability
/// watches in a build with the `fault-injection` feature
/// (`RestoreStore::observed`), in the order they happen.
///
/// Not failpoints: a failpoint is a name the fault matrix drives through
/// the `oath` binary, and no host stores in the restore store until the
/// milestone's takes restore points; the scan's own point,
/// `restore_point.stored`, comes with the scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// A temporary written whole and synced, off the writer.
    TemporarySynced,
    /// A temporary renamed into place, its directory not yet synced.
    Renamed,
    /// A directory synced: a shard a blob was renamed into, or the
    /// store's root for a new shard.
    DirectorySynced,
    /// A batch's rows committed: how many blobs it stored.
    BatchCommitted {
        /// How many blobs the batch recorded.
        blobs: usize,
    },
    /// A blob's file unlinked, its row gone.
    Unlinked,
}

#[cfg(feature = "fault-injection")]
type Observer = Arc<dyn Fn(Step, &Path) + Send + Sync>;

/// The restore store, rooted at a directory.
pub struct RestoreStore {
    root: PathBuf,
    db: Arc<Database>,
    clock: Arc<dyn Clock>,
    /// The latest state each folder's [`Self::latest_state`] read, kept by
    /// the scan whose state it is ([`Read`]).
    read: std::sync::Mutex<std::collections::HashMap<WorkspaceId, Read>>,
    #[cfg(feature = "fault-injection")]
    observer: Option<Observer>,
}

/// The most temporaries a restore store syncs at once before it places
/// them ([`RestoreStore::store`]).
///
/// **Provisional**: measured on the development host's encrypted btrfs, one
/// file's sync took about 5 ms alone; two hundred took about 60 ms on 64
/// threads and 200 ms on 16, two thousand about 0.5 s on 64 and 2 s on 16; and
/// a shard directory's, after the renames into it, about 12 ms alone.
/// Sixty-four threads, each a share of the batch, take most of that gain at the
/// cost of threads that wait on the disk.
pub const SYNCED_AT_ONCE: usize = 64;

/// How many folders' latest states a restore store keeps read
/// ([`RestoreStore::latest_state`]).
///
/// **Provisional**: a host works in a few folders at a time, and each kept
/// state is as large as its folder's listing; one let go costs its next
/// scan one whole read of its sequence.
pub const STATES_KEPT: usize = 8;

/// A folder's state as [`RestoreStore::latest_state`] last read it from the
/// sequence, with the place of the whole state it was read from.
///
/// A scan's state is fixed once committed: its row names its blob by
/// digest, and nothing changes either but expiry, which clears a row's
/// digest and never another's. So the state read at a scan is the state at
/// that scan for as long as the rows from the whole state it was read from
/// to it still name the same scans and blobs, and the next read of the
/// folder starts from it, applying only the differences committed since,
/// rather than decoding the whole sequence again: a scan of fifty thousand
/// files reads two hundred entries rather than fifty thousand. Each read checks
/// the rows as [`RestoreStore::state_at`] does, and one that finds them changed
/// reads the sequence whole.
#[derive(Debug, Clone)]
struct Read {
    /// The state, at its scan.
    state: FolderState,
}

impl std::fmt::Debug for RestoreStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestoreStore")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

/// One content written to the restore store's temporaries and synced, not
/// yet in place: what [`RestoreStore::stage`] makes off the writer and
/// [`RestoreStore::store`] places under it. Dropped unplaced, its
/// temporary is removed.
#[derive(Debug)]
pub struct Staged {
    digest: ContentDigest,
    size: u64,
    stored_size: u64,
    compression: Compression,
    temporary: PathBuf,
    placed: bool,
}

impl Staged {
    /// The content's digest.
    #[must_use]
    pub fn digest(&self) -> &ContentDigest {
        &self.digest
    }

    /// The content's size.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.placed {
            let _ = std::fs::remove_file(&self.temporary);
        }
    }
}

/// Which contents the store holds, asked of one read connection
/// ([`RestoreStore::holding`]).
pub struct Holding {
    connection: Connection,
}

impl std::fmt::Debug for Holding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Holding").finish_non_exhaustive()
    }
}

impl Holding {
    /// Whether a row holds `digest` now, as [`RestoreStore::contains`]
    /// says.
    ///
    /// # Errors
    ///
    /// Returns the store's error if the row cannot be read.
    pub fn contains(&self, digest: &ContentDigest) -> StoreResult<bool> {
        Ok(rows::blob(&self.connection, digest)?.is_some())
    }
}

/// What [`RestoreStore::store`] did with what was staged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stored {
    /// The digests stored new, their rows committed.
    pub stored: Vec<ContentDigest>,
    /// The digests whose row was there by then, reused and their
    /// temporaries removed: each is checked again by the caller's last
    /// commit ([`RestoreStore::commit_naming`]).
    pub reused: Vec<ContentDigest>,
    /// The bytes of content stored new, before compression.
    pub bytes: u64,
}

/// What [`RestoreStore::remove_contents`] removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Removed {
    /// The folder's `restore_contents` rows removed.
    pub contents: usize,
    /// The blobs no row named any more, their rows and files removed.
    pub blobs: usize,
    /// Those blobs' bytes as stored.
    pub bytes: u64,
}

impl RestoreStore {
    /// Open, making it if absent, a store rooted at `root`: the root its
    /// user's alone ([`crate::paths::secure_root`]), since it holds a copy
    /// of the person's folders, and its temporaries' directory in it.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::UnsafeDirectory`] for a root that is a link or
    /// another user's, and [`StoreError::Io`] when it cannot be made.
    pub fn open(
        root: impl Into<PathBuf>,
        db: Arc<Database>,
        clock: Arc<dyn Clock>,
    ) -> StoreResult<Self> {
        let root = root.into();
        crate::paths::secure_root(&root)?;
        let temporaries = root.join(TEMPORARIES);
        match std::fs::create_dir(&temporaries) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(StoreError::io(temporaries.display(), error)),
        }
        Ok(Self::open_existing(root, db, clock))
    }

    /// Open a store over `root` as it is, making nothing: for a reader that
    /// must change nothing it looks at, as `oath doctor` must not.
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
            read: std::sync::Mutex::default(),
            #[cfg(feature = "fault-injection")]
            observer: None,
        }
    }

    /// The same store, telling `observer` of each step of every write, for
    /// a test of its durability's order: a build with the `fault-injection`
    /// feature alone.
    #[cfg(feature = "fault-injection")]
    #[must_use]
    pub fn observed(mut self, observer: impl Fn(Step, &Path) + Send + Sync + 'static) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }

    /// The store's root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn step(&self, step: Step, at: &Path) {
        #[cfg(feature = "fault-injection")]
        if let Some(observer) = &self.observer {
            observer(step, at);
        }
        #[cfg(not(feature = "fault-injection"))]
        let _ = (step, at);
    }

    /// Where the blob of `digest` is kept: `<root>/<two hex>/<hex>`.
    #[must_use]
    pub fn blob_path(&self, digest: &ContentDigest) -> PathBuf {
        blob_path(&self.root, digest)
    }

    /// Write `bytes` to a temporary of their own, compressed where they are
    /// text, taking no lock of the store's: the costly part of storing a
    /// content, done before the writer is taken. It is synced when it is
    /// placed, before the writer is taken ([`Self::store`]), with the rest of
    /// its batch at once.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] when the temporary cannot be written, and
    /// then nothing of it is left.
    pub fn stage(&self, bytes: &[u8]) -> StoreResult<Staged> {
        let digest = crate::artifact::content_digest(bytes);
        let compression = if std::str::from_utf8(bytes).is_ok() {
            Compression::Zstd
        } else {
            Compression::None
        };
        let encoded = match compression {
            Compression::None => std::borrow::Cow::Borrowed(bytes),
            Compression::Zstd => std::borrow::Cow::Owned(
                zstd::stream::encode_all(bytes, crate::artifact::local_cas::ZSTD_LEVEL)
                    .map_err(|e| StoreError::io(self.root.display(), e))?,
            ),
        };
        let (temporary, mut file) = self.temporary(&digest)?;
        let staged = Staged {
            digest,
            size: bytes.len() as u64,
            stored_size: encoded.len() as u64,
            compression,
            temporary,
            placed: false,
        };
        // A failure drops `staged`, which removes the temporary.
        file.write_all(&encoded)
            .map_err(|e| StoreError::io(staged.temporary.display(), e))?;
        drop(file);
        Ok(staged)
    }

    /// Sync every temporary of `batch`, off the writer and before any is
    /// renamed into place: a rename that landed before its data would leave
    /// a row naming an empty file after a crash. At most
    /// [`SYNCED_AT_ONCE`] at a time, each on a thread of its own, since a
    /// disk takes many syncs together in little more than the time of one; each
    /// is synced whole all the same.
    fn sync_staged(&self, batch: &[Staged]) -> StoreResult<()> {
        self.at_once(batch, |staged| self.sync_temporary(&staged.temporary))
    }

    /// `sync` each of `items`, at most [`SYNCED_AT_ONCE`] at a time, each
    /// share on a thread of its own: every one synced, and the first error
    /// returned once all have ended.
    fn at_once<T: Sync>(
        &self,
        items: &[T],
        sync: impl Fn(&T) -> StoreResult<()> + Sync,
    ) -> StoreResult<()> {
        if items.len() <= 1 {
            return items.iter().try_for_each(&sync);
        }
        let share = items.len().div_ceil(SYNCED_AT_ONCE);
        let sync = &sync;
        std::thread::scope(|scope| {
            let syncing: Vec<_> = items
                .chunks(share)
                .map(|chunk| scope.spawn(move || chunk.iter().try_for_each(sync)))
                .collect();
            let mut first = Ok(());
            for thread in syncing {
                let ended = thread.join().unwrap_or_else(|_| {
                    Err(StoreError::io(
                        self.root.display(),
                        std::io::Error::other("a sync did not finish"),
                    ))
                });
                if first.is_ok() {
                    first = ended;
                }
            }
            first
        })
    }

    /// Sync the temporary at `at`, opened again, and say so to an
    /// observer.
    fn sync_temporary(&self, at: &Path) -> StoreResult<()> {
        std::fs::File::open(at)
            .and_then(|file| file.sync_all())
            .map_err(|e| StoreError::io(at.display(), e))?;
        self.step(Step::TemporarySynced, at);
        Ok(())
    }

    /// Sync the directory `dir`, so the entries made in it survive a crash,
    /// and say so to an observer.
    fn sync_directory(&self, dir: &Path) -> StoreResult<()> {
        std::fs::File::open(dir)
            .and_then(|handle| handle.sync_all())
            .map_err(|e| StoreError::io(dir.display(), e))?;
        self.step(Step::DirectorySynced, dir);
        Ok(())
    }

    /// A temporary of this store's own, made new, its user's alone.
    fn temporary(&self, digest: &ContentDigest) -> StoreResult<(PathBuf, std::fs::File)> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = self.root.join(TEMPORARIES).join(format!(
                "{}.{}.{}",
                digest.to_hex(),
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => return Ok((path, file)),
                // Left by an earlier process of the same number: the next.
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(StoreError::io(path.display(), error)),
            }
        }
    }

    /// Whether a row holds `digest` now, read without the writer: a scan
    /// that finds one reuses it rather than staging the content, and its
    /// last commit checks it again ([`Self::commit_naming`]).
    ///
    /// # Errors
    ///
    /// Returns the store's error if the row cannot be read.
    pub fn contains(&self, digest: &ContentDigest) -> StoreResult<bool> {
        Ok(rows::blob(&self.db.reader()?, digest)?.is_some())
    }

    /// A reader of which contents the store holds, its connection opened
    /// once: for a scan that asks of every file it reads, where opening a
    /// connection for each would cost more than the reading.
    ///
    /// # Errors
    ///
    /// Returns the store's error if the connection cannot be opened.
    pub fn holding(&self) -> StoreResult<Holding> {
        Ok(Holding {
            connection: self.db.reader()?,
        })
    }

    /// Place what was staged, under the store's writer, in batches of at
    /// most [`BATCH_BLOBS`]: in one `IMMEDIATE` transaction a batch renames
    /// each temporary whose digest has no row into place, syncs each shard
    /// directory it touched and each new shard's parent once, inserts the
    /// blobs' rows, and commits. A digest whose row exists by then, or one
    /// placed earlier in the same call, is reused and its temporary removed. A
    /// batch that fails removes what it renamed, which no row names, before it
    /// lets the writer go.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] when a rename or a sync fails, and the
    /// store's error when a row cannot be written; the batches before it
    /// stand.
    pub fn store(&self, staged: Vec<Staged>) -> StoreResult<Stored> {
        self.store_batches(staged, false)
    }

    /// As [`Self::store`], for a restore point's scan storing the folder's
    /// content: each batch reaches the failpoint `restore_point.stored` once
    /// its blobs are renamed into place and synced and before its rows
    /// commit, where a host killed leaves blobs no row names and a full
    /// disk refuses the batch. A scan's state and a span's change list are
    /// stored with [`Self::store`] and [`Self::put`], which do not reach it.
    ///
    /// # Errors
    ///
    /// As [`Self::store`].
    pub fn store_content(&self, staged: Vec<Staged>) -> StoreResult<Stored> {
        self.store_batches(staged, true)
    }

    fn store_batches(&self, staged: Vec<Staged>, content: bool) -> StoreResult<Stored> {
        let mut out = Stored::default();
        let mut staged = staged.into_iter().peekable();
        while staged.peek().is_some() {
            let batch: Vec<Staged> = staged.by_ref().take(BATCH_BLOBS).collect();
            // Synced before the writer is taken, so no commit waits on it.
            self.sync_staged(&batch)?;
            self.store_batch(batch, content, &mut out)?;
        }
        Ok(out)
    }

    fn store_batch(&self, batch: Vec<Staged>, content: bool, out: &mut Stored) -> StoreResult<()> {
        let mut connection = self.db.writer();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored_at = self.clock.now();
        let mut placed: Vec<(PathBuf, RestoreBlob)> = Vec::new();
        let result = (|| -> StoreResult<()> {
            let mut shards: BTreeSet<PathBuf> = BTreeSet::new();
            let mut new_shard = false;
            let mut seen: BTreeSet<ContentDigest> = BTreeSet::new();
            for mut staged in batch {
                if seen.contains(&staged.digest) || rows::blob(&tx, &staged.digest)?.is_some() {
                    // Reused: its row is there, so its file is; this
                    // temporary goes as `staged` drops.
                    out.reused.push(staged.digest.clone());
                    continue;
                }
                let target = blob_path(&self.root, &staged.digest);
                let shard = target.parent().expect("a blob is in a shard").to_owned();
                match std::fs::create_dir(&shard) {
                    Ok(()) => new_shard = true,
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(StoreError::io(shard.display(), error)),
                }
                std::fs::rename(&staged.temporary, &target)
                    .map_err(|e| StoreError::io(target.display(), e))?;
                staged.placed = true;
                self.step(Step::Renamed, &target);
                seen.insert(staged.digest.clone());
                shards.insert(shard);
                placed.push((
                    target,
                    RestoreBlob {
                        digest: staged.digest.clone(),
                        size: staged.size,
                        stored_size: staged.stored_size,
                        compression: staged.compression,
                        stored_at,
                    },
                ));
            }
            // Every shard a rename touched, once, then the root once for a
            // shard made new: each rename durable before any row names it.
            // The shards at once, as a batch's temporaries are synced.
            let shards: Vec<PathBuf> = shards.into_iter().collect();
            self.at_once(&shards, |shard| self.sync_directory(shard))?;
            if new_shard {
                self.sync_directory(&self.root)?;
            }
            #[cfg(feature = "fault-injection")]
            if content {
                // A scan's content renamed into place and synced, its rows
                // not committed.
                oath_core::failpoint!(
                    "restore_point.stored",
                    at = self.root.to_string_lossy(),
                    |injected: oath_core::failpoint::Injected| {
                        StoreError::io(
                            self.root.display(),
                            injected.io_error("restore_point.stored"),
                        )
                    }
                );
            }
            #[cfg(not(feature = "fault-injection"))]
            let _ = content;
            for (_, blob) in &placed {
                rows::insert_blob(&tx, blob)?;
            }
            Ok(())
        })();
        let committed = result.and_then(|()| tx.commit().map_err(StoreError::from));
        if let Err(error) = committed {
            // No row names what this batch renamed: removed while the
            // writer is held, so no other batch has reused it.
            for (target, _) in &placed {
                let _ = std::fs::remove_file(target);
            }
            return Err(error);
        }
        drop(connection);
        self.step(
            Step::BatchCommitted {
                blobs: placed.len(),
            },
            &self.root,
        );
        for (_, blob) in placed {
            out.bytes += blob.size;
            out.stored.push(blob.digest);
        }
        Ok(())
    }

    /// Stage `bytes` and store them alone: for a state or a change list,
    /// one blob a commit names.
    ///
    /// # Errors
    ///
    /// As [`Self::stage`] and [`Self::store`].
    pub fn put(&self, bytes: &[u8]) -> StoreResult<(ContentDigest, Stored)> {
        let staged = self.stage(bytes)?;
        let digest = staged.digest.clone();
        Ok((digest, self.store(vec![staged])?))
    }

    /// Make the caller's last commit, the rows that name what it stored
    /// and reused, through `writer`: `batch` gives the events and their
    /// mutations, built under the writer, and every digest in `reused` is
    /// checked again in the same transaction. Where one is gone, a removal
    /// having taken its row since, nothing is committed: `restage` gives its
    /// content again, from its file in the folder, it is stored, and the commit
    /// is made again, at most [`COMMIT_ATTEMPTS`] times. So a commit never
    /// names a blob that is gone.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::RestoreContentGone`] when a content is gone
    /// and `restage` cannot give it again, or gives other content, or
    /// still after the last attempt; otherwise whatever the commit or the
    /// store returns.
    pub fn commit_naming<'a>(
        &self,
        writer: &EventWriter,
        reused: impl IntoIterator<Item = &'a ContentDigest> + Clone,
        restage: &mut dyn FnMut(&ContentDigest) -> StoreResult<Option<Staged>>,
        batch: &mut dyn FnMut() -> Vec<(NewEvent, Vec<StateMutation>)>,
    ) -> StoreResult<Vec<EventEnvelope>> {
        let mut gone = Vec::new();
        for _ in 0..COMMIT_ATTEMPTS {
            let result = writer.commit_deciding(|connection| {
                let missing = rows::missing_blobs(connection, reused.clone())?;
                if !missing.is_empty() {
                    return Err(StoreError::RestoreContentGone { digests: missing });
                }
                Ok(((), batch()))
            });
            match result {
                Ok(((), envelopes)) => return Ok(envelopes),
                Err(StoreError::RestoreContentGone { digests }) => {
                    let mut again = Vec::with_capacity(digests.len());
                    for digest in &digests {
                        match restage(digest)? {
                            Some(staged) if staged.digest == *digest => again.push(staged),
                            _ => {
                                return Err(StoreError::RestoreContentGone {
                                    digests: vec![digest.clone()],
                                });
                            }
                        }
                    }
                    self.store(again)?;
                    gone = digests;
                }
                Err(other) => return Err(other),
            }
        }
        Err(StoreError::RestoreContentGone { digests: gone })
    }

    /// A content's bytes, decompressed and checked against its digest.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::RestoreContentGone`] for a content with no row
    /// or whose file is gone, and [`StoreError::RestoreContentCorrupt`] for
    /// one that does not match its digest.
    pub fn read(&self, digest: &ContentDigest) -> StoreResult<Vec<u8>> {
        let gone = || StoreError::RestoreContentGone {
            digests: vec![digest.clone()],
        };
        let blob = rows::blob(&self.db.reader()?, digest)?.ok_or_else(gone)?;
        let path = self.blob_path(digest);
        let raw = match std::fs::read(&path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(gone()),
            Err(error) => return Err(StoreError::io(path.display(), error)),
        };
        let bytes = match blob.compression {
            Compression::None => raw,
            Compression::Zstd => zstd::stream::decode_all(raw.as_slice()).map_err(|_| {
                StoreError::RestoreContentCorrupt {
                    digest: digest.clone(),
                }
            })?,
        };
        if crate::artifact::content_digest(&bytes) != *digest || bytes.len() as u64 != blob.size {
            return Err(StoreError::RestoreContentCorrupt {
                digest: digest.clone(),
            });
        }
        Ok(bytes)
    }

    /// The state of a folder's scan at its place `seq`, read from the
    /// sequence: the latest whole state at or before it, and every difference
    /// after that up to it, applied in order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] for a place with no scan, or one
    /// whose state, or a state it is read through, was not stored or has
    /// expired; as [`Self::read`] for a blob gone or corrupt; and
    /// [`StoreError::CorruptRow`] for a blob that is not the state its row
    /// says.
    pub fn state_at(&self, workspace_id: WorkspaceId, seq: u64) -> StoreResult<FolderState> {
        self.read_at(workspace_id, seq).map(|read| read.state)
    }

    /// As [`Self::state_at`], with the place of the whole state it was read
    /// from.
    fn read_at(&self, workspace_id: WorkspaceId, seq: u64) -> StoreResult<Read> {
        let connection = self.db.reader()?;
        let not_kept = |what: String| StoreError::NotFound {
            entity: "scan state",
            id: what,
        };
        let target = rows::scan_at(&connection, workspace_id, seq)?
            .ok_or_else(|| not_kept(format!("{workspace_id} #{seq}")))?;
        if target.state_digest.is_none() {
            return Err(not_kept(target.id.to_string()));
        }
        let whole = rows::whole_at_or_before(&connection, workspace_id, seq)?
            .ok_or_else(|| not_kept(target.id.to_string()))?;
        let mut state = match self.decode_scan(&whole)? {
            StateBlobContent::Whole(state) => state,
            StateBlobContent::Difference(_) => {
                return Err(StoreError::corrupt(
                    "workspace_scans",
                    "state_digest",
                    format!("{}: a whole scan's state is a difference", whole.id),
                ));
            }
        };
        let whole_entries = state.len() as u64;
        let mut since_whole = 0u64;
        let mut at = whole.clone();
        for scan in rows::scans_for_folder(&connection, workspace_id, whole.seq + 1)? {
            if scan.seq > seq {
                break;
            }
            // Each difference is from the scan just before it, which held
            // a state: a gap or a scan with none breaks the chain.
            if scan.seq != at.seq + 1
                || scan.whole
                || scan.status != WorkspaceScanStatus::Kept
                || scan.state_digest.is_none()
            {
                return Err(not_kept(scan.id.to_string()));
            }
            let StateBlobContent::Difference(difference) = self.decode_scan(&scan)? else {
                return Err(not_kept(scan.id.to_string()));
            };
            since_whole += difference.len() as u64;
            state.apply(&difference);
            at = scan;
        }
        if at.seq != seq {
            return Err(not_kept(target.id.to_string()));
        }
        let whole_next = rows::scans_for_folder(&connection, workspace_id, seq + 1)?
            .iter()
            .any(|later| later.state_digest.is_none());
        Ok(Read {
            state: FolderState {
                scan: at,
                state: Arc::new(state),
                whole_entries,
                since_whole,
                whole_next,
            },
        })
    }

    /// Keep `read` as the state this store read last of `workspace_id`,
    /// within [`STATES_KEPT`] folders: past the bound, another folder's is
    /// let go, its next read whole, since a folder's state is as large as
    /// the folder.
    fn keep_read(&self, workspace_id: WorkspaceId, read: Read) {
        let mut kept = self
            .read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !kept.contains_key(&workspace_id)
            && kept.len() >= STATES_KEPT
            && let Some(other) = kept.keys().next().copied()
        {
            kept.remove(&other);
        }
        kept.insert(workspace_id, read);
    }

    /// The state at `seq` read on from `read`, the state this store read
    /// last of the folder, applying each difference committed after it:
    /// `None` where `read` is not one the sequence still reads through to
    /// `seq` ([`Read`]), and the sequence is then read whole. Checks the
    /// rows from the whole state to `seq` as [`Self::state_at`] does.
    fn read_on(
        &self,
        connection: &Connection,
        workspace_id: WorkspaceId,
        seq: u64,
        mut read: Read,
    ) -> StoreResult<Option<Read>> {
        let Some(whole) = rows::whole_at_or_before(connection, workspace_id, seq)? else {
            return Ok(None);
        };
        let from = read.state.scan.seq;
        if from > seq || from < whole.seq {
            return Ok(None);
        }
        let mut chain = rows::scans_for_folder(connection, workspace_id, whole.seq)?;
        chain.retain(|scan| scan.seq <= seq);
        // The rows from the whole state to `seq` as `state_at` reads them:
        // each a kept difference of the scan just before it, the whole one
        // first; the scan it was read at among them, a row a folder's
        // sequence never replaces, so still the state it was read as.
        let mut at = whole.seq;
        for scan in &chain {
            let expected = if scan.seq == whole.seq {
                scan.id == whole.id
            } else {
                scan.seq == at + 1
                    && !scan.whole
                    && scan.status == WorkspaceScanStatus::Kept
                    && scan.state_digest.is_some()
            };
            if !expected {
                return Ok(None);
            }
            at = scan.seq;
        }
        if at != seq {
            return Ok(None);
        }
        for scan in chain.into_iter().filter(|scan| scan.seq > from) {
            let StateBlobContent::Difference(difference) = self.decode_scan(&scan)? else {
                return Ok(None);
            };
            read.state.since_whole += difference.len() as u64;
            Arc::make_mut(&mut read.state.state).apply(&difference);
            read.state.scan = scan;
        }
        // Whether a later scan stored nothing is the caller's to say:
        // `seq` is the folder's latest stored scan (`latest_state`).
        read.state.whole_next = false;
        Ok(Some(read))
    }

    /// A folder's latest stored state: the latest scan that stored one,
    /// read from the sequence, and whether a later scan stored none, so
    /// the next is whole. `None` for a folder with no stored state, whose
    /// next scan is its first whole one.
    ///
    /// # Errors
    ///
    /// As [`Self::state_at`].
    pub fn latest_state(&self, workspace_id: WorkspaceId) -> StoreResult<Option<FolderState>> {
        let connection = self.db.reader()?;
        // The latest scan that stored a state, and whether any came after
        // it, each one row read rather than the folder's whole sequence.
        let Some(stored) = rows::latest_stored_scan(&connection, workspace_id)? else {
            return Ok(None);
        };
        let seq = stored.seq;
        let later_unstored =
            rows::latest_scan(&connection, workspace_id)?.is_some_and(|latest| latest.seq > seq);
        // The state read last of the folder, taken so it is shared with no
        // other while differences are applied to it, read on from where it
        // stands, or the sequence read whole.
        let kept = self
            .read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&workspace_id);
        let read = match kept {
            Some(kept) => self.read_on(&connection, workspace_id, seq, kept)?,
            None => None,
        };
        drop(connection);
        let read = match read {
            Some(read) => read,
            None => self.read_at(workspace_id, seq)?,
        };
        self.keep_read(workspace_id, read.clone());
        let mut latest = read.state;
        latest.whole_next |= later_unstored;
        Ok(Some(latest))
    }

    fn decode_scan(
        &self,
        scan: &oath_core::restore::WorkspaceScan,
    ) -> StoreResult<StateBlobContent> {
        let digest = scan
            .state_digest
            .as_ref()
            .ok_or_else(|| StoreError::NotFound {
                entity: "scan state",
                id: scan.id.to_string(),
            })?;
        state::decode_state(&self.read(digest)?, scan)
    }

    /// A closed restore point's change list, by its digest.
    ///
    /// # Errors
    ///
    /// As [`Self::read`], and [`StoreError::CorruptRow`] for a blob that is
    /// not a change list.
    pub fn change_list(&self, digest: &ContentDigest) -> StoreResult<Vec<ChangeListEntry>> {
        state::decode_change_list(&self.read(digest)?)
    }

    /// Remove what `workspace_id` holds of each of `digests` that it may
    /// let go, judged again under the writer as
    /// [`rows::removable_contents`] judges it, and each blob no row names
    /// after that: its row first, in the transaction, and its file after
    /// the commit, under the writer still, only while no row names the
    /// digest. Expiry, the milestone's, calls it.
    ///
    /// # Errors
    ///
    /// Returns the store's error if the rows cannot be written, and
    /// [`StoreError::Io`] when a file cannot be removed, which leaves it
    /// for the orphans' removal at a host's start.
    pub fn remove_contents(
        &self,
        workspace_id: WorkspaceId,
        digests: &[ContentDigest],
    ) -> StoreResult<Removed> {
        let mut connection = self.db.writer();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut out = Removed::default();
        let mut unlink = Vec::new();
        for digest in digests {
            if !rows::content_removable(&tx, workspace_id, digest)? {
                continue;
            }
            rows::remove_content_row(&tx, workspace_id, digest)?;
            out.contents += 1;
            let stored_size = rows::blob(&tx, digest)?.map_or(0, |b| b.stored_size);
            if rows::remove_blob_row(&tx, digest)? {
                unlink.push(digest.clone());
                out.bytes += stored_size;
            }
        }
        tx.commit()?;
        // After the commit, so a crash leaves a file no row names, which
        // the orphans' removal takes, and never a row with no file; under
        // the writer still, so no batch has reused a digest about to go.
        for digest in &unlink {
            self.unlink(&connection, digest)?;
            out.blobs += 1;
        }
        drop(connection);
        Ok(out)
    }

    /// Unlink each of `digests`' files that no row holds, under the writer:
    /// what a session's deletion leaves, its change lists' rows removed in
    /// its own transaction ([`crate::DeletedSession::restore_blobs`]).
    /// Returns how many were unlinked. A digest a scan stored again since
    /// has a row, and keeps its file.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] when a file cannot be removed.
    pub fn unlink_unnamed(&self, digests: &[ContentDigest]) -> StoreResult<usize> {
        let connection = self.db.writer();
        let mut unlinked = 0;
        for digest in digests {
            if rows::blob(&connection, digest)?.is_none() && self.unlink(&connection, digest)? {
                unlinked += 1;
            }
        }
        drop(connection);
        Ok(unlinked)
    }

    /// Unlink `digest`'s file, which the caller holds the writer over and
    /// has found no row for. Whether there was one.
    fn unlink(&self, connection: &Connection, digest: &ContentDigest) -> StoreResult<bool> {
        debug_assert!(matches!(rows::blob(connection, digest), Ok(None)));
        let path = self.blob_path(digest);
        match std::fs::remove_file(&path) {
            Ok(()) => {
                self.step(Step::Unlinked, &path);
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(StoreError::io(path.display(), error)),
        }
    }
}

/// Where a store rooted at `root` keeps the blob of `digest`.
#[must_use]
pub fn blob_path(root: &Path, digest: &ContentDigest) -> PathBuf {
    let hex = digest.to_hex();
    root.join(&hex[..2]).join(hex)
}

/// Every blob a consistent backup that takes the restore store with the
/// store must copy, read on `connection` in the snapshot the backup copies
/// the database: every blob a row names, by its digest and its file under
/// `root`. Each row's file is in place before its row commits, so each one
/// listed is there.
///
/// # Errors
///
/// Returns the store's error if the rows cannot be read.
pub fn backup_files(
    connection: &Connection,
    root: &Path,
) -> StoreResult<Vec<(ContentDigest, PathBuf)>> {
    let mut statement = connection.prepare("SELECT digest FROM restore_blobs ORDER BY digest")?;
    let digests: Vec<String> = statement
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    digests
        .into_iter()
        .map(|raw| {
            let digest: ContentDigest = raw
                .parse()
                .map_err(|e| StoreError::corrupt("restore_blobs", "digest", e))?;
            let path = blob_path(root, &digest);
            Ok((digest, path))
        })
        .collect()
}

/// Every table of the restore store's rows, in the order a backup that
/// leaves the restore store out removes them.
pub const RESTORE_TABLES: &[&str] = &[
    "restore_journal_paths",
    "restore_journal_points",
    "restore_point_contents",
    "restore_journals",
    "restore_points",
    "restore_contents",
    "workspace_scans",
    "restore_blobs",
];

/// Leave the restore store out of a backup: on `connection`, a backup's
/// own copy of the database and never the host's store, remove every row
/// of every restore table together, so the copy names no blob it does not have
/// and its restore points read `EXPIRED` where an event names one. Refused
/// while a restore is open, which a host's start must complete or roll back
/// from its journal, its staging directories and its restore points: such a
/// backup is taken with the restore store, or once the restore has settled.
/// Returns how many rows went.
///
/// # Errors
///
/// Returns [`StoreError::InvalidTransition`] while a restore journal is
/// unsettled, `OPEN` or `ROLLING_BACK` (the milestone's), and the store's error
/// if the rows cannot be removed.
pub fn leave_out_of_backup(connection: &mut Connection) -> StoreResult<usize> {
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let unsettled: Option<(String, String)> = rusqlite::OptionalExtension::optional(tx.query_row(
        "SELECT id, status FROM restore_journals WHERE status IN ('OPEN', 'ROLLING_BACK')
         LIMIT 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ))?;
    if let Some((id, status)) = unsettled {
        return Err(StoreError::InvalidTransition {
            entity: "restore journal",
            id,
            actual: status,
            target: "left out of a backup",
        });
    }
    // A journal and its own restore point name each other: checked once
    // the whole store is gone, at the commit.
    tx.pragma_update(None, "defer_foreign_keys", "ON")?;
    let mut removed = 0;
    for table in RESTORE_TABLES {
        removed += tx.execute(&format!("DELETE FROM {table}"), [])?;
    }
    tx.commit()?;
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn store(dir: &Path) -> RestoreStore {
        let db =
            Arc::new(Database::open(crate::DatabaseConfig::new(dir.join("state.db"))).unwrap());
        RestoreStore::open(
            dir.join("restore"),
            db,
            Arc::new(oath_core::time::FixedClock::new(
                oath_core::Timestamp::UNIX_EPOCH,
                1,
            )),
        )
        .unwrap()
    }

    // A batch's syncs, made at once on threads of their own, each run once, and
    // a sync that fails fails the batch, its error returned once every thread
    // has ended, never lost to another's success.
    #[test]
    fn a_batchs_syncs_each_run_once_and_a_failure_fails_the_batch() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let items: Vec<usize> = (0..200).collect();
        let ran = AtomicUsize::new(0);
        store
            .at_once(&items, |_| {
                ran.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .unwrap();
        assert_eq!(ran.load(Ordering::SeqCst), 200, "each once");
        for failing in [0, 7, 199] {
            let failed = store.at_once(&items, |n| {
                if *n == failing {
                    Err(StoreError::io(
                        "a sync",
                        std::io::Error::other(n.to_string()),
                    ))
                } else {
                    Ok(())
                }
            });
            assert!(failed.is_err(), "item {failing}'s failure fails the batch");
        }
        let one = store.at_once(&[1], |_| {
            Err(StoreError::io("a sync", std::io::Error::other("alone")))
        });
        assert!(one.is_err(), "a batch of one fails too");
    }

    // The states a store keeps read are bounded by folders, the one read last
    // always among them.
    #[test]
    fn a_store_keeps_the_states_it_read_of_at_most_its_bound_of_folders() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let world = oath_core::testing::DeterministicWorld::new(13);
        for _ in 0..STATES_KEPT + 3 {
            let workspace_id: WorkspaceId = world.next_id();
            let read = Read {
                state: FolderState {
                    scan: oath_core::restore::WorkspaceScan {
                        id: world.next_id(),
                        workspace_id,
                        seq: 1,
                        whole: true,
                        state_digest: None,
                        status: WorkspaceScanStatus::Kept,
                        coverage: oath_core::restore::RestoreCoverage::Whole,
                        not_kept: std::collections::BTreeMap::new(),
                        entries: 0,
                        stored_bytes: 0,
                        taken_at: oath_core::Timestamp::UNIX_EPOCH,
                    },
                    state: Arc::new(ScanState::new()),
                    whole_entries: 0,
                    since_whole: 0,
                    whole_next: false,
                },
            };
            store.keep_read(workspace_id, read.clone());
            store.keep_read(workspace_id, read);
            let kept = store.read.lock().unwrap();
            assert!(kept.len() <= STATES_KEPT, "{} kept", kept.len());
            assert!(kept.contains_key(&workspace_id), "the one read last");
        }
    }
}
