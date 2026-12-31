//! Storage errors.

use oath_core::DomainError;
use oath_core::event::{EventDecodeError, EventType, StreamSeq};

/// Result alias for storage operations.
pub type StoreResult<T> = Result<T, StoreError>;

/// Something went wrong talking to durable storage.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The underlying SQLite call failed.
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// A filesystem operation failed.
    #[error("io at {path}: {source}")]
    Io {
        /// What was being touched.
        path: String,
        /// The underlying failure.
        source: std::io::Error,
    },

    /// A row could not be turned back into a domain value.
    #[error("corrupt row in {table}.{column}: {message}")]
    CorruptRow {
        /// Which table.
        table: &'static str,
        /// Which column.
        column: &'static str,
        /// What was wrong.
        message: String,
    },

    /// A stored event payload could not be read forward.
    #[error(transparent)]
    EventDecode(#[from] EventDecodeError),

    /// A domain invariant was violated by data read back from storage.
    #[error(transparent)]
    Domain(#[from] DomainError),

    /// A turn that answered did not end: something was said to it that its model has not been
    /// given.
    #[error("turn {0} has been said something it has not heard")]
    Unheard(oath_core::ids::TurnId),

    /// A turn was not given what was said, or did not begin to answer it: it was taken back.
    #[error("message {0} was taken back, and no turn answers it")]
    TakenBack(oath_core::ids::EventId),

    /// Another writer advanced the stream first.
    ///
    /// An event and its state update commit together, so a losing writer must
    /// retry the whole thing rather than half of it.
    #[error("stream is at {actual} but the writer expected {expected}")]
    StreamSeqConflict {
        /// What the caller expected.
        expected: StreamSeq,
        /// What the stream is actually at.
        actual: StreamSeq,
    },

    /// A current-state row moved under an optimistic update.
    #[error("{entity} {id} is at version {actual} but the writer expected {expected}")]
    VersionConflict {
        /// Which kind of record.
        entity: &'static str,
        /// Which record.
        id: String,
        /// What the caller expected.
        expected: u64,
        /// What the row is actually at.
        actual: u64,
    },

    /// A record that was required does not exist.
    #[error("{entity} {id} not found")]
    NotFound {
        /// Which kind of record.
        entity: &'static str,
        /// Which record.
        id: String,
    },

    /// A lifecycle transition was refused because the record is not in the
    /// state it must leave from.
    ///
    /// Distinct from [`StoreError::VersionConflict`]: the records that raise it
    /// carry no version, because their transitions are one-way and a
    /// conditional update on the current status is already atomic. What the
    /// caller learns is the same, that someone else moved first, and what it
    /// must not do is the same too: treat the transition as having happened. A
    /// one-use grant consumed twice is sixth invariant broken.
    #[error("{entity} {id} is {actual}, so it cannot become {target}")]
    InvalidTransition {
        /// Which kind of record.
        entity: &'static str,
        /// Which record.
        id: String,
        /// The state the record is actually in.
        actual: String,
        /// The state the writer tried to move it to.
        target: &'static str,
    },

    /// A record that must be unique already exists.
    #[error("{entity} {id} already exists")]
    AlreadyExists {
        /// Which kind of record.
        entity: &'static str,
        /// Which record.
        id: String,
    },

    /// A record points at a row that is not there.
    ///
    /// Distinct from [`StoreError::AlreadyExists`] because SQLite reports both
    /// as `SQLITE_CONSTRAINT`. Conflating them tells a caller "this already
    /// exists" when the truth is "what you referenced does not", and a caller
    /// that handles the first by reusing the supposedly existing row then looks
    /// for something that was never written.
    #[error("{entity} {id} references a row that does not exist")]
    MissingReference {
        /// Which kind of record was being written.
        entity: &'static str,
        /// Which record.
        id: String,
    },

    /// The database schema is not one this build can use.
    #[error("schema version {found} is not usable by this build (expects {expected})")]
    SchemaMismatch {
        /// What the database is at.
        found: i64,
        /// What this build requires.
        expected: i64,
    },

    /// A migration failed or was tampered with.
    #[error("migration {version} ({name}): {message}")]
    Migration {
        /// The migration's version.
        version: i64,
        /// The migration's name.
        name: String,
        /// What went wrong.
        message: String,
    },

    /// A store with migrations to apply could not be copied first, so none
    /// was applied.
    #[error(
        "the store at {store} is at schema {from} and this build migrates it to {to}, copying it \
         first; the copy could not be taken ({reason}), so nothing was migrated"
    )]
    MigrationNotCopied {
        /// The store's file.
        store: String,
        /// The schema it is at.
        from: i64,
        /// The schema this build migrates it to.
        to: i64,
        /// Why no copy was taken.
        reason: String,
    },

    /// An artifact's bytes did not match its recorded digest.
    #[error("artifact {artifact_id} failed digest verification")]
    ArtifactCorrupt {
        /// Which artifact.
        artifact_id: String,
    },

    /// The artifact's content was purged; its record remains.
    ///
    /// Distinct from [`StoreError::NotFound`]: the artifact exists, and a
    /// reader can still see its identity, digest and metadata. Only the bytes
    /// are gone.
    #[error("artifact {artifact_id}'s content was purged")]
    ArtifactPurged {
        /// Which artifact.
        artifact_id: String,
    },

    /// A directory the host keeps its own state in, which it refuses: a
    /// link, not a directory, or another user's.
    #[error("{path} is refused: {reason}")]
    UnsafeDirectory {
        /// The directory.
        path: String,
        /// Why.
        reason: &'static str,
    },

    /// A store on a filesystem whose shared memory SQLite documents as
    /// unsafe for its write-ahead log, which it refuses to open on.
    #[error(
        "the store at {path} is on {filesystem}, a network or shared filesystem the store's \
         write-ahead log cannot rely on; use a directory on a local disk"
    )]
    UnsafeFilesystem {
        /// The store's directory.
        path: String,
        /// The filesystem's type, as the kernel's mount table names it.
        filesystem: String,
    },

    /// Content the restore store was asked for, or that a commit names, is
    /// not there: no row holds it, or its row's file is gone. A scan whose last
    /// commit meets this stores each again and commits once more.
    #[error("the restore store holds no content {}", digests.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))]
    RestoreContentGone {
        /// The contents not there.
        digests: Vec<oath_core::artifact::ContentDigest>,
    },

    /// Content the restore store read back does not match its digest.
    #[error("restore content {digest} failed digest verification")]
    RestoreContentCorrupt {
        /// The content.
        digest: oath_core::artifact::ContentDigest,
    },

    /// An event's payload exceeded the ledger's inline bound.
    #[error(
        "event {event_type} payload is {actual} bytes, over the {limit} byte inline bound; store it as an artifact"
    )]
    PayloadTooLarge {
        /// Which event type.
        event_type: EventType,
        /// The observed size.
        actual: usize,
        /// The bound.
        limit: usize,
    },
}

impl StoreError {
    /// Wrap an I/O failure with the path it happened at.
    pub(crate) fn io(path: impl std::fmt::Display, source: std::io::Error) -> Self {
        Self::Io {
            path: path.to_string(),
            source,
        }
    }

    /// Wrap a row decode failure.
    pub(crate) fn corrupt(
        table: &'static str,
        column: &'static str,
        message: impl std::fmt::Display,
    ) -> Self {
        Self::CorruptRow {
            table,
            column,
            message: message.to_string(),
        }
    }
}
