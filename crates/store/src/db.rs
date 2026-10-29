//! Opening and configuring the SQLite database.
//!
//! SQLite in WAL mode is the default canonical local database, with one
//! authoritative host-owned writer and many readers.
//!
//! The design requires startup to configure and validate `journal_mode=WAL`,
//! `foreign_keys=ON`, `busy_timeout`, and a synchronous policy, and notes that
//! the durability trade-off stays configurable because security and operation
//! journals may need more than low-value telemetry does.
//!
//! The default is `synchronous=FULL` for the whole database: under `NORMAL` an
//! operating system crash or a power loss can lose the last commits, among them
//! the one recording that an effect started, and the effect could then be
//! repeated with nothing to show it had happened.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, OpenFlags};

use crate::error::{StoreError, StoreResult};
use crate::migration;

/// How long rewriting the file and cutting the write-ahead log after a
/// deletion waits for another connection that holds either
/// ([`Database::scrub`]).
///
/// **Provisional.** Long enough for a reader's query in flight to finish,
/// short enough that a deletion holding the writer does not stall every
/// other write behind it for the whole `busy_timeout`; what is not done is
/// queued and done later, so waiting longer buys little.
pub const SCRUB_WAIT: std::time::Duration = std::time::Duration::from_millis(250);

/// SQLite's `synchronous` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SynchronousMode {
    /// `synchronous=FULL`. Survives an OS crash at the cost of an fsync per
    /// commit. The default.
    #[default]
    Full,
    /// `synchronous=NORMAL`. The usual WAL setting: durable across a process
    /// crash, and across an OS crash up to the last checkpoint.
    Normal,
    /// `synchronous=OFF`. Test-only; a power loss can corrupt the database.
    Off,
}

impl SynchronousMode {
    const fn pragma(self) -> &'static str {
        match self {
            Self::Full => "FULL",
            Self::Normal => "NORMAL",
            Self::Off => "OFF",
        }
    }
}

/// How to open the database.
#[derive(Debug, Clone)]
pub struct DatabaseConfig {
    /// Where the file lives. `:memory:` is not supported: WAL and the
    /// multi-connection reader model both need a real file.
    pub path: PathBuf,
    /// How long a blocked connection waits before returning `SQLITE_BUSY`.
    pub busy_timeout: std::time::Duration,
    /// The durability trade-off.
    pub synchronous: SynchronousMode,
    /// Whether to run `PRAGMA quick_check` at open.
    pub check_integrity_on_open: bool,
    /// Which database this is: the operational store or the evaluation store.
    pub schema: migration::Schema,
}

impl DatabaseConfig {
    /// A configuration for `path` with the defaults above.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            busy_timeout: std::time::Duration::from_secs(5),
            synchronous: SynchronousMode::Full,
            check_integrity_on_open: false,
            schema: migration::Schema::Operational,
        }
    }

    /// The same, for the evaluation store.
    #[must_use]
    pub fn evaluation(path: impl Into<PathBuf>) -> Self {
        Self {
            schema: migration::Schema::Evaluation,
            ..Self::new(path)
        }
    }
}

/// An open database with one write connection and on-demand read connections.
///
/// The write connection is behind a mutex because SQLite permits exactly one
/// writer, and because the host is specified to serialize authoritative writes
/// through a single writer regardless. Readers open their own connections and
/// are not blocked by the writer, which is the point of WAL.
#[derive(Debug)]
pub struct Database {
    path: PathBuf,
    config: DatabaseConfig,
    writer: Mutex<Connection>,
}

impl Database {
    /// Open (creating if absent), configure, and migrate the database.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if the file cannot be opened or a pragma
    /// does not take, [`StoreError::Io`] if the parent directory cannot be
    /// created, and [`StoreError::Migration`] if a migration fails.
    pub fn open(config: DatabaseConfig) -> StoreResult<Self> {
        if let Some(parent) = config.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| StoreError::io(parent.display(), e))?;
        }

        let connection = Connection::open_with_flags(
            &config.path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        configure(&connection, &config, true)?;

        if config.check_integrity_on_open {
            let result: String =
                connection.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
            if result != "ok" {
                return Err(StoreError::corrupt("database", "quick_check", result));
            }
        }

        migration::apply_schema(&connection, config.schema)?;

        Ok(Self {
            path: config.path.clone(),
            config,
            writer: Mutex::new(connection),
        })
    }

    /// Open a database that already exists, at the schema this build
    /// migrates to, without creating or migrating it: for a reader that
    /// must see a store as it was left, `oath doctor`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] if there is no database at the path,
    /// [`StoreError::SchemaMismatch`] if it is at another schema version, and
    /// [`StoreError::Sqlite`] if it cannot be opened or configured.
    pub fn open_existing(config: DatabaseConfig) -> StoreResult<Self> {
        if !config.path.is_file() {
            return Err(StoreError::NotFound {
                entity: "database",
                id: config.path.display().to_string(),
            });
        }
        let connection = Connection::open_with_flags(
            &config.path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        configure(&connection, &config, true)?;
        let found = migration::current_version(&connection)?;
        let expected = config.schema.target_version();
        if found != expected {
            return Err(StoreError::SchemaMismatch { found, expected });
        }
        Ok(Self {
            path: config.path.clone(),
            config,
            writer: Mutex::new(connection),
        })
    }

    /// The database file's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Borrow the single write connection.
    ///
    /// Held only inside this crate: callers append events through
    /// [`crate::EventWriter`] and read through the repositories, so nothing
    /// outside can issue arbitrary SQL against canonical state.
    pub(crate) fn writer(&self) -> MutexGuard<'_, Connection> {
        // A poisoned writer mutex means a previous writer panicked mid-call.
        // SQLite state is still consistent because the transaction was rolled
        // back on unwind, so recovering the guard is correct and far better than
        // making every later write fail.
        self.writer.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Open an independent read-only connection.
    ///
    /// WAL lets these proceed while the writer holds its transaction. The
    /// connection is opened `READ_ONLY` so a reader cannot become a second
    /// writer by accident.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if the connection cannot be opened or
    /// configured.
    pub fn reader(&self) -> StoreResult<Connection> {
        let connection = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        configure(&connection, &self.config, false)?;
        Ok(connection)
    }

    /// The schema version the database is at.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if the query fails.
    pub fn schema_version(&self) -> StoreResult<i64> {
        migration::current_version(&self.writer())
    }

    /// Rewrite the database file from what it holds now and cut its
    /// write-ahead log to nothing (`VACUUM`, then
    /// `PRAGMA wal_checkpoint(TRUNCATE)`): what a deletion does once it
    /// commits, so that neither a page of the file nor an older frame of the
    /// log still holds what it removed (as built after the sweep).
    /// `secure_delete` alone does not reach every copy: a page rebuilt before
    /// the deletion keeps stale bytes of cells it no longer holds in its unused
    /// space, and only a rewrite clears them.
    ///
    /// Best effort: a reader still reading an older snapshot holds the log,
    /// and another process's write holds the file, and this waits for
    /// either no longer than [`SCRUB_WAIT`]. Returns whether both were done.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if either fails for another reason
    /// than another connection holding the file or the log.
    pub fn scrub(&self) -> StoreResult<bool> {
        let connection = self.writer();
        self.scrub_on(&connection)
    }

    /// [`Self::scrub`] on the writer connection the caller already holds.
    pub(crate) fn scrub_on(&self, connection: &Connection) -> StoreResult<bool> {
        connection.busy_timeout(SCRUB_WAIT)?;
        let scrubbed = scrub(connection);
        connection.busy_timeout(self.config.busy_timeout)?;
        scrubbed
    }

    /// Run SQLite's integrity check.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if the check cannot run, and
    /// [`StoreError::CorruptRow`] if it reports a problem.
    pub fn check_integrity(&self) -> StoreResult<()> {
        let result: String = self
            .writer()
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        if result == "ok" {
            Ok(())
        } else {
            Err(StoreError::corrupt("database", "integrity_check", result))
        }
    }
}

/// `VACUUM`, then `PRAGMA wal_checkpoint(TRUNCATE)`, on `connection`:
/// whether both were done, `false` when another connection held the file or
/// the log.
fn scrub(connection: &Connection) -> StoreResult<bool> {
    let held = |error: &rusqlite::Error| {
        matches!(
            error,
            rusqlite::Error::SqliteFailure(failure, _)
                if matches!(
                    failure.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                )
        )
    };
    match connection.execute_batch("VACUUM") {
        Ok(()) => {}
        Err(error) if held(&error) => return Ok(false),
        Err(error) => return Err(error.into()),
    }
    match connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        row.get::<_, i64>(0)
    }) {
        // The first column is 1 when another connection kept the checkpoint
        // from completing.
        Ok(blocked) => Ok(blocked == 0),
        Err(error) if held(&error) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn configure(connection: &Connection, config: &DatabaseConfig, is_writer: bool) -> StoreResult<()> {
    connection.busy_timeout(config.busy_timeout)?;
    connection.pragma_update(None, "foreign_keys", "ON")?;

    if is_writer {
        // `journal_mode` is persistent in the file, but setting it on the writer
        // at every open means a database restored from a non-WAL copy is put
        // back into WAL rather than silently running in rollback-journal mode.
        let mode: String =
            connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(StoreError::corrupt(
                "database",
                "journal_mode",
                format!("expected WAL, got {mode}"),
            ));
        }
        connection.pragma_update(None, "synchronous", config.synchronous.pragma())?;
    }

    let foreign_keys: i64 = connection.query_row("PRAGMA foreign_keys", [], |row| row.get(0))?;
    if foreign_keys != 1 {
        return Err(StoreError::corrupt(
            "database",
            "foreign_keys",
            "foreign key enforcement is off",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap();
        (dir, db)
    }

    #[test]
    fn opening_configures_wal_and_foreign_keys() {
        let (_dir, db) = temp_db();
        let mode: String = db
            .writer()
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");

        let fk: i64 = db
            .writer()
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .unwrap();
        assert_eq!(fk, 1);
    }

    #[test]
    fn the_writer_is_durable_at_every_commit_by_default() {
        // Under NORMAL an OS crash could lose the commit that recorded an
        // effect as started, and the effect could then be repeated with no
        // trace. FULL is 2.
        let (_dir, db) = temp_db();
        let synchronous: i64 = db
            .writer()
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .unwrap();
        assert_eq!(synchronous, 2);
        assert_eq!(SynchronousMode::default(), SynchronousMode::Full);
    }

    #[test]
    fn readers_also_enforce_foreign_keys() {
        let (_dir, db) = temp_db();
        let reader = db.reader().unwrap();
        let fk: i64 = reader
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .unwrap();
        assert_eq!(fk, 1);
    }

    #[test]
    fn a_reader_cannot_write() {
        let (_dir, db) = temp_db();
        let reader = db.reader().unwrap();
        let result = reader.execute("CREATE TABLE sneaky (x INTEGER)", []);
        assert!(
            result.is_err(),
            "a read connection must not be able to mutate the database"
        );
    }

    #[test]
    fn opening_creates_missing_parent_directories() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("a").join("b").join("state.db");
        let db = Database::open(DatabaseConfig::new(&nested)).unwrap();
        assert!(nested.exists());
        assert!(db.schema_version().unwrap() > 0);
    }

    #[test]
    fn reopening_an_existing_database_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let first = Database::open(DatabaseConfig::new(&path)).unwrap();
        let version = first.schema_version().unwrap();
        drop(first);

        let second = Database::open(DatabaseConfig::new(&path)).unwrap();
        assert_eq!(second.schema_version().unwrap(), version);
        second.check_integrity().unwrap();
    }

    #[test]
    fn opening_an_existing_database_creates_and_migrates_nothing() {
        // `doctor` sees a store as it was left.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        assert!(matches!(
            Database::open_existing(DatabaseConfig::new(&path)),
            Err(StoreError::NotFound { .. })
        ));
        assert!(!path.exists(), "nothing is created");

        drop(Database::open(DatabaseConfig::new(&path)).unwrap());
        let existing = Database::open_existing(DatabaseConfig::new(&path)).unwrap();
        assert_eq!(
            existing.schema_version().unwrap(),
            migration::target_version()
        );
        existing
            .writer()
            .execute(
                "DELETE FROM schema_migrations WHERE version = ?1",
                [migration::target_version()],
            )
            .unwrap();
        drop(existing);
        assert!(matches!(
            Database::open_existing(DatabaseConfig::new(&path)),
            Err(StoreError::SchemaMismatch { found, expected })
                if found == expected - 1
        ));
    }

    #[test]
    fn integrity_check_passes_on_a_fresh_database() {
        let (_dir, db) = temp_db();
        db.check_integrity().unwrap();
    }
}
