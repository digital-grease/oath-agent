//! A store's copies: the copy taken before a migration, and the parts of a
//! person's backup the store owns.
//!
//! Every copy of a database is SQLite's own `VACUUM INTO`, which reads the
//! store in one transaction, beside a serving host, and writes a new file
//! holding only what the store holds now: no free page keeps what a
//! deletion removed. It is written to a temporary file made `0600` first,
//! synced, and linked into place under its final name, never over another,
//! so a copy that has its name is whole.
//!
//! **Before a migration** ([`copy_before_migration`]): a store that holds
//! anything and has a migration to apply is copied first to
//! `backups/<store>-<from>-<time>.db` beside it, `<store>` its file's stem
//! (`state`, `eval`) and `<from>` the schema it was at, once there is room
//! for the copy above floor ([`crate::paths::DISK_FLOOR_BYTES`]); otherwise
//! nothing is migrated and the store's opening says why. The latest
//! [`MIGRATION_COPIES_KEPT`] of each store are kept. Artifacts are not copied:
//! their content is written once by digest and no migration changes it.
//!
//! **For a backup**: a database copied by [`copy_database`] from a
//! read-only connection, the content of every artifact the copy's catalog
//! holds ([`artifact_contents`]) and, where the restore store is taken, of
//! every restore blob it names, each placed by [`place_content`]:
//! hard-linked on the same filesystem, else copied, synced and checked
//! against its digest.

use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};

use oath_core::artifact::{Compression, ContentDigest};

use crate::error::{StoreError, StoreResult};
use crate::repository::enum_from_sql;

/// The directory beside a store its copies before migrations are kept in.
pub const COPIES_DIR: &str = "backups";

/// How many copies taken before migrations are kept of each store.
///
/// **Provisional**: one for each of the last few upgrades a person may want to
/// step back from, while a store that grows is not copied without bound; an
/// older one is removed once a newer one is whole.
pub const MIGRATION_COPIES_KEPT: usize = 3;

/// How old a temporary copy left by a host that died while writing it must
/// be before a later copy removes it.
///
/// **Provisional**: far longer than any copy takes, so a copy another host
/// is writing at the same moment is never removed under it.
pub const ABANDONED_AFTER: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// A copy taken before a migration, as its name records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationCopy {
    /// The store's file stem: `state` or `eval`.
    pub store: String,
    /// The schema the store was at when it was copied.
    pub from: i64,
    /// When it was taken, UTC, `YYYYMMDDTHHMMSSZ`.
    pub taken_at: String,
    /// Its file.
    pub path: PathBuf,
}

/// Where a store is copied before it is migrated, and how the room for the
/// copy is read.
#[derive(Debug, Clone, Copy)]
pub struct CopyFirst<'a> {
    /// The directory the copy goes to.
    pub directory: &'a Path,
    /// The store's file stem, which names its copies.
    pub store: &'a str,
    /// How the free space of the copy's filesystem is read.
    pub free_space: fn(&Path) -> std::io::Result<u64>,
}

/// Whether the store on `connection` holds anything of its own: a row of
/// any ordinary table but its migrations' bookkeeping (`schema_migrations`,
/// `schema_meta`) and SQLite's own.
///
/// An event is a row, so every store holding an event is copied, and so is
/// an evaluation store, which holds no events, and an operational one holding
/// rows no event wrote; a store just made holds none and is not.
///
/// # Errors
///
/// Returns the store's error if a table cannot be read.
pub fn holds_anything(connection: &Connection) -> StoreResult<bool> {
    // Ordinary tables alone: a virtual table indexes another, and its
    // shadow tables hold rows of their own from the moment it is made.
    let mut statement = connection.prepare(
        "SELECT name FROM pragma_table_list WHERE schema = 'main' AND type = 'table' \
         AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' \
         AND name NOT IN ('schema_migrations', 'schema_meta') ORDER BY name",
    )?;
    let tables: Vec<String> = statement
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    for table in tables {
        let quoted = table.replace('"', "\"\"");
        let found: bool = connection.query_row(
            &format!("SELECT EXISTS (SELECT 1 FROM \"{quoted}\")"),
            [],
            |row| row.get(0),
        )?;
        if found {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The bytes a copy of the store on `connection` takes: its pages in use,
/// since `VACUUM INTO` writes no free page.
///
/// # Errors
///
/// Returns the store's error if the counts cannot be read.
pub fn copy_bytes(connection: &Connection) -> StoreResult<u64> {
    let pragma = |name: &str| -> StoreResult<u64> {
        let value: i64 = connection.query_row(&format!("PRAGMA {name}"), [], |row| row.get(0))?;
        Ok(u64::try_from(value).unwrap_or(0))
    };
    let pages = pragma("page_count")?.saturating_sub(pragma("freelist_count")?);
    Ok(pages.saturating_mul(pragma("page_size")?))
}

/// Copy the store before migrating it from schema `from` to `to`: its copy's
/// directory made its user's alone, the room for the copy and the disk's floor
/// checked, the copy written whole, and the store's oldest copies past
/// [`MIGRATION_COPIES_KEPT`] removed. Returns the copy, or `None` where the
/// copy found the store already at `to`, which another host migrated meanwhile:
/// nothing is left to step back from and the copy is removed.
///
/// # Errors
///
/// Returns [`StoreError::MigrationNotCopied`] whenever no whole copy could
/// be taken, so that the caller migrates nothing.
pub fn copy_before_migration(
    connection: &Connection,
    store: &Path,
    copy: &CopyFirst<'_>,
    from: i64,
    to: i64,
) -> StoreResult<Option<MigrationCopy>> {
    let refused = |reason: String| StoreError::MigrationNotCopied {
        store: store.display().to_string(),
        from,
        to,
        reason,
    };
    crate::paths::secure_root(copy.directory).map_err(|e| refused(e.to_string()))?;
    remove_abandoned(copy.directory, copy.store);
    let needed = copy_bytes(connection)?;
    let free = (copy.free_space)(copy.directory).map_err(|e| {
        refused(format!(
            "the free space at {} cannot be read ({e})",
            copy.directory.display()
        ))
    })?;
    let floor = crate::paths::DISK_FLOOR_BYTES;
    if free < needed.saturating_add(floor) {
        return Err(refused(format!(
            "{free} byte(s) are free at {}, and the copy needs {needed} above the {floor} the \
             host keeps; free some space and start again",
            copy.directory.display()
        )));
    }
    let temporary = temporary_in(copy.directory, copy.store);
    let written = vacuum_into(connection, &temporary).and_then(|()| version_of(&temporary));
    let at = match written {
        Ok(at) => at,
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            return Err(refused(error.to_string()));
        }
    };
    if at >= to {
        let _ = std::fs::remove_file(&temporary);
        return Ok(None);
    }
    let taken_at = now_in_name();
    let placed = link_into_place(&temporary, copy.directory, |n| {
        let suffix = if n == 0 {
            String::new()
        } else {
            format!("-{n}")
        };
        format!("{}-{at}-{taken_at}{suffix}.db", copy.store)
    });
    let path = placed.map_err(|e| refused(e.to_string()))?;
    let copied = MigrationCopy {
        store: copy.store.to_owned(),
        from: at,
        taken_at,
        path,
    };
    retain(copy.directory, copy.store, MIGRATION_COPIES_KEPT)?;
    Ok(Some(copied))
}

/// Every copy of `store` taken before a migration in `directory`, oldest
/// first; none where the directory is not there.
///
/// # Errors
///
/// Returns the store's error if the directory cannot be read.
pub fn migration_copies(directory: &Path, store: &str) -> StoreResult<Vec<MigrationCopy>> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(StoreError::io(directory.display(), error)),
    };
    let mut copies: Vec<(String, u32, MigrationCopy)> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| StoreError::io(directory.display(), e))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some((from, taken_at, n)) = parse_copy_name(&name, store) else {
            continue;
        };
        copies.push((
            taken_at.clone(),
            n,
            MigrationCopy {
                store: store.to_owned(),
                from,
                taken_at,
                path: entry.path(),
            },
        ));
    }
    // By time, then by schema, since a store's schema only rises, so two
    // copies of one second are ordered as they were taken.
    copies.sort_by(|a, b| (&a.0, a.2.from, a.1).cmp(&(&b.0, b.2.from, b.1)));
    Ok(copies.into_iter().map(|(_, _, copy)| copy).collect())
}

/// `store-<from>-<time>[-<n>].db`, read back: its schema, its time and its
/// number among copies of one second.
fn parse_copy_name(name: &str, store: &str) -> Option<(i64, String, u32)> {
    let rest = name
        .strip_prefix(store)?
        .strip_prefix('-')?
        .strip_suffix(".db")?;
    let (from, rest) = rest.split_once('-')?;
    let from: i64 = from.parse().ok().filter(|v| *v > 0)?;
    let (time, n) = match rest.split_once('-') {
        Some((time, n)) => (time, n.parse().ok()?),
        None => (rest, 0),
    };
    let shaped = time.len() == 16
        && time.as_bytes()[8] == b'T'
        && time.ends_with('Z')
        && time
            .bytes()
            .enumerate()
            .all(|(i, b)| i == 8 || i == 15 || b.is_ascii_digit());
    shaped.then(|| (from, time.to_owned(), n))
}

/// Remove `store`'s oldest copies in `directory` until `kept` are left.
fn retain(directory: &Path, store: &str, kept: usize) -> StoreResult<()> {
    let copies = migration_copies(directory, store)?;
    let excess = copies.len().saturating_sub(kept);
    for copy in copies.into_iter().take(excess) {
        match std::fs::remove_file(&copy.path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(StoreError::io(copy.path.display(), error)),
        }
    }
    Ok(())
}

/// Remove `store`'s temporary copies in `directory` older than
/// [`ABANDONED_AFTER`], which a host that died while writing one left;
/// best effort.
fn remove_abandoned(directory: &Path, store: &str) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let prefix = format!(".{store}-");
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !(name.starts_with(&prefix) && name.ends_with(".tmp")) {
            continue;
        }
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age > ABANDONED_AFTER);
        if old {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// A temporary file's path in `directory` no other copy uses at once.
fn temporary_in(directory: &Path, store: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    directory.join(format!(".{store}-{}-{n}.tmp", std::process::id()))
}

/// The time now as a copy's name holds it, UTC, `YYYYMMDDTHHMMSSZ`.
fn now_in_name() -> String {
    use oath_core::time::Clock as _;
    let rfc3339 = oath_core::time::SystemClock.now().to_rfc3339();
    let digits: String = rfc3339
        .chars()
        .take(19)
        .filter(|c| c.is_ascii_digit() || *c == 'T')
        .collect();
    format!("{digits}Z")
}

/// Copy the store on `connection` into `target`, which must not exist:
/// made empty and `0600` first, filled by `VACUUM INTO`, then synced.
///
/// # Errors
///
/// Returns the store's error if the file cannot be made, the copy taken or
/// the file synced; `target` may then be left partly written, for the
/// caller to remove.
pub fn vacuum_into(connection: &Connection, target: &Path) -> StoreResult<()> {
    let text = target.to_str().ok_or_else(|| {
        StoreError::io(
            target.display(),
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "a copy's path must be valid UTF-8",
            ),
        )
    })?;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(target)
        .map_err(|e| StoreError::io(target.display(), e))?;
    connection.execute("VACUUM INTO ?1", [text])?;
    // The copy holds the whole store: its user's alone, whatever SQLite
    // did with the file it was given.
    std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| StoreError::io(target.display(), e))?;
    let file = std::fs::File::open(target).map_err(|e| StoreError::io(target.display(), e))?;
    file.sync_all()
        .map_err(|e| StoreError::io(target.display(), e))?;
    Ok(())
}

/// Give `temporary` the first name `name(n)` makes that no file has, for
/// `n` from 0, by a link that never replaces another file, then remove the
/// temporary and sync the directory. Returns the final path.
fn link_into_place(
    temporary: &Path,
    directory: &Path,
    name: impl Fn(u32) -> String,
) -> StoreResult<PathBuf> {
    for n in 0..1_000 {
        let path = directory.join(name(n));
        match std::fs::hard_link(temporary, &path) {
            Ok(()) => {
                std::fs::remove_file(temporary)
                    .map_err(|e| StoreError::io(temporary.display(), e))?;
                sync_directory(directory)?;
                return Ok(path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(StoreError::io(path.display(), error)),
        }
    }
    Err(StoreError::io(
        directory.display(),
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "every name for the copy is taken",
        ),
    ))
}

/// Make `directory` and each parent it lacks `0700`, its user's alone, and
/// `directory` itself `0700` where it was there: a backup's and a
/// restore's directories hold the store.
///
/// # Errors
///
/// Returns the failure to make it or set its mode.
pub fn private_dirs(directory: &Path) -> StoreResult<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .and_then(|()| std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)))
        .map_err(|e| StoreError::io(directory.display(), e))
}

/// Sync `directory`, so the names made in it are durable.
///
/// # Errors
///
/// Returns the failure to open or sync it.
pub fn sync_directory(directory: &Path) -> StoreResult<()> {
    std::fs::File::open(directory)
        .and_then(|d| d.sync_all())
        .map_err(|e| StoreError::io(directory.display(), e))
}

/// The schema version of the database at `path`, read through a read-only
/// connection, `0` for one no migration has touched.
///
/// # Errors
///
/// Returns the store's error if it cannot be opened or read.
pub fn version_of(path: &Path) -> StoreResult<i64> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    crate::migration::current_version(&connection)
}

/// Copy the database at `source` into `target`, which must not exist,
/// through a read-only connection that changes nothing of the source and
/// waits up to `busy` for a writer that holds it: the store as one
/// transaction saw it, beside a host serving it. Returns the copy's schema
/// version.
///
/// # Errors
///
/// Returns the store's error if the source cannot be read or the copy
/// written.
pub fn copy_database(source: &Path, target: &Path, busy: std::time::Duration) -> StoreResult<i64> {
    if std::fs::symlink_metadata(source).is_ok_and(|found| found.file_type().is_symlink()) {
        return Err(StoreError::UnsafeDirectory {
            path: source.display().to_string(),
            reason: "it is a link, and a store is never copied through one",
        });
    }
    if !source.is_file() {
        return Err(StoreError::NotFound {
            entity: "database",
            id: source.display().to_string(),
        });
    }
    let connection = Connection::open_with_flags(
        source,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.busy_timeout(busy)?;
    vacuum_into(&connection, target)?;
    version_of(target)
}

/// One content a backup takes, as the copied catalog records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Content {
    /// Its path below its store's root: an artifact's storage key under
    /// `blobs/`, a restore blob's `<two hex>/<hex>`.
    pub relative: PathBuf,
    /// The digest of its content.
    pub digest: ContentDigest,
    /// How it is kept.
    pub compression: Compression,
}

/// A read-only connection to the copy at `path`.
fn open_copy(path: &Path) -> StoreResult<Connection> {
    if !path.is_file() {
        return Err(StoreError::NotFound {
            entity: "database",
            id: path.display().to_string(),
        });
    }
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?)
}

/// Whether the database at `path` has the table `table`.
fn has_table(connection: &Connection, table: &str) -> StoreResult<bool> {
    Ok(connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [table],
        |row| row.get(0),
    )?)
}

/// Whether the copy at `path` has undo's restore store, which a store
/// migration 0044 has not.
///
/// # Errors
///
/// Returns the store's error if it cannot be read.
pub fn has_restore_store(path: &Path) -> StoreResult<bool> {
    has_table(&open_copy(path)?, "restore_blobs")
}

/// Leave undo's restore store out of the backup's copy at `path`, never
/// the host's store: every restore row removed together
/// ([`crate::restore::leave_out_of_backup`]), then the copy rewritten so no
/// free page keeps what they held. A copy with no restore store is left as
/// it is.
///
/// # Errors
///
/// Returns [`StoreError::InvalidTransition`] while a restore it holds is
/// unsettled, and the store's error otherwise.
pub fn leave_restore_store_out(path: &Path) -> StoreResult<()> {
    if !path.is_file() {
        return Err(StoreError::NotFound {
            entity: "database",
            id: path.display().to_string(),
        });
    }
    let mut connection = Connection::open(path)?;
    connection.pragma_update(None, "foreign_keys", "ON")?;
    if !has_table(&connection, "restore_blobs")? {
        return Ok(());
    }
    crate::restore::leave_out_of_backup(&mut connection)?;
    connection.execute_batch("VACUUM")?;
    Ok(())
}

/// The copy at `path` checked whole by SQLite's integrity check; its
/// schema version.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] for a copy the check finds fault
/// with, and the store's error if it cannot be read.
pub fn check_whole(path: &Path) -> StoreResult<i64> {
    let connection = open_copy(path)?;
    let check: String = connection.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    if check != "ok" {
        return Err(StoreError::corrupt("database", "integrity_check", check));
    }
    crate::migration::current_version(&connection)
}

/// Every artifact whose content the copy at `path` holds, a backup's copy
/// and never the host's store: each `AVAILABLE` artifact of the local
/// store, by its storage key, once each. A purged artifact's record names no
/// content.
///
/// # Errors
///
/// Returns the store's error if the catalog cannot be read.
pub fn artifact_contents(path: &Path) -> StoreResult<Vec<Content>> {
    let connection = open_copy(path)?;
    let mut statement = connection.prepare(
        "SELECT storage_key, MIN(digest), MIN(compression) FROM artifacts
         WHERE content_state = 'AVAILABLE' AND storage_backend = 'LOCAL_CAS'
         GROUP BY storage_key ORDER BY storage_key",
    )?;
    let rows: Vec<(String, String, String)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<_, _>>()?;
    rows.into_iter()
        .map(|(key, digest, compression)| {
            let relative = Path::new("blobs").join(safe_relative(&key)?);
            Ok(Content {
                relative,
                digest: digest
                    .parse()
                    .map_err(|e| StoreError::corrupt("artifacts", "digest", e))?,
                compression: enum_from_sql("artifacts", "compression", &compression)?,
            })
        })
        .collect()
}

/// Every restore blob the copy at `path` names, a backup's copy and never
/// the host's store: what a backup that takes the restore store copies; none
/// for a copy with no restore store.
///
/// # Errors
///
/// Returns the store's error if the rows cannot be read.
pub fn restore_contents(path: &Path) -> StoreResult<Vec<Content>> {
    let connection = open_copy(path)?;
    if !has_table(&connection, "restore_blobs")? {
        return Ok(Vec::new());
    }
    let mut statement =
        connection.prepare("SELECT digest, compression FROM restore_blobs ORDER BY digest")?;
    let rows: Vec<(String, String)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    rows.into_iter()
        .map(|(digest, compression)| {
            let digest: ContentDigest = digest
                .parse()
                .map_err(|e| StoreError::corrupt("restore_blobs", "digest", e))?;
            let hex = digest.to_hex();
            Ok(Content {
                relative: Path::new(&hex[..2]).join(&hex),
                digest,
                compression: enum_from_sql("restore_blobs", "compression", &compression)?,
            })
        })
        .collect()
}

/// A storage key as a relative path of plain names: refused when it is
/// absolute or climbs, so no catalog row names a file outside its root.
fn safe_relative(key: &str) -> StoreResult<PathBuf> {
    let path = Path::new(key);
    let plain = !key.is_empty()
        && path
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)));
    if plain {
        Ok(path.to_path_buf())
    } else {
        Err(StoreError::corrupt(
            "artifacts",
            "storage_key",
            format!("{key:?} is not a path below the store's root"),
        ))
    }
}

/// How [`place_content`] placed a content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placed {
    /// A hard link to the source: the same file, on the same filesystem.
    Linked,
    /// A copy, synced and checked against its digest.
    Copied,
    /// Its source was not there.
    Missing,
}

/// Place `content` from below `source_root` at the same path below
/// `target_root`, its directories made: a hard link where both are on one
/// filesystem, otherwise a copy written `0600`, synced and checked against
/// the content's digest; with `check_linked`, a source is checked before
/// it is linked too, as a restore checks what a backup holds. A source not
/// there is [`Placed::Missing`], for the caller to judge.
///
/// # Errors
///
/// Returns [`StoreError::ArtifactCorrupt`] for a copy whose content does
/// not match its digest, and the store's error when it cannot be read or
/// written.
pub fn place_content(
    content: &Content,
    source_root: &Path,
    target_root: &Path,
    check_linked: bool,
) -> StoreResult<Placed> {
    let source = source_root.join(&content.relative);
    let target = target_root.join(&content.relative);
    // Reached through real directories to a regular file alone: a backup
    // received from elsewhere names nothing outside itself through a link,
    // and a link in the store is never copied as content.
    let mut reached = source_root.to_path_buf();
    let mut steps = vec![reached.clone()];
    for part in content.relative.components() {
        reached.push(part);
        steps.push(reached.clone());
    }
    for step in &steps {
        match std::fs::symlink_metadata(step) {
            Ok(found) if found.file_type().is_symlink() => {
                return Err(StoreError::UnsafeDirectory {
                    path: step.display().to_string(),
                    reason: "it is a link, and a content is never read through one",
                });
            }
            Ok(found) if *step == source && !found.is_file() => {
                return Err(StoreError::UnsafeDirectory {
                    path: step.display().to_string(),
                    reason: "it is not a regular file",
                });
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Placed::Missing);
            }
            Err(error) => return Err(StoreError::io(step.display(), error)),
        }
    }
    if let Some(parent) = target.parent() {
        private_dirs(parent)?;
    }
    if check_linked && !check_content(content, &source)? {
        return Ok(Placed::Missing);
    }
    match std::fs::hard_link(&source, &target) {
        Ok(()) => return Ok(Placed::Linked),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Placed::Missing);
        }
        // Another filesystem, or one that has no links: copied.
        Err(error)
            if error.kind() == std::io::ErrorKind::CrossesDevices
                || error.raw_os_error() == Some(rustix::io::Errno::PERM.raw_os_error())
                || error.raw_os_error() == Some(rustix::io::Errno::MLINK.raw_os_error()) => {}
        Err(error) => return Err(StoreError::io(target.display(), error)),
    }
    if !check_content(content, &source)? {
        return Ok(Placed::Missing);
    }
    let mut from = std::fs::File::open(&source).map_err(|e| StoreError::io(source.display(), e))?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&target)
        .map_err(|e| StoreError::io(target.display(), e))?;
    std::io::copy(&mut from, &mut file)
        .and_then(|_| file.sync_all())
        .map_err(|e| StoreError::io(target.display(), e))?;
    drop(file);
    if check_content(content, &target)? {
        Ok(Placed::Copied)
    } else {
        Ok(Placed::Missing)
    }
}

/// Check that the file at `kept`, a content as it is kept, holds what its digest names, read a
/// piece at a time since it may be gigabytes: whether it is there.
///
/// # Errors
///
/// Returns [`StoreError::ArtifactCorrupt`], naming the content's digest,
/// when it does not, and the store's error when it cannot be read.
fn check_content(content: &Content, kept: &Path) -> StoreResult<bool> {
    let file = match std::fs::File::open(kept) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(StoreError::io(kept.display(), error)),
    };
    let corrupt = || StoreError::ArtifactCorrupt {
        artifact_id: content.digest.to_string(),
    };
    let mut hasher = blake3::Hasher::new();
    match content.compression {
        Compression::None => {
            hasher
                .update_reader(file)
                .map_err(|error| StoreError::io(kept.display(), error))?;
        }
        Compression::Zstd => {
            zstd::stream::read::Decoder::new(file)
                .and_then(|bytes| hasher.update_reader(bytes).map(drop))
                .map_err(|_| corrupt())?;
        }
    }
    if crate::artifact::digest_of(*hasher.finalize().as_bytes()) == content.digest {
        Ok(true)
    } else {
        Err(corrupt())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copys_name_is_read_back_and_nothing_else_is() {
        assert_eq!(
            parse_copy_name("state-44-20261110T153000Z.db", "state"),
            Some((44, "20261110T153000Z".to_owned(), 0))
        );
        assert_eq!(
            parse_copy_name("state-44-20261110T153000Z-2.db", "state"),
            Some((44, "20261110T153000Z".to_owned(), 2))
        );
        for other in [
            "eval-12-20261110T153000Z.db",
            "state-44-20261110T153000Z.db-wal",
            ".state-1-0.tmp",
            "state-0-20261110T153000Z.db",
            "state-44-2026111T153000Z.db",
            "state-x-20261110T153000Z.db",
        ] {
            assert_eq!(parse_copy_name(other, "state"), None, "{other}");
        }
        let now = now_in_name();
        assert!(
            parse_copy_name(&format!("state-1-{now}.db"), "state").is_some(),
            "{now}"
        );
    }

    #[test]
    fn a_storage_key_naming_a_path_outside_the_store_is_refused() {
        assert!(safe_relative("ab/abcdef.bin").is_ok());
        for bad in ["", "/etc/passwd", "../x", "ab/../../x"] {
            assert!(safe_relative(bad).is_err(), "{bad}");
        }
    }
}
