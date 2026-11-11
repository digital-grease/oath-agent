//! The copy a store's opening takes before it migrates: a store that holds
//! anything and has a migration to apply is copied whole first, with `VACUUM
//! INTO`, to `backups/` beside it, where the build that left it can open the
//! copy; it is migrated only once the copy is whole and there is room for it
//! above the disk's floor; and the latest three copies of each store are kept.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use oath_store::backup::{self, MIGRATION_COPIES_KEPT};
use oath_store::migration::{self, Schema};
use oath_store::{Database, DatabaseConfig, StoreError};

/// The operational schema left, the last before 0045.
const M22: i64 = 44;

/// A store at `version` of `schema` as the build that knew no later
/// migration left it, at `path`, holding one event when `holding`.
fn store_at(path: &Path, schema: Schema, version: i64, holding: bool) {
    let connection = rusqlite::Connection::open(path).unwrap();
    let _: String = connection
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .unwrap();
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .unwrap();
    migration::apply_schema_through(&connection, schema, version).unwrap();
    if holding {
        match schema {
            Schema::Operational => connection
                .execute_batch(
                    "INSERT INTO events (id, stream_kind, stream_id, stream_seq, type,
                         schema_version, occurred_at, recorded_at, payload, sensitivity)
                     VALUES ('event_1', 'SESSION', 'session_1', 1, 'session.created', 1,
                         '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '{}', 'NORMAL');",
                )
                .unwrap(),
            Schema::Evaluation => connection
                .execute_batch(
                    "INSERT INTO mining_runs (mining_run_id, started_at, completed_at,
                         watermark, sessions, findings)
                     VALUES ('mining-run_1', '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z',
                         0, 0, 0);",
                )
                .unwrap(),
        }
    }
}

fn copies(dir: &Path, store: &str) -> Vec<backup::MigrationCopy> {
    backup::migration_copies(&dir.join(backup::COPIES_DIR), store).unwrap()
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

// Opening a store with pending migrations first leaves a copy that the older
// build opens. The copy is the store at 0044, whole, its own user's alone, and
// accepted by a build that knows no migration past 0044, which refuses the
// migrated store.
#[test]
fn a_store_at_0044_opened_by_this_build_leaves_a_copy_at_0044_that_the_0044_schema_opens() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    store_at(&path, Schema::Operational, M22, true);

    let db = Database::open(DatabaseConfig::new(&path)).unwrap();
    assert_eq!(db.schema_version().unwrap(), migration::target_version());
    let migrated = db.migrated().expect("it migrated");
    assert_eq!(
        (migrated.from, migrated.to),
        (M22, migration::target_version())
    );
    let copy = migrated.copy.clone().expect("a copy was taken");
    assert_eq!(copy.from, M22);
    assert_eq!(copies(dir.path(), "state"), vec![copy.clone()]);
    assert_eq!(copy.path.parent().unwrap(), dir.path().join("backups"));
    assert!(
        copy.path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("state-44-"),
        "{}",
        copy.path.display()
    );
    assert_eq!(mode(&copy.path), 0o600);
    assert_eq!(mode(&dir.path().join("backups")), 0o700);
    drop(db);

    // The 0044 build opens the copy, and finds it whole and its own.
    let old = rusqlite::Connection::open(&copy.path).unwrap();
    migration::apply_schema_through(&old, Schema::Operational, M22).unwrap();
    assert_eq!(migration::current_version(&old).unwrap(), M22);
    let check: String = old
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(check, "ok");
    let events: i64 = old
        .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
        .unwrap();
    assert_eq!(events, 1, "the copy holds what the store held");
    // And refuses the store this build migrated: what the copy is for.
    let migrated = rusqlite::Connection::open(&path).unwrap();
    assert!(matches!(
        migration::apply_schema_through(&migrated, Schema::Operational, M22),
        Err(StoreError::Migration { .. })
    ));
    // No temporary is left beside the copy.
    assert_eq!(
        entries(&dir.path().join("backups")),
        vec![
            copy.path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        ]
    );
}

// The evaluation store is copied the same, its own copy beside it under its own
// name.
#[test]
fn an_evaluation_store_with_pending_migrations_is_copied_beside_it_under_its_own_name() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("eval.db");
    let before = Schema::Evaluation.target_version() - 1;
    store_at(&path, Schema::Evaluation, before, true);

    let db = Database::open(DatabaseConfig::evaluation(&path)).unwrap();
    let copy = db.migrated().unwrap().copy.clone().expect("copied");
    assert_eq!(copy.store, "eval");
    assert_eq!(copy.from, before);
    assert_eq!(copies(dir.path(), "eval"), vec![copy]);
    assert!(copies(dir.path(), "state").is_empty());
}

// A store that holds nothing, one just made or one no person used, has nothing
// to step back to and is migrated with no copy; one with nothing pending is not
// copied at all.
#[test]
fn a_store_that_holds_nothing_or_has_nothing_pending_is_not_copied() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    store_at(&path, Schema::Operational, M22, false);
    let db = Database::open(DatabaseConfig::new(&path)).unwrap();
    let migrated = db.migrated().unwrap();
    assert_eq!(migrated.from, M22);
    assert_eq!(migrated.copy, None);
    drop(db);
    assert!(!dir.path().join("backups").exists());

    let fresh = dir.path().join("fresh").join("state.db");
    let db = Database::open(DatabaseConfig::new(&fresh)).unwrap();
    assert_eq!(
        db.migrated().unwrap().copy,
        None,
        "a new store holds nothing"
    );
    drop(db);
    let again = Database::open(DatabaseConfig::new(&fresh)).unwrap();
    assert_eq!(again.migrated(), None, "nothing pending");
}

fn little_room(_: &Path) -> std::io::Result<u64> {
    Ok(oath_store::paths::DISK_FLOOR_BYTES + 1)
}

fn unreadable_room(_: &Path) -> std::io::Result<u64> {
    Err(std::io::Error::other("statvfs refused"))
}

// The room for the copy floor are checked first; with too little, or a free
// space that cannot be read, the store is refused, saying why, and left exactly
// at its schema, with no copy and no temporary written.
#[test]
fn a_store_with_no_room_for_its_copy_is_not_migrated_and_says_why() {
    for (free, why) in [
        (
            little_room as fn(&Path) -> std::io::Result<u64>,
            "byte(s) are free",
        ),
        (unreadable_room, "cannot be read"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        store_at(&path, Schema::Operational, M22, true);
        let mut config = DatabaseConfig::new(&path);
        config.free_space = free;
        let refused = Database::open(config).unwrap_err();
        let StoreError::MigrationNotCopied {
            from, to, reason, ..
        } = &refused
        else {
            panic!("{refused}");
        };
        assert_eq!((*from, *to), (M22, migration::target_version()));
        assert!(reason.contains(why), "{reason}");
        assert!(
            refused.to_string().contains("nothing was migrated"),
            "{refused}"
        );
        assert_eq!(backup::version_of(&path).unwrap(), M22, "not migrated");
        assert!(
            entries(&dir.path().join("backups")).is_empty(),
            "nothing written"
        );
    }
}

/// A copy's file of `store` at `from`, taken at `time`, as an earlier
/// opening would have left it.
fn planted(dir: &Path, store: &str, from: i64, time: &str) -> PathBuf {
    let backups = dir.join("backups");
    std::fs::create_dir_all(&backups).unwrap();
    std::fs::set_permissions(&backups, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = backups.join(format!("{store}-{from}-{time}.db"));
    std::fs::write(&path, b"").unwrap();
    path
}

// The latest three copies of each store are kept, the oldest removed once the
// newest is whole; another store's copies and any other file are left alone.
#[test]
fn only_the_latest_three_copies_of_each_store_are_kept() {
    assert_eq!(MIGRATION_COPIES_KEPT, 3);
    let dir = tempfile::tempdir().unwrap();
    let oldest = planted(dir.path(), "state", 40, "20250101T000000Z");
    let older = planted(dir.path(), "state", 41, "20250201T000000Z");
    let kept_1 = planted(dir.path(), "state", 42, "20250301T000000Z");
    let kept_2 = planted(dir.path(), "state", 43, "20250401T000000Z");
    let eval = planted(dir.path(), "eval", 9, "20240101T000000Z");
    let other = dir.path().join("backups").join("notes.txt");
    std::fs::write(&other, b"mine").unwrap();
    let path = dir.path().join("state.db");
    store_at(&path, Schema::Operational, M22, true);

    let db = Database::open(DatabaseConfig::new(&path)).unwrap();
    let copy = db.migrated().unwrap().copy.clone().unwrap();
    let left: Vec<PathBuf> = copies(dir.path(), "state")
        .into_iter()
        .map(|c| c.path)
        .collect();
    assert_eq!(left, vec![kept_1, kept_2, copy.path]);
    assert!(!oldest.exists() && !older.exists());
    assert!(eval.exists() && other.exists());
}

// And the fixes: a store another build migrated is refused as it is found,
// before anything is copied, so no copy names a store this build would not have
// migrated.
#[test]
fn a_store_another_build_migrated_is_refused_before_anything_is_copied() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    store_at(&path, Schema::Operational, M22, true);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE schema_migrations SET checksum = 'another build' WHERE version = 1",
            [],
        )
        .unwrap();
    assert!(matches!(
        Database::open(DatabaseConfig::new(&path)),
        Err(StoreError::Migration { version: 1, .. })
    ));
    assert!(entries(&dir.path().join("backups")).is_empty());
}

// And the fixes: a copy that finds the store already at the build's schema,
// which another host migrated meanwhile, has nothing to step back to and is
// removed, never kept under a schema it does not hold.
#[test]
fn a_copy_that_finds_the_store_already_migrated_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    store_at(&path, Schema::Operational, M22, true);
    drop(Database::open(DatabaseConfig::new(&path)).unwrap());
    let backups = dir.path().join("backups");
    for copy in copies(dir.path(), "state") {
        std::fs::remove_file(copy.path).unwrap();
    }
    let connection = rusqlite::Connection::open(&path).unwrap();
    let copied = backup::copy_before_migration(
        &connection,
        &path,
        &backup::CopyFirst {
            directory: &backups,
            store: "state",
            free_space: oath_store::paths::free_bytes,
        },
        M22,
        migration::target_version(),
    )
    .unwrap();
    assert_eq!(copied, None);
    assert!(entries(&backups).is_empty(), "{:?}", entries(&backups));
}

// A temporary copy a host that died while writing it left is removed by a later
// copy once it is an hour old, and one younger, which another host may be
// writing at that moment, is left.
#[test]
fn a_temporary_copy_a_dead_host_left_is_removed_only_once_it_is_old() {
    let dir = tempfile::tempdir().unwrap();
    let backups = dir.path().join("backups");
    std::fs::create_dir_all(&backups).unwrap();
    std::fs::set_permissions(&backups, std::fs::Permissions::from_mode(0o700)).unwrap();
    let old = backups.join(".state-1-0.tmp");
    let young = backups.join(".state-2-0.tmp");
    for path in [&old, &young] {
        std::fs::write(path, b"partly written").unwrap();
    }
    std::fs::File::options()
        .write(true)
        .open(&old)
        .unwrap()
        .set_modified(
            std::time::SystemTime::now()
                - backup::ABANDONED_AFTER
                - std::time::Duration::from_secs(60),
        )
        .unwrap();
    let path = dir.path().join("state.db");
    store_at(&path, Schema::Operational, M22, true);
    drop(Database::open(DatabaseConfig::new(&path)).unwrap());
    assert!(!old.exists(), "abandoned an hour ago");
    assert!(young.exists(), "perhaps another host's, being written");
}

// A backup takes the content of every artifact its copy's catalog holds, once
// for content two share, and none for one whose content was purged, whose
// record alone remains.
#[test]
fn a_backups_contents_are_what_its_copy_holds_and_no_purged_artifact() {
    use oath_core::artifact::ArtifactKind;
    use oath_store::artifact::{ArtifactStore as _, PutRequest};
    let h = crate::common::Harness::new();
    let kept = h
        .artifacts
        .put(
            b"kept",
            PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
        )
        .unwrap();
    let twin = h
        .artifacts
        .put(
            b"kept",
            PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
        )
        .unwrap();
    assert_eq!(kept.storage_key, twin.storage_key);
    let purged = h
        .artifacts
        .put(
            b"purged",
            PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
        )
        .unwrap();
    h.artifacts.purge_content(purged.id).unwrap();
    let copy = h.dir.path().join("copy.db");
    backup::copy_database(
        &h.dir.path().join("state.db"),
        &copy,
        std::time::Duration::from_secs(5),
    )
    .unwrap();
    let contents = backup::artifact_contents(&copy).unwrap();
    assert_eq!(
        contents
            .iter()
            .map(|c| c.relative.clone())
            .collect::<Vec<_>>(),
        vec![Path::new("blobs").join(&kept.storage_key)]
    );
    let out = h.dir.path().join("out");
    assert_eq!(
        backup::place_content(&contents[0], &h.dir.path().join("artifacts"), &out, true).unwrap(),
        backup::Placed::Linked
    );
    assert_eq!(
        std::fs::read(out.join(&contents[0].relative)).unwrap(),
        b"kept"
    );
}

// (the security review's finding): a content is reached through real
// directories to a regular file alone, so a backup received from elsewhere
// names nothing outside itself through a link, and a store that is a link is
// never copied.
#[test]
fn a_content_or_a_store_reached_through_a_link_is_refused() {
    use oath_core::artifact::ArtifactKind;
    use oath_store::artifact::{ArtifactStore as _, PutRequest};
    let h = crate::common::Harness::new();
    let artifact = h
        .artifacts
        .put(
            b"mine",
            PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
        )
        .unwrap();
    let copy = h.dir.path().join("copy.db");
    backup::copy_database(
        &h.dir.path().join("state.db"),
        &copy,
        std::time::Duration::from_secs(5),
    )
    .unwrap();
    let content = backup::artifact_contents(&copy).unwrap().remove(0);
    let root = h.dir.path().join("received");
    let file = root.join(&content.relative);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    let outside = h.dir.path().join("outside");
    std::fs::write(&outside, b"mine").unwrap();
    std::os::unix::fs::symlink(&outside, &file).unwrap();
    let refused = backup::place_content(&content, &root, &h.dir.path().join("out1"), true);
    assert!(
        matches!(refused, Err(StoreError::UnsafeDirectory { .. })),
        "{refused:?}"
    );
    // A shard that is a link to a directory outside.
    std::fs::remove_file(&file).unwrap();
    let shard = file.parent().unwrap().to_path_buf();
    std::fs::remove_dir(&shard).unwrap();
    let elsewhere = h.dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(elsewhere.join(file.file_name().unwrap()), b"mine").unwrap();
    std::os::unix::fs::symlink(&elsewhere, &shard).unwrap();
    let refused = backup::place_content(&content, &root, &h.dir.path().join("out2"), false);
    assert!(
        matches!(refused, Err(StoreError::UnsafeDirectory { .. })),
        "{refused:?}"
    );
    assert!(!h.dir.path().join("out2").join(&content.relative).exists());
    let _ = artifact;

    let linked = h.dir.path().join("linked.db");
    std::os::unix::fs::symlink(h.dir.path().join("state.db"), &linked).unwrap();
    let refused = backup::copy_database(
        &linked,
        &h.dir.path().join("copy2.db"),
        std::time::Duration::from_secs(5),
    );
    assert!(
        matches!(refused, Err(StoreError::UnsafeDirectory { .. })),
        "{refused:?}"
    );
}
