//! A restore blob made durable before the row that names it, as an
//! artifact's is, and placed in batches of at most 2,000 under the writer.
//!
//! A module of the `artifact_durability` test binary, built only with
//! `fault-injection`: the restore store tells an observer each step of a
//! write in that build alone ([`oath_store::restore::Step`]), and each
//! step is recorded with whether the blob's row is committed yet, so the
//! order of a write's steps is read from the write itself.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use super::common::Harness;
use oath_core::artifact::ContentDigest;
use oath_store::restore::{BATCH_BLOBS, RestoreStore, Step};

/// One step a write reached: its step, its path, and whether every blob
/// staged so far has its row.
type Seen = (Step, PathBuf, bool);

/// A restore store under the harness's directory, recording each step it
/// takes with whether the rows of `watched` are committed at that moment.
fn observed(
    h: &Harness,
    watched: Arc<Mutex<Vec<ContentDigest>>>,
) -> (RestoreStore, Arc<Mutex<Vec<Seen>>>) {
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let db = Arc::clone(&h.db);
    let record = Arc::clone(&seen);
    let store = RestoreStore::open(
        h.dir.path().join("restore"),
        Arc::clone(&h.db),
        h.clock.clone(),
    )
    .unwrap()
    .observed(move |step, at| {
        let c = db.reader().unwrap();
        let committed = watched.lock().unwrap().iter().all(|digest| {
            oath_store::repository::restore::blob(&c, digest)
                .unwrap()
                .is_some()
        });
        record
            .lock()
            .unwrap()
            .push((step, at.to_owned(), committed));
    });
    (store, seen)
}

fn shard_of(digest: &ContentDigest) -> String {
    digest.to_hex()[..2].to_owned()
}

// M21: a restore blob's temporary is synced before it is renamed into place,
// then its shard directory is synced, and the new shard's parent, the store's
// root, before its row is committed; a blob going into a shard already there
// syncs that shard alone; and a blob's file is unlinked only once its row is
// gone.
#[test]
fn a_restore_blob_is_renamed_then_its_directory_and_a_new_shards_parent_synced_before_its_row() {
    let h = Harness::new();
    let watched: Arc<Mutex<Vec<ContentDigest>>> = Arc::default();
    let (store, seen) = observed(&h, Arc::clone(&watched));
    let root = h.dir.path().join("restore");
    let first = b"the first content of its shard".to_vec();
    let digest = oath_store::artifact::content_digest(&first);
    watched.lock().unwrap().push(digest.clone());
    let staged = store.stage(&first).unwrap();
    let stored = store.store(vec![staged]).unwrap();
    assert_eq!(stored.stored, vec![digest.clone()]);
    let shard = root.join(shard_of(&digest));
    let blob = store.blob_path(&digest);
    let steps = std::mem::take(&mut *seen.lock().unwrap());
    let (temporary_step, temporary, before) = &steps[0];
    assert_eq!(
        (*temporary_step, temporary.parent().unwrap(), *before),
        (Step::TemporarySynced, root.join("tmp").as_path(), false),
        "written whole and synced in its temporary, first"
    );
    assert_eq!(
        steps[1..],
        [
            (Step::Renamed, blob.clone(), false),
            (Step::DirectorySynced, shard.clone(), false),
            (Step::DirectorySynced, root.clone(), false),
            (Step::BatchCommitted { blobs: 1 }, root.clone(), true),
        ],
        "renamed, its shard synced, the new shard's parent synced, then its row"
    );

    // Another of the same shard: the shard was there, so it alone is synced.
    let second = (0u32..)
        .map(|n| format!("another content, {n}").into_bytes())
        .find(|bytes| shard_of(&oath_store::artifact::content_digest(bytes)) == shard_of(&digest))
        .unwrap();
    let digest = oath_store::artifact::content_digest(&second);
    *watched.lock().unwrap() = vec![digest.clone()];
    store.store(vec![store.stage(&second).unwrap()]).unwrap();
    let blob = store.blob_path(&digest);
    let steps = std::mem::take(&mut *seen.lock().unwrap());
    assert_eq!(steps[0].0, Step::TemporarySynced);
    assert_eq!(
        steps[1..],
        [
            (Step::Renamed, blob.clone(), false),
            (Step::DirectorySynced, shard, false),
            (Step::BatchCommitted { blobs: 1 }, root.clone(), true),
        ]
    );

    // Reused: no rename, no sync, and its temporary gone.
    store.store(vec![store.stage(&second).unwrap()]).unwrap();
    let steps = std::mem::take(&mut *seen.lock().unwrap());
    assert_eq!(
        steps.iter().map(|s| s.0).collect::<Vec<_>>(),
        [Step::TemporarySynced, Step::BatchCommitted { blobs: 0 }]
    );
    assert_eq!(std::fs::read_dir(root.join("tmp")).unwrap().count(), 0);

    // Unlinked once its row is gone, and only then.
    *watched.lock().unwrap() = vec![digest.clone()];
    let folder = {
        let id: oath_core::ids::WorkspaceId = h.world.next_id();
        let c = rusqlite::Connection::open(h.dir.path().join("state.db")).unwrap();
        c.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
        c.execute(
            "INSERT INTO workspaces (id, backend, host_path, mode, status, created_at)
             VALUES (?1, 'HOST_DIRECTORY', '/repo', 'LIVE_RW', 'READY', '2026-11-04T00:00:00Z')",
            [id.to_string()],
        )
        .unwrap();
        c.execute(
            "INSERT INTO restore_contents (workspace_id, digest, holders, released_seq)
             VALUES (?1, ?2, 0, 1)",
            [id.to_string(), digest.to_string()],
        )
        .unwrap();
        id
    };
    let removed = store
        .remove_contents(folder, std::slice::from_ref(&digest))
        .unwrap();
    assert_eq!(removed.blobs, 1);
    assert_eq!(
        std::mem::take(&mut *seen.lock().unwrap()),
        [(Step::Unlinked, blob.clone(), false)],
        "its row gone before its file"
    );
    assert!(!blob.exists());
}

// Under the writer, one transaction places at most 2,000 blobs, each batch's
// renames before its syncs and its syncs before its rows, so a folder's first
// scan never holds every other commit for all of its content at once.
#[test]
fn a_batch_places_at_most_two_thousand_blobs_under_one_transaction() {
    let h = Harness::new();
    let (store, seen) = observed(&h, Arc::default());
    let staged: Vec<_> = (0..=BATCH_BLOBS)
        .map(|n| store.stage(format!("content {n}").as_bytes()).unwrap())
        .collect();
    seen.lock().unwrap().clear();
    let stored = store.store(staged).unwrap();
    assert_eq!(stored.stored.len(), BATCH_BLOBS + 1);
    let steps: Vec<Step> = seen.lock().unwrap().iter().map(|s| s.0).collect();
    let batches: Vec<usize> = steps
        .iter()
        .filter_map(|step| match step {
            Step::BatchCommitted { blobs } => Some(*blobs),
            _ => None,
        })
        .collect();
    assert_eq!(batches, [2_000, 1]);
    assert_eq!(BATCH_BLOBS, 2_000);
    let first_commit = steps
        .iter()
        .position(|s| matches!(s, Step::BatchCommitted { .. }))
        .unwrap();
    let first = &steps[..first_commit];
    let renames = first.iter().filter(|s| **s == Step::Renamed).count();
    assert_eq!(renames, 2_000);
    let last_rename = first.iter().rposition(|s| *s == Step::Renamed).unwrap();
    let first_sync = first
        .iter()
        .position(|s| *s == Step::DirectorySynced)
        .unwrap();
    assert!(
        last_rename < first_sync,
        "every rename of a batch before its syncs"
    );
    let syncs = first
        .iter()
        .filter(|s| **s == Step::DirectorySynced)
        .count();
    assert!(syncs <= 257, "each shard once, and the root once: {syncs}");
}
