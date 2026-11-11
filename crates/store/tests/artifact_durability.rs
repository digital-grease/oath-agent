//! An artifact's blob made durable before the record that names it.
//!
//! A test target of its own, built only with `fault-injection`
//! (`cargo nextest run -p oath-store --features fault-injection --test
//! artifact_durability`): a function armed at each of the write's
//! failpoints, by the action `call`, records the step it marks and whether
//! the artifact's record is committed yet, so the order of the write's
//! steps is read from the write itself.
//!
//! The restore store's blobs are held to the same order here too
//! ([`restore_durability`]), so the one binary the gate runs covers both.

mod common;
mod restore_durability;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use common::Harness;
use oath_core::artifact::ArtifactKind;
use oath_core::ids::ArtifactId;
use oath_store::artifact::{ArtifactStore as _, PutRequest};

/// One step a write reached: its point, its subject, and whether the
/// artifact's record was committed when it was reached.
type Step = (&'static str, PathBuf, bool);

/// Arm a recorder at each of the write's points, keeping only the steps
/// under `root`, this test's store, since every test of the process reaches
/// the same points.
fn record(
    root: &Path,
    committed: impl Fn() -> bool + Send + Sync + Clone + 'static,
) -> (Arc<Mutex<Vec<Step>>>, Vec<oath_core::failpoint::CallGuard>) {
    let steps: Arc<Mutex<Vec<Step>>> = Arc::default();
    let guards = [
        "artifact.renamed",
        "artifact.directory_synced",
        "artifact.blob_stored",
    ]
    .into_iter()
    .map(|point| {
        let (steps, root, committed) = (Arc::clone(&steps), root.to_owned(), committed.clone());
        oath_core::failpoint::call_at(point, move |subject| {
            let subject = PathBuf::from(subject);
            if subject.starts_with(&root) {
                steps.lock().unwrap().push((point, subject, committed()));
            }
        })
    })
    .collect();
    (steps, guards)
}

/// Whether the record of `id` is committed, read by a connection of its
/// own while the store's writer holds its transaction.
fn committed(
    db: &Arc<oath_store::Database>,
    id: ArtifactId,
) -> impl Fn() -> bool + Clone + Send + Sync + use<> {
    let db = Arc::clone(db);
    move || {
        db.reader()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM artifacts WHERE id = ?1",
                [id.to_string()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
            > 0
    }
}

/// The first two hex digits of the digest the store gives `bytes`: the
/// shard its blob is kept in.
fn shard_of(bytes: &[u8]) -> String {
    oath_store::artifact::content_digest(bytes).to_hex()[..2].to_owned()
}

// After the rename the blob's directory is synced, and the shard directory made
// for it its parent, before the record naming it is committed; a blob going
// into a shard that was already there syncs that shard alone.
#[test]
fn a_blob_is_renamed_then_its_directory_and_a_new_shards_parent_synced_before_its_record() {
    let h = Harness::new();
    let root = h.dir.path().join("artifacts");
    let blobs = root.join("blobs");
    let first = b"the first blob of its shard".to_vec();
    let id: ArtifactId = h.world.next_id();
    let (steps, guards) = record(&root, committed(&h.db, id));
    let stored = h
        .artifacts
        .put(
            &first,
            PutRequest::new(ArtifactKind::Blob, "application/octet-stream").with_id(id),
        )
        .unwrap();
    drop(guards);
    let shard = blobs.join(shard_of(&first));
    let blob = root.join("blobs").join(&stored.storage_key);
    assert_eq!(
        *steps.lock().unwrap(),
        vec![
            ("artifact.renamed", blob.clone(), false),
            ("artifact.directory_synced", shard.clone(), false),
            ("artifact.directory_synced", blobs.clone(), false),
            ("artifact.blob_stored", blob, false),
        ],
        "renamed, its shard synced, the new shard's parent synced, then stored, the record after"
    );
    assert!(committed(&h.db, id)(), "and then the record");

    // Another blob of the same shard: the shard was there, so it alone is
    // synced.
    let second = (0u32..)
        .map(|n| format!("another blob, {n}").into_bytes())
        .find(|bytes| shard_of(bytes) == shard_of(&first))
        .unwrap();
    let id: ArtifactId = h.world.next_id();
    let (steps, guards) = record(&root, committed(&h.db, id));
    let stored = h
        .artifacts
        .put(
            &second,
            PutRequest::new(ArtifactKind::Blob, "application/octet-stream").with_id(id),
        )
        .unwrap();
    drop(guards);
    let blob = root.join("blobs").join(&stored.storage_key);
    assert_eq!(
        *steps.lock().unwrap(),
        vec![
            ("artifact.renamed", blob.clone(), false),
            ("artifact.directory_synced", shard, false),
            ("artifact.blob_stored", blob, false),
        ]
    );
}
