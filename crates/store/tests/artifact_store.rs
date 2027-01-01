//! Integration tests for the content-addressed artifact store.
//!
//! Covers the behaviours the initial implementation to provide: a local
//! filesystem store, opaque ids, digests, zstd, the catalog, text lines and
//! search, references, and a collection skeleton.

use crate::common;

use common::Harness;
use oath_core::artifact::{
    Artifact, ArtifactContentState, ArtifactEncryption, ArtifactKind, Compression,
};
use oath_core::ids::ArtifactId;
use oath_core::sensitivity::{RetentionClass, Sensitivity};
use oath_store::StoreError;
use oath_store::artifact::{
    ArtifactCatalog, ArtifactStore, DEDUP_SENSITIVITY_CEILING, PutRequest, SqliteArtifactCatalog,
};

fn text(kind: ArtifactKind) -> PutRequest {
    PutRequest::new(kind, "text/plain; charset=utf-8")
}

#[test]
fn bytes_round_trip_through_the_store() {
    let h = Harness::new();
    let payload = b"the quick brown fox";
    let artifact = h
        .artifacts
        .put(payload, text(ArtifactKind::ProcessStdout))
        .unwrap();

    assert_eq!(artifact.size, payload.len() as u64);
    assert_eq!(h.artifacts.get(artifact.id).unwrap(), payload);
    assert!(h.artifacts.exists(artifact.id).unwrap());
    h.artifacts.verify(artifact.id).unwrap();
}

// What is stored from something read a piece at a time is the artifact its bytes would be,
// content shared with them where it may be; it is held open to be read where it is, as what
// is kept compact is not; and one that fails to be read leaves nothing.
#[test]
fn content_read_a_piece_at_a_time_is_stored_as_its_bytes_are() {
    use std::io::Read as _;
    let h = Harness::new();
    let film = || PutRequest::new(ArtifactKind::Blob, "video/mp4");
    let content: Vec<u8> = (0..3_000_000_u32).map(|at| (at % 251) as u8).collect();
    let streamed = h.artifacts.put_from(&mut &*content, film()).unwrap();
    let whole = h.artifacts.put(&content, film()).unwrap();
    assert_ne!(streamed.id, whole.id);
    assert_eq!(
        (streamed.size, &streamed.digest, &streamed.storage_key),
        (whole.size, &whole.digest, &whole.storage_key)
    );
    h.artifacts.verify(streamed.id).unwrap();
    let mut read = Vec::new();
    let mut held = h.artifacts.held_open(streamed.id).unwrap().unwrap();
    held.read_to_end(&mut read).unwrap();
    assert_eq!(read, content);
    let log = "a line of a log\n".repeat(200);
    let log = h
        .artifacts
        .put(log.as_bytes(), text(ArtifactKind::ProcessStdout))
        .unwrap();
    assert_eq!(log.compression, Compression::Zstd);
    assert!(h.artifacts.held_open(log.id).unwrap().is_none());
    h.artifacts.verify(log.id).unwrap();

    let secret = film().sensitivity(Sensitivity::SecretAdjacent);
    let apart = h.artifacts.put_from(&mut &*content, secret).unwrap();
    assert_ne!(apart.storage_key, whole.storage_key);

    /// What can be read of it, and then nothing more.
    struct Breaks(usize);
    impl std::io::Read for Breaks {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(1)
                .ok_or_else(|| std::io::Error::other("unplugged"))?;
            buffer.fill(1);
            Ok(buffer.len())
        }
    }
    let refused = h.artifacts.put_from(&mut Breaks(3), film()).unwrap_err();
    assert!(refused.to_string().contains("unplugged"), "{refused}");
    let left = std::fs::read_dir(h.artifacts.root().join("tmp")).unwrap();
    assert_eq!(left.count(), 0, "nothing half-written is left");
}

#[test]
fn the_public_id_is_independent_of_the_digest() {
    // And artifact store: identical content gets distinct public identities, so
    // resolving later cannot invalidate a reference.
    let h = Harness::new();
    let a = h
        .artifacts
        .put(b"same bytes", text(ArtifactKind::Blob))
        .unwrap();
    let b = h
        .artifacts
        .put(b"same bytes", text(ArtifactKind::Blob))
        .unwrap();

    assert_ne!(a.id, b.id);
    assert_eq!(a.digest, b.digest);
    assert_eq!(
        a.storage_key, b.storage_key,
        "identical content is deduplicated"
    );
    assert!(
        a.digest.to_string().starts_with("blake3:"),
        "the algorithm travels with the digest"
    );
}

#[test]
fn sensitive_content_is_not_deduplicated() {
    // Artifact store: deduplication can leak that two artifacts are
    // byte-identical, which matters above the sensitivity ceiling.
    let h = Harness::new();
    let ordinary_a = h
        .artifacts
        .put(
            b"secret token abc",
            text(ArtifactKind::Blob).sensitivity(DEDUP_SENSITIVITY_CEILING),
        )
        .unwrap();
    let ordinary_b = h
        .artifacts
        .put(
            b"secret token abc",
            text(ArtifactKind::Blob).sensitivity(DEDUP_SENSITIVITY_CEILING),
        )
        .unwrap();
    assert_eq!(
        ordinary_a.storage_key, ordinary_b.storage_key,
        "at the ceiling, still shared"
    );

    let secret_a = h
        .artifacts
        .put(
            b"secret token abc",
            text(ArtifactKind::Blob).sensitivity(Sensitivity::SecretAdjacent),
        )
        .unwrap();
    let secret_b = h
        .artifacts
        .put(
            b"secret token abc",
            text(ArtifactKind::Blob).sensitivity(Sensitivity::SecretAdjacent),
        )
        .unwrap();
    assert_ne!(
        secret_a.storage_key, secret_b.storage_key,
        "above the ceiling each artifact gets its own blob"
    );
    assert_eq!(h.artifacts.get(secret_a.id).unwrap(), b"secret token abc");
}

#[test]
fn text_is_compressed_and_binary_is_not() {
    // Artifact store: text, logs, JSON, and diffs usually use zstd; already
    // efficient formats are not recompressed.
    let h = Harness::new();
    let log = "cargo test line\n".repeat(200);
    let compressed = h
        .artifacts
        .put(log.as_bytes(), text(ArtifactKind::ProcessStdout))
        .unwrap();
    assert_eq!(compressed.compression, Compression::Zstd);
    assert_eq!(
        compressed.size,
        log.len() as u64,
        "size records the decompressed length"
    );
    assert_eq!(h.artifacts.get(compressed.id).unwrap(), log.as_bytes());

    let png = vec![0u8; 4096];
    let stored = h
        .artifacts
        .put(&png, PutRequest::new(ArtifactKind::Blob, "image/png"))
        .unwrap();
    assert_eq!(stored.compression, Compression::None);

    let tiny = h.artifacts.put(b"short", text(ArtifactKind::Blob)).unwrap();
    assert_eq!(
        tiny.compression,
        Compression::None,
        "compressing tiny text is not worth it"
    );
}

#[test]
fn a_range_can_be_read_without_loading_everything() {
    let h = Harness::new();
    let payload: Vec<u8> = (0..=255u8).collect();
    let artifact = h
        .artifacts
        .put(
            &payload,
            PutRequest::new(ArtifactKind::Blob, "application/octet-stream"),
        )
        .unwrap();

    assert_eq!(
        h.artifacts.range(artifact.id, 10, 5).unwrap(),
        &payload[10..15]
    );
    assert_eq!(
        h.artifacts.range(artifact.id, 250, 100).unwrap(),
        &payload[250..]
    );
    assert!(h.artifacts.range(artifact.id, 1000, 10).unwrap().is_empty());
}

#[test]
fn a_range_works_across_compression() {
    let h = Harness::new();
    let log = "abcdefghij\n".repeat(100);
    let artifact = h
        .artifacts
        .put(log.as_bytes(), text(ArtifactKind::ProcessStdout))
        .unwrap();
    assert_eq!(artifact.compression, Compression::Zstd);
    assert_eq!(
        h.artifacts.range(artifact.id, 0, 10).unwrap(),
        b"abcdefghij"
    );
}

#[test]
fn lines_and_search_give_bounded_views_of_a_large_log() {
    // Bulk output becomes an artifact plus a bounded observation. These are the
    // calls that produce the bounded view.
    let h = Harness::new();
    let mut log = String::new();
    for i in 1..=500 {
        log.push_str(&format!("line {i}\n"));
    }
    log.push_str("thread 'main' panicked at src/lib.rs:1\n");
    let artifact = h
        .artifacts
        .put(log.as_bytes(), text(ArtifactKind::ProcessStdout))
        .unwrap();

    let window = h.artifacts.lines(artifact.id, 100, 102).unwrap();
    assert_eq!(window.len(), 3);
    assert_eq!(window[0].line_number, 100);
    assert_eq!(window[0].text, "line 100");

    let hits = h.artifacts.search(artifact.id, "panicked", 10).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].line_number, 501);

    let capped = h.artifacts.search(artifact.id, "line", 5).unwrap();
    assert_eq!(capped.len(), 5, "search results are bounded");
}

#[test]
fn corruption_is_detected_rather_than_served() {
    let h = Harness::new();
    let artifact = h
        .artifacts
        .put(
            b"trustworthy",
            PutRequest::new(ArtifactKind::Blob, "application/octet-stream"),
        )
        .unwrap();

    let blob = h.artifacts.root().join("blobs").join(&artifact.storage_key);
    std::fs::write(&blob, b"tampered!!!").unwrap();

    let err = h.artifacts.verify(artifact.id).unwrap_err();
    assert!(matches!(err, StoreError::ArtifactCorrupt { .. }));
}

#[test]
fn deleting_the_last_reference_unlinks_the_blob() {
    let h = Harness::new();
    let a = h
        .artifacts
        .put(b"shared content", text(ArtifactKind::Blob))
        .unwrap();
    let b = h
        .artifacts
        .put(b"shared content", text(ArtifactKind::Blob))
        .unwrap();
    let blob = h.artifacts.root().join("blobs").join(&a.storage_key);
    assert!(blob.exists());

    h.artifacts.delete(a.id).unwrap();
    assert!(
        blob.exists(),
        "the blob survives while another artifact points at it"
    );
    assert_eq!(h.artifacts.get(b.id).unwrap(), b"shared content");

    h.artifacts.delete(b.id).unwrap();
    assert!(!blob.exists(), "the last reference takes the blob with it");
    assert!(!h.artifacts.exists(b.id).unwrap());
}

#[test]
fn deleting_an_unknown_artifact_is_an_error() {
    let h = Harness::new();
    let err = h.artifacts.delete(ArtifactId::generate()).unwrap_err();
    assert!(matches!(
        err,
        StoreError::NotFound {
            entity: "artifact",
            ..
        }
    ));
}

#[test]
fn an_artifact_an_event_references_is_not_collectable() {
    // Artifact store: collection is conservative. An artifact an event points
    // at is evidence and must survive.
    let h = Harness::new();
    let b = h.bootstrap();
    let catalog = SqliteArtifactCatalog::new(std::sync::Arc::clone(&h.db));

    let orphan = h
        .artifacts
        .put(b"nobody wants me", text(ArtifactKind::Blob))
        .unwrap();
    let referenced = h
        .artifacts
        .put(b"cited evidence", text(ArtifactKind::Blob))
        .unwrap();

    let mut event = h.user_message(b.session_id, "see attached");
    event.artifact_refs = vec![oath_core::artifact::ArtifactRef::new(
        referenced.id,
        oath_core::artifact::ArtifactRole::Evidence,
    )];
    h.writer.commit(event, Vec::new()).unwrap();

    let candidates = catalog.collectable(100).unwrap();
    let ids: Vec<_> = candidates.iter().map(|c| c.artifact_id).collect();
    assert!(ids.contains(&orphan.id));
    assert!(
        !ids.contains(&referenced.id),
        "a referenced artifact is retained"
    );
}

/// An artifact an event cites, so something references it.
fn cited(h: &Harness, b: &common::Bootstrap, content: &[u8]) -> Artifact {
    let artifact = h.artifacts.put(content, text(ArtifactKind::Blob)).unwrap();
    let mut event = h.user_message(b.session_id, "see attached");
    event.artifact_refs = vec![oath_core::artifact::ArtifactRef::new(
        artifact.id,
        oath_core::artifact::ArtifactRole::Evidence,
    )];
    h.writer.commit(event, Vec::new()).unwrap();
    artifact
}

#[test]
fn purging_a_referenced_artifact_keeps_its_record_reference_and_digest() {
    // The content goes and the identity stays, so the event's reference still
    // resolves to a record that says what was there and that it is gone.
    // Referential integrity is never relaxed for it.
    let h = Harness::new();
    let b = h.bootstrap();
    let catalog = SqliteArtifactCatalog::new(std::sync::Arc::clone(&h.db));
    let artifact = cited(&h, &b, b"cited evidence");
    let blob = h.artifacts.root().join("blobs").join(&artifact.storage_key);

    let purged = h.artifacts.purge_content(artifact.id).unwrap();
    assert_eq!(purged.content_state, ArtifactContentState::Purged);
    assert!(purged.purged_at.is_some());

    let record = catalog
        .get(artifact.id)
        .unwrap()
        .expect("the record survives");
    assert_eq!(record.digest, artifact.digest, "and so does its digest");
    assert_eq!(record.size, artifact.size, "and its metadata");
    assert_eq!(record.content_state, ArtifactContentState::Purged);
    assert!(!blob.exists(), "the bytes are gone");

    let reader = h.db.reader().unwrap();
    let references: i64 = reader
        .query_row(
            "SELECT COUNT(*) FROM event_artifact_refs WHERE artifact_id = ?1",
            [artifact.id.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(references, 1, "the event's reference survives");

    for read in [
        h.artifacts.get(artifact.id).map(|_| ()),
        h.artifacts.range(artifact.id, 0, 4).map(|_| ()),
        h.artifacts.verify(artifact.id),
    ] {
        assert!(
            matches!(read, Err(StoreError::ArtifactPurged { .. })),
            "a content read reports the content unavailable: {read:?}"
        );
    }
    assert!(!h.artifacts.exists(artifact.id).unwrap());

    // Idempotent: a second purge changes nothing.
    let again = h.artifacts.purge_content(artifact.id).unwrap();
    assert_eq!(again.purged_at, record.purged_at);
}

#[test]
fn purging_again_finishes_an_unlink_the_first_purge_did_not() {
    // The unlink runs after the commit, so a crash or a failed `remove_file`
    // can leave bytes behind a row that says they are gone. Nothing else sweeps
    // blobs, so a second purge must finish the job rather than report success
    // over content that is still on disk.
    let h = Harness::new();
    let b = h.bootstrap();
    let artifact = cited(&h, &b, b"must not survive");
    let blob = h.artifacts.root().join("blobs").join(&artifact.storage_key);
    h.artifacts.purge_content(artifact.id).unwrap();

    // Stand in for the unlink that did not happen.
    std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
    std::fs::write(&blob, b"must not survive").unwrap();

    h.artifacts.purge_content(artifact.id).unwrap();
    assert!(!blob.exists());
}

#[test]
fn a_referenced_artifact_s_record_cannot_be_deleted_only_its_content_purged() {
    // Deleting the record would leave the reference pointing at nothing.
    let h = Harness::new();
    let b = h.bootstrap();
    let catalog = SqliteArtifactCatalog::new(std::sync::Arc::clone(&h.db));
    let artifact = cited(&h, &b, b"cited evidence");
    for refused in [
        h.artifacts.delete(artifact.id),
        catalog.forget(artifact.id).map(|_| ()),
    ] {
        assert!(matches!(
            refused,
            Err(StoreError::InvalidTransition {
                entity: "artifact",
                ..
            })
        ));
    }
    assert_eq!(h.artifacts.get(artifact.id).unwrap(), b"cited evidence");

    // An artifact nothing references may still be deleted whole.
    let orphan = h
        .artifacts
        .put(b"nobody wants me", text(ArtifactKind::Blob))
        .unwrap();
    h.artifacts.delete(orphan.id).unwrap();
    assert!(catalog.get(orphan.id).unwrap().is_none());
}

#[test]
fn a_shared_blob_survives_until_its_last_available_owner_is_purged() {
    // Content addressing lets records share a blob (42). A purged record no
    // longer owns the bytes, so it neither keeps them alive nor takes them from
    // a record that still holds them.
    let h = Harness::new();
    let b = h.bootstrap();
    let first = cited(&h, &b, b"shared content");
    let second = cited(&h, &b, b"shared content");
    assert_eq!(first.storage_key, second.storage_key);
    let blob = h.artifacts.root().join("blobs").join(&first.storage_key);

    h.artifacts.purge_content(first.id).unwrap();
    assert!(blob.exists(), "the other owner still holds it");
    assert_eq!(h.artifacts.get(second.id).unwrap(), b"shared content");
    assert!(matches!(
        h.artifacts.get(first.id),
        Err(StoreError::ArtifactPurged { .. })
    ));

    h.artifacts.purge_content(second.id).unwrap();
    assert!(!blob.exists(), "the last owner takes the bytes with it");

    // The same content stored again is a new artifact with its own bytes.
    let third = h
        .artifacts
        .put(b"shared content", text(ArtifactKind::Blob))
        .unwrap();
    assert_eq!(h.artifacts.get(third.id).unwrap(), b"shared content");
}

#[test]
fn a_pinned_artifact_is_never_collected_automatically() {
    let h = Harness::new();
    let catalog = SqliteArtifactCatalog::new(std::sync::Arc::clone(&h.db));
    let pinned = h
        .artifacts
        .put(
            b"keep me",
            text(ArtifactKind::Blob).retention(RetentionClass::Pinned),
        )
        .unwrap();
    let ordinary = h
        .artifacts
        .put(b"transient", text(ArtifactKind::Blob))
        .unwrap();

    let ids: Vec<_> = catalog
        .collectable(100)
        .unwrap()
        .into_iter()
        .map(|c| c.artifact_id)
        .collect();
    assert!(!ids.contains(&pinned.id));
    assert!(ids.contains(&ordinary.id));
}

#[test]
fn abandoned_temporaries_are_reclaimed() {
    // Artifact store: recovery cleans abandoned temporaries. A temporary is
    // never referenced by the catalog, so removing one is always safe.
    let h = Harness::new();
    let tmp = h.artifacts.root().join("tmp");
    std::fs::write(tmp.join("interrupted-write"), b"half a file").unwrap();

    assert_eq!(h.artifacts.clean_temporaries().unwrap(), 1);
    assert_eq!(h.artifacts.clean_temporaries().unwrap(), 0);
}

#[test]
fn the_catalog_records_the_metadata_the_schema_requires() {
    let h = Harness::new();
    let catalog = SqliteArtifactCatalog::new(std::sync::Arc::clone(&h.db));
    let artifact = h
        .artifacts
        .put(
            b"report body",
            text(ArtifactKind::Report)
                .sensitivity(Sensitivity::Sensitive)
                .retention(RetentionClass::Durable),
        )
        .unwrap();

    let stored = catalog.get(artifact.id).unwrap().unwrap();
    assert_eq!(stored, artifact);
    assert_eq!(stored.sensitivity, Sensitivity::Sensitive);
    assert_eq!(stored.retention_class, RetentionClass::Durable);
    assert_eq!(catalog.references_to_blob(&stored.storage_key).unwrap(), 1);
}

#[test]
fn encryption_metadata_is_absent_until_a_backend_sets_it() {
    // Domain model and artifact store: `encryption` is nullable typed metadata,
    // and the local CAS backend does not encrypt at rest. It must therefore
    // round-trip as `None` — a stored NULL, not an invented default and not a
    // Boolean standing in for the reference.
    let h = Harness::new();
    let catalog = SqliteArtifactCatalog::new(std::sync::Arc::clone(&h.db));
    let artifact = h
        .artifacts
        .put(
            b"clear bytes",
            text(ArtifactKind::Blob).with_id(h.world.next_id()),
        )
        .unwrap();

    assert_eq!(artifact.encryption, None);
    assert_eq!(
        catalog.get(artifact.id).unwrap().unwrap().encryption,
        None,
        "the catalog reports what the backend recorded"
    );

    let connection = h.db.reader().unwrap();
    let raw: Option<String> = connection
        .query_row(
            "SELECT encryption FROM artifacts WHERE id = ?1",
            [artifact.id.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        raw, None,
        "nullable storage is reserved for the reference, not filled with a flag"
    );
}

#[test]
fn encryption_metadata_names_the_key_without_carrying_it() {
    // `encryption` is a typed reference. It may say which scheme protects the
    // bytes and which host credential binding holds the key, and nothing more —
    // raw key material never enters the artifact record, so a compromised
    // catalog cannot decrypt anything.
    //
    // The local CAS backend does not encrypt, so the catalog is exercised
    // directly: it is the contract an encrypting backend has to satisfy.
    let h = Harness::new();
    let catalog = SqliteArtifactCatalog::new(std::sync::Arc::clone(&h.db));
    let plain = h
        .artifacts
        .put(
            b"bytes another backend would encrypt",
            text(ArtifactKind::Blob).with_id(h.world.next_id()),
        )
        .unwrap();

    let encrypted = Artifact {
        id: h.world.next_id(),
        encryption: Some(ArtifactEncryption {
            scheme: "aes-256-gcm".into(),
            key_binding_ref: "host-keyring:oath/artifacts".into(),
            backend_metadata: Some("{\"nonce\":\"per-blob\"}".into()),
        }),
        ..plain
    };
    catalog.record(&encrypted).unwrap();

    let read_back = catalog.get(encrypted.id).unwrap().unwrap();
    assert_eq!(
        read_back, encrypted,
        "the reference survives the round trip"
    );
    let reference = read_back.encryption.unwrap();
    assert_eq!(reference.scheme, "aes-256-gcm");
    assert_eq!(
        reference.key_binding_ref, "host-keyring:oath/artifacts",
        "the record points at the key rather than holding it"
    );

    // What lands in the row must be exactly the reference. A field able to
    // carry key material shows up here, at the point it is introduced, rather
    // than in a later incident.
    let connection = h.db.reader().unwrap();
    let raw: String = connection
        .query_row(
            "SELECT encryption FROM artifacts WHERE id = ?1",
            [encrypted.id.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let mut fields: Vec<&str> = json
        .as_object()
        .expect("encryption metadata is stored as a JSON object")
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(fields, ["backend_metadata", "key_binding_ref", "scheme"]);
}

#[test]
fn artifacts_survive_reopening_the_store() {
    let h = Harness::new();
    let artifact = h
        .artifacts
        .put(b"durable bytes", text(ArtifactKind::Blob))
        .unwrap();
    let root = h.artifacts.root().to_path_buf();

    let reopened = oath_store::artifact::LocalCasArtifactStore::open(
        root,
        std::sync::Arc::clone(&h.db),
        h.clock.clone(),
    )
    .unwrap();
    assert_eq!(reopened.get(artifact.id).unwrap(), b"durable bytes");
    reopened.verify(artifact.id).unwrap();
}

#[test]
fn a_hostile_range_length_is_clamped_rather_than_allocated() {
    // `len` comes from the caller. Allocating it unconditionally lets a range
    // request on a tiny artifact abort the process, and `handle_alloc_error`
    // does not unwind, so nothing upstream could contain it.
    let h = Harness::new();
    let artifact = h
        .artifacts
        .put(
            b"hello world",
            PutRequest::new(ArtifactKind::Blob, "application/octet-stream"),
        )
        .unwrap();

    assert_eq!(h.artifacts.range(artifact.id, 0, 5).unwrap(), b"hello");
    assert_eq!(
        h.artifacts.range(artifact.id, 0, 1 << 40).unwrap(),
        b"hello world"
    );
    assert_eq!(
        h.artifacts.range(artifact.id, 0, u64::MAX).unwrap(),
        b"hello world"
    );
    assert_eq!(
        h.artifacts.range(artifact.id, 6, u64::MAX).unwrap(),
        b"world"
    );
    assert!(
        h.artifacts
            .range(artifact.id, 999, u64::MAX)
            .unwrap()
            .is_empty()
    );

    // The compressed arm must agree with the uncompressed one.
    let log = "abcdefghij\n".repeat(100);
    let compressed = h
        .artifacts
        .put(
            log.as_bytes(),
            PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
        )
        .unwrap();
    assert_eq!(
        compressed.compression,
        oath_core::artifact::Compression::Zstd
    );
    assert_eq!(
        h.artifacts.range(compressed.id, 0, u64::MAX).unwrap(),
        log.as_bytes()
    );
}

#[test]
fn a_range_spanning_the_end_returns_only_what_exists() {
    let h = Harness::new();
    let artifact = h
        .artifacts
        .put(
            b"0123456789",
            PutRequest::new(ArtifactKind::Blob, "application/octet-stream"),
        )
        .unwrap();
    assert_eq!(h.artifacts.range(artifact.id, 8, 100).unwrap(), b"89");
    assert_eq!(h.artifacts.range(artifact.id, 10, 100).unwrap(), b"");
}

#[test]
fn concurrent_puts_and_deletes_never_commit_an_artifact_without_bytes() {
    // Content addressing means a `put` may find the blob already present and
    // skip writing it. If that check and the catalog commit are not one critical
    // section, a concurrent `delete` can unlink the blob in between and leave a
    // committed row pointing at nothing.
    //
    // A race test cannot guarantee it hits the window, so the assertion is the
    // invariant rather than the interleaving: whatever the catalog holds at the
    // end must have bytes behind it.
    use std::sync::Arc;

    let h = Harness::new();
    let store = Arc::new(
        oath_store::artifact::LocalCasArtifactStore::open(
            h.artifacts.root().to_path_buf(),
            std::sync::Arc::clone(&h.db),
            h.clock.clone(),
        )
        .unwrap(),
    );

    let payload = b"identical content, so every put shares one blob";
    let mut handles = Vec::new();
    for _ in 0..4 {
        let store = Arc::clone(&store);
        handles.push(std::thread::spawn(move || {
            let mut ids = Vec::new();
            for _ in 0..25 {
                let artifact = store
                    .put(
                        payload,
                        PutRequest::new(ArtifactKind::Blob, "application/octet-stream"),
                    )
                    .expect("put");
                ids.push(artifact.id);
                if ids.len() > 5 {
                    let victim = ids.remove(0);
                    store.delete(victim).expect("delete");
                }
            }
            ids
        }));
    }

    let survivors: Vec<_> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    assert!(!survivors.is_empty());
    for id in survivors {
        assert!(
            store.exists(id).unwrap(),
            "artifact {id} was committed without bytes"
        );
        assert_eq!(store.get(id).unwrap(), payload);
        store.verify(id).expect("its bytes match its digest");
    }
}
