use std::time::Duration;

use oath_core::artifact::ArtifactKind;
use oath_core::restore::{
    ChangeWriter, EntryKind, FileIdentity, RestoreJournal, RestoreJournalStatus, RestoreTarget,
};
use oath_core::testing::DeterministicWorld;
use oath_core::time::FixedClock;
use oath_store::artifact::{LocalCasArtifactStore, PutRequest};
use oath_store::restore::ScanState;

use super::*;
use crate::session::SessionRuntime as _;

fn file(digest: Option<u8>, changed_nanos: i64) -> EntryState {
    EntryState {
        kind: EntryKind::File,
        mode: Some(0o644),
        size: Some(3),
        digest: digest.map(|byte| {
            oath_core::artifact::ContentDigest::new(
                oath_core::artifact::DigestAlgorithm::Blake3,
                vec![byte; 32],
            )
            .unwrap()
        }),
        link_target: None,
        identity: Some(FileIdentity {
            device: 1,
            inode: 2,
            size: 3,
            modified_nanos: 4,
            changed_nanos,
        }),
        not_kept: digest.is_none().then_some(NotKept::TooLarge),
    }
}

fn directory(not_kept: Option<NotKept>) -> EntryState {
    EntryState {
        kind: EntryKind::Directory,
        mode: Some(0o755),
        size: None,
        digest: None,
        link_target: None,
        identity: None,
        not_kept,
    }
}

fn state(entries: &[(&str, EntryState)]) -> ScanState {
    ScanState::from_entries(
        entries
            .iter()
            .map(|(path, state)| oath_core::restore::ScanEntry {
                path: (*path).to_owned(),
                state: state.clone(),
            }),
    )
    .unwrap()
}

fn paths(changes: &[(String, Option<EntryState>, Option<EntryState>)]) -> Vec<&str> {
    changes.iter().map(|(path, _, _)| path.as_str()).collect()
}

// "Neither scan, no change": a span's changes are the paths both scans reached
// whose entries differ. A file written again with the same content and bits is
// no change; one whose content was not kept is told changed by its identity, so
// a change to it is said though never restored; a path under a directory one
// scan did not enter, and one at the root of a scan cut short, is never an
// addition or a deletion.
#[test]
fn a_span_changes_only_what_both_its_scans_reached() {
    let found = state(&[
        ("same.txt", file(Some(1), 10)),
        ("edited.txt", file(Some(5), 10)),
        ("big.bin", file(None, 10)),
        ("gone.txt", file(Some(2), 10)),
        ("node_modules", directory(None)),
        ("node_modules/a.js", file(Some(3), 10)),
    ]);
    let left = state(&[
        ("same.txt", file(Some(1), 99)),
        ("edited.txt", file(Some(6), 10)),
        ("big.bin", file(None, 99)),
        ("node_modules", directory(Some(NotKept::Ignored))),
        ("new.txt", file(Some(4), 99)),
    ]);
    let changes = span_changes(&found, false, &left, false);
    assert_eq!(
        paths(&changes),
        vec![
            "big.bin",
            "edited.txt",
            "gone.txt",
            "new.txt",
            "node_modules"
        ],
        "{changes:?}: the same size and bits, other content, is a change"
    );
    // A close cut short at the root deletes nothing it did not reach, and
    // what it recorded is still there.
    let changes = span_changes(&found, false, &left, true);
    assert_eq!(
        paths(&changes),
        vec!["big.bin", "edited.txt", "new.txt", "node_modules"]
    );
    // Nor does an opening cut short add anything it did not reach.
    let changes = span_changes(&found, true, &left, false);
    assert_eq!(
        paths(&changes),
        vec!["big.bin", "edited.txt", "gone.txt", "node_modules"]
    );
}

// `keep_bytes` and `keep_present_bytes` are a count of bytes or whole binary
// units, never zero.
#[test]
fn a_size_is_bytes_or_whole_binary_units() {
    let size = |text: &str| parse_size(&toml::Value::String(text.to_owned()));
    assert_eq!(size("2GiB"), Ok(2 << 30));
    assert_eq!(size("4 GiB"), Ok(4 << 30));
    assert_eq!(size("512MiB"), Ok(512 << 20));
    assert_eq!(size("64KiB"), Ok(64 << 10));
    assert_eq!(size("1TiB"), Ok(1 << 40));
    assert_eq!(size("10B"), Ok(10));
    assert_eq!(parse_size(&toml::Value::Integer(4096)), Ok(4096));
    for refused in ["2GB", "0GiB", "GiB", "1.5GiB", "-1KiB", "99999999999TiB"] {
        assert!(size(refused).is_err(), "{refused}");
    }
    assert!(parse_size(&toml::Value::Integer(0)).is_err());
    assert!(parse_size(&toml::Value::Integer(-1)).is_err());
    assert!(parse_size(&toml::Value::Boolean(true)).is_err());
}

// The settings with nothing given are, undo on; each key `[undo]` gives
// replaces its own alone; and the scan's present content is
// `keep_present_bytes`.
#[test]
fn the_hosts_undo_settings_are_the_memos_and_each_key_replaces_its_own() {
    let host = UndoSettings::host();
    assert!(host.enabled);
    assert_eq!(
        (host.keep_turns, host.keep_days, host.keep_bytes),
        (50, 30, 2 << 30)
    );
    assert_eq!(host.keep_present_bytes, 4 << 30);
    assert_eq!(host.bounds, ScanBounds::HOST);
    assert_eq!(host.bounds.resumed_time, Duration::from_secs(15));
    let given = host.clone().with(&UndoKeys {
        keep_present_bytes: Some(1 << 20),
        include: Some(vec![".toolstate/".to_owned()]),
        ..UndoKeys::default()
    });
    assert_eq!(given.scan_bounds().folder_bytes, 1 << 20);
    assert_eq!(given.include, vec![".toolstate/".to_owned()]);
    assert_eq!(given.keep_turns, host.keep_turns, "the rest stay");
    assert!(given.enabled);
}

/// A host taking restore points over a folder, its store and its clock.
struct Lab {
    dir: tempfile::TempDir,
    runtime: crate::session::InProcessSessionRuntime,
    artifacts: Arc<dyn oath_store::artifact::ArtifactStore>,
    writer: Arc<EventWriter>,
    db: Arc<Database>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new(turns: &[serde_json::Value]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace")).unwrap();
        std::fs::write(dir.path().join("workspace/notes.md"), "before\n").unwrap();
        let db = Arc::new(
            Database::open(oath_store::DatabaseConfig::new(dir.path().join("state.db"))).unwrap(),
        );
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn oath_store::artifact::ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        let config = crate::RuntimeConfig::new(
            dir.path().join("workspace"),
            crate::ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(crate::disk::DiskFloor::ample_for_tests())
        .granting(crate::tool_capabilities())
        .unwrap()
        .with_state_dir(dir.path().join("state"))
        .with_undo(UndoSettings {
            bounds: ScanBounds {
                tick: Duration::ZERO,
                disk_floor: 0,
                ..ScanBounds::HOST
            },
            ..UndoSettings::host()
        });
        let runtime = crate::session::InProcessSessionRuntime::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            Arc::clone(&artifacts),
            clock.clone(),
            config,
        )
        .unwrap();
        Self {
            dir,
            runtime,
            artifacts,
            writer,
            db,
            clock,
        }
    }

    fn points(&self) -> &Arc<RestorePoints> {
        self.runtime.restore_points().expect("the host keeps undo")
    }

    fn write(&self, path: &str, content: &str) {
        std::fs::write(self.dir.path().join("workspace").join(path), content).unwrap();
    }
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn patch_other() -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "patch",
                    "arguments": serde_json::json!({ "path": "other.md", "operations": [
                        { "op": "CREATE_FILE", "content": "the other session's\n" }] })
                    .to_string() }]
    })
}

// In a restore's own span, a path its journal names is `RESTORE` only at the
// entry the restore wrote; a write of the same path to anything else, and
// another session's write while the restore runs, are judged as in any span, so
// a concurrent write is never booked to the restore. (The seam the milestone's
// takes a restore's own point through; nothing in this unit makes a restore.)
#[tokio::test(flavor = "multi_thread")]
async fn a_concurrent_write_during_a_restore_is_never_booked_to_it() {
    let lab = Lab::new(&[text("one"), patch_other(), text("patched")]);
    let undone = lab.runtime.create_session("be undone").await.unwrap();
    lab.runtime
        .prompt(undone, "say one", crate::Cancellation::new())
        .await
        .unwrap();
    let other = lab.runtime.create_session("write beside it").await.unwrap();
    let reader = lab.db.reader().unwrap();
    let record = oath_store::repository::session::get(&reader, undone)
        .unwrap()
        .unwrap();
    let turned = rows::points_for_session(&reader, undone).unwrap().remove(0);
    drop(reader);
    let plan = lab
        .artifacts
        .put(
            b"{}",
            PutRequest::new(ArtifactKind::Blob, "application/json"),
        )
        .unwrap();
    let ids = DeterministicWorld::new(22);
    let journal = RestoreJournal {
        id: ids.next_id(),
        session_id: undone,
        workspace_id: turned.workspace_id,
        requested_by: record.principal_id,
        target: RestoreTarget::Turn {
            turn_id: turned.turn_id.unwrap(),
        },
        plan_digest: oath_store::artifact::content_digest(b"{}"),
        plan_artifact_id: plan.id,
        point_ids: vec![turned.id],
        own_point_id: None,
        folder_outcome: None,
        checkpoint_id: turned.checkpoint_id,
        fork_session_id: Some(ids.next_id()),
        unarchive_session_id: None,
        status: RestoreJournalStatus::Open,
        started_at: lab.clock.now(),
        ended_at: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(undone),
                lab.clock.now(),
                DomainEvent::UserMessageReceived(oath_core::event::UserMessageReceived {
                    integration_prompt: None,
                    integration_prompt_answer: None,
                    content: oath_core::event::ContentRef::inline("a restore's journal").unwrap(),
                    attachments: Vec::new(),
                }),
            )
            .session(undone)
            .build(),
            vec![StateMutation::InsertRestoreJournal {
                journal: Box::new(journal.clone()),
                paths: vec!["notes.md".to_owned(), "elsewhere.md".to_owned()],
            }],
        )
        .unwrap();

    let points = Arc::clone(lab.points());
    let taking = points.taking(
        undone,
        record.principal_id,
        turned.workspace_id,
        SpanOf::Restore {
            restore_id: journal.id,
        },
        lab.writer.ids().next(),
        false,
    );
    let (opened, locks) = {
        let points = Arc::clone(&points);
        tokio::task::spawn_blocking(move || points.take(&taking, None))
            .await
            .unwrap()
    };
    assert!(locks.is_none(), "locks it did not hold are let go");
    let opened = opened.expect("the restore's own point is taken");
    // The restore writes `notes.md` back; the person writes `elsewhere.md`,
    // which the journal names too, to other content than the restore
    // meant; and another session patches `other.md`, all in the span.
    // A host's start passes the restore's own span by: only the settling of
    // its restore's journal closes it.
    let cause = DeferredCause::new(Arc::clone(&lab.writer), {
        let clock = lab.clock.clone();
        move || {
            NewEvent::builder(
                StreamRef::system(),
                clock.now(),
                DomainEvent::RecoveryStarted(oath_core::event::RecoveryStarted {}),
            )
            .build()
        }
    });
    // And a turn's span left open in the folder while the restore is
    // unsettled waits for its settling.
    let turn_taking = points.taking(
        undone,
        record.principal_id,
        turned.workspace_id,
        SpanOf::Turn {
            turn_id: turned.turn_id.unwrap(),
            reason: RestorePointReason::TurnResumed,
            checkpoint_id: None,
            task_id: None,
            agent_id: record.root_agent_id.unwrap(),
        },
        lab.writer.ids().next(),
        false,
    );
    let passed = {
        let points = Arc::clone(&points);
        tokio::task::spawn_blocking(move || {
            assert!(points.take(&turn_taking, None).0.is_some());
            points.close_left_open(&cause)
        })
        .await
        .unwrap()
    };
    assert_eq!(passed, 0, "a restore's own span is never closed at a start");
    assert_eq!(
        rows::point(&lab.db.reader().unwrap(), turn_taking.point_id)
            .unwrap()
            .unwrap()
            .status,
        RestorePointStatus::Open,
        "nor a turn's span over a folder a restore may have half written"
    );
    // Once the restore is settled, the turn's span is closed and the
    // restore's own still passed by, its journal's settling being what
    // closes it.
    rusqlite::Connection::open(lab.db.path())
        .unwrap()
        .execute(
            "UPDATE restore_journals SET status = 'ROLLED_BACK', ended_at = ?2 WHERE id = ?1",
            rusqlite::params![journal.id.to_string(), lab.clock.now().to_rfc3339()],
        )
        .unwrap();
    let settled = DeferredCause::new(Arc::clone(&lab.writer), {
        let clock = lab.clock.clone();
        move || {
            NewEvent::builder(
                StreamRef::system(),
                clock.now(),
                DomainEvent::RecoveryStarted(oath_core::event::RecoveryStarted {}),
            )
            .build()
        }
    });
    let closed_at_start = {
        let points = Arc::clone(&points);
        tokio::task::spawn_blocking(move || points.close_left_open(&settled))
            .await
            .unwrap()
    };
    assert_eq!(closed_at_start, 1, "the turn's span alone");
    assert_eq!(
        rows::point(&lab.db.reader().unwrap(), taking.point_id)
            .unwrap()
            .unwrap()
            .status,
        RestorePointStatus::Open,
        "a restore's own span is never closed at a start"
    );
    lab.write("notes.md", "restored\n");
    lab.write("elsewhere.md", "the person's, not the restore's\n");
    lab.runtime
        .prompt(other, "patch", crate::Cancellation::new())
        .await
        .unwrap();
    let restored = BTreeMap::from([
        (
            "notes.md".to_owned(),
            Some(EntryState {
                kind: EntryKind::File,
                mode: Some(0o644),
                size: Some(9),
                digest: Some(oath_store::artifact::content_digest(b"restored\n")),
                link_target: None,
                identity: None,
                not_kept: None,
            }),
        ),
        (
            "elsewhere.md".to_owned(),
            Some(EntryState {
                kind: EntryKind::File,
                mode: Some(0o644),
                size: Some(9),
                digest: Some(oath_store::artifact::content_digest(b"restored\n")),
                link_target: None,
                identity: None,
                not_kept: None,
            }),
        ),
    ]);
    let closing = points.closing(RestorePointClosedBy::Ended, None);
    let closed = {
        let points = Arc::clone(&points);
        tokio::task::spawn_blocking(move || {
            points
                .close_point(
                    &opened,
                    &closing,
                    &restored,
                    None,
                    WhenUnscanned::CloseWithNothing,
                )
                .1
        })
        .await
        .unwrap()
    };
    assert!(closed);
    let point = rows::point(&lab.db.reader().unwrap(), taking.point_id)
        .unwrap()
        .unwrap();
    assert_eq!(point.reason, RestorePointReason::Restore);
    assert_eq!(point.restore_id, Some(journal.id));
    let changes = points
        .store()
        .change_list(point.changes_digest.as_ref().unwrap())
        .unwrap();
    let writer = |path: &str| {
        changes
            .iter()
            .find(|change| change.path == path)
            .map(|change| change.writer)
    };
    assert_eq!(writer("notes.md"), Some(ChangeWriter::Restore));
    assert_eq!(
        writer("elsewhere.md"),
        Some(ChangeWriter::None),
        "{changes:?}"
    );
    assert_eq!(writer("other.md"), Some(ChangeWriter::OtherSession));
    assert_eq!(point.overlapped_session_ids, vec![other]);
}
