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

// A directory a span made, or removed, is a change
// with everything it holds, however deep, and a file the span turned into a
// directory a change with what that directory holds, so an undo removes or
// makes again each of them and never a directory alone.
#[test]
fn a_directory_a_span_made_or_removed_is_listed_with_what_it_holds() {
    let found = state(&[
        ("gone", directory(None)),
        ("gone/sub", directory(None)),
        ("gone/sub/a.txt", file(Some(1), 10)),
        ("was_file", file(Some(2), 10)),
    ]);
    let left = state(&[
        ("made", directory(None)),
        ("made/deep", directory(None)),
        ("made/deep/b.txt", file(Some(3), 10)),
        ("was_file", directory(None)),
        ("was_file/c.txt", file(Some(4), 10)),
    ]);
    assert_eq!(
        paths(&span_changes(&found, false, &left, false)),
        vec![
            "gone",
            "gone/sub",
            "gone/sub/a.txt",
            "made",
            "made/deep",
            "made/deep/b.txt",
            "was_file",
            "was_file/c.txt"
        ]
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

// With nothing given, undo is on, at these defaults; each key `[undo]` gives
// replaces its own alone; and the scan's present content is
// `keep_present_bytes`.
#[test]
fn the_hosts_undo_settings_have_fixed_defaults_and_each_key_replaces_its_own() {
    let host = UndoSettings::host();
    assert!(host.enabled);
    assert_eq!(
        (host.keep_turns, host.keep_days, host.keep_bytes),
        (50, 30, 2 << 30)
    );
    assert_eq!(host.keep_present_bytes, 4 << 30);
    assert_eq!(host.bounds, ScanBounds::HOST);
    assert_eq!(host.bounds.resumed_time, Duration::from_secs(15));
    // A plan asked as a turn ends waits ten seconds at most for its span's
    // close.
    assert_eq!(host.close_wait, Duration::from_secs(10));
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
        Self::waiting(turns, oath_core::restore::SPAN_CLOSE_WAIT)
    }

    /// A lab whose plans and restores wait at most `close_wait` for a span
    /// this host has still to close.
    fn waiting(turns: &[serde_json::Value], close_wait: Duration) -> Self {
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
            close_wait,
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
// a concurrent write is never booked to the restore. The test opens the span
// through the seam a restore takes its own point through, from a journal it
// writes itself, rather than making a restore.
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
        staging: Vec::new(),
        rollback_reason: None,
        rollback_point_id: None,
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
                    files: Vec::new(),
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
        Some(lab.writer.ids().next()),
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
                DomainEvent::RecoveryStarted(oath_core::event::RecoveryStarted::default()),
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
        Some(lab.writer.ids().next()),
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
                DomainEvent::RecoveryStarted(oath_core::event::RecoveryStarted::default()),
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

fn make(path: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "patch",
                    "arguments": serde_json::json!({ "path": path, "operations": [
                        { "op": "CREATE_FILE", "content": "made\n" }] })
                    .to_string() }]
    })
}

// "Redo": a redo reverses a restore's own span, in the original's line, while
// the fork the restore made has started no turn: planned from the fork, putting
// back what the undo removed, with no checkpoint and no fork, the fork's line
// not holding the original's span and the original's archive allowing it.
// Refused for a restore that has not completed or recorded no span of its own,
// from a session the restore does not continue in, from an archived one, and
// once the fork has started a turn of its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_redo_plans_the_restores_own_span_back_while_its_fork_is_untouched() {
    let lab = Lab::new(&[make("made.txt"), text("made"), text("the fork's own")]);
    let rt = &lab.runtime;
    let ancestor = rt.create_session("make").await.unwrap();
    rt.prompt(ancestor, "make", crate::Cancellation::new())
        .await
        .unwrap();
    let person = oath_store::repository::session::get(&lab.db.reader().unwrap(), ancestor)
        .unwrap()
        .unwrap()
        .principal_id;
    let turned = rows::points_for_session(&lab.db.reader().unwrap(), ancestor)
        .unwrap()
        .remove(0);
    // The original undone inherited the turn; the undo's fork, like it, is
    // the ancestor's, so the original is in no line of the fork's.
    let original = rt.fork(person, ancestor).unwrap().session_id;
    let fork = rt.fork(person, ancestor).unwrap().session_id;
    rt.archive(person, ancestor, crate::Cancellation::new())
        .await
        .unwrap();
    rt.archive(person, original, crate::Cancellation::new())
        .await
        .unwrap();
    let plan_artifact = lab
        .artifacts
        .put(
            b"{}",
            PutRequest::new(ArtifactKind::Blob, "application/json"),
        )
        .unwrap();
    let ids = DeterministicWorld::new(26);
    let journal = RestoreJournal {
        id: ids.next_id(),
        session_id: original,
        workspace_id: turned.workspace_id,
        requested_by: person,
        target: RestoreTarget::Turn {
            turn_id: turned.turn_id.unwrap(),
        },
        plan_digest: oath_store::artifact::content_digest(b"{}"),
        plan_artifact_id: plan_artifact.id,
        point_ids: vec![turned.id],
        own_point_id: None,
        folder_outcome: None,
        staging: Vec::new(),
        rollback_reason: None,
        rollback_point_id: None,
        checkpoint_id: turned.checkpoint_id,
        fork_session_id: Some(fork),
        unarchive_session_id: None,
        status: RestoreJournalStatus::Open,
        started_at: lab.clock.now(),
        ended_at: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(original),
                lab.clock.now(),
                DomainEvent::UserMessageReceived(oath_core::event::UserMessageReceived {
                    files: Vec::new(),
                    integration_prompt: None,
                    integration_prompt_answer: None,
                    content: oath_core::event::ContentRef::inline("a restore's journal").unwrap(),
                    attachments: Vec::new(),
                }),
            )
            .session(original)
            .build(),
            vec![StateMutation::InsertRestoreJournal {
                journal: Box::new(journal.clone()),
                paths: vec!["made.txt".to_owned()],
            }],
        )
        .unwrap();
    // The undo's own span: it removes what the turn made.
    let points = Arc::clone(lab.points());
    let taking = points.taking(
        original,
        person,
        turned.workspace_id,
        SpanOf::Restore {
            restore_id: journal.id,
        },
        Some(lab.writer.ids().next()),
        false,
    );
    let opened = {
        let points = Arc::clone(&points);
        tokio::task::spawn_blocking(move || points.take(&taking, None).0)
            .await
            .unwrap()
            .expect("the restore's own point")
    };
    std::fs::remove_file(lab.dir.path().join("workspace/made.txt")).unwrap();
    let closing = points.closing(RestorePointClosedBy::Ended, None);
    {
        let points = Arc::clone(&points);
        let restored = BTreeMap::from([("made.txt".to_owned(), None)]);
        tokio::task::spawn_blocking(move || {
            points.close_point(
                &opened,
                &closing,
                &restored,
                None,
                WhenUnscanned::CloseWithNothing,
            )
        })
        .await
        .unwrap();
    }
    let redo = crate::RestoreAsk {
        target: RestoreTarget::Restore {
            restore_id: journal.id,
        },
        names: oath_core::restore::PlanNames::default(),
        diff: false,
    };
    let refused = |session: SessionId| match rt.plan_restore(person, session, &redo) {
        Err(RuntimeError::Refused(why)) => why,
        other => panic!("expected a refusal, got {other:?}"),
    };
    assert!(refused(fork).contains("did not complete"));
    let sql = rusqlite::Connection::open(lab.dir.path().join("state.db")).unwrap();
    sql.execute(
        "UPDATE restore_journals SET status = 'COMPLETED', ended_at = ?2 WHERE id = ?1",
        rusqlite::params![journal.id.to_string(), lab.clock.now().to_rfc3339()],
    )
    .unwrap();
    assert!(refused(fork).contains("no span of its own"));
    sql.execute(
        "UPDATE restore_journals SET own_point_id = ?2 WHERE id = ?1",
        rusqlite::params![journal.id.to_string(), taking.point_id.to_string()],
    )
    .unwrap();
    drop(sql);
    let plan = rt.plan_restore(person, fork, &redo).unwrap();
    assert_eq!(plan.point_ids, vec![taking.point_id]);
    assert_eq!(plan.checkpoint_id, None, "a redo forks nothing");
    assert_eq!(plan.returns_before, None);
    assert_eq!(
        plan.session_id, fork,
        "the fork is the session a redo archives"
    );
    let made = plan
        .entries
        .iter()
        .find(|entry| entry.path == "made.txt")
        .expect("the undo's write");
    assert_eq!(
        made.disposition,
        oath_core::restore::RestoreDisposition::Restore
    );
    assert_eq!(made.becomes.as_ref().map(|b| b.kind), Some(EntryKind::File));
    assert!(
        plan.notes
            .iter()
            .any(|note| note.contains("restarts nothing"))
    );
    // Asked of a session the restore does not continue in.
    let elsewhere = rt.create_session("elsewhere").await.unwrap();
    assert!(refused(elsewhere).contains("does not continue in this session"));
    assert!(refused(original).contains("archived"));
    // Once the fork starts a turn of its own, its work stands.
    rt.prompt(fork, "carry on", crate::Cancellation::new())
        .await
        .unwrap();
    assert!(refused(fork).contains("started a turn of its own"));
}

// A restore's own restore point is taken under the locks the restore holds, and
// its journal's naming of it commits in the point's own commit, for a scan's
// point and for one recorded with nothing alike: so a host killed at any moment
// leaves no own point, or one its journal names, and never an `OPEN` point of a
// restore that no journal names. A taking the journal refuses records no point
// at all.
#[tokio::test(flavor = "multi_thread")]
async fn a_restores_own_point_is_always_named_by_its_journal() {
    let lab = Lab::new(&[text("one")]);
    let undone = lab.runtime.create_session("be undone").await.unwrap();
    lab.runtime
        .prompt(undone, "say one", crate::Cancellation::new())
        .await
        .unwrap();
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
    let ids = DeterministicWorld::new(23);
    let journal = |ids: &DeterministicWorld| RestoreJournal {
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
        staging: Vec::new(),
        rollback_reason: None,
        rollback_point_id: None,
        checkpoint_id: turned.checkpoint_id,
        fork_session_id: Some(ids.next_id()),
        unarchive_session_id: None,
        status: RestoreJournalStatus::Open,
        started_at: lab.clock.now(),
        ended_at: None,
    };
    let open = |journal: &RestoreJournal| {
        lab.writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    lab.clock.now(),
                    DomainEvent::RecoveryStarted(oath_core::event::RecoveryStarted::default()),
                )
                .build(),
                vec![StateMutation::InsertRestoreJournal {
                    journal: Box::new(journal.clone()),
                    paths: vec!["notes.md".to_owned()],
                }],
            )
            .unwrap();
    };
    let first = journal(&ids);
    open(&first);
    let points = Arc::clone(lab.points());
    let taking = |restore_id| {
        points.taking(
            undone,
            record.principal_id,
            turned.workspace_id,
            SpanOf::Restore { restore_id },
            None,
            false,
        )
    };
    let named = |restore_id: RestoreId| {
        let reader = lab.db.reader().unwrap();
        let journal = rows::journal(&reader, restore_id).unwrap().unwrap();
        let points: Vec<RestorePoint> = rows::points_for_session(&reader, undone)
            .unwrap()
            .into_iter()
            .filter(|point| point.restore_id == Some(restore_id))
            .collect();
        (journal, points)
    };
    // A scan's point, its naming in its own commit.
    let own = {
        let points = Arc::clone(&points);
        let taking = taking(first.id);
        tokio::task::spawn_blocking(move || {
            let locks = points
                .workspaces()
                .lock_folder(taking.workspace_id)
                .unwrap();
            points.take_under(&taking, &locks, JournalChange::OwnPoint)
        })
        .await
        .unwrap()
        .expect("taken")
    };
    let (stored, of_it) = named(first.id);
    assert_eq!(stored.own_point_id, Some(own.point_id));
    assert_eq!(of_it.len(), 1);
    assert!(own.state.is_some(), "a scan's point");
    // A second own point the journal refuses: neither the point nor its
    // record with nothing is committed.
    let again = {
        let points = Arc::clone(&points);
        let taking = taking(first.id);
        tokio::task::spawn_blocking(move || {
            let locks = points
                .workspaces()
                .lock_folder(taking.workspace_id)
                .unwrap();
            points.take_under(&taking, &locks, JournalChange::OwnPoint)
        })
        .await
        .unwrap()
    };
    assert!(again.is_none(), "refused whole");
    assert_eq!(
        named(first.id).1.len(),
        1,
        "no point its journal does not name"
    );
    // A point recorded with nothing, its scan refused for locks that are
    // not its folder's, named by its journal in that record's own commit.
    rusqlite::Connection::open(lab.db.path())
        .unwrap()
        .execute(
            "UPDATE restore_journals SET status = 'ROLLED_BACK', ended_at = ?2,
                 rollback_reason = 'by hand' WHERE id = ?1",
            rusqlite::params![first.id.to_string(), lab.clock.now().to_rfc3339()],
        )
        .unwrap();
    let second = journal(&ids);
    open(&second);
    let nothing = {
        let points = Arc::clone(&points);
        let taking = taking(second.id);
        tokio::task::spawn_blocking(move || {
            let elsewhere: oath_core::ids::WorkspaceId =
                "workspace_01920000-0000-7000-8000-0000000000ff"
                    .parse()
                    .unwrap();
            let locks = points.workspaces().lock_folder(elsewhere).unwrap();
            points.take_under(&taking, &locks, JournalChange::OwnPoint)
        })
        .await
        .unwrap()
        .expect("recorded with nothing")
    };
    assert!(nothing.state.is_none(), "recorded NONE");
    let (stored, of_it) = named(second.id);
    assert_eq!(stored.own_point_id, Some(nothing.point_id));
    assert_eq!(of_it.len(), 1);
    assert_eq!(of_it[0].coverage, RestoreCoverage::None);
}

// Recovery's folder half settles no restore while a dead host's sandbox may
// still write its folder (step 4's sweep could not end every one), leaving the
// journal as it found it for the next start; once every sandbox is ended it
// settles it and records its outcome.
#[tokio::test(flavor = "multi_thread")]
async fn a_restore_is_never_settled_while_a_dead_hosts_sandbox_may_write_its_folder() {
    let lab = Lab::new(&[text("one")]);
    let session = lab.runtime.create_session("be undone").await.unwrap();
    lab.runtime
        .prompt(session, "say one", crate::Cancellation::new())
        .await
        .unwrap();
    let reader = lab.db.reader().unwrap();
    let record = oath_store::repository::session::get(&reader, session)
        .unwrap()
        .unwrap();
    let turned = rows::points_for_session(&reader, session)
        .unwrap()
        .remove(0);
    drop(reader);
    let plan = lab
        .runtime
        .plan_restore(
            record.principal_id,
            session,
            &crate::RestoreAsk {
                target: RestoreTarget::Turn {
                    turn_id: turned.turn_id.unwrap(),
                },
                names: oath_core::restore::PlanNames::default(),
                diff: false,
            },
        )
        .unwrap();
    let artifact = lab
        .artifacts
        .put(
            &serde_json::to_vec(&plan).unwrap(),
            PutRequest::new(ArtifactKind::Blob, "application/json"),
        )
        .unwrap();
    let ids = DeterministicWorld::new(24);
    let journal = RestoreJournal {
        id: ids.next_id(),
        session_id: session,
        workspace_id: turned.workspace_id,
        requested_by: record.principal_id,
        target: plan.target,
        plan_digest: plan.digest.clone(),
        plan_artifact_id: artifact.id,
        point_ids: plan.point_ids.clone(),
        own_point_id: None,
        folder_outcome: None,
        staging: Vec::new(),
        rollback_reason: None,
        rollback_point_id: None,
        checkpoint_id: plan.checkpoint_id,
        fork_session_id: Some(ids.next_id()),
        unarchive_session_id: None,
        status: RestoreJournalStatus::Open,
        started_at: lab.clock.now(),
        ended_at: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                lab.clock.now(),
                DomainEvent::RecoveryStarted(oath_core::event::RecoveryStarted::default()),
            )
            .build(),
            vec![StateMutation::InsertRestoreJournal {
                journal: Box::new(journal.clone()),
                paths: Vec::new(),
            }],
        )
        .unwrap();
    let cause = DeferredCause::new(Arc::clone(&lab.writer), {
        let clock = lab.clock.clone();
        move || {
            NewEvent::builder(
                StreamRef::system(),
                clock.now(),
                DomainEvent::RecoveryStarted(oath_core::event::RecoveryStarted::default()),
            )
            .build()
        }
    });
    let clock: Arc<dyn Clock> = lab.clock.clone();
    let state = lab.dir.path().join("state");
    let settle = |every_sandbox_ended: bool| {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    crate::restores::settle_folders(
                        &lab.db,
                        &lab.writer,
                        &lab.artifacts,
                        &clock,
                        &state,
                        &UndoSettings {
                            bounds: ScanBounds {
                                tick: Duration::ZERO,
                                disk_floor: 0,
                                ..ScanBounds::HOST
                            },
                            ..UndoSettings::host()
                        },
                        &crate::policy_files::PolicyDirectories::none(),
                        &cause,
                        every_sandbox_ended,
                        &crate::required_checks::VerifySettings::none(),
                    )
                    .unwrap()
                })
                .join()
                .unwrap()
        })
    };
    assert_eq!(settle(false), 0);
    let found = rows::journal(&lab.db.reader().unwrap(), journal.id)
        .unwrap()
        .unwrap();
    assert_eq!(found.folder_outcome, None, "left as it was found");
    assert!(found.staging.is_empty(), "nothing made");
    assert_eq!(settle(true), 1);
    assert_eq!(
        rows::journal(&lab.db.reader().unwrap(), journal.id)
            .unwrap()
            .unwrap()
            .folder_outcome,
        Some(oath_core::restore::FolderOutcome::Written)
    );
}

// A written restore whose completion cannot be committed at the act, its fork
// refused (here a journal leaving the line's later span, as no plan the act
// makes would), records its folder's outcome `WRITTEN` and waits, unsettled, so
// no later start judges the folder again. At a host's start the folder half has
// recorded it already.
#[tokio::test]
async fn a_completion_that_waits_records_its_folder_written() {
    let lab = Lab::new(&[text("one"), text("two")]);
    let session = lab.runtime.create_session("be undone").await.unwrap();
    for prompt in ["say one", "say two"] {
        lab.runtime
            .prompt(session, prompt, crate::Cancellation::new())
            .await
            .unwrap();
    }
    let reader = lab.db.reader().unwrap();
    let record = oath_store::repository::session::get(&reader, session)
        .unwrap()
        .unwrap();
    let first = rows::points_for_session(&reader, session)
        .unwrap()
        .remove(0);
    drop(reader);
    let mut plan = lab
        .runtime
        .plan_restore(
            record.principal_id,
            session,
            &crate::RestoreAsk {
                target: RestoreTarget::Turn {
                    turn_id: first.turn_id.unwrap(),
                },
                names: oath_core::restore::PlanNames::default(),
                diff: false,
            },
        )
        .unwrap();
    assert_eq!(plan.point_ids.len(), 2, "both turns' spans");
    plan.point_ids.truncate(1);
    let artifact = lab
        .artifacts
        .put(
            &serde_json::to_vec(&plan).unwrap(),
            PutRequest::new(ArtifactKind::Blob, "application/json"),
        )
        .unwrap();
    let ids = DeterministicWorld::new(25);
    let journal = RestoreJournal {
        id: ids.next_id(),
        session_id: session,
        workspace_id: first.workspace_id,
        requested_by: record.principal_id,
        target: plan.target,
        plan_digest: plan.digest.clone(),
        plan_artifact_id: artifact.id,
        point_ids: plan.point_ids.clone(),
        own_point_id: None,
        folder_outcome: None,
        staging: Vec::new(),
        rollback_reason: None,
        rollback_point_id: None,
        checkpoint_id: plan.checkpoint_id,
        fork_session_id: Some(ids.next_id()),
        unarchive_session_id: None,
        status: RestoreJournalStatus::Open,
        started_at: lab.clock.now(),
        ended_at: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                lab.clock.now(),
                DomainEvent::RecoveryStarted(oath_core::event::RecoveryStarted::default()),
            )
            .build(),
            vec![StateMutation::InsertRestoreJournal {
                journal: Box::new(journal.clone()),
                paths: Vec::new(),
            }],
        )
        .unwrap();
    let end = lab.runtime.ends().written(&journal, &plan, None).unwrap();
    assert!(
        matches!(end, crate::restores::RestoreEnd::Waiting { .. }),
        "{end:?}"
    );
    let found = rows::journal(&lab.db.reader().unwrap(), journal.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        found.folder_outcome,
        Some(oath_core::restore::FolderOutcome::Written)
    );
    assert_eq!(found.status, RestoreJournalStatus::Open, "unsettled");
}

// A scan's state is a blob its commit names that the store may have found
// stored already and reused, and an expiry pass of another folder may take a
// reused blob's row before that commit, when nothing else names it. The commit
// checks the state's blob again and stores it again from its bytes, so no
// scan's row names a blob that is gone; so is a change list.
#[tokio::test(flavor = "multi_thread")]
async fn a_state_an_expiry_took_before_its_commit_is_stored_again() {
    let lab = Lab::new(&[text("one")]);
    let session_id = lab.runtime.create_session("one").await.unwrap();
    lab.runtime
        .prompt(session_id, "say one", crate::Cancellation::new())
        .await
        .unwrap();
    let folder = rows::points_for_session(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .remove(0)
        .workspace_id;
    let points = lab.points();
    lab.write("notes.md", "changed\n");
    let scan = points
        .workspaces
        .scan_folder(&points.request(folder, false))
        .unwrap();
    let mut owns = Vec::new();
    let (row, mutations) = points
        .scan_record(&scan, lab.writer.ids().next(), lab.clock.now(), &mut owns)
        .unwrap();
    let digest = row.state_digest.clone().unwrap();
    // Placed, as the commit places it first.
    points
        .store
        .store(
            owns.iter_mut()
                .filter_map(|own| own.staged.take())
                .collect(),
        )
        .unwrap();
    // Taken since by another folder's pass, its row and then its file.
    rusqlite::Connection::open(lab.dir.path().join("state.db"))
        .unwrap()
        .execute(
            "DELETE FROM restore_blobs WHERE digest = ?1",
            [digest.to_string()],
        )
        .unwrap();
    std::fs::remove_file(points.store.blob_path(&digest)).unwrap();
    let event = NewEvent::builder(
        StreamRef::system(),
        lab.clock.now(),
        DomainEvent::RestorePointsExpired(oath_core::event::RestorePointsExpired {
            restore_points: 0,
            scans: 0,
            blobs: 1,
            bytes: 1,
        }),
    )
    .build();
    points
        .commit_scan(&scan, &mut owns, &event, &mutations)
        .unwrap();
    assert!(points.store.read(&digest).is_ok(), "its state stored again");
    assert!(points.store.state_at(folder, row.seq).is_ok());
}

// An expiry pass is one folder's under its locks, so it never runs beside a
// scan of the folder half recorded: while a scan holds them, it waits.
#[tokio::test(flavor = "multi_thread")]
async fn an_expiry_pass_waits_for_a_scan_of_its_folder() {
    let lab = Lab::new(&[text("one")]);
    let session_id = lab.runtime.create_session("one").await.unwrap();
    lab.runtime
        .prompt(session_id, "say one", crate::Cancellation::new())
        .await
        .unwrap();
    let folder = rows::points_for_session(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .remove(0)
        .workspace_id;
    let points = Arc::clone(lab.points());
    let held = points.workspaces.lock_folder(folder).unwrap();
    let (done, finished) = std::sync::mpsc::channel();
    let passing = Arc::clone(&points);
    let pass = std::thread::spawn(move || {
        passing.expire(folder, None);
        done.send(()).unwrap();
    });
    assert!(
        finished.recv_timeout(Duration::from_millis(500)).is_err(),
        "the pass waits for the folder's locks"
    );
    drop(held);
    finished
        .recv_timeout(Duration::from_secs(30))
        .expect("and runs once they are let go");
    pass.join().unwrap();
}

/// How long a test holds a span's close back, and how soon a refusal that
/// waits for nothing must come, far inside the host's 10 seconds.
const HELD: Duration = Duration::from_millis(300);
const AT_ONCE: Duration = Duration::from_millis(2500);

/// The person, and the folder, of `session`.
fn person_and_folder(lab: &Lab, session: SessionId) -> (PrincipalId, WorkspaceId) {
    let reader = lab.db.reader().unwrap();
    let person = oath_store::repository::session::get(&reader, session)
        .unwrap()
        .unwrap()
        .principal_id;
    let folder = oath_store::repository::workspace::of_session(&reader, session)
        .unwrap()
        .unwrap()
        .id;
    (person, folder)
}

/// The latest turn of `session`.
fn latest_turn(lab: &Lab, session: SessionId) -> oath_core::session::Turn {
    oath_store::repository::session::list_turns(&lab.db.reader().unwrap(), session)
        .unwrap()
        .pop()
        .expect("a turn")
}

/// The ask of undoing `turn_id`.
fn undo(turn_id: TurnId) -> crate::RestoreAsk {
    crate::RestoreAsk {
        target: RestoreTarget::Turn { turn_id },
        names: oath_core::restore::PlanNames::default(),
        diff: false,
    }
}

/// A span of `turn`, which has ended, opened as its runner opens one and
/// its restore point taken: live in this host, its close still to come,
/// as a turn's span is between its `turn.completed` and its close.
async fn ended_with_its_close_to_come(
    lab: &Lab,
    session: SessionId,
    turn: &oath_core::session::Turn,
) -> Span {
    let (person, folder) = person_and_folder(lab, session);
    let points = lab.points();
    let mut span = points.open(points.taking(
        session,
        person,
        folder,
        SpanOf::Turn {
            turn_id: turn.id,
            reason: RestorePointReason::TurnResumed,
            checkpoint_id: None,
            task_id: turn.task_id,
            agent_id: turn.root_agent_id,
        },
        None,
        true,
    ));
    assert!(span.taken().await.is_some(), "its restore point is taken");
    span
}

/// Close `span` once `after` has passed, or once `early` is sent.
fn close_later(
    points: &Arc<RestorePoints>,
    span: Span,
    early: Option<tokio::sync::oneshot::Receiver<()>>,
    after: Duration,
) -> tokio::task::JoinHandle<()> {
    let points = Arc::clone(points);
    tokio::spawn(async move {
        match early {
            Some(early) => {
                tokio::select! {
                    () = tokio::time::sleep(after) => {}
                    _ = early => {}
                }
            }
            None => tokio::time::sleep(after).await,
        }
        let closing = points.closing(RestorePointClosedBy::Ended, None);
        points.close(span, closing).await;
    })
}

// A plan asked the moment a root turn ends, its span's restore point neither
// taken nor closed yet, waits on the host for the span's close and is then
// made, rather than refused for the client to ask again.
#[tokio::test(flavor = "multi_thread")]
async fn a_plan_asked_the_moment_a_root_turn_ends_waits_for_its_span_and_is_made() {
    let lab = Lab::new(&[text("ended")]);
    let session = lab.runtime.create_session("end").await.unwrap();
    let (person, folder) = person_and_folder(&lab, session);
    let Lab {
        dir: _dir,
        runtime,
        db,
        ..
    } = lab;
    let rt = Arc::new(runtime);
    // The folder's locks held, so the turn's span is neither taken nor
    // closed until they go, and the turn ends first: no operation of it
    // waits on the gate.
    let held = rt
        .restore_points()
        .unwrap()
        .workspaces()
        .lock_folder(folder)
        .unwrap();
    let prompting = {
        let rt = Arc::clone(&rt);
        tokio::spawn(async move { rt.prompt(session, "end", crate::Cancellation::new()).await })
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let turn = loop {
        let latest = oath_store::repository::session::list_turns(&db.reader().unwrap(), session)
            .unwrap()
            .pop();
        if let Some(turn) = latest
            && turn.status == oath_core::session::TurnStatus::Completed
        {
            break turn;
        }
        assert!(std::time::Instant::now() < deadline, "the turn never ended");
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let planning = {
        let rt = Arc::clone(&rt);
        tokio::task::spawn_blocking(move || rt.plan_restore(person, session, &undo(turn.id)))
    };
    tokio::time::sleep(HELD).await;
    assert!(
        !planning.is_finished(),
        "a plan asked before the turn's span is closed waits for it"
    );
    drop(held);
    let plan = planning
        .await
        .unwrap()
        .expect("the plan, once the span is closed");
    assert_eq!(plan.returns_before, Some(turn.id));
    prompting.await.unwrap().unwrap();
}

// A plan asked of a turn that has ended, its span's restore point taken and
// still open, waits for the host to close it and is then made; the refusal this
// replaces said the span "is still open".
#[tokio::test(flavor = "multi_thread")]
async fn a_plan_of_an_ended_turn_whose_span_this_host_closes_waits_for_the_close() {
    let lab = Lab::new(&[make("made.txt"), text("made")]);
    let rt = &lab.runtime;
    let session = rt.create_session("make").await.unwrap();
    rt.prompt(session, "make", crate::Cancellation::new())
        .await
        .unwrap();
    let (person, _) = person_and_folder(&lab, session);
    let turn = latest_turn(&lab, session);
    let span = ended_with_its_close_to_come(&lab, session, &turn).await;
    let closer = close_later(lab.points(), span, None, HELD);
    let started = std::time::Instant::now();
    let plan = tokio::task::block_in_place(|| rt.plan_restore(person, session, &undo(turn.id)));
    let waited = started.elapsed();
    closer.await.unwrap();
    let plan = plan.expect("the plan, once the span is closed");
    assert!(waited >= HELD, "it waited for the close: {waited:?}");
    assert!(waited < AT_ONCE, "and no longer: {waited:?}");
    assert_eq!(plan.returns_before, Some(turn.id));
    assert!(
        plan.entries.iter().any(|entry| entry.path == "made.txt"
            && entry.disposition == oath_core::restore::RestoreDisposition::Restore),
        "{plan:?}"
    );
}

// A restore asked of a turn whose span this host has still to close waits for
// the close before it takes any lock, the close's scan needing the folder's,
// and is then made at the plan's digest.
#[tokio::test(flavor = "multi_thread")]
async fn a_restore_of_an_ended_turn_whose_span_this_host_closes_waits_for_the_close() {
    let lab = Lab::new(&[make("made.txt"), text("made")]);
    let rt = &lab.runtime;
    let session = rt.create_session("make").await.unwrap();
    rt.prompt(session, "make", crate::Cancellation::new())
        .await
        .unwrap();
    let (person, _) = person_and_folder(&lab, session);
    let turn = latest_turn(&lab, session);
    let digest = rt
        .plan_restore(person, session, &undo(turn.id))
        .unwrap()
        .digest;
    let span = ended_with_its_close_to_come(&lab, session, &turn).await;
    let closer = close_later(lab.points(), span, None, HELD);
    let started = std::time::Instant::now();
    let made = rt.restore(person, session, &undo(turn.id), &digest).await;
    let waited = started.elapsed();
    closer.await.unwrap();
    let made = made.expect("the restore, once the span is closed");
    assert!(waited >= HELD, "it waited for the close: {waited:?}");
    assert_eq!(made.status, RestoreJournalStatus::Completed);
    assert!(
        !lab.dir.path().join("workspace/made.txt").exists(),
        "put back"
    );
}

// The wait is for an ended turn's close alone. A turn that runs or waits is
// refused at once, by a plan and by a restore, though this host holds a span of
// it live; so is a session that is not the asker's, whose wait would say it
// exists; and a child's turn begun after the root's is passed by, the root's
// ended turn waited for.
#[tokio::test(flavor = "multi_thread")]
async fn a_turn_that_runs_or_waits_is_refused_at_once_however_its_span_stands() {
    let lab = Lab::new(&[make("made.txt"), text("made")]);
    let rt = &lab.runtime;
    let session = rt.create_session("make").await.unwrap();
    rt.prompt(session, "make", crate::Cancellation::new())
        .await
        .unwrap();
    let (person, _) = person_and_folder(&lab, session);
    let turn = latest_turn(&lab, session);
    let digest = rt
        .plan_restore(person, session, &undo(turn.id))
        .unwrap()
        .digest;
    let span = ended_with_its_close_to_come(&lab, session, &turn).await;
    let (early, now) = tokio::sync::oneshot::channel();
    let closer = close_later(lab.points(), span, Some(now), Duration::from_secs(60));

    // Another principal's ask is not found, and waits for nothing.
    let started = std::time::Instant::now();
    let other = PrincipalId::generate();
    let refused = tokio::task::block_in_place(|| rt.plan_restore(other, session, &undo(turn.id)));
    assert!(
        matches!(refused, Err(RuntimeError::SessionNotFound(_))),
        "{refused:?}"
    );
    let refused = rt.restore(other, session, &undo(turn.id), &digest).await;
    assert!(
        matches!(refused, Err(RuntimeError::SessionNotFound(_))),
        "{refused:?}"
    );
    assert!(
        started.elapsed() < AT_ONCE,
        "another's session waits for nothing"
    );

    let sql = rusqlite::Connection::open(lab.dir.path().join("state.db")).unwrap();
    for status in ["RUNNING", "WAITING"] {
        sql.execute(
            "UPDATE turns SET status = ?2 WHERE id = ?1",
            rusqlite::params![turn.id.to_string(), status],
        )
        .unwrap();
        let started = std::time::Instant::now();
        let refused =
            tokio::task::block_in_place(|| rt.plan_restore(person, session, &undo(turn.id)));
        assert!(
            matches!(&refused, Err(RuntimeError::Refused(why)) if why.contains("still open")),
            "{status}: {refused:?}"
        );
        let refused = rt.restore(person, session, &undo(turn.id), &digest).await;
        assert!(
            matches!(&refused, Err(RuntimeError::Refused(why)) if why.contains("running or waiting")),
            "{status}: {refused:?}"
        );
        assert!(started.elapsed() < AT_ONCE, "{status}: refused at once");
    }

    // The root's turn ended, a child's begun after it: the root's is the
    // one waited for.
    sql.execute(
        "UPDATE turns SET status = 'COMPLETED' WHERE id = ?1",
        rusqlite::params![turn.id.to_string()],
    )
    .unwrap();
    sql.execute(
        "INSERT INTO turns (id, session_id, task_id, root_agent_id, status, trigger_event_id, \
         started_at, completed_at, agent_id) \
         SELECT ?2, session_id, task_id, root_agent_id, 'COMPLETED', trigger_event_id, \
         completed_at, completed_at, ?3 FROM turns WHERE id = ?1",
        rusqlite::params![
            turn.id.to_string(),
            TurnId::generate().to_string(),
            AgentId::generate().to_string()
        ],
    )
    .unwrap();
    drop(sql);
    assert_ne!(
        latest_turn(&lab, session).id,
        turn.id,
        "the child's is listed last"
    );
    let started = std::time::Instant::now();
    let closing = tokio::spawn(async move {
        tokio::time::sleep(HELD).await;
        let _ = early.send(());
    });
    let plan = tokio::task::block_in_place(|| rt.plan_restore(person, session, &undo(turn.id)));
    let waited = started.elapsed();
    closing.await.unwrap();
    closer.await.unwrap();
    assert!(plan.is_ok(), "{plan:?}");
    assert!(
        waited >= HELD,
        "the root's ended turn is waited for: {waited:?}"
    );
}

// A span no live host will close, as one a host that stopped left open, is
// refused at once by a plan and by a restore, never waited for: only the next
// start that reaches its folder closes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_span_a_stopped_host_left_open_is_refused_at_once() {
    let lab = Lab::new(&[make("made.txt"), text("made"), text("beside")]);
    let rt = &lab.runtime;
    let session = rt.create_session("make").await.unwrap();
    rt.prompt(session, "make", crate::Cancellation::new())
        .await
        .unwrap();
    let (person, folder) = person_and_folder(&lab, session);
    let turn = latest_turn(&lab, session);
    let digest = rt
        .plan_restore(person, session, &undo(turn.id))
        .unwrap()
        .digest;
    // Another session's span, live here with its close to come, is none of
    // this session's to wait for.
    let beside = rt.create_session("beside").await.unwrap();
    rt.prompt(beside, "beside", crate::Cancellation::new())
        .await
        .unwrap();
    let beside_turn = latest_turn(&lab, beside);
    let beside_span = ended_with_its_close_to_come(&lab, beside, &beside_turn).await;
    let (early, now) = tokio::sync::oneshot::channel();
    let closer = close_later(
        lab.points(),
        beside_span,
        Some(now),
        Duration::from_secs(60),
    );
    // Taken as a runner takes one, by a host that then stopped: open in
    // the store, live in no host.
    let points = Arc::clone(lab.points());
    let taking = points.taking(
        session,
        person,
        folder,
        SpanOf::Turn {
            turn_id: turn.id,
            reason: RestorePointReason::TurnResumed,
            checkpoint_id: None,
            task_id: turn.task_id,
            agent_id: turn.root_agent_id,
        },
        None,
        true,
    );
    tokio::task::spawn_blocking(move || points.take(&taking, None).0)
        .await
        .unwrap()
        .expect("its restore point is taken");
    let started = std::time::Instant::now();
    let refused = tokio::task::block_in_place(|| rt.plan_restore(person, session, &undo(turn.id)));
    assert!(
        matches!(&refused, Err(RuntimeError::Refused(why)) if why.contains("still open")),
        "{refused:?}"
    );
    let refused = rt.restore(person, session, &undo(turn.id), &digest).await;
    assert!(
        matches!(&refused, Err(RuntimeError::Refused(why)) if why.contains("still open")),
        "{refused:?}"
    );
    assert!(started.elapsed() < AT_ONCE, "refused at once");
    let _ = early.send(());
    closer.await.unwrap();
}

// The wait is bounded. A span this host holds live and does not close within
// `close_wait` leaves the plan refused as before, once the bound has passed.
#[tokio::test(flavor = "multi_thread")]
async fn a_plan_waits_for_a_close_no_longer_than_its_bound() {
    let lab = Lab::waiting(&[make("made.txt"), text("made")], HELD);
    let rt = &lab.runtime;
    let session = rt.create_session("make").await.unwrap();
    rt.prompt(session, "make", crate::Cancellation::new())
        .await
        .unwrap();
    let (person, _) = person_and_folder(&lab, session);
    let turn = latest_turn(&lab, session);
    let span = ended_with_its_close_to_come(&lab, session, &turn).await;
    // Closed only well past the bound, or as the test is done.
    let (early, now) = tokio::sync::oneshot::channel();
    let closer = close_later(lab.points(), span, Some(now), AT_ONCE);
    let started = std::time::Instant::now();
    let refused = tokio::task::block_in_place(|| rt.plan_restore(person, session, &undo(turn.id)));
    let waited = started.elapsed();
    let _ = early.send(());
    closer.await.unwrap();
    assert!(
        matches!(&refused, Err(RuntimeError::Refused(why)) if why.contains("still open")),
        "{refused:?}"
    );
    assert!(waited >= HELD, "it waited the bound: {waited:?}");
    assert!(waited < AT_ONCE, "and no longer: {waited:?}");
}
