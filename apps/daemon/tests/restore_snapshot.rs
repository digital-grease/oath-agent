//! A session's snapshot names the session its conversation continues in
//! once a restore archived it (`continued_in?`): the snapshot the daemon
//! builds, read from the restore journals through the line. The undo is made in
//! process and the snapshot built directly; `session.undo` over the socket has
//! tests of its own.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use oath_core::restore::{PlanNames, RestoreTarget};
use oath_core::time::{FixedClock, Timestamp};
use oath_execution::isolation::restore::ScanBounds;
use oath_runtime::restore_points::UndoSettings;
use oath_runtime::restores::RestoreEnd;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RestoreAsk, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventWriter, SqliteEventStore};
use serde_json::json;

use crate::common;

fn git(dir: &Path, args: &[&str]) {
    let output = std::process::Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "git {args:?}");
}

// A session no restore archived names nothing; the one an undo archived names
// the fork its conversation continues in; and once that fork is deleted, where
// it continues is not known and the snapshot names nothing.
#[tokio::test]
async fn a_snapshot_names_the_session_its_conversation_continues_in() {
    let dir = common::tempdir().unwrap();
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(workspace.join("notes.md"), "the person's notes\n").unwrap();
    git(&workspace, &["init", "-q"]);
    git(&workspace, &["add", "-A"]);
    git(&workspace, &["commit", "-q", "-m", "base"]);
    let db = Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
    let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
    let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
    let artifacts: Arc<dyn ArtifactStore> = Arc::new(
        LocalCasArtifactStore::open(dir.path().join("artifacts"), Arc::clone(&db), clock.clone())
            .unwrap(),
    );
    let turns = json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
          "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "patch",
                      "arguments": json!({ "path": "made.txt", "operations": [
                          { "op": "CREATE_FILE", "content": "made\n" }] }).to_string() }] },
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "made" }] }
    ], "structured_output": true });
    let settings = UndoSettings {
        bounds: ScanBounds {
            tick: Duration::ZERO,
            disk_floor: 0,
            ..ScanBounds::HOST
        },
        ..UndoSettings::host()
    };
    let config = RuntimeConfig::new(
        workspace.clone(),
        ModelSource::Scripted {
            script: turns.to_string(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(tool_capabilities())
    .unwrap()
    .with_state_dir(dir.path().join("state"))
    .with_undo(settings);
    let host = InProcessSessionRuntime::new(
        Arc::clone(&db),
        Arc::clone(&writer),
        Arc::clone(&artifacts),
        clock.clone(),
        config,
    )
    .unwrap();
    let session_id = host.create_session("make a file").await.unwrap();
    host.prompt(session_id, "make it", Cancellation::new())
        .await
        .unwrap();
    let events = SqliteEventStore::from_writer(&writer);
    let snapshot = |session| {
        oath_daemon::snapshot::build(
            &db,
            &events,
            artifacts.as_ref(),
            session,
            None,
            oath_core::Timestamp::UNIX_EPOCH,
        )
        .unwrap()
        .continued_in
    };
    assert_eq!(snapshot(session_id), None, "continued by nothing");
    let turn = oath_store::repository::session::list_turns(&db.reader().unwrap(), session_id)
        .unwrap()[0]
        .id;
    let by = oath_store::repository::session::get(&db.reader().unwrap(), session_id)
        .unwrap()
        .unwrap()
        .principal_id;
    let ask = RestoreAsk {
        target: RestoreTarget::Turn { turn_id: turn },
        names: PlanNames::default(),
        diff: false,
    };
    let plan = host.plan_restore(by, session_id, &ask).unwrap();
    let made = host
        .restore(by, session_id, &ask, &plan.digest)
        .await
        .unwrap();
    let RestoreEnd::Completed { continued_in: fork } = made.end else {
        panic!("{:?}", made.end)
    };
    assert_eq!(snapshot(session_id), Some(fork), "continues in its fork");
    assert_eq!(snapshot(fork), None, "the fork continues itself");
    assert!(
        host.delete(by, fork, true, Cancellation::new())
            .await
            .unwrap()
            .deleted
    );
    assert_eq!(
        snapshot(session_id),
        None,
        "not known past a deleted session"
    );
}
