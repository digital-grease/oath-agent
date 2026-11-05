//! The folders a session works in, and protected paths reached from a
//! session (A).
//!
//! No session works in a folder that is or holds the home or one of the
//! host's own directories, or lies within one of the host's, the host's own
//! folder included: a host started in one still runs, and refuses a session
//! there saying where to start one. A root recorded before the rule is
//! refused whenever it is opened again, a fork's included. A policy file's
//! `protected_paths` reach a session's sandboxes, and a protected path a
//! long-running process made is told at the session's next root turn.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oath_core::event::DomainEvent;
use oath_core::ids::SeededIds;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, InitialTask, ModelSource, RuntimeConfig, RuntimeError,
    SessionRuntime, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::inference;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

const SEED: u64 = 0x17_04;

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for made in ["project/src", "data", "state"] {
            std::fs::create_dir_all(dir.path().join(made)).unwrap();
        }
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(
            EventWriter::new(Arc::clone(&db), clock.clone(), 64)
                .with_ids(Arc::new(SeededIds::new(SEED))),
        );
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join(relative)
    }

    /// A host's configuration started in `folder`, its views kept in
    /// `data`, driven by `turns`.
    fn config(&self, folder: &Path, turns: &[serde_json::Value]) -> RuntimeConfig {
        RuntimeConfig::new(
            folder,
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_state_dir(self.path("data"))
    }

    fn host(&self, config: RuntimeConfig) -> InProcessSessionRuntime {
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    /// Every fragment a turn's model calls were shown, by its source.
    fn shown(&self, turn: oath_core::ids::TurnId) -> Vec<String> {
        inference::list_manifests_for_turn(&self.db.reader().unwrap(), turn)
            .unwrap()
            .into_iter()
            .flat_map(|m| m.selected_fragments)
            .map(|f| f.source_ref)
            .collect()
    }
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

fn refused_for_its_place(error: &RuntimeError) -> bool {
    matches!(error, RuntimeError::Refused(reason)
        if reason.starts_with("a session cannot work in this folder")
            && reason.contains("Start one in a project's folder"))
}

// The host's own folder is no longer exempt. A host started in a folder holding
// its own directory still builds and runs; it says why no session may work
// there and where to start one, refuses one there with the same words, and
// opens one in a project's folder.
#[tokio::test]
async fn a_host_started_where_no_session_may_work_runs_and_says_where_to_start_one() {
    let lab = Lab::new();
    let host = lab.host(lab.config(lab.dir.path(), &[text("done")]));
    let said = host
        .default_folder_refusal()
        .expect("the host says why")
        .to_owned();
    assert!(said.contains("holds"), "{said}");
    assert!(said.contains("Start one in a project's folder"), "{said}");
    let refused = host
        .create_session_in(None, InitialTask::new("work here"), None)
        .await
        .unwrap_err();
    assert!(refused_for_its_place(&refused), "{refused}");
    host.create_session_in(
        None,
        InitialTask::new("work in the project"),
        Some(lab.path("project")),
    )
    .await
    .unwrap();
}

// A folder that is, holds or lies within one of the host's directories is
// refused, wherever the session is asked for; a folder beside them is one like
// any other.
#[tokio::test]
async fn a_session_is_refused_in_holding_or_within_the_hosts_directories() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.path("data/workspaces/view")).unwrap();
    let host = lab.host(
        lab.config(&lab.path("project"), &[text("done")])
            .reserving(lab.path("state"), "the host's state directory"),
    );
    assert_eq!(host.default_folder_refusal(), None);
    for folder in [
        lab.path("data"),
        lab.path("data/workspaces/view"),
        lab.path("state"),
        lab.dir.path().to_path_buf(),
    ] {
        let refused = host
            .create_session_in(None, InitialTask::new("x"), Some(folder.clone()))
            .await
            .unwrap_err();
        assert!(
            refused_for_its_place(&refused),
            "{}: {refused}",
            folder.display()
        );
    }
    host.create_session_in(None, InitialTask::new("x"), Some(lab.path("project")))
        .await
        .unwrap();
}

// ("every way one is opened"): a root recorded before its folder was reserved
// is refused when a later host opens it again for a turn, and when a session
// working there is forked, and nothing runs.
#[tokio::test]
async fn a_root_recorded_before_the_rule_is_refused_when_it_is_opened_again() {
    let lab = Lab::new();
    let before = lab.host(lab.config(&lab.path("project"), &[text("done")]));
    let session = before
        .create_session_in(None, InitialTask::new("work"), None)
        .await
        .unwrap();
    // A turn's end checkpoints it, which a fork starts from.
    before
        .prompt(session, "begin", Cancellation::new())
        .await
        .unwrap();
    drop(before);

    std::fs::create_dir_all(lab.path("elsewhere")).unwrap();
    let after = lab.host(
        lab.config(&lab.path("elsewhere"), &[text("done")])
            .reserving(lab.path("project/keys"), "a directory the host keeps"),
    );
    let refused = after
        .prompt(session, "go on", Cancellation::new())
        .await
        .unwrap_err();
    assert!(refused_for_its_place(&refused), "{refused}");
    let refused = after
        .fork(oath_core::principal::LOCAL_USER, session)
        .unwrap_err();
    assert!(refused_for_its_place(&refused), "{refused}");
}

// A: a project's `protected_paths`, honoured before the project is trusted,
// reach the root agent's sandbox, where the classified path is read-only; a
// `.git` a background process made while it runs is set aside at a root turn's
// end, recorded, and the session's next root turn is told of it. Needs
// bubblewrap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_projects_protected_paths_reach_its_sandboxes_and_a_turn_is_told_what_was_set_aside() {
    let lab = Lab::new();
    let project = lab.path("project");
    std::fs::create_dir_all(project.join(".oath/policies")).unwrap();
    std::fs::write(
        project.join(".oath/policies/protected.toml"),
        "schema_version = 1\nprotected_paths = [\"deploy\"]\n",
    )
    .unwrap();
    std::fs::create_dir_all(project.join("deploy")).unwrap();
    std::fs::write(project.join("deploy/keys.toml"), "key = 1\n").unwrap();
    let turns = [
        call(
            "exec",
            serde_json::json!({ "argv": ["/bin/sh", "-c",
                "echo 'key = 2' > /workspace/deploy/keys.toml && echo WROTE"] }),
        ),
        call(
            "process.start",
            serde_json::json!({ "argv": ["/bin/sh", "-c",
                "mkdir -p /workspace/later/.git && touch /workspace/ready && sleep 60"] }),
        ),
        text("started"),
        text("second"),
        text("third"),
    ];
    let mut config = lab.config(&project, &turns);
    config.policy_directories = oath_runtime::policy_files::PolicyDirectories {
        system: None,
        user: None,
        project: true,
    };
    let host = lab.host(config);
    let session = host
        .create_session_in(None, InitialTask::new("work"), None)
        .await
        .unwrap();
    let first = host
        .prompt(session, "write the keys, then start", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(project.join("deploy/keys.toml")).unwrap(),
        "key = 1\n",
        "the classified path was read-only"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !project.join("ready").exists() {
        assert!(tokio::time::Instant::now() < deadline, "never started");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let second = host
        .prompt(session, "go on", Cancellation::new())
        .await
        .unwrap();
    let third = host
        .prompt(session, "and on", Cancellation::new())
        .await
        .unwrap();
    assert!(!project.join("later/.git").exists(), "set aside");
    let attempts: Vec<_> = oath_store::SqliteEventStore::from_writer(&lab.writer)
        .read(&EventQuery::for_session(session))
        .unwrap()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::ProtectedPathAttempt(attempt) => Some(attempt),
            _ => None,
        })
        .collect();
    assert_eq!(attempts.len(), 1, "{attempts:?}");
    assert_eq!(attempts[0].paths[0].path, "later/.git");
    let notice = |turn| {
        lab.shown(turn)
            .iter()
            .any(|source| source.contains("/protected-paths/"))
    };
    assert!(!notice(first.turn_id), "nothing before it");
    assert!(
        notice(second.turn_id) ^ notice(third.turn_id),
        "told at exactly one next root turn"
    );
    host.shutdown().await;
}
