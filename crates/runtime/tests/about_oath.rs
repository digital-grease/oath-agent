//! The `oath` tool, through real sessions of the scripted model: a session's own agent reads what
//! holds here and why something was refused, by a capability of its own, and a host that was given
//! no configuration to speak of has none to offer.

use std::sync::Arc;

use oath_core::event::{ContentRef, DomainEvent};
use oath_core::ids::SessionId;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::effective::{HostDirectories, Overrides, Shared, Sources, Watch};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
};
use oath_store::artifact::LocalCasArtifactStore;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

/// What each call of `oath` came to, in order, or why it failed, in a session whose agent holds
/// `capabilities` and makes `calls`, each a tool and its arguments, on a host that reads `files`.
async fn said(
    capabilities: Vec<&str>,
    calls: &[(&str, serde_json::Value)],
    config: Option<&str>,
) -> Vec<(bool, String)> {
    let dir = crate::scratch::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("workspace")).unwrap();
    let db = Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
    let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
    let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
    let artifacts =
        LocalCasArtifactStore::open(dir.path().join("artifacts"), Arc::clone(&db), clock.clone())
            .unwrap();
    let mut turns: Vec<serde_json::Value> = (calls.iter().enumerate())
        .map(|(nth, (name, arguments))| {
            serde_json::json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [
                { "kind": "TOOL_CALL", "call_id": nth.to_string(), "name": name,
                  "arguments": arguments.to_string() } ] })
        })
        .collect();
    turns.push(
        serde_json::json!({ "kind": "RESPOND", "finish_reason": "STOP", "items": [
        { "kind": "ASSISTANT_TEXT", "text": "done" } ] }),
    );
    let mut host = RuntimeConfig::new(
        dir.path().join("workspace"),
        ModelSource::Scripted {
            script: serde_json::json!({ "turns": turns }).to_string(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(capabilities)
    .unwrap();
    if let Some(text) = config {
        let file = dir.path().join("config.toml");
        std::fs::write(&file, text).unwrap();
        host.own_files = Some(Shared::new(Watch::start(
            Sources {
                config: oath_runtime::instructions::ConfigFiles {
                    system: None,
                    user: Some(file),
                },
                ..Sources::default()
            },
            Overrides::default(),
            HostDirectories::default(),
        )));
    }
    let runtime = InProcessSessionRuntime::new(
        Arc::clone(&db),
        Arc::clone(&writer),
        Arc::new(artifacts),
        clock,
        host,
    )
    .unwrap();
    let session = runtime.create_session("ask").await.unwrap();
    runtime
        .prompt(session, "go", Cancellation::new())
        .await
        .unwrap();
    observed(&writer, session)
}

fn observed(writer: &Arc<EventWriter>, session: SessionId) -> Vec<(bool, String)> {
    let events = oath_store::SqliteEventStore::from_writer(writer)
        .read(&EventQuery::for_session(session))
        .unwrap();
    let calls = events.iter().filter_map(|e| match &e.payload {
        DomainEvent::ToolCallRequested(r) if r.tool_name == "oath" => Some(r.operation_id),
        _ => None,
    });
    calls
        .map(|operation| {
            events
                .iter()
                .find_map(|e| match &e.payload {
                    DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                        let ContentRef::Inline { text, .. } = &c.observation else {
                            panic!("not inline");
                        };
                        Some((true, text.clone()))
                    }
                    payload => payload
                        .operation_ending()
                        .filter(|(id, _, _)| *id == operation)
                        .map(|(_, _, error)| (false, error.to_owned())),
                })
                .expect("it finished")
        })
        .collect()
}

fn ask(read: &str, about: &str) -> (&'static str, serde_json::Value) {
    ("oath", serde_json::json!({ "read": read, "about": about }))
}

const SPENT: &str = "schema_version = 1\n[turn]\nmax_cost = 2.5\n";

#[tokio::test]
async fn an_agent_reads_what_holds_and_why_something_was_refused() {
    let said = said(
        vec!["settings.read", "filesystem.read"],
        &[
            ask("refused", ""),
            (
                "exec",
                serde_json::json!({ "argv": ["/bin/true"], "timeout_ms": 1000 }),
            ),
            ask("refused", ""),
            ask("refused", "a password"),
            ask("settings", "turn.max_cost"),
            ask("guide", "sandbox#your-toolchain"),
            ("oath", serde_json::json!({ "read": "everything" })),
        ],
        Some(SPENT),
    )
    .await;
    assert!(
        said[0]
            .1
            .starts_with("Nothing was refused in this session."),
        "{said:?}"
    );
    assert!(
        said[1].0
            && said[1].1.contains("process.exec, for workspace")
            && said[1].1.contains("no grant in this session covers it")
            && said[1].1.contains("`grants.default`"),
        "{:?}",
        said[1]
    );
    assert!(
        said[2].1.contains("that speaks of `a password`"),
        "{:?}",
        said[2]
    );
    assert!(
        said[3]
            .1
            .starts_with("`turn.max_cost`: 2.5 (set by your person"),
        "{:?}",
        said[3]
    );
    assert!(said[4].1.contains("toolchains = ["), "{:?}", said[4]);
    assert!(!said[5].0, "{:?}", said[5]);
}

// It is read by a capability of its own, which reading everything else of a session is not.
#[tokio::test]
async fn how_oath_is_set_up_is_read_only_where_that_is_granted() {
    let said = said(
        vec!["history.read", "filesystem.read"],
        &[ask("settings", ""), ask("guide", "")],
        Some(SPENT),
    )
    .await;
    for (read, why) in said {
        assert!(!read && !why.contains("2.5"), "{why}");
    }
}

#[tokio::test]
async fn a_host_given_no_configuration_has_nothing_to_say_of_itself() {
    let said = said(vec!["settings.read"], &[ask("settings", "")], None).await;
    assert!(!said[0].0, "{said:?}");
}
