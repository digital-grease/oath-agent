//! What a command or a Python execution printed before it was stopped, as a
//! live adapter sends it to the model in the call: an outcome left unknown
//! keeps its reason and no observation, so only the model's next request shows
//! the observation whole. A loopback Chat Completions server answers the turns
//! and keeps each request ([`crate::live_chat`]); no network and no credential.

use std::path::PathBuf;
use std::sync::Arc;

use oath_core::time::{FixedClock, Timestamp};
use oath_extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventWriter};
use serde_json::{Value, json};

/// Where the managed runtime lives for every test in the workspace.
fn python_data() -> PathBuf {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&data)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    data
}

fn call(name: &str, arguments: Value) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

/// The text of every message a request's body carries, in order.
fn texts(body: &str) -> String {
    let body: Value = serde_json::from_str(body).unwrap();
    body["messages"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(|message| message["content"].as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Run one prompt against `turns` on a host whose model is a live adapter's
/// at a loopback server, Python run when `python`; every request's body.
async fn sent(turns: &[Value], python: bool) -> Vec<String> {
    let dir = crate::scratch::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("workspace/src")).unwrap();
    std::fs::write(dir.path().join("workspace/src/lib.rs"), "pub fn one() {}\n").unwrap();
    let config = dir.path().join("config");
    let chat = crate::live_chat::serve(turns).await;
    chat.declare(&config);
    let db = Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
    let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
    let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
    let artifacts: Arc<dyn ArtifactStore> = Arc::new(
        LocalCasArtifactStore::open(dir.path().join("artifacts"), Arc::clone(&db), clock.clone())
            .unwrap(),
    );
    let mut runtime_config =
        RuntimeConfig::new(dir.path().join("workspace"), ModelSource::Configured)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_extension_directories(ExtensionDirectories {
                system: None,
                user: Some(config),
                project: false,
            });
    if python {
        runtime_config = runtime_config.with_python(python_data());
    }
    let rt = InProcessSessionRuntime::new(db, writer, artifacts, clock, runtime_config).unwrap();
    let session = rt.create_session("run it").await.unwrap();
    rt.prompt(session, "run it", Cancellation::new())
        .await
        .unwrap();
    rt.shutdown().await;
    chat.bodies()
}

// An `exec` past its timeout fails `Timeout`, and the model is shown, in the
// call after, what it printed before it was stopped and that it was stopped
// there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_command_past_its_timeout_shows_the_model_where_it_stopped() {
    let bodies = sent(
        &[
            call(
                "exec",
                json!({
                    "argv": ["/bin/sh", "-c", "echo where it stopped; sleep 30"],
                    "timeout_ms": 1_000
                }),
            ),
            text("I see where it stopped"),
        ],
        false,
    )
    .await;
    assert_eq!(bodies.len(), 2, "{bodies:?}");
    let shown = texts(&bodies[1]);
    assert!(
        shown.contains("exec failed: timed out after 1000ms"),
        "{shown}"
    );
    assert!(
        shown.contains("/bin/sh was stopped at its timeout of 1000ms"),
        "{shown}"
    );
    assert!(shown.contains("where it stopped"), "{shown}");
}

// A Python execution past its timeout keeps what it printed, and the model is
// shown it in the call after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_python_execution_past_its_timeout_shows_the_model_what_it_printed() {
    let bodies = sent(
        &[
            call(
                "python.execute",
                json!({
                    "code": "print('before the loop')\nwhile True:\n    pass",
                    "timeout_ms": 300
                }),
            ),
            text("I see"),
        ],
        true,
    )
    .await;
    assert_eq!(bodies.len(), 2, "{bodies:?}");
    let shown = texts(&bodies[1]);
    assert!(shown.contains("(it ran past its timeout)"), "{shown}");
    assert!(shown.contains("before the loop"), "{shown}");
}

// A Python execution whose kernel does not answer its interrupt within the
// grace keeps what it had received before the kernel was ended, and the model
// is shown it, said to be partial.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unresponsive_kernels_execution_shows_the_model_what_it_had_printed_as_partial() {
    let bodies = sent(
        &[
            call(
                "python.execute",
                json!({
                    "code": "print('printed before')\nwhile True:\n    try:\n        \
                             while True: pass\n    except KeyboardInterrupt:\n        pass",
                    "timeout_ms": 300
                }),
            ),
            text("I see"),
        ],
        true,
    )
    .await;
    assert_eq!(bodies.len(), 2, "{bodies:?}");
    let shown = texts(&bodies[1]);
    assert!(shown.contains("the kernel was lost"), "{shown}");
    assert!(
        shown.contains("what it had printed and called before then, partial:"),
        "{shown}"
    );
    assert!(shown.contains("--- stdout ---\nprinted before"), "{shown}");
}
