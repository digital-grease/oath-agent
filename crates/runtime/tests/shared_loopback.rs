//! What one agent's processes share: a server it started is reached by its next command and by
//! its Python, and what one leaves in `/tmp` the next finds; and no other agent's meet either.
//! And what one of them asks its person for of their own network.

use std::sync::Arc;

use oath_core::event::DomainEvent;
use oath_core::ids::SessionId;
use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

/// A page served at a port of localhost until it is stopped.
const SERVE: &str = r#"
import http.server
class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"the page")
    def log_message(self, *a): pass
open("/tmp/note", "w").write("left by the server")
http.server.HTTPServer(("127.0.0.1", 8123), Page).serve_forever()
"#;

/// What is at that port and what was left in `/tmp`, said as one line.
const REACH: &str = r#"
import os, time, urllib.request
def reach(tries):
    for _ in range(tries):
        try: return urllib.request.urlopen("http://localhost:8123/", timeout=5).read().decode()
        except OSError: time.sleep(0.1)
    return "nothing"
print("found", reach(TRIES), "and", sorted(os.listdir("/tmp")))
"#;

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    runtime: InProcessSessionRuntime,
}

impl Lab {
    fn new(turns: &[Value], python: bool) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace")).unwrap();
        std::fs::write(dir.path().join("workspace/notes.txt"), "a project\n").unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        let mut config = RuntimeConfig::new(
            dir.path().join("workspace"),
            ModelSource::Scripted {
                script: json!({ "turns": turns, "structured_output": true }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_state_dir(dir.path().join("state"))
        .with_egress_forwarder(crate::extension_network::test_forwarder())
        .with_egress_root(dir.path().join("run/egress"));
        if python {
            let data = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
            oath_runtime::python::install(&data)
                .expect("the managed Python runtime provisions (needs uv, and the network once)");
            config = config.with_python(data);
        }
        let runtime = InProcessSessionRuntime::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            artifacts,
            clock,
            config,
        )
        .unwrap();
        Self {
            dir,
            db,
            writer,
            runtime,
        }
    }

    /// The folders this host's agents share now.
    fn folders(&self) -> usize {
        std::fs::read_dir(self.dir.path().join("state/agents"))
            .unwrap()
            .count()
    }

    /// What each call that ended was told, in order.
    fn told(&self, session: SessionId) -> Vec<String> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
            .into_iter()
            .filter_map(|event| match event.payload {
                DomainEvent::OperationCompleted(done) => Some(format!("{:?}", done.observation)),
                DomainEvent::OperationFailed(failed) => Some(format!("failed: {}", failed.error)),
                _ => None,
            })
            .collect()
    }
}

fn call(name: &str, arguments: &Value) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                        "arguments": arguments.to_string() }] })
}

fn say(text: &str) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
}

fn python(script: &str) -> Value {
    json!({ "argv": ["/usr/bin/python3", "-c", script] })
}

fn reach(tries: usize) -> String {
    REACH.replace("TRIES", &tries.to_string())
}

// The root starts a server; its next command and its kernel each reach it at localhost and find
// what it left in `/tmp`. The folder is there while the session is, and goes with it.
#[tokio::test(flavor = "multi_thread")]
async fn an_agents_server_is_reached_by_its_next_command_and_by_its_python() {
    let lab = Lab::new(
        &[
            call("process.start", &python(SERVE)),
            call("exec", &python(&reach(100))),
            call("python.execute", &json!({ "code": reach(1) })),
            say("it is served"),
        ],
        true,
    );
    let session = lab.runtime.create_session("serve it").await.unwrap();
    let outcome = lab
        .runtime
        .prompt(session, "serve it", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    let told = lab.told(session);
    assert_eq!(told.len(), 3, "{told:?}");
    for told in &told[1..] {
        assert!(told.contains("found the page and ['note']"), "{told}");
    }
    assert_eq!(lab.folders(), 1);
    lab.runtime
        .close_session(
            oath_core::principal::LOCAL_USER,
            session,
            &Cancellation::new(),
        )
        .await
        .unwrap();
    assert_eq!(lab.folders(), 0, "it goes with its session");
}

// A worker's commands are its own: they reach nothing the agent that gave it the work serves,
// and find nothing it left; and what the worker's share goes when its work is done.
#[tokio::test(flavor = "multi_thread")]
async fn a_worker_reaches_no_server_of_the_agent_that_gave_it_its_work() {
    let lab = Lab::new(
        &[
            call("process.start", &python(SERVE)),
            call("exec", &python(&reach(100))),
            call(
                "agents.delegate",
                &json!({ "profile": "implementer", "objective": "look for the server",
                         "success_criteria": ["it is looked for"],
                         "budget": { "max_calls": 6 } }),
            ),
            call("agents.join", &json!({})),
            call("exec", &python(&reach(5))),
            say("nothing is there"),
            say("it found nothing"),
        ],
        false,
    );
    let session = lab.runtime.create_session("serve it").await.unwrap();
    lab.runtime
        .prompt(session, "serve it", Cancellation::new())
        .await
        .unwrap();
    let told = lab.told(session);
    assert!(
        told.iter()
            .any(|told| told.contains("found the page and ['note']")),
        "{told:?}"
    );
    assert!(
        told.iter()
            .any(|told| told.contains("found nothing and []")),
        "{told:?}"
    );
    assert_eq!(lab.folders(), 1, "the root's alone is left");
}

// A command that needs a machine of the person's own network asks for it by its address, said
// to be on that network; what is on no such network is told to the agent and asks nobody.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_asks_its_person_for_a_machine_of_their_own_network() {
    let asking = |destination: &str| {
        call(
            "exec",
            &json!({ "argv": ["/bin/true"],
                     "grants": [{ "capability": "network.lan", "destinations": [destination] }] }),
        )
    };
    let lab = Lab::new(
        &[
            asking("localhost:3000"),
            asking("nobody.invalid:80"),
            asking("192.168.77.1:5000"),
        ],
        false,
    );
    let session = lab.runtime.create_session("back it up").await.unwrap();
    let outcome = lab
        .runtime
        .prompt(session, "back it up", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Waiting, "{outcome:?}");
    let told = lab.told(session);
    assert_eq!(told.len(), 2, "{told:?}");
    assert!(told[0].contains("this computer itself"), "{}", told[0]);
    assert!(told[1].contains("no address was found"), "{}", told[1]);
    let asked = oath_store::repository::approval::list_pending(&lab.db.reader().unwrap()).unwrap();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].capability.to_string(), "network.lan");
    assert!(
        asked[0]
            .reason
            .contains("reach 192.168.77.1:5000 on your own network"),
        "{}",
        asked[0].reason
    );
}
