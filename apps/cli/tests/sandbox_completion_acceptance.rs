//! The sandbox completion acceptance, sandbox completion, the criteria a person
//! meets through the installed executable: a process's secret references and
//! its network, each through the real binary's egress gateway, its own
//! forwarder inside the sandbox and its own certificate authority, the person
//! answering each question at the terminal.
//!
//! The rest are shown where each is best shown end to end:
//!
//! - Through the session runtime, in
//!   `crates/runtime/tests/sandbox_completion_acceptance.rs`, which cites the
//!   focused tests each builds on;
//! - Host killed while its sandbox is built, host killed while its gateway
//!   serves or during the walk after a process, in the fault injection matrix
//!   (`fault_matrix.rs`);
//! - Home, in `home_folder.rs`;
//! - Stand-in swapped into a request at its destination alone, the response
//!   scrubbed and a revocation stopping the swap at once, against a TLS server
//!   a test authority signs, in `crates/execution/tests/egress_stand_ins.rs`,
//!   since a person's build verifies a server against the system's roots alone
//!   and a test cannot reach a real one;
//! - The guards removed in turn.
//!
//! These need bubblewrap, a delegated cgroup and `/usr/bin/python3`, and
//! fail rather than skip without them. Nothing reaches the internet: every
//! destination a process asks for is refused, or held, before anything is
//! resolved or dialled.

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use oath_core::egress::EgressDenialReason;
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::SessionId;
use oath_core::operation::{Operation, OperationStatus};
use oath_store::repository::{approval, operation as operation_repo};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore as _, SqliteEventStore};
use serde_json::{Value, json};

/// A stand-in's credential, which must reach no sandbox and no record.
const CREDENTIAL: &str = "cred-7f3a9c41-the-api-credential";

/// A value a person reveals to one process, which reaches that process's
/// environment and no record.
const REVEALED: &str = "sig-5e21b0d8-the-signing-key";

// ── A lab ───────────────────────────────────────────────────────────────────

/// A data directory, the person's configuration and state, a project, and
/// the processes run over them.
struct Lab {
    dir: crate::scratch::Scratch,
    scripts: std::cell::Cell<u32>,
}

impl Lab {
    fn new() -> Self {
        assert!(
            Path::new("/usr/bin/python3").exists(),
            "these tests run their probes with /usr/bin/python3"
        );
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["data", "repo/src", "config/oath", "run", "state"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        std::fs::write(dir.path().join("repo/src/lib.rs"), "pub fn add() {}\n").unwrap();
        Self {
            dir,
            scripts: std::cell::Cell::new(0),
        }
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn oath(&self, arguments: &[&str]) -> Output {
        crate::scratch::oath_command()
            .arg("--data-dir")
            .arg(self.path("data"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("API_CREDENTIAL", CREDENTIAL)
            .env("SIGNING_SECRET", REVEALED)
            .env_remove("OATH_FAILPOINT")
            .stdin(Stdio::null())
            .args(arguments)
            .output()
            .unwrap()
    }

    fn succeed(&self, arguments: &[&str]) -> String {
        let output = self.oath(arguments);
        assert!(
            output.status.success(),
            "{arguments:?} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    fn script(&self, turns: &[Value]) -> String {
        let n = self.scripts.get();
        self.scripts.set(n + 1);
        let path = self.path(&format!("script-{n}.json"));
        std::fs::write(&path, json!({ "turns": turns }).to_string()).unwrap();
        path.display().to_string()
    }

    fn session(&self) -> SessionId {
        let repo = self.path("repo").display().to_string();
        self.succeed(&[
            "session",
            "new",
            "--objective",
            "work",
            "--workspace",
            &repo,
        ])
        .trim()
        .parse()
        .unwrap()
    }

    /// Run `session`'s turn over `turns`, the person answering each
    /// question it raises once, at the terminal, until it ends. The first
    /// call is the one asked about: a resume continues it before the model
    /// is called again, so each resume's model answers from the second turn
    /// on.
    fn run_answering(&self, session: SessionId, turns: &[Value]) {
        let mut verb = "prompt";
        let mut turns = turns;
        for _ in 0..8 {
            let mut arguments = vec!["session".to_owned(), verb.to_owned(), session.to_string()];
            if verb == "prompt" {
                arguments.push("go on".to_owned());
            }
            arguments.extend([
                "--workspace".to_owned(),
                self.path("repo").display().to_string(),
                "--model-script".to_owned(),
                self.script(turns),
            ]);
            let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
            self.succeed(&arguments);
            let pending = approval::list_pending(&self.db().reader().unwrap()).unwrap();
            if pending.is_empty() {
                return;
            }
            for question in pending {
                self.succeed(&["approval", "resolve", &question.id.to_string(), "once"]);
            }
            if verb == "prompt" {
                turns = &turns[1..];
            }
            verb = "resume";
        }
        panic!("the turn never ended");
    }

    fn db(&self) -> Arc<Database> {
        Arc::new(Database::open(DatabaseConfig::new(self.path("data/state.db"))).unwrap())
    }

    fn events(&self) -> Vec<EventEnvelope> {
        SqliteEventStore::new(
            self.db(),
            Arc::new(oath_core::event::UpcasterRegistry::builtin()),
        )
        .read(&EventQuery::default())
        .unwrap()
    }

    /// The operations of the `exec` calls, in the order they were asked for.
    fn execs(&self) -> Vec<Operation> {
        let reader = self.db().reader().unwrap();
        self.events()
            .iter()
            .filter_map(|event| match &event.payload {
                DomainEvent::ToolCallRequested(requested) if requested.tool_name == "exec" => {
                    Some(requested.operation_id)
                }
                _ => None,
            })
            .map(|id| operation_repo::get(&reader, id).unwrap().unwrap())
            .collect()
    }

    /// What the completed operation `id` returned, as recorded inline.
    fn observed(&self, id: oath_core::ids::OperationId) -> String {
        self.events()
            .iter()
            .find_map(|event| match &event.payload {
                DomainEvent::OperationCompleted(done) if done.operation_id == id => {
                    match &done.observation {
                        ContentRef::Inline { text, .. } => Some(text.clone()),
                        ContentRef::Artifact { .. } => Some(String::new()),
                    }
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("{id} never completed"))
    }
}

fn call(name: &str, arguments: Value) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

fn answer(text: &str) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }]
    })
}

/// Every file under `dir`, recursively, with its bytes.
fn files_under(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        for entry in std::fs::read_dir(&next).into_iter().flatten().flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(t) if t.is_dir() => stack.push(path),
                Ok(t) if t.is_file() => {
                    if let Ok(bytes) = std::fs::read(&path) {
                        out.push((path, bytes));
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// `needle` and its standard base64 form.
fn forms(needle: &str) -> [Vec<u8>; 2] {
    use base64::Engine as _;
    [
        needle.as_bytes().to_vec(),
        base64::engine::general_purpose::STANDARD
            .encode(needle)
            .into_bytes(),
    ]
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// A server on loopback that counts the connections it is ever given.
struct Counter {
    port: u16,
    connections: Arc<AtomicUsize>,
}

impl Counter {
    fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&connections);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                counted.fetch_add(1, Ordering::SeqCst);
                if let Ok(mut stream) = stream {
                    let mut buffer = [0_u8; 1024];
                    let _ = stream.read(&mut buffer);
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
                }
            }
        });
        Self { port, connections }
    }
}

// A process granted a secret reference receives what, for that binding alone: a
// stand-in for a binding that declares destinations, the credential staying
// with the gateway, and a value for a binding declared for revealing, asked of
// the person for that process. The person is asked at the terminal and answers
// once. The process writes its whole environment into the project, which is the
// one place a revealed value may go, since the process holds it; the credential
// is in no record, event, artifact, log or captured output, no file of the
// host's data directory holds the credential, the stand-in or the revealed
// value, and a process of the same session not granted them sees neither
// variable. (`crates/runtime/tests/process_secrets.rs` shows a kernel never
// sees a revealed value under any name.)
#[test]
fn a_process_holds_only_what_its_references_give_and_the_credential_is_nowhere() {
    let lab = Lab::new();
    std::fs::write(
        lab.path("config/oath/credentials.toml"),
        "schema_version = 1\n\
         [credentials.api]\nprocess = true\ndestinations = [\"example.com:443\"]\n\
         inject = \"bearer\"\nenvironment = \"API_CREDENTIAL\"\n\
         [credentials.sign]\nprocess = true\nreveal = true\nenvironment = \"SIGNING_SECRET\"\n",
    )
    .unwrap();
    let session = lab.session();
    let granted = "env > granted.env; echo \"token=$API_TOKEN key=$SIGNING_KEY\"";
    let ungranted = "env > ungranted.env";
    lab.run_answering(
        session,
        &[
            call(
                "exec",
                json!({ "argv": ["/bin/sh", "-c", granted], "timeout_ms": 30_000,
                        "env_refs": { "API_TOKEN": "api", "SIGNING_KEY": "sign" } }),
            ),
            call(
                "exec",
                json!({ "argv": ["/bin/sh", "-c", ungranted], "timeout_ms": 30_000 }),
            ),
            answer("done"),
        ],
    );
    let execs = lab.execs();
    let granted_exec = execs.first().expect("the granted exec");
    assert_eq!(granted_exec.status, OperationStatus::Completed);

    // The granted process held the stand-in and the revealed value, and
    // not the credential.
    let environment = std::fs::read_to_string(lab.path("repo/granted.env")).unwrap();
    let stand_in = environment
        .lines()
        .find_map(|line| line.strip_prefix("API_TOKEN="))
        .expect("the stand-in's variable")
        .to_owned();
    assert!(
        stand_in.starts_with("oath_si_") && stand_in.len() == "oath_si_".len() + 64,
        "{stand_in}"
    );
    assert!(environment.contains(&format!("SIGNING_KEY={REVEALED}")));
    assert!(!environment.contains(CREDENTIAL), "the credential never");
    assert!(
        environment
            .lines()
            .any(|line| line.starts_with("HTTPS_PROXY=http://127.") && line.ends_with(":3128")),
        "a stand-in's destinations give it the gateway"
    );

    // Its captured output names neither.
    let said = lab.observed(granted_exec.id);
    assert!(said.contains("[secret redacted]"), "{said}");
    assert!(
        !said.contains(&stand_in) && !said.contains(REVEALED),
        "{said}"
    );

    // The process not granted them saw neither variable.
    let ungranted_environment = std::fs::read_to_string(lab.path("repo/ungranted.env")).unwrap();
    for absent in ["API_TOKEN", "SIGNING_KEY", "HTTPS_PROXY", "oath_si_"] {
        assert!(
            !ungranted_environment.contains(absent),
            "{absent}: {ungranted_environment}"
        );
    }
    assert!(!ungranted_environment.contains(REVEALED));

    // The reveal was asked for and recorded, naming the binding and the
    // variable, never a value.
    let events = lab.events();
    let reveals: Vec<_> = events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::SecretRevealRequested(r) => Some(r.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(reveals.len(), 1, "{reveals:?}");
    assert_eq!(reveals[0].variable, "SIGNING_KEY");
    assert_eq!(reveals[0].operation_id, granted_exec.id);

    // No record, event, artifact or file of the data directory holds the
    // credential, the stand-in or the revealed value, in any form.
    for event in &events {
        let json = serde_json::to_vec(event).unwrap();
        for needle in forms(CREDENTIAL)
            .into_iter()
            .chain(forms(REVEALED))
            .chain(forms(&stand_in))
        {
            assert!(!holds(&json, &needle), "{}", event.event_type.as_str());
        }
    }
    for (path, bytes) in files_under(&lab.path("data")) {
        for needle in forms(CREDENTIAL)
            .into_iter()
            .chain(forms(REVEALED))
            .chain(forms(&stand_in))
        {
            assert!(!holds(&bytes, &needle), "{} holds a secret", path.display());
        }
    }
    // Nor does the host's own runtime directory, its gateway's sockets and
    // bundle, or its state, the authority's key and certificate.
    for dir in ["run", "state"] {
        for (path, bytes) in files_under(&lab.path(dir)) {
            for needle in forms(CREDENTIAL).into_iter().chain(forms(REVEALED)) {
                assert!(!holds(&bytes, &needle), "{} holds a secret", path.display());
            }
        }
    }
}

// A process granted `network.connect` reaches the network through the gateway
// alone, and nothing but what it was granted: a loopback address, granted
// literally, is refused by the gateway's address check, a host it was not
// granted is refused without being resolved, and a direct connection reaches
// nothing, since nothing routes out of its sandbox. Each refusal is recorded
// once with its reason, and the server on the host's loopback is never reached.
// A process granted nothing has no proxy and no network, as before. (The same
// refusals for every class of address, a granted destination reached, rebinding
// and limits are in `crates/execution/tests/egress_gateway.rs`, against a
// resolver and a connector the build serving a person has no seam for.)
#[test]
fn a_process_reaches_only_what_it_was_granted_through_the_gateway() {
    let lab = Lab::new();
    let server = Counter::start();
    let session = lab.session();
    let probe = r#"
import os, socket, sys
port = int(sys.argv[1])
gateway = os.environ["HTTP_PROXY"].removeprefix("http://").removesuffix(":3128")
def ask(head):
    s = socket.create_connection((gateway, 3128), timeout=10)
    s.sendall(head.encode())
    line = s.recv(200).split(b"\r\n")[0].decode()
    s.close()
    return line
def direct():
    try:
        socket.create_connection(("127.0.0.1", port), timeout=5).close()
        return "reached"
    except OSError as error:
        return "refused " + type(error).__name__
lines = [
    "plain=" + ask(f"GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    "connect=" + ask(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    "other=" + ask("CONNECT other.invalid:443 HTTP/1.1\r\nHost: other.invalid:443\r\n\r\n"),
    "direct=" + direct(),
    "gateway=" + gateway,
]
open("granted.out", "w").write("\n".join(lines) + "\n")
"#;
    let unproxied = r#"
import os, socket
try:
    socket.create_connection(("127.0.0.1", 3128), timeout=5).close()
    proxy = "reached"
except OSError as error:
    proxy = "refused " + type(error).__name__
open("ungranted.out", "w").write("proxy=" + proxy + "\nvariable=" + os.environ.get("HTTP_PROXY", "none") + "\n")
"#;
    let port = server.port.to_string();
    lab.run_answering(
        session,
        &[
            call(
                "exec",
                json!({ "argv": ["/usr/bin/python3", "-c", probe, port], "timeout_ms": 60_000,
                        "grants": [{ "capability": "network.connect",
                                     "destinations": [format!("127.0.0.1/32:{port}")] }] }),
            ),
            call(
                "exec",
                json!({ "argv": ["/usr/bin/python3", "-c", unproxied], "timeout_ms": 30_000 }),
            ),
            answer("done"),
        ],
    );
    let granted = std::fs::read_to_string(lab.path("repo/granted.out")).unwrap();
    let line = |name: &str| {
        granted
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("{name}: {granted}"))
            .to_owned()
    };
    assert!(line("plain").contains(" 403 "), "{granted}");
    assert!(line("connect").contains(" 403 "), "{granted}");
    assert!(line("other").contains(" 403 "), "{granted}");
    assert!(line("direct").starts_with("refused"), "{granted}");
    assert!(
        line("gateway").starts_with("127.") && line("gateway") != "127.0.0.1",
        "at an address of its own on the loopback its agent's commands share: {granted}"
    );
    assert_eq!(
        server.connections.load(Ordering::SeqCst),
        0,
        "the host's loopback was never reached"
    );

    let ungranted = std::fs::read_to_string(lab.path("repo/ungranted.out")).unwrap();
    assert!(ungranted.contains("proxy=refused"), "{ungranted}");
    assert!(ungranted.contains("variable=none"), "{ungranted}");

    // Each refusal recorded once, with its reason, on the granted process's
    // operation; the name it was not granted never resolved.
    let execs = lab.execs();
    let denied: Vec<_> = lab
        .events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::EgressDenied(d) => Some(d),
            _ => None,
        })
        .collect();
    let reasons: BTreeSet<(String, u16, String)> = denied
        .iter()
        .map(|d| (d.host.clone(), d.port, format!("{:?}", d.reason)))
        .collect();
    assert_eq!(
        reasons,
        BTreeSet::from([
            (
                "127.0.0.1".to_owned(),
                server.port,
                format!("{:?}", EgressDenialReason::AddressRefused)
            ),
            (
                "other.invalid".to_owned(),
                443,
                format!("{:?}", EgressDenialReason::NotGranted)
            ),
        ]),
        "{denied:?}"
    );
    assert!(denied.iter().all(|d| d.operation_id == Some(execs[0].id)));
    let loopback: u32 = denied
        .iter()
        .filter(|d| d.reason == EgressDenialReason::AddressRefused)
        .map(|d| d.refusals)
        .sum();
    assert_eq!(loopback, 2, "the plain request and the CONNECT, counted");
    assert!(
        !lab.events()
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::EgressUsed(_))),
        "nothing was reached"
    );
}
