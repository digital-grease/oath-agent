//! A turn a daemon cannot serve, and a provider's words, through the
//! installed executable: a turn no deployment can serve ends `FAILED` at once
//! through a daemon, as it does in process, saying why; and a credential a
//! provider echoes in its error, one of a shape the secret gate knows and one
//! the resolver handed out of no known shape, reaches neither the ledger, the
//! turn's ending, nor what the command prints; nor does a provider's reasoning,
//! carried within its turn, reach the store or the daemon's log.

use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::scratch::{Scratch, Started};

/// A key shaped as Anthropic's, which the secret gate's patterns know: a
/// provider's words name it, though it was never sent.
const SHAPED: &str = "sk-ant-api03-fix1shapedQ7w9e2r4t6y8u0i1o3p5a7s9d2f4g6h8j0";

/// A key of no shape any pattern knows, which the host's resolver hands
/// out from the environment and the stub echoes back.
const PLAIN: &str = "plainfix1zebra7orchid";

/// The variable the plain key's binding names.
const VARIABLE: &str = "OATH_FIX1_STUB_KEY";

/// A data directory, a folder, and the person's directories, all the
/// test's own; every command through a daemon, or every one in process.
struct Lab {
    dir: Scratch,
    in_process: bool,
}

impl Lab {
    /// A lab whose commands go through a daemon, as a person's do.
    fn routed() -> Self {
        Self::new(false)
    }

    /// A lab whose commands run in process.
    fn here() -> Self {
        Self::new(true)
    }

    fn new(in_process: bool) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["data", "ws", "config/oath", "run", "state", "home"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        Self { dir, in_process }
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn socket(&self) -> PathBuf {
        oath_store::paths::socket_path(&self.path("run/oath"))
    }

    /// `oath`, with the lab's directories and nothing else of the test's
    /// environment but `PATH`, the session bus and the plain key's
    /// variable.
    fn command(&self) -> std::process::Command {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_oath"));
        command.env_clear();
        if let Some(bus) = std::env::var_os("DBUS_SESSION_BUS_ADDRESS") {
            command.env("DBUS_SESSION_BUS_ADDRESS", bus);
        }
        command
            .env(oath_runtime::disk::AMPLE_FOR_TESTS_VARIABLE, "1")
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.path("home"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env(VARIABLE, PLAIN)
            .current_dir(self.path("ws"))
            .arg("--data-dir")
            .arg(self.path("data"))
            .stdin(Stdio::null());
        if self.in_process {
            command.env(oath_runtime::IN_PROCESS_FOR_TESTS_VARIABLE, "1");
        }
        command
    }

    fn oath(&self, arguments: &[&str]) -> Output {
        self.command().args(arguments).output().expect("run oath")
    }

    fn succeed(&self, arguments: &[&str]) -> String {
        let output = self.oath(arguments);
        assert!(
            output.status.success(),
            "{arguments:?}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// `oath` with `arguments`, ended if it has not finished within
    /// `within`: what it printed, and whether it finished.
    fn oath_within(&self, arguments: &[&str], within: Duration) -> (Output, bool) {
        let mut started = Started::new(
            self.command()
                .args(arguments)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + within;
        let mut finished = false;
        while Instant::now() < deadline {
            if started.child().try_wait().unwrap().is_some() {
                finished = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        if !finished {
            // Ended by the guard's `SIGTERM`, then read.
            let child = started.child();
            if let Ok(pid) = i32::try_from(child.id())
                && let Some(pid) = rustix::process::Pid::from_raw(pid)
            {
                let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
            }
        }
        (started.wait_with_output(), finished)
    }

    /// The person's `models.toml`: one Anthropic deployment, `stub`, at
    /// `endpoint`, its key the binding `credentials.toml` reads from
    /// [`VARIABLE`]; its model declares tools where `tools` says.
    fn declare(&self, endpoint: &str, tools: bool) {
        let tools = if tools { "tools = true\n" } else { "" };
        std::fs::write(
            self.path("config/oath/models.toml"),
            format!(
                "schema_version = 1\n[models.opus]\nfamily = \"claude\"\nversion = \"5\"\n\
                 context_limit = 100000\noutput_limit = 4096\n{tools}\
                 [deployments.stub]\nmodel = \"opus\"\nprovider = \"anthropic\"\n\
                 provider_model = \"claude-opus-5-5\"\nendpoint = \"{endpoint}\"\n\
                 credential = \"stub\"\n"
            ),
        )
        .unwrap();
        std::fs::write(
            self.path("config/oath/credentials.toml"),
            format!(
                "schema_version = 1\n[credentials.stub]\ndeployment = \"stub\"\n\
                 environment = \"{VARIABLE}\"\n"
            ),
        )
        .unwrap();
    }

    /// The person's `models.toml` declaring one scripted deployment over a
    /// script of `turns`.
    fn declare_scripted(&self, turns: &[serde_json::Value]) {
        let script = self.path("m.json");
        std::fs::write(&script, serde_json::json!({ "turns": turns }).to_string()).unwrap();
        std::fs::write(
            self.path("config/oath/models.toml"),
            format!(
                "schema_version = 1\n[models.plain]\nfamily = \"scripted\"\nversion = \"1\"\n\
                 context_limit = 128000\noutput_limit = 8192\ntools = true\n\
                 [deployments.here]\nmodel = \"plain\"\nprovider = \"scripted\"\n\
                 script = \"{}\"\n",
                script.display()
            ),
        )
        .unwrap();
    }

    /// `oath daemon run` as the test's own process, serving the declared
    /// deployments.
    fn daemon(&self) -> Started {
        let child = self
            .command()
            .args(["daemon", "run", "--workspace"])
            .arg(self.path("ws"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let started = Started::new(child);
        until("the daemon serves", || {
            std::os::unix::net::UnixStream::connect(self.socket()).is_ok()
        });
        started
    }

    fn session(&self) -> String {
        let here = self.path("ws").display().to_string();
        self.succeed(&["session", "new", "--objective", "x", "--workspace", &here])
            .trim()
            .to_owned()
    }

    fn db(&self) -> oath_store::Database {
        oath_store::Database::open(oath_store::DatabaseConfig::new(
            oath_store::paths::database_path(&self.path("data")),
        ))
        .unwrap()
    }

    /// Every event the store holds.
    fn events(&self) -> Vec<oath_core::event::EventEnvelope> {
        use oath_store::EventStore as _;
        oath_store::SqliteEventStore::new(
            Arc::new(self.db()),
            Arc::new(oath_core::event::UpcasterRegistry::builtin()),
        )
        .read(&oath_store::EventQuery::default())
        .unwrap()
    }

    /// Every byte the data directory's files hold, the store, its log and
    /// its artifacts among them.
    fn stored_bytes(&self) -> Vec<u8> {
        fn walk(dir: &std::path::Path, into: &mut Vec<u8>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, into);
                } else if let Ok(bytes) = std::fs::read(&path) {
                    into.extend_from_slice(&bytes);
                }
            }
        }
        let mut bytes = Vec::new();
        walk(&self.path("data"), &mut bytes);
        bytes
    }

    /// The last turn's `turn.completed`.
    fn completed(&self) -> Option<oath_core::event::TurnCompleted> {
        self.events()
            .into_iter()
            .rev()
            .find_map(|e| match e.payload {
                oath_core::event::DomainEvent::TurnCompleted(done) => Some(done),
                _ => None,
            })
    }
}

fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "timed out until {what}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// A loopback Messages API refusing every call `401`, its words naming
/// [`SHAPED`] and the key it was sent; what it was sent, counted.
fn echoing_stub() -> (String, Arc<Mutex<usize>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/v1/messages", listener.local_addr().unwrap());
    let calls = Arc::new(Mutex::new(0));
    let counted = Arc::clone(&calls);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let counted = Arc::clone(&counted);
            std::thread::spawn(move || {
                let mut buffer = Vec::new();
                let mut chunk = [0_u8; 8192];
                let head = loop {
                    let Ok(n) = stream.read(&mut chunk) else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buffer.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buffer).into_owned();
                    if let Some(split) = text.find("\r\n\r\n") {
                        let length: usize = text[..split]
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if buffer.len() >= split + 4 + length {
                            break text[..split].to_owned();
                        }
                    }
                };
                *counted.lock().unwrap() += 1;
                let sent = head
                    .lines()
                    .find_map(|l| {
                        l.split_once(':')
                            .filter(|(k, _)| k.trim().eq_ignore_ascii_case("x-api-key"))
                            .map(|(_, v)| v.trim().to_owned())
                    })
                    .unwrap_or_default();
                let payload = serde_json::json!({
                    "type": "error",
                    "error": {
                        "type": "authentication_error",
                        "message": format!(
                            "the key {sent} is not valid here; the account's other key {SHAPED} is revoked"
                        )
                    }
                })
                .to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 401 X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                     connection: close\r\n\r\n{payload}",
                    payload.len()
                );
            });
        }
    });
    (endpoint, calls)
}

/// Assert that none of `keys`, nor a distinctive piece of one, is in
/// `bytes`, which are `what`.
fn holds_none(what: &str, bytes: &[u8], keys: &[&str]) {
    let text = String::from_utf8_lossy(bytes);
    for key in keys {
        // The key whole, and the part after a prefix a redaction of a
        // piece of it might leave.
        for piece in [*key, &key[key.len() - 12..]] {
            assert!(!text.contains(piece), "{piece} reached {what}:\n{text}");
        }
    }
}

/// Assert that the last turn failed, saying a key was redacted in its
/// ending, and that none of `keys` reached the ledger, the store, the
/// daemon's log or what `prompted` printed.
fn told_without_keys(lab: &Lab, prompted: &Output, keys: &[&str]) {
    let completed = lab.completed().expect("the turn ended");
    assert_eq!(completed.status, oath_core::session::TurnStatus::Failed);
    let ending = completed.ending.as_ref().expect("an ending");
    assert!(ending.detail.contains("[secret redacted"), "{ending:?}");
    let attempt = ending.attempts.last().expect("an attempt");
    assert!(
        attempt
            .message
            .as_deref()
            .unwrap_or_default()
            .contains("[secret redacted"),
        "{attempt:?}"
    );
    let ledger: String = lab
        .events()
        .iter()
        .map(|e| serde_json::to_string(&e.payload).unwrap())
        .collect();
    holds_none("the ledger", ledger.as_bytes(), keys);
    holds_none("the store", &lab.stored_bytes(), keys);
    holds_none(
        "the daemon's log",
        &std::fs::read(lab.path("state/oath/log/daemon.log")).unwrap_or_default(),
        keys,
    );
    holds_none("standard output", &prompted.stdout, keys);
    holds_none("standard error", &prompted.stderr, keys);
    if lab.in_process {
        // The command says why, as the ending does.
        let said = String::from_utf8_lossy(&prompted.stderr);
        assert!(said.contains("the provider failed on "), "{said}");
        assert!(said.contains("[secret redacted"), "{said}");
    }
}

// A provider's words echoing the key it was sent, one of no shape a pattern
// knows that the host's resolver handed out, and naming another of a shape the
// secret gate knows, are scrubbed where the host takes them from the provider:
// neither key reaches the turn's ending, its attempts, the ledger, the store or
// what the command prints, through a daemon or in process.
#[test]
fn a_key_a_provider_echoes_reaches_no_record_and_no_output() {
    for lab in [Lab::routed(), Lab::here()] {
        let (endpoint, calls) = echoing_stub();
        lab.declare(&endpoint, true);
        let _daemon = (!lab.in_process).then(|| lab.daemon());
        let session = lab.session();
        let (prompted, finished) = lab.oath_within(
            &["session", "prompt", &session, "hello"],
            Duration::from_secs(60),
        );
        assert!(finished, "{}", String::from_utf8_lossy(&prompted.stderr));
        assert!(*calls.lock().unwrap() >= 1, "the provider was called");
        told_without_keys(&lab, &prompted, &[SHAPED, PLAIN]);
    }
}

// The finding: a scripted provider's failure naming a key of a shape the secret
// gate knows reaches no record and no output, through a daemon or in process.
#[test]
fn a_key_a_scripted_failure_names_reaches_no_record_and_no_output() {
    let failing = serde_json::json!({
        "kind": "FAIL", "class": "AUTHENTICATION",
        "message": format!("this key is not valid here: {SHAPED}")
    });
    for lab in [Lab::routed(), Lab::here()] {
        lab.declare_scripted(std::slice::from_ref(&failing));
        let _daemon = (!lab.in_process).then(|| lab.daemon());
        let session = lab.session();
        let (prompted, finished) = lab.oath_within(
            &["session", "prompt", &session, "hello"],
            Duration::from_secs(60),
        );
        assert!(finished, "{}", String::from_utf8_lossy(&prompted.stderr));
        told_without_keys(&lab, &prompted, &[SHAPED]);
    }
}

// Finding (c): a turn through a daemon that no deployment can serve, here one
// whose model declares no tools, is not held: it ends `FAILED` at once,
// recording the words the same turn says in process, and no call is sent. (A
// prompt through a daemon returns once its turn has ended, printing where its
// message was recorded and nothing of the end, does until `session prompt`
// waits for and prints its turn's end.)
#[test]
fn a_turn_no_deployment_can_serve_ends_failed_at_once_through_a_daemon() {
    let routed = Lab::routed();
    let (endpoint, calls) = echoing_stub();
    routed.declare(&endpoint, false);
    let daemon = routed.daemon();
    let session = routed.session();
    let (prompted, finished) = routed.oath_within(
        &["session", "prompt", &session, "hello"],
        Duration::from_secs(30),
    );
    assert!(finished, "{}", String::from_utf8_lossy(&prompted.stderr));
    let completed = routed.completed().expect("the turn ended");
    assert_eq!(completed.status, oath_core::session::TurnStatus::Failed);
    let ending = completed.ending.expect("an ending");
    assert!(
        ending
            .detail
            .starts_with("no deployment satisfies the request"),
        "{ending:?}"
    );
    drop(daemon);

    let here = Lab::here();
    here.declare(&endpoint, false);
    let session = here.session();
    let prompted = here.oath(&["session", "prompt", &session, "hello"]);
    assert!(!prompted.status.success());
    let said = String::from_utf8_lossy(&prompted.stderr);
    assert!(said.contains(&ending.detail), "the same words: {said}");
    assert_eq!(*calls.lock().unwrap(), 0, "no call was sent");
}

/// A loopback Responses API whose first answer reasoned, its reasoning
/// encrypted as `encrypted`, and read `notes.txt`, and whose every later
/// answer says `answer`; what it was sent, kept.
fn reasoning_stub(
    encrypted: &'static str,
    answer: &'static str,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/v1/responses", listener.local_addr().unwrap());
    let sent = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&sent);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let kept = Arc::clone(&kept);
            std::thread::spawn(move || {
                let mut buffer = Vec::new();
                let mut chunk = [0_u8; 8192];
                loop {
                    let Ok(n) = stream.read(&mut chunk) else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buffer.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buffer).into_owned();
                    if let Some(split) = text.find("\r\n\r\n") {
                        let length: usize = text[..split]
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if buffer.len() >= split + 4 + length {
                            break;
                        }
                    }
                }
                let first = {
                    let mut kept = kept.lock().unwrap();
                    kept.push(String::from_utf8_lossy(&buffer).into_owned());
                    kept.len() == 1
                };
                let output = if first {
                    serde_json::json!([
                        { "type": "reasoning", "id": "rs_daemon", "summary": [],
                          "encrypted_content": encrypted },
                        { "type": "function_call", "id": "fc_daemon", "call_id": "call_daemon",
                          "name": "inspect_file", "arguments": "{\"path\":\"notes.txt\"}",
                          "status": "completed" }
                    ])
                } else {
                    serde_json::json!([{ "type": "message", "role": "assistant",
                        "content": [{ "type": "output_text", "text": answer }] }])
                };
                let payload = serde_json::json!({
                    "id": "resp_daemon", "object": "response", "status": "completed",
                    "output": output,
                    "usage": { "input_tokens": 10, "output_tokens": 20 }
                })
                .to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                     connection: close\r\n\r\n{payload}",
                    payload.len()
                );
            });
        }
    });
    (endpoint, sent)
}

// Through a daemon logging at its most verbose, a turn's reasoning is carried
// to the turn's next call and kept in no file: not the store, its artifacts,
// the daemon's log, nor what the command prints.
#[test]
fn a_turns_reasoning_reaches_neither_the_store_nor_the_daemons_log() {
    const ENCRYPTED: &str = "ENC-DAEMON-3e8a51c7";
    let lab = Lab::routed();
    let (endpoint, sent) = reasoning_stub(ENCRYPTED, "read it");
    std::fs::write(
        lab.path("config/oath/models.toml"),
        format!(
            "schema_version = 1\n[models.gpt]\nfamily = \"gpt\"\nversion = \"5\"\n\
             context_limit = 100000\noutput_limit = 4096\ntools = true\n\
             reasoning = [\"OFF\", \"LOW\", \"MEDIUM\", \"HIGH\"]\n\
             [deployments.stub]\nmodel = \"gpt\"\nprovider = \"openai\"\n\
             provider_model = \"gpt-test\"\nendpoint = \"{endpoint}\"\ncredential = \"stub\"\n"
        ),
    )
    .unwrap();
    std::fs::write(
        lab.path("config/oath/credentials.toml"),
        format!(
            "schema_version = 1\n[credentials.stub]\ndeployment = \"stub\"\n\
             environment = \"{VARIABLE}\"\n"
        ),
    )
    .unwrap();
    std::fs::write(
        lab.path("config/oath/config.toml"),
        "schema_version = 1\n[turn]\nreasoning = \"medium\"\n",
    )
    .unwrap();
    std::fs::write(lab.path("ws/notes.txt"), "one\n").unwrap();
    let daemon = Started::new(
        lab.command()
            .env("OATH_LOG", "trace")
            .args(["daemon", "run", "--workspace"])
            .arg(lab.path("ws"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    until("the daemon serves", || {
        std::os::unix::net::UnixStream::connect(lab.socket()).is_ok()
    });
    let session = lab.session();
    let (prompted, finished) = lab.oath_within(
        &["session", "prompt", &session, "read notes.txt"],
        Duration::from_secs(60),
    );
    assert!(finished, "{}", String::from_utf8_lossy(&prompted.stderr));
    let calls = sent.lock().unwrap().clone();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert!(
        calls[0].contains("reasoning.encrypted_content"),
        "the first call asks for its reasoning back"
    );
    assert!(
        calls[1].contains(ENCRYPTED),
        "the call after it carries it back"
    );
    drop(daemon);
    let log = std::fs::read(lab.path("state/oath/log/daemon.log")).unwrap_or_default();
    assert!(
        String::from_utf8_lossy(&log).contains("TRACE")
            || String::from_utf8_lossy(&log).contains("DEBUG"),
        "the daemon logged at its most verbose"
    );
    assert!(
        String::from_utf8_lossy(&lab.stored_bytes()).contains("read it"),
        "the store keeps the turn's answer"
    );
    holds_none("the store", &lab.stored_bytes(), &[ENCRYPTED]);
    holds_none("the daemon's log", &log, &[ENCRYPTED]);
    holds_none("standard output", &prompted.stdout, &[ENCRYPTED]);
    holds_none("standard error", &prompted.stderr, &[ENCRYPTED]);
}
