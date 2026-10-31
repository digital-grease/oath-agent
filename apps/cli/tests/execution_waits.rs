//! A call from Python that needs its person's approval, through the
//! installed executable: on a command-line host, the command waits with its
//! execution, saying so and how to answer from another terminal, and wakes from
//! the answer `oath approval resolve` gives there, which it finds in the store;
//! over a daemon, the daemon wakes the call from the answer its approval desk
//! is given. Either way the call runs once, in the same execution, and the turn
//! never waits.

use std::io::BufRead as _;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;

use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::{ApprovalRequestId, SessionId};
use oath_core::operation::OperationStatus;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore as _, SqliteEventStore};

/// A data directory, a project, the managed Python runtime, and the
/// person's own rule asking before any file is read.
pub(crate) struct Lab {
    dir: tempfile::TempDir,
}

impl Lab {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for sub in ["data", "repo/src", "run", "state", "config/oath/policies"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        std::fs::write(dir.path().join("repo/src/lib.rs"), "pub fn answer() {}\n").unwrap();
        std::fs::write(
            dir.path().join("config/oath/policies/ask.toml"),
            "schema_version = 1\n[[rule]]\neffect = \"require_approval\"\n\
             capability = \"filesystem.read\"\n",
        )
        .unwrap();
        // Provisioned once for every test that needs it (it needs `uv`, and
        // the network once).
        static SHARED: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        let shared = SHARED.get_or_init(|| {
            let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
            oath_runtime::python::install(&data)
                .expect("the managed Python runtime provisions (needs uv, and the network once)");
            data.join("python")
        });
        std::os::unix::fs::symlink(shared, dir.path().join("data/python")).unwrap();
        Self { dir }
    }

    pub(crate) fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    pub(crate) fn repo(&self) -> String {
        self.path("repo").display().to_string()
    }

    pub(crate) fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oath"));
        command
            .arg("--data-dir")
            .arg(self.path("data"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            // Never the machine's state directory.
            .env("XDG_STATE_HOME", self.path("state"))
            .stdin(Stdio::null())
            .args(arguments);
        command
    }

    pub(crate) fn oath(&self, arguments: &[&str]) -> Output {
        self.command(arguments).output().expect("run oath")
    }

    pub(crate) fn script(&self, name: &str) -> String {
        let read = serde_json::json!({
            "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "python.execute",
                        "arguments": serde_json::json!({
                            "code": "import oath\nr = await oath.fs.read('src/lib.rs')\n\
                                     print('read', r['total_lines'])"
                        }).to_string() }]
        });
        let done = serde_json::json!({
            "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": "read it once allowed" }]
        });
        let path = self.path(name);
        std::fs::write(
            &path,
            serde_json::json!({ "turns": [read, done] }).to_string(),
        )
        .unwrap();
        path.display().to_string()
    }

    pub(crate) fn session(&self) -> SessionId {
        let repo = self.repo();
        succeed(
            self.oath(&[
                "session",
                "new",
                "--objective",
                "read a file",
                "--workspace",
                &repo,
            ]),
            "new",
        )
        .trim()
        .parse()
        .unwrap()
    }

    pub(crate) fn events(&self) -> Vec<EventEnvelope> {
        SqliteEventStore::new(
            Arc::new(Database::open(DatabaseConfig::new(self.path("data/state.db"))).unwrap()),
            Arc::new(oath_core::event::UpcasterRegistry::builtin()),
        )
        .read(&EventQuery::default())
        .unwrap()
    }

    /// The question pending, once one is.
    pub(crate) fn question(&self) -> ApprovalRequestId {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
        loop {
            let pending = oath_store::repository::approval::list_pending(
                &Database::open(DatabaseConfig::new(self.path("data/state.db")))
                    .unwrap()
                    .reader()
                    .unwrap(),
            )
            .unwrap();
            if let Some(question) = pending.first() {
                return question.id;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "no question was asked"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    /// How the one `inspect.file` call ended, and whether the session's
    /// turn ever waited.
    pub(crate) fn read_and_waited(&self) -> (OperationStatus, bool) {
        let events = self.events();
        let read = events
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == "inspect.file" => {
                    Some(r.operation_id)
                }
                _ => None,
            })
            .expect("the call was made");
        let status = oath_store::repository::operation::get(
            &Database::open(DatabaseConfig::new(self.path("data/state.db")))
                .unwrap()
                .reader()
                .unwrap(),
            read,
        )
        .unwrap()
        .unwrap()
        .status;
        let waited = events
            .iter()
            .any(|e| e.event_type.as_str() == "turn.waiting");
        (status, waited)
    }
}

/// A daemon, stopped as a service manager stops it when dropped.
pub(crate) struct Daemon(pub(crate) Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while self.0.try_wait().ok().flatten().is_none() {
            if std::time::Instant::now() > deadline {
                let _ = self.0.kill();
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let _ = self.0.wait();
    }
}

pub(crate) fn succeed(output: Output, what: &str) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{what} failed:\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

// ("Hosts"): a command-line host's command waits with its execution, prints the
// question and the `oath approval resolve` line that answers it, finds the
// answer another terminal gives in the store, and runs the call once; the turn
// completes without ever waiting.
#[test]
fn a_command_line_host_says_its_code_waits_and_takes_the_answer_from_another_terminal() {
    let lab = Lab::new();
    let session = lab.session();
    let script = lab.script("script.json");
    let mut prompting = lab
        .command(&[
            "session",
            "prompt",
            &session.to_string(),
            "read the file",
            "--workspace",
            &lab.repo(),
            "--model-script",
            &script,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // What it says, line by line, as the person at its terminal reads it.
    let said = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let reading = {
        let said = Arc::clone(&said);
        let stdout = prompting.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout).lines() {
                said.lock().unwrap().push(line.unwrap());
            }
        })
    };
    let question = lab.question();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let resolve_line =
        format!("`oath approval resolve {question} <once|task|session|policy|deny>`");
    while !said
        .lock()
        .unwrap()
        .iter()
        .any(|line| line.contains(&resolve_line))
    {
        assert!(
            std::time::Instant::now() < deadline,
            "it never said how to answer: {:?}",
            said.lock().unwrap()
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    {
        let lines = said.lock().unwrap();
        assert!(
            lines.contains(&format!("waiting   approval {question}")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|line| line.contains("`inspect.file` from Python needs filesystem.read")),
            "{lines:?}"
        );
    }
    succeed(
        lab.oath(&["approval", "resolve", &question.to_string(), "once"]),
        "resolve",
    );
    let ended = prompting.wait_with_output().unwrap();
    reading.join().unwrap();
    assert!(
        ended.status.success(),
        "{}",
        String::from_utf8_lossy(&ended.stderr)
    );
    assert!(
        said.lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("read it once allowed")),
        "{:?}",
        said.lock().unwrap()
    );
    assert_eq!(lab.read_and_waited(), (OperationStatus::Completed, false));
}

// ("Hosts"): a daemon wakes a call from Python from the answer its approval
// desk is given, here by `oath approval resolve` through the daemon, and the
// prompt that waited on the turn completes.
#[test]
fn a_daemon_wakes_a_call_from_python_from_the_answer_it_is_given() {
    let lab = Lab::new();
    let session = lab.session();
    let script = lab.script("daemon.json");
    let daemon = Daemon(
        lab.command(&["daemon", "run", "--workspace", &lab.repo()])
            .args(["--model-script", &script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let socket = oath_store::paths::socket_path(&lab.path("run/oath"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::os::unix::net::UnixStream::connect(&socket).is_err() {
        assert!(
            std::time::Instant::now() < deadline,
            "the daemon never served"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    // The prompt is answered once its turn ends, which waits on the person.
    let prompting = lab
        .command(&[
            "--daemon",
            "session",
            "prompt",
            &session.to_string(),
            "read the file",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let question = lab.question();
    succeed(
        lab.oath(&[
            "--daemon",
            "approval",
            "resolve",
            &question.to_string(),
            "once",
        ]),
        "resolve",
    );
    let ended = prompting.wait_with_output().unwrap();
    assert!(
        ended.status.success(),
        "{}",
        String::from_utf8_lossy(&ended.stderr)
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while !lab.events().iter().any(|e| {
        matches!(&e.payload, DomainEvent::TurnCompleted(done)
            if done.status == oath_core::session::TurnStatus::Completed)
            && e.session_id == Some(session)
    }) {
        assert!(
            std::time::Instant::now() < deadline,
            "the turn never completed"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        lab.events().iter().any(|e| matches!(&e.payload,
            DomainEvent::AssistantMessageCompleted(m) if format!("{m:?}").contains("read it once allowed"))),
        "the turn went on once the call ran"
    );
    drop(daemon);
    assert_eq!(lab.read_and_waited(), (OperationStatus::Completed, false));
}

// ("Ctrl-C cancels its turn and withdraws the question"): a person who will not
// answer interrupts the waiting command, which cancels its turn, withdrawing
// the question and never running the call.
#[test]
fn an_interrupt_of_the_waiting_command_cancels_its_turn_and_withdraws_the_question() {
    let lab = Lab::new();
    let session = lab.session();
    let script = lab.script("script.json");
    let prompting = lab
        .command(&[
            "session",
            "prompt",
            &session.to_string(),
            "read the file",
            "--workspace",
            &lab.repo(),
            "--model-script",
            &script,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let question = lab.question();
    let interrupted = Command::new("kill")
        .args(["-INT", &prompting.id().to_string()])
        .status()
        .unwrap();
    assert!(interrupted.success());
    let ended = prompting.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&ended.stderr);
    assert!(said.contains("cancelling the turn"), "{said}");
    let reader = Database::open(DatabaseConfig::new(lab.path("data/state.db")))
        .unwrap()
        .reader()
        .unwrap();
    assert_eq!(
        oath_store::repository::approval::get(&reader, question)
            .unwrap()
            .unwrap()
            .status,
        oath_core::capability::ApprovalStatus::Cancelled,
        "withdrawn"
    );
    assert_eq!(lab.read_and_waited(), (OperationStatus::Cancelled, false));
}
