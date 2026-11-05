//! A call from Python that needs its person's approval, through the
//! installed executable: on a command-line host, the command waits with its
//! execution, saying so and how to answer from another terminal, and wakes from
//! the answer `oath approval resolve` gives there, which it finds in the store;
//! over a daemon, the daemon wakes the call from the answer its approval desk
//! is given. Either way the call runs once, in the same execution, and the turn
//! never waits.
//!
//! A call from Python that needs its person's sign-in to a remote MCP
//! server waits the same way on a command-line host: the command says which
//! integration, that nothing of the call was sent, and the address-free
//! commands that sign in and decline, and finds the sign-in or decline another
//! terminal gives in the store.

use std::io::BufRead as _;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;

use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::{ApprovalRequestId, SessionId};
use oath_core::operation::OperationStatus;
use oath_runtime::mcp_sign_in::testing::FakeMcpAuth;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore as _, SqliteEventStore};

use crate::scratch::Started;

/// A data directory, a project, the managed Python runtime, and the
/// person's own rule asking before any file is read.
pub(crate) struct Lab {
    dir: crate::scratch::Scratch,
}

impl Lab {
    pub(crate) fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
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
        let mut command = crate::scratch::oath_command();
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
    let mut prompting = Started::new(
        lab.command(&[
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
        .unwrap(),
    );
    // What it says, line by line, as the person at its terminal reads it.
    let said = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let reading = {
        let said = Arc::clone(&said);
        let stdout = prompting.child().stdout.take().unwrap();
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
    let ended = prompting.wait_with_output();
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

// A question a call from an execution's code waits on, told at the command
// line's terminal, says what its call sends as every other question does:
// behind the gutter, a newline and a bidirectional override written as escapes,
// and past the bound a line naming `oath approval show`, which prints it whole.
#[test]
fn a_question_code_waits_on_at_the_terminal_shows_what_its_call_sends() {
    let lab = Lab::new();
    let session = lab.session();
    let search = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "python.execute",
                    "arguments": serde_json::json!({
                        "code": "import oath\nq = 'first\\n\\u202esecond' + 'y' * 5000\n\
                                 try:\n    await oath.fs.search(q)\n\
                                 except oath.CapabilityDenied:\n    print('refused')"
                    }).to_string() }]
    });
    let done = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": "searched nothing" }]
    });
    let script = lab.path("sends.json");
    std::fs::write(
        &script,
        serde_json::json!({ "turns": [search, done] }).to_string(),
    )
    .unwrap();
    let mut prompting = Started::new(
        lab.command(&[
            "session",
            "prompt",
            &session.to_string(),
            "search the files",
            "--workspace",
            &lab.repo(),
            "--model-script",
            &script.display().to_string(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap(),
    );
    let said = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let reading = {
        let said = Arc::clone(&said);
        let stdout = prompting.child().stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout).lines() {
                said.lock().unwrap().push(line.unwrap());
            }
        })
    };
    let question = lab.question();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let resolve_line = format!("`oath approval resolve {question} <");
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
        let asked = lines
            .iter()
            .position(|line| line == &format!("waiting   approval {question}"))
            .unwrap_or_else(|| panic!("{lines:?}"));
        let shown = &lines[asked..];
        assert!(shown.iter().any(|line| line == "  sends:"), "{shown:?}");
        let call = shown
            .iter()
            .find(|line| line.starts_with("  \u{2502} ") && line.contains("first"))
            .unwrap_or_else(|| panic!("no gutter line holds the query: {shown:?}"));
        assert!(call.contains("first\\n\\u{202E}second"), "{call}");
        assert!(!call.contains('\u{202E}'), "{call}");
        assert!(
            shown.iter().any(|line| line.starts_with("  \u{2026} ")
                && line.contains(&format!("`oath approval show {question}` prints it whole"))),
            "past the bound, it says how to read it whole: {shown:?}"
        );
    }
    succeed(
        lab.oath(&["approval", "resolve", &question.to_string(), "deny"]),
        "resolve",
    );
    let ended = prompting.wait_with_output();
    reading.join().unwrap();
    assert!(
        ended.status.success(),
        "{}",
        String::from_utf8_lossy(&ended.stderr)
    );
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
    let prompting = Started::new(
        lab.command(&[
            "--daemon",
            "session",
            "prompt",
            &session.to_string(),
            "read the file",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap(),
    );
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
    let ended = prompting.wait_with_output();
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
    let prompting = Started::new(
        lab.command(&[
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
        .unwrap(),
    );
    let question = lab.question();
    let interrupted = Command::new("kill")
        .args(["-INT", &prompting.id().to_string()])
        .status()
        .unwrap();
    assert!(interrupted.success());
    let ended = prompting.wait_with_output();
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

/// A remote MCP server and its authorization server on loopback, the
/// fake the runtime's tests use, declared to a lab's host as the
/// integration `tracker`, signed in by an `OAUTH` binding, its `get_issue`
/// a read.
pub(crate) struct Tracker {
    pub(crate) fake: Arc<FakeMcpAuth>,
    _runtime: tokio::runtime::Runtime,
}

impl Tracker {
    fn declare(lab: &Lab) -> Self {
        Self::declare_with(lab, "")
    }

    /// As [`Self::declare`], `extra` added to the integration's file: a
    /// person's `data = "private"` (the follow-up acceptance).
    pub(crate) fn declare_with(lab: &Lab, extra: &str) -> Self {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let fake = Arc::new(FakeMcpAuth::default());
        runtime.block_on(fake.serve());
        std::fs::create_dir_all(lab.path("config/oath/integrations")).unwrap();
        std::fs::write(
            lab.path("config/oath/integrations/tracker.toml"),
            format!(
                "schema_version = 1\ntransport = \"http\"\nurl = \"{}\"\n\
                 credential = \"tracker-oauth\"\nread = [\"get_issue\"]\n{extra}",
                fake.resource()
            ),
        )
        .unwrap();
        std::fs::write(
            lab.path("config/oath/credentials.toml"),
            "schema_version = 1\n[credentials.tracker-oauth]\nintegration = \"tracker\"\n\
             type = \"OAUTH\"\n",
        )
        .unwrap();
        Self {
            fake,
            _runtime: runtime,
        }
    }

    /// The person signs in at another terminal, in a protected file, the
    /// test playing their browser.
    pub(crate) fn login(&self, lab: &Lab) {
        use std::io::{Read as _, Write as _};
        let mut login = Started::new(
            lab.command(&[
                "extension",
                "login",
                "tracker",
                "--no-browser",
                "--store",
                "file",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
        );
        let child = login.child();
        let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut shown = String::new();
        let url = loop {
            let mut line = String::new();
            assert!(
                stdout.read_line(&mut line).unwrap() > 0,
                "no address was shown: {shown}"
            );
            shown.push_str(&line);
            if line.starts_with("http") {
                break line.trim().to_owned();
            }
        };
        let target = self.fake.authorize(&url);
        let port = FakeMcpAuth::callback_port(&url);
        let mut browser = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(browser, "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        let mut page = String::new();
        browser.read_to_string(&mut page).unwrap();
        let ended = login.wait_with_output();
        assert!(ended.status.success(), "{shown}");
    }

    /// How many tool calls reached the server.
    pub(crate) fn calls(&self) -> usize {
        self.fake
            .seen()
            .iter()
            .filter(|s| s.target == "/mcp" && s.body.contains("\"tools/call\""))
            .count()
    }
}

/// A turn's command over `turns`, granted the direct tools and the
/// catalog.
fn turn(lab: &Lab, verb: &str, session: SessionId, turns: &[serde_json::Value]) -> Command {
    let script = lab.path(&format!("{verb}-{}.json", turns.len()));
    std::fs::write(&script, serde_json::json!({ "turns": turns }).to_string()).unwrap();
    let allow = oath_runtime::tool_capabilities()
        .into_iter()
        .chain(["integration.catalog.read"])
        .collect::<Vec<_>>()
        .join(",");
    let session = session.to_string();
    let repo = lab.repo();
    let script = script.display().to_string();
    let mut arguments = vec!["session", verb, &session];
    if verb == "prompt" {
        arguments.push("go on");
    }
    arguments.extend([
        "--workspace",
        &repo,
        "--model-script",
        &script,
        "--allow",
        &allow,
    ]);
    lab.command(&arguments)
}

fn tool_call(name: &str, arguments: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

fn answer(text: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }]
    })
}

/// A session whose first turn called the tracker's tool while its person
/// was signed in, they allowing it for the session, after which they
/// signed out: a later call from code is asked nothing but their sign-in.
pub(crate) fn signed_out_after_allowing(lab: &Lab, tracker: &Tracker) -> SessionId {
    tracker.login(lab);
    let session = lab.session();
    let first = turn(
        lab,
        "prompt",
        session,
        &[
            tool_call(
                "integrations.search_tools",
                &serde_json::json!({ "query": "issue" }),
            ),
            tool_call(
                "integrations.use",
                &serde_json::json!({ "tool": "mcp.tracker.get_issue" }),
            ),
            tool_call("mcp.tracker.get_issue", &serde_json::json!({ "id": 7 })),
        ],
    )
    .output()
    .unwrap();
    succeed(first, "the first prompt");
    let pending = oath_store::repository::approval::list_pending(
        &Database::open(DatabaseConfig::new(lab.path("data/state.db")))
            .unwrap()
            .reader()
            .unwrap(),
    )
    .unwrap();
    assert!(!pending.is_empty(), "the first call is asked about");
    for question in pending {
        succeed(
            lab.oath(&["approval", "resolve", &question.id.to_string(), "session"]),
            "resolve",
        );
    }
    succeed(
        turn(lab, "resume", session, &[answer("read it")])
            .output()
            .unwrap(),
        "resume",
    );
    assert_eq!(tracker.calls(), 1, "the first call was sent");
    succeed(lab.oath(&["extension", "logout", "tracker"]), "logout");
    session
}

/// Code that calls the tracker's tool, saying how it went.
const CALLS_THE_TRACKER: &str = "import oath\n\
    try:\n    \
        r = await oath.integrations.call('mcp.tracker.get_issue', id=7)\n    \
        print('got=' + r.text)\n\
    except oath.OathError as e:\n    \
        print('raised=' + type(e).__name__)\n";

/// Start the prompt whose code calls the tracker, and read what it says
/// until it says how to sign in: the command and the lines it said.
pub(crate) fn waiting_for_a_sign_in(
    lab: &Lab,
    session: SessionId,
) -> (
    Started,
    Arc<std::sync::Mutex<Vec<String>>>,
    std::thread::JoinHandle<()>,
) {
    let mut prompting = Started::new(
        turn(
            lab,
            "prompt",
            session,
            &[
                tool_call(
                    "python.execute",
                    &serde_json::json!({ "code": CALLS_THE_TRACKER }),
                ),
                answer("the code went on"),
            ],
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap(),
    );
    let said = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let reading = {
        let said = Arc::clone(&said);
        let stdout = prompting.child().stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout).lines() {
                said.lock().unwrap().push(line.unwrap());
            }
        })
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
    while !said
        .lock()
        .unwrap()
        .iter()
        .any(|line| line.contains("--decline"))
    {
        assert!(
            std::time::Instant::now() < deadline,
            "it never said how to sign in: {:?}",
            said.lock().unwrap()
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    (prompting, said, reading)
}

/// What the session's execution said, as its ending records it.
fn executed(lab: &Lab) -> String {
    lab.events()
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::OperationCompleted(done) => Some(format!("{:?}", done.observation)),
            _ => None,
        })
        .filter(|said| said.contains("host call(s)"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// How the code's call of the tracker ended: the last call of its tool.
pub(crate) fn code_call(lab: &Lab) -> OperationStatus {
    let events = lab.events();
    let id = events
        .iter()
        .rev()
        .find_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "mcp.tracker.get_issue" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .unwrap();
    oath_store::repository::operation::get(
        &Database::open(DatabaseConfig::new(lab.path("data/state.db")))
            .unwrap()
            .reader()
            .unwrap(),
        id,
    )
    .unwrap()
    .unwrap()
    .status
}

// ("Woken"): a command-line host's command waits with its execution while the
// code's call waits for its person's sign-in, saying which integration, that
// nothing was sent, and the address-free commands that sign in and decline; a
// sign-in at another terminal is found in the store, and the call is sent once
// in the same execution, its value returned to the code, the turn never
// waiting.
#[test]
fn a_command_line_host_says_its_code_waits_for_a_sign_in_and_takes_one_from_another_terminal() {
    let lab = Lab::new();
    let tracker = Tracker::declare(&lab);
    let session = signed_out_after_allowing(&lab, &tracker);
    let (prompting, said, reading) = waiting_for_a_sign_in(&lab, session);
    {
        let lines = said.lock().unwrap();
        for part in [
            "waiting   sign-in to integration tracker",
            "the code's call to mcp.tracker.get_issue waits for you to sign in, and nothing of it \
             was sent",
            "`oath extension login tracker`",
            "`oath extension login tracker --decline`",
        ] {
            assert!(
                lines.iter().any(|line| line.contains(part)),
                "{part}: {lines:?}"
            );
        }
        assert!(
            lines.iter().all(|line| !line.contains("http")),
            "no address is printed: {lines:?}"
        );
    }
    assert_eq!(tracker.calls(), 1, "nothing of the code's call was sent");
    tracker.login(&lab);
    let ended = prompting.wait_with_output();
    reading.join().unwrap();
    assert!(
        ended.status.success(),
        "{}",
        String::from_utf8_lossy(&ended.stderr)
    );
    assert_eq!(tracker.calls(), 2, "sent once");
    assert_eq!(code_call(&lab), OperationStatus::Completed);
    let executed = executed(&lab);
    assert!(executed.contains("got=issue 7 is open"), "{executed}");
    assert!(
        !lab.events().iter().any(|e| matches!(&e.payload,
            DomainEvent::TurnWaiting(w) if w.integration_id.is_some())),
        "no turn waited for the sign-in"
    );
}

// ("Declined"): the person declines at another terminal, through the store with
// no daemon serving; the waiting command's execution reads the decline, ends
// the call `FAILED`, never sent, and its code raises `SignInDeclined` and goes
// on.
#[test]
fn a_command_line_hosts_code_raises_sign_in_declined_when_another_terminal_declines() {
    let lab = Lab::new();
    let tracker = Tracker::declare(&lab);
    let session = signed_out_after_allowing(&lab, &tracker);
    let (prompting, _said, reading) = waiting_for_a_sign_in(&lab, session);
    let declined = succeed(
        lab.oath(&["extension", "login", "tracker", "--decline"]),
        "decline",
    );
    assert!(declined.contains("Declined: 1 call(s)"), "{declined}");
    assert!(!declined.contains("session resume"), "{declined}");
    let ended = prompting.wait_with_output();
    reading.join().unwrap();
    assert!(
        ended.status.success(),
        "{}",
        String::from_utf8_lossy(&ended.stderr)
    );
    assert_eq!(code_call(&lab), OperationStatus::Failed);
    assert_eq!(tracker.calls(), 1, "never sent");
    let executed = executed(&lab);
    assert!(executed.contains("raised=SignInDeclined"), "{executed}");
}
