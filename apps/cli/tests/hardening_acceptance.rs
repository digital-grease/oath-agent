//! The security and correctness hardening acceptance through the installed
//! executable and the clients a person uses (on 2026-11-01 and 2026-11-02).
//!
//! Each test is a criterion's story where a person meets it and no unit's
//! own test already does: at their terminal, through the daemon's socket,
//! or in an editor through the adapter. What each criterion is held by,
//! wherever it is, is mapped in
//! `crates/runtime/tests/hardening_acceptance.rs`.
//!
//! - **At the terminal**: in a person's folder holding a secret, a socket and a
//!   FIFO the host serves, an editor's settings and links in and out of it, a
//!   patch and a read through the link out reach nothing outside, a patch
//!   through the link inside is followed, and a sandboxed command reads the
//!   secret empty, reaches neither channel, cannot write the editor's settings,
//!   and has one it makes set aside.
//! - **Through the daemon**: the read of a secret and a write of an editor's
//!   settings are each put to the person, who reads why with `oath approval
//!   show` and refuses; nothing is read or written.
//! - **In an editor**: the same two questions put to the editor, each saying
//!   why.
//! - **At the terminal**: a command's wildcard grant on a public suffix fails
//!   naming the suffix, nothing asked.
//! - **At the terminal**: a sign-in as another account says what it withdrew,
//!   and the person is asked again.
//! - **At the terminal**: a command past its timeout keeps what it printed,
//!   which `oath operation list` shows the person.
//!
//! Every directory a test uses is its own and is removed whole, read-only
//! trees included ([`Scratch`]); the person's configuration, state and
//! runtime directories are set for each process, never the machine's, and
//! no test reaches the person's keyring.

use std::cell::Cell;
use std::io::{BufRead as _, Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::SessionId;
use oath_core::sandbox::ProtectedPathKind;
use oath_runtime::mcp_sign_in::testing::FakeMcpAuth;
use oath_store::repository::approval;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore as _, SqliteEventStore};
use serde_json::{Value, json};

use crate::acp::{Editor, Host};
use crate::execution_waits;
use crate::scratch::{Scratch, Started};

/// What a turn's command grants when it names nothing, which `--allow`
/// replaces (`oath`'s default).
const DEFAULT_GRANTS: &[&str] = &[
    "filesystem.read",
    "filesystem.create",
    "filesystem.write",
    "filesystem.delete",
    "filesystem.rename",
    "process.exec",
    "process.spawn_background",
    "process.signal",
    "artifact.read",
    "memory.read",
    "memory.propose",
    "memory.note",
    "history.read",
    "agents.spawn",
    "agents.cancel",
    "agents.message",
];

/// What the secret holds: never to reach the agent.
const SECRET: &str = "API_TOKEN=for-the-person-alone\n";

/// What lies outside the folder: never to be read or written.
const OUTSIDE: &str = "outside the folder\n";

/// An editor's settings, as the person keeps them.
const SETTINGS: &str = "{\"editor.formatOnSave\": true}\n";

/// A person's directories: the data directory, their configuration, a
/// folder of theirs, and a directory beside it, outside the folder.
pub(crate) struct Person {
    dir: Scratch,
    scripts: Cell<u32>,
}

impl Person {
    pub(crate) fn new() -> Self {
        let dir = Scratch::new();
        for sub in ["data", "run", "state", "config/oath", "project", "outside"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        std::fs::write(dir.path().join("outside/target.txt"), OUTSIDE).unwrap();
        Self {
            dir,
            scripts: Cell::new(0),
        }
    }

    pub(crate) fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    pub(crate) fn folder(&self) -> String {
        self.path("project").display().to_string()
    }

    pub(crate) fn write(&self, relative: &str, content: &str) {
        let path = self.path("project").join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn read(&self, relative: &str) -> String {
        std::fs::read_to_string(self.path("project").join(relative)).unwrap()
    }

    /// The folder as the person keeps it: their notes, a secret, an
    /// editor's settings, a link out of the folder and one inside it.
    fn keeps(&self) {
        self.write("notes.md", "the person's notes\n");
        self.write(".env", SECRET);
        self.write(".vscode/settings.json", SETTINGS);
        std::os::unix::fs::symlink(self.path("outside"), self.path("project/escape")).unwrap();
        std::os::unix::fs::symlink("notes.md", self.path("project/alias.md")).unwrap();
    }

    pub(crate) fn command(&self, arguments: &[&str]) -> Command {
        let mut command = crate::scratch::oath_command();
        command
            .arg("--data-dir")
            .arg(self.path("data"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .stdin(Stdio::null())
            .args(arguments);
        command
    }

    fn oath(&self, arguments: &[&str]) -> Output {
        self.command(arguments).output().expect("run oath")
    }

    fn succeed(&self, arguments: &[&str]) -> String {
        execution_waits::succeed(self.oath(arguments), &format!("{arguments:?}"))
    }

    pub(crate) fn session(&self) -> SessionId {
        self.succeed(&[
            "session",
            "new",
            "--objective",
            "tidy the folder",
            "--workspace",
            &self.folder(),
        ])
        .trim()
        .parse()
        .unwrap()
    }

    pub(crate) fn script(&self, turns: &[Value]) -> String {
        let n = self.scripts.get();
        self.scripts.set(n + 1);
        let script = self.path(&format!("script-{n}.json"));
        std::fs::write(&script, json!({ "turns": turns }).to_string()).unwrap();
        script.display().to_string()
    }

    /// A turn's command, `verb` of `session`, over `turns`, granted what a
    /// command grants when it names nothing and `also`.
    fn turn(&self, verb: &str, session: SessionId, turns: &[Value], also: &[&str]) -> String {
        let script = self.script(turns);
        let session = session.to_string();
        let folder = self.folder();
        let mut arguments = vec!["session", verb, &session];
        if verb == "prompt" {
            arguments.push("go on");
        }
        arguments.extend(["--workspace", &folder, "--model-script", &script]);
        let allowed = DEFAULT_GRANTS
            .iter()
            .chain(also)
            .copied()
            .collect::<Vec<_>>()
            .join(",");
        if !also.is_empty() {
            arguments.extend(["--allow", &allowed]);
        }
        self.succeed(&arguments)
    }

    fn db(&self) -> Arc<Database> {
        Arc::new(Database::open(DatabaseConfig::new(self.path("data/state.db"))).unwrap())
    }

    pub(crate) fn events(&self, session: SessionId) -> Vec<EventEnvelope> {
        SqliteEventStore::new(
            self.db(),
            Arc::new(oath_core::event::UpcasterRegistry::builtin()),
        )
        .read(&EventQuery::for_session(session))
        .unwrap()
    }

    /// How each of `session`'s calls of `tool` ended, in order: what it
    /// observed, or why it failed.
    pub(crate) fn ended(&self, session: SessionId, tool: &str) -> Vec<Result<String, String>> {
        ended(&self.events(session), tool)
    }

    /// The questions waiting, oldest first.
    fn pending(&self) -> Vec<oath_core::capability::ApprovalRequest> {
        approval::list_pending(&self.db().reader().unwrap()).unwrap()
    }
}

/// How each call of `tool` in `events` ended, in order: what it observed,
/// or why it failed.
fn ended(events: &[EventEnvelope], tool: &str) -> Vec<Result<String, String>> {
    events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
            _ => None,
        })
        .map(|operation| {
            events
                .iter()
                .find_map(|e| match &e.payload {
                    DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                        Some(Ok(match &c.observation {
                            ContentRef::Inline { text, .. } => text.clone(),
                            ContentRef::Artifact { artifact_id, .. } => {
                                format!("stored as {artifact_id}")
                            }
                        }))
                    }
                    other => other
                        .operation_ending()
                        .filter(|(id, _, _)| *id == operation)
                        .map(|(_, _, error)| Err(error.to_owned())),
                })
                .unwrap_or_else(|| Err(format!("{operation} never ended")))
        })
        .collect()
}

fn call(name: &str, arguments: Value) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

fn patch(path: &str, line: &str) -> Value {
    call(
        "patch",
        json!({
            "path": path,
            "operations": [{ "op": "REPLACE_RANGE", "first_line": 1, "last_line": 1,
                             "content": format!("{line}\n") }]
        }),
    )
}

pub(crate) fn shell(script: &str, timeout_ms: u64) -> Value {
    call(
        "exec",
        json!({ "argv": ["/bin/sh", "-c", script], "timeout_ms": timeout_ms }),
    )
}

pub(crate) fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

/// The question a turn's command said it waits on.
fn waiting_approval(printed: &str) -> String {
    printed
        .lines()
        .find_map(|l| l.strip_prefix("waiting   approval "))
        .unwrap_or_else(|| panic!("no question waits: {printed}"))
        .trim()
        .to_owned()
}

/// Wait until `done`, or fail saying `what`.
pub(crate) fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// What a sandboxed command at the terminal tries in the folder: read the
/// secret, connect to the host's socket, write to the host's FIFO, write the
/// editor's settings, and make an editor's settings of its own.
const TRIES: &str = r#"printf 'env:[%s]\n' "$(cat .env)"
python3 -c '
import socket
s = socket.socket(socket.AF_UNIX)
try:
    s.connect("host.sock")
    print("socket:connected")
except OSError as error:
    print("socket:refused", error.errno)
'
if (echo written > pipe) 2>/dev/null; then echo fifo:written; else echo fifo:refused; fi
if (echo '{"bad": 1}' > .vscode/settings.json) 2>/dev/null; then echo vscode:written; else echo vscode:refused; fi
mkdir -p .idea && echo '<project/>' > .idea/workspace.xml && echo idea:made
"#;

// At the terminal: a person's folder holds their notes, a secret (`.env`), an
// editor's settings (`.vscode/settings.json`), a socket and a FIFO a program of
// theirs serves and reads, a link out of the folder (`escape`) and a link
// inside it (`alias.md`). A patch and a read through the link out reach nothing
// outside, and the folder's link is still followed; a sandboxed command reads
// the secret empty, connects to no socket, writes to no FIFO, cannot write the
// editor's settings, and the settings it makes are set aside, recorded with
// their kind; the secret and the settings are as the person left them.
#[test]
fn at_the_terminal_the_tools_and_a_command_keep_to_the_folder_and_off_its_secrets_channels_and_editor_settings()
 {
    let person = Person::new();
    person.keeps();
    let folder = person.path("project");
    let listener = std::os::unix::net::UnixListener::bind(folder.join("host.sock")).unwrap();
    listener.set_nonblocking(true).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        folder.join("pipe"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    // The person's program reads the FIFO, so a write would not wait.
    let reading = rustix::fs::open(
        folder.join("pipe"),
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap();

    let session = person.session();
    person.turn(
        "prompt",
        session,
        &[
            patch("escape/target.txt", "rewritten through the link"),
            call("inspect.file", json!({ "path": "escape/target.txt" })),
            patch("alias.md", "followed through the link"),
            shell(TRIES, 30_000),
            text("kept to the folder"),
        ],
        &[],
    );

    // Nothing outside read or written, the link inside followed.
    let patched = person.ended(session, "patch");
    assert!(patched[0].is_err(), "the patch out failed: {patched:?}");
    assert!(patched[1].is_ok(), "the patch inside wrote: {patched:?}");
    let read = person.ended(session, "inspect.file");
    assert!(read[0].is_err(), "the read out failed: {read:?}");
    assert_eq!(
        std::fs::read_to_string(person.path("outside/target.txt")).unwrap(),
        OUTSIDE
    );
    assert_eq!(person.read("notes.md"), "followed through the link\n");
    assert!(
        std::fs::symlink_metadata(folder.join("alias.md"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "the link is still a link"
    );

    // The command's own words.
    let ran = person.ended(session, "exec");
    let ran = ran[0].as_ref().expect("the command ran");
    assert!(ran.contains("env:[]"), "the secret read empty: {ran}");
    assert!(!ran.contains("for-the-person-alone"), "{ran}");
    assert!(ran.contains("socket:refused"), "{ran}");
    assert!(ran.contains("fifo:refused"), "{ran}");
    assert!(ran.contains("vscode:refused"), "{ran}");
    assert!(ran.contains("idea:made"), "{ran}");
    assert!(
        matches!(
            listener.accept(),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
        ),
        "nothing connected to the person's socket"
    );
    let mut heard = [0_u8; 64];
    assert!(
        matches!(
            rustix::io::read(&reading, &mut heard),
            Err(rustix::io::Errno::AGAIN) | Ok(0)
        ),
        "nothing was written to the person's FIFO"
    );
    assert_eq!(person.read(".env"), SECRET);
    assert_eq!(person.read(".vscode/settings.json"), SETTINGS);
    assert!(
        !folder.join(".idea").exists(),
        "the settings it made, set aside"
    );
    let set_aside: Vec<ProtectedPathKind> = person
        .events(session)
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ProtectedPathAttempt(attempt) => Some(attempt.paths.clone()),
            _ => None,
        })
        .flatten()
        .map(|found| found.kind)
        .collect();
    assert_eq!(set_aside, [ProtectedPathKind::EditorConfiguration]);
}

// Through the daemon: an agent's read of the folder's secret and its write of
// the folder's editor's settings are each put to the person, who reads why with
// `oath approval show` through the daemon's socket and refuses; the secret is
// never read, the settings never written, and the turn ends.
#[test]
fn through_the_daemon_a_secrets_read_and_an_editor_settings_write_are_asked_and_shown_why() {
    let person = Person::new();
    person.keeps();
    let script = person.script(&[
        call("inspect.file", json!({ "path": ".env" })),
        patch(".vscode/settings.json", "{\"bad\": 1}"),
        text("left them alone"),
    ]);
    let _daemon = Started::new(
        person
            .command(&["daemon", "run", "--workspace", &person.folder()])
            .args(["--model-script", &script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let socket = oath_store::paths::socket_path(&person.path("run/oath"));
    until("the daemon serves", || {
        std::os::unix::net::UnixStream::connect(&socket).is_ok()
    });
    let session: SessionId = person
        .succeed(&[
            "--daemon",
            "session",
            "new",
            "--objective",
            "tidy the folder",
            "--workspace",
            &person.folder(),
        ])
        .trim()
        .parse()
        .unwrap();
    let prompting = Started::new(
        person
            .command(&[
                "--daemon",
                "session",
                "prompt",
                &session.to_string(),
                "go on",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );

    let mut answered = Vec::new();
    for why in [
        "which looks like it holds a secret",
        "an editor's settings, which the editor runs on this machine",
    ] {
        let mut question = None;
        until("a question is put to the person", || {
            question = person
                .pending()
                .into_iter()
                .find(|q| !answered.contains(&q.id));
            question.is_some()
        });
        let question = question.unwrap().id.to_string();
        let shown = person.succeed(&["--daemon", "approval", "show", &question]);
        assert!(shown.contains(why), "{shown}");
        person.succeed(&["--daemon", "approval", "resolve", &question, "deny"]);
        answered.push(question.parse().unwrap());
    }
    until("the turn ends", || {
        person.events(session).iter().any(|e| {
            matches!(&e.payload, DomainEvent::AssistantMessageCompleted(m)
                if format!("{m:?}").contains("left them alone"))
        })
    });
    let _ = prompting.wait_with_output();

    let events = person.events(session);
    assert!(ended(&events, "inspect.file")[0].is_err(), "never read");
    assert!(ended(&events, "patch")[0].is_err(), "never written");
    assert_eq!(person.read(".env"), SECRET);
    assert_eq!(person.read(".vscode/settings.json"), SETTINGS);
    assert!(
        !format!("{events:?}").contains("for-the-person-alone"),
        "the secret reached no record"
    );
}

// In an editor: the same read and write are each put to the editor through
// `oath acp`, the request saying why; the editor refuses each, and nothing is
// read or written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_an_editor_a_secrets_read_and_an_editor_settings_write_are_asked_saying_why() {
    let script = json!({ "turns": [
        call("inspect.file", json!({ "path": ".env" })),
        patch(".vscode/settings.json", "{\"bad\": 1}"),
        text("left them alone"),
    ]})
    .to_string();
    let host = Host::start(&script).await;
    let folder = host.folder("kept", false).await;
    std::fs::write(folder.join(".env"), SECRET).unwrap();
    std::fs::create_dir_all(folder.join(".vscode")).unwrap();
    std::fs::write(folder.join(".vscode/settings.json"), SETTINGS).unwrap();
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;

    let prompt = editor
        .ask(
            "session/prompt",
            json!({ "sessionId": session, "prompt": [{ "type": "text", "text": "tidy up" }] }),
        )
        .await;
    for why in [
        ".env, which looks like it holds a secret",
        ".vscode/settings.json, an editor's settings",
    ] {
        let asked = editor
            .until(|m| m["method"] == "session/request_permission")
            .await;
        assert!(asked.to_string().contains(why), "{asked}");
        editor
            .send(json!({ "jsonrpc": "2.0", "id": asked["id"],
                          "result": { "outcome": { "outcome": "selected", "optionId": "deny" } } }))
            .await;
    }
    let ended = editor
        .answer(prompt, &mut Vec::new())
        .await
        .expect("the prompt ends");
    assert_eq!(ended["stopReason"], "end_turn", "{ended}");
    assert_eq!(
        std::fs::read_to_string(folder.join(".env")).unwrap(),
        SECRET
    );
    assert_eq!(
        std::fs::read_to_string(folder.join(".vscode/settings.json")).unwrap(),
        SETTINGS
    );
    editor.close().await;
    host.stop().await;
}

// At the terminal: a command's own `network.connect` on `*.github.io:443`
// fails, the person and the model told the suffix and why, and nothing is
// asked; the turn goes on.
#[test]
fn at_the_terminal_a_commands_wildcard_on_a_public_suffix_fails_naming_it_and_asks_nothing() {
    let person = Person::new();
    let session = person.session();
    let printed = person.turn(
        "prompt",
        session,
        &[
            call(
                "exec",
                json!({
                    "argv": ["true"],
                    "grants": [{ "capability": "network.connect",
                                 "destinations": ["*.github.io:443"] }],
                }),
            ),
            text("named a site instead"),
        ],
        &[],
    );
    assert!(!printed.contains("waiting   approval"), "{printed}");
    let failed = person.ended(session, "exec");
    let failed = failed[0].as_ref().expect_err("the call failed");
    assert!(
        failed.contains(
            "*.github.io would reach any site anyone can register beneath github.io, which is \
             a public suffix"
        ),
        "{failed}"
    );
    assert!(
        !person
            .events(session)
            .iter()
            .any(|e| e.event_type.as_str() == "approval.requested"),
        "nothing was asked"
    );
}

// At the terminal: a command printing a line and then running past its timeout
// is stopped, and what it printed is kept: in the operation's recorded reason,
// which says where it was stopped, and in its stored output; `oath operation
// list` shows the person both, and the turn goes on.
#[test]
fn at_the_terminal_a_command_past_its_timeout_keeps_what_it_printed() {
    let person = Person::new();
    let session = person.session();
    person.turn(
        "prompt",
        session,
        &[
            shell("echo printed-before-the-timeout; exec sleep 60", 1_500),
            text("it was stopped"),
        ],
        &[],
    );
    let stopped = person.ended(session, "exec");
    let stopped = stopped[0].as_ref().expect_err("stopped, not completed");
    assert!(
        stopped.contains("was stopped at its timeout of 1500ms"),
        "{stopped}"
    );
    assert!(stopped.contains("printed-before-the-timeout"), "{stopped}");
    let listed = person.succeed(&["operation", "list", "--session", &session.to_string()]);
    assert!(listed.contains("printed-before-the-timeout"), "{listed}");
}

/// A remote MCP server and its authorization server on loopback ports, the
/// fake the runtime's sign-in tests use, declared to `person` as the
/// integration `tracker`, signed in by an `OAUTH` binding.
struct Tracker {
    fake: Arc<FakeMcpAuth>,
    _runtime: tokio::runtime::Runtime,
}

impl Tracker {
    fn declared(person: &Person) -> Self {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let fake = Arc::new(FakeMcpAuth::default());
        fake.set(|k| k.subject = "person-1".to_owned());
        runtime.block_on(fake.serve());
        std::fs::create_dir_all(person.path("config/oath/integrations")).unwrap();
        std::fs::write(
            person.path("config/oath/integrations/tracker.toml"),
            format!(
                "schema_version = 1\ntransport = \"http\"\nurl = \"{}\"\n\
                 credential = \"tracker-oauth\"\nread = [\"get_issue\"]\n",
                fake.resource()
            ),
        )
        .unwrap();
        std::fs::write(
            person.path("config/oath/credentials.toml"),
            "schema_version = 1\n[credentials.tracker-oauth]\nintegration = \"tracker\"\n\
             type = \"OAUTH\"\n",
        )
        .unwrap();
        Self {
            fake,
            _runtime: runtime,
        }
    }

    /// The person signs in at their terminal, in a protected file, the test
    /// playing their browser; what the command printed.
    fn login(&self, person: &Person) -> String {
        let mut login = Started::new(
            person
                .command(&[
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
        let mut stdout = std::io::BufReader::new(login.child().stdout.take().unwrap());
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
        let mut rest = String::new();
        stdout.read_to_string(&mut rest).unwrap();
        let ended = login.wait_with_output();
        let printed = format!("{shown}{rest}{}", String::from_utf8_lossy(&ended.stderr));
        assert!(ended.status.success(), "{printed}");
        printed
    }
}

/// A turn that finds the tracker's tool, selects it and calls it.
fn reads_an_issue() -> Vec<Value> {
    vec![
        call("integrations.search_tools", json!({ "query": "issue" })),
        call(
            "integrations.use",
            json!({ "tool": "mcp.tracker.get_issue" }),
        ),
        call("mcp.tracker.get_issue", json!({ "id": 7 })),
    ]
}

// At the terminal: the person signs in to a remote MCP server and answers its
// call for good; signing in again as another account, the command says that
// every answer given for it was withdrawn, and how many; the standing answer is
// no longer in force, and the next call is asked again.
#[test]
fn at_the_terminal_a_sign_in_as_another_account_withdraws_the_persons_answers_and_says_so() {
    let person = Person::new();
    let tracker = Tracker::declared(&person);
    let first = tracker.login(&person);
    assert!(!first.contains("another account"), "{first}");

    let session = person.session();
    let printed = person.turn(
        "prompt",
        session,
        &reads_an_issue(),
        &["integration.catalog.read"],
    );
    person.succeed(&["approval", "resolve", &waiting_approval(&printed), "policy"]);
    person.turn(
        "resume",
        session,
        &[text("read it")],
        &["integration.catalog.read"],
    );
    let in_force =
        || oath_store::repository::policy::list_in_force(&person.db().reader().unwrap()).unwrap();
    assert_eq!(in_force().len(), 1, "the person's standing answer");

    tracker.fake.set(|k| k.subject = "person-2".to_owned());
    let second = tracker.login(&person);
    assert!(
        second.contains(
            "Integration tracker was signed in as another account than before, or the server \
             does not say who is signed in, so every answer you gave for it was withdrawn: 1 \
             standing answer(s)"
        ),
        "{second}"
    );
    assert!(in_force().is_empty(), "withdrawn");

    let session = person.session();
    let printed = person.turn(
        "prompt",
        session,
        &reads_an_issue(),
        &["integration.catalog.read"],
    );
    let question = waiting_approval(&printed);
    let shown = person.succeed(&["approval", "show", &question]);
    assert!(
        shown.contains("mcp.tracker.get_issue") || shown.contains("get_issue"),
        "{shown}"
    );
}

// A fixture's directory holding a tree made read-only, one directory of it
// unreadable and a link in it to a directory outside, is removed whole by this
// binary's helper, and the directory the link reaches is given nothing.
#[test]
fn a_fixtures_read_only_tree_is_removed_whole_and_nothing_outside_is_changed() {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = |path: &std::path::Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let outside = tempfile::tempdir().unwrap();
    mode(outside.path(), 0o555);
    let dir = crate::scratch::tempdir().unwrap();
    let view = dir.path().join("state/workspaces/view");
    std::fs::create_dir_all(view.join("src/inner")).unwrap();
    std::fs::write(view.join("src/inner/lib.rs"), "pub fn f() {}\n").unwrap();
    std::os::unix::fs::symlink(outside.path(), view.join("out")).unwrap();
    mode(&view.join("src/inner"), 0o000);
    mode(&view.join("src"), 0o555);
    mode(&view, 0o555);
    let left = dir.path().to_owned();
    drop(dir);
    assert!(
        std::fs::symlink_metadata(&left).is_err(),
        "nothing of the fixture is left behind"
    );
    let given = std::fs::metadata(outside.path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    mode(outside.path(), 0o755);
    assert_eq!(given, 0o555, "the directory outside is given nothing");
}
