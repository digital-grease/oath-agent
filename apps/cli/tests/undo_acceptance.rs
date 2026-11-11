//! The undo acceptance through the installed executable and the clients a
//! person uses (on 2026-11-01 and 2026-11-04).
//!
//! Each test is a person's story of undo where they meet it: at their
//! terminal, through the daemon's socket, or in an editor through the
//! adapter. What each criterion is held by, wherever it is, is mapped in
//! `crates/runtime/tests/undo_acceptance.rs`.
//!
//! - **At the terminal**: a turn that patched a file and ran a command that
//!   made and removed files is undone whole with the conversation, its plan
//!   printed and nothing written until it is made, and then redone.
//! - **At the terminal**: a file the person changed after the turn is left as
//!   they left it, and said.
//! - **At the terminal**: restoring to before an earlier turn undoes it and
//!   every later one.
//! - **Through the daemon**: an undo is refused while a turn of the session
//!   waits on the person, and made once it has ended.
//! - **Through the daemon**: what cannot be undone and what the archive ends
//!   are shown before anything is made, and the archive ends the session's
//!   background process.
//! - **At the terminal**: a large ignored directory, a person's `.toolstate/`,
//!   is named as left out with the line that keeps it, by the listing and by
//!   `oath doctor`, and kept once included.
//! - **In an editor**: the plan put to the editor says the file the person
//!   changed is left, and "Restore" undoes the rest.
//!
//! Every directory a test uses is its own and is removed whole; the
//! person's configuration, state and runtime directories are set for each
//! process, never the machine's, and no test reaches the person's keyring.

use std::cell::Cell;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oath_core::ids::{SessionId, TurnId};
use oath_store::{Database, DatabaseConfig};
use serde_json::{Value, json};

use oath_protocol::client::Client;
use oath_protocol::command::{
    Request, Response, SessionRestorePointsParams, SessionUndoParams, SessionUndoResult,
};
use oath_protocol::dto::UndoTarget;

use crate::acp::{Editor, Host, updates};
use crate::scratch::{Scratch, Started};

/// A person's directories: the data directory, their configuration, and a
/// folder of theirs that is a repository.
struct Person {
    dir: Scratch,
    scripts: Cell<u32>,
}

impl Person {
    fn new() -> Self {
        let dir = Scratch::new();
        for sub in ["data", "run", "state", "config/oath", "project"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        let person = Self {
            dir,
            scripts: Cell::new(0),
        };
        person.write("notes.md", "the person's notes\n");
        person.write("old.txt", "a file the command removes\n");
        person.git(&["init", "-q"]);
        person.git(&["add", "-A"]);
        person.git(&[
            "-c",
            "user.name=person",
            "-c",
            "user.email=person@example.invalid",
            "commit",
            "-q",
            "-m",
            "the person's work",
        ]);
        person
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn folder(&self) -> String {
        self.path("project").display().to_string()
    }

    fn git(&self, arguments: &[&str]) {
        let output = Command::new("git")
            .args(arguments)
            .current_dir(self.path("project"))
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("run git");
        assert!(output.status.success(), "git {arguments:?}: {output:?}");
    }

    fn write(&self, relative: &str, content: &str) {
        let path = self.path("project").join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn read(&self, relative: &str) -> Option<String> {
        std::fs::read_to_string(self.path("project").join(relative)).ok()
    }

    fn command(&self, arguments: &[&str]) -> Command {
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
        let output = self.oath(arguments);
        assert!(
            output.status.success(),
            "{arguments:?} failed:\n{}",
            said(&output)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    fn script(&self, turns: &[Value]) -> String {
        let n = self.scripts.get();
        self.scripts.set(n + 1);
        let script = self.path(&format!("script-{n}.json"));
        std::fs::write(
            &script,
            json!({ "turns": turns, "structured_output": true }).to_string(),
        )
        .unwrap();
        script.display().to_string()
    }

    /// A session in the person's folder, made `through` the daemon or in
    /// process (`through` empty).
    fn session(&self, through: &[&str]) -> SessionId {
        let folder = self.folder();
        let mut arguments = through.to_vec();
        arguments.extend([
            "session",
            "new",
            "--objective",
            "tidy the folder",
            "--workspace",
            &folder,
        ]);
        self.succeed(&arguments).trim().parse().unwrap()
    }

    /// A turn of `session` in process, over `turns`, `message` its words.
    fn prompt(&self, session: SessionId, message: &str, turns: &[Value]) -> String {
        let script = self.script(turns);
        let session = session.to_string();
        let folder = self.folder();
        self.succeed(&[
            "session",
            "prompt",
            &session,
            message,
            "--workspace",
            &folder,
            "--model-script",
            &script,
        ])
    }

    fn db(&self) -> Arc<Database> {
        Arc::new(Database::open(DatabaseConfig::new(self.path("data/state.db"))).unwrap())
    }

    /// `session`'s root turns, the oldest first.
    fn turns(&self, session: SessionId) -> Vec<TurnId> {
        oath_store::repository::session::list_turns(&self.db().reader().unwrap(), session)
            .unwrap()
            .into_iter()
            .map(|turn| turn.id)
            .collect()
    }

    fn status(&self, session: SessionId) -> oath_core::session::SessionStatus {
        oath_store::repository::session::get(&self.db().reader().unwrap(), session)
            .unwrap()
            .unwrap()
            .status
    }

    /// A daemon over the person's data directory, its model `script`,
    /// serving once its socket answers.
    fn daemon(&self, script: &str) -> Started {
        let daemon = Started::new(
            self.command(&["daemon", "run", "--workspace", &self.folder()])
                .args(["--model-script", script])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let socket = oath_store::paths::socket_path(&self.path("run/oath"));
        until("the daemon serves", || {
            std::os::unix::net::UnixStream::connect(&socket).is_ok()
        });
        daemon
    }

    /// The questions waiting, oldest first.
    fn pending(&self) -> Vec<oath_core::capability::ApprovalRequest> {
        oath_store::repository::approval::list_pending(&self.db().reader().unwrap()).unwrap()
    }
}

fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Wait until `done`, or fail saying `what`.
fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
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

fn create(path: &str, content: &str) -> Value {
    call(
        "patch",
        json!({ "path": path, "operations": [{ "op": "CREATE_FILE", "content": content }] }),
    )
}

fn shell(script: &str) -> Value {
    call(
        "exec",
        json!({ "argv": ["/bin/sh", "-c", script], "timeout_ms": 30_000 }),
    )
}

fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

/// The session the conversation continues in, as an undo printed it.
fn continues_in(stdout: &str) -> SessionId {
    let line = stdout
        .lines()
        .find(|line| line.starts_with("the conversation continues in session "))
        .unwrap_or_else(|| panic!("no continuation printed:\n{stdout}"));
    line["the conversation continues in session ".len()..]
        .split([';', ','])
        .next()
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// The plan's line for `path`, as an undo printed it.
fn planned<'a>(stdout: &'a str, path: &str) -> &'a str {
    stdout
        .lines()
        .find(|line| {
            line.split_whitespace()
                .nth(1)
                .is_some_and(|word| word.trim_end_matches(':') == path)
        })
        .unwrap_or_else(|| panic!("{path} is not in the plan:\n{stdout}"))
}

// At the terminal: a turn patches the person's notes and runs a command that
// makes a directory of output and removes a file. An undo with no terminal to
// ask at prints its plan, every path with who changed it, and writes nothing;
// made with `--yes`, it puts the folder back as before the turn and says the
// conversation continues in a fork, which `oath session list` shows; a prompt
// to the archived original is refused naming it; and a redo from the fork puts
// the turn's work back and brings the original back.
#[test]
fn at_the_terminal_a_turns_patch_and_command_are_undone_with_the_conversation_and_redone()
 {
    let person = Person::new();
    let session = person.session(&[]);
    person.prompt(
        session,
        "tidy it",
        &[
            patch("notes.md", "the agent's notes"),
            shell("mkdir -p built && echo out > built/out.txt && rm old.txt"),
            text("tidied"),
        ],
    );
    assert_eq!(
        person.read("notes.md").as_deref(),
        Some("the agent's notes\n")
    );
    assert_eq!(person.read("built/out.txt").as_deref(), Some("out\n"));
    assert_eq!(person.read("old.txt"), None);
    let session_text = session.to_string();
    let folder = person.folder();

    let shown = person.succeed(&["session", "undo", &session_text, "--workspace", &folder]);
    assert!(
        shown.contains("nothing was restored; to make this plan, run:"),
        "{shown}"
    );
    // Each put back; a command's change says it was a process's, which a
    // person edit made while it ran would be too (residual).
    assert!(
        planned(&shown, "notes.md")
            .trim_start()
            .starts_with("RESTORE"),
        "{shown}"
    );
    for path in ["built/out.txt", "old.txt"] {
        let line = planned(&shown, path);
        assert!(
            line.trim_start().starts_with("RESTORE") && line.contains("changed by PROCESS"),
            "{line}"
        );
    }
    assert_eq!(
        person.read("notes.md").as_deref(),
        Some("the agent's notes\n"),
        "a plan writes nothing"
    );

    let made = person.succeed(&[
        "session",
        "undo",
        &session_text,
        "--workspace",
        &folder,
        "--yes",
    ]);
    let fork = continues_in(&made);
    assert_eq!(
        person.read("notes.md").as_deref(),
        Some("the person's notes\n")
    );
    assert_eq!(person.read("built/out.txt"), None);
    assert!(
        !person.path("project/built").exists(),
        "the directory it made is gone"
    );
    assert_eq!(
        person.read("old.txt").as_deref(),
        Some("a file the command removes\n")
    );
    assert_eq!(
        person.status(session),
        oath_core::session::SessionStatus::Archived
    );
    let listed = person.succeed(&["session", "list"]);
    assert!(listed.contains(&fork.to_string()), "{listed}");
    let refused = person.oath(&[
        "session",
        "prompt",
        &session_text,
        "go on",
        "--workspace",
        &folder,
        "--model-script",
        &person.script(&[text("never")]),
    ]);
    assert!(!refused.status.success());
    assert!(
        said(&refused).contains(&fork.to_string()),
        "{}",
        said(&refused)
    );

    let redone = person.succeed(&[
        "session",
        "redo",
        &fork.to_string(),
        "--workspace",
        &folder,
        "--yes",
    ]);
    assert_eq!(continues_in(&redone), session, "{redone}");
    assert_eq!(
        person.read("notes.md").as_deref(),
        Some("the agent's notes\n")
    );
    assert_eq!(person.read("built/out.txt").as_deref(), Some("out\n"));
    assert_eq!(person.read("old.txt"), None);
    assert_eq!(
        person.status(session),
        oath_core::session::SessionStatus::Active
    );
    assert_eq!(
        person.status(fork),
        oath_core::session::SessionStatus::Archived
    );
}

// (second check) at the terminal: the person edits a file the turn changed,
// after the turn; the undo's plan says the file changed since and is left, the
// undo puts back the rest, and the person's edit stands as they left it.
#[test]
fn at_the_terminal_a_file_the_person_changed_after_the_turn_is_left_as_they_left_it() {
    let person = Person::new();
    let session = person.session(&[]);
    person.prompt(
        session,
        "change them",
        &[
            patch("notes.md", "the agent's notes"),
            create("made.txt", "made\n"),
            text("changed"),
        ],
    );
    person.write("notes.md", "the person's edit after the turn\n");
    let made = person.succeed(&[
        "session",
        "undo",
        &session.to_string(),
        "--workspace",
        &person.folder(),
        "--yes",
    ]);
    assert!(
        planned(&made, "notes.md")
            .trim_start()
            .starts_with("CHANGED_SINCE"),
        "{made}"
    );
    continues_in(&made);
    assert_eq!(person.read("made.txt"), None, "the rest put back");
    assert_eq!(
        person.read("notes.md").as_deref(),
        Some("the person's edit after the turn\n"),
        "left as the person left it"
    );
}

// At the terminal: restoring to before the first of two turns undoes it and the
// later one, newest first, and the conversation continues from before the
// first.
#[test]
fn at_the_terminal_restoring_to_before_an_earlier_turn_undoes_it_and_every_later_one() {
    let person = Person::new();
    let session = person.session(&[]);
    person.prompt(session, "first", &[create("first.txt", "1\n"), text("one")]);
    person.prompt(
        session,
        "second",
        &[create("second.txt", "2\n"), text("two")],
    );
    let turns = person.turns(session);
    assert_eq!(turns.len(), 2);
    let made = person.succeed(&[
        "session",
        "undo",
        &session.to_string(),
        "--before",
        &turns[0].to_string(),
        "--workspace",
        &person.folder(),
        "--yes",
    ]);
    assert!(made.contains("a restore to before turn"), "{made}");
    let fork = continues_in(&made);
    assert_eq!(person.read("first.txt"), None);
    assert_eq!(person.read("second.txt"), None);
    let listed = person.succeed(&[
        "session",
        "restore-points",
        &fork.to_string(),
        "--workspace",
        &person.folder(),
    ]);
    assert!(
        listed.contains("turns: none"),
        "the fork begins before both: {listed}"
    );
}

// Through the daemon: while a turn of the session waits on the person's answer,
// an undo is refused, saying so, and nothing is restored; once the person
// answers and the turn ends, the same undo is made.
#[test]
fn through_the_daemon_an_undo_is_refused_while_a_turn_of_the_session_waits() {
    let person = Person::new();
    person.write(".env", "TOKEN=the-persons\n");
    let script = person.script(&[
        create("made.txt", "made\n"),
        call("inspect.file", json!({ "path": ".env" })),
        text("done"),
    ]);
    let _daemon = person.daemon(&script);
    let session = person.session(&["--daemon"]);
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
    let mut question = None;
    until("the turn waits on the person", || {
        question = person.pending().into_iter().next();
        question.is_some()
    });
    let refused = person.oath(&["--daemon", "session", "undo", &session.to_string(), "--yes"]);
    assert!(!refused.status.success(), "{}", said(&refused));
    // Refused by its plan while the span before the wait is closing, or by
    // the act once it has closed and the plan is printed: either way, for
    // the turn that waits.
    let why = said(&refused);
    assert!(
        why.contains("a turn runs or waits") || why.contains("is running or waiting"),
        "{why}"
    );
    assert_eq!(
        person.read("made.txt").as_deref(),
        Some("made\n"),
        "nothing restored"
    );

    let question = question.unwrap().id.to_string();
    person.succeed(&["--daemon", "approval", "resolve", &question, "deny"]);
    let _ = prompting.wait_with_output();
    // The turn's span closes right after its end: asked again until it has.
    let mut made = None;
    until("the undo is made once the turn has ended", || {
        let output = person.oath(&["--daemon", "session", "undo", &session.to_string(), "--yes"]);
        made = output.status.success().then(|| said(&output));
        made.is_some()
    });
    continues_in(made.as_deref().unwrap());
    assert_eq!(person.read("made.txt"), None);
}

// Through the daemon: a turn starts a background process and runs a command
// granted the network; the undo's plan, printed before anything is made, says
// the command's reach beyond the folder cannot be undone and that the archive
// ends the background process; made, the archive ends it.
#[test]
fn through_the_daemon_what_cannot_be_undone_and_what_the_archive_ends_are_shown_first()
{
    let person = Person::new();
    let script = person.script(&[
        call(
            "process.start",
            json!({ "argv": ["/bin/sh", "-c", "while true; do sleep 0.05; done"] }),
        ),
        call(
            "exec",
            json!({
                "argv": ["true"],
                "grants": [{ "capability": "network.connect",
                             "destinations": ["example.com:443"] }],
            }),
        ),
        create("made.txt", "made\n"),
        text("started"),
    ]);
    let _daemon = person.daemon(&script);
    let session = person.session(&["--daemon"]);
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
    let mut question = None;
    until("the command's grant is asked about", || {
        question = person.pending().into_iter().next();
        question.is_some()
    });
    person.succeed(&[
        "--daemon",
        "approval",
        "resolve",
        &question.unwrap().id.to_string(),
        "once",
    ]);
    let _ = prompting.wait_with_output();
    until("the turn made its file", || {
        person.read("made.txt").is_some()
    });

    let mut shown = String::new();
    until("the plan is printed once the span has closed", || {
        let output = person.oath(&["--daemon", "session", "undo", &session.to_string()]);
        shown = said(&output);
        output.status.success()
    });
    assert!(
        shown.contains("it cannot undo what reached beyond the folder:"),
        "{shown}"
    );
    assert!(shown.contains("(exec, under network.connect)"), "{shown}");
    assert!(shown.contains("the archive ends:"), "{shown}");
    let process = shown
        .lines()
        .skip_while(|line| *line != "the archive ends:")
        .nth(1)
        .and_then(|line| line.trim().strip_prefix("process "))
        .and_then(|rest| rest.split([',', ' ']).next())
        .unwrap_or_else(|| panic!("the background process is named:\n{shown}"))
        .to_owned();
    assert!(
        person.read("made.txt").is_some(),
        "nothing made before it is asked for"
    );

    let made = person.succeed(&["--daemon", "session", "undo", &session.to_string(), "--yes"]);
    continues_in(&made);
    assert_eq!(person.read("made.txt"), None);
    let ended = oath_store::repository::process::get(
        &person.db().reader().unwrap(),
        process.parse().unwrap(),
    )
    .unwrap()
    .unwrap();
    assert!(
        ended.status.is_terminal(),
        "the archive ended the background process: {:?}",
        ended.status
    );
}

// At the terminal: the person's `.toolstate/`, which Git ignores, holds more
// than an ignored directory is kept within; the listing and `oath doctor` name
// it as left out with the line that would keep it; once the person adds that
// line to `[undo] include`, the next turn's restore point keeps it, and an undo
// puts back a file of it the turn changed.
#[test]
fn at_the_terminal_a_large_ignored_directory_is_named_and_kept_once_included() {
    let person = Person::new();
    person.write(".gitignore", ".toolstate/\n");
    person.git(&["add", ".gitignore"]);
    person.git(&[
        "-c",
        "user.name=person",
        "-c",
        "user.email=person@example.invalid",
        "commit",
        "-q",
        "-m",
        "ignore the person's notes",
    ]);
    for n in 0..2_001 {
        person.write(&format!(".toolstate/snapshots/s{n:04}.md"), "a handoff\n");
    }
    person.write(".toolstate/plan.md", "the person's plan\n");
    let session = person.session(&[]);
    person.prompt(session, "one", &[create("one.txt", "1\n"), text("one")]);
    let listed = person.succeed(&[
        "session",
        "restore-points",
        &session.to_string(),
        "--workspace",
        &person.folder(),
    ]);
    assert!(
        listed.contains("left out of the folder's restore points:"),
        "{listed}"
    );
    assert!(
        listed.contains(".toolstate (a large ignored directory")
            && listed.contains("include = [\".toolstate/\"]"),
        "{listed}"
    );
    let doctor = person.succeed(&["doctor"]);
    assert!(
        doctor.contains(".toolstate") && doctor.contains("include"),
        "{doctor}"
    );

    std::fs::write(
        person.path("config/oath/config.toml"),
        "schema_version = 1\n\n[undo]\ninclude = [\".toolstate/\"]\n",
    )
    .unwrap();
    person.prompt(
        session,
        "two",
        &[patch(".toolstate/plan.md", "the agent's plan"), text("two")],
    );
    let listed = person.succeed(&[
        "session",
        "restore-points",
        &session.to_string(),
        "--workspace",
        &person.folder(),
    ]);
    assert!(
        !listed.contains(".toolstate ("),
        "kept once included: {listed}"
    );
    let turns = person.turns(session);
    let made = person.succeed(&[
        "session",
        "undo",
        &session.to_string(),
        "--turn",
        &turns[1].to_string(),
        "--workspace",
        &person.folder(),
        "--yes",
    ]);
    continues_in(&made);
    assert_eq!(
        person.read(".toolstate/plan.md").as_deref(),
        Some("the person's plan\n"),
        "a file of the included directory put back"
    );
}

/// A turn that patches the person's notes and makes a file, then answers.
fn notes_and_made() -> Vec<Value> {
    vec![
        patch("notes.txt", "the agent's notes"),
        create("made.txt", "made\n"),
        text("changed them"),
    ]
}

/// The newest turn of `session_id`'s history, as undo lists it.
async fn person_turn(person: &Client, session_id: SessionId) -> TurnId {
    match person
        .call(Request::SessionRestorePoints(SessionRestorePointsParams {
            session_id,
        }))
        .await
        .unwrap()
    {
        Response::SessionRestorePoints(listing) => listing.turns.first().expect("a turn").turn_id,
        other => panic!("{other:?}"),
    }
}

fn prompt(session: &str, words: &str) -> Value {
    json!({ "sessionId": session, "prompt": [{ "type": "text", "text": words }] })
}

// In an editor: after a turn the person edits a file it changed; `/undo` puts
// the plan to the editor, saying that file changed since and is left; "Restore"
// puts the rest back and leaves the person's edit as they left it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_an_editor_the_plan_says_what_it_leaves_and_restore_leaves_it() {
    let mut turns = notes_and_made();
    turns.push(text("in the fork"));
    let script = json!({ "turns": turns, "structured_output": true }).to_string();
    let host = Host::start_with_undo(&script, crate::acp::undo_settings()).await;
    let folder = host.folder("acceptance-undo", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let mut seen = Vec::new();
    editor
        .call("session/prompt", prompt(&session, "change them"), &mut seen)
        .await
        .unwrap();
    assert!(folder.join("made.txt").exists());
    // After the turn: once its span has closed, which a plan asked of the
    // session is refused until it has.
    let (person, _events) = host.person().await;
    let session_id: oath_core::ids::SessionId = session.parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let asked = person
            .call(Request::SessionUndo(SessionUndoParams {
                session_id,
                target: UndoTarget::Turn(person_turn(&person, session_id).await),
                overwrite: Vec::new(),
                include: Vec::new(),
                leave: Vec::new(),
                diff: false,
                plan: None,
            }))
            .await;
        match asked {
            Ok(Response::SessionUndo(SessionUndoResult::Plan(_))) => break,
            Err(oath_protocol::client::ClientError::Server(error))
                if error.message.contains("span is still open") && Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            other => panic!("no plan: {other:?}"),
        }
    }
    std::fs::write(folder.join("notes.txt"), "the person's edit\n").unwrap();

    let asked = editor
        .ask("session/prompt", prompt(&session, "/undo"))
        .await;
    let request = editor
        .until(|m| m["method"] == "session/request_permission" || m["id"] == json!(asked))
        .await;
    assert_eq!(request["method"], "session/request_permission", "{request}");
    let shown = request["params"]["toolCall"]["content"].to_string();
    assert!(
        shown.contains("CHANGED_SINCE") && shown.contains("notes.txt"),
        "{shown}"
    );
    assert!(
        shown.contains("RESTORE") && shown.contains("made.txt"),
        "{shown}"
    );
    editor
        .send(json!({ "jsonrpc": "2.0", "id": request["id"],
                      "result": { "outcome": { "outcome": "selected", "optionId": "restore" } } }))
        .await;
    let mut seen = Vec::new();
    editor
        .answer(asked, &mut seen)
        .await
        .expect("the undo ends");
    seen.extend(editor.held.drain(..));
    let call = request["params"]["toolCall"]["toolCallId"].clone();
    let ended = updates(&seen, "tool_call_update")
        .filter(|update| update["params"]["update"]["toolCallId"] == call)
        .last()
        .cloned()
        .expect("the restore's tool call ends");
    assert_eq!(ended["params"]["update"]["status"], "completed", "{ended}");
    assert!(!folder.join("made.txt").exists(), "the rest put back");
    assert_eq!(
        std::fs::read_to_string(folder.join("notes.txt")).unwrap(),
        "the person's edit\n",
        "left as the person left it"
    );
}
