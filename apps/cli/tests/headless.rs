//! A turn run from a script, through the installed executable: `oath session
//! prompt` through a daemon waits for its turn's end and exits by the table, a
//! refused credential with its own code; `--json`'s lines end in a result
//! holding the outcome, why it ended and its usage; `--no-wait` ends a turn
//! that waits on its person promptly with `6`, the turn left waiting and going
//! on once answered; `--detach` returns once the prompt is recorded; and a
//! prompt is read from standard input.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oath_core::event::DomainEvent;
use oath_core::session::LoopOutcome;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore as _, SqliteEventStore};

use crate::scratch::Started;

/// A data directory, a project, and the person's own rule asking before
/// any command runs.
pub(crate) struct Lab {
    dir: crate::scratch::Scratch,
}

impl Lab {
    pub(crate) fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["data", "repo", "run", "state", "config/oath/policies"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        std::fs::write(
            dir.path().join("config/oath/policies/ask.toml"),
            "schema_version = 1\n[[rule]]\neffect = \"require_approval\"\n\
             capability = \"process.exec\"\n",
        )
        .unwrap();
        Self { dir }
    }

    pub(crate) fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn repo(&self) -> String {
        self.path("repo").display().to_string()
    }

    fn command(&self, socket: Option<&Path>, arguments: &[&str]) -> Command {
        let mut command = crate::scratch::oath_command();
        command
            .arg("--data-dir")
            .arg(self.path("data"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .stdin(Stdio::null());
        if let Some(socket) = socket {
            command.arg("--socket").arg(socket);
        }
        command.args(arguments);
        command
    }

    pub(crate) fn oath(&self, socket: Option<&Path>, arguments: &[&str]) -> Output {
        self.command(socket, arguments).output().expect("run oath")
    }

    fn script(&self, name: &str, turns: &[serde_json::Value]) -> String {
        let path = self.path(name);
        std::fs::write(&path, serde_json::json!({ "turns": turns }).to_string()).unwrap();
        path.display().to_string()
    }

    /// A session, made in process before any daemon serves.
    pub(crate) fn session(&self) -> String {
        let output = self.oath(
            None,
            &[
                "session",
                "new",
                "--objective",
                "headless",
                "--workspace",
                &self.repo(),
            ],
        );
        assert!(output.status.success(), "{}", said(&output));
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }

    /// A daemon over `script` on a socket of its own, ended when dropped.
    fn daemon(&self, script: &str) -> (Started, PathBuf) {
        let socket = self.path("run/s");
        let started = Started::new(
            self.command(
                Some(&socket),
                &[
                    "daemon",
                    "run",
                    "--workspace",
                    &self.repo(),
                    "--model-script",
                    script,
                ],
            )
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the daemon"),
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            assert!(Instant::now() < deadline, "the daemon never served");
            std::thread::sleep(Duration::from_millis(20));
        }
        (started, socket)
    }

    pub(crate) fn events(&self) -> Vec<DomainEvent> {
        SqliteEventStore::new(
            Arc::new(Database::open(DatabaseConfig::new(self.path("data/state.db"))).unwrap()),
            Arc::new(oath_core::event::UpcasterRegistry::builtin()),
        )
        .read(&EventQuery::default())
        .unwrap()
        .into_iter()
        .map(|e| e.payload)
        .collect()
    }

    /// Every turn's outcome the store holds, in order.
    fn outcomes(&self) -> Vec<LoopOutcome> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                DomainEvent::TurnCompleted(done) => Some(done.outcome),
                _ => None,
            })
            .collect()
    }

    /// Every question asked, in order.
    fn approvals(&self) -> Vec<String> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                DomainEvent::ApprovalRequested(asked) => Some(asked.approval_id.to_string()),
                _ => None,
            })
            .collect()
    }
}

fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn answer(text: &str) -> serde_json::Value {
    serde_json::json!({ "kind": "RESPOND", "finish_reason": "STOP",
                        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
}

fn exec() -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                    "arguments": serde_json::json!({ "argv": ["true"] }).to_string() }]
    })
}

/// Every line of standard output as JSON, which `--json` promises.
fn json_lines(output: &Output) -> Vec<serde_json::Value> {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("not a JSON line ({e}): {line}\n{}", said(output)))
        })
        .collect()
}

// Through a daemon a prompt waits for its turn's end; `--json` writes JSON
// lines alone on standard output, a record of each event and a last result
// holding the outcome, the ending and the usage; a prompt is read from standard
// input; and a failed turn whose credential was refused exits with that class's
// code, its words on standard error.
#[test]
fn a_prompt_through_a_daemon_waits_for_its_end_and_exits_by_the_table() {
    let lab = Lab::new();
    let session = lab.session();
    let script = lab.script(
        "answers.json",
        &[
            answer("the first answer"),
            serde_json::json!({ "kind": "FAIL", "class": "AUTHENTICATION",
                                "message": "the key was refused here" }),
        ],
    );
    let (_daemon, socket) = lab.daemon(&script);

    let mut child = lab
        .command(
            Some(&socket),
            &["session", "prompt", &session, "-", "--json"],
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"asked on standard input\n")
        .unwrap();
    let output = Started::new(child).wait_with_output();
    assert_eq!(output.status.code(), Some(0), "{}", said(&output));
    let records = json_lines(&output);
    let result = records.last().expect("a result");
    assert_eq!(result["type"], "result", "{result}");
    assert_eq!(result["session"], session.as_str());
    assert_eq!(result["outcome"], "TURN_COMPLETE", "{result}");
    assert_eq!(result["exit_code"], 0);
    assert!(
        result.get("ending").is_some() && result.get("usage").is_some(),
        "{result}"
    );
    // The turn's usage, computed, its price said (the scripted deployment
    // declares none).
    assert!(
        result["usage"]["invocations"].as_u64() >= Some(1),
        "{result}"
    );
    assert_eq!(result["usage"]["priced"], "UNPRICED", "{result}");
    assert!(result["usage"].get("cost_micros").is_none(), "{result}");
    assert!(result["turn"].is_string(), "{result}");
    assert!(
        records.iter().any(|r| r["type"] == "event"
            && r["event"] == "session.assistant_message.completed"
            && r["text"] == "< the first answer"),
        "{records:?}"
    );
    assert!(
        records
            .iter()
            .any(|r| r["event"] == "session.user_message.received"
                && r["text"]
                    .as_str()
                    .is_some_and(|t| t.contains("asked on standard input"))),
        "the prompt came from standard input: {records:?}"
    );

    // A refused credential: its own code, the ending's words on standard
    // error, and in the result.
    let failed = lab.oath(Some(&socket), &["session", "prompt", &session, "again"]);
    assert_eq!(failed.status.code(), Some(4), "{}", said(&failed));
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(stderr.contains("the key was refused here"), "{stderr}");
    assert!(
        String::from_utf8_lossy(&failed.stdout).contains("  turn failed: "),
        "{}",
        said(&failed)
    );
    assert_eq!(
        lab.outcomes(),
        [LoopOutcome::TurnComplete, LoopOutcome::Failed]
    );
}

// `--no-wait` ends a command whose turn comes to wait on its person promptly,
// with 6, naming the question and how to answer; the turn stays waiting, and
// once answered from elsewhere it goes on to its end; `--detach` returns once
// the prompt is recorded.
#[test]
fn no_wait_ends_promptly_with_six_and_the_turn_goes_on_once_answered() {
    let lab = Lab::new();
    let session = lab.session();
    let script = lab.script(
        "exec.json",
        &[
            exec(),
            answer("ran it"),
            exec(),
            answer("ran it again"),
            answer("later"),
        ],
    );
    let (_daemon, socket) = lab.daemon(&script);

    let started = Instant::now();
    let waited = within(
        lab.command(
            Some(&socket),
            &[
                "session",
                "prompt",
                &session,
                "run it",
                "--no-wait",
                "--json",
            ],
        ),
        Duration::from_secs(30),
    );
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "it ended promptly"
    );
    assert_eq!(waited.status.code(), Some(6), "{}", said(&waited));
    let records = json_lines(&waited);
    let waiting = records
        .iter()
        .find(|r| r["type"] == "waiting")
        .unwrap_or_else(|| panic!("no waiting record: {records:?}"));
    let approval = waiting["approvals"][0]
        .as_str()
        .expect("an approval")
        .to_owned();
    let result = records.last().unwrap();
    assert_eq!(result["outcome"], "WAITING", "{result}");
    assert_eq!(result["exit_code"], 6, "{result}");
    assert!(
        String::from_utf8_lossy(&waited.stderr).contains("oath approval resolve"),
        "{}",
        said(&waited)
    );
    // Waiting is no ending: nothing ended the turn.
    assert_eq!(lab.outcomes(), [], "left waiting");

    // Answered from another command: the daemon goes on with the turn.
    let resolved = lab.oath(Some(&socket), &["approval", "resolve", &approval, "once"]);
    assert!(resolved.status.success(), "{}", said(&resolved));
    let deadline = Instant::now() + Duration::from_secs(60);
    while !lab.outcomes().contains(&LoopOutcome::TurnComplete) {
        assert!(Instant::now() < deadline, "{:?}", lab.outcomes());
        std::thread::sleep(Duration::from_millis(50));
    }

    // Without `--no-wait` the command waits through the question, which it
    // names, and ends with the turn once it is answered from elsewhere.
    let waiting = Started::new(
        lab.command(Some(&socket), &["session", "prompt", &session, "again"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    let second = loop {
        if let Some(asked) = lab.approvals().into_iter().find(|a| *a != approval) {
            break asked;
        }
        assert!(
            Instant::now() < deadline,
            "the second question was never asked"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let resolved = lab.oath(Some(&socket), &["approval", "resolve", &second, "once"]);
    assert!(resolved.status.success(), "{}", said(&resolved));
    let waited = waiting.wait_with_output();
    assert_eq!(waited.status.code(), Some(0), "{}", said(&waited));
    let stdout = String::from_utf8_lossy(&waited.stdout);
    // The question as its frame shows it: answered here before the command
    // may have looked at what waits, so its own listing may not show it.
    assert!(
        stdout.contains(&format!("oath approval resolve {second}")),
        "{stdout}"
    );
    assert!(stdout.contains("< ran it again"), "{stdout}");
    assert!(stdout.contains("  turn completed"), "{stdout}");

    // `--detach`: back once the prompt is recorded, the turn the daemon's.
    let detached = lab.oath(
        Some(&socket),
        &["session", "prompt", &session, "and later", "--detach"],
    );
    assert!(detached.status.success(), "{}", said(&detached));
    assert!(
        String::from_utf8_lossy(&detached.stdout).contains("recorded at "),
        "{}",
        said(&detached)
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    while lab
        .outcomes()
        .iter()
        .filter(|o| **o == LoopOutcome::TurnComplete)
        .count()
        < 3
    {
        assert!(Instant::now() < deadline, "{:?}", lab.outcomes());
        std::thread::sleep(Duration::from_millis(50));
    }
}

// `oath session say` speaks to the turn at work, which waits here on an approval, reads the words once
// that is settled and answers with them in mind; with no turn at work it says nothing, and that it
// did not, ending in failure so a script knows.
#[test]
fn words_said_from_a_command_reach_the_turn_at_work_and_only_one_at_work() {
    let lab = Lab::new();
    let session = lab.session();
    let script = lab.script("say.json", &[exec(), answer("ran it, docs and all")]);
    let (_daemon, socket) = lab.daemon(&script);
    let say = |arguments: &[&str]| {
        let mut all = vec!["session", "say", session.as_str()];
        all.extend(arguments);
        lab.oath(Some(&socket), &all)
    };
    let nobody = say(&["and its docs"]);
    assert!(!nobody.status.success(), "{}", said(&nobody));
    assert!(
        String::from_utf8_lossy(&nobody.stderr).contains("nothing was said"),
        "{}",
        said(&nobody)
    );
    let waited = within(
        lab.command(
            Some(&socket),
            &[
                "session",
                "prompt",
                &session,
                "run it",
                "--no-wait",
                "--json",
            ],
        ),
        Duration::from_secs(30),
    );
    assert_eq!(waited.status.code(), Some(6), "{}", said(&waited));
    let records = json_lines(&waited);
    let waiting = records.iter().find(|r| r["type"] == "waiting").unwrap();
    let approval = waiting["approvals"][0].as_str().unwrap().to_owned();
    let told = say(&["and its docs"]);
    assert!(told.status.success(), "{}", said(&told));
    assert!(
        String::from_utf8_lossy(&told.stdout).contains("the turn reads it once"),
        "{}",
        said(&told)
    );
    let resolved = lab.oath(Some(&socket), &["approval", "resolve", &approval, "once"]);
    assert!(resolved.status.success(), "{}", said(&resolved));
    let deadline = Instant::now() + Duration::from_secs(60);
    while !lab.outcomes().contains(&LoopOutcome::TurnComplete) {
        assert!(Instant::now() < deadline, "{:?}", lab.outcomes());
        std::thread::sleep(Duration::from_millis(50));
    }
    let shown = lab.oath(
        Some(&socket),
        &["events", "--session", &session, "--limit", "1000"],
    );
    let shown = String::from_utf8_lossy(&shown.stdout).into_owned();
    assert!(shown.contains("turn.message.heard"), "{shown}");
}

// Through a daemon, as in process, a person's Ctrl-C at `oath session prompt`
// cancels the turn it follows, withdrawing the question the turn waits on, and
// the command ends with 130 once the turn has. Before, the command ended and
// the turn went on in the daemon.
#[test]
fn an_interrupt_through_a_daemon_cancels_the_turn_and_withdraws_its_question() {
    let lab = Lab::new();
    let session = lab.session();
    let script = lab.script("exec.json", &[exec(), answer("ran it")]);
    let (_daemon, socket) = lab.daemon(&script);

    let prompting = Started::new(
        lab.command(Some(&socket), &["session", "prompt", &session, "run it"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    let question = loop {
        if let Some(asked) = lab.approvals().into_iter().next() {
            break asked;
        }
        assert!(Instant::now() < deadline, "the question was never asked");
        std::thread::sleep(Duration::from_millis(50));
    };
    let interrupted = Command::new("kill")
        .args(["-INT", &prompting.id().to_string()])
        .status()
        .unwrap();
    assert!(interrupted.success());
    let ended = prompting.wait_with_output();
    assert_eq!(ended.status.code(), Some(130), "{}", said(&ended));
    assert!(
        String::from_utf8_lossy(&ended.stderr).contains("cancelling the turn"),
        "{}",
        said(&ended)
    );
    assert_eq!(
        lab.outcomes(),
        [LoopOutcome::Cancelled],
        "the turn is not left running"
    );
    let reader = Database::open(DatabaseConfig::new(lab.path("data/state.db")))
        .unwrap()
        .reader()
        .unwrap();
    let approval = question.parse().unwrap();
    assert_eq!(
        oath_store::repository::approval::get(&reader, approval)
            .unwrap()
            .unwrap()
            .status,
        oath_core::capability::ApprovalStatus::Cancelled,
        "withdrawn"
    );
}

// In process, a turn that waits on its person ends the command with 6 under
// `--no-wait`, its `--json` naming the approval; `--detach`, a daemon's, is
// refused as usage; and no prompt at all, with standard input empty, sends
// nothing and is usage too.
#[test]
fn in_process_a_wait_is_six_under_no_wait_and_detach_is_usage() {
    let lab = Lab::new();
    let session = lab.session();
    let script = lab.script("exec.json", &[exec()]);
    let repo = lab.repo();
    let waited = lab.oath(
        None,
        &[
            "session",
            "prompt",
            &session,
            "run it",
            "--no-wait",
            "--json",
            "--workspace",
            &repo,
            "--model-script",
            &script,
        ],
    );
    assert_eq!(waited.status.code(), Some(6), "{}", said(&waited));
    let records = json_lines(&waited);
    assert!(
        records
            .iter()
            .any(|r| r["type"] == "waiting"
                && r["approvals"].as_array().is_some_and(|a| a.len() == 1)),
        "{records:?}"
    );
    assert_eq!(records.last().unwrap()["exit_code"], 6);
    assert!(
        String::from_utf8_lossy(&waited.stderr).contains("granted: "),
        "the grants go to standard error under --json: {}",
        said(&waited)
    );

    let detached = lab.oath(
        None,
        &[
            "session",
            "prompt",
            &session,
            "x",
            "--detach",
            "--model-script",
            &script,
        ],
    );
    assert_eq!(detached.status.code(), Some(2), "{}", said(&detached));
    let nothing = lab.oath(
        None,
        &["session", "prompt", &session, "--model-script", &script],
    );
    assert_eq!(nothing.status.code(), Some(2), "{}", said(&nothing));
    assert!(
        String::from_utf8_lossy(&nothing.stderr).contains("nothing was sent"),
        "{}",
        said(&nothing)
    );

    // A refused credential in process: its own code, from the ending's
    // attempts the store holds.
    let other = lab.session();
    let refused = lab.script(
        "refused.json",
        &[
            serde_json::json!({ "kind": "FAIL", "class": "AUTHENTICATION",
                              "message": "refused here" }),
        ],
    );
    let failed = lab.oath(
        None,
        &[
            "session",
            "prompt",
            &other,
            "hello",
            "--json",
            "--workspace",
            &repo,
            "--model-script",
            &refused,
        ],
    );
    assert_eq!(failed.status.code(), Some(4), "{}", said(&failed));
    let result = json_lines(&failed).pop().expect("a result");
    assert_eq!(result["outcome"], "FAILED", "{result}");
    assert_eq!(
        result["ending"]["attempts"][0]["error_class"], "AUTHENTICATION",
        "{result}"
    );
}

// `oath version` names the build: its version, the commit it was built from,
// its target and its profile.
#[test]
fn version_names_its_commit_target_and_profile() {
    let lab = Lab::new();
    let output = lab.oath(None, &["version"]);
    let shown = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{shown}");
    let line = |name: &str| {
        shown
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{name} ")))
            .unwrap_or_else(|| panic!("no {name}: {shown}"))
            .to_owned()
    };
    assert_eq!(line("oath"), env!("CARGO_PKG_VERSION"));
    assert!(!line("commit").is_empty());
    assert!(line("target").contains("linux"), "{shown}");
    assert_eq!(line("profile"), "debug");
}

/// Run `command`, failing past `bound`, its process ended rather than
/// left waiting.
fn within(mut command: Command, bound: Duration) -> Output {
    let mut child = Started::new(
        command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + bound;
    while child.child().try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "it did not end within {bound:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output()
}

/// A turn's call asking its person `question`.
fn ask(call: &str, question: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": call, "name": "person.ask",
                    "arguments": serde_json::json!({ "question": question }).to_string() }]
    })
}

/// A daemon a command started, not this test's child, ended with
/// `SIGTERM` when dropped if the data directory's record names it running.
struct Detached(PathBuf);

impl Drop for Detached {
    fn drop(&mut self) {
        let Some(record) = oath_daemon::HostRecord::read(&self.0) else {
            return;
        };
        if !record.is_running() {
            return;
        }
        if let Some(pid) = i32::try_from(record.pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while record.is_running() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

// A command that runs a turn ends with 3 for a refused configuration however it
// reaches its host. Routed as a person's command is, with no daemon serving:
// nothing declared, or a `models.toml` that does not read, refuses before a
// daemon is started, in the words a command in process gives; a file only a
// host's start refuses, a `config.toml` whose `[grants]` does not read, ends it
// with 3 from the daemon started for it, its words said, as in process.
#[test]
fn a_refused_configuration_is_three_through_a_daemon_as_in_process() {
    let lab = Lab::new();
    let session = lab.session();
    let _started = Detached(lab.path("data"));
    let routed = |arguments: &[&str]| {
        let mut command = lab.command(None, arguments);
        command
            .env_remove(oath_runtime::IN_PROCESS_FOR_TESTS_VARIABLE)
            .env_remove(oath_runtime::first_run::UNCONFIGURED_FOR_TESTS_VARIABLE)
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env("HOME", lab.path("state"));
        within(command, Duration::from_secs(90))
    };
    let socket = oath_store::paths::socket_path(&lab.path("run/oath"));

    let refused = routed(&["session", "prompt", &session, "hello"]);
    assert_eq!(refused.status.code(), Some(3), "{}", said(&refused));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("no model is configured") && stderr.contains("oath setup"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("the daemon started for this"),
        "refused before a daemon was started: {stderr}"
    );
    assert!(std::os::unix::net::UnixStream::connect(&socket).is_err());

    let models = lab.path("config/oath/models.toml");
    std::fs::write(&models, "schema_version = 1\n[models.x\n").unwrap();
    let refused = routed(&["session", "resume", &session]);
    assert_eq!(refused.status.code(), Some(3), "{}", said(&refused));
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains(&models.display().to_string()),
        "{}",
        said(&refused)
    );

    let script = lab.script("never.json", &[answer("never")]);
    std::fs::write(
        &models,
        format!(
            "schema_version = 1\n[models.plain]\nfamily = \"scripted\"\nversion = \"1\"\n\
             context_limit = 128000\noutput_limit = 8192\n\
             [deployments.here]\nmodel = \"plain\"\nprovider = \"scripted\"\n\
             script = \"{script}\"\n"
        ),
    )
    .unwrap();
    std::fs::write(
        lab.path("config/oath/config.toml"),
        "schema_version = 1\n[grants]\ndefault = \"filesystem.read\"\n",
    )
    .unwrap();
    let refused = routed(&["session", "prompt", &session, "hello"]);
    assert_eq!(refused.status.code(), Some(3), "{}", said(&refused));
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("grants.default"),
        "{}",
        said(&refused)
    );
    assert!(std::os::unix::net::UnixStream::connect(&socket).is_err());
    let here = lab.oath(
        None,
        &[
            "session",
            "prompt",
            &session,
            "hello",
            "--workspace",
            &lab.repo(),
            "--model-script",
            &script,
        ],
    );
    assert_eq!(here.status.code(), Some(3), "{}", said(&here));
    assert!(
        String::from_utf8_lossy(&here.stderr).contains("grants.default"),
        "{}",
        said(&here)
    );
}

// `oath session answer` runs a turn as a prompt and a resume do. Through a
// daemon it follows the turn its answer lets go on: `--no-wait` ends it with 6
// at the turn's next wait, naming the question, and otherwise it ends with the
// turn, by the table, its `--json` lines ending in the result. A paused
// session's answer is kept and ends `--no-wait` with 6, the turn going on at
// the resume, which follows it to its end. Another session's question is
// refused. Said to be one its person would rather not answer, it is answered so. In process it takes
// the same flags.
#[test]
fn an_answer_follows_the_turn_it_lets_go_on_and_exits_by_the_table() {
    let lab = Lab::new();
    let session = lab.session();
    let other = lab.session();
    let script = lab.script(
        "asks.json",
        &[
            ask("1", "Which branch?"),
            ask("2", "Which remote?"),
            serde_json::json!({ "kind": "FAIL", "class": "INVALID_REQUEST",
                                "message": "the request was malformed here" }),
        ],
    );
    let (_daemon, socket) = lab.daemon(&script);
    let question = |output: &Output| {
        let records = json_lines(output);
        let waiting = records
            .iter()
            .find(|r| r["type"] == "waiting")
            .unwrap_or_else(|| panic!("no waiting record: {records:?}"));
        assert_eq!(records.last().unwrap()["exit_code"], 6, "{records:?}");
        waiting["questions"][0]
            .as_str()
            .unwrap_or_else(|| panic!("no question: {waiting}"))
            .to_owned()
    };

    let asked = within(
        lab.command(
            Some(&socket),
            &["session", "prompt", &session, "go", "--no-wait", "--json"],
        ),
        Duration::from_secs(60),
    );
    assert_eq!(asked.status.code(), Some(6), "{}", said(&asked));
    let first = question(&asked);

    let answered = within(
        lab.command(
            Some(&socket),
            &[
                "session",
                "answer",
                &session,
                &first,
                "dev",
                "--no-wait",
                "--json",
            ],
        ),
        Duration::from_secs(60),
    );
    assert_eq!(answered.status.code(), Some(6), "{}", said(&answered));
    let second = question(&answered);
    assert_ne!(first, second);

    // Not the question of the session named: refused, nothing answered.
    let elsewhere = lab.oath(
        Some(&socket),
        &["session", "answer", &other, &second, "origin", "--no-wait"],
    );
    assert!(!elsewhere.status.success(), "{}", said(&elsewhere));
    assert!(
        said(&elsewhere).contains("pending question of this session"),
        "{}",
        said(&elsewhere)
    );

    // Paused: the answer is kept, and the turn waits on the pause.
    let paused = lab.oath(Some(&socket), &["session", "pause", &session]);
    assert!(paused.status.success(), "{}", said(&paused));
    let kept = within(
        lab.command(
            Some(&socket),
            &[
                "session",
                "answer",
                &session,
                &second,
                "--decline",
                "--no-wait",
                "--json",
            ],
        ),
        Duration::from_secs(60),
    );
    assert_eq!(kept.status.code(), Some(6), "{}", said(&kept));
    let records = json_lines(&kept);
    assert!(
        records
            .iter()
            .any(|r| r["type"] == "waiting" && r["paused"] == true),
        "{records:?}"
    );
    assert_eq!(lab.outcomes(), [], "the paused turn has not gone on");

    let failed = within(
        lab.command(Some(&socket), &["session", "resume", &session, "--json"]),
        Duration::from_secs(60),
    );
    assert_eq!(failed.status.code(), Some(7), "{}", said(&failed));
    let result = json_lines(&failed).pop().expect("a result");
    assert_eq!(result["type"], "result", "{result}");
    assert_eq!(result["outcome"], "FAILED", "{result}");
    assert_eq!(result["exit_code"], 7, "{result}");
    assert!(
        String::from_utf8_lossy(&failed.stderr).contains("the request was malformed here"),
        "{}",
        said(&failed)
    );
    drop(_daemon);

    // In process, the same flags: the turn it resumes ends the command.
    let repo = lab.repo();
    let asks = lab.script("ask.json", &[ask("1", "Which branch?")]);
    let asked = lab.oath(
        None,
        &[
            "session",
            "prompt",
            &other,
            "go",
            "--no-wait",
            "--json",
            "--workspace",
            &repo,
            "--model-script",
            &asks,
        ],
    );
    assert_eq!(asked.status.code(), Some(6), "{}", said(&asked));
    let first = question(&asked);
    let then = lab.script("then.json", &[answer("basing it on dev")]);
    let done = lab.oath(
        None,
        &[
            "session",
            "answer",
            &other,
            &first,
            "dev",
            "--json",
            "--workspace",
            &repo,
            "--model-script",
            &then,
        ],
    );
    assert_eq!(done.status.code(), Some(0), "{}", said(&done));
    let result = json_lines(&done).pop().expect("a result");
    assert_eq!(result["outcome"], "TURN_COMPLETE", "{result}");
}

// A daemon the user service starts that refuses its configuration exits with
// the table's code for it, which the unit does not restart after; the command
// that asked the user manager to start it reads how the service ended, through
// the same `systemctl`, and ends with 3 too, naming the service and where its
// words are, without waiting out the start. Another status ends it as before,
// with 1. The user manager here is a `systemctl` of the test's own.
#[test]
fn a_service_that_refused_its_configuration_ends_a_turns_command_with_three() {
    use std::os::unix::fs::PermissionsExt as _;
    let lab = Lab::new();
    for sub in ["home", "share", "bin"] {
        std::fs::create_dir_all(lab.path(sub)).unwrap();
    }
    let script = lab.script("never.json", &[answer("never")]);
    std::fs::write(
        lab.path("config/oath/models.toml"),
        format!(
            "schema_version = 1\n[models.plain]\nfamily = \"scripted\"\nversion = \"1\"\n\
             context_limit = 128000\noutput_limit = 8192\n\
             [deployments.here]\nmodel = \"plain\"\nprovider = \"scripted\"\n\
             script = \"{script}\"\n"
        ),
    )
    .unwrap();
    let asked = lab.path("systemctl-asked");
    let systemctl = lab.path("bin/systemctl");
    let person = |status: u8| {
        std::fs::write(
            &systemctl,
            format!(
                "#!/bin/sh\necho \"$@\" >> '{}'\ncase \"$2\" in\n  start) exit 0 ;;\n  \
                 show) printf 'ActiveState=failed\\nExecMainStatus={status}\\nResult=exit-code\\n' ;;\n  \
                 *) exit 1 ;;\nesac\n",
                asked.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_oath"));
        command
            .env_clear()
            .env(oath_runtime::disk::AMPLE_FOR_TESTS_VARIABLE, "1")
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", lab.path("bin").display()),
            )
            .env("HOME", lab.path("home"))
            .env("XDG_CONFIG_HOME", lab.path("config"))
            .env("XDG_DATA_HOME", lab.path("share"))
            .env("XDG_RUNTIME_DIR", lab.path("run"))
            .env("XDG_STATE_HOME", lab.path("state"))
            .current_dir(lab.path("repo"))
            .stdin(Stdio::null());
        command
    };
    let installed = person(0)
        .args(["daemon", "install-service"])
        .output()
        .unwrap();
    assert!(installed.status.success(), "{}", said(&installed));
    let unit =
        std::fs::read_to_string(oath_daemon::service::unit_path(&lab.path("config"))).unwrap();
    assert!(
        unit.lines().any(|l| l == "RestartPreventExitStatus=3"),
        "{unit}"
    );
    let session = "session_01a1c4c4-080a-7af0-844c-7f2a25127fd1";

    let started = Instant::now();
    let mut prompt = person(3);
    prompt.args(["session", "prompt", session, "hello"]);
    let refused = within(prompt, Duration::from_secs(50));
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "the start was not waited out"
    );
    assert_eq!(refused.status.code(), Some(3), "{}", said(&refused));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains(&format!(
            "the user service {} stopped before serving",
            oath_daemon::service::UNIT
        )) && stderr.contains(&format!(
            "journalctl --user -u {}",
            oath_daemon::service::UNIT
        )),
        "{stderr}"
    );
    let asks = std::fs::read_to_string(&asked).unwrap();
    assert!(
        asks.lines().next() == Some(&format!("--user start {}", oath_daemon::service::UNIT))
            && asks.lines().any(|l| l
                == format!(
                    "--user show -p ActiveState,ExecMainStatus,Result {}",
                    oath_daemon::service::UNIT
                )),
        "{asks}"
    );

    // Any other status is no configuration's: 1, as before.
    let mut prompt = person(1);
    prompt.args(["session", "prompt", session, "hello"]);
    let failed = within(prompt, Duration::from_secs(50));
    assert_eq!(failed.status.code(), Some(1), "{}", said(&failed));
    assert!(
        oath_daemon::HostRecord::read(&lab.path("share/oath")).is_none(),
        "no daemon was started from the binary"
    );
}

/// A script of forty reads of distinct files, then an answer: a turn that
/// makes progress at every step, so only a call bound stops it before the
/// answer.
fn forty_reads(lab: &Lab) -> String {
    for i in 0..40 {
        std::fs::write(
            lab.path(&format!("repo/f{i}.txt")),
            format!("content {i}\n"),
        )
        .unwrap();
    }
    let mut turns: Vec<serde_json::Value> = (0..40)
        .map(|i| {
            serde_json::json!({
                "kind": "RESPOND", "finish_reason": "TOOL_CALL",
                "items": [{ "kind": "TOOL_CALL", "call_id": i.to_string(), "name": "inspect.file",
                            "arguments": serde_json::json!({ "path": format!("f{i}.txt") })
                                .to_string() }]
            })
        })
        .collect();
    turns.push(answer("read them all"));
    lab.script("reads.json", &turns)
}

/// How many model calls the store records.
fn model_calls(lab: &Lab) -> usize {
    lab.events()
        .into_iter()
        .filter(|e| matches!(e, DomainEvent::InferenceInvocationStarted(_)))
        .count()
}

// A detached prompt's turn, which no person is known to watch, is admitted
// unattended and stops at `[turn.unattended]`'s sixteen model calls, its ending
// naming the key, where one ran forty-one to completion before.
#[test]
fn a_detached_prompt_through_a_daemon_runs_within_turn_unattended() {
    let lab = Lab::new();
    let session = lab.session();
    let script = forty_reads(&lab);
    let (_daemon, socket) = lab.daemon(&script);
    let detached = lab.oath(
        Some(&socket),
        &["session", "prompt", &session, "read every file", "--detach"],
    );
    assert!(detached.status.success(), "{}", said(&detached));
    let deadline = Instant::now() + Duration::from_secs(120);
    while lab.outcomes().is_empty() {
        assert!(Instant::now() < deadline, "the turn never ended");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(lab.outcomes(), [LoopOutcome::BudgetExhausted]);
    assert_eq!(model_calls(&lab), 16, "[turn.unattended]'s sixteen");
    let events = lab.events();
    let started = events
        .iter()
        .find_map(|e| match e {
            DomainEvent::TurnStarted(started) => Some(started.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        started.intent,
        Some(oath_core::session::TurnIntent::Unattended),
        "recorded as the request declared it"
    );
    let ending = events
        .iter()
        .find_map(|e| match e {
            DomainEvent::TurnCompleted(done) => done.ending.clone(),
            _ => None,
        })
        .expect("why it stopped");
    assert!(
        ending.detail.contains("this turn ran unattended")
            && ending
                .detail
                .contains("`[turn.unattended] max_model_calls`"),
        "{}",
        ending.detail
    );
    // `oath session show` says what it was admitted with and spent.
    let shown = lab.oath(Some(&socket), &["session", "show", &session]);
    assert!(shown.status.success(), "{}", said(&shown));
    assert!(
        said(&shown).contains(
            "limits    unattended latest turn, 16 of 16 model calls, 16 of 64 tool calls"
        ),
        "{}",
        said(&shown)
    );
}

// The same, `oath session prompt` waiting for its turn through a daemon:
// every headless form is unattended, and the command ends with `9`, a budget
// ran out, saying which key raises it.
#[test]
fn a_prompt_that_waits_through_a_daemon_is_unattended_and_ends_with_nine() {
    let lab = Lab::new();
    let session = lab.session();
    let script = forty_reads(&lab);
    let (_daemon, socket) = lab.daemon(&script);
    let waited = lab.oath(
        Some(&socket),
        &["session", "prompt", &session, "read every file"],
    );
    assert_eq!(waited.status.code(), Some(9), "{}", said(&waited));
    assert!(
        said(&waited).contains("`[turn.unattended] max_model_calls`"),
        "{}",
        said(&waited)
    );
    assert_eq!(model_calls(&lab), 16);
}

// And in process, a headless command being its own host.
#[test]
fn a_prompt_in_process_is_unattended_and_ends_with_nine() {
    let lab = Lab::new();
    let session = lab.session();
    let script = forty_reads(&lab);
    let repo = lab.repo();
    let ran = lab.oath(
        None,
        &[
            "session",
            "prompt",
            &session,
            "read every file",
            "--workspace",
            &repo,
            "--model-script",
            &script,
        ],
    );
    assert_eq!(ran.status.code(), Some(9), "{}", said(&ran));
    assert!(
        said(&ran).contains("`[turn.unattended] max_model_calls`"),
        "{}",
        said(&ran)
    );
    assert_eq!(model_calls(&lab), 16);
}

// `--attach` gives a file with a prompt, in process and through a daemon alike: read as the
// person who runs it, named on standard error, recorded with their message. One that looks
// like it holds a secret, with nobody at a terminal to ask, is refused saying what gives it,
// and nothing is sent.
#[test]
fn a_file_is_given_with_a_prompt_from_the_command_line() {
    let lab = Lab::new();
    let script = lab.script("s.json", &[answer("one"), answer("two"), answer("three")]);
    let notes = lab.path("notes.txt");
    std::fs::write(&notes, "ask for less\n").unwrap();
    let secret = lab.path("id_rsa");
    std::fs::write(&secret, "a key\n").unwrap();
    let session = lab.session();
    let model = ["--model-script", script.as_str()];
    let repo = lab.repo();
    let here = ["--workspace", repo.as_str()];
    let given = |path: &Path| path.display().to_string();
    let prompt = |socket: Option<&Path>, more: &[&str]| {
        let mut arguments = vec!["session", "prompt", &session, "read it"];
        arguments.extend_from_slice(more);
        if socket.is_none() {
            arguments.extend_from_slice(&model);
            arguments.extend_from_slice(&here);
        }
        let command = lab.command(socket, &arguments);
        // A session of its own has no terminal to ask at.
        let mut apart = Command::new("setsid");
        apart
            .arg("--wait")
            .arg(command.get_program())
            .args(command.get_args())
            .stdin(Stdio::null());
        for (name, value) in command.get_envs() {
            match value {
                Some(value) => apart.env(name, value),
                None => apart.env_remove(name),
            };
        }
        apart.output().expect("run oath")
    };
    let (named, held) = (given(&notes), given(&secret));
    let output = prompt(None, &["--attach", &named]);
    assert!(output.status.success(), "{}", said(&output));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("attached notes.txt, text, 1 line, 13 bytes"),
        "{}",
        said(&output)
    );
    let (_daemon, socket) = lab.daemon(&script);
    let refused = prompt(Some(&socket), &["--attach", &named, "--attach", &held]);
    assert_eq!(refused.status.code(), Some(2), "{}", said(&refused));
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("--attach-anyway"),
        "{}",
        said(&refused)
    );
    let output = prompt(
        Some(&socket),
        &["--attach", &named, "--attach", &held, "--attach-anyway"],
    );
    assert!(output.status.success(), "{}", said(&output));
    let messages: Vec<Vec<String>> = lab
        .events()
        .into_iter()
        .filter_map(|event| match event {
            DomainEvent::UserMessageReceived(message) => {
                Some(message.files.into_iter().map(|file| file.name).collect())
            }
            _ => None,
        })
        .collect();
    assert_eq!(messages, [vec!["notes.txt"], vec!["notes.txt", "id_rsa"]]);
}

// In process too, `--json` writes each event as it is recorded and not once the turn has ended: a
// program that reads them sees what the turn is at, and could stop it. Each is written once, in
// order, and the result comes last.
#[test]
fn in_process_the_json_of_a_turn_comes_as_it_goes() {
    use std::io::BufRead as _;

    let lab = Lab::new();
    std::fs::write(
        lab.path("config/oath/policies/ask.toml"),
        "schema_version = 1\n",
    )
    .unwrap();
    let session = lab.session();
    let waits = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                    "arguments": serde_json::json!({ "argv": ["/bin/sh", "-c",
                        "while [ ! -e go ]; do sleep 0.05; done; echo went"] }).to_string() }]
    });
    let script = lab.script("waits.json", &[waits, answer("it went")]);
    let mut prompting = Started::new(
        lab.command(
            None,
            &[
                "session",
                "prompt",
                &session,
                "wait for it",
                "--in-process",
                "--json",
                "--workspace",
                &lab.repo(),
                "--model-script",
                &script,
            ],
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap(),
    );
    let lines = std::io::BufReader::new(prompting.child().stdout.take().unwrap()).lines();
    let mut records: Vec<serde_json::Value> = Vec::new();
    for line in lines {
        let record: serde_json::Value = serde_json::from_str(&line.unwrap()).expect("JSON alone");
        if record["event"] == "tool.call.requested" {
            // The command waits for this, so the turn has not ended.
            std::fs::write(lab.path("repo/go"), "").unwrap();
        }
        records.push(record);
    }
    assert!(prompting.child().wait().unwrap().success());
    assert!(lab.path("repo/go").exists(), "{records:?}");
    let result = records.pop().unwrap();
    assert_eq!(result["type"], "result", "{result}");
    assert_eq!(result["outcome"], "TURN_COMPLETE", "{result}");
    let at: Vec<u64> = records
        .iter()
        .map(|record| {
            let cursor = record["cursor"].as_str().unwrap();
            cursor.rsplit('_').next().unwrap().parse().unwrap()
        })
        .collect();
    assert!(at.windows(2).all(|two| two[0] < two[1]), "{at:?}");
    for event in [
        "session.user_message.received",
        "turn.started",
        "turn.completed",
    ] {
        let told = records.iter().filter(|one| one["event"] == event).count();
        assert_eq!(told, 1, "{event}: {records:?}");
    }
}

// A worker that goes on before the turn that waits for it has frames of its own, and they are not
// taken for the turn's: every frame of the turn a resume goes on with is written, its beginning
// among them.
#[test]
fn a_resume_that_sets_a_worker_going_first_writes_the_turn_that_waited_whole() {
    let lab = Lab::new();
    let session = lab.session();
    let delegate = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "agents.delegate",
                    "arguments": serde_json::json!({
                        "profile": "implementer", "objective": "run it",
                        "budget": { "max_calls": 6 },
                        "success_criteria": ["it ran"] }).to_string() }]
    });
    let join = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "2", "name": "agents.join",
                    "arguments": "{}" }]
    });
    let run = |arguments: &[&str]| within(lab.command(None, arguments), Duration::from_secs(120));
    let first = lab.script("first.json", &[delegate, join, exec()]);
    let repo = lab.repo();
    let waited = run(&[
        "session",
        "prompt",
        &session,
        "have it run",
        "--in-process",
        "--json",
        "--no-wait",
        "--workspace",
        &repo,
        "--model-script",
        &first,
    ]);
    // The turn waits for its worker, and the worker for its person.
    assert_eq!(waited.status.code(), Some(0), "{}", said(&waited));
    assert_eq!(json_lines(&waited).last().unwrap()["outcome"], "WAITING");
    let approval = {
        let db =
            oath_store::Database::open(oath_store::DatabaseConfig::new(lab.path("data/state.db")))
                .unwrap();
        let pending =
            oath_store::repository::approval::list_pending(&db.reader().unwrap()).unwrap();
        pending[0].id.to_string()
    };
    let resolved = lab.oath(None, &["approval", "resolve", &approval, "once"]);
    assert!(resolved.status.success(), "{}", said(&resolved));
    let then = lab.script(
        "then.json",
        &[answer("it ran"), answer("all done"), answer("more")],
    );
    let went = run(&[
        "session",
        "resume",
        &session,
        "--in-process",
        "--json",
        "--workspace",
        &repo,
        "--model-script",
        &then,
    ]);
    let records = json_lines(&went);
    let of = |event: &str| records.iter().filter(|one| one["event"] == event).count();
    assert_eq!(of("turn.started"), 1, "{records:?}");
    assert!(
        records
            .iter()
            .any(|one| one["data"]["tool_name"] == "agents.delegate"),
        "{records:?}"
    );
    assert!(
        !records.iter().any(|one| one["data"]["tool_name"] == "exec"),
        "a worker's are not the turn's: {records:?}"
    );
}
