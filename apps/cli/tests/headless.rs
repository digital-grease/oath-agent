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
struct Lab {
    dir: crate::scratch::Scratch,
}

impl Lab {
    fn new() -> Self {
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

    fn path(&self, sub: &str) -> PathBuf {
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

    fn oath(&self, socket: Option<&Path>, arguments: &[&str]) -> Output {
        self.command(socket, arguments).output().expect("run oath")
    }

    fn script(&self, name: &str, turns: &[serde_json::Value]) -> String {
        let path = self.path(name);
        std::fs::write(&path, serde_json::json!({ "turns": turns }).to_string()).unwrap();
        path.display().to_string()
    }

    /// A session, made in process before any daemon serves.
    fn session(&self) -> String {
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

    fn events(&self) -> Vec<DomainEvent> {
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
