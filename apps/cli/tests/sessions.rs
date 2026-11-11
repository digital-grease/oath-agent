//! Continuing where one was, through the installed executable: `oath` in a
//! folder opens the shell on the folder's latest active session, or starts one
//! only at the person's first prompt; `last` and a short id name a session, an
//! approval and an operation; listings show each objective and say when a
//! folder filter applies; a session that cannot be read is listed as such
//! without stopping the rest.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A data directory, two folders a session may work in and a third with
/// none, and the person's empty configuration.
struct Lab {
    dir: crate::scratch::Scratch,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in [
            "data",
            "ws",
            "other",
            "empty",
            "run",
            "state",
            "config/oath",
        ] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        std::fs::write(dir.path().join("m.json"), SCRIPT).unwrap();
        Self { dir }
    }

    /// A folder of the lab, canonical as roots are judged.
    fn path(&self, sub: &str) -> PathBuf {
        std::fs::canonicalize(self.dir.path()).unwrap().join(sub)
    }

    fn folder(&self, sub: &str) -> String {
        self.path(sub).display().to_string()
    }

    fn socket(&self) -> PathBuf {
        self.path("run/s")
    }

    /// `oath` in `folder`, through the lab's daemon when `daemon`.
    fn command(&self, folder: &str, daemon: bool, arguments: &[&str]) -> Command {
        let mut command = crate::scratch::oath_command();
        command
            .arg("--data-dir")
            .arg(self.path("data"))
            .current_dir(self.path(folder))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .stdin(Stdio::null());
        if daemon {
            command.arg("--socket").arg(self.socket());
        }
        command.args(arguments);
        command
    }

    fn oath(&self, folder: &str, daemon: bool, arguments: &[&str]) -> Output {
        self.command(folder, daemon, arguments)
            .output()
            .expect("run oath")
    }

    fn succeed(&self, folder: &str, daemon: bool, arguments: &[&str]) -> String {
        let output = self.oath(folder, daemon, arguments);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(
            output.status.success(),
            "{arguments:?} failed:\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        stdout
    }

    /// A daemon serving the lab's data directory, its model the script.
    fn daemon(&self, script: &Path) -> crate::scratch::Started {
        let daemon = crate::scratch::Started::new(
            self.command(
                "ws",
                true,
                &[
                    "daemon",
                    "run",
                    "--workspace",
                    &self.folder("ws"),
                    "--model-script",
                    &script.display().to_string(),
                ],
            )
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the daemon"),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !self.socket().exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the daemon never bound its socket"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        daemon
    }

    /// `oath` in `folder` as a person at its shell: `typed` written, then,
    /// once `until` is drawn, `:quit`.
    fn shell(&self, folder: &str, arguments: &[&str], typed: &str, until: &str) -> String {
        let mut child = crate::scratch::Started::new(
            self.command(folder, true, arguments)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("run oath"),
        );
        let mut stdin = child.child().stdin.take().expect("stdin");
        stdin.write_all(typed.as_bytes()).unwrap();
        let mut stdout = child.child().stdout.take().expect("stdout");
        let (found_tx, found_rx) = std::sync::mpsc::channel();
        let needle = until.to_owned();
        let reader = std::thread::spawn(move || {
            let mut seen = Vec::new();
            let mut byte = [0u8; 1];
            let mut told = false;
            while std::io::Read::read(&mut stdout, &mut byte).unwrap_or(0) == 1 {
                seen.push(byte[0]);
                if !told && String::from_utf8_lossy(&seen).contains(&needle) {
                    told = true;
                    let _ = found_tx.send(());
                }
            }
            String::from_utf8_lossy(&seen).into_owned()
        });
        let found = found_rx.recv_timeout(std::time::Duration::from_secs(60));
        let _ = stdin.write_all(b":quit\n");
        drop(stdin);
        let output = child.wait_with_output();
        let drawn = reader.join().expect("the reader finished");
        assert!(
            found.is_ok(),
            "the shell never drew {until:?}:\n{drawn}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.status.success(),
            "the shell failed:\n{drawn}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        drawn
    }
}

impl Lab {
    /// `oath` in `folder` leaves on `:quit` while its input stays open.
    fn leaves_on_quit(&self, folder: &str) {
        let mut child = crate::scratch::Started::new(
            self.command(folder, true, &[])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("run oath"),
        );
        let mut stdin = child.child().stdin.take().expect("stdin");
        stdin.write_all(b":quit\n").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if let Some(status) = child.child().try_wait().unwrap() {
                assert!(status.success(), "{status}");
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "`:quit` did not leave the shell"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        drop(stdin);
    }
}

const SCRIPT: &str = r#"{
  "turns": [
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "the build is fixed" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "answered again" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "and again" }] }
  ]
}"#;

/// The short id of a session's full identity as printed.
fn short(session: &str) -> &str {
    &session[session.len() - oath_core::ids::SHORT_ID_DIGITS..]
}

// `oath` in a folder with no session records nothing until the first prompt,
// which makes one there, its objective; opened again it continues that session
// with a recap of the last exchange; `--new` starts none until its own first
// prompt.
#[test]
fn oath_in_a_folder_starts_no_session_until_a_prompt_and_then_opens_it() {
    let lab = Lab::new();
    let _daemon = lab.daemon(&lab.path("m.json"));
    // A folder other than the daemon's own, where its sessions are made.
    let ws = lab.folder("other");

    // `:quit` leaves at once, its input still open.
    lab.leaves_on_quit("other");
    let left = lab.shell("other", &[], ":sessions\n", "no session in");
    assert!(
        left.contains(&format!(
            "no session opened in {ws}; your first prompt starts one"
        )),
        "{left}"
    );
    let listed = lab.succeed("other", true, &["session", "list", "--all"]);
    assert_eq!(
        listed.trim(),
        "no sessions",
        "opened and closed, nothing recorded"
    );

    let started = lab.shell("other", &[], "fix the build\n", "the build is fixed");
    assert!(started.contains("started in"), "{started}");
    let listed = lab.succeed("other", true, &["session", "list"]);
    assert!(
        listed.starts_with(&format!("in {ws}; `--all` for every folder\n")),
        "{listed}"
    );
    let row = listed.lines().nth(1).unwrap_or_else(|| panic!("{listed}"));
    assert!(
        row.contains("ACTIVE") && row.ends_with(&format!("{ws}  fix the build")),
        "{row}"
    );
    let id = row.split_whitespace().next().unwrap().to_owned();
    assert!(
        started.contains(&format!("session …{id} started in {ws}")),
        "{started}"
    );

    // Opened again: the same session, the last exchange recapped, and no
    // replay of the history line by line.
    let opened = lab.shell("other", &[], "", "(caught up");
    assert!(
        opened.starts_with(&format!("session …{id} in {ws}\n")),
        "{opened}"
    );
    let recap = opened
        .split("(the last exchange)\n")
        .nth(1)
        .unwrap_or_else(|| panic!("no recap: {opened}"));
    assert!(recap.starts_with("> fix the build\n"), "{opened}");
    assert!(recap.contains("the build is fixed"), "{opened}");
    assert!(!opened.contains("turn.started"), "{opened}");

    // `--new`, whatever exists: nothing until its own first prompt.
    let fresh = lab.shell("other", &["--new"], ":show x\n", "no session here yet");
    assert!(
        fresh.contains(&format!(
            "no session opened in {ws}, 1 more here: `:sessions`"
        )),
        "{fresh}"
    );
    let listed = lab.succeed("other", true, &["session", "list"]);
    assert_eq!(listed.lines().count(), 2, "{listed}");

    // A long first prompt: the objective is its first 200 characters, the
    // turn is given it whole.
    let long = format!("{} end", "word ".repeat(60));
    let made = lab.shell("other", &["--new"], &format!("{long}\n"), "answered again");
    assert!(made.contains(&format!("> {long}")), "{made}");
    let shown = lab.succeed("other", true, &["session", "show", "last"]);
    let objective = shown
        .lines()
        .find_map(|line| line.strip_prefix("objective "))
        .unwrap_or_else(|| panic!("{shown}"));
    assert_eq!(objective.trim(), long[..200].trim(), "{shown}");
}

// A session opened again shows its last exchange once, as its recap, and
// nothing before it: what the attach replays to make the recap is held until it
// is caught up, never drawn as it arrives.
#[test]
fn a_reopened_sessions_replay_is_held_and_its_last_exchange_shown_once() {
    let lab = Lab::new();
    let _daemon = lab.daemon(&lab.path("m.json"));
    lab.shell("other", &[], "fix the build\n", "the build is fixed");
    let continued = lab.shell("other", &[], "and the tests\n", "answered again");
    assert!(continued.contains("> and the tests"), "{continued}");

    let opened = lab.shell("other", &[], "", "(caught up");
    let recap = opened
        .split("(the last exchange)\n")
        .nth(1)
        .unwrap_or_else(|| panic!("no recap: {opened}"));
    assert!(recap.starts_with("> and the tests\n"), "{opened}");
    assert_eq!(
        opened.matches("answered again").count(),
        1,
        "the last answer once: {opened}"
    );
    assert_eq!(
        opened.matches("> and the tests").count(),
        1,
        "the last prompt once: {opened}"
    );
    assert!(
        !opened.contains("the build is fixed"),
        "no earlier exchange: {opened}"
    );
}

// `last` names the newest session by last activity in the current folder, a
// short id names its session, `oath <session>` opens it; a listing in a folder
// with sessions is that folder's and says so, elsewhere every folder's; and
// listing calls no model.
#[test]
fn last_and_short_ids_name_sessions_and_a_listing_says_its_folder() {
    let lab = Lab::new();
    let _daemon = lab.daemon(&lab.path("m.json"));
    let (ws, other) = (lab.folder("ws"), lab.folder("other"));
    let new = |objective: &str, folder: &str| {
        lab.succeed(
            "ws",
            true,
            &[
                "session",
                "new",
                "--objective",
                objective,
                "--workspace",
                folder,
            ],
        )
        .trim()
        .to_owned()
    };
    let first = new("the first", &ws);
    let elsewhere = new("another folder's", &other);
    let second = new("the second", &ws);

    let shown = lab.succeed("ws", true, &["session", "show", "last"]);
    assert!(
        shown.starts_with(&format!("session   {second}\n")),
        "{shown}"
    );
    let shown = lab.succeed("other", true, &["session", "show", "last"]);
    assert!(
        shown.starts_with(&format!("session   {elsewhere}\n")),
        "{shown}"
    );
    for named in [
        short(&first),
        &first[first.len() - 6..],
        &first["session_".len()..],
    ] {
        let shown = lab.succeed("empty", true, &["session", "show", named]);
        assert!(
            shown.starts_with(&format!("session   {first}\n")),
            "{named}: {shown}"
        );
    }
    let refused = lab.oath("empty", true, &["session", "show", "last"]);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("`last` names no session"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );

    // `oath <session>` opens that one, from any folder.
    let opened = lab.shell("empty", &[short(&elsewhere)], "", "(caught up");
    assert!(
        opened.starts_with(&format!("session …{} in {other}\n", short(&elsewhere))),
        "{opened}"
    );

    let here = lab.succeed("ws", true, &["session", "list"]);
    assert!(
        here.starts_with(&format!("in {ws}; `--all` for every folder\n")),
        "{here}"
    );
    assert!(
        here.contains("the first") && here.contains("the second"),
        "{here}"
    );
    assert!(!here.contains(short(&elsewhere)), "{here}");
    for every in [
        lab.succeed("empty", true, &["session", "list"]),
        lab.succeed("ws", true, &["session", "list", "--all"]),
    ] {
        assert!(!every.starts_with("in "), "{every}");
        assert_eq!(every.lines().count(), 3, "{every}");
        assert!(every.contains("another folder's"), "{every}");
    }

    // No model was called for any of it.
    let events = lab.succeed("ws", false, &["events", "--limit", "1000"]);
    assert!(events.contains("session.created"), "{events}");
    assert!(!events.contains("inference.invocation."), "{events}");
}

// A session's last activity is its turns' as well as its record's, so `last`
// follows the session that last worked, not the one made last; and a short id
// names an archived session too.
#[test]
fn last_follows_the_session_that_last_worked_and_names_an_archived_one() {
    let lab = Lab::new();
    let ws = lab.folder("ws");
    let script = lab.path("m.json").display().to_string();
    let new = |objective: &str| {
        lab.succeed(
            "ws",
            false,
            &[
                "session",
                "new",
                "--objective",
                objective,
                "--workspace",
                &ws,
            ],
        )
        .trim()
        .to_owned()
    };
    let older = new("made first");
    let newer = new("made second");
    let last = |at: &str| {
        let shown = lab.succeed(at, false, &["session", "show", "last"]);
        shown
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("session   "))
            .unwrap_or_else(|| panic!("{shown}"))
            .to_owned()
    };
    assert_eq!(last("ws"), newer);
    lab.succeed(
        "ws",
        false,
        &[
            "session",
            "prompt",
            short(&older),
            "go on",
            "--workspace",
            &ws,
            "--model-script",
            &script,
        ],
    );
    assert_eq!(last("ws"), older, "the session that last worked");

    let run = |verb: &str, named: &str| {
        lab.succeed(
            "ws",
            false,
            &[
                "session",
                verb,
                named,
                "--workspace",
                &ws,
                "--model-script",
                &script,
            ],
        )
    };
    run("archive", short(&newer));
    let listed = lab.succeed("ws", false, &["session", "list"]);
    assert!(!listed.contains(short(&newer)), "{listed}");
    let unarchived = run("unarchive", short(&newer));
    assert!(unarchived.contains("unarchived"), "{unarchived}");
}

// A session whose records cannot be read is listed as such, and the listing
// goes on to the rest.
#[test]
fn a_session_whose_records_cannot_be_read_is_listed_unreadable_with_the_rest() {
    let lab = Lab::new();
    let ws = lab.folder("ws");
    let new = |objective: &str| {
        lab.succeed(
            "ws",
            false,
            &[
                "session",
                "new",
                "--objective",
                objective,
                "--workspace",
                &ws,
            ],
        )
        .trim()
        .to_owned()
    };
    let damaged = new("to be damaged");
    let whole = new("still whole");
    let store =
        rusqlite::Connection::open(oath_store::paths::database_path(&lab.path("data"))).unwrap();
    store
        .execute(
            "UPDATE sessions SET current_task_id = 'not-a-task' WHERE id = ?1",
            [&damaged],
        )
        .unwrap();
    drop(store);

    for listed in [
        lab.succeed("ws", false, &["session", "list"]),
        lab.succeed("empty", false, &["session", "list"]),
    ] {
        let row = |id: &str| {
            listed
                .lines()
                .find(|line| line.starts_with(short(id)))
                .unwrap_or_else(|| panic!("{id} is not listed: {listed}"))
                .to_owned()
        };
        assert!(row(&damaged).contains("unreadable: "), "{listed}");
        assert!(!row(&damaged).contains("to be damaged"), "{listed}");
        assert!(
            row(&whole).ends_with(&format!("{ws}  still whole")),
            "{listed}"
        );
    }
}

// An approval is named by its short id among the pending approvals of the
// sessions the command can list, from the store and through the daemon; once no
// longer pending only its full identity names it; an operation's short id is
// resolved against `oath operation list`.
#[test]
fn an_approval_and_an_operation_are_named_by_their_short_ids() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.path("config/oath/policies")).unwrap();
    std::fs::write(
        lab.path("config/oath/policies/ask.toml"),
        "schema_version = 1\n[[rule]]\neffect = \"require_approval\"\n\
         capability = \"process.exec\"\n",
    )
    .unwrap();
    let exec = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                    "arguments": serde_json::json!({ "argv": ["true"] }).to_string() }]
    });
    let done = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": "done" }]
    });
    let script = lab.path("exec.json");
    std::fs::write(
        &script,
        serde_json::json!({ "turns": [exec, done] }).to_string(),
    )
    .unwrap();
    let ws = lab.folder("ws");
    let session = lab.succeed(
        "ws",
        false,
        &[
            "session",
            "new",
            "--objective",
            "run it",
            "--workspace",
            &ws,
        ],
    );
    let session = session.trim();
    let waited = lab.succeed(
        "ws",
        false,
        &[
            "session",
            "prompt",
            session,
            "run it",
            "--workspace",
            &ws,
            "--model-script",
            &script.display().to_string(),
        ],
    );
    assert!(waited.contains("Waiting"), "{waited}");
    let shown = lab.succeed("ws", false, &["session", "show", session]);
    let approval = shown
        .lines()
        .find_map(|line| line.strip_prefix("approval  "))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("no question: {shown}"))
        .to_owned();

    let from_store = lab.succeed("empty", false, &["approval", "show", short(&approval)]);
    assert!(
        from_store.starts_with(&format!("approval  {approval} ")),
        "{from_store}"
    );
    let none = lab.oath("empty", false, &["approval", "show", "000000"]);
    assert!(
        String::from_utf8_lossy(&none.stderr).contains("names no approval"),
        "{}",
        String::from_utf8_lossy(&none.stderr)
    );

    let _daemon = lab.daemon(&script);
    let through = lab.succeed("empty", true, &["approval", "show", short(&approval)]);
    assert_eq!(through, from_store);
    let denied = lab.succeed(
        "empty",
        true,
        &["approval", "resolve", short(&approval), "deny"],
    );
    assert!(denied.contains("denied"), "{denied}");
    // No longer pending: its short id names nothing, its identity still
    // names it.
    let gone = lab.oath("empty", true, &["approval", "show", short(&approval)]);
    assert!(!gone.status.success());
    assert!(
        String::from_utf8_lossy(&gone.stderr).contains("names no approval"),
        "{}",
        String::from_utf8_lossy(&gone.stderr)
    );
    lab.succeed("empty", true, &["approval", "show", &approval]);

    let unsettled = lab.oath(
        "empty",
        true,
        &["operation", "resolve", "abcdef", "--happened"],
    );
    assert!(!unsettled.status.success());
    assert!(
        String::from_utf8_lossy(&unsettled.stderr).contains("names no operation"),
        "{}",
        String::from_utf8_lossy(&unsettled.stderr)
    );
}

// Bare `oath` with no deployment declared refuses before anything, naming where
// the host looked and `oath setup`, recording nothing and starting no daemon.
#[test]
fn bare_oath_with_nothing_configured_refuses_and_records_nothing() {
    let lab = Lab::new();
    let refused = lab
        .command("ws", false, &[])
        .env_remove(oath_runtime::first_run::UNCONFIGURED_FOR_TESTS_VARIABLE)
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(
        said.contains("oath setup") && said.contains("models.toml"),
        "{said}"
    );
    assert!(!said.contains("started a daemon"), "{said}");
    assert!(oath_daemon::HostRecord::read(&lab.path("data")).is_none());
    let listed = lab.succeed("ws", false, &["session", "list", "--all"]);
    assert_eq!(listed.trim(), "no sessions");
}
