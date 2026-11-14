//! `oath session restore-points`, `undo` and `redo` through the installed
//! executable, in process and through a daemon
//! (the milestone's): the listing, the plan printed before anything is made,
//! the exact command printed where there is no terminal to ask at, `--yes`, a
//! stale plan refused, the session the conversation continues in printed and
//! listed, a prompt to the archived original refused naming it, the redo, and
//! every printed path revealed. Each command is its own process, its standard
//! input no terminal.

use std::path::Path;
use std::process::{Output, Stdio};

use serde_json::json;

/// A turn that makes `made.txt` and a file whose name holds a character no
/// person can see, then answers.
fn making() -> String {
    let create = |path: &str, content: &str| {
        json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL",
                "items": [{ "kind": "TOOL_CALL", "call_id": path, "name": "patch",
                            "arguments": json!({ "path": path, "operations": [
                                { "op": "CREATE_FILE", "content": content }] }).to_string() }] })
    };
    json!({ "turns": [
        create("made.txt", "made\n"),
        create(HIDDEN_NAME, "hidden\n"),
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "made" }] },
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "a later answer" }] }
    ], "structured_output": true })
    .to_string()
}

/// A name that reads, at a terminal, as something it is not.
const HIDDEN_NAME: &str = "evil\u{202E}dm.txt";

fn oath(dir: &Path, arguments: &[&str]) -> Output {
    crate::scratch::oath_command()
        .arg("--data-dir")
        .arg(dir.join("data"))
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_RUNTIME_DIR", dir.join("run"))
        .env("XDG_STATE_HOME", dir.join("state"))
        .stdin(Stdio::null())
        .args(arguments)
        .output()
        .expect("run oath")
}

/// The exact command an undo printed, run as printed: its own
/// `--data-dir` and connection, this test's environment.
fn as_printed(dir: &Path, words: &[String]) -> Output {
    crate::scratch::oath_command()
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_RUNTIME_DIR", dir.join("run"))
        .env("XDG_STATE_HOME", dir.join("state"))
        .stdin(Stdio::null())
        .args(words)
        .output()
        .expect("run oath")
}

fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn succeed(output: Output, what: &str) -> String {
    assert!(output.status.success(), "{what} failed:\n{}", said(&output));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn lab() -> crate::scratch::Scratch {
    let dir = crate::scratch::tempdir().unwrap();
    for sub in ["run", "data", "repo", "state", "config"] {
        std::fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    std::fs::write(dir.path().join("repo/kept.txt"), "the person's own file\n").unwrap();
    std::fs::write(dir.path().join("answers.json"), making()).unwrap();
    dir
}

/// A session of one turn that made two files, in process.
fn one_turn(dir: &Path) -> String {
    let repo = dir.join("repo").display().to_string();
    let script = dir.join("answers.json").display().to_string();
    let session = succeed(
        oath(
            dir,
            &[
                "session",
                "new",
                "--objective",
                "make files",
                "--workspace",
                &repo,
            ],
        ),
        "new",
    )
    .trim()
    .to_owned();
    succeed(
        oath(
            dir,
            &[
                "session",
                "prompt",
                &session,
                "make the files\nboth of them",
                "--workspace",
                &repo,
                "--model-script",
                &script,
            ],
        ),
        "prompt",
    );
    assert!(dir.join("repo/made.txt").exists());
    session
}

/// The line after `nothing was restored; to make this plan, run:`, as
/// words, `oath` dropped.
fn printed_command(stdout: &str) -> Vec<String> {
    let line = stdout
        .lines()
        .skip_while(|line| !line.starts_with("nothing was restored; to make this plan"))
        .nth(1)
        .unwrap_or_else(|| panic!("no command printed:\n{stdout}"));
    let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
    assert_eq!(words[0], "oath", "{line}");
    words[1..].to_vec()
}

/// The session the conversation continues in, as an undo printed it.
fn continues_in(stdout: &str) -> String {
    let line = stdout
        .lines()
        .find(|line| line.starts_with("the conversation continues in session "))
        .unwrap_or_else(|| panic!("no continuation printed:\n{stdout}"));
    line["the conversation continues in session ".len()..]
        .split([';', ','])
        .next()
        .unwrap()
        .trim()
        .to_owned()
}

fn journals(dir: &Path) -> i64 {
    let db = oath_store::Database::open(oath_store::DatabaseConfig::new(
        oath_store::paths::database_path(&dir.join("data")),
    ))
    .unwrap();
    db.reader()
        .unwrap()
        .query_row("SELECT count(*) FROM restore_journals", [], |row| {
            row.get(0)
        })
        .unwrap()
}

// In process, the listing names the turn and the first line of the person's
// words; an undo with no terminal to ask at prints its plan and the exact
// command that makes it, and writes nothing; that command makes it, printing
// the session the conversation continues in, which `oath session list` shows; a
// prompt to the archived original is refused naming it; and every path printed
// is revealed.
#[test]
fn an_undo_prints_its_plan_and_the_command_that_makes_it_and_writes_nothing() {
    let dir = lab();
    let dir = dir.path();
    let repo = dir.join("repo").display().to_string();
    let session = one_turn(dir);

    let listed = succeed(
        oath(
            dir,
            &["session", "restore-points", &session, "--workspace", &repo],
        ),
        "restore-points",
    );
    assert!(listed.contains("#1 "), "{listed}");
    assert!(listed.contains("\"make the files\""), "{listed}");
    assert!(listed.contains("undo reaches back to #1"), "{listed}");

    let shown = succeed(
        oath(dir, &["session", "undo", &session, "--workspace", &repo]),
        "undo",
    );
    assert!(shown.contains("the plan of an undo of turn"), "{shown}");
    assert!(
        shown.contains("RESTORE") && shown.contains("made.txt"),
        "{shown}"
    );
    assert!(shown.contains("type it again"), "told plainly: {shown}");
    assert!(
        !shown.contains('\u{202E}'),
        "a hidden character printed: {shown}"
    );
    assert!(shown.contains("evil\\u{202E}dm.txt"), "{shown}");
    assert!(
        dir.join("repo/made.txt").exists(),
        "a preview writes nothing"
    );
    assert_eq!(journals(dir), 0, "and records no restore");

    let command = printed_command(&shown);
    assert!(command.iter().any(|word| word == "--plan"), "{command:?}");
    assert!(
        command.iter().any(|word| word == "--data-dir"),
        "{command:?}"
    );
    assert!(command.iter().any(|word| word == "--turn"), "{command:?}");
    let made = succeed(as_printed(dir, &command), "the printed command");
    assert!(made.contains("COMPLETED"), "{made}");
    let fork = continues_in(&made);
    assert!(made.contains(&format!("{session} is archived")), "{made}");
    assert!(!dir.join("repo/made.txt").exists(), "put back");
    assert_eq!(
        std::fs::read_to_string(dir.join("repo/kept.txt")).unwrap(),
        "the person's own file\n"
    );

    // A listing names a session by its short id.
    let short = |id: &str| id[id.len() - oath_core::ids::SHORT_ID_DIGITS..].to_owned();
    let sessions = succeed(oath(dir, &["session", "list"]), "list");
    assert!(sessions.contains(&short(&fork)), "{sessions}");
    assert!(
        !sessions.contains(&short(&session)),
        "the original archived: {sessions}"
    );
    let script = dir.join("answers.json").display().to_string();
    let refused = oath(
        dir,
        &[
            "session",
            "prompt",
            &session,
            "go on",
            "--workspace",
            &repo,
            "--model-script",
            &script,
        ],
    );
    assert!(!refused.status.success());
    assert!(said(&refused).contains(&fork), "{}", said(&refused));
    let original = succeed(
        oath(
            dir,
            &["session", "restore-points", &session, "--workspace", &repo],
        ),
        "the original's listing",
    );
    assert!(
        original.contains(&format!("its conversation continues in session {fork}")),
        "{original}"
    );
    assert!(original.contains("undone by restore"), "{original}");

    // Unarchived by the person, the original's only turn is undone already
    // and no undo continues in it: neither is offered again.
    succeed(
        oath(
            dir,
            &["session", "unarchive", &session, "--workspace", &repo],
        ),
        "unarchive",
    );
    let again = oath(dir, &["session", "undo", &session, "--workspace", &repo]);
    assert!(!again.status.success());
    assert!(said(&again).contains("no turn to undo"), "{}", said(&again));
    let redo = oath(dir, &["session", "redo", &session, "--workspace", &repo]);
    assert!(!redo.status.success());
    assert!(said(&redo).contains("no undo to redo"), "{}", said(&redo));
}

// Step 2: a plan's digest made after the folder changed since it is refused,
// nothing restored; `--yes` makes the plan it prints, a path named to overwrite
// put back; and a redo named by the archived original is asked of the session
// that continues it, bringing the original back.
#[test]
fn a_stale_plan_is_refused_and_yes_makes_the_plan_printed() {
    let dir = lab();
    let dir = dir.path();
    let repo = dir.join("repo").display().to_string();
    let session = one_turn(dir);
    let shown = succeed(
        oath(dir, &["session", "undo", &session, "--workspace", &repo]),
        "undo",
    );
    let command = printed_command(&shown);
    // A path named in the printed command is revealed and quoted, never
    // printed raw.
    let named = succeed(
        oath(
            dir,
            &[
                "session",
                "undo",
                &session,
                "--leave",
                HIDDEN_NAME,
                "--workspace",
                &repo,
            ],
        ),
        "undo --leave",
    );
    assert!(!named.contains('\u{202E}'), "{named}");
    // The escape's backslash outside the quotes, as every shell, `fish`
    // among them, reads it (`oath_core::text::shell_word`).
    assert!(named.contains("'evil'\\\\'u{202E}dm.txt'"), "{named}");
    std::fs::write(dir.join("repo/made.txt"), "the person's edit\n").unwrap();
    let stale = as_printed(dir, &command);
    assert!(!stale.status.success(), "{}", said(&stale));
    assert!(
        said(&stale).contains("changed since the plan"),
        "{}",
        said(&stale)
    );
    assert_eq!(journals(dir), 0, "nothing recorded");
    assert_eq!(
        std::fs::read_to_string(dir.join("repo/made.txt")).unwrap(),
        "the person's edit\n"
    );

    let made = succeed(
        oath(
            dir,
            &[
                "session",
                "undo",
                &session,
                "--overwrite",
                "made.txt",
                "--yes",
                "--workspace",
                &repo,
            ],
        ),
        "undo --yes",
    );
    assert!(
        made.contains("the plan of an undo"),
        "the plan printed: {made}"
    );
    assert!(!made.contains("nothing was restored"), "{made}");
    let fork = continues_in(&made);
    assert!(!dir.join("repo/made.txt").exists());

    let redone = succeed(
        oath(
            dir,
            &["session", "redo", &session, "--yes", "--workspace", &repo],
        ),
        "redo",
    );
    assert!(
        redone.contains(&format!(
            "continues in session {fork}; the redo is asked of it"
        )),
        "{redone}"
    );
    assert!(redone.contains("brought back"), "{redone}");
    assert_eq!(continues_in(&redone), session);
    assert_eq!(
        std::fs::read_to_string(dir.join("repo/made.txt")).unwrap(),
        "the person's edit\n",
        "as the undo found it"
    );
    let nothing = oath(dir, &["session", "redo", &session, "--workspace", &repo]);
    assert!(!nothing.status.success());
    assert!(
        said(&nothing).contains("no undo to redo"),
        "{}",
        said(&nothing)
    );
    // The fork unarchived by the person, the undo that made it is redone
    // already, and is never offered again.
    succeed(
        oath(dir, &["session", "unarchive", &fork, "--workspace", &repo]),
        "unarchive the fork",
    );
    let again = oath(dir, &["session", "redo", &fork, "--workspace", &repo]);
    assert!(!again.status.success());
    assert!(said(&again).contains("no undo to redo"), "{}", said(&again));
}

/// `oath daemon run` over `dir`'s data, on a socket of its own, held until
/// dropped.
fn daemon(dir: &Path) -> (crate::scratch::Started, std::path::PathBuf) {
    let socket = dir.join("s");
    let started = crate::scratch::Started::new(
        crate::scratch::oath_command()
            .env("XDG_CONFIG_HOME", dir.join("config"))
            .env("XDG_RUNTIME_DIR", dir.join("run"))
            .env("XDG_STATE_HOME", dir.join("state"))
            .arg("--data-dir")
            .arg(dir.join("data"))
            .arg("--socket")
            .arg(&socket)
            .args(["daemon", "run", "--workspace"])
            .arg(dir.join("repo"))
            .arg("--model-script")
            .arg(dir.join("answers.json"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the daemon"),
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !socket.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "the daemon never bound its socket"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    (started, socket)
}

// Through a daemon the same commands answer as in process: the listing, a
// preview that writes nothing and prints the exact command naming the socket,
// that command made, the fork printed.
#[test]
fn the_undo_commands_answer_through_a_daemon_as_in_process() {
    let dir = lab();
    let dir = dir.path();
    let (_daemon, socket) = daemon(dir);
    let socket = socket.display().to_string();
    let through = |arguments: &[&str]| {
        let mut all = vec!["--socket", socket.as_str()];
        all.extend_from_slice(arguments);
        oath(dir, &all)
    };
    let session = succeed(
        through(&["session", "new", "--objective", "make files"]),
        "new",
    )
    .trim()
    .to_owned();
    succeed(
        through(&["session", "prompt", &session, "make the files"]),
        "prompt",
    );
    assert!(dir.join("repo/made.txt").exists());
    let listed = succeed(through(&["session", "restore-points", &session]), "listing");
    assert!(listed.contains("\"make the files\""), "{listed}");
    let shown = succeed(through(&["session", "undo", &session]), "undo");
    assert!(!shown.contains('\u{202E}'), "{shown}");
    assert!(
        dir.join("repo/made.txt").exists(),
        "a preview writes nothing"
    );
    let command = printed_command(&shown);
    assert!(command.contains(&"--socket".to_owned()), "{command:?}");
    let made = succeed(as_printed(dir, &command), "the printed command");
    let fork = continues_in(&made);
    assert!(!dir.join("repo/made.txt").exists(), "put back");
    let sessions = succeed(through(&["session", "list"]), "list");
    assert!(
        sessions.contains(&fork[fork.len() - oath_core::ids::SHORT_ID_DIGITS..]),
        "{sessions}"
    );
}

// `oath session list`, which shows the fork an undo continues in, prints each
// session's folder revealed, a character no person can see written as its
// escape.
#[test]
fn the_session_list_reveals_a_folders_path() {
    let dir = lab();
    let dir = dir.path();
    let folder = dir.join(format!("repo{HIDDEN_NAME}"));
    std::fs::create_dir_all(&folder).unwrap();
    let folder = folder.display().to_string();
    succeed(
        oath(
            dir,
            &[
                "session",
                "new",
                "--objective",
                "a folder",
                "--workspace",
                &folder,
            ],
        ),
        "new",
    );
    let listed = succeed(oath(dir, &["session", "list"]), "list");
    assert!(!listed.contains('\u{202E}'), "{listed}");
    assert!(listed.contains("evil\\u{202E}dm.txt"), "{listed}");
}
