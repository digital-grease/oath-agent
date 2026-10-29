//! Pausing, resuming, archiving, unarchiving and listing sessions through
//! the installed executable, in process.
//!
//! The daemon path is covered over its socket in the daemon's own tests;
//! this is the other host. Each command is its own process, so a pause one
//! records is what the next finds in the store.

use std::path::Path;
use std::process::{Command, Output, Stdio};

const ANSWERS: &str = r#"{
  "turns": [
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "done" }] }
  ]
}"#;

fn oath(dir: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_oath"))
        .arg("--data-dir")
        .arg(dir.join("data"))
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_RUNTIME_DIR", dir.join("run"))
        // Never the machine's state directory.
        .env("XDG_STATE_HOME", dir.join("state"))
        // No terminal: a command that would ask must refuse instead.
        .stdin(Stdio::null())
        .args(arguments)
        .output()
        .expect("run oath")
}

fn succeed(output: Output, what: &str) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{what} failed:\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

fn fail(output: Output, what: &str) -> String {
    assert!(!output.status.success(), "{what} succeeded");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

// A paused session takes no prompt, and the person's resume makes it active
// again: an archived one is left out of the listing unless asked for, still
// shows, and unarchives to what it was.
#[test]
fn a_session_is_paused_resumed_archived_and_unarchived_from_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    for sub in ["run", "data", "repo", "state"] {
        std::fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    std::fs::write(dir.path().join("answers.json"), ANSWERS).unwrap();
    let dir = dir.path();
    let repo = dir.join("repo").display().to_string();
    let script = dir.join("answers.json").display().to_string();
    let run = |verb: &str, session: &str| {
        oath(
            dir,
            &[
                "session",
                verb,
                session,
                "--workspace",
                &repo,
                "--model-script",
                &script,
            ],
        )
    };
    let session = succeed(
        oath(
            dir,
            &[
                "session",
                "new",
                "--objective",
                "a short task",
                "--workspace",
                &repo,
            ],
        ),
        "new",
    )
    .trim()
    .to_owned();

    let paused = succeed(run("pause", &session), "pause");
    assert!(paused.starts_with("paused"), "{paused}");
    let refused = fail(
        oath(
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
        ),
        "a prompt to a paused session",
    );
    assert!(refused.contains("paused"), "{refused}");
    let resumed = succeed(run("resume", &session), "resume");
    assert!(resumed.contains("resumed"), "{resumed}");
    succeed(
        oath(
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
        ),
        "a prompt once resumed",
    );

    let archived = succeed(run("archive", &session), "archive");
    assert!(
        archived.starts_with("archived; it was ACTIVE"),
        "{archived}"
    );
    let listed = succeed(oath(dir, &["session", "list"]), "list");
    assert!(!listed.contains(&session), "{listed}");
    let all = succeed(oath(dir, &["session", "list", "--archived"]), "list all");
    let row = all
        .lines()
        .find(|line| line.starts_with(&session))
        .unwrap_or_else(|| panic!("{all}"));
    assert!(row.contains("ARCHIVED"), "{row}");
    let shown = succeed(oath(dir, &["session", "show", &session]), "show");
    assert!(shown.contains("Archived"), "{shown}");

    let unarchived = succeed(run("unarchive", &session), "unarchive");
    assert!(
        unarchived.starts_with("unarchived; it is ACTIVE"),
        "{unarchived}"
    );
    let listed = succeed(oath(dir, &["session", "list"]), "list again");
    assert!(listed.contains(&session), "{listed}");
}
