//! Pausing, resuming, archiving, unarchiving and listing sessions through
//! the installed executable, in process.
//!
//! The daemon path is covered over its socket in the daemon's own tests;
//! this is the other host. Each command is its own process, so a pause one
//! records is what the next finds in the store.

use std::path::Path;
use std::process::{Output, Stdio};

const ANSWERS: &str = r#"{
  "turns": [
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "done" }] }
  ]
}"#;

fn oath(dir: &Path, arguments: &[&str]) -> Output {
    crate::scratch::oath_command()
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
    let dir = crate::scratch::tempdir().unwrap();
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
    // A listing names a session by its short id.
    let short = &session[session.len() - oath_core::ids::SHORT_ID_DIGITS..];
    let listed = succeed(oath(dir, &["session", "list"]), "list");
    assert!(!listed.contains(short), "{listed}");
    let all = succeed(oath(dir, &["session", "list", "--archived"]), "list all");
    let row = all
        .lines()
        .find(|line| line.starts_with(short))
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
    assert!(listed.contains(short), "{listed}");
}

// A turn that asks its person says what it asked and how to answer; `oath
// session show` lists the question; `oath session answer` records the answer
// and lets the same turn go on, with the answer as the call's result.
#[test]
fn a_question_is_shown_and_answered_from_the_command_line() {
    let dir = crate::scratch::tempdir().unwrap();
    for sub in ["run", "data", "repo", "state"] {
        std::fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    std::fs::write(
        dir.path().join("ask.json"),
        serde_json::json!({ "turns": [{
            "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "person.ask",
                        "arguments": serde_json::json!({
                            "question": "Which branch?", "choices": ["main", "dev"]
                        }).to_string() }]
        }] })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("then.json"),
        serde_json::json!({ "turns": [{
            "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": "basing it on dev" }]
        }] })
        .to_string(),
    )
    .unwrap();
    let dir = dir.path();
    let repo = dir.join("repo").display().to_string();
    let ask = dir.join("ask.json").display().to_string();
    let then = dir.join("then.json").display().to_string();
    let session = succeed(
        oath(
            dir,
            &[
                "session",
                "new",
                "--objective",
                "open a pull request",
                "--workspace",
                &repo,
            ],
        ),
        "new",
    )
    .trim()
    .to_owned();

    let asked = succeed(
        oath(
            dir,
            &[
                "session",
                "prompt",
                &session,
                "open it",
                "--workspace",
                &repo,
                "--model-script",
                &ask,
            ],
        ),
        "a prompt whose turn asks",
    );
    let question = asked
        .lines()
        .find_map(|line| line.strip_prefix("question  "))
        .unwrap_or_else(|| panic!("no question named: {asked}"))
        .trim()
        .to_owned();
    assert!(asked.contains("Which branch?"), "{asked}");
    assert!(asked.contains("- dev"), "{asked}");
    assert!(
        asked.contains(&format!("oath session answer {session} {question}")),
        "{asked}"
    );
    let shown = succeed(oath(dir, &["session", "show", &session]), "show");
    assert!(
        shown.contains(&format!("question  {question} Which branch?")),
        "{shown}"
    );

    // Not this session's question: refused, and nothing recorded.
    let other = succeed(
        oath(
            dir,
            &[
                "session",
                "new",
                "--objective",
                "another",
                "--workspace",
                &repo,
            ],
        ),
        "new",
    )
    .trim()
    .to_owned();
    fail(
        oath(
            dir,
            &[
                "session",
                "answer",
                &other,
                &question,
                "dev",
                "--workspace",
                &repo,
                "--model-script",
                &then,
            ],
        ),
        "an answer through another session",
    );

    let answered = succeed(
        oath(
            dir,
            &[
                "session",
                "answer",
                &session,
                &question,
                "dev",
                "--workspace",
                &repo,
                "--model-script",
                &then,
            ],
        ),
        "answer",
    );
    assert!(answered.contains("basing it on dev"), "{answered}");
    let shown = succeed(oath(dir, &["session", "show", &session]), "show");
    assert!(!shown.contains("question  "), "{shown}");
}

// `oath session fork` refuses a session with no checkpoint, and forks one that
// has one, printing the new session and the cut; `oath session show` names the
// parent and the cut, and the fork takes a prompt of its own while the parent
// is untouched.
#[test]
fn a_session_is_forked_and_shown_with_its_parent_from_the_command_line() {
    let dir = crate::scratch::tempdir().unwrap();
    for sub in ["run", "data", "repo", "state"] {
        std::fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    std::fs::write(dir.path().join("answers.json"), ANSWERS).unwrap();
    let dir = dir.path();
    let repo = dir.join("repo").display().to_string();
    let script = dir.join("answers.json").display().to_string();
    let with_model = |arguments: &[&str]| {
        let mut all = arguments.to_vec();
        all.extend(["--workspace", &repo, "--model-script", &script]);
        oath(dir, &all)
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

    let refused = fail(
        with_model(&["session", "fork", &session]),
        "a fork with nothing to fork from",
    );
    assert!(refused.contains("no checkpoint"), "{refused}");

    succeed(
        with_model(&["session", "prompt", &session, "start"]),
        "prompt",
    );
    let forked = succeed(with_model(&["session", "fork", &session]), "fork");
    let fork = forked
        .lines()
        .find_map(|line| line.strip_prefix("session   "))
        .expect("the new session is named")
        .trim()
        .to_owned();
    assert_ne!(fork, session);
    let cut = forked
        .lines()
        .find_map(|line| line.strip_prefix(&format!("forked    from {session} at ")))
        .unwrap_or_else(|| panic!("the cut is named: {forked}"))
        .trim()
        .to_owned();

    let shown = succeed(oath(dir, &["session", "show", &fork]), "show");
    assert!(
        shown.contains(&format!("forked    from {session} at {cut}")),
        "{shown}"
    );
    let parent = succeed(oath(dir, &["session", "show", &session]), "show the parent");
    assert!(!parent.contains("forked"), "{parent}");

    succeed(
        with_model(&["session", "prompt", &fork, "go on"]),
        "prompt the fork",
    );
}
