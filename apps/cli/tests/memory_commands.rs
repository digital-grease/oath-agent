//! A person's acts on memory, and a session's close, through the installed
//! executable, in process.
//!
//! The daemon path is covered over its socket in the daemon's own tests; this
//! is the other host, which answers through the same function. Each command is
//! its own process, so what one remembers the next finds in the store.

use std::path::Path;
use std::process::{Command, Output, Stdio};

const ANSWER: &str = r#"{
  "turns": [
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "noted" }] }
  ]
}"#;

fn oath(dir: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_oath"))
        .arg("--data-dir")
        .arg(dir.join("data"))
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_RUNTIME_DIR", dir.join("run"))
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

fn setup() -> crate::scratch::Scratch {
    let dir = crate::scratch::tempdir().unwrap();
    for sub in ["run", "data", "repo"] {
        std::fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    std::fs::write(dir.path().join("answer.json"), ANSWER).unwrap();
    dir
}

#[test]
fn remember_pin_and_forget_from_the_command_line() {
    let dir = setup();
    let remembered = succeed(
        oath(
            dir.path(),
            &[
                "memory",
                "remember",
                "deploys go out on Tuesdays",
                "--type",
                "decision",
                "--everywhere",
            ],
        ),
        "remember",
    );
    assert!(remembered.starts_with("remembered memory_"), "{remembered}");
    let memory = remembered.split_whitespace().nth(1).unwrap().to_owned();

    let again = succeed(
        oath(
            dir.path(),
            &[
                "memory",
                "remember",
                "Deploys go out on Tuesdays.",
                "--type",
                "decision",
                "--everywhere",
            ],
        ),
        "remember again",
    );
    assert!(
        again.contains(&memory),
        "the same thing twice is one memory: {again}"
    );

    assert_eq!(
        succeed(oath(dir.path(), &["memory", "pin", &memory]), "pin").trim(),
        "pinned"
    );
    assert_eq!(
        succeed(
            oath(dir.path(), &["memory", "forget", "--memory", &memory]),
            "forget"
        )
        .trim(),
        "forgotten"
    );
    assert!(
        !oath(dir.path(), &["memory", "forget", "--memory", &memory])
            .status
            .success()
    );
}

// With no scope and no terminal to ask at, the command refuses.
#[test]
fn remember_without_a_scope_refuses_where_there_is_no_terminal_to_ask() {
    let dir = setup();
    let output = oath(dir.path(), &["memory", "remember", "use tabs"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--project or --everywhere"), "{stderr}");
}

#[test]
fn a_session_closes_into_an_episode_and_takes_no_further_turn() {
    let dir = setup();
    let repo = dir.path().join("repo").display().to_string();
    let script = dir.path().join("answer.json").display().to_string();
    let session = succeed(
        oath(
            dir.path(),
            &[
                "session",
                "new",
                "--objective",
                "tidy the store",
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
            dir.path(),
            &[
                "session",
                "prompt",
                &session,
                "remember everywhere: prefer small commits",
                "--workspace",
                &repo,
                "--model-script",
                &script,
            ],
        ),
        "prompt",
    );
    let closed = succeed(
        oath(
            dir.path(),
            &["session", "close", &session, "--workspace", &repo],
        ),
        "close",
    );
    assert!(closed.starts_with("closed; episode memory_"), "{closed}");

    let again = oath(
        dir.path(),
        &[
            "session",
            "prompt",
            &session,
            "more",
            "--workspace",
            &repo,
            "--model-script",
            &script,
        ],
    );
    assert!(!again.status.success(), "a closed session takes no turn");
    let consolidated = succeed(
        oath(
            dir.path(),
            &["memory", "consolidate", &session, "--workspace", &repo],
        ),
        "consolidate",
    );
    assert_eq!(consolidated.trim(), "nothing new to consolidate");
}

// A person lists and shows their memory, and asks what a context held and why,
// from the command line.
#[test]
fn memory_is_listed_and_shown_and_a_context_explained_from_the_command_line() {
    let dir = setup();
    let repo = dir.path().join("repo").display().to_string();
    let script = dir.path().join("answer.json").display().to_string();
    let remembered = succeed(
        oath(
            dir.path(),
            &[
                "memory",
                "remember",
                "deploys go out on Tuesdays",
                "--type",
                "decision",
                "--everywhere",
            ],
        ),
        "remember",
    );
    let memory = remembered.split_whitespace().nth(1).unwrap().to_owned();

    let listed = succeed(oath(dir.path(), &["memory", "list"]), "list");
    assert!(listed.starts_with(&memory), "{listed}");
    assert!(
        listed.contains("DECISION VERIFIED/ACTIVE [USER] deploys go out on Tuesdays"),
        "{listed}"
    );
    let none = succeed(
        oath(dir.path(), &["memory", "list", "--type", "episode"]),
        "list episodes",
    );
    assert_eq!(none.trim(), "no memory matches");

    let shown = succeed(oath(dir.path(), &["memory", "show", &memory]), "show");
    assert!(shown.contains("curation  PROMOTE by RULES"), "{shown}");
    assert!(shown.contains("evidence  DERIVED_FROM event_"), "{shown}");

    let session = succeed(
        oath(
            dir.path(),
            &[
                "session",
                "new",
                "--objective",
                "plan deploys",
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
            dir.path(),
            &[
                "session",
                "prompt",
                &session,
                "when do deploys go out?",
                "--workspace",
                &repo,
                "--model-script",
                &script,
            ],
        ),
        "prompt",
    );
    let context = succeed(oath(dir.path(), &["context", "show", &session]), "show");
    assert!(context.contains("kept      POLICY FULL"), "{context}");
    assert!(context.contains(&format!("memory:{memory}")), "{context}");

    let source = format!("memory:{memory}");
    let why = succeed(
        oath(dir.path(), &["context", "why", &source, &session]),
        "why",
    );
    assert!(why.contains("recalled  "), "{why}");
    assert!(why.contains("rank "), "{why}");

    let budget = succeed(oath(dir.path(), &["context", "budget", &session]), "budget");
    assert!(budget.contains("optional  "), "{budget}");
    assert!(budget.contains("POLICY"), "{budget}");
}
