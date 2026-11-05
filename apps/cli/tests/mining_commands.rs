//! Mining through the installed binary: `oath eval mine` over a person's
//! sessions, drafts listed and shown by reference, one accepted into a case of
//! the person's own and run with `--mined`, and `oath status` saying what
//! waits.

use std::path::Path;
use std::process::{Command, Output};

fn oath(data: &Path, config: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_oath"))
        .arg("--data-dir")
        .arg(data)
        .args(arguments)
        .env("XDG_CONFIG_HOME", config)
        .output()
        .expect("oath runs")
}

fn ok(output: &Output) -> String {
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// A model that reads `src/lib.rs` seven times, then answers.
fn rereading_script() -> String {
    let read = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                    "arguments": "{\"path\":\"src/lib.rs\"}" }]
    });
    let mut turns: Vec<serde_json::Value> = (0..7).map(|_| read.clone()).collect();
    turns.push(serde_json::json!({
        "kind": "RESPOND", "items": [{ "kind": "ASSISTANT_TEXT", "text": "it adds" }]
    }));
    serde_json::json!({ "turns": turns }).to_string()
}

#[test]
fn mining_drafts_what_recurs_and_an_accepted_draft_runs_as_a_case() {
    let data = crate::scratch::tempdir().unwrap();
    let config = crate::scratch::tempdir().unwrap();
    let repo = crate::scratch::tempdir().unwrap();
    std::fs::create_dir_all(repo.path().join("src")).unwrap();
    std::fs::write(
        repo.path().join("src/lib.rs"),
        "pub fn add(a: u8, b: u8) -> u8 { a + b }\n",
    )
    .unwrap();
    let script = data.path().join("script.json");
    std::fs::write(&script, rereading_script()).unwrap();
    let workspace = repo.path().display().to_string();
    ok(&oath(data.path(), config.path(), &["store", "init"]));
    for n in 0..3 {
        let session = ok(&oath(
            data.path(),
            config.path(),
            &[
                "session",
                "new",
                "--objective",
                &format!("explain add {n}"),
                "--workspace",
                &workspace,
            ],
        ))
        .trim()
        .to_owned();
        ok(&oath(
            data.path(),
            config.path(),
            &[
                "session",
                "prompt",
                &session,
                "what does add do?",
                "--workspace",
                &workspace,
                "--model-script",
                &script.display().to_string(),
            ],
        ));
    }

    let status = ok(&oath(data.path(), config.path(), &["status"]));
    assert!(status.contains("mining    no pass yet"), "{status}");

    // No models.toml: drafts from the query alone.
    let mined = ok(&oath(data.path(), config.path(), &["eval", "mine"]));
    assert!(mined.contains("mined 3 session(s)"), "{mined}");
    assert!(
        mined.contains("REPEATED_FILE_READ  from the query alone"),
        "{mined}"
    );
    let draft = mined
        .lines()
        .find(|l| l.contains("REPEATED_FILE_READ"))
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap()
        .to_owned();

    let listed = ok(&oath(
        data.path(),
        config.path(),
        &["eval", "drafts", "list"],
    ));
    assert!(
        listed.contains(&format!("{draft}  REPEATED_FILE_READ  3 finding(s)")),
        "{listed}"
    );
    assert!(listed.contains("WAITING"), "{listed}");
    let shown = ok(&oath(
        data.path(),
        config.path(),
        &["eval", "drafts", "show", &draft],
    ));
    assert!(
        !shown.contains("what does add do"),
        "a draft holds no content: {shown}"
    );
    let status = ok(&oath(data.path(), config.path(), &["status"]));
    assert!(status.contains("wait for you"), "{status}");

    let accepted = ok(&oath(
        data.path(),
        config.path(),
        &["eval", "drafts", "accept", &draft],
    ));
    assert!(accepted.contains("accepted"), "{accepted}");
    let listed = ok(&oath(
        data.path(),
        config.path(),
        &["eval", "drafts", "list"],
    ));
    assert!(
        listed.contains("ACCEPTED as mined-repeated-file-read-"),
        "{listed}"
    );
    let again = oath(
        data.path(),
        config.path(),
        &["eval", "drafts", "accept", &draft],
    );
    assert!(!again.status.success());

    let run = ok(&oath(
        data.path(),
        config.path(),
        &["eval", "run", "--mined", "--seed", "4"],
    ));
    assert!(run.contains("mined-repeated-file-read-"), "{run}");
}
