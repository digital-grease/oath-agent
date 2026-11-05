//! Deleting a session and forgetting its evaluation copies through the
//! installed executable, in process.
//!
//! The daemon path is covered over its socket in the daemon's own tests;
//! this is the other host. Each command is its own process.

use std::path::Path;
use std::process::{Command, Output, Stdio};

use oath_core::mining::{MiningFindingEntry, MiningQuery, MiningRunEntry};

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

/// A session of one turn, in `dir`'s folder.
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
                "a short task",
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
                "do the short task",
                "--workspace",
                &repo,
                "--model-script",
                &script,
            ],
        ),
        "prompt",
    );
    session
}

fn lab() -> crate::scratch::Scratch {
    let dir = crate::scratch::tempdir().unwrap();
    for sub in ["run", "data", "repo", "state"] {
        std::fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    std::fs::write(dir.path().join("repo/kept.txt"), "the person's own file\n").unwrap();
    std::fs::write(dir.path().join("answers.json"), ANSWERS).unwrap();
    dir
}

// Without `--yes` the command removes nothing, says what it would, and exits
// refusing; with it the session is gone, the command says what it removed and
// kept and why, the folder is untouched, and `oath doctor` finds no defect.
#[test]
fn a_session_is_deleted_only_with_yes_and_doctor_finds_no_defect() {
    let dir = lab();
    let dir = dir.path();
    let repo = dir.join("repo").display().to_string();
    let session = one_turn(dir);

    let asked = oath(dir, &["session", "delete", &session, "--workspace", &repo]);
    assert!(
        !asked.status.success(),
        "a deletion without --yes is refused"
    );
    let said = String::from_utf8_lossy(&asked.stdout);
    assert!(said.contains("would remove"), "{said}");
    assert!(said.contains("events of its history"), "{said}");
    let why = String::from_utf8_lossy(&asked.stderr);
    assert!(why.contains("--yes"), "{why}");
    succeed(oath(dir, &["session", "show", &session]), "show before");

    let deleted = succeed(
        oath(
            dir,
            &["session", "delete", &session, "--yes", "--workspace", &repo],
        ),
        "delete",
    );
    assert!(
        deleted.starts_with(&format!("deleted {session}")),
        "{deleted}"
    );
    assert!(deleted.contains("removed"), "{deleted}");
    assert!(deleted.contains("your folder"), "{deleted}");
    assert!(!oath(dir, &["session", "show", &session]).status.success());
    assert_eq!(
        std::fs::read_to_string(dir.join("repo/kept.txt")).unwrap(),
        "the person's own file\n"
    );
    let doctor = succeed(oath(dir, &["doctor"]), "doctor");
    assert!(doctor.contains("session_deleted"), "{doctor}");
}

// `oath eval forget --session` removes what mining kept of one session alone,
// leaving the session and other sessions' findings.
#[test]
fn eval_forget_removes_one_sessions_findings_alone() {
    let dir = lab();
    let dir = dir.path();
    let ours = one_turn(dir);
    let theirs = one_turn(dir);
    let eval = dir.join("data/eval");
    let none = succeed(
        oath(dir, &["eval", "forget", "--session", &ours]),
        "forget with no store",
    );
    assert!(none.contains("no evaluation store"), "{none}");
    std::fs::create_dir_all(&eval).unwrap();
    {
        let store = oath_store::eval::EvalStore::open(&eval).unwrap();
        let now = oath_core::time::Timestamp::UNIX_EPOCH;
        let threshold = MiningQuery::RepeatedFileRead.threshold();
        let finding = |i: u32, session: &str| MiningFindingEntry {
            finding_id: format!("mining-finding_{i:064x}"),
            mining_run_id: "mining-run_1".to_owned(),
            query: MiningQuery::RepeatedFileRead,
            session_id: session.to_owned(),
            count: threshold,
            threshold,
            day: "1970-01-01".to_owned(),
            event_ids: Vec::new(),
            recorded_at: now,
        };
        store
            .record_mining_run(
                &MiningRunEntry {
                    mining_run_id: "mining-run_1".to_owned(),
                    started_at: now,
                    completed_at: now,
                    watermark: 0,
                    sessions: 2,
                    findings: 0,
                },
                &[finding(1, &ours), finding(2, &theirs)],
            )
            .unwrap();
    }
    let forgot = succeed(oath(dir, &["eval", "forget", "--session", &ours]), "forget");
    assert!(forgot.contains("1 findings"), "{forgot}");
    let store = oath_store::eval::EvalStore::open(&eval).unwrap();
    let left: Vec<String> = store
        .findings(None)
        .unwrap()
        .into_iter()
        .map(|f| f.session_id)
        .collect();
    assert_eq!(left, vec![theirs]);
    succeed(
        oath(dir, &["session", "show", &ours]),
        "the session itself stays",
    );
}
