//! `oath agent show` and `oath agent cancel`, in process.

use std::path::Path;
use std::process::{Command, Output, Stdio};

fn oath(dir: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_oath"))
        .arg("--data-dir")
        .arg(dir.join("data"))
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_RUNTIME_DIR", dir.join("run"))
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

// A person reads an agent's task, budget and spend, and the root is never
// theirs to cancel apart from its session.
#[test]
fn an_agent_is_shown_and_the_root_is_not_cancelled_apart_from_its_session() {
    let dir = tempfile::tempdir().unwrap();
    for sub in ["run", "data", "repo"] {
        std::fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    let repo = dir.path().join("repo").display().to_string();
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
    let shown = succeed(oath(dir.path(), &["session", "show", &session]), "show");
    let root = shown
        .lines()
        .find_map(|line| line.strip_prefix("agent     "))
        .expect("the session names its root")
        .trim()
        .to_owned();

    let agent = succeed(
        oath(dir.path(), &["agent", "show", &session, &root]),
        "agent show",
    );
    assert!(agent.contains("parent    none (the root)"), "{agent}");
    assert!(agent.contains("objective tidy the store"), "{agent}");
    assert!(agent.contains("result    none yet"), "{agent}");

    let refused = oath(
        dir.path(),
        &["agent", "cancel", &session, &root, "--workspace", &repo],
    );
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("root agent ends with its session"),
        "{stderr}"
    );
}
