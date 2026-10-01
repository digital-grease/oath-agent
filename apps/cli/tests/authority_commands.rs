//! A person's acts about authority, through the installed executable, in
//! process.
//!
//! The daemon path is covered over its socket in the daemon's own tests; this
//! is the other host, which answers through the same function, as the local
//! user by being that user's process.

use std::path::Path;
use std::process::{Command, Output};

fn oath(dir: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_oath"))
        .arg("--data-dir")
        .arg(dir.join("data"))
        // Policy files are read from where this test says, not from the
        // machine running it.
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_RUNTIME_DIR", dir.join("run"))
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

#[test]
fn a_workspace_is_trusted_and_untrusted_from_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(dir.path().join("run")).unwrap();
    let project_arg = project.to_str().unwrap();

    let trusted = succeed(
        oath(dir.path(), &["workspace", "trust", project_arg]),
        "trust",
    );
    assert!(trusted.starts_with("trusted   trust_"), "{trusted}");
    let again = succeed(
        oath(dir.path(), &["workspace", "trust", project_arg]),
        "trust again",
    );
    assert_eq!(again, trusted, "trusting twice is one record");

    let withdrawn = succeed(
        oath(dir.path(), &["workspace", "untrust", project_arg]),
        "untrust",
    );
    assert!(withdrawn.starts_with("withdrawn trust_"), "{withdrawn}");
    let nothing = succeed(
        oath(dir.path(), &["workspace", "untrust", project_arg]),
        "untrust again",
    );
    assert_eq!(nothing.trim(), "not trusted");
}

#[test]
fn revoking_a_grant_that_does_not_exist_fails_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("run")).unwrap();
    let output = oath(
        dir.path(),
        &[
            "grant",
            "revoke",
            "grant_0192f4a0-0000-7000-8000-000000000000",
            "--reason",
            "test",
        ],
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("not found") || stderr.contains("no grant"),
        "{stderr}"
    );
}
