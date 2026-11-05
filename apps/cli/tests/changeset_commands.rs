//! `oath changeset show`, `publish` and `reject`, in process.
//!
//! What a person's publish and rejection do is proved through the runtime,
//! where a session can be scripted through an implementer and a verifier;
//! here, that each command reaches it and reports a refusal plainly.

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

// A change set no agent of the session made is not shown, published or
// rejected, and each command says why.
#[test]
fn a_change_set_not_the_sessions_is_not_shown_published_or_rejected() {
    let dir = crate::scratch::tempdir().unwrap();
    for sub in ["run", "data", "repo"] {
        std::fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    let repo = dir.path().join("repo").display().to_string();
    let created = oath(
        dir.path(),
        &[
            "session",
            "new",
            "--objective",
            "tidy the store",
            "--workspace",
            &repo,
        ],
    );
    assert!(created.status.success());
    let session = String::from_utf8_lossy(&created.stdout).trim().to_owned();
    let stranger = "changeset_00000000-0000-7000-8000-00000000abcd";

    let shown = oath(dir.path(), &["changeset", "show", &session, stranger]);
    assert!(!shown.status.success());

    for command in ["publish", "reject"] {
        let refused = oath(
            dir.path(),
            &[
                "changeset",
                command,
                &session,
                stranger,
                "--workspace",
                &repo,
            ],
        );
        assert!(!refused.status.success(), "{command}");
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(stderr.contains("no change set"), "{command}: {stderr}");
    }
}
