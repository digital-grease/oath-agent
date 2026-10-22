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

// `oath session pin` and `unpin` are the person's acts, in process as through a
// daemon, and `session show` says what a session is pinned to; a model the host
// has not recorded is refused.
#[test]
fn a_session_is_pinned_and_unpinned_from_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(dir.path().join("run")).unwrap();
    let workspace_arg = workspace.to_str().unwrap();
    let session = succeed(
        oath(
            dir.path(),
            &[
                "session",
                "new",
                "--objective",
                "route",
                "--workspace",
                workspace_arg,
            ],
        ),
        "session new",
    )
    .trim()
    .to_owned();

    let pinned = succeed(
        oath(
            dir.path(),
            &[
                "session",
                "pin",
                &session,
                "--provider",
                "openai_compatible",
            ],
        ),
        "pin",
    );
    assert!(
        pinned.starts_with("pinned    provider openai_compatible by "),
        "{pinned}"
    );
    let again = succeed(
        oath(
            dir.path(),
            &[
                "session",
                "pin",
                &session,
                "--provider",
                "openai_compatible",
            ],
        ),
        "pin again",
    );
    assert!(again.contains("unchanged"), "{again}");
    let shown = succeed(oath(dir.path(), &["session", "show", &session]), "show");
    assert!(
        shown.contains("pin       provider openai_compatible by "),
        "{shown}"
    );
    assert!(shown.contains("route     none held"), "{shown}");

    let refused = oath(dir.path(), &["session", "pin", &session, "--model", "opus"]);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("not found"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    let neither = oath(dir.path(), &["session", "pin", &session]);
    assert!(!neither.status.success(), "a pin names what it pins to");

    let unpinned = succeed(oath(dir.path(), &["session", "unpin", &session]), "unpin");
    assert!(
        unpinned.starts_with("unpinned  provider openai_compatible"),
        "{unpinned}"
    );
    let nothing = succeed(
        oath(dir.path(), &["session", "unpin", &session]),
        "unpin again",
    );
    assert_eq!(nothing.trim(), "not pinned");
    let shown = succeed(oath(dir.path(), &["session", "show", &session]), "show");
    assert!(!shown.contains("pin "), "{shown}");
}

// `oath model probe` runs the contract suite against a deployment `models.toml`
// declares, in process, and says what it checked and recorded.
#[test]
fn a_deployment_is_probed_from_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("workspace");
    let config = dir.path().join("config").join("oath");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&config).unwrap();
    std::fs::create_dir_all(dir.path().join("run")).unwrap();
    let respond = |text: &str| {
        serde_json::json!({
            "kind": "RESPOND",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": text }]
        })
    };
    let refuse = serde_json::json!({
        "kind": "FAIL", "class": "UNSUPPORTED_PARAMETER", "message": "no tools here"
    });
    let met = serde_json::json!({
        "kind": "RESPOND",
        "items": [{ "kind": "STRUCTURED_OUTPUT", "value": { "word": "oath", "count": 3 } }]
    });
    let script = dir.path().join("script.json");
    std::fs::write(
        &script,
        serde_json::json!({ "turns": [
            respond("READY"), refuse.clone(), refuse.clone(), refuse,
            met.clone(), met.clone(), met, respond("READY"), respond("READY"),
        ]})
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        config.join("models.toml"),
        format!(
            "schema_version = 1\n[models.plain]\nfamily = \"scripted\"\nversion = \"1\"\n\
             context_limit = 128000\noutput_limit = 8192\n\
             [deployments.probed]\nmodel = \"plain\"\nprovider = \"scripted\"\n\
             script = \"{}\"\n",
            script.display()
        ),
    )
    .unwrap();

    let probed = succeed(
        oath(
            dir.path(),
            &[
                "model",
                "probe",
                "probed",
                "--workspace",
                workspace.to_str().unwrap(),
            ],
        ),
        "probe",
    );
    assert!(
        probed.starts_with("deployment probed (model plain, scripted)\n"),
        "{probed}"
    );
    assert!(probed.contains("check      pass basic"), "{probed}");
    assert!(probed.contains("check      FAIL tools.call"), "{probed}");
    assert!(
        probed.contains("recorded   tools DISCOVERED false"),
        "{probed}"
    );
    assert!(
        probed.contains("recorded   structured_output VERIFIED true"),
        "{probed}"
    );

    let unknown = oath(
        dir.path(),
        &[
            "model",
            "probe",
            "nowhere",
            "--workspace",
            workspace.to_str().unwrap(),
        ],
    );
    assert!(!unknown.status.success());
}
