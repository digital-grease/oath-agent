//! A person's acts about authority, through the installed executable, in
//! process.
//!
//! The daemon path is covered over its socket in the daemon's own tests; this
//! is the other host, which answers through the same function, as the local
//! user by being that user's process.

use std::path::Path;
use std::process::Output;

fn oath(dir: &Path, arguments: &[&str]) -> Output {
    crate::scratch::oath_command()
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
    let dir = crate::scratch::tempdir().unwrap();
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
    let dir = crate::scratch::tempdir().unwrap();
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
    let dir = crate::scratch::tempdir().unwrap();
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

// `oath session reasoning` sets the level a session's turns prefer, in process
// as the local user, `default` returning it to the host's, which `[turn]
// reasoning` gives; the same level again changes nothing, a word naming no
// level is refused before anything is sent, and `oath session show` says the
// level and whose it is.
#[test]
fn a_sessions_reasoning_is_set_from_the_command_line_and_shown() {
    let dir = crate::scratch::tempdir().unwrap();
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(dir.path().join("run")).unwrap();
    let session = succeed(
        oath(
            dir.path(),
            &[
                "session",
                "new",
                "--objective",
                "think",
                "--workspace",
                workspace.to_str().unwrap(),
            ],
        ),
        "session new",
    )
    .trim()
    .to_owned();
    let shown = succeed(oath(dir.path(), &["session", "show", &session]), "show");
    assert!(
        shown.contains("reasoning medium, the host's default"),
        "{shown}"
    );

    let set = succeed(
        oath(dir.path(), &["session", "reasoning", &session, "HIGH"]),
        "reasoning high",
    );
    assert!(
        set.starts_with("reasoning high, the session's, by "),
        "{set}"
    );
    let again = succeed(
        oath(dir.path(), &["session", "reasoning", &session, "high"]),
        "reasoning high again",
    );
    assert!(again.contains("unchanged"), "{again}");
    let shown = succeed(oath(dir.path(), &["session", "show", &session]), "show");
    assert!(
        shown.contains("reasoning high, the session's, by "),
        "{shown}"
    );

    let refused = oath(dir.path(), &["session", "reasoning", &session, "medum"]);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("unknown reasoning level \"medum\""),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );

    // The host's default is the person's `[turn] reasoning`.
    let config = dir.path().join("config").join("oath");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(
        config.join("config.toml"),
        "schema_version = 1\n[turn]\nreasoning = \"low\"\n",
    )
    .unwrap();
    let back = succeed(
        oath(dir.path(), &["session", "reasoning", &session, "default"]),
        "reasoning default",
    );
    assert_eq!(back.trim(), "reasoning low, the host's default");
}

// `oath model probe` runs the contract suite against a deployment `models.toml`
// declares, in process, and says what it checked and recorded.
#[test]
fn a_deployment_is_probed_from_the_command_line() {
    let dir = crate::scratch::tempdir().unwrap();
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
            // The basic call, then the streaming checks: an answer, and a tool
            // call this deployment refuses.
            respond("READY"), respond("READY"), refuse.clone(),
            refuse.clone(), refuse.clone(), refuse,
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

// A person lists what the host could not confirm and settles it from the
// command line, through the host authority a daemon answers with; a settled one
// leaves the list and is not settled again.
#[test]
fn an_unknown_operation_is_listed_and_settled_from_the_command_line() {
    use std::sync::Arc;

    use oath_core::event::{DomainEvent, NewEvent, OperationUnknown, StreamRef};
    use oath_core::operation::{Operation, OperationStatus, RecoveryStrategy};
    use oath_core::time::Clock as _;

    let dir = crate::scratch::tempdir().unwrap();
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(dir.path().join("run")).unwrap();
    // A session, so that the local person is recorded.
    succeed(
        oath(
            dir.path(),
            &[
                "session",
                "new",
                "--objective",
                "send it",
                "--workspace",
                workspace.to_str().unwrap(),
            ],
        ),
        "session new",
    );
    assert_eq!(
        succeed(oath(dir.path(), &["operation", "list"]), "list").trim(),
        "no operation's outcome is unknown"
    );

    // An operation of the person's own whose outcome is unknown.
    let db = Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(
            oath_store::paths::database_path(&dir.path().join("data")),
        ))
        .unwrap(),
    );
    let clock = Arc::new(oath_core::time::SystemClock);
    let writer = oath_store::EventWriter::new(Arc::clone(&db), clock.clone(), 16);
    let operation_id: oath_core::ids::OperationId = writer.ids().next();
    let now = clock.now();
    writer
        .commit(
            NewEvent::builder(
                StreamRef::operation(operation_id),
                now,
                DomainEvent::OperationUnknown(OperationUnknown {
                    operation_id,
                    reason: "it may have taken effect".to_owned(),
                }),
            )
            .principal(oath_core::principal::LOCAL_USER)
            .build(),
            vec![oath_store::StateMutation::InsertOperation(Box::new(
                Operation {
                    id: operation_id,
                    kind: "changeset.publish".to_owned(),
                    principal_id: oath_core::principal::LOCAL_USER,
                    agent_id: None,
                    task_id: None,
                    status: OperationStatus::Unknown,
                    idempotency_key: None,
                    recovery_strategy: RecoveryStrategy::JournalReconcile,
                    input_ref: None,
                    output_ref: None,
                    requested_at: now,
                    started_at: Some(now),
                    dispatched_at: Some(now),
                    finished_at: Some(now),
                    error: Some("it may have taken effect".to_owned()),
                    resolution: None,
                    resolved_by: None,
                    resolved_at: None,
                },
            ))],
        )
        .unwrap();
    drop(writer);
    drop(db);

    let id = operation_id.to_string();
    let listed = succeed(
        oath(dir.path(), &["operation", "list", "--unknown"]),
        "list",
    );
    assert!(listed.contains(&id), "{listed}");
    assert!(listed.contains("changeset.publish"), "{listed}");
    assert!(listed.contains("it may have taken effect"), "{listed}");

    let resolved = succeed(
        oath(dir.path(), &["operation", "resolve", &id, "--happened"]),
        "resolve",
    );
    assert_eq!(resolved.trim(), format!("resolved  {id} Completed"));
    assert_eq!(
        succeed(oath(dir.path(), &["operation", "list"]), "list again").trim(),
        "no operation's outcome is unknown"
    );
    let again = oath(
        dir.path(),
        &["operation", "resolve", &id, "--did-not-happen"],
    );
    assert!(
        !again.status.success(),
        "a settled operation is not settled again"
    );
    let neither = oath(dir.path(), &["operation", "resolve", &id]);
    assert!(!neither.status.success(), "a person says which");
}
