//! Acceptance scenario, run through the binary.
//!
//! ```text
//! user asks agent to inspect small repo,
//! make one edit,
//! run test,
//! receive answer,
//! restart process,
//! inspect durable task/events.
//! ```
//!
//! Every step here is a separate invocation of the installed executable, so the
//! restart is a real one: nothing is shared between the commands except the data
//! directory and the workspace. A runtime that kept session identity in memory
//! would fail the second half, and a runtime whose grants named a subject it
//! minted rather than the session's own agent would have every tool call refused
//! after the restart.

use std::path::Path;
use std::process::Output;

/// Run the installed executable against `data`, returning its output.
fn oath(data: &Path, arguments: &[&str]) -> Output {
    crate::scratch::oath_command()
        .arg("--data-dir")
        .arg(data)
        .args(arguments)
        .output()
        .expect("run oath")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn succeed(output: Output, what: &str) -> String {
    assert!(
        output.status.success(),
        "{what} failed:\nstdout: {}\nstderr: {}",
        stdout(&output),
        String::from_utf8_lossy(&output.stderr)
    );
    stdout(&output)
}

/// A workspace with one wrong function, and a script that fixes it.
struct Scenario {
    dir: crate::scratch::Scratch,
}

impl Scenario {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().expect("temp dir");
        std::fs::create_dir_all(dir.path().join("repo/src")).unwrap();
        std::fs::create_dir(dir.path().join("data")).unwrap();
        std::fs::write(
            dir.path().join("repo/src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 {\n    a - b\n}\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("fix.json"), FIX_SCRIPT).unwrap();
        std::fs::write(dir.path().join("answer.json"), ANSWER_SCRIPT).unwrap();
        Self { dir }
    }

    fn data(&self) -> std::path::PathBuf {
        self.dir.path().join("data")
    }

    fn repo(&self) -> String {
        self.dir.path().join("repo").display().to_string()
    }

    fn script(&self, name: &str) -> String {
        self.dir.path().join(name).display().to_string()
    }

    fn source(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("repo/src/lib.rs")).expect("read source")
    }
}

/// Inspect, edit, verify, answer.
const FIX_SCRIPT: &str = r#"{
  "turns": [
    { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
      "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                  "arguments": "{\"path\":\"src/lib.rs\"}" }] },
    { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
      "items": [{ "kind": "TOOL_CALL", "call_id": "2", "name": "patch",
                  "arguments": "{\"path\":\"src/lib.rs\",\"operations\":[{\"op\":\"REPLACE_RANGE\",\"first_line\":2,\"last_line\":2,\"content\":\"    a + b\"}]}" }] },
    { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
      "items": [{ "kind": "TOOL_CALL", "call_id": "3", "name": "exec",
                  "arguments": "{\"argv\":[\"/bin/sh\",\"-c\",\"grep -q 'a + b' src/lib.rs\"],\"timeout_ms\":10000}" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT",
                  "text": "add was subtracting; line 2 now reads a + b and the check passes" }] }
  ]
}"#;

/// A second turn that only answers, for the process after the restart.
const ANSWER_SCRIPT: &str = r#"{
  "turns": [
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "yes, the edit is still there" }] }
  ]
}"#;

#[test]
fn the_vertical_slice_runs_end_to_end_through_the_binary() {
    let scenario = Scenario::new();
    let data = scenario.data();

    succeed(oath(&data, &["store", "init"]), "store init");

    let session = succeed(
        oath(
            &data,
            &[
                "session",
                "new",
                "--objective",
                "make add() add",
                "--workspace",
                &scenario.repo(),
            ],
        ),
        "session new",
    )
    .trim()
    .to_owned();
    assert!(session.starts_with("session_"), "got {session:?}");

    // Inspect, edit, run a check, answer.
    let ran = succeed(
        oath(
            &data,
            &[
                "session",
                "prompt",
                &session,
                "add() subtracts. Fix it and confirm.",
                "--workspace",
                &scenario.repo(),
                "--model-script",
                &scenario.script("fix.json"),
            ],
        ),
        "session prompt",
    );
    // The turn's end in the two lines every client shows, its outcome and what
    // it used.
    assert!(
        ran.contains("  turn completed"),
        "the turn completed: {ran}"
    );
    assert!(
        ran.lines()
            .any(|line| line.starts_with("  ") && line.contains(" in, ")),
        "and what it used: {ran}"
    );
    assert!(
        ran.contains("add was subtracting"),
        "and the user got an answer: {ran}"
    );
    // What was authorized is visible to the person who authorized it.
    assert!(ran.contains("granted: filesystem.read"), "{ran}");
    assert!(ran.contains("process.exec"), "{ran}");

    assert!(
        scenario.source().contains("a + b"),
        "the edit landed in the workspace"
    );

    // --- restart: every command below is a separate process ---

    let shown = succeed(oath(&data, &["session", "show", &session]), "session show");
    assert!(
        shown.contains("make add() add"),
        "the contract survived: {shown}"
    );
    assert!(shown.contains("contract"), "{shown}");
    assert!(shown.contains("execution state"), "{shown}");
    assert!(
        shown.contains("version         1"),
        "and the contract was never amended: {shown}"
    );

    let events = succeed(
        oath(&data, &["events", "--session", &session, "--limit", "100"]),
        "events",
    );
    for expected in [
        "session.created",
        "session.user_message.received",
        "turn.started",
        "context.demand.planned",
        "inference.route.selected",
        "context.compiled",
        "inference.invocation.started",
        "inference.invocation.completed",
        "tool.call.requested",
        "operation.started",
        "operation.completed",
        "session.assistant_message.completed",
        "turn.completed",
    ] {
        assert!(events.contains(expected), "no {expected} in:\n{events}");
    }

    // A third process runs another turn on the same session.
    let again = succeed(
        oath(
            &data,
            &[
                "session",
                "prompt",
                &session,
                "is the edit still there?",
                "--workspace",
                &scenario.repo(),
                "--model-script",
                &scenario.script("answer.json"),
            ],
        ),
        "second prompt",
    );
    assert!(again.contains("yes, the edit is still there"), "{again}");

    let after = succeed(
        oath(&data, &["events", "--session", &session, "--limit", "200"]),
        "events after the second turn",
    );
    assert_eq!(
        after.matches("turn.completed").count(),
        2,
        "both turns are in one session's history"
    );
}

#[test]
fn a_session_granted_nothing_cannot_touch_the_workspace() {
    // Authority comes from the host, and `--allow` is where the host says so.
    // Nothing about running a session implies permission to change files.
    let scenario = Scenario::new();
    let data = scenario.data();
    succeed(oath(&data, &["store", "init"]), "store init");

    let session = succeed(
        oath(
            &data,
            &[
                "session",
                "new",
                "--objective",
                "try to edit",
                "--workspace",
                &scenario.repo(),
            ],
        ),
        "session new",
    )
    .trim()
    .to_owned();

    let output = oath(
        &data,
        &[
            "session",
            "prompt",
            &session,
            "fix add()",
            "--workspace",
            &scenario.repo(),
            "--model-script",
            &scenario.script("fix.json"),
            "--allow",
            "filesystem.read",
        ],
    );
    let ran = stdout(&output);
    assert!(ran.contains("granted: filesystem.read"), "{ran}");
    assert!(!ran.contains("filesystem.write"), "{ran}");
    assert!(
        scenario.source().contains("a - b"),
        "a session that cannot write did not write"
    );

    // All the way out to the exit code: a turn stopped by authority is reported
    // as such, and is not the same as one that failed.
    assert!(
        !output.status.success(),
        "a turn that produced no result is not a successful command"
    );
    assert!(ran.contains("  turn blocked: "), "{ran}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("refused by authority"), "{stderr}");
}

#[test]
fn session_new_takes_no_authority_because_it_would_not_outlive_the_command() {
    // A root's grants follow the configuration of the host that runs its turn,
    // so a capability set named at `session new` would silently not apply to the
    // next `session prompt`. The flag is absent rather than misleading.
    let scenario = Scenario::new();
    let data = scenario.data();
    succeed(oath(&data, &["store", "init"]), "store init");

    let output = oath(
        &data,
        &[
            "session",
            "new",
            "--objective",
            "anything",
            "--workspace",
            &scenario.repo(),
            "--allow",
            "filesystem.read",
        ],
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--allow"), "{stderr}");
}

#[test]
fn a_capability_outside_the_locked_namespaces_refuses_to_start() {
    let scenario = Scenario::new();
    let data = scenario.data();
    succeed(oath(&data, &["store", "init"]), "store init");

    let output = oath(
        &data,
        &[
            "session",
            "prompt",
            "session_00000000-0000-7000-8000-000000000000",
            "go",
            "--workspace",
            &scenario.repo(),
            "--model-script",
            &scenario.script("fix.json"),
            "--allow",
            "git.commit",
        ],
    );
    assert!(
        !output.status.success(),
        "`git` is not one of the twelve locked namespaces"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("git.commit"), "{stderr}");
}

/// An answer cut off at its output limit, then the whole of it.
const CUT_THEN_WHOLE: &str = r#"{
  "turns": [
    { "kind": "RESPOND", "finish_reason": "LENGTH",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "the first half" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "the whole answer" }] }
  ]
}"#;

/// Two answers cut off at the output limit, in a row.
const CUT_TWICE: &str = r#"{
  "turns": [
    { "kind": "RESPOND", "finish_reason": "LENGTH",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "half" }] },
    { "kind": "RESPOND", "finish_reason": "LENGTH",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "half again" }] }
  ]
}"#;

// `oath session show` marks a session's last answer where the provider cut it
// off at its output limit, and says nothing of one that was continued to its
// end.
#[test]
fn session_show_marks_a_last_answer_cut_off() {
    let scenario = Scenario::new();
    let data = scenario.data();
    std::fs::write(scenario.dir.path().join("cut.json"), CUT_THEN_WHOLE).unwrap();
    std::fs::write(scenario.dir.path().join("twice.json"), CUT_TWICE).unwrap();
    succeed(oath(&data, &["store", "init"]), "store init");
    let session = succeed(
        oath(
            &data,
            &[
                "session",
                "new",
                "--objective",
                "answer at length",
                "--workspace",
                &scenario.repo(),
            ],
        ),
        "session new",
    )
    .trim()
    .to_owned();
    let prompt = |script: &str| {
        oath(
            &data,
            &[
                "session",
                "prompt",
                &session,
                "tell me",
                "--workspace",
                &scenario.repo(),
                "--model-script",
                &scenario.script(script),
            ],
        )
    };
    let continued = stdout(&prompt("cut.json"));
    assert!(continued.contains("the whole answer"), "{continued}");
    let shown = succeed(oath(&data, &["session", "show", &session]), "session show");
    assert!(!shown.contains("cut off at the output limit"), "{shown}");

    let failed = prompt("twice.json");
    let said = format!(
        "{}{}",
        stdout(&failed),
        String::from_utf8_lossy(&failed.stderr)
    );
    assert!(said.contains("cut off at the output limit"), "{said}");
    let shown = succeed(oath(&data, &["session", "show", &session]), "session show");
    assert!(
        shown.contains("answer    (cut off at the output limit: none of its tool calls ran)"),
        "{shown}"
    );
}
