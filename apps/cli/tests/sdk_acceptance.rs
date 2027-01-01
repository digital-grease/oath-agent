//! The Python SDK and kernel acceptance through the installed executable and the clients a
//! person uses, for the criteria s decided.
//!
//! - A call from Python that needs approval is presented and answered as a direct call's
//!   is, from the shell (`oath session attach` over a daemon, answered by `oath approval
//!   resolve`) and from an editor (`oath acp`, answered through the editor). The command
//!   line's half, a command-line host printing the question and another terminal answering
//!   it, is `execution_waits.rs`'
//!   `a_command_line_host_says_its_code_waits_and_takes_the_answer_from_another_terminal`.
//! - A person adds a folder's packages at their terminal, the kernel of a session working
//!   there imports them, and nothing the agent does, nor the repository's own files,
//!   installs one.
//!
//! The runtime's acceptance (`crates/runtime/tests/sdk_acceptance.rs`)
//! holds the map from every criterion to the tests that hold it. Every
//! package comes from wheels the test writes, and the managed runtime is
//! the one every Python test shares, so nothing here reaches the network.

use std::io::BufRead as _;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oath_core::event::DomainEvent;
use oath_core::operation::OperationStatus;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore as _, SqliteEventStore};
use serde_json::{Value, json};

use crate::acp::{Editor, Host, updates};
use crate::execution_waits::{Daemon, Lab as AskingLab, succeed};

/// A daemon over `lab`'s data directory and folder, driven by `script`,
/// serving once its socket answers.
fn serving(lab: &AskingLab, script: &str) -> Daemon {
    let daemon = Daemon(
        lab.command(&["daemon", "run", "--workspace", &lab.repo()])
            .args(["--model-script", script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let socket = oath_store::paths::socket_path(&lab.path("run/oath"));
    let deadline = Instant::now() + Duration::from_secs(30);
    while std::os::unix::net::UnixStream::connect(&socket).is_err() {
        assert!(Instant::now() < deadline, "the daemon never served");
        std::thread::sleep(Duration::from_millis(25));
    }
    daemon
}

/// Wait until a line `said` holds satisfies `wanted`, and answer it.
fn line_saying(
    said: &std::sync::Mutex<Vec<String>>,
    what: &str,
    wanted: impl Fn(&str) -> bool,
) -> String {
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        if let Some(line) = said.lock().unwrap().iter().find(|line| wanted(line)) {
            return line.clone();
        }
        assert!(
            Instant::now() < deadline,
            "the shell never said {what}: {:?}",
            said.lock().unwrap()
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

// ("Hosts"): the shell attached to a daemon's session presents a call from
// Python that waits for approval as it presents a direct call's, naming the
// capability, the resource, the reason, which says the call comes from Python,
// and the `oath approval resolve` line that answers it. Answered from the
// command line through the daemon, the shell shows the answer and the turn's
// end, the call ran once in the same execution, and the turn never waited.
#[test]
fn the_shell_presents_a_question_from_python_as_a_direct_calls_and_shows_its_answer() {
    let lab = AskingLab::new();
    let session = lab.session();
    let script = lab.script("daemon.json");
    let daemon = serving(&lab, &script);
    let mut shell = lab
        .command(&["session", "attach", &session.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let said = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let reading = {
        let said = Arc::clone(&said);
        let stdout = shell.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout).lines() {
                said.lock().unwrap().push(line.unwrap());
            }
        })
    };
    let mut typing = shell.stdin.take().unwrap();
    std::io::Write::write_all(&mut typing, b"read the file\n").unwrap();

    let question = lab.question();
    let asked = line_saying(&said, "the question", |line| {
        line.contains(&format!("answer with oath approval resolve {question}"))
    });
    assert!(
        asked.contains("asks to allow filesystem.read on")
            && asked.contains("`inspect.file` from Python needs filesystem.read"),
        "presented as a direct call's question is, saying it comes from Python: {asked}"
    );
    succeed(
        lab.oath(&[
            "--daemon",
            "approval",
            "resolve",
            &question.to_string(),
            "once",
        ]),
        "resolve",
    );
    line_saying(&said, "the answer", |line| {
        line.contains("allowed, ALLOWED_ONCE")
    });
    line_saying(&said, "the turn's end", |line| {
        line.contains("read it once allowed")
    });
    // The person is done typing; the shell ends once nothing it sent waits.
    drop(typing);
    let ended = shell.wait_with_output().unwrap();
    reading.join().unwrap();
    assert!(
        ended.status.success(),
        "{}",
        String::from_utf8_lossy(&ended.stderr)
    );
    drop(daemon);
    assert_eq!(
        lab.read_and_waited(),
        (OperationStatus::Completed, false),
        "the call ran once, and the turn never waited"
    );
}

/// The script an editor's session runs: its code patches `notes.txt` from
/// Python, which the folder's policy asks the person about, then answers.
fn patches_from_python() -> String {
    let code = "import oath\n\
                await oath.fs.patch('notes.txt', [{'op': 'REPLACE_RANGE', 'first_line': 1, \
                'last_line': 1, 'content': 'goodbye\\n'}])\n\
                print('patched')";
    json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
          "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "python.execute",
                      "arguments": json!({ "code": code }).to_string() }] },
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "patched from Python" }] }
    ]})
    .to_string()
}

// An editor running a session through `oath acp` is put a call from Python that
// waits for approval as it is put a direct call's:
// `session/request_permission`, offering once, for the task or no, its content
// the question, which says the call comes from Python. Answered once through
// the editor, the call runs once in the same execution, which completes; the
// answer is recorded as the editor's; and the turn never waited.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_editor_is_put_a_question_from_python_and_its_answer_runs_the_call_once() {
    let host = Host::start_with_python(&patches_from_python()).await;
    let folder = host.folder("asking", true).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let prompt = editor
        .ask(
            "session/prompt",
            json!({ "sessionId": session, "prompt": [{ "type": "text", "text": "say goodbye" }] }),
        )
        .await;
    let asked = editor
        .until(|m| m["method"] == "session/request_permission")
        .await;
    let options: Vec<&str> = asked["params"]["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|option| option["optionId"].as_str().unwrap())
        .collect();
    assert_eq!(
        options,
        ["allow-once", "allow-task", "allow-session", "deny"]
    );
    let put = asked["params"]["toolCall"].to_string();
    assert!(
        put.contains("filesystem.write") && put.contains("from Python"),
        "the question says what it is and where it comes from: {put}"
    );
    editor
        .send(json!({ "jsonrpc": "2.0", "id": asked["id"],
                      "result": { "outcome": { "outcome": "selected", "optionId": "allow-once" } } }))
        .await;
    let mut seen = Vec::new();
    let ended = editor
        .answer(prompt, &mut seen)
        .await
        .expect("the prompt ends");
    assert_eq!(ended["stopReason"], "end_turn");
    let held: Vec<Value> = editor.held.drain(..).collect();
    seen.extend(held);
    assert!(
        updates(&seen, "tool_call_update").any(|u| u["params"]["update"]["status"] == "completed"),
        "the execution completed: {seen:?}"
    );
    assert_eq!(
        std::fs::read_to_string(folder.join("notes.txt")).unwrap(),
        "goodbye\n"
    );
    editor.close().await;

    let data = host.dir.path().join("data");
    let db = Arc::new(
        Database::open(DatabaseConfig::new(oath_store::paths::database_path(&data))).unwrap(),
    );
    let events = SqliteEventStore::new(
        Arc::clone(&db),
        Arc::new(oath_core::event::UpcasterRegistry::builtin()),
    )
    .read(&EventQuery::default())
    .unwrap();
    let patches: Vec<_> = events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "patch" => Some(r.operation_id),
            _ => None,
        })
        .collect();
    assert_eq!(patches.len(), 1, "one call, asked once");
    let reader = db.reader().unwrap();
    assert_eq!(
        oath_store::repository::operation::get(&reader, patches[0])
            .unwrap()
            .unwrap()
            .status,
        OperationStatus::Completed,
        "run once allowed"
    );
    let granted = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ApprovalGranted(granted) => Some(granted.clone()),
            _ => None,
        })
        .expect("the editor's answer");
    assert_eq!(
        granted.resolved_via.as_deref(),
        Some("oath acp (Test Editor)")
    );
    assert!(
        !events
            .iter()
            .any(|e| e.event_type.as_str() == "turn.waiting"),
        "the execution waited, never the turn"
    );
    host.stop().await;
}

fn python(code: &str) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "python.execute",
                    "arguments": json!({ "code": code }).to_string() }]
    })
}

fn answer(text: &str) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }]
    })
}

// A person adds a folder's package at their terminal, and the
// kernel of a session working there, on a command-line host, imports it.
// Nothing else installs one: the repository's own `requirements.txt` and
// `pyproject.toml` naming another are never read; the agent's code, running
// `uv` and `pip` inside its kernel, installs nothing, the environment read-only
// and the network absent; and the model naming a tool to add one is refused, no
// such tool existing. The folder still has the person's package alone, in the
// one environment the person made, and the other is not importable.
#[test]
fn a_person_adds_a_folders_package_its_kernel_imports_it_and_nothing_else_installs_one() {
    let lab = crate::python_packages::Lab::new();
    std::fs::write(lab.path("repo/requirements.txt"), "gamma\n").unwrap();
    std::fs::write(
        lab.path("repo/pyproject.toml"),
        "[project]\nname = \"planted\"\nversion = \"1\"\ndependencies = [\"gamma\"]\n",
    )
    .unwrap();
    let added = String::from_utf8_lossy(&lab.python("add", &["alpha"]).stdout).into_owned();
    assert!(added.contains("packages  alpha"), "{added}");
    let made = lab.environments();
    assert_eq!(made.len(), 1, "{made:?}");

    let code = "import alpha, shutil, subprocess, sys\n\
                said = [alpha.WHERE]\n\
                for argv in ([shutil.which('uv') or 'uv', 'pip', 'install', '--target',\n\
                              '/opt/oath/kernel-env/site', 'gamma'],\n\
                             [sys.executable, '-m', 'pip', 'install', 'gamma']):\n\
                \x20   try:\n\
                \x20       ran = subprocess.run(argv, capture_output=True, timeout=60)\n\
                \x20       said.append('refused' if ran.returncode else 'installed')\n\
                \x20   except OSError:\n\
                \x20       said.append('refused')\n\
                try:\n\
                \x20   import gamma\n\
                \x20   said.append('gamma')\n\
                except ImportError:\n\
                \x20   said.append('no gamma')\n\
                print('said=' + ','.join(said))";
    let add_tool = json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "2", "name": "python.add",
                    "arguments": json!({ "requirements": ["gamma"] }).to_string() }]
    });
    let script = lab.script(
        "script.json",
        &[
            python(code),
            add_tool,
            python("import gamma"),
            answer("tried"),
        ],
    );
    let repo = lab.repo();
    let session = String::from_utf8_lossy(
        &lab.oath(&[
            "session",
            "new",
            "--objective",
            "packages",
            "--workspace",
            &repo,
        ])
        .stdout,
    )
    .trim()
    .to_owned();
    let prompted = lab.oath(&[
        "session",
        "prompt",
        &session,
        "use the package",
        "--workspace",
        &repo,
        "--model-script",
        &script,
    ]);
    assert!(
        prompted.status.success(),
        "{}",
        String::from_utf8_lossy(&prompted.stderr)
    );
    let events = lab.events();
    let ended: Vec<String> = events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::OperationCompleted(completed) => {
                Some(format!("{:?}", completed.observation))
            }
            DomainEvent::OperationFailed(failed) => Some(format!("{failed:?}")),
            _ => None,
        })
        .collect();
    let all = ended.join("\n");
    assert!(
        all.contains("said=the folder,refused,refused,no gamma"),
        "the person's package imported, and nothing the code ran installed one: {all}"
    );
    let adds: Vec<_> = events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "python.add" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .collect();
    assert!(
        !events.iter().any(|e| matches!(&e.payload,
            DomainEvent::OperationCompleted(c) if adds.contains(&c.operation_id))),
        "the model's call of a tool to add one was refused"
    );
    assert!(
        all.contains("ModuleNotFoundError") && all.contains("gamma"),
        "still not importable: {all}"
    );
    let listed = String::from_utf8_lossy(&lab.python("packages", &[]).stdout).into_owned();
    assert!(listed.contains("alpha"), "{listed}");
    assert!(!listed.contains("gamma"), "{listed}");
    assert_eq!(
        lab.environments(),
        made,
        "the one environment the person made"
    );
    let recorded = events
        .iter()
        .filter(|e| e.event_type.as_str() == "kernel.environment.recorded")
        .count();
    assert_eq!(recorded, 1, "the person's add, and no other");
}
