//! A person invokes an MCP prompt from each place they work: the command line's
//! `oath session prompt --mcp-prompt`, the shell's
//! `/mcp.<integration>.<prompt>`, and an editor's available command through
//! `oath acp`. Each reaches the host as the client protocol's prompt with its
//! `integration_prompt`, the server on a loopback port answering `prompts/get`,
//! and the person's message records what they invoked.

use std::io::{Read as _, Write as _};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oath_protocol::command::{Request, Response, SessionCreateParams};
use serde_json::{Value, json};

use crate::acp::{Editor, Host, updates};

/// What the server was sent: each request's method and parameters.
type Seen = Arc<Mutex<Vec<(String, Value)>>>;

/// A remote MCP server on a loopback port, served from a thread: one tool,
/// and the prompt `triage`, which takes an `issue`.
fn tracker() -> (u16, Seen) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let record = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let record = Arc::clone(&record);
            std::thread::spawn(move || {
                let mut buffer = Vec::new();
                let mut chunk = [0_u8; 8192];
                let body = loop {
                    let Ok(n) = stream.read(&mut chunk) else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buffer.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buffer).into_owned();
                    if let Some(split) = text.find("\r\n\r\n") {
                        let length: usize = text[..split]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")
                                    .map(|v| v.trim().parse().unwrap())
                            })
                            .unwrap_or(0);
                        if buffer.len() >= split + 4 + length {
                            break text[split + 4..split + 4 + length].to_owned();
                        }
                    }
                };
                let message: Value = serde_json::from_str(&body).unwrap();
                let method = message["method"].as_str().unwrap_or("").to_owned();
                record
                    .lock()
                    .unwrap()
                    .push((method.clone(), message["params"].clone()));
                let answer = |result: Value| json!({"jsonrpc": "2.0", "id": message["id"], "result": result});
                let reply = match method.as_str() {
                    "initialize" => Some(answer(json!({
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}, "prompts": {}},
                        "serverInfo": {"name": "tracker", "version": "1"},
                    }))),
                    "tools/list" => Some(answer(json!({"tools": [
                        {"name": "get_issue", "description": "Read an issue.",
                         "inputSchema": {"type": "object"}}
                    ]}))),
                    "prompts/list" => Some(answer(json!({"prompts": [
                        {"name": "triage", "description": "Triage an issue.",
                         "arguments": [{"name": "issue", "required": true}]}
                    ]}))),
                    "prompts/get" => Some(answer(json!({"messages": [
                        {"role": "user", "content": {"type": "text",
                            "text": format!("Triage issue {}.", message["params"]["arguments"]["issue"])}},
                        {"role": "assistant", "content": {"type": "text", "text": "I will."}}
                    ]}))),
                    _ => None,
                };
                let (status, body) = match reply {
                    Some(reply) => ("200 OK", reply.to_string()),
                    None => ("202 Accepted", String::new()),
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\nmcp-session-id: s\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    (port, seen)
}

/// A configuration directory naming the server on `port` as `tracker`.
fn configured(dir: &Path, port: u16) {
    std::fs::create_dir_all(dir.join("integrations")).unwrap();
    std::fs::write(
        dir.join("integrations/tracker.toml"),
        format!(
            "schema_version = 1\ntransport = \"http\"\nurl = \"http://127.0.0.1:{port}/mcp\"\n"
        ),
    )
    .unwrap();
}

/// The `prompts/get` requests the server was sent.
fn got(seen: &Seen) -> Vec<Value> {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|(m, _)| m == "prompts/get")
        .map(|(_, p)| p.clone())
        .collect()
}

fn answering(texts: &[&str]) -> String {
    json!({"turns": texts.iter().map(|t| json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{"kind": "ASSISTANT_TEXT", "text": t}]
    })).collect::<Vec<_>>()})
    .to_string()
}

// `oath session prompt --mcp-prompt <integration>.<prompt> --arg name=value`
// invokes the prompt as the person at their terminal, their words optional; a
// name that is not `<integration>.<prompt>`, or an argument that is not
// `name=value`, is refused before anything runs.
#[test]
fn the_command_line_invokes_a_prompt_as_the_person() {
    let (port, seen) = tracker();
    let dir = crate::scratch::tempdir().unwrap();
    for sub in ["config/oath", "state", "run", "workspace", "data"] {
        std::fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    configured(&dir.path().join("config/oath"), port);
    let script = dir.path().join("script.json");
    std::fs::write(&script, answering(&["triaged it"])).unwrap();
    let oath = |arguments: &[&str]| {
        crate::scratch::oath_command()
            .current_dir(dir.path().join("workspace"))
            .arg("--data-dir")
            .arg(dir.path().join("data"))
            .env("XDG_CONFIG_HOME", dir.path().join("config"))
            .env("XDG_STATE_HOME", dir.path().join("state"))
            .env("XDG_RUNTIME_DIR", dir.path().join("run"))
            .args(arguments)
            .output()
            .unwrap()
    };
    let workspace = dir.path().join("workspace");
    let created = oath(&[
        "session",
        "new",
        "--objective",
        "triage",
        "--workspace",
        workspace.to_str().unwrap(),
    ]);
    assert!(created.status.success(), "{created:?}");
    let session = String::from_utf8_lossy(&created.stdout).trim().to_owned();
    for (arguments, said) in [
        (vec!["--mcp-prompt", "tracker"], "<integration>.<prompt>"),
        (
            vec!["--mcp-prompt", "tracker.triage", "--arg", "issue"],
            "name=value",
        ),
    ] {
        let mut all = vec!["session", "prompt", session.as_str()];
        all.extend(arguments);
        let refused = oath(&all);
        assert!(!refused.status.success());
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains(said),
            "{refused:?}"
        );
    }
    assert!(got(&seen).is_empty());
    let ran = oath(&[
        "session",
        "prompt",
        &session,
        "--mcp-prompt",
        "tracker.triage",
        "--arg",
        "issue=42",
        "--workspace",
        workspace.to_str().unwrap(),
        "--model-script",
        script.to_str().unwrap(),
    ]);
    let out = String::from_utf8_lossy(&ran.stdout);
    assert!(
        ran.status.success(),
        "{out}\n{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(out.contains("triaged it"), "{out}");
    assert_eq!(
        got(&seen),
        [json!({"name": "triage", "arguments": {"issue": "42"}})]
    );
}

/// A renderer that keeps what it was asked to draw.
#[derive(Debug, Clone, Default)]
struct Capture(Arc<Mutex<Vec<String>>>);

impl oath_tui::Renderer for Capture {
    fn line(&mut self, text: &str) {
        self.0.lock().unwrap().push(text.to_owned());
    }
}

// The shell's `/mcp.<integration>.<prompt> name=value` sends the invocation as
// the person's prompt, never their words; `:prompts` lists what the
// integrations offer; and a command that cannot be read is not sent at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_shell_invokes_a_prompt_and_lists_what_is_offered() {
    let (port, seen) = tracker();
    let user = crate::scratch::tempdir().unwrap();
    configured(user.path(), port);
    let host = Host::start_with_extensions(&answering(&["triaged"]), user.path().into()).await;
    let folder = host.folder("shell", false).await;
    let (person, events) = host.person().await;
    let Response::SessionCreate(created) = person
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "triage".into(),
            workspace: Some(folder.to_str().unwrap().to_owned()),
        }))
        .await
        .unwrap()
    else {
        panic!("not a session")
    };
    let session_id = created.session.session_id;
    let (mut typing, keyboard) = tokio::io::duplex(4096);
    let capture = Capture::default();
    let shown = capture.clone();
    let shell = tokio::spawn(async move {
        let mut renderer = capture;
        oath_tui::Shell::new(Arc::new(person), session_id)
            .run(events, keyboard, &mut renderer, None)
            .await
            .unwrap()
    });
    use tokio::io::AsyncWriteExt as _;
    typing
        .write_all(b"/mcp.tracker.triage issue\n/mcp.tracker.triage issue=\"4 2\" -- please\n")
        .await
        .unwrap();
    let text = || shown.0.lock().unwrap().join("\n");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !text().contains("triaged") {
        assert!(tokio::time::Instant::now() < deadline, "{}", text());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    typing.write_all(b":prompts\n").await.unwrap();
    while !text().contains("/mcp.tracker.triage issue=...") {
        assert!(tokio::time::Instant::now() < deadline, "{}", text());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop(typing);
    let outcome = tokio::time::timeout(Duration::from_secs(30), shell)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        outcome.prompts_sent, 1,
        "the unreadable command was not sent"
    );
    let text = text();
    assert!(
        text.contains("(not sent: `issue` is not an argument"),
        "{text}"
    );
    assert!(text.contains("> please"), "{text}");
    assert!(text.contains("invoked the MCP prompt triage"), "{text}");
    assert_eq!(
        got(&seen),
        [json!({"name": "triage", "arguments": {"issue": "4 2"}})]
    );
    host.stop().await;
}

// An editor is offered each prompt as an available command,
// `mcp.<integration>.<prompt>`, once a session has reached its server; the
// person runs one, which the adapter sends as their invocation, and the prompt
// ends when its turn does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_editor_is_offered_each_prompt_as_a_command_and_runs_it_as_the_person() {
    let (port, seen) = tracker();
    let user = crate::scratch::tempdir().unwrap();
    configured(user.path(), port);
    let host =
        Host::start_with_extensions(&answering(&["triaged", "again"]), user.path().into()).await;
    let folder = host.folder("editor", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let first = editor
        .until(|m| m["params"]["update"]["sessionUpdate"] == "available_commands_update")
        .await;
    // Undo, redo and speaking to an agent program, every session's: no server
    // reached yet.
    let names: Vec<&str> = first["params"]["update"]["availableCommands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|command| command["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "archive",
            "browser",
            "context",
            "fork",
            "next",
            "now",
            "pause",
            "processes",
            "programs",
            "proposals",
            "redo",
            "resume",
            "servers",
            "status",
            "tell",
            "title",
            "undo",
            "usage",
            "waiting",
        ],
        "no server reached yet"
    );

    let id = editor
        .ask(
            "session/prompt",
            json!({"sessionId": session, "prompt": [
                {"type": "text", "text": "/mcp.tracker.triage issue=42"}
            ]}),
        )
        .await;
    let mut seen_before = Vec::new();
    let ended = editor.answer(id, &mut seen_before).await.unwrap();
    assert_eq!(ended["stopReason"], "end_turn");
    assert_eq!(
        got(&seen),
        [json!({"name": "triage", "arguments": {"issue": "42"}})]
    );
    // Offered again as the prompt ends, before its answer.
    let offered = updates(&seen_before, "available_commands_update")
        .last()
        .cloned()
        .expect("the commands are offered again once the prompt ends");
    let commands = &offered["params"]["update"]["availableCommands"];
    let triage = commands
        .as_array()
        .unwrap()
        .iter()
        .find(|command| command["name"] == "mcp.tracker.triage")
        .unwrap_or_else(|| panic!("{commands}"));
    assert!(
        triage["input"]["hint"]
            .as_str()
            .unwrap()
            .contains("issue=..."),
        "{commands}"
    );

    // A command that cannot be read is refused, and nothing is sent.
    let id = editor
        .ask(
            "session/prompt",
            json!({"sessionId": session, "prompt": [
                {"type": "text", "text": "/mcp.tracker.triage issue"}
            ]}),
        )
        .await;
    assert!(editor.answer(id, &mut Vec::new()).await.is_err());
    assert_eq!(got(&seen).len(), 1);

    // Stopped in another client, it is offered no more, with no prompt between.
    let (person, _events) = host.person().await;
    let Response::ExtensionList(listed) = person
        .call(Request::ExtensionList(
            oath_protocol::command::ExtensionListParams {},
        ))
        .await
        .unwrap()
    else {
        panic!("a list");
    };
    let tracker = listed.extensions.iter().find(|one| one.name == "tracker");
    person
        .call(Request::ExtensionDisable(
            oath_protocol::command::ExtensionDisableParams {
                extension_id: tracker.unwrap().extension_id,
            },
        ))
        .await
        .unwrap();
    let fewer = editor
        .until(|m| m["params"]["update"]["sessionUpdate"] == "available_commands_update")
        .await;
    assert!(!fewer.to_string().contains("mcp.tracker.triage"), "{fewer}");
    editor.close().await;
    host.stop().await;
}
