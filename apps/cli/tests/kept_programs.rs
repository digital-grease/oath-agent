//! The programs an agent keeps running, from a terminal and from an editor: listed, followed as they
//! print, typed to and stopped, each by the host's own daemon.

use std::process::Stdio;

use oath_protocol::transport::Endpoint;
use serde_json::{Value, json};

use crate::acp::{Editor, Host};

/// Keeps a program running that says back what it is told, and says so.
fn keeps() -> String {
    json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
          "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "process.start",
                      "arguments": json!({ "argv": ["/bin/sh", "-c",
                          "echo ready; while read -r line; do echo \"got $line\"; done"] })
                          .to_string() }] },
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "it runs" }] },
    ] })
    .to_string()
}

fn prompt(session: &str, text: &str) -> Value {
    json!({ "sessionId": session, "prompt": [{ "type": "text", "text": text }] })
}

/// `oath process` at a terminal, against `host`.
fn process(host: &Host, arguments: &[&str]) -> tokio::process::Command {
    let Endpoint::UnixSocket(socket) = &host.endpoint else {
        panic!("a socket")
    };
    let mut command = crate::scratch::oath_command();
    command
        .arg("--data-dir")
        .arg(host.dir.path().join("data"))
        .env("XDG_CONFIG_HOME", host.dir.path().join("config"))
        .env("XDG_RUNTIME_DIR", host.dir.path())
        .env("XDG_STATE_HOME", host.dir.path().join("state"))
        .arg("--socket")
        .arg(socket)
        .arg("process")
        .args(arguments)
        .stdin(Stdio::null());
    command.into()
}

/// What it said, and whether it did it.
async fn said(host: &Host, arguments: &[&str]) -> (String, bool) {
    let output = process(host, arguments).output().await.unwrap();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    (
        text(&output.stdout) + &text(&output.stderr),
        output.status.success(),
    )
}

/// Each of `seen` that tells an editor of a `kind`.
fn updates<'a>(seen: &'a [Value], kind: &'a str) -> Vec<&'a Value> {
    crate::acp::updates(seen, kind)
        .map(|message| &message["params"]["update"])
        .collect()
}

/// The text of the call `id` as it is now: what it was last written as.
fn shown(seen: &[Value], id: &str) -> String {
    updates(seen, "tool_call_update")
        .into_iter()
        .rfind(|update| update["toolCallId"] == id && update.get("content").is_some())
        .map(|update| {
            update["content"][0]["content"]["text"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .unwrap_or_default()
}

// From an editor: the program is listed; what it prints is a call of its own, written again as more
// comes; what is typed to it is told of and not repeated; and stopped, its call says who did it. A
// secret is not taken there, since an editor keeps what is written in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_editor_follows_types_to_and_stops_what_its_agent_keeps_running() {
    let host = Host::start(&keeps()).await;
    let folder = host.folder("repo", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let mut seen = Vec::new();
    for text in ["serve it", "/processes"] {
        editor
            .call("session/prompt", prompt(&session, text), &mut seen)
            .await
            .unwrap();
    }
    let said: String = updates(&seen, "agent_message_chunk")
        .iter()
        .filter_map(|update| update["content"]["text"].as_str())
        .collect();
    assert!(said.contains("echo ready; while read"), "{said}");
    assert!(said.contains("runs for"), "{said}");

    let mut seen = Vec::new();
    editor
        .call(
            "session/prompt",
            prompt(&session, "/processes echo"),
            &mut seen,
        )
        .await
        .unwrap();
    let call = updates(&seen, "tool_call")[0]["toolCallId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(updates(&seen, "tool_call")[0]["status"], "in_progress");
    while !shown(&seen, &call).contains("ready") {
        seen.push(editor.next().await);
    }
    editor
        .call(
            "session/prompt",
            prompt(&session, "/processes type an-uncommon-word"),
            &mut seen,
        )
        .await
        .unwrap();
    while !shown(&seen, &call).contains("got an-uncommon-word") {
        seen.push(editor.next().await);
    }
    for refused in ["/processes type --hidden", "/processes stop nothing-such"] {
        let error = editor
            .call("session/prompt", prompt(&session, refused), &mut Vec::new())
            .await
            .unwrap_err();
        assert_eq!(error["code"], -32602, "{refused}: {error}");
    }
    editor
        .call(
            "session/prompt",
            prompt(&session, "/processes stop"),
            &mut seen,
        )
        .await
        .unwrap();
    let over = |seen: &[Value]| {
        updates(seen, "tool_call_update")
            .iter()
            .any(|update| update["toolCallId"] == call.as_str() && update["status"] == "completed")
    };
    while !over(&seen) {
        seen.push(editor.next().await);
    }
    let last = shown(&seen, &call);
    assert!(last.contains("you stopped it"), "{last}");
    host.stop().await;
}

// From a terminal: the list, what it prints as it comes until it ends, words by argument, from
// standard input and unseen, and a stop, each by the end of its name; and what names none is said
// to, and is a mistake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_terminal_lists_follows_types_to_and_stops_one() {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

    let host = Host::start(&keeps()).await;
    let folder = host.folder("repo", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    editor
        .call(
            "session/prompt",
            prompt(&session, "serve it"),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    let (list, listed) = said(&host, &["list", &session]).await;
    assert!(listed && list.contains("echo ready; while read"), "{list}");
    let which = list
        .split_once('…')
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .unwrap()
        .to_owned();

    let mut following = process(&host, &["show", &which, "--follow", "--session", &session])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = tokio::io::BufReader::new(following.stdout.take().unwrap()).lines();
    assert_eq!(lines.next_line().await.unwrap().unwrap(), "ready");
    let of = ["--session", session.as_str()];
    let typed = said(
        &host,
        &[&["type", &which, "two", "words"][..], &of[..]].concat(),
    )
    .await;
    assert!(typed.1, "{}", typed.0);
    assert_eq!(lines.next_line().await.unwrap().unwrap(), "got two words");

    for (flag, given, got) in [
        ("-", "piped", "got piped"),
        ("--hidden", "hunter2222", "got [secret redacted]"),
    ] {
        let mut typing = process(&host, &[&["type", &which, flag][..], &of[..]].concat())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = typing.stdin.take().unwrap();
        input
            .write_all(format!("{given}\n").as_bytes())
            .await
            .unwrap();
        drop(input);
        let output = typing.wait_with_output().await.unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(lines.next_line().await.unwrap().unwrap(), got);
    }

    let (why, done) = said(&host, &[&["stop", "nothing-such"][..], &of[..]].concat()).await;
    assert!(
        !done && why.contains("names nothing your agents keep running"),
        "{why}"
    );
    let (why, done) = said(&host, &[&["stop"][..], &of[..]].concat()).await;
    assert!(done && why.contains("you stopped it"), "{why}");
    assert_eq!(lines.next_line().await.unwrap(), None);
    assert!(following.wait().await.unwrap().success());
    let (shown, done) = said(&host, &[&["show", &which][..], &of[..]].concat()).await;
    assert!(done && shown.contains("got two words"), "{shown}");
    assert!(!shown.contains("hunter2222"), "{shown}");
    host.stop().await;
}

// Four looks of one connection wait at once, and one more is answered with what there is, so that
// following never takes all a client may ask at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fifth_look_that_would_wait_is_answered_at_once() {
    use oath_protocol::command::{Request, Response};
    use oath_protocol::processes::{ProcessListParams, ProcessLookParams};

    let host = Host::start(&keeps()).await;
    let folder = host.folder("repo", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    editor
        .call(
            "session/prompt",
            prompt(&session, "serve it"),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    let (client, _events) = host.person().await;
    let client = std::sync::Arc::new(client);
    let request = Request::ProcessList(ProcessListParams {
        session_id: session.parse().unwrap(),
    });
    let Response::ProcessList(listed) = client.call(request).await.unwrap() else {
        panic!("a list")
    };
    let process_id = listed.processes[0].process_id;
    let look = |from: u64| {
        let client = std::sync::Arc::clone(&client);
        async move {
            let request = Request::ProcessLook(ProcessLookParams {
                process_id,
                from: Some(from),
                most: None,
                wait_ms: 10_000,
            });
            client.call(request).await.unwrap()
        }
    };
    // All it printed so far, so that each look waits.
    let Response::ProcessLook(there) = look(0).await else {
        panic!("a look")
    };
    assert_eq!(there.text, "ready\n");
    let waiting: Vec<_> = (0..4).map(|_| tokio::spawn(look(there.to))).collect();
    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    assert!(waiting.iter().all(|one| !one.is_finished()));
    let began = std::time::Instant::now();
    let Response::ProcessLook(fifth) = look(there.to).await else {
        panic!("a look")
    };
    assert_eq!(fifth.text, "");
    assert!(began.elapsed() < std::time::Duration::from_secs(5));
    for one in waiting {
        one.abort();
    }
    host.stop().await;
}
