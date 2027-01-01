//! What waits for a session's person, in an editor: put to them as a form, which no editor answers for
//! them, where theirs shows one, and in a message with the command to type where it does not; left
//! alone once put away, asked again only when it is another thing, taken back when it was answered
//! elsewhere; and all of it listed by `/waiting`.

use std::path::Path;

use oath_protocol::command::{Request, Response, SessionAttachParams, WorkspaceTrustParams};
use serde_json::{Value, json};

use crate::acp::{Editor, Host};

fn answers(all: &[&str]) -> String {
    let turns: Vec<Value> = (all.iter())
        .map(|text| {
            json!({ "kind": "RESPOND", "finish_reason": "STOP",
                    "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
        })
        .collect();
    json!({ "turns": turns }).to_string()
}

/// An editor that shows forms, and what was put off kept in `put_off`.
async fn with_forms(host: &Host, put_off: Option<&Path>) -> Editor {
    let mut editor = Editor::keeping(&host.endpoint, put_off.map(Path::to_owned));
    let can = json!({ "elicitation": { "form": {} } });
    let params = json!({ "protocolVersion": 1, "clientCapabilities": can });
    (editor.call("initialize", params, &mut Vec::new()).await).expect("initialized");
    editor
}

fn is_form(message: &Value) -> bool {
    message["method"] == "elicitation/create" && message["params"]["mode"] == "form"
}

fn says(message: &Value, words: &str) -> bool {
    (message["params"]["update"]["content"]["text"].as_str())
        .is_some_and(|text| text.contains(words))
}

async fn chooses(editor: &mut Editor, form: &Value, answer: &str) {
    let result = json!({ "action": "accept", "content": { "answer": answer } });
    let said = json!({ "jsonrpc": "2.0", "id": form["id"], "result": result });
    editor.send(said).await;
}

async fn prompted(editor: &mut Editor, session: &str, text: &str) -> Vec<Value> {
    let mut seen = Vec::new();
    let prompt = json!({ "sessionId": session, "prompt": [{ "type": "text", "text": text }] });
    (editor.call("session/prompt", prompt, &mut seen).await).expect("it ends");
    seen
}

/// Whether the folder `session` works in is trusted, as another client is told it.
async fn is_trusted(host: &Host, session: &str) -> bool {
    let (person, _) = host.person().await;
    let attach = Request::SessionAttach(SessionAttachParams {
        session_id: session.parse().unwrap(),
        cursor: None,
    });
    match person.call(attach).await.unwrap() {
        Response::SessionAttach(read) => read.snapshot.untrusted_instructions.is_empty(),
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_folder_is_trusted_by_a_form_and_asked_about_once_it_is_put_off_no_more() {
    let host = Host::start(&answers(&["one", "two"])).await;
    let folder = host.folder("instructed", false).await;
    std::fs::write(folder.join("AGENTS.md"), "Never edit the tests.\n").unwrap();
    let kept = folder.parent().unwrap().join("put-off.json");

    let mut editor = with_forms(&host, Some(&kept)).await;
    let session = editor.open(&folder).await;
    let form = editor.until(is_form).await;
    assert_eq!(form["params"]["sessionId"], session.as_str());
    let message = form["params"]["message"].as_str().unwrap();
    assert!(
        message.starts_with("This folder's AGENTS.md is not followed"),
        "{message}"
    );
    let offered = &form["params"]["requestedSchema"]["properties"]["answer"]["oneOf"];
    assert_eq!(offered[0]["const"], "trust");
    chooses(&mut editor, &form, "not_now").await;
    let seen = prompted(&mut editor, &session, "/waiting").await;
    assert!(
        seen.iter().any(|m| says(m, "oath workspace trust")),
        "{seen:?}"
    );
    assert!(!is_trusted(&host, &session).await);
    editor.close().await;

    // Put off, it is not asked again tomorrow; and it is once it is another thing.
    let mut editor = with_forms(&host, Some(&kept)).await;
    let session = editor.open(&folder).await;
    let seen = prompted(&mut editor, &session, "hello").await;
    assert!(!seen.iter().any(is_form), "{seen:?}");
    std::fs::write(folder.join("CLAUDE.md"), "Nor the docs.\n").unwrap();
    editor.close().await;
    let mut editor = with_forms(&host, Some(&kept)).await;
    let session = editor.open(&folder).await;
    let seen = prompted(&mut editor, &session, "/waiting").await;
    let asked = seen
        .iter()
        .chain(&editor.held)
        .filter(|m| is_form(m))
        .count();
    assert_eq!(
        asked, 0,
        "a file this host reads none of is no other thing: {seen:?}"
    );
    editor.close().await;

    std::fs::remove_file(&kept).unwrap();
    let mut editor = with_forms(&host, Some(&kept)).await;
    let session = editor.open(&folder).await;
    let form = editor.until(is_form).await;
    chooses(&mut editor, &form, "trust").await;
    editor.until(|m| says(m, "This folder is trusted")).await;
    assert!(is_trusted(&host, &session).await);
    editor.close().await;
    host.stop().await;
}

// A form that was put away leaves the thing waiting, and is not put again by itself; an answer given to
// one after the host was started again is done by the one there is now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_form_put_away_leaves_the_thing_waiting_and_one_outlives_its_host() {
    let host = Host::start(&answers(&["one"])).await;
    let folder = host.folder("instructed", false).await;
    std::fs::write(folder.join("AGENTS.md"), "Never edit the tests.\n").unwrap();
    let mut editor = with_forms(&host, None).await;
    let session = editor.open(&folder).await;
    let form = editor.until(is_form).await;
    let host = host.restart(&answers(&["two", "three"])).await;
    let seen = prompted(&mut editor, &session, "hello").await;
    assert!(!seen.iter().any(is_form), "it stands: {seen:?}");
    chooses(&mut editor, &form, "trust").await;
    editor.until(|m| says(m, "This folder is trusted")).await;
    assert!(is_trusted(&host, &session).await);
    editor.close().await;

    let another = host.folder("another", false).await;
    std::fs::write(another.join("AGENTS.md"), "Never edit the tests.\n").unwrap();
    let mut editor = with_forms(&host, None).await;
    let session = editor.open(&another).await;
    let form = editor.until(is_form).await;
    let closed = json!({ "action": "cancel" });
    editor
        .send(json!({ "jsonrpc": "2.0", "id": form["id"], "result": closed }))
        .await;
    let seen = prompted(&mut editor, &session, "hello").await;
    assert!(!seen.iter().any(is_form), "{seen:?}");
    let seen = prompted(&mut editor, &session, "/waiting").await;
    assert!(
        seen.iter().any(|m| says(m, "oath workspace trust")),
        "{seen:?}"
    );
    editor.close().await;
    host.stop().await;
}

// One answered in another client is taken back once the agent has stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_form_answered_elsewhere_is_taken_back() {
    let host = Host::start(&answers(&["one"])).await;
    let folder = host.folder("instructed", false).await;
    std::fs::write(folder.join("AGENTS.md"), "Never edit the tests.\n").unwrap();
    let mut editor = with_forms(&host, None).await;
    let session = editor.open(&folder).await;
    let form = editor.until(is_form).await;
    let (person, _) = host.person().await;
    let path = folder.to_str().unwrap().to_owned();
    let trust = Request::WorkspaceTrust(WorkspaceTrustParams { path });
    person.call(trust).await.unwrap();
    prompted(&mut editor, &session, "hello").await;
    let back = editor.until(|m| m["method"] == "$/cancel_request").await;
    assert_eq!(back["params"]["requestId"], form["id"]);
    let seen = prompted(&mut editor, &session, "/waiting").await;
    assert!(
        seen.iter().any(|m| says(m, "Nothing waits for you")),
        "{seen:?}"
    );
    editor.close().await;
    host.stop().await;
}

/// All that was said in `seen`, joined as an editor joins it.
fn told(seen: &[Value]) -> String {
    (seen.iter())
        .filter_map(|m| m["params"]["update"]["content"]["text"].as_str())
        .collect()
}

/// A turn that asks `question`, offering `choices`, and one that answers once it is told.
fn asks(question: &str, choices: &[&str]) -> [Value; 2] {
    let arguments = json!({ "question": question, "choices": choices }).to_string();
    [
        json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL",
                "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "person.ask",
                            "arguments": arguments }] }),
        json!({ "kind": "RESPOND", "finish_reason": "STOP",
                "items": [{ "kind": "ASSISTANT_TEXT", "text": "as you say" }] }),
    ]
}

/// What was said to the agent's questions, as the host recorded it.
async fn answered(host: &Host, session: &str) -> Vec<String> {
    let (person, mut events) = host.person().await;
    let attach = Request::SessionAttach(SessionAttachParams {
        session_id: session.parse().unwrap(),
        cursor: Some(oath_protocol::cursor::EventCursor::BEGINNING),
    });
    person.call(attach).await.unwrap();
    let mut said = Vec::new();
    while let Some(frame) = events.next().await {
        match frame.event.as_str() {
            "session.question.answered" => {
                said.push(frame.data["answer"].as_str().unwrap().to_owned());
            }
            "session.caught_up" => break,
            _ => {}
        }
    }
    said
}

// The agent's question is a form where the editor shows one, and the prompt stays open while it
// stands: the turn goes on with the choice, the words, or that its person would rather not say. One put
// away is asked in the chat, where the next prompt answers it. A question for a secret reaches nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agents_question_is_a_form_and_the_turn_goes_on_with_its_answer() {
    let branch = || asks("Which branch?", &["main", "dev"]);
    let mut turns = Vec::new();
    for _ in 0..3 {
        turns.extend(branch());
    }
    turns.extend(asks("What is your GitHub password?", &[]));
    let host = Host::start(&json!({ "turns": turns }).to_string()).await;
    let folder = host.folder("asking", false).await;
    let mut editor = with_forms(&host, None).await;
    let session = editor.open(&folder).await;
    let prompt =
        |text: &str| json!({ "sessionId": session, "prompt": [{ "type": "text", "text": text }] });

    let asked = editor.ask("session/prompt", prompt("go")).await;
    let form = editor.until(is_form).await;
    assert!(
        form["params"]["message"]
            .as_str()
            .unwrap()
            .contains("Which branch?")
    );
    let content = json!({ "choice": "dev", "words": "and push nothing" });
    let result = json!({ "action": "accept", "content": content });
    editor
        .send(json!({ "jsonrpc": "2.0", "id": form["id"], "result": result }))
        .await;
    let mut seen = Vec::new();
    let ended = editor.answer(asked, &mut seen).await.unwrap();
    assert_eq!(ended["stopReason"], "end_turn");
    assert!(told(&seen).contains("as you say"), "it went on: {seen:?}");

    let asked = editor.ask("session/prompt", prompt("again")).await;
    let form = editor.until(is_form).await;
    let declined = json!({ "action": "decline" });
    editor
        .send(json!({ "jsonrpc": "2.0", "id": form["id"], "result": declined }))
        .await;
    editor.answer(asked, &mut seen).await.unwrap();

    let asked = editor.ask("session/prompt", prompt("once more")).await;
    let form = editor.until(is_form).await;
    let cancelled = json!({ "action": "cancel" });
    editor
        .send(json!({ "jsonrpc": "2.0", "id": form["id"], "result": cancelled }))
        .await;
    let mut seen = Vec::new();
    editor.answer(asked, &mut seen).await.unwrap();
    assert!(
        seen.iter().any(|m| says(m, "Which branch? (main / dev)")),
        "{seen:?}"
    );
    prompted(&mut editor, &session, "main, please").await;
    assert_eq!(
        answered(&host, &session).await,
        [
            "dev. and push nothing",
            "I would rather not say.",
            "main, please"
        ]
    );

    let seen = prompted(&mut editor, &session, "log in").await;
    assert!(!seen.iter().any(is_form), "{seen:?}");
    assert!(told(&seen).contains("as you say"), "{seen:?}");
    editor.close().await;
    host.stop().await;
}

/// Ask the page at `at` for `what`, as itself.
async fn asked_of_the_page(at: &str, what: &str, body: &str) -> Value {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut stream = tokio::net::TcpStream::connect(at).await.unwrap();
    let request = format!(
        "POST /{what} HTTP/1.1\r\nhost: {at}\r\norigin: http://{at}\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    serde_json::from_str(answer.split_once("\r\n\r\n").unwrap().1).unwrap()
}

// The page of the agent's browser is opened by the editor at an address with nothing in it that lets
// anybody in: whoever opens it is shown a code, and the page is let in once its person says, in their
// editor, that theirs shows that code. One they say is not theirs is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_browsers_page_is_known_by_the_code_its_person_names_in_the_editor() {
    let host = Host::start(&answers(&["one"])).await;
    let folder = host.folder("watched", false).await;
    let mut editor = Editor::start(&host.endpoint);
    let can = json!({ "elicitation": { "form": {}, "url": {} } });
    let params = json!({ "protocolVersion": 1, "clientCapabilities": can });
    (editor.call("initialize", params, &mut Vec::new()).await).expect("initialized");
    let session = editor.open(&folder).await;
    let seen = prompted(&mut editor, &session, "/browser").await;
    let page = (seen.iter())
        .find(|m| m["method"] == "elicitation/create" && m["params"]["mode"] == "url")
        .expect("the editor opens it");
    let url = page["params"]["url"].as_str().unwrap();
    let at = url
        .strip_prefix("http://")
        .unwrap()
        .strip_suffix('/')
        .unwrap();

    let another = asked_of_the_page(at, "visit", "").await;
    let form = editor.until(is_form).await;
    let message = form["params"]["message"].as_str().unwrap();
    assert!(
        message.contains(another["code"].as_str().unwrap()),
        "{message}"
    );
    chooses(&mut editor, &form, "not_mine").await;
    let mine = asked_of_the_page(at, "visit", "").await;
    let form = editor.until(is_form).await;
    chooses(&mut editor, &form, "mine").await;
    let over = editor
        .until(|m| m["method"] == "elicitation/complete")
        .await;
    assert_eq!(
        over["params"]["elicitationId"],
        page["params"]["elicitationId"]
    );
    let ticket = |of: &Value| of["ticket"].as_str().unwrap().to_owned();
    let let_in = asked_of_the_page(at, "wait", &ticket(&mine)).await;
    assert!(let_in["secret"].is_string(), "{let_in}");
    let refused = asked_of_the_page(at, "wait", &ticket(&another)).await;
    assert!(refused["why"].is_string(), "{refused}");
    editor.close().await;
    host.stop().await;
}

// A session loaded again while its agent's question stands asks it once, and an answer that was not
// offered is none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_question_that_stands_is_asked_once_however_often_its_session_is_loaded() {
    let script = json!({ "turns": asks("Which branch?", &["main", "dev"]) }).to_string();
    let host = Host::start(&script).await;
    let folder = host.folder("asking", false).await;
    let mut editor = with_forms(&host, None).await;
    let session = editor.open(&folder).await;
    let prompt = json!({ "sessionId": session, "prompt": [{ "type": "text", "text": "go" }] });
    let asked = editor.ask("session/prompt", prompt).await;
    let form = editor.until(is_form).await;
    let loads = json!({ "sessionId": session, "cwd": folder, "mcpServers": [] });
    let mut seen = Vec::new();
    let resumed = editor.ask("session/resume", loads).await;
    editor
        .send(json!({ "jsonrpc": "2.0", "id": form["id"],
                        "result": { "action": "accept", "content": { "choice": "neither" } } }))
        .await;
    editor.answer(asked, &mut seen).await.unwrap();
    let _ = editor.answer(resumed, &mut seen).await;
    assert!(!seen.iter().any(is_form), "{seen:?}");
    assert!(
        seen.iter().any(|m| says(m, "Which branch? (main / dev)")),
        "asked in the chat: {seen:?}"
    );
    prompted(&mut editor, &session, "main").await;
    assert_eq!(answered(&host, &session).await, ["main"]);
    editor.close().await;
    host.stop().await;
}

// A local server the editor passes waits for its person, by a form that says what it runs and what it is
// given and has a box for each thing it may do. Let run, it is so after its host was started again, and
// a value it is given is never shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_editors_local_server_is_let_run_by_a_form_and_stays_so_across_a_restart() {
    let host = Host::start(&answers(&["one"])).await;
    let folder = host.folder("served", false).await;
    let mut editor = with_forms(&host, None).await;
    let server = json!({ "name": "Tracker", "command": "/usr/bin/env", "args": ["true"],
                         "env": [{ "name": "TRACKER_TOKEN", "value": "tr_0123456789abcdef" },
                                 { "name": "PATH", "value": "/usr/bin" }] });
    let opens = json!({ "cwd": folder, "mcpServers": [server] });
    let opened = editor
        .call("session/new", opens, &mut Vec::new())
        .await
        .unwrap();
    let session = opened["sessionId"].as_str().unwrap().to_owned();
    let form = editor.until(is_form).await;
    let message = form["params"]["message"].as_str().unwrap();
    for said in [
        "`Tracker` run?",
        "/usr/bin/env true",
        "TRACKER_TOKEN",
        "not given PATH",
    ] {
        assert!(message.contains(said), "{said}\nin {message}");
    }
    assert!(!message.contains("tr_0123"), "{message}");
    let result = json!({ "action": "accept", "content": { "answer": "run", "read": true } });
    editor
        .send(json!({ "jsonrpc": "2.0", "id": form["id"], "result": result }))
        .await;
    editor.until(|m| says(m, "It takes part")).await;
    let seen = prompted(&mut editor, &session, "/servers").await;
    assert!(
        told(&seen).contains("next looks for a tool, and may read this project"),
        "{}",
        told(&seen)
    );

    let looks = json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "integrations.search_tools",
                    "arguments": json!({ "query": "track" }).to_string() }] });
    let says_so = json!({ "kind": "RESPOND", "finish_reason": "STOP",
                          "items": [{ "kind": "ASSISTANT_TEXT", "text": "two" }] });
    let script = json!({ "turns": [says_so, looks, says_so] }).to_string();
    let host = host.restart(&script).await;
    let seen = prompted(&mut editor, &session, "hello").await;
    assert!(!seen.iter().any(is_form), "{seen:?}");
    let seen = prompted(&mut editor, &session, "/servers").await;
    assert!(
        told(&seen).contains("next looks for a tool, and may read this project"),
        "{}",
        told(&seen)
    );
    // What it runs is no server, which its person is told as soon as it is known.
    let mut seen = prompted(&mut editor, &session, "look").await;
    if !seen.iter().any(|m| says(m, "did not start")) {
        seen.push(editor.until(|m| says(m, "did not start")).await);
    }
    let seen = prompted(&mut editor, &session, "/servers").await;
    assert!(
        told(&seen).contains("Tracker (tracker): did not start: "),
        "{}",
        told(&seen)
    );
    prompted(&mut editor, &session, "/servers disable tracker").await;
    let seen = prompted(&mut editor, &session, "/waiting").await;
    assert!(
        told(&seen).contains("`/servers enable tracker`"),
        "{}",
        told(&seen)
    );
    editor.close().await;
    host.stop().await;
}

// A yes typed is to the server as its person was shown it: where a file of the project it runs has changed
// since, they are shown it again, and it is let run once they say so of that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_changed_since_it_was_shown_is_shown_again_before_it_is_let_run() {
    let host = Host::start(&answers(&["one"])).await;
    let folder = host.folder("served", false).await;
    std::fs::write(folder.join("server.py"), "print('one')\n").unwrap();
    let mut editor = with_forms(&host, None).await;
    let server = json!({ "name": "Tracker", "command": "/usr/bin/python3", "args": ["server.py"],
                         "env": [] });
    let opens = json!({ "cwd": folder, "mcpServers": [server] });
    let opened = editor
        .call("session/new", opens, &mut Vec::new())
        .await
        .unwrap();
    let session = opened["sessionId"].as_str().unwrap().to_owned();
    let form = editor.until(is_form).await;
    let message = form["params"]["message"].as_str().unwrap();
    assert!(
        message.contains("It runs server.py of this project"),
        "{message}"
    );
    std::fs::write(folder.join("server.py"), "print('another')\n").unwrap();
    let seen = prompted(&mut editor, &session, "/servers enable tracker").await;
    assert!(
        told(&seen).contains("changed since you were shown it"),
        "{}",
        told(&seen)
    );
    let seen = prompted(&mut editor, &session, "/servers enable tracker").await;
    assert!(told(&seen).contains("takes part"), "{}", told(&seen));
    editor.close().await;
    host.stop().await;
}
