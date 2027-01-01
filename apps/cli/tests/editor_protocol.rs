//! What the Agent Client Protocol requires of an agent, the adapter driven as an editor drives it
//! against a real daemon: messages taken in the order they came, a cancelled prompt answered so
//! whatever it came to, a close that stops what is at work and shows its end, one request
//! cancelled and nothing beside it, and a session told of after the answer that opened it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oath_core::ids::SessionId;
use oath_protocol::command::{
    Request, Response, SessionAttachParams, SessionListParams, SessionPromptParams,
};
use oath_protocol::dto::{TurnIntent, TurnOutcome};
use oath_protocol::event_name::PublicEvent;
use oath_protocol::transport::Endpoint;
use serde_json::{Value, json};

use crate::acp::{Editor, Host, runs, updates};

fn prompt(session: &str, text: &str) -> Value {
    json!({ "sessionId": session, "prompt": [{ "type": "text", "text": text }] })
}

/// A notification of `method`.
fn told(method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "method": method, "params": params })
}

/// Scripts one after another.
fn all_of(scripts: &[String]) -> String {
    let turns: Vec<Value> = (scripts.iter())
        .map(|script| serde_json::from_str::<Value>(script).unwrap())
        .flat_map(|mut script| match script["turns"].take() {
            Value::Array(turns) => turns,
            other => panic!("{other}"),
        })
        .collect();
    json!({ "turns": turns }).to_string()
}

fn answers(text: &str) -> String {
    json!({ "turns": [{ "kind": "RESPOND", "finish_reason": "STOP",
                        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] }] })
    .to_string()
}

/// How each turn of `session` ended, the oldest first.
async fn endings(host: &Host, session: &str) -> Vec<TurnOutcome> {
    let (person, mut events) = host.person().await;
    person
        .call(Request::SessionAttach(SessionAttachParams {
            session_id: session.parse().unwrap(),
            cursor: Some(oath_protocol::cursor::EventCursor::BEGINNING),
        }))
        .await
        .unwrap();
    let mut ended = Vec::new();
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(20), events.next())
            .await
            .unwrap()
            .unwrap();
        match frame.event.as_str() {
            "turn.completed" => {
                ended.push(serde_json::from_value(frame.data["outcome"].clone()).unwrap());
            }
            "session.caught_up" => return ended,
            _ => {}
        }
    }
}

// A cancel sent right behind a prompt is that prompt's, and a prompt sent right behind the cancel
// is another: the first is stopped wherever it was, and the second runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_is_of_the_prompt_before_it_and_not_of_the_one_after() {
    let host = Host::start(&all_of(&[answers("it is done"), answers("it is done")])).await;
    let folder = host.folder("order", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    for _ in 0..6 {
        let session = editor.open(&folder).await;
        let first = editor.ask("session/prompt", prompt(&session, "one")).await;
        editor
            .send(told("session/cancel", json!({ "sessionId": session })))
            .await;
        let second = editor.ask("session/prompt", prompt(&session, "two")).await;
        let mut seen = Vec::new();
        let ended = editor.answer(first, &mut seen).await.unwrap();
        assert_eq!(ended["stopReason"], "cancelled");
        let ended = editor.answer(second, &mut seen).await;
        // The script has two answers in all; a session that has had them fails for that.
        if let Ok(ended) = ended {
            assert_eq!(ended["stopReason"], "end_turn");
        }
        let endings = endings(&host, &session).await;
        assert!(
            !matches!(endings.last(), Some(TurnOutcome::Cancelled) | None),
            "the second ran to its end: {endings:?}"
        );
    }
    editor.close().await;
    host.stop().await;
}

// A session closed as a command of its agent's runs is answered once that has stopped, its call
// shown to its end and its prompt answered; a load sent right behind the close opens it again, and
// it goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_close_stops_what_is_at_work_and_what_comes_after_waits_for_it() {
    let host = Host::start(&all_of(&[
        runs(&["sleep", "30"], &[]),
        answers("here again"),
    ]))
    .await;
    let folder = host.folder("closing", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let working = editor.ask("session/prompt", prompt(&session, "wait")).await;
    editor
        .until(|m| m["params"]["update"]["status"] == "in_progress")
        .await;
    let began = std::time::Instant::now();
    let closed = editor
        .ask("session/close", json!({ "sessionId": session }))
        .await;
    let loaded = editor
        .ask(
            "session/load",
            json!({ "sessionId": session, "cwd": folder, "mcpServers": [] }),
        )
        .await;
    let mut before = Vec::new();
    editor.answer(closed, &mut before).await.unwrap();
    assert!(began.elapsed() < Duration::from_secs(9), "it did stop");
    let ended = updates(&before, "tool_call_update")
        .any(|m| m.to_string().contains("cancelled before it finished"));
    assert!(ended, "its call has its end: {before:?}");
    let answered = before
        .iter()
        .find(|m| m.get("id") == Some(&json!(working)))
        .expect("its prompt is answered before the close is");
    assert_eq!(answered["result"]["stopReason"], "cancelled");

    let mut replayed = Vec::new();
    editor.answer(loaded, &mut replayed).await.unwrap();
    assert!(
        updates(&replayed, "user_message_chunk")
            .any(|m| m["params"]["update"]["content"]["text"] == "wait"),
        "{replayed:?}"
    );
    let mut seen = Vec::new();
    let again = editor
        .call("session/prompt", prompt(&session, "again"), &mut seen)
        .await
        .unwrap();
    assert_eq!(again["stopReason"], "end_turn");

    // One that is not open here, or that there is not, is closed and deleted.
    for method in ["session/close", "session/delete"] {
        let unknown = json!({ "sessionId": SessionId::generate() });
        editor.call(method, unknown, &mut seen).await.unwrap();
    }
    editor.close().await;
    host.stop().await;
}

// One request cancelled by its own name ends alone: a prompt said to a turn at work is taken back
// and the turn goes on, the prompt that began a turn ends with it, and a session being opened is
// opened by nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_request_is_cancelled_and_nothing_beside_it() {
    let host = Host::start(&runs(&["sleep", "4"], &["both heard"])).await;
    let folder = host.folder("one", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let working = editor.ask("session/prompt", prompt(&session, "wait")).await;
    editor
        .until(|m| m["params"]["update"]["status"] == "in_progress")
        .await;
    let later = editor
        .ask("session/prompt", prompt(&session, "/next and then this"))
        .await;
    editor
        .send(told("$/cancel_request", json!({ "requestId": later })))
        .await;
    let mut seen = Vec::new();
    let ended = editor.answer(later, &mut seen).await.unwrap();
    assert_eq!(ended["stopReason"], "cancelled");
    let ended = editor.answer(working, &mut seen).await.unwrap();
    assert_eq!(ended["stopReason"], "end_turn", "the turn went on");

    let opening = editor
        .ask("session/new", json!({ "cwd": folder, "mcpServers": [] }))
        .await;
    editor
        .send(told("$/cancel_request", json!({ "requestId": opening })))
        .await;
    let refused = editor.answer(opening, &mut seen).await.unwrap_err();
    assert_eq!(refused["code"], -32800);
    let (person, _events) = host.person().await;
    let Response::SessionList(listed) = person
        .call(Request::SessionList(SessionListParams {
            principal_id: None,
            limit: None,
            workspace: None,
            open: true,
            archived: false,
            cursor: None,
        }))
        .await
        .unwrap()
    else {
        panic!("a list");
    };
    let listed: Vec<String> = (listed.sessions.iter())
        .map(|one| one.session_id.to_string())
        .collect();
    assert_eq!(listed, [session], "none is left behind");
    editor.close().await;
    host.stop().await;
}

// Words sent right behind a cancel are not said to the turn that it stops, and are answered in one
// of their own; and words too long for their record are not shown to the editor that sent them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn words_sent_behind_a_cancel_are_answered_after_what_it_stops() {
    let host = Host::start(&all_of(&[
        runs(&["sleep", "30"], &[]),
        answers("the second is answered"),
        answers("and the third"),
    ]))
    .await;
    let folder = host.folder("behind", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let working = editor.ask("session/prompt", prompt(&session, "wait")).await;
    editor
        .until(|m| m["params"]["update"]["status"] == "in_progress")
        .await;
    editor
        .send(told("session/cancel", json!({ "sessionId": session })))
        .await;
    let long = "and then this. ".repeat(900);
    let second = editor.ask("session/prompt", prompt(&session, &long)).await;
    let third = editor
        .ask("session/prompt", prompt(&session, "/next last"))
        .await;
    let mut seen = Vec::new();
    let ended = editor.answer(working, &mut seen).await.unwrap();
    assert_eq!(ended["stopReason"], "cancelled");
    for (asked, answer) in [(second, "the second is answered"), (third, "and the third")] {
        let ended = editor.answer(asked, &mut seen).await.unwrap();
        assert_eq!(ended["stopReason"], "end_turn");
        let said: String = updates(&seen, "agent_message_chunk")
            .filter_map(|m| m["params"]["update"]["content"]["text"].as_str())
            .collect();
        assert!(said.ends_with(answer), "{said}");
    }
    assert_eq!(
        updates(&seen, "user_message_chunk").count(),
        0,
        "the editor's own words are not shown to it"
    );
    editor.close().await;
    host.stop().await;
}

// What an editor asks of one session is done in the order it asked: a load cancelled, or closed
// right behind, leaves nothing open; and a prompt sent behind a close and a load is that load's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_asked_of_a_session_is_done_in_the_order_it_is_asked() {
    let host = Host::start(&answers("in its turn")).await;
    let folder = host.folder("turns", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let named = json!({ "sessionId": session });
    let opens = json!({ "sessionId": session, "cwd": folder, "mcpServers": [] });
    let mut seen = Vec::new();
    editor
        .call("session/close", named.clone(), &mut seen)
        .await
        .unwrap();

    let loading = editor.ask("session/load", opens.clone()).await;
    editor
        .send(told("$/cancel_request", json!({ "requestId": loading })))
        .await;
    let refused = editor.answer(loading, &mut seen).await.unwrap_err();
    assert_eq!(refused["code"], -32800);
    let not_open = |refused: Value| {
        let why = refused["message"].as_str().unwrap().to_owned();
        assert!(why.contains("not open"), "{why}");
    };
    let none = editor
        .call(
            "session/prompt",
            prompt(&session, "are you there"),
            &mut seen,
        )
        .await;
    not_open(none.unwrap_err());

    let loading = editor.ask("session/load", opens.clone()).await;
    let closing = editor.ask("session/close", named.clone()).await;
    editor.answer(loading, &mut seen).await.unwrap();
    editor.answer(closing, &mut seen).await.unwrap();
    let none = editor
        .call(
            "session/prompt",
            prompt(&session, "are you there"),
            &mut seen,
        )
        .await;
    not_open(none.unwrap_err());

    let mut asked = Vec::new();
    for (method, params) in [
        ("session/load", opens.clone()),
        ("session/close", named.clone()),
        ("session/load", opens.clone()),
        ("session/prompt", prompt(&session, "and now")),
    ] {
        asked.push(editor.ask(method, params).await);
    }
    for (at, id) in asked.into_iter().enumerate() {
        let answered = editor.answer(id, &mut seen).await.unwrap();
        assert!(at < 3 || answered["stopReason"] == "end_turn", "{answered}");
    }

    // Asked for again before the first is answered, it is opened by the next all the same: behind one
    // that is cancelled, and behind one that is not.
    for cancelled in [true, false] {
        let first = editor.ask("session/load", opens.clone()).await;
        if cancelled {
            editor
                .send(told("$/cancel_request", json!({ "requestId": first })))
                .await;
        }
        let second = editor.ask("session/load", opens.clone()).await;
        assert_eq!(editor.answer(first, &mut seen).await.is_err(), cancelled);
        editor.answer(second, &mut seen).await.unwrap();
        let closed = editor.call("session/close", named.clone(), &mut seen);
        closed.await.unwrap();
    }
    editor
        .call("session/load", opens.clone(), &mut seen)
        .await
        .unwrap();

    // And a delete is behind an opening as a close is.
    let deleting = editor.ask("session/delete", named).await;
    let late = editor.ask("session/prompt", prompt(&session, "late")).await;
    editor.answer(deleting, &mut seen).await.unwrap();
    not_open(editor.answer(late, &mut seen).await.unwrap_err());
    editor.close().await;
    host.stop().await;
}

// A load sent behind a close and cancelled leaves nothing open, though the session was still open as
// it came: the close has to wait for what works there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_load_cancelled_behind_a_close_leaves_nothing_open() {
    let host = Host::start(&runs(&["sleep", "30"], &[])).await;
    let folder = host.folder("behind-a-close", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let _working = editor.ask("session/prompt", prompt(&session, "wait")).await;
    editor
        .until(|m| m["params"]["update"]["status"] == "in_progress")
        .await;
    let opens = json!({ "sessionId": session, "cwd": folder, "mcpServers": [] });
    let closing = editor
        .ask("session/close", json!({ "sessionId": session }))
        .await;
    let loading = editor.ask("session/load", opens).await;
    let mut seen = Vec::new();
    editor.answer(closing, &mut seen).await.unwrap();
    editor
        .send(told("$/cancel_request", json!({ "requestId": loading })))
        .await;
    let opened = editor.answer(loading, &mut seen).await;
    let then = editor
        .call("session/prompt", prompt(&session, "again"), &mut seen)
        .await;
    // Where the cancel came too late the load stands, and else nothing is open.
    match opened {
        Ok(_) => assert!(then.is_ok() || !then.unwrap_err().to_string().contains("not open")),
        Err(refused) => {
            assert_eq!(refused["code"], -32800);
            let why = then.unwrap_err().to_string();
            assert!(why.contains("not open"), "{why}");
        }
    }
    editor.close().await;
    host.stop().await;
}

// Words said to a turn at work and then cancelled by their own name are read by nobody: the turn goes
// on without them, and with what was said beside them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn words_cancelled_before_they_are_read_are_read_by_nobody() {
    let answers = ["the tests, then", "they pass", "it is done"];
    let host = Host::start(&runs(&["sleep", "4"], &answers)).await;
    let folder = host.folder("taken-back", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let working = editor.ask("session/prompt", prompt(&session, "wait")).await;
    editor
        .until(|m| m["params"]["update"]["status"] == "in_progress")
        .await;
    let docs = editor
        .ask("session/prompt", prompt(&session, "and the docs"))
        .await;
    let tests = editor
        .ask("session/prompt", prompt(&session, "and the tests"))
        .await;
    editor
        .send(told("$/cancel_request", json!({ "requestId": docs })))
        .await;
    let mut seen = Vec::new();
    let ended = editor.answer(docs, &mut seen).await.unwrap();
    assert_eq!(ended["stopReason"], "cancelled");
    // Both end as their turn does, whichever is answered first.
    let ended = editor.answer(working, &mut seen).await.unwrap();
    assert_eq!(ended["stopReason"], "end_turn");
    let ended = match seen.iter().find(|m| m.get("id") == Some(&json!(tests))) {
        Some(answered) => answered["result"].clone(),
        None => editor.answer(tests, &mut Vec::new()).await.unwrap(),
    };
    assert_eq!(ended["stopReason"], "end_turn");
    let (person, mut events) = host.person().await;
    person
        .call(Request::SessionAttach(SessionAttachParams {
            session_id: session.parse().unwrap(),
            cursor: Some(oath_protocol::cursor::EventCursor::BEGINNING),
        }))
        .await
        .unwrap();
    let (mut said, mut withdrawn, mut heard) = (Vec::new(), Vec::new(), Vec::new());
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(20), events.next())
            .await
            .unwrap()
            .unwrap();
        match frame.event.as_str() {
            "turn.message.received" => said.push((
                frame.data["message_id"].clone(),
                frame.data["content"]["text"].clone(),
            )),
            "turn.message.withdrawn" => withdrawn.push(frame.data["message"].clone()),
            "turn.message.heard" => heard.push(frame.data["messages"].clone()),
            "session.caught_up" => break,
            _ => {}
        }
    }
    let named = |text: &str| said.iter().find(|(_, said)| *said == json!(text));
    // It may have been taken back on its way to the turn, and then never have been said.
    if let Some((docs, _)) = named("and the docs") {
        assert_eq!(withdrawn, std::slice::from_ref(docs));
    }
    let (tests, _) = named("and the tests").unwrap();
    assert_eq!(heard, [json!([tests])]);
    editor.close().await;
    host.stop().await;
}

// A session another client works in is opened, and then what comes of it is told; a turn that
// client began is stopped by the editor's close.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_editor_is_told_of_a_session_after_the_answer_that_opens_it() {
    let host = Host::start(&runs(&["sleep", "30"], &[])).await;
    let folder = host.folder("elsewhere", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    editor
        .call(
            "session/close",
            json!({ "sessionId": session }),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    let (person, _events) = host.person().await;
    let working = tokio::spawn({
        let session_id = session.parse().unwrap();
        async move {
            person
                .call(Request::SessionPrompt(SessionPromptParams {
                    session_id,
                    text: "wait".into(),
                    attachments: Vec::new(),
                    integration_prompt: None,
                    intent: Some(TurnIntent::Interactive),
                }))
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut before = Vec::new();
    editor
        .call(
            "session/resume",
            json!({ "sessionId": session, "cwd": folder }),
            &mut before,
        )
        .await
        .unwrap();
    assert!(
        before.iter().all(|m| m["method"] != "session/update"),
        "{before:?}"
    );
    editor
        .until(|m| m["params"]["update"]["sessionUpdate"] == "available_commands_update")
        .await;
    editor
        .call(
            "session/close",
            json!({ "sessionId": session }),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), working)
        .await
        .expect("what the other client began has stopped")
        .unwrap()
        .unwrap();
    assert_eq!(endings(&host, &session).await, [TurnOutcome::Cancelled]);
    editor.close().await;
    host.stop().await;
}

// An editor whose newest version is the next is read by that version's names for what it can do,
// and answered with this one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_editor_of_the_next_version_is_understood_and_answered_by_this_one() {
    let host = Host::start(&answers("hello")).await;
    let folder = host.folder("newer", false).await;
    let mut editor = Editor::start(&host.endpoint);
    let agreed = editor
        .call(
            "initialize",
            json!({ "protocolVersion": 2, "info": { "name": "newer", "version": "9" },
                    "capabilities": { "elicitation": { "form": {} } } }),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(agreed["protocolVersion"], 1);
    std::fs::write(folder.join("AGENTS.md"), "be kind\n").unwrap();
    let servers = json!([{ "name": "nowhere", "command": "bin/none", "args": [], "env": [] }]);
    let opened = json!({ "cwd": folder, "mcpServers": servers });
    (editor.call("session/new", opened, &mut Vec::new()).await).expect("a session");
    // It shows a notice, though this version has an editor say so; and the form it said it does.
    editor
        .until(|m| m["params"]["update"]["sessionUpdate"] == "notice")
        .await;
    editor
        .until(|m| m["method"] == "elicitation/create" && m["params"]["mode"] == "form")
        .await;
    editor.close().await;
    host.stop().await;
}

/// What stands between an adapter and its host, for the host to be slow, and gone, when a test says.
struct Between {
    endpoint: Endpoint,
    at: std::path::PathBuf,
    /// What it is to do of what passes through it.
    does: Arc<Mutex<Does>>,
    /// What the adapter is told beside what its host says; nothing ends its connection.
    tells: tokio::sync::broadcast::Sender<Option<Value>>,
}

#[derive(Default)]
struct Does {
    /// The method whose answers are held for so long.
    holds: Option<(&'static str, Duration)>,
    /// How often that was asked since.
    asked: usize,
    /// Whether the connection ends where a replay would be said to be whole.
    ends_a_replay: bool,
    /// How long a replay is before it is said to be whole.
    replays_for: Option<Duration>,
    /// The session's own agent, as its host last said.
    root: Value,
}

impl Between {
    fn of(host: &Host) -> Self {
        let at = host.dir.path().join("between");
        let endpoint = Endpoint::unix(at.clone());
        let listener = oath_protocol::transport::listen(&endpoint).unwrap();
        let does: Arc<Mutex<Does>> = Arc::default();
        let (tells, _) = tokio::sync::broadcast::channel(16);
        let (to, all, telling) = (host.endpoint.clone(), Arc::clone(&does), tells.clone());
        tokio::spawn(async move {
            loop {
                let (mut from_adapter, mut to_adapter) = listener.accept().await.unwrap();
                let (mut from_host, mut to_host) =
                    oath_protocol::transport::connect(&to).await.unwrap();
                let held: Arc<Mutex<HashMap<String, Duration>>> = Arc::default();
                let (does, holding) = (Arc::clone(&all), Arc::clone(&held));
                tokio::spawn(async move {
                    while let Ok(Some(asked)) = from_adapter.read::<Value>().await {
                        {
                            let mut does = does.lock().unwrap();
                            if let Some((method, long)) = does.holds
                                && asked["method"] == method
                            {
                                does.asked += 1;
                                let id = asked["id"].as_str().unwrap().to_owned();
                                holding.lock().unwrap().insert(id, long);
                            }
                        }
                        if to_host.write(&asked).await.is_err() {
                            return;
                        }
                    }
                });
                // One that is held keeps nothing that comes after it back.
                let (out, mut goes) = tokio::sync::mpsc::unbounded_channel::<Value>();
                let writes = tokio::spawn(async move {
                    while let Some(said) = goes.recv().await {
                        if to_adapter.write(&said).await.is_err() {
                            return;
                        }
                    }
                });
                let (does, mut told) = (Arc::clone(&all), telling.subscribe());
                tokio::spawn(async move {
                    loop {
                        let said = tokio::select! {
                            said = from_host.read::<Value>() => said.unwrap_or_default(),
                            told = told.recv() => told.unwrap_or_default(),
                        };
                        let ends = does.lock().unwrap().ends_a_replay;
                        let Some(said) =
                            said.filter(|said| !(ends && said["event"] == "session.caught_up"))
                        else {
                            writes.abort();
                            return;
                        };
                        let root = &said["result"]["snapshot"]["agents"][0]["agent_id"];
                        if root.is_string() {
                            does.lock().unwrap().root = root.clone();
                        }
                        let whole = said["event"] == "session.caught_up";
                        let long = (said["id"].as_str())
                            .and_then(|id| held.lock().unwrap().remove(id))
                            .or_else(|| does.lock().unwrap().replays_for.filter(|_| whole));
                        let out = out.clone();
                        match long {
                            None => drop(out.send(said)),
                            Some(long) => drop(tokio::spawn(async move {
                                tokio::time::sleep(long).await;
                                let _ = out.send(said);
                            })),
                        }
                    }
                });
            }
        });
        Self {
            endpoint,
            at,
            does,
            tells,
        }
    }

    /// Hold what `method` is answered with for `long`, from here on.
    fn holds(&self, method: &'static str, long: Duration) {
        let mut does = self.does.lock().unwrap();
        (does.holds, does.asked) = (Some((method, long)), 0);
    }

    /// Wait until it was asked.
    async fn is_asked(&self) {
        while self.does.lock().unwrap().asked == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn tells(&self, event: PublicEvent, session: Option<&str>, data: Value) {
        let at = session.map(|_| oath_core::event::GlobalSeq::new(1_000_000));
        let frame = oath_protocol::envelope::EventFrame {
            protocol: 1,
            cursor: at.map(oath_protocol::cursor::EventCursor::from_global_seq),
            event,
            session_id: session.map(|session| session.parse().unwrap()),
            turn_id: None,
            agent_id: serde_json::from_value(self.does.lock().unwrap().root.clone()).ok(),
            recorded_at: None,
            data,
        };
        let frame = serde_json::to_value(frame).unwrap();
        self.tells.send(Some(frame)).unwrap();
    }
}

// A host that goes away leaves nothing waiting for it: a load whose replay came by a connection that
// was let go of ends with that, and a session told of as its host was away for a moment is spoken in
// once that is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_waits_for_ever_for_a_host_that_went_away() {
    let host = Host::start(&answers("here again")).await;
    let folder = host.folder("away", false).await;
    let between = Between::of(&host);
    let mut editor = Editor::start(&between.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let named = json!({ "sessionId": session });
    let opens = json!({ "sessionId": session, "cwd": folder, "mcpServers": [] });
    let mut seen = Vec::new();
    let closed = editor.call("session/close", named.clone(), &mut seen);
    closed.await.unwrap();

    between.holds("session.restore_points", Duration::from_millis(500));
    let loading = editor.ask("session/load", opens.clone()).await;
    between.is_asked().await;
    between.does.lock().unwrap().ends_a_replay = true;
    between.tells(PublicEvent::DaemonStopping, None, json!({}));
    let _ = editor.answer(loading, &mut seen).await;
    between.does.lock().unwrap().ends_a_replay = false;
    let _ = editor.call("session/close", named, &mut seen).await;

    between.holds("model.list", Duration::from_millis(1_500));
    let resuming = editor.ask("session/resume", opens).await;
    between.is_asked().await;
    let from_the_shell = json!({ "content": { "text": "from the shell" } });
    between.tells(
        PublicEvent::UserMessageReceived,
        Some(&session),
        from_the_shell,
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    let away = between.at.with_extension("away");
    std::fs::rename(&between.at, &away).unwrap();
    between.tells.send(None).unwrap();
    editor.answer(resuming, &mut seen).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    std::fs::rename(&away, &between.at).unwrap();
    between.does.lock().unwrap().holds = None;
    let ended = editor
        .call(
            "session/prompt",
            prompt(&session, "are you there"),
            &mut seen,
        )
        .await
        .unwrap();
    assert_eq!(ended["stopReason"], "end_turn");
    editor.close().await;
    host.stop().await;
}

// A session opened while those there were are still attached again is opened, and what was missed of it is shown, once: what
// is asked meanwhile waits for that, and none takes what another waits for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_opened_as_its_host_is_met_again_is_opened_and_misses_nothing() {
    let here = json!({ "kind": "RESPOND", "finish_reason": "STOP",
                       "items": [{ "kind": "ASSISTANT_TEXT", "text": "here" }] });
    let host = Host::start(&json!({ "turns": [here, here, here, here] }).to_string()).await;
    let folder = host.folder("met", false).await;
    let between = Between::of(&host);
    let mut editor = Editor::start(&between.endpoint);
    editor.initialize().await;
    let mut sessions = Vec::new();
    for _ in 0..4 {
        sessions.push(editor.open(&folder).await);
    }
    let (person, _events) = host.person().await;
    // In whatever order those are attached, one after another, one of these is the second: that is when the first's replay
    // is whole, and what is opened meanwhile is not yet.
    for session in &sessions {
        between.tells.send(None).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        person
            .call(Request::SessionPrompt(SessionPromptParams {
                session_id: session.parse().unwrap(),
                text: "while you were away".into(),
                attachments: Vec::new(),
                integration_prompt: None,
                intent: Some(TurnIntent::Interactive),
            }))
            .await
            .unwrap();
        while endings(&host, session).await.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        between.does.lock().unwrap().replays_for = Some(Duration::from_millis(300));
        between.holds("session.attach", Duration::ZERO);
        let listing = editor.ask("session/list", json!({ "cwd": folder })).await;
        between.is_asked().await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let opens = json!({ "sessionId": session, "cwd": folder, "mcpServers": [] });
        let mut seen = Vec::new();
        let resumed = editor.call("session/resume", opens, &mut seen).await;
        assert!(resumed.is_ok(), "{resumed:?}");
        between.does.lock().unwrap().replays_for = None;
        let shown = |kind: &str| -> Vec<String> {
            updates(&seen, kind)
                .filter(|m| m["params"]["sessionId"] == session.as_str())
                .map(|m| m["params"]["update"]["content"]["text"].to_string())
                .collect()
        };
        assert_eq!(shown("user_message_chunk"), ["\"while you were away\""]);
        assert_eq!(shown("agent_message_chunk").concat(), "\"here\"");
        if !seen.iter().any(|m| m["id"] == json!(listing)) {
            editor.answer(listing, &mut Vec::new()).await.unwrap();
        }
    }
    editor.close().await;
    host.stop().await;
}
