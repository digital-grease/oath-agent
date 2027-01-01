//! Undo in an editor, the adapter driven as an editor drives it against a real
//! daemon on a real socket: `undo` and `redo` offered as commands and `/undo`
//! typed as a prompt taken as one, never sent as the person's words; the plan
//! put to the editor as a permission request, "Cancel" restoring nothing and
//! "Restore" making it; the restore shown as a tool call with each restored
//! file's difference; and the editor's session following the host's
//! `continued_in` for every request it sends, again on every reconnect and
//! `session/load`, its delete archiving the session it follows, and every
//! request refused, naming why, once the session it followed was deleted.

use std::path::Path;

use oath_core::ids::SessionId;
use oath_protocol::client::Client;
use oath_protocol::command::{
    Request, Response, SessionAttachParams, SessionDeleteParams, SessionPromptParams,
    SessionRestorePointsParams, SessionUndoParams, SessionUndoResult,
};
use oath_protocol::dto::{RestorePointListing, RouteTarget, SessionState, UndoTarget};
use serde_json::{Value, json};

use crate::acp::{Editor, Host, updates};

fn respond(said: &str) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": said }] })
}

/// A turn that patches `notes.txt` to say goodbye, then answers.
pub(crate) fn patching() -> [Value; 2] {
    [
        json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL",
                "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "patch",
                            "arguments": json!({
                                "path": "notes.txt",
                                "operations": [{ "op": "REPLACE_RANGE", "first_line": 1,
                                                 "last_line": 1, "content": "goodbye\n" }]
                            }).to_string() }] }),
        respond("changed it"),
    ]
}

fn prompt(session: &str, text: &str) -> Value {
    json!({ "sessionId": session, "prompt": [{ "type": "text", "text": text }] })
}

pub(crate) async fn listing(person: &Client, session_id: SessionId) -> RestorePointListing {
    match person
        .call(Request::SessionRestorePoints(SessionRestorePointsParams {
            session_id,
        }))
        .await
        .unwrap()
    {
        Response::SessionRestorePoints(listing) => *listing,
        other => panic!("{other:?}"),
    }
}

async fn snapshot(person: &Client, session_id: SessionId) -> oath_protocol::dto::SessionSnapshot {
    match person
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .unwrap()
    {
        Response::SessionAttach(result) => result.snapshot,
        other => panic!("{other:?}"),
    }
}

/// `/undo` or `/redo` typed in session `session`, the plan's request
/// answered `option`: what the request showed, and every message to the
/// prompt's end.
async fn undo(
    editor: &mut Editor,
    session: &str,
    typed: &str,
    option: &str,
) -> (Value, Vec<Value>) {
    let asked = editor.ask("session/prompt", prompt(session, typed)).await;
    let request = editor
        .until(|m| m["method"] == "session/request_permission" || m["id"] == json!(asked))
        .await;
    assert_eq!(
        request["method"], "session/request_permission",
        "the plan is put to the editor: {request}"
    );
    editor
        .send(json!({ "jsonrpc": "2.0", "id": request["id"],
                      "result": { "outcome": { "outcome": "selected", "optionId": option } } }))
        .await;
    let mut seen = Vec::new();
    let ended = editor
        .answer(asked, &mut seen)
        .await
        .expect("the command's prompt ends");
    assert_eq!(ended["stopReason"], "end_turn");
    seen.extend(editor.held.drain(..));
    (request, seen)
}

/// The last update of the restore's tool call that `request` asked about.
fn ending(request: &Value, seen: &[Value]) -> Value {
    let call = request["params"]["toolCall"]["toolCallId"].clone();
    updates(seen, "tool_call_update")
        .filter(|update| update["params"]["update"]["toolCallId"] == call)
        .last()
        .cloned()
        .expect("the restore's tool call ends")
}

fn text_of(value: &Value) -> String {
    value.to_string()
}

/// The newest turn of `session`'s history, as undo lists it: its first
/// line and the session holding it.
async fn newest_turn(person: &Client, session_id: SessionId) -> (String, SessionId) {
    let listed = listing(person, session_id).await;
    let turn = listed.turns.first().expect("a turn");
    (turn.first_line.clone(), turn.session_id)
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

// `undo` and `redo` are offered; `/undo` typed is the command and never the
// person's words, its plan put to the editor with "Restore" and "Cancel";
// "Cancel" restores nothing; "Restore" makes it, the tool call showing the
// restored file's difference; the editor's next requests reach the fork after
// an undo (a model pin among them) and the original after a redo; after the
// adapter restarts, a load replays the session it follows, the undone turn
// gone, and a prompt reaches it; the editor's delete archives the session it
// follows, never the archived original; and once that session is deleted every
// prompt is refused naming it, also after the adapter restarts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_editors_session_follows_its_undo_and_redo() {
    let [patch, changed] = patching();
    let script = json!({ "turns": [
        patch, changed, respond("and then"), respond("in the fork's answer"),
        respond("after the restart"),
    ]})
    .to_string();
    let host = Host::start_with_undo(&script, crate::acp::undo_settings()).await;
    let folder = host.folder("editor-undo", false).await;
    let notes = folder.join("notes.txt");
    let (person, _events) = host.person().await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let original: SessionId = session.parse().unwrap();
    let mut seen = Vec::new();
    editor
        .call("session/prompt", prompt(&session, "make it so"), &mut seen)
        .await
        .unwrap();
    seen.extend(editor.held.drain(..));
    assert_eq!(read(&notes), "goodbye\n");
    let offered: Vec<String> = updates(&seen, "available_commands_update")
        .last()
        .and_then(|u| {
            u["params"]["update"]["availableCommands"]
                .as_array()
                .cloned()
        })
        .unwrap_or_default()
        .iter()
        .map(|command| command["name"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert!(
        offered.contains(&"undo".to_owned()) && offered.contains(&"redo".to_owned()),
        "{offered:?}"
    );

    // "Cancel": the plan was shown, and nothing was restored. While it is
    // put to the editor, neither a prompt nor another undo starts.
    let asked = editor
        .ask("session/prompt", prompt(&session, "/undo"))
        .await;
    let request = editor
        .until(|m| m["method"] == "session/request_permission" || m["id"] == json!(asked))
        .await;
    assert_eq!(request["method"], "session/request_permission", "{request}");
    for meanwhile in ["meanwhile", "/undo"] {
        let refused = editor
            .call(
                "session/prompt",
                prompt(&session, meanwhile),
                &mut Vec::new(),
            )
            .await
            .expect_err("refused while the plan is put to the editor");
        assert!(
            refused["message"]
                .as_str()
                .is_some_and(|m| m.contains("already running")),
            "{refused}"
        );
    }
    editor
        .send(json!({ "jsonrpc": "2.0", "id": request["id"],
                      "result": { "outcome": { "outcome": "selected", "optionId": "cancel" } } }))
        .await;
    let mut seen = Vec::new();
    editor
        .answer(asked, &mut seen)
        .await
        .expect("the undo ends");
    seen.extend(editor.held.drain(..));
    let shown = text_of(&request["params"]["toolCall"]["content"]);
    assert!(
        shown.contains("notes.txt") && shown.contains("RESTORE"),
        "{shown}"
    );
    let options: Vec<&str> = request["params"]["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|option| option["name"].as_str().unwrap())
        .collect();
    assert_eq!(options, ["Restore", "Cancel"]);
    assert_eq!(
        ending(&request, &seen)["params"]["update"]["status"],
        "failed"
    );
    assert_eq!(read(&notes), "goodbye\n", "cancelled, nothing restored");
    let listed = listing(&person, original).await;
    assert!(listed.restores.is_empty(), "no restore was made");
    assert_eq!(listed.turns.len(), 1, "`/undo` was never sent as words");
    assert!(
        updates(&seen, "user_message_chunk").count() == 0,
        "nor shown as the person's: {seen:?}"
    );

    // "Restore": made, its difference shown, and the session goes on in the
    // fork.
    let (request, seen) = undo(&mut editor, &session, "/undo", "restore").await;
    let ended = ending(&request, &seen);
    assert_eq!(ended["params"]["update"]["status"], "completed", "{ended}");
    let diff = ended["params"]["update"]["content"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["type"] == "diff")
        .cloned()
        .expect("the restored file's difference");
    assert_eq!(diff["path"], notes.to_str().unwrap());
    assert_eq!(diff["oldText"], "goodbye\n");
    assert_eq!(diff["newText"], "hello\n");
    assert!(text_of(&ended).contains("no longer the agent's"), "{ended}");
    assert_eq!(read(&notes), "hello\n");
    let fork = listing(&person, original)
        .await
        .continued_in
        .expect("continued in a fork");

    // A model pin reaches the fork.
    editor
        .call(
            "session/set_config_option",
            json!({ "sessionId": session, "configId": "model", "value": "scripted" }),
            &mut Vec::new(),
        )
        .await
        .expect("pinned");
    assert_eq!(
        snapshot(&person, fork)
            .await
            .route_pin
            .map(|pin| pin.target),
        Some(RouteTarget::Model {
            name: "scripted".into()
        })
    );
    assert_eq!(snapshot(&person, original).await.route_pin, None);

    // A redo brings the original back, and the next prompt reaches it.
    let (request, seen) = undo(&mut editor, &session, "/redo", "restore").await;
    assert_eq!(
        ending(&request, &seen)["params"]["update"]["status"],
        "completed"
    );
    assert_eq!(read(&notes), "goodbye\n");
    editor
        .call("session/prompt", prompt(&session, "go on"), &mut Vec::new())
        .await
        .unwrap();
    assert_eq!(
        newest_turn(&person, original).await,
        ("go on".to_owned(), original)
    );

    // An undo again, and the next prompt reaches the new fork.
    let (request, seen) = undo(&mut editor, &session, "/undo", "restore").await;
    assert_eq!(
        ending(&request, &seen)["params"]["update"]["status"],
        "completed"
    );
    let second_fork = listing(&person, original)
        .await
        .continued_in
        .expect("continued in a second fork");
    assert_ne!(second_fork, fork);
    editor
        .call(
            "session/prompt",
            prompt(&session, "in the fork"),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        newest_turn(&person, second_fork).await,
        ("in the fork".to_owned(), second_fork)
    );

    // The adapter restarts: a load replays the session it follows, the
    // undone turn gone, and a prompt reaches it.
    editor.close().await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let mut seen = Vec::new();
    editor
        .call(
            "session/load",
            json!({ "sessionId": session, "cwd": folder, "mcpServers": [] }),
            &mut seen,
        )
        .await
        .expect("loaded");
    let said: Vec<String> = updates(&seen, "user_message_chunk")
        .map(|u| {
            u["params"]["update"]["content"]["text"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        })
        .collect();
    assert!(said.contains(&"in the fork".to_owned()), "{said:?}");
    assert!(said.contains(&"make it so".to_owned()), "{said:?}");
    assert!(
        !said.contains(&"go on".to_owned()),
        "the undone turn is gone: {said:?}"
    );
    assert!(
        seen.iter().all(|m| m["params"]["sessionId"]
            .as_str()
            .is_none_or(|s| s == session)),
        "every update names the editor's session: {seen:?}"
    );
    editor
        .call(
            "session/prompt",
            prompt(&session, "after restart"),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        newest_turn(&person, second_fork).await,
        ("after restart".to_owned(), second_fork)
    );

    // The editor's delete archives the session it follows, and never the
    // archived original.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match editor
            .call(
                "session/delete",
                json!({ "sessionId": session }),
                &mut Vec::new(),
            )
            .await
        {
            Err(error)
                if error["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("busy"))
                    && std::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            deleted => {
                deleted.expect("archived");
                break;
            }
        }
    }
    assert_eq!(
        snapshot(&person, second_fork).await.session.status,
        SessionState::Archived
    );
    assert_eq!(
        snapshot(&person, original).await.session.status,
        SessionState::Archived
    );

    // The session it followed deleted: every prompt refused, naming it,
    // and again after the adapter restarts.
    person
        .call(Request::SessionDelete(SessionDeleteParams {
            session_id: second_fork,
            confirm: true,
        }))
        .await
        .expect("the person deletes the fork");
    let refused_naming = |refused: Value| {
        let message = refused["message"].as_str().unwrap_or_default().to_owned();
        assert!(
            message.contains(&format!("session {second_fork}, where a restore continued")),
            "{message}"
        );
    };
    for restarted in [false, true] {
        if restarted {
            editor.close().await;
            editor = Editor::start(&host.endpoint);
            editor.initialize().await;
        }
        editor
            .call(
                "session/load",
                json!({ "sessionId": session, "cwd": folder, "mcpServers": [] }),
                &mut Vec::new(),
            )
            .await
            .expect("the original still loads");
        refused_naming(
            editor
                .call(
                    "session/prompt",
                    prompt(&session, "anything"),
                    &mut Vec::new(),
                )
                .await
                .expect_err("a prompt is refused"),
        );
        if !restarted {
            refused_naming(
                editor
                    .call(
                        "session/delete",
                        json!({ "sessionId": session }),
                        &mut Vec::new(),
                    )
                    .await
                    .expect_err("a delete is refused, archiving nothing"),
            );
        }
    }
    editor.close().await;
    host.stop().await;
}

// The session an editor's follows is read again for every prompt and when the
// adapter connects again: a redo another client made while the editor worked in
// the fork sends the editor's next prompt to the original, and an undo another
// client made of the original brings the editor to the new fork once its host
// restarts, before any prompt, that fork's frames then shown as the editor's
// session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_editor_follows_its_session_again_for_each_prompt_and_when_it_connects_again() {
    let [patch, changed] = patching();
    let script = json!({ "turns": [patch, changed, respond("back in the original")] }).to_string();
    let host = Host::start_with_undo(&script, crate::acp::undo_settings()).await;
    let folder = host.folder("editor-reconnect", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let original: SessionId = session.parse().unwrap();
    editor
        .call(
            "session/prompt",
            prompt(&session, "make it so"),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    let (request, seen) = undo(&mut editor, &session, "/undo", "restore").await;
    assert_eq!(
        ending(&request, &seen)["params"]["update"]["status"],
        "completed"
    );

    // Another client redoes it, from the fork; the editor's next prompt
    // reaches the original.
    let (person, _events) = host.person().await;
    let fork = listing(&person, original).await.continued_in.unwrap();
    let restore = listing(&person, fork).await.latest_undo(fork).unwrap();
    made(&person, fork, UndoTarget::Restore(restore)).await;
    assert!(listing(&person, original).await.continued_in.is_none());
    editor
        .call("session/prompt", prompt(&session, "go on"), &mut Vec::new())
        .await
        .expect("the prompt reaches the original");
    assert_eq!(
        newest_turn(&person, original).await,
        ("go on".to_owned(), original)
    );

    // Another client undoes that turn, and the host restarts.
    let turn = listing(&person, original).await.turns[0].turn_id;
    made(&person, original, UndoTarget::Turn(turn)).await;
    let second_fork = listing(&person, original).await.continued_in.unwrap();
    drop(person);
    let host = host
        .restart(&json!({ "turns": [respond("answered elsewhere")] }).to_string())
        .await;
    // Any request connects again, and the editor's session follows the
    // new fork from then on.
    editor
        .call("session/list", json!({ "cwd": folder }), &mut Vec::new())
        .await
        .expect("listed");
    let (person, _events) = host.person().await;
    person
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id: second_fork,
            text: "from elsewhere".into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .expect("the fork takes a prompt");
    let shown = editor
        .until(|m| {
            m["method"] == "session/update"
                && m["params"]["update"]["sessionUpdate"] == "user_message_chunk"
                && m["params"]["update"]["content"]["text"] == "from elsewhere"
        })
        .await;
    assert_eq!(shown["params"]["sessionId"], session.as_str());
    editor.close().await;
    host.stop().await;
}

/// A restore another client makes of `session_id`: its plan, then the
/// plan made at its digest.
pub(crate) async fn made(person: &Client, session_id: SessionId, target: UndoTarget) {
    let mut asked = SessionUndoParams {
        session_id,
        target,
        overwrite: Vec::new(),
        include: Vec::new(),
        leave: Vec::new(),
        diff: false,
        plan: None,
    };
    // Its turn's span closes right after the turn's end, which ended the
    // editor's prompt: asked again until it has.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let plan = loop {
        match person.call(Request::SessionUndo(asked.clone())).await {
            Ok(Response::SessionUndo(SessionUndoResult::Plan(plan))) => break plan,
            Err(oath_protocol::client::ClientError::Server(error))
                if error.message.contains("span is still open")
                    && std::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            other => panic!("no plan: {other:?}"),
        }
    };
    asked.plan = Some(plan.digest.clone());
    let Response::SessionUndo(SessionUndoResult::Restored(outcome)) =
        person.call(Request::SessionUndo(asked)).await.unwrap()
    else {
        panic!("not restored")
    };
    assert_eq!(outcome.status, oath_protocol::dto::RestoreState::Completed);
}

/// Answer the editor's permission request `request` with `allow-once`.
async fn allowed(editor: &mut Editor, request: &Value) {
    editor
        .send(json!({ "jsonrpc": "2.0", "id": request["id"],
                      "result": { "outcome": { "outcome": "selected", "optionId": "allow-once" } } }))
        .await;
}

// A question the fork's turn asks is put to the editor as its session's and
// answered there, and a cancel reaches the fork's turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_editors_answer_and_cancel_reach_the_session_it_follows() {
    let [patch, changed] = patching();
    let [again, changed_again] = patching();
    let [third, _] = patching();
    let script = json!({ "turns": [patch, changed, again, changed_again, third] }).to_string();
    let host = Host::start_with_undo(&script, crate::acp::undo_settings()).await;
    // Every write asks first.
    let folder = host.folder("editor-asks", true).await;
    let notes = folder.join("notes.txt");
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let original: SessionId = session.parse().unwrap();
    let asked = editor
        .ask("session/prompt", prompt(&session, "make it so"))
        .await;
    let question = editor
        .until(|m| m["method"] == "session/request_permission")
        .await;
    allowed(&mut editor, &question).await;
    editor
        .answer(asked, &mut Vec::new())
        .await
        .expect("the turn ends");
    assert_eq!(read(&notes), "goodbye\n");
    let (request, seen) = undo(&mut editor, &session, "/undo", "restore").await;
    let ended = ending(&request, &seen);
    assert_eq!(ended["params"]["update"]["status"], "completed", "{ended}");
    assert_eq!(read(&notes), "hello\n");
    let (person, _events) = host.person().await;
    let fork = listing(&person, original).await.continued_in.unwrap();

    // The fork's question, answered in the editor.
    let asked = editor
        .ask("session/prompt", prompt(&session, "again"))
        .await;
    let question = editor
        .until(|m| m["method"] == "session/request_permission")
        .await;
    assert_eq!(question["params"]["sessionId"], session.as_str());
    allowed(&mut editor, &question).await;
    editor
        .answer(asked, &mut Vec::new())
        .await
        .expect("the fork's turn ends");
    assert_eq!(read(&notes), "goodbye\n");
    assert_eq!(newest_turn(&person, fork).await, ("again".to_owned(), fork));

    // A cancel of the fork's turn, waiting on its question.
    let asked = editor
        .ask("session/prompt", prompt(&session, "and again"))
        .await;
    editor
        .until(|m| m["method"] == "session/request_permission")
        .await;
    editor
        .send(json!({ "jsonrpc": "2.0", "method": "session/cancel",
                      "params": { "sessionId": session } }))
        .await;
    let ended = editor
        .answer(asked, &mut Vec::new())
        .await
        .expect("the prompt ends");
    assert_eq!(ended["stopReason"], "cancelled");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while snapshot(&person, fork).await.current_turn_id.is_some() {
        assert!(
            std::time::Instant::now() < deadline,
            "the fork's turn is cancelled"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    editor.close().await;
    host.stop().await;
}
