//! What a person sets and sees of a session in their editor, the adapter driven as an editor drives it against a
//! real daemon: what it is called, in its lists and as that changes; its model, reasoning and speed, before it is
//! there, as it is opened and wherever they are changed; lists longer than a page; and the commands that ask
//! something of the session itself.

use oath_core::ids::SessionId;
use oath_protocol::client::Client;
use oath_protocol::command::{
    Request, Response, SessionCreateParams, SessionSetReasoningParams, SessionSetTitleParams,
};
use oath_protocol::dto::ReasoningEffort;
use serde_json::{Value, json};

use crate::acp::{Editor, Host, updates};
use crate::editor_undo::{listing, made, patching};

fn prompt(session: &str, text: &str) -> Value {
    json!({ "sessionId": session, "prompt": [{ "type": "text", "text": text }] })
}

fn says(text: &str) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
}

fn script(turns: &[Value]) -> String {
    json!({ "turns": turns }).to_string()
}

/// Each title `seen` tells of, the oldest first.
fn titles(seen: &[Value]) -> Vec<Value> {
    updates(seen, "session_info_update")
        .filter_map(|m| m["params"]["update"].get("title").cloned())
        .collect()
}

/// What the option `id` is now and may be, of `options`.
fn option(options: &Value, id: &str) -> Option<(String, Vec<String>)> {
    let all = options.as_array().unwrap();
    let option = all.iter().find(|option| option["id"] == id)?;
    let values = option["options"].as_array().unwrap();
    Some((
        option["currentValue"].as_str().unwrap().to_owned(),
        (values.iter())
            .map(|value| value["value"].as_str().unwrap().to_owned())
            .collect(),
    ))
}

async fn listed(editor: &mut Editor, params: Value) -> Value {
    editor
        .call("session/list", params, &mut Vec::new())
        .await
        .unwrap()
}

async fn text_of(editor: &mut Editor, session: &str, command: &str) -> Result<String, Value> {
    let mut seen = Vec::new();
    let ended = editor
        .call("session/prompt", prompt(session, command), &mut seen)
        .await?;
    assert_eq!(ended["stopReason"], "end_turn", "{command}");
    Ok(updates(&seen, "agent_message_chunk")
        .filter_map(|m| m["params"]["update"]["content"]["text"].as_str())
        .collect())
}

pub(crate) async fn current_task(person: &Client, session: SessionId) -> (String, u64) {
    let Response::SessionAttach(attached) = person
        .call(Request::SessionAttach(
            oath_protocol::command::SessionAttachParams {
                session_id: session,
                cursor: None,
            },
        ))
        .await
        .unwrap()
    else {
        panic!("a snapshot");
    };
    let task = attached.snapshot.root_task.unwrap();
    (task.task_id.to_string(), 2)
}

// An editor is told what a session is called as its first prompt says it and as its agent does, its list says the
// same, and what its person calls it, in the editor or in another client, stands whatever the agent says next. A
// title is set for a session that is not open, and one that says nothing, or for no session, is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_editor_is_told_what_a_session_is_called_and_may_say_it() {
    let host = Host::start(&script(&[says("I see")])).await;
    let folder = host.folder("titles", false).await;
    let mut editor = Editor::start(&host.endpoint);
    let initialized = editor.initialize().await;
    let offered = &initialized["agentCapabilities"]["sessionCapabilities"];
    assert!(offered["title"].is_object() && offered["options"].is_object());
    let session = editor.open(&folder).await;
    let mut seen = Vec::new();
    editor
        .call(
            "session/prompt",
            prompt(&session, "## The login times out\nsee the log"),
            &mut seen,
        )
        .await
        .unwrap();
    assert_eq!(titles(&seen), [json!("The login times out")]);
    assert!(
        updates(&seen, "session_info_update")
            .any(|m| m["params"]["update"]["updatedAt"].is_string()),
        "and when it was last worked in"
    );
    let list = listed(&mut editor, json!({ "cwd": folder })).await;
    assert_eq!(list["sessions"][0]["title"], "The login times out");
    assert!(list.get("nextCursor").is_none(), "{list}");

    // Its agent says what the work is, with an update it makes anyway.
    let (person, _events) = host.person().await;
    let (task, version) = current_task(&person, session.parse().unwrap()).await;
    let names = |title: &str| {
        json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL",
                "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "task.update",
                            "arguments": json!({ "task_id": task, "title": title,
                                                 "expected_task_state_version": version })
                                .to_string() }] })
    };
    let host = host
        .restart(&script(&[
            names("Sign-in waits"),
            says("one"),
            names("Something else"),
            says("two"),
        ]))
        .await;
    let mut seen = Vec::new();
    // The first prompt finds the host gone, or the next one there; either way the second is answered.
    let _ = editor
        .call("session/prompt", prompt(&session, "go on"), &mut seen)
        .await;
    if titles(&seen).is_empty() {
        editor
            .call("session/prompt", prompt(&session, "go on"), &mut seen)
            .await
            .unwrap();
    }
    assert_eq!(titles(&seen).last(), Some(&json!("Sign-in waits")));

    let set = editor
        .call(
            "session/set_title",
            json!({ "sessionId": session, "title": "  Mine,\n  now " }),
            &mut seen,
        )
        .await
        .unwrap();
    assert_eq!(set, json!({ "title": "Mine, now" }), "as it is stored");
    let mut after = Vec::new();
    editor
        .call("session/prompt", prompt(&session, "and on"), &mut after)
        .await
        .unwrap();
    assert!(
        !titles(&after).contains(&json!("Something else")),
        "{after:?}"
    );
    let said = text_of(&mut editor, &session, "/title").await.unwrap();
    assert!(said.contains("\"Mine, now\""), "{said}");
    let said = text_of(&mut editor, &session, "/title default")
        .await
        .unwrap();
    assert!(said.contains("\"Something else\""), "{said}");

    // In another client, and the editor is told.
    let (person, _events) = host.person().await;
    person
        .call(Request::SessionSetTitle(SessionSetTitleParams {
            session_id: session.parse().unwrap(),
            title: Some("From a terminal".to_owned()),
        }))
        .await
        .unwrap();
    editor
        .until(|m| m["params"]["update"]["title"] == "From a terminal")
        .await;

    editor
        .call(
            "session/close",
            json!({ "sessionId": session }),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    for (params, code) in [
        (
            json!({ "sessionId": session, "title": " \u{200B}\n" }),
            -32602,
        ),
        (json!({ "sessionId": session, "title": null }), -32602),
        (
            json!({ "sessionId": SessionId::generate(), "title": "x" }),
            -32002,
        ),
    ] {
        let refused = editor
            .call("session/set_title", params.clone(), &mut Vec::new())
            .await
            .unwrap_err();
        assert_eq!(refused["code"], code, "{params}: {refused}");
        if code == -32002 {
            assert_eq!(refused["data"]["sessionId"], params["sessionId"]);
        }
    }
    editor
        .call(
            "session/set_title",
            json!({ "sessionId": session, "title": "Closed here" }),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    let list = listed(&mut editor, json!({ "cwd": folder })).await;
    assert_eq!(list["sessions"][0]["title"], "Closed here");
    editor.close().await;
    host.stop().await;
}

// What may be chosen is known before a session is there, and none is made to say so; what is chosen then is set as it
// is opened, one it does not have passed over and one said twice refused; what another client sets is told, whole; and
// what the editor set itself is told in its answer alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sessions_options_are_offered_before_it_is_there_and_told_wherever_they_change() {
    let host = Host::start(&script(&[says("hello")])).await;
    let folder = host.folder("options", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let mut seen = Vec::new();
    let before = editor
        .call("session/options", json!({ "cwd": folder }), &mut seen)
        .await
        .unwrap();
    let (model, models) = option(&before["configOptions"], "model").unwrap();
    assert_eq!(model, "auto");
    let (level, levels) = option(&before["configOptions"], "reasoning").unwrap();
    assert_eq!(level, "default");
    assert_eq!(levels[..2], ["default", "off"], "lowest first: {levels:?}");
    let list = listed(&mut editor, json!({ "cwd": folder })).await;
    assert_eq!(list["sessions"], json!([]), "none was made");
    assert!(updates(&seen, "config_option_update").next().is_none());

    let opens =
        |options: Value| json!({ "cwd": folder, "mcpServers": [], "configOptions": options });
    for wrong in [
        json!([{ "configId": "reasoning", "value": "low" }, { "configId": "reasoning", "value": "high" }]),
        json!([{ "configId": "reasoning", "value": true }]),
        json!([{ "configId": "reasoning" }]),
    ] {
        let refused = editor
            .call("session/new", opens(wrong.clone()), &mut Vec::new())
            .await
            .unwrap_err();
        assert_eq!(refused["code"], -32602, "{wrong}");
    }
    let list = listed(&mut editor, json!({ "cwd": folder })).await;
    assert_eq!(list["sessions"], json!([]), "one refused is not made");
    let created = editor
        .call(
            "session/new",
            opens(json!([
                { "configId": "model", "value": models[1] },
                { "configId": "mode", "value": "ask" },
                { "configId": "reasoning", "value": "no such level" },
                { "configId": "reasoning_", "type": "boolean", "value": true },
            ])),
            &mut seen,
        )
        .await
        .unwrap();
    let session = created["sessionId"].as_str().unwrap().to_owned();
    let options = &created["configOptions"];
    assert_eq!(option(options, "model").unwrap().0, models[1]);
    assert_eq!(option(options, "reasoning").unwrap().0, "default");

    // Its own, answered whole.
    let set = editor
        .call(
            "session/set_config_option",
            json!({ "sessionId": session, "configId": "reasoning", "value": "low" }),
            &mut seen,
        )
        .await
        .unwrap();
    assert_eq!(option(&set["configOptions"], "reasoning").unwrap().0, "low");
    assert_eq!(option(&set["configOptions"], "model").unwrap().0, models[1]);

    let (person, _events) = host.person().await;
    person
        .call(Request::SessionSetReasoning(SessionSetReasoningParams {
            session_id: session.parse().unwrap(),
            level: Some(ReasoningEffort::Medium),
        }))
        .await
        .unwrap();
    let told = editor
        .until(|m| m["params"]["update"]["sessionUpdate"] == "config_option_update")
        .await;
    let told = &told["params"]["update"]["configOptions"];
    assert_eq!(
        option(told, "reasoning").unwrap().0,
        "medium",
        "what it set itself was not told again"
    );
    assert_eq!(option(told, "model").unwrap().0, models[1], "all of them");

    // Read of a session that is open, and of one that is not, which that does not open.
    editor
        .call(
            "session/close",
            json!({ "sessionId": session }),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    let named = json!({ "cwd": folder, "sessionId": session });
    let of_it = editor
        .call("session/options", named, &mut Vec::new())
        .await
        .unwrap();
    assert_eq!(
        option(&of_it["configOptions"], "reasoning").unwrap().0,
        "medium"
    );
    let refused = editor
        .call(
            "session/prompt",
            prompt(&session, "are you there"),
            &mut Vec::new(),
        )
        .await
        .unwrap_err();
    assert!(
        refused["message"].as_str().unwrap().contains("not open"),
        "{refused}"
    );
    let elsewhere = host.folder("elsewhere", false).await;
    for (params, code) in [
        (
            json!({ "cwd": folder, "sessionId": SessionId::generate() }),
            -32002,
        ),
        (json!({ "cwd": elsewhere, "sessionId": session }), -32602),
    ] {
        let refused = editor
            .call("session/options", params, &mut Vec::new())
            .await
            .unwrap_err();
        assert_eq!(refused["code"], code, "{refused}");
    }
    // Opened again, on top of what it had.
    let loaded = editor
        .call(
            "session/load",
            json!({ "sessionId": session, "cwd": folder, "mcpServers": [],
                    "configOptions": [{ "configId": "model", "value": "auto" }] }),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    let options = &loaded["configOptions"];
    assert_eq!(option(options, "model").unwrap().0, "auto");
    assert_eq!(option(options, "reasoning").unwrap().0, "medium");
    editor.close().await;
    host.stop().await;
}

// A list longer than a page is read to its end by its cursors, every session once, also those of a folder that is
// gone; and a cursor the host did not give is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_list_is_read_to_its_end() {
    let host = Host::start(&script(&[says("hello")])).await;
    let folder = host.folder("long", false).await;
    let other = host.folder("other", false).await;
    let (person, _events) = host.person().await;
    let mut made = Vec::new();
    for n in 0..103 {
        let workspace = if n == 50 { &other } else { &folder };
        let Response::SessionCreate(created) = person
            .call(Request::SessionCreate(SessionCreateParams {
                principal_id: None,
                objective: format!("number {n}"),
                workspace: Some(workspace.to_str().unwrap().to_owned()),
            }))
            .await
            .unwrap()
        else {
            panic!("a session");
        };
        made.push(created.session.session_id.to_string());
    }
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let mut every = Vec::new();
    for gone in [false, true] {
        if gone {
            std::fs::remove_dir_all(&folder).unwrap();
        }
        let (mut read, mut pages, mut cursor) = (Vec::new(), 0, None);
        loop {
            let mut params = json!({ "cwd": folder });
            if let Some(cursor) = cursor.take() {
                params["cursor"] = cursor;
            }
            let page = listed(&mut editor, params).await;
            pages += 1;
            for one in page["sessions"].as_array().unwrap() {
                read.push(one["sessionId"].as_str().unwrap().to_owned());
                let title = one["title"].as_str().unwrap();
                assert_eq!(title.contains("no longer exists"), gone, "{title}");
            }
            match page.get("nextCursor") {
                Some(next) => cursor = Some(next.clone()),
                None => break,
            }
        }
        assert_eq!((read.len(), pages), (102, 2));
        read.sort();
        read.dedup();
        assert_eq!(read.len(), 102, "each once");
        every = read;
    }
    assert!(!every.contains(&made[50]), "another folder's is not listed");
    let refused = editor
        .call(
            "session/list",
            json!({ "cursor": "another agent's" }),
            &mut Vec::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(refused["code"], -32602, "{refused}");
    editor.close().await;
    host.stop().await;
}

// What a person asks of their session is answered by the host and never sent to the agent: its state and what it
// used, a pause and going on from it, a fork and the archive; and one that takes nothing after it, or no file, is
// refused with it, having done nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sessions_own_commands_are_done_by_the_host_and_never_sent() {
    let host = Host::start(&script(&[says("hello"), says("again")])).await;
    let folder = host.folder("commands", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let offered = editor
        .until(|m| m["params"]["update"]["sessionUpdate"] == "available_commands_update")
        .await;
    let names: Vec<&str> = offered["params"]["update"]["availableCommands"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|command| command["name"].as_str())
        .collect();
    for name in [
        "pause", "resume", "status", "usage", "context", "title", "fork", "archive",
    ] {
        assert!(names.contains(&name), "{name}: {names:?}");
    }
    let none_yet = text_of(&mut editor, &session, "/context").await.unwrap();
    assert!(none_yet.contains("No model call"), "{none_yet}");
    text_of(&mut editor, &session, "say hello").await.unwrap();
    for (command, words) in [
        ("/status", "called    say hello"),
        ("/usage", "calls      1"),
        ("/context", "limit     "),
    ] {
        let said = text_of(&mut editor, &session, command).await.unwrap();
        assert!(said.contains(words) && said.starts_with("```"), "{said}");
    }

    let picture = json!({ "type": "resource", "resource": {
        "uri": "file:///p/a.txt", "mimeType": "text/plain", "text": "x" } });
    let with_a_file = json!({ "sessionId": session,
        "prompt": [{ "type": "text", "text": "/archive" }, picture] });
    let with_a_link = json!({ "sessionId": session, "prompt": [
        { "type": "text", "text": "/title Fix it" },
        { "type": "resource_link", "name": "notes.txt",
          "uri": format!("file://{}/notes.txt", folder.display()) }] });
    for params in [with_a_file, with_a_link, prompt(&session, "/archive now")] {
        let refused = editor
            .call("session/prompt", params.clone(), &mut Vec::new())
            .await
            .unwrap_err();
        assert_eq!(refused["code"], -32602, "{params}");
    }

    text_of(&mut editor, &session, "/pause").await.unwrap();
    let refused = text_of(&mut editor, &session, "and now").await.unwrap_err();
    assert!(
        refused["message"].as_str().unwrap().contains("paused"),
        "{refused}"
    );
    let resumed = text_of(&mut editor, &session, "/resume").await;
    assert!(resumed.is_ok(), "{resumed:?}");
    let answered = text_of(&mut editor, &session, "and now").await.unwrap();
    assert!(answered.ends_with("again"), "{answered}");

    let forked = text_of(&mut editor, &session, "/fork").await.unwrap();
    assert!(forked.contains("\"say hello (fork)\""), "{forked}");
    let list = listed(&mut editor, json!({ "cwd": folder })).await;
    assert_eq!(list["sessions"].as_array().unwrap().len(), 2, "{list}");
    let archived = text_of(&mut editor, &session, "/archive").await.unwrap();
    assert!(archived.contains("oath session unarchive"), "{archived}");
    let list = listed(&mut editor, json!({ "cwd": folder })).await;
    let left = list["sessions"].as_array().unwrap();
    assert_eq!(left.len(), 1, "{list}");
    assert_eq!(left[0]["title"], "say hello (fork)");
    let refused = text_of(&mut editor, &session, "more").await.unwrap_err();
    assert!(
        refused["message"].as_str().unwrap().contains("rchived"),
        "{refused}"
    );
    editor.close().await;
    host.stop().await;
}

/// The reasoning level the last of `seen` tells an editor of, whether an answer's or an update's.
fn level_told(message: &Value) -> Option<String> {
    let options = ["/result/configOptions", "/params/update/configOptions"];
    let told = options.iter().find_map(|at| message.pointer(at))?;
    Some(option(told, "reasoning")?.0)
}

// Whatever becomes of an option the editor sets, what it shows in the end is what is in force: one it cancelled as
// it was set, and one another client set at the same moment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_editor_shows_in_the_end_is_what_is_in_force() {
    let host = Host::start(&script(&[says("hello")])).await;
    let folder = host.folder("force", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let (person, _events) = host.person().await;
    let mut shown = "default".to_owned();
    for round in 0..8 {
        let value = ["low", "high"][round % 2];
        let set = editor
            .ask(
                "session/set_config_option",
                json!({ "sessionId": session, "configId": "reasoning", "value": value }),
            )
            .await;
        if round < 4 {
            let cancel = json!({ "jsonrpc": "2.0", "method": "$/cancel_request",
                                 "params": { "requestId": set } });
            editor.send(cancel).await;
        } else {
            let medium = SessionSetReasoningParams {
                session_id: session.parse().unwrap(),
                level: Some(ReasoningEffort::Medium),
            };
            person
                .call(Request::SessionSetReasoning(medium))
                .await
                .unwrap();
        }
        let mut seen = Vec::new();
        let answered = editor.answer(set, &mut seen).await;
        seen.extend(answered.map(|result| json!({ "result": result })));
        if let Some(level) = seen.iter().filter_map(level_told).next_back() {
            shown = level;
        }
        // What is in force once both are done.
        let Response::SessionAttach(attached) = person
            .call(Request::SessionAttach(
                oath_protocol::command::SessionAttachParams {
                    session_id: session.parse().unwrap(),
                    cursor: None,
                },
            ))
            .await
            .unwrap()
        else {
            panic!("a snapshot");
        };
        let level = attached.snapshot.reasoning;
        let level = level.map_or("default", |now| now.level.word());
        while shown != level {
            let told = editor.until(|m| level_told(m).is_some()).await;
            shown = level_told(&told).unwrap();
        }
        // And nothing that is so no more is told after it.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let mut after = Vec::new();
        editor
            .call("session/list", json!({ "cwd": folder }), &mut after)
            .await
            .unwrap();
        assert!(
            (after.iter().filter_map(level_told)).all(|told| told == level),
            "{level}: {after:?}"
        );
    }
    editor.close().await;
    host.stop().await;
}

// A session opened again while it is open is told whole again, its options in the answer and not before it, and
// what it is called and its commands after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_opened_again_is_told_whole_again() {
    let host = Host::start(&script(&[says("hello")])).await;
    let folder = host.folder("again", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    text_of(&mut editor, &session, "say hello").await.unwrap();
    for method in ["session/load", "session/resume"] {
        let mut before = Vec::new();
        let opened = editor
            .call(
                method,
                json!({ "sessionId": session, "cwd": folder, "mcpServers": [],
                        "configOptions": [{ "configId": "reasoning", "value": "low" }] }),
                &mut before,
            )
            .await
            .unwrap();
        assert_eq!(
            option(&opened["configOptions"], "reasoning").unwrap().0,
            "low"
        );
        assert!(
            updates(&before, "config_option_update").next().is_none(),
            "{method}: {before:?}"
        );
        editor
            .until(|m| m["params"]["update"]["title"] == "say hello")
            .await;
        editor
            .until(|m| m["params"]["update"]["sessionUpdate"] == "available_commands_update")
            .await;
        // Another level, for the next to set back.
        let (person, _events) = host.person().await;
        person
            .call(Request::SessionSetReasoning(SessionSetReasoningParams {
                session_id: session.parse().unwrap(),
                level: None,
            }))
            .await
            .unwrap();
        editor
            .until(|m| level_told(m).as_deref() == Some("default"))
            .await;
    }
    editor.close().await;
    host.stop().await;
}

fn runs(seconds: &str) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [{ "kind": "TOOL_CALL", "call_id": seconds, "name": "exec",
                        "arguments": json!({ "argv": ["sleep", seconds] }).to_string() }] })
}

// A turn that goes on by `/resume` is stopped by the editor's cancel, of the session or of that request alone, sent
// as the turn goes on or right behind the command, and not left to run to its end; and what its person says next,
// at once, is answered, and not stopped for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_turn_that_goes_on_is_stopped_by_a_cancel() {
    for (alone, at_once) in [(true, false), (false, false), (true, true), (false, true)] {
        // One cancelled before it goes on has made no call.
        let host = Host::start(&script(&[
            runs("2"),
            runs("60"),
            says("and now"),
            says("more"),
        ]))
        .await;
        let folder = host.folder("goes-on", false).await;
        let mut editor = Editor::start(&host.endpoint);
        editor.initialize().await;
        let session = editor.open(&folder).await;
        let waits = editor.ask("session/prompt", prompt(&session, "wait")).await;
        editor
            .until(|m| m["params"]["update"]["status"] == "in_progress")
            .await;
        text_of(&mut editor, &session, "/pause").await.unwrap();
        // Its first command ends, and it waits on the pause.
        editor
            .until(|m| m["params"]["update"]["status"] == "completed")
            .await;
        let resumed = editor
            .ask("session/prompt", prompt(&session, "/resume"))
            .await;
        if !at_once {
            editor
                .until(|m| m["params"]["update"]["status"] == "in_progress")
                .await;
        }
        let began = std::time::Instant::now();
        let (method, params) = if alone {
            ("$/cancel_request", json!({ "requestId": resumed }))
        } else {
            ("session/cancel", json!({ "sessionId": session }))
        };
        editor
            .send(json!({ "jsonrpc": "2.0", "method": method, "params": params }))
            .await;
        if !alone {
            // A cancel of the session stops what waits in it, whether the host was asked by then or not.
            let ended = editor
                .until(|m| m["id"] == waits && m.get("method").is_none())
                .await;
            assert_eq!(ended["result"]["stopReason"], "cancelled");
        }
        let mut seen = Vec::new();
        let ended = editor.answer(resumed, &mut seen).await.unwrap();
        assert_eq!(ended["stopReason"], "cancelled");
        assert!(
            began.elapsed() < std::time::Duration::from_secs(10),
            "{method}: {:?}",
            began.elapsed()
        );
        if at_once {
            // One of the command alone that came before the host was asked leaves the turn as it was.
            let status = text_of(&mut editor, &session, "/status").await.unwrap();
            let waits_still = alone && status.to_lowercase().contains(" paused");
            assert!(
                status.contains("turn      none running") || waits_still,
                "{status}"
            );
            editor.close().await;
            host.stop().await;
            continue;
        }
        let answered = text_of(&mut editor, &session, "and now?").await.unwrap();
        assert!(answered.ends_with("and now"), "{answered}");
        // It is stopped, and not only said to be.
        let status = text_of(&mut editor, &session, "/status").await.unwrap();
        assert!(status.contains("turn      none running"), "{status}");
        editor.close().await;
        host.stop().await;
    }
}

// What was said right behind `/resume` is heard once the session goes on, and not refused as said to one that is
// paused; and `/resume` in a session that is not paused is refused at once, what is at work in it going on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_is_resumed_where_it_waits_and_nothing_else_is_touched() {
    let host = Host::start(&script(&[runs("2"), says("first"), says("second")])).await;
    let folder = host.folder("touched", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    let first = editor.ask("session/prompt", prompt(&session, "wait")).await;
    editor
        .until(|m| m["params"]["update"]["status"] == "in_progress")
        .await;
    let began = std::time::Instant::now();
    let refused = text_of(&mut editor, &session, "/resume").await.unwrap_err();
    assert!(
        refused["message"].as_str().unwrap().contains("not paused"),
        "{refused}"
    );
    assert!(
        began.elapsed() < std::time::Duration::from_secs(1),
        "not once what is at work has ended"
    );
    let ended = editor.answer(first, &mut Vec::new()).await.unwrap();
    assert_eq!(ended["stopReason"], "end_turn");

    text_of(&mut editor, &session, "/pause").await.unwrap();
    let resumes = editor
        .ask("session/prompt", prompt(&session, "/resume"))
        .await;
    let next = editor
        .ask("session/prompt", prompt(&session, "and then"))
        .await;
    let mut seen = Vec::new();
    for asked in [resumes, next] {
        let ended = editor.answer(asked, &mut seen).await.unwrap();
        assert_eq!(ended["stopReason"], "end_turn");
    }
    let said = updates(&seen, "agent_message_chunk")
        .any(|m| m["params"]["update"]["content"]["text"] == "second");
    assert!(said, "{seen:?}");
    editor.close().await;
    host.stop().await;
}

// An editor left open as its person restores an earlier backup of oath's store shows what is set there, and what they
// set from then on, and says that what it shows of the session is more than there is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_editor_left_open_over_a_restored_store_shows_what_is_in_force_there() {
    let host = Host::start(&script(&[says("first")])).await;
    let folder = host.folder("restored", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    text_of(&mut editor, &session, "say it").await.unwrap();
    let set = async |editor: &mut Editor, value: &str| {
        let params = json!({ "sessionId": session, "configId": "reasoning", "value": value });
        // The first request after a host's stop finds it gone, or the next one there.
        let mut seen = Vec::new();
        let answered = match editor
            .call("session/set_config_option", params.clone(), &mut seen)
            .await
        {
            Ok(answered) => answered,
            Err(_) => editor
                .call("session/set_config_option", params, &mut seen)
                .await
                .unwrap(),
        };
        (
            option(&answered["configOptions"], "reasoning").unwrap().0,
            seen,
        )
    };
    let files = ["state.db", "state.db-wal", "state.db-shm"];
    let host = host
        .restart_after(&script(&[says("second"), says("third")]), |data| {
            for file in files.iter().filter(|file| data.join(file).exists()) {
                std::fs::copy(data.join(file), data.join(format!("kept-{file}"))).unwrap();
            }
        })
        .await;
    // What is set last is far past where the backup ends.
    assert_eq!(set(&mut editor, "medium").await.0, "medium");
    for word in ["and more", "and more"] {
        text_of(&mut editor, &session, word).await.unwrap();
    }
    assert_eq!(set(&mut editor, "high").await.0, "high");
    let host = host
        .restart_after(&script(&[says("fourth")]), |data| {
            for file in files {
                let _ = std::fs::remove_file(data.join(file));
                if data.join(format!("kept-{file}")).exists() {
                    std::fs::rename(data.join(format!("kept-{file}")), data.join(file)).unwrap();
                }
            }
        })
        .await;
    let (level, seen) = set(&mut editor, "low").await;
    assert_eq!(level, "low");
    assert!(
        updates(&seen, "agent_message_chunk").any(|m| {
            (m["params"]["update"]["content"]["text"].as_str())
                .is_some_and(|text| text.contains("as it was in a backup"))
        }),
        "{seen:?}"
    );
    let (person, _events) = host.person().await;
    person
        .call(Request::SessionSetReasoning(SessionSetReasoningParams {
            session_id: session.parse().unwrap(),
            level: Some(ReasoningEffort::Medium),
        }))
        .await
        .unwrap();
    editor
        .until(|m| level_told(m).as_deref() == Some("medium"))
        .await;
    let answered = text_of(&mut editor, &session, "go on").await.unwrap();
    assert!(answered.ends_with("fourth"), "{answered}");
    editor.close().await;
    host.stop().await;
}

// An editor whose session a restore in another client continued elsewhere is told what that one is called and what
// was set of it, as it follows it there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_set_where_the_conversation_went_is_told_as_it_is_followed() {
    let [patch, changed] = patching();
    let host = Host::start_with_undo(&script(&[patch, changed]), crate::acp::undo_settings()).await;
    let folder = host.folder("followed", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    text_of(&mut editor, &session, "make it so").await.unwrap();
    let (person, _events) = host.person().await;
    let original: SessionId = session.parse().unwrap();
    let turn = listing(&person, original).await.turns[0].turn_id;
    made(
        &person,
        original,
        oath_protocol::dto::UndoTarget::Turn(turn),
    )
    .await;
    let went = listing(&person, original).await.continued_in.unwrap();
    for request in [
        Request::SessionSetTitle(SessionSetTitleParams {
            session_id: went,
            title: Some("Over there".to_owned()),
        }),
        Request::SessionSetReasoning(SessionSetReasoningParams {
            session_id: went,
            level: Some(ReasoningEffort::Medium),
        }),
    ] {
        person.call(request).await.unwrap();
    }
    let mut seen = Vec::new();
    editor
        .call("session/prompt", prompt(&session, "/status"), &mut seen)
        .await
        .unwrap();
    assert_eq!(titles(&seen).last(), Some(&json!("Over there")), "{seen:?}");
    assert_eq!(
        seen.iter().filter_map(level_told).next_back().as_deref(),
        Some("medium"),
        "{seen:?}"
    );
    editor.close().await;
    host.stop().await;
}

// A title set for a session whose conversation an undo in another client moved on is the title of where it goes on,
// which is the one that is listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_title_goes_where_the_conversation_went() {
    let [patch, changed] = patching();
    let host = Host::start_with_undo(&script(&[patch, changed]), crate::acp::undo_settings()).await;
    let folder = host.folder("went", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    text_of(&mut editor, &session, "make it so").await.unwrap();
    let (person, _events) = host.person().await;
    let original: SessionId = session.parse().unwrap();
    let turn = listing(&person, original).await.turns[0].turn_id;
    made(
        &person,
        original,
        oath_protocol::dto::UndoTarget::Turn(turn),
    )
    .await;
    let set = editor
        .call(
            "session/set_title",
            json!({ "sessionId": session, "title": "Where it went" }),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(set["title"], "Where it went");
    let list = listed(&mut editor, json!({ "cwd": folder })).await;
    assert_eq!(list["sessions"].as_array().unwrap().len(), 1, "{list}");
    assert_eq!(list["sessions"][0]["title"], "Where it went");
    editor.close().await;
    host.stop().await;
}
