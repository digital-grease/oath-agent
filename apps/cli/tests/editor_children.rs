//! The agents a session's own gives tasks to, as an editor that shows sessions within one is shown them: each a
//! session of its own, with what it says and does, what is asked for it and how it ended, and a cancel of its own.

use std::path::{Path, PathBuf};

use oath_protocol::command::{Request, WorkspaceTrustParams};
use serde_json::{Value, json};

use crate::acp::{Editor, Host, updates};

fn prompt(session: &str, text: &str) -> Value {
    json!({ "sessionId": session, "prompt": [{ "type": "text", "text": text }] })
}

fn says(text: &str) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
}

fn calls(name: &str, arguments: &Value) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                        "arguments": arguments.to_string() }] })
}

/// A parent gives a child a task and waits for it, which reads a file, and each says what came of it.
fn delegates() -> String {
    json!({ "structured_output": true, "turns": [
        calls("agents.delegate", &json!({
            "profile": "explorer", "objective": "find add", "budget": { "max_calls": 4 },
            "success_criteria": ["its line is named"] })),
        calls("agents.join", &json!({})),
        calls("inspect.file", &json!({ "path": "notes.txt" })),
        says("it is not there"),
        says("nobody found it"),
        says("more"),
    ] })
    .to_string()
}

/// A folder whose files are read only once its person says so.
async fn asking(host: &Host, name: &str) -> PathBuf {
    let folder = host.folder(name, false).await;
    std::fs::write(
        folder.join(".oath/policies/ask.toml"),
        "schema_version = 1\n[[rule]]\neffect = \"require_approval\"\ncapability = \"filesystem.read\"\n",
    )
    .unwrap();
    let (person, _) = host.person().await;
    person
        .call(Request::WorkspaceTrust(WorkspaceTrustParams {
            path: folder.to_str().unwrap().to_owned(),
        }))
        .await
        .unwrap();
    folder
}

/// An editor that shows sessions within one.
async fn that_shows_children(host: &Host) -> Editor {
    let mut editor = Editor::start(&host.endpoint);
    editor
        .call(
            "initialize",
            json!({ "protocolVersion": 1, "clientCapabilities": { "subagents": {} } }),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    editor
}

/// Which session `message` is of.
fn of(message: &Value) -> Option<&str> {
    message["params"]["sessionId"].as_str()
}

/// The child of `session` that `message` tells of, if it does.
fn child_in<'a>(message: &'a Value, session: &str) -> Option<&'a str> {
    let update = &message["params"]["update"];
    (of(message) == Some(session) && update["sessionUpdate"] == "subagent_update")
        .then(|| update["sessionId"].as_str())?
}

/// How the children of `session` were said to be, in order.
fn states(seen: &[Value], session: &str) -> Vec<Value> {
    (seen.iter())
        .filter(|message| child_in(message, session).is_some())
        .filter_map(|message| message["params"]["update"].get("state").cloned())
        .collect()
}

// A child is announced in its parent's session before anything of it: what it is, what it is for, where it works and
// that it may be cancelled; what it was given to do, its calls, the question put for it, its words, its model and what it used
// are its own; and how it ended is told. Nothing of it is in its parent's, whose call leads to it. An editor may ask nothing of
// it, and a load shows all of it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_child_is_a_session_within_its_parents() {
    let host = Host::start(&delegates()).await;
    let folder = asking(&host, "within").await;
    let mut editor = that_shows_children(&host).await;
    let session = editor.open(&folder).await;
    let turn = editor
        .ask("session/prompt", prompt(&session, "find add"))
        .await;
    let asked = editor
        .until(|m| m["method"] == "session/request_permission")
        .await;
    let child = of(&asked).unwrap().to_owned();
    assert!(child.starts_with("agent_"), "{asked}");
    editor
        .send(json!({ "jsonrpc": "2.0", "id": asked["id"], "result": {
            "outcome": { "outcome": "selected", "optionId": "allow-once" } } }))
        .await;
    let mut seen = Vec::new();
    let ended = editor.answer(turn, &mut seen).await.unwrap();
    assert_eq!(ended["stopReason"], "end_turn");

    let first = (seen.iter())
        .position(|m| m.to_string().contains(&child))
        .unwrap();
    let announced = &seen[first]["params"]["update"];
    assert_eq!(child_in(&seen[first], &session), Some(child.as_str()));
    assert_eq!(announced["title"], "explorer: find add");
    assert_eq!(announced["description"], "find add");
    assert!(announced["capabilities"]["cancel"].is_object());
    assert_eq!(announced["state"]["state"], "running");
    let copy = Path::new(announced["cwd"].as_str().unwrap());
    assert!(copy.is_absolute() && copy != folder, "{announced}");

    let its: Vec<Value> = (seen.iter())
        .filter(|m| of(m) == Some(&child))
        .cloned()
        .collect();
    let given = &its[0]["params"]["update"];
    assert_eq!(given["sessionUpdate"], "session_message");
    assert_eq!(given["senderSessionId"], session.as_str());
    assert_eq!(given["recipientSessionId"], child.as_str());
    let task = given["content"][0]["text"].as_str().unwrap();
    assert!(
        task.starts_with("find add") && task.contains("its line is named"),
        "{task}"
    );
    let call = updates(&its, "tool_call").next().expect("its call");
    let call = &call["params"]["update"];
    assert!(
        call["title"].as_str().unwrap().contains("notes.txt"),
        "{call}"
    );
    assert!(
        call["locations"][0]["path"]
            .as_str()
            .is_some_and(|path| Path::new(path).starts_with(copy)),
        "{call}"
    );
    let words: String = updates(&its, "agent_message_chunk")
        .filter_map(|m| m["params"]["update"]["content"]["text"].as_str())
        .collect();
    assert!(words.contains("it is not there"), "{words}");
    assert!(updates(&its, "usage_update").next().is_some());
    let options = updates(&its, "config_option_update").next().unwrap();
    let options = &options["params"]["update"]["configOptions"];
    assert_eq!(options[0]["id"], "model");
    assert_eq!(options[0]["currentValue"], "scripted");
    assert_eq!(options[0]["options"].as_array().unwrap().len(), 1);

    let told = states(&seen, &session);
    let word = |state: &Value| state["state"].as_str().unwrap().to_owned();
    let words: Vec<String> = told.iter().map(word).collect();
    assert_eq!(words, ["running", "requires_action", "running", "idle"]);
    assert_eq!(
        told[3]["stopReason"], "error",
        "it gave no result: {told:?}"
    );

    // In its parent's: that there is one, and the calls that lead to it.
    for message in seen.iter().filter(|m| of(m) == Some(&session)) {
        let update = &message["params"]["update"];
        assert!(
            !update.to_string().contains("notes.txt"),
            "what is the child's is its own: {update}"
        );
    }
    assert!(
        seen.iter().any(|m| {
            of(m) == Some(&session)
                && m["params"]["update"]["content"]
                    .as_array()
                    .is_some_and(|content| {
                        content.contains(&json!({ "type": "session", "sessionId": child }))
                    })
        }),
        "a call that leads to it"
    );

    for method in ["session/prompt", "session/load", "session/close"] {
        let params = json!({ "sessionId": child, "cwd": folder,
                             "prompt": [{ "type": "text", "text": "go on" }] });
        let refused = editor.call(method, params, &mut Vec::new()).await;
        assert_eq!(refused.unwrap_err()["code"], -32602, "{method}");
    }
    let listed = editor
        .call("session/list", json!({ "cwd": folder }), &mut Vec::new())
        .await
        .unwrap();
    assert!(!listed.to_string().contains(&child), "{listed}");

    let mut again = Vec::new();
    editor
        .call(
            "session/load",
            json!({ "sessionId": session, "cwd": folder, "mcpServers": [] }),
            &mut again,
        )
        .await
        .unwrap();
    let first = (again.iter())
        .find(|m| m.to_string().contains(&child))
        .unwrap();
    assert_eq!(child_in(first, &session), Some(child.as_str()), "{first}");
    assert_eq!(states(&again, &session).last().unwrap()["state"], "idle");
    let its: Vec<Value> = (again.into_iter())
        .filter(|m| of(m) == Some(&child))
        .collect();
    assert_eq!(updates(&its, "tool_call").count(), 1);
    assert!(
        (its.iter()).all(|m| m["method"] == "session/update"),
        "nothing that was asked is asked again: {its:?}"
    );
    editor.close().await;
    host.stop().await;
}

// The editor's cancel of a child stops that one, what was asked for it taken back, and its parent goes on; one opened
// again while a child works is told that it does, after the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_child_is_cancelled_alone_and_shown_again_as_it_is() {
    let host = Host::start(&delegates()).await;
    let folder = asking(&host, "alone").await;
    let mut editor = that_shows_children(&host).await;
    let session = editor.open(&folder).await;
    let turn = editor
        .ask("session/prompt", prompt(&session, "find add"))
        .await;
    let asked = editor
        .until(|m| m["method"] == "session/request_permission")
        .await;
    let child = of(&asked).unwrap().to_owned();
    let mut asked = asked;
    for (method, shows) in [("session/load", true), ("session/resume", false)] {
        let mut before = Vec::new();
        editor
            .call(
                method,
                json!({ "sessionId": session, "cwd": folder, "mcpServers": [] }),
                &mut before,
            )
            .await
            .unwrap();
        let replayed = before.iter().any(|m| child_in(m, &session).is_some());
        assert!(!shows || replayed, "{method}: {before:?}");
        let now = editor
            .until(|m| child_in(m, &session) == Some(child.as_str()))
            .await;
        let update = &now["params"]["update"];
        assert_eq!(update["state"]["state"], "requires_action", "{method}");
        assert!(update["capabilities"]["cancel"].is_object(), "{method}");
        // What was asked before the history was shown again is taken back, and asked anew: one question stands.
        if shows {
            assert!(
                (before.iter()).any(|m| {
                    m["method"] == "$/cancel_request" && m["params"]["requestId"] == asked["id"]
                }),
                "{before:?}"
            );
            asked = editor
                .until(|m| m["method"] == "session/request_permission")
                .await;
            assert_eq!(of(&asked), Some(child.as_str()));
        }
    }

    editor
        .send(
            json!({ "jsonrpc": "2.0", "method": "session/cancel", "params": { "sessionId": child } }),
        )
        .await;
    let ended = editor
        .until(|m| {
            child_in(m, &session).is_some() && m["params"]["update"]["state"]["state"] == "idle"
        })
        .await;
    assert_eq!(
        ended["params"]["update"]["state"]["stopReason"],
        "cancelled"
    );
    let mut seen = Vec::new();
    let goes_on = editor.answer(turn, &mut seen).await.unwrap();
    assert!(
        (seen.iter()).any(|m| {
            m["method"] == "$/cancel_request" && m["params"]["requestId"] == asked["id"]
        }),
        "what was asked for it is taken back: {seen:?}"
    );
    assert!(
        (seen.iter()).all(|m| m["method"] != "session/request_permission"),
        "and was asked once: {seen:?}"
    );
    assert_eq!(
        goes_on["stopReason"], "end_turn",
        "its parent was not cancelled"
    );
    editor.close().await;
    host.stop().await;
}

// One opened in an editor that did not see its child begin is told of it before anything of it is shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_child_that_began_elsewhere_is_told_of_before_what_is_asked_for_it() {
    let host = Host::start(&delegates()).await;
    let folder = asking(&host, "elsewhere").await;
    let mut first = that_shows_children(&host).await;
    let session = first.open(&folder).await;
    first
        .ask("session/prompt", prompt(&session, "find add"))
        .await;
    let asked = first
        .until(|m| m["method"] == "session/request_permission")
        .await;
    let child = of(&asked).unwrap().to_owned();

    let mut second = that_shows_children(&host).await;
    second
        .call(
            "session/resume",
            json!({ "sessionId": session, "cwd": folder, "mcpServers": [] }),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    let told = second.until(|m| m.to_string().contains(&child)).await;
    assert_eq!(child_in(&told, &session), Some(child.as_str()), "{told}");
    assert_eq!(told["params"]["update"]["title"], "explorer: find add");
    let asked = second
        .until(|m| m["method"] == "session/request_permission")
        .await;
    assert_eq!(of(&asked), Some(child.as_str()), "{asked}");
    first.close().await;
    second.close().await;
    host.stop().await;
}

// What an agent says of its work is its plan, told whole as it changes and to an editor that tells plans apart by its name; and
// where its conversation was made shorter for it, one that shows this is told so, with what was kept, and told again as it loads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_editor_is_shown_a_plan_and_where_a_conversation_was_made_shorter() {
    let answers: Vec<Value> = (0..17).map(|at| says(&format!("answer {at}"))).collect();
    let host = Host::start(&json!({ "turns": answers }).to_string()).await;
    let folder = host.folder("plan", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor
        .call(
            "initialize",
            json!({ "protocolVersion": 1,
                    "clientCapabilities": { "plan": {}, "session": { "compaction": {} } } }),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    let session = editor.open(&folder).await;
    let mut seen = Vec::new();
    for at in 0..17 {
        editor
            .call(
                "session/prompt",
                prompt(&session, &format!("request {at}")),
                &mut seen,
            )
            .await
            .unwrap();
    }
    let shorter: Vec<Value> = updates(&seen, "compaction_update").cloned().collect();
    let first = &shorter.first().expect("one was made")["params"]["update"];
    assert_eq!(first["status"], "completed");
    let kept = first["summary"][0]["text"].as_str().unwrap();
    assert!(kept.contains("Work with the person"), "{kept}");

    let (person, _events) = host.person().await;
    let (task, version) =
        crate::editor_settings::current_task(&person, session.parse().unwrap()).await;
    let says_how = |version: u64, lists: Value| {
        let mut arguments = json!({ "task_id": task, "expected_task_state_version": version });
        (arguments.as_object_mut().unwrap()).extend(lists.as_object().cloned().unwrap());
        calls("task.update", &arguments)
    };
    let host = host
        .restart(
            &json!({ "turns": [
                says_how(version, json!({ "current": ["read the parser"] })),
                says_how(version + 1, json!({ "completed": ["read the parser"], "current": ["port it"],
                                              "blocked": ["no compiler"] })),
                says("so far"), says("more"),
            ] })
            .to_string(),
        )
        .await;
    let mut seen = Vec::new();
    for _ in 0..2 {
        // The first finds the host gone, or the next one there.
        let _ = editor
            .call("session/prompt", prompt(&session, "go on"), &mut seen)
            .await;
    }
    let plans: Vec<Value> = updates(&seen, "plan_update")
        .map(|m| m["params"]["update"]["plan"].clone())
        .collect();
    assert_eq!(plans.len(), 2, "{seen:?}");
    assert_eq!(plans[1]["type"], "items");
    assert_eq!(plans[1]["planId"], plans[0]["planId"]);
    let entries: Vec<(&str, &str)> = (plans[1]["entries"].as_array().unwrap().iter())
        .map(|entry| {
            (
                entry["content"].as_str().unwrap(),
                entry["status"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        entries,
        [
            ("read the parser", "completed"),
            ("port it", "in_progress"),
            ("Blocked: no compiler", "pending"),
        ]
    );

    let mut again = Vec::new();
    editor
        .call(
            "session/load",
            json!({ "sessionId": session, "cwd": folder, "mcpServers": [] }),
            &mut again,
        )
        .await
        .unwrap();
    let ids = |seen: &[Value]| -> Vec<Value> {
        updates(seen, "compaction_update")
            .map(|m| m["params"]["update"]["compactionId"].clone())
            .collect()
    };
    assert_eq!(ids(&again)[..shorter.len()], ids(&shorter)[..]);
    let plan = updates(&again, "plan_update").last().unwrap();
    assert_eq!(
        plan["params"]["update"]["plan"]["entries"],
        plans[1]["entries"]
    );
    editor.close().await;
    host.stop().await;
}

// While its host is gone nobody can say how a child is, which the editor is told, and once there is one again it is told how it
// is: one that waited on its person waits on them still, goes on once the question they have before them is answered, and ends;
// one that was at work was stopped with its host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_child_whose_host_stops_is_unknown_until_another_says_how_it_is() {
    for waits in [true, false] {
        let mut script: Value = serde_json::from_str(&delegates()).unwrap();
        if !waits {
            script["turns"][0] = calls(
                "agents.delegate",
                &json!({
                    "profile": "implementer", "objective": "find add", "budget": { "max_calls": 4 },
                    "success_criteria": ["its line is named"] }),
            );
            script["turns"][2] = calls("exec", &json!({ "argv": ["sleep", "60"] }));
        }
        let host = Host::start(&script.to_string()).await;
        let folder = if waits {
            asking(&host, "unknown").await
        } else {
            host.folder("unknown", false).await
        };
        let mut editor = that_shows_children(&host).await;
        let session = editor.open(&folder).await;
        editor
            .ask("session/prompt", prompt(&session, "find add"))
            .await;
        let question = if waits {
            let asked = editor
                .until(|m| m["method"] == "session/request_permission")
                .await;
            Some(asked["id"].clone())
        } else {
            editor
                .until(|m| {
                    of(m).is_some_and(|it| it.starts_with("agent_"))
                        && m["params"]["update"]["status"] == "in_progress"
                })
                .await;
            None
        };
        let host = host
            .restart(&json!({ "turns": [says("so"), says("so"), says("so")] }).to_string())
            .await;
        let is = |state: &'static str| {
            let session = session.clone();
            move |m: &Value| {
                child_in(m, &session).is_some() && m["params"]["update"]["state"]["state"] == state
            }
        };
        editor.until(is("unknown")).await;
        // The next request reaches the host there is now, before which nobody says more.
        let mut seen = Vec::new();
        editor
            .call("session/list", json!({ "cwd": folder }), &mut seen)
            .await
            .unwrap();
        if let Some(question) = question {
            let now = states(&seen, &session).pop().unwrap();
            assert_eq!(now["state"], "requires_action", "it waits on its person");
            editor
                .send(json!({ "jsonrpc": "2.0", "id": question, "result": {
                    "outcome": { "outcome": "selected", "optionId": "allow-once" } } }))
                .await;
            editor.until(is("running")).await;
        }
        let ended = match seen.iter().find(|m| is("idle")(m)) {
            Some(ended) => ended.clone(),
            None => editor.until(is("idle")).await,
        };
        let state = &ended["params"]["update"]["state"];
        if waits {
            // It went on to its own end, which was not what its task asked for.
            assert_eq!(state["stopReason"], "error", "{state}");
        } else {
            assert_eq!(state["stopReason"], "cancelled", "{state}");
        }
        editor.close().await;
        host.stop().await;
    }
}

// What an undo took back of an agent's work is taken back of its plan, as the editor follows the conversation to where it goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_undo_takes_its_turns_plan_back() {
    use crate::editor_undo::{listing, made};
    let host = Host::start_with_undo(
        &json!({ "turns": [says("hello")] }).to_string(),
        crate::acp::undo_settings(),
    )
    .await;
    let folder = host.folder("plans", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    editor
        .call("session/prompt", prompt(&session, "hello"), &mut Vec::new())
        .await
        .unwrap();
    let id: oath_core::ids::SessionId = session.parse().unwrap();
    let (person, _events) = host.person().await;
    let (task, version) = crate::editor_settings::current_task(&person, id).await;
    let updates_to = |version: u64, lists: Value| {
        let mut arguments = json!({ "task_id": task, "expected_task_state_version": version });
        (arguments.as_object_mut().unwrap()).extend(lists.as_object().cloned().unwrap());
        calls("task.update", &arguments)
    };
    let host = host
        .restart(
            &json!({ "turns": [
                updates_to(version, json!({ "current": ["read it"] })), says("one"),
                updates_to(version + 1, json!({ "completed": ["read it"], "current": ["port it"] })),
                says("two"), says("three"),
            ] })
            .to_string(),
        )
        .await;
    // The first finds the host gone, or the next one there.
    for _ in 0..2 {
        let _ = editor
            .call("session/list", json!({ "cwd": folder }), &mut Vec::new())
            .await;
    }
    let mut seen = Vec::new();
    for _ in 0..2 {
        editor
            .call("session/prompt", prompt(&session, "go on"), &mut seen)
            .await
            .unwrap();
    }
    let plan = |seen: &[Value]| -> Option<Value> {
        updates(seen, "plan")
            .last()
            .map(|m| m["params"]["update"]["entries"].clone())
    };
    assert_eq!(plan(&seen).unwrap().as_array().unwrap().len(), 2);
    let (person, _events) = host.person().await;
    // The newest is the first.
    let undone = listing(&person, id).await.turns[0].turn_id;
    made(&person, id, oath_protocol::dto::UndoTarget::Turn(undone)).await;
    let mut seen = Vec::new();
    editor
        .call("session/prompt", prompt(&session, "/status"), &mut seen)
        .await
        .unwrap();
    let now = plan(&seen).expect("it is another now");
    assert_eq!(
        now,
        json!([{ "content": "read it", "priority": "medium", "status": "in_progress" }])
    );
    editor.close().await;
    host.stop().await;
}

// What a command prints is shown in its call as it runs, one an agent's code runs too, and what the code itself prints in the
// execution's; and is taken over by what each came to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_printed_is_shown_as_it_runs() {
    let prints = "echo first; sleep 2; echo second; sleep 2; echo third";
    let python = |code: &str| calls("python.execute", &json!({ "code": code }));
    let each = [
        (
            "exec",
            calls("exec", &json!({ "argv": ["sh", "-c", prints] })),
        ),
        (
            "python.execute",
            python(
                "import sys, time\nprint('first')\ntime.sleep(2)\n\
                 print('second', file=sys.stderr)\ntime.sleep(2)\nprint('third')",
            ),
        ),
        (
            "exec",
            python(&format!(
                "import oath\nran = await oath.proc.run(['sh', '-c', '{prints}'])"
            )),
        ),
    ];
    for (tool, runs) in each {
        let host =
            Host::start_with_python(&json!({ "turns": [runs, says("done")] }).to_string()).await;
        let folder = host.folder("prints", false).await;
        let mut editor = Editor::start(&host.endpoint);
        editor.initialize().await;
        let session = editor.open(&folder).await;
        let mut seen = Vec::new();
        editor
            .call("session/prompt", prompt(&session, "run it"), &mut seen)
            .await
            .unwrap();
        let call = updates(&seen, "tool_call")
            .find(|m| m["params"]["update"]["name"] == tool)
            .map(|m| m["params"]["update"]["toolCallId"].clone())
            .unwrap();
        let shown: Vec<(Option<&str>, &str)> = updates(&seen, "tool_call_update")
            .map(|m| &m["params"]["update"])
            .filter(|update| update["toolCallId"] == call)
            .filter_map(|update| {
                let text = update["content"][0]["content"]["text"].as_str()?;
                Some((update["status"].as_str(), text))
            })
            .collect();
        let running: Vec<&str> = (shown.iter())
            .filter(|(status, _)| status.is_none())
            .map(|(_, text)| *text)
            .collect();
        assert!(
            running[0].contains("first") && !running[0].contains("second"),
            "{tool}: {shown:?}"
        );
        let second = |text: &&str| text.contains("second") && !text.contains("third");
        assert!(running.iter().any(second), "{tool}: {shown:?}");
        assert!(
            running.len() <= 4,
            "{tool}: told only where it is another: {shown:?}"
        );
        let (status, last) = shown.last().unwrap();
        assert_eq!(*status, Some("completed"), "{tool}: {shown:?}");
        assert!(last.contains("third"), "{tool}: {last}");
        editor.close().await;
        host.stop().await;
    }
}
