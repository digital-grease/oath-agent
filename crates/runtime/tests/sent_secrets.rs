//! Secrets in what a call sends off the host: every call whose arguments the
//! host itself sends, an MCP tool's and a resource read's URI, passes the
//! secret gate before anything records it. One that holds credential material
//! is recorded with its arguments replaced by the host's sentence naming the
//! pattern, the tool refuses it before anything is asked or sent, and the model
//! is told why; the ledger holds no part of the value. A person's MCP prompt
//! arguments are their own words, and a `patch`'s content stays on the host:
//! neither is screened.

use serde_json::{Value, json};

use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_runtime::{Cancellation, SessionRuntime};
use oath_store::{EventQuery, EventStore as _};

use crate::mcp_resources_prompts::{Lab, Script, call, server, text};

/// A credential's body, assembled at run time so that no literal credential
/// sits in the source for a scanner to flag.
const BODY: &str = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9";

fn token() -> String {
    format!("ghp_{BODY}")
}

/// A call whose arguments are `arguments` as written, escapes and all.
fn call_written(name: &str, arguments: &str) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{
            "kind": "TOOL_CALL",
            "call_id": "1",
            "name": name,
            "arguments": arguments,
        }]
    })
}

/// Every event in the store, serialized: the ledger as a reader finds it.
fn ledger(lab: &Lab) -> String {
    oath_store::SqliteEventStore::from_writer(&lab.writer)
        .read(&EventQuery::after(oath_core::event::GlobalSeq::new(0)))
        .unwrap()
        .iter()
        .map(|e: &EventEnvelope| serde_json::to_string(e).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Every file the artifact store holds, read whole.
fn stored(lab: &Lab) -> String {
    let mut out = String::new();
    let mut pending = vec![lab.dir.path().join("artifacts")];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if let Ok(bytes) = std::fs::read(&path) {
                out.push_str(&String::from_utf8_lossy(&bytes));
            }
        }
    }
    out
}

// An MCP call holding a credential, written plainly or behind a JSON escape,
// and a resource read whose URI holds one, are each refused before anything
// records or sends them, nothing asked; the request records the host's sentence
// naming the pattern, the model is told why, and neither the ledger nor the
// artifact store holds any part of the value.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_sent_off_the_host_holding_a_credential_is_refused_before_it_is_recorded() {
    let (port, seen) = server(Script::plain()).await;
    let lab = Lab::new(port, "");
    let escaped = format!(r#"{{"id": 7, "note": "\u0067hp_{BODY}"}}"#);
    // In a key, behind an escape, so only the key's decoding finds it.
    let escaped_key = format!(r#"{{"id": 7, "\u0067hp_{BODY}": 1}}"#);
    let rt = lab.runtime(
        &[
            call("integrations.search_tools", json!({"query": "issue"})),
            call("integrations.use", json!({"tool": "mcp.tracker.get_issue"})),
            call(
                "mcp.tracker.get_issue",
                json!({"id": 7, "note": format!("use {}", token())}),
            ),
            call_written("mcp.tracker.get_issue", &escaped),
            call_written("mcp.tracker.get_issue", &escaped_key),
            call(
                "integrations.read_resource",
                json!({"integration": "tracker", "uri": format!("tracker://issues/7?t={}", token())}),
            ),
            text("done"),
        ],
        vec!["integration.catalog.read"],
    );
    let session_id = rt.create_session("issues").await.unwrap();
    let done = rt
        .prompt(session_id, "read issue 7", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(done.outcome, LoopOutcome::TurnComplete, "nothing was asked");
    assert!(lab.approvals(session_id).is_empty());

    for (ok, why) in lab
        .observed(session_id, "mcp.tracker.get_issue")
        .into_iter()
        .chain(lab.observed(session_id, "integrations.read_resource"))
    {
        assert!(!ok, "{why}");
        assert!(why.contains("a GitHub token"), "{why}");
        assert!(why.contains("was not sent"), "{why}");
    }
    assert_eq!(lab.observed(session_id, "mcp.tracker.get_issue").len(), 3);
    // Recorded as the host's sentence, naming the pattern.
    let requested: Vec<String> = lab
        .events(session_id)
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r)
                if r.tool_name.starts_with("mcp.")
                    || r.tool_name == "integrations.read_resource" =>
            {
                Some(match &r.arguments {
                    oath_core::event::ContentRef::Inline { text, .. } => text.clone(),
                    other => panic!("{other:?}"),
                })
            }
            _ => None,
        })
        .collect();
    assert_eq!(requested.len(), 4);
    for withheld in &requested {
        assert_eq!(
            withheld,
            "withheld: the call's arguments hold a GitHub token, so they were not recorded and \
             the call was not sent"
        );
    }
    // Nothing of it sent.
    assert!(
        !seen
            .lock()
            .unwrap()
            .iter()
            .any(|(method, _)| method == "tools/call" || method == "resources/read"),
        "{:?}",
        seen.lock().unwrap()
    );
    // And no part of it kept.
    for kept in [ledger(&lab), stored(&lab)] {
        assert!(!kept.contains(BODY), "the value is kept");
        assert!(!kept.contains("ghp_"), "the value is kept");
    }
    rt.shutdown().await;
}

// The design judgments: a person's MCP prompt arguments are their own words,
// sent as they gave them; and a `patch`'s content stays on the host, written as
// the model wrote it, since a fixture key in a test file is ordinary. Neither
// is screened.
#[tokio::test(flavor = "multi_thread")]
async fn a_persons_prompt_arguments_and_a_patchs_content_are_not_screened() {
    let (port, seen) = server(Script::plain()).await;
    let lab = Lab::new(port, "");
    let rt = lab.runtime(
        &[
            text("triaged"),
            call(
                "patch",
                json!({"path": "fixture.txt", "operations": [
                    {"op": "CREATE_FILE", "content": format!("TOKEN={}\n", token())}]}),
            ),
            text("written"),
        ],
        vec!["filesystem.read", "filesystem.write", "filesystem.create"],
    );
    let session = rt.create_session("prompts").await.unwrap();
    let triaged = rt
        .prompt_invoking(
            session,
            "",
            oath_runtime::integration_prompts::PromptRequest {
                integration: "tracker".into(),
                prompt: "triage".into(),
                arguments: [("issue".to_owned(), token())].into(),
            },
            Cancellation::new(),
            Some(LOCAL_USER),
        )
        .await
        .unwrap();
    assert_eq!(triaged.outcome, LoopOutcome::TurnComplete);
    let got: Vec<Value> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(m, _)| m == "prompts/get")
        .map(|(_, p)| p.clone())
        .collect();
    assert_eq!(
        got,
        [json!({"name": "triage", "arguments": {"issue": token()}})]
    );

    let written = rt
        .prompt(session, "write the fixture", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(written.outcome, LoopOutcome::TurnComplete);
    let (ok, why) = lab.observed(session, "patch").pop().unwrap();
    assert!(ok, "{why}");
    // Recorded as the model wrote it.
    let recorded = lab
        .events(session)
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "patch" => {
                Some(r.arguments.clone())
            }
            _ => None,
        })
        .unwrap();
    match recorded {
        oath_core::event::ContentRef::Inline { text, .. } => {
            assert!(text.contains(&token()), "{text}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        std::fs::read_to_string(lab.dir.path().join("workspace/fixture.txt")).unwrap(),
        format!("TOKEN={}\n", token())
    );
    rt.shutdown().await;
}
