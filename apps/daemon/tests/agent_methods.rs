//! `agent.inspect`, `agent.cancel` and unread results over the socket.

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use common::Harness;
use oath_core::capability::{
    GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
    ResourceMatch,
};
use oath_core::event::{DomainEvent, NewEvent, PolicyRuleCreated, StreamRef};
use oath_core::ids::{AgentId, SessionId};
use oath_core::time::{Clock as _, SystemClock};
use oath_protocol::client::{Client, ClientError};
use oath_protocol::command::{
    AgentCancelParams, AgentInspectParams, Request, Response, SessionAttachParams,
    SessionCreateParams, SessionPromptParams,
};
use oath_protocol::dto::{AgentCancelOutcome, AgentResultState, SessionSnapshot};
use oath_store::{EventWriter, StateMutation};

fn turn(kind: &str, items: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "kind": "RESPOND", "finish_reason": kind, "items": items })
}

fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    turn(
        "TOOL_CALL",
        serde_json::json!([{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                             "arguments": arguments.to_string() }]),
    )
}

fn answer(text: &str) -> serde_json::Value {
    turn(
        "STOP",
        serde_json::json!([{ "kind": "ASSISTANT_TEXT", "text": text }]),
    )
}

fn script(turns: &[serde_json::Value]) -> String {
    serde_json::json!({ "turns": turns, "structured_output": true }).to_string()
}

fn explore() -> serde_json::Value {
    call(
        "agents.delegate",
        serde_json::json!({ "profile": "explorer", "objective": "find add",
                            "budget": { "max_calls": 4 } }),
    )
}

async fn session(client: &Client) -> SessionId {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "understand add".into(),
            workspace: None,
        }))
        .await
        .unwrap()
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    }
}

async fn prompt(client: &Client, session_id: SessionId) {
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "find add".into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .unwrap();
}

async fn snapshot(client: &Client, session_id: SessionId) -> SessionSnapshot {
    match client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .unwrap()
    {
        Response::SessionAttach(attached) => attached.snapshot,
        other => panic!("{other:?}"),
    }
}

/// Wait until `ready` holds of the session's snapshot.
async fn until(
    client: &Client,
    session_id: SessionId,
    ready: impl Fn(&SessionSnapshot) -> bool,
) -> SessionSnapshot {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let shown = snapshot(client, session_id).await;
        if ready(&shown) {
            return shown;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "never ready: {shown:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn child_of(snapshot: &SessionSnapshot) -> AgentId {
    snapshot
        .agents
        .iter()
        .find(|agent| agent.depth == 1)
        .expect("a child")
        .agent_id
}

fn root_of(snapshot: &SessionSnapshot) -> AgentId {
    snapshot
        .agents
        .iter()
        .find(|agent| agent.depth == 0)
        .expect("the root")
        .agent_id
}

async fn cancel(
    client: &Client,
    session_id: SessionId,
    agent_id: AgentId,
) -> Result<Response, ClientError> {
    client
        .call(Request::AgentCancel(AgentCancelParams {
            session_id,
            agent_id,
        }))
        .await
}

// An agent is inspected over the socket with its task, budget, spend and
// result; a result the join read is not unread; a child that has ended is
// reported so when cancelled; and the root is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_is_inspected_and_an_ended_child_or_the_root_is_not_cancelled() {
    let harness = Harness::start_with(&script(&[
        explore(),
        answer("I asked a child"),
        answer("I could not finish"),
        answer("the child could not finish"),
    ]))
    .await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    prompt(&client, session_id).await;
    let shown = until(&client, session_id, |s| s.current_turn_id.is_none()).await;
    assert!(shown.unread_results.is_empty(), "the join read it");
    let child = child_of(&shown);

    let inspected = match client
        .call(Request::AgentInspect(AgentInspectParams {
            session_id,
            agent_id: child,
        }))
        .await
        .unwrap()
    {
        Response::AgentInspect(result) => result,
        other => panic!("{other:?}"),
    };
    assert_eq!(inspected.profile, "explorer@2");
    assert_eq!(inspected.task.objective, "find add");
    assert_eq!(inspected.budget.as_ref().unwrap().max_calls, Some(4));
    assert_eq!(inspected.spent.model_calls, 1);
    assert_eq!(
        inspected.result.as_ref().unwrap().status,
        AgentResultState::Failed
    );

    match cancel(&client, session_id, child).await.unwrap() {
        Response::AgentCancel(result) => {
            assert_eq!(result.outcome, AgentCancelOutcome::AlreadyEnded);
            assert_eq!(result.status, Some(AgentResultState::Failed));
        }
        other => panic!("{other:?}"),
    }
    assert!(
        cancel(&client, session_id, root_of(&shown)).await.is_err(),
        "the root ends with its session"
    );
    harness.stop().await;
}

// A person cancels a child waiting on their answer to its question: it ends
// `CANCELLED` with its question withdrawn, and the daemon resumes the parent
// that waited on it, which reads the result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_a_waiting_child_over_the_socket_resumes_its_parent() {
    let harness = Harness::start_with(&script(&[
        explore(),
        call("agents.join", serde_json::json!({})),
        call("inspect.file", serde_json::json!({ "path": "src/lib.rs" })),
        answer("the child was cancelled"),
    ]))
    .await;
    // Reading a file needs the person's answer, so the child waits on one.
    {
        let db = Arc::new(
            oath_store::Database::open(oath_store::DatabaseConfig::new(
                oath_store::paths::database_path(&harness.data_dir()),
            ))
            .unwrap(),
        );
        let clock: Arc<dyn oath_core::time::Clock> = Arc::new(SystemClock);
        let writer = EventWriter::new(Arc::clone(&db), Arc::clone(&clock), 4);
        let rule = PolicyRule {
            id: writer.ids().next(),
            scope: PolicyScope::Global,
            effect: PolicyEffect::RequireApproval,
            matcher: PolicyMatcher::Capability {
                capability: "filesystem.read".parse().unwrap(),
                resource: ResourceMatch::Any,
            },
            constraints: GrantConstraints::default(),
            source: PolicyLayer::User,
            priority: 0,
            trusted: true,
            approved_by: None,
            provenance: None,
            created_at: clock.now(),
            revoked_at: None,
        };
        writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    clock.now(),
                    DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&rule)),
                )
                .build(),
                vec![StateMutation::InsertPolicyRule(Box::new(rule))],
            )
            .unwrap();
    }
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    prompt(&client, session_id).await;
    let waiting = until(&client, session_id, |s| !s.pending_approvals.is_empty()).await;
    let child = child_of(&waiting);

    match cancel(&client, session_id, child).await.unwrap() {
        Response::AgentCancel(result) => {
            assert_eq!(result.outcome, AgentCancelOutcome::Cancelled);
            assert_eq!(result.status, Some(AgentResultState::Cancelled));
        }
        other => panic!("{other:?}"),
    }
    let resumed = until(&client, session_id, |s| {
        s.current_turn_id.is_none() && s.pending_approvals.is_empty()
    })
    .await;
    assert!(
        resumed.unread_results.is_empty(),
        "the resumed join read it"
    );
    assert!(
        resumed
            .agents
            .iter()
            .any(|a| a.agent_id == child && a.status == oath_protocol::dto::AgentState::Cancelled)
    );
    harness.stop().await;
}

// A child's inspection names what its delegation handed it, the skills by name,
// so its reach is visible to its person; the root's names none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inspected_child_shows_what_its_delegation_handed_it() {
    let dir = crate::common::tempdir().unwrap();
    let config = dir.path().join("config");
    let skill = config.join("skills/notes");
    std::fs::create_dir_all(&skill).unwrap();
    std::fs::write(
        skill.join("SKILL.md"),
        "---\nname: notes\ndescription: Notes.\n---\nWrite notes.\n",
    )
    .unwrap();
    let sessions = oath_runtime::mcp_sign_in::McpSessions::over_https(
        oath_execution::account::StateDirectory::at(dir.path().join("state/oath")),
        Arc::new(crate::mcp_sign_in_waits::MemoryKeyring::default()),
        Arc::new(SystemClock),
    )
    .unwrap();
    let harness = Harness::start_with_integrations_granting(
        &script(&[
            call(
                "agents.delegate",
                serde_json::json!({ "profile": "explorer", "objective": "find add",
                                    "budget": { "max_calls": 4 }, "skills": ["notes"] }),
            ),
            answer("I asked a child"),
            answer("the child could not finish"),
        ]),
        config,
        sessions,
        &["integration.skill.read"],
    )
    .await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    prompt(&client, session_id).await;
    let shown = until(&client, session_id, |s| s.current_turn_id.is_none()).await;
    let inspect = |agent_id| {
        let client = &client;
        async move {
            match client
                .call(Request::AgentInspect(AgentInspectParams {
                    session_id,
                    agent_id,
                }))
                .await
                .unwrap()
            {
                Response::AgentInspect(result) => result,
                other => panic!("{other:?}"),
            }
        }
    };
    let child = inspect(child_of(&shown)).await;
    assert_eq!(child.skills_handed, ["notes"]);
    assert!(child.tools_handed.is_empty());
    let root = inspect(root_of(&shown)).await;
    assert!(root.skills_handed.is_empty() && root.tools_handed.is_empty());
    harness.stop().await;
}
