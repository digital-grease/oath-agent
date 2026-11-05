//! The extensions and MCP acceptance over the real socket, for the criteria a
//! client and a host's restart decide (2.4 C, 2.5 B).
//!
//! - A call to a server that asks for a sign-in, its person having revoked the
//!   host's access at the server, and then one that asks for more consent, each
//!   held unsent and shown in the snapshot; a client starts each sign-in
//!   through the daemon, and each call is sent once after it and never again
//!   blindly.
//! - A private read's taint, committed with the read, passed to a child at its
//!   admission, standing across the daemon's restart where it asks for the next
//!   write, copied to a fork and removed with the fork when the fork is
//!   deleted.
//!
//! The runtime's acceptance (`crates/runtime/tests/extensions_acceptance.rs`)
//! holds the map from every criterion to the tests that hold it. The
//! servers and their authorization servers are the fake the runtime's
//! tests use; the sessions are kept in a temporary state directory and a
//! keyring held in memory, never the person's.

use std::io::{Read as _, Write as _};
use std::sync::Arc;

use crate::common::{self, Harness};
use crate::mcp_sign_in_waits::{
    Lab, MemoryKeyring, TOOL, allow, browse, call, ended, prompt, session, snapshot, text,
};
use oath_core::event::DomainEvent;
use oath_core::ids::SessionId;
use oath_core::principal::LOCAL_USER;
use oath_core::secret::Secret;
use oath_execution::account::{StateDirectory, TokenPlace};
use oath_protocol::client::Client;
use oath_protocol::command::{
    AgentInspectParams, ApprovalResolveParams, IntegrationSignInParams, Request, Response,
    SessionAttachParams, SessionDeleteParams, SessionForkParams,
};
use oath_protocol::dto::ApprovalAnswer;
use oath_runtime::mcp_sign_in::testing::FakeMcpAuth;
use oath_runtime::mcp_sign_in::{McpSessions, SignInRequest};
use oath_store::{EventQuery, EventStore as _};

/// The person revokes the host's access at the authorization server, as
/// its own settings page would: every access token and `refresh` with it.
fn revoked_at_the_server(fake: &FakeMcpAuth, refresh: &str) {
    let issuer = fake.issuer();
    let address = issuer.strip_prefix("http://").unwrap();
    let body = format!("token={refresh}");
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    write!(
        stream,
        "POST /revoke HTTP/1.1\r\nHost: {address}\r\ncontent-type: \
         application/x-www-form-urlencoded\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}

/// The bearer tokens the server's MCP endpoint was sent `tools/call` with,
/// from the `from`th request on.
fn calls_since(fake: &FakeMcpAuth, from: usize) -> Vec<String> {
    fake.seen()[from..]
        .iter()
        .filter(|s| s.target == "/mcp" && s.body.contains("\"tools/call\""))
        .map(|s| {
            s.header("authorization")
                .unwrap_or_default()
                .trim_start_matches("Bearer ")
                .to_owned()
        })
        .collect()
}

/// A client's sign-in through the daemon, the test playing the browser
/// once `before` has run; the address it was given.
async fn signed_in_by_a_client(lab: &Lab, client: &Client, before: impl FnOnce()) -> String {
    let Response::IntegrationSignIn(started) = client
        .call(Request::IntegrationSignIn(IntegrationSignInParams {
            integration_id: lab.integration_id(),
        }))
        .await
        .expect("a sign-in starts")
    else {
        panic!("not a sign-in's result");
    };
    before();
    let fake = Arc::clone(&lab.fake);
    let address = started.address.clone();
    tokio::task::spawn_blocking(move || browse(&fake, &address))
        .await
        .unwrap();
    started.address
}

// A person's call reads an issue; then they revoke the host's access at the
// authorization server. The next call is refused by the server, the renewal
// refused too, and the call is held for a sign-in, unsent, its pending sign-in
// in the snapshot; a client's `integration.sign_in` is answered with the
// address, the daemon resumes the turn when the browser comes back, and the
// call is sent once, with the new session's token, the refused one never sent
// again. Then the server asks a call for a scope it was not granted: the call
// is held again, the pending sign-in asking for that scope; once the person
// consents through a client, it is sent once more, and only once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_needing_a_sign_in_or_more_consent_waits_and_a_clients_sign_in_sends_it_once()
 {
    let lab = Lab::new().await;
    lab.sign_in_at_the_terminal().await;
    let (client, mut events) = lab.harness.client().await;
    let (reader, _reader_events) = lab.harness.client().await;
    let session_id = session(&client).await;
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
    prompt(&client, session_id, "check issue 7").await;
    common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id) && frame.event.as_str() == "approval.requested"
    })
    .await;
    allow(&client, &reader, session_id).await;
    ended(&mut events, session_id, "TURN_COMPLETE").await;

    // Revoked at the server: the call asks for a sign-in.
    let refresh = lab
        .fake
        .issued()
        .into_iter()
        .rfind(|t| t.starts_with("refresh-"))
        .unwrap();
    revoked_at_the_server(&lab.fake, &refresh);
    let before_held = lab.fake.seen().len();
    let issued_before = lab.fake.issued();
    prompt(&client, session_id, "check it again").await;
    let waiting = common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id)
            && frame.event.as_str() == "turn.waiting"
            && !frame.data["integration_id"].is_null()
    })
    .await;
    assert_eq!(
        waiting.data["integration_id"],
        lab.integration_id().to_string()
    );
    let pending = snapshot(&reader, session_id).await.pending_sign_ins;
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert_eq!(pending[0].tool, TOOL);
    let refused = calls_since(&lab.fake, before_held);
    assert!(refused.len() <= 1, "at most the one refused: {refused:?}");
    assert_eq!(lab.fake.renewals(), 1, "renewed once, refused");

    signed_in_by_a_client(&lab, &client, || {}).await;
    ended(&mut events, session_id, "TURN_COMPLETE").await;
    let after = calls_since(&lab.fake, before_held);
    let fresh: Vec<_> = after
        .iter()
        .filter(|t| !issued_before.contains(t))
        .collect();
    assert_eq!(fresh.len(), 1, "sent once, with the new session: {after:?}");
    assert_eq!(
        after.len() - fresh.len(),
        refused.len(),
        "the refused token never sent again"
    );
    assert!(
        snapshot(&reader, session_id)
            .await
            .pending_sign_ins
            .is_empty()
    );

    // More consent: the server asks this call for a scope not granted.
    lab.fake
        .set(|k| k.call_insufficient_scope = Some("issues:write".into()));
    let before_consent = lab.fake.seen().len();
    prompt(&client, session_id, "and once more").await;
    common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id)
            && frame.event.as_str() == "turn.waiting"
            && !frame.data["integration_id"].is_null()
    })
    .await;
    let pending = snapshot(&reader, session_id).await.pending_sign_ins;
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert!(
        pending[0].scopes.iter().any(|s| s == "issues:write"),
        "{pending:?}"
    );
    assert_eq!(
        calls_since(&lab.fake, before_consent).len(),
        1,
        "refused before acting, and not sent again"
    );
    let fake = Arc::clone(&lab.fake);
    let address = signed_in_by_a_client(&lab, &client, move || {
        // The person consents to more; the server then takes the call.
        fake.set(|k| k.call_insufficient_scope = None);
    })
    .await;
    assert!(
        address.contains("issues%3Awrite"),
        "the sign-in asks for the scope the server asked: {address}"
    );
    ended(&mut events, session_id, "TURN_COMPLETE").await;
    assert_eq!(
        calls_since(&lab.fake, before_consent).len(),
        2,
        "sent once more after the consent, and only once"
    );
    let Lab { harness, .. } = lab;
    harness.stop().await;
}

/// The person's two integrations, each a fake of its own signed in by an
/// `OAUTH` binding: `vault`, marked private, whose tool reads, and
/// `tracker`, unmarked, whose tool writes.
struct Private {
    _dir: crate::common::Scratch,
    config: std::path::PathBuf,
    vault: Arc<FakeMcpAuth>,
    tracker: Arc<FakeMcpAuth>,
    sessions: McpSessions,
}

impl Private {
    async fn new() -> Self {
        let dir = crate::common::tempdir().unwrap();
        let config = dir.path().join("config");
        std::fs::create_dir_all(config.join("integrations")).unwrap();
        let vault = Arc::new(FakeMcpAuth::default());
        vault.set(|k| k.token_prefix = "vault-".into());
        vault.serve().await;
        let tracker = Arc::new(FakeMcpAuth::default());
        tracker.set(|k| k.token_prefix = "tracker-".into());
        tracker.serve().await;
        for (name, fake, lines) in [
            (
                "vault",
                &vault,
                "read = [\"get_issue\"]\ndata = \"private\"\n",
            ),
            ("tracker", &tracker, ""),
        ] {
            std::fs::write(
                config.join(format!("integrations/{name}.toml")),
                format!(
                    "schema_version = 1\ntransport = \"http\"\nurl = \"{}\"\n\
                     credential = \"{name}-oauth\"\n{lines}",
                    fake.resource()
                ),
            )
            .unwrap();
        }
        std::fs::write(
            config.join("credentials.toml"),
            "schema_version = 1\n[credentials.vault-oauth]\nintegration = \"vault\"\n\
             type = \"OAUTH\"\n[credentials.tracker-oauth]\nintegration = \"tracker\"\n\
             type = \"OAUTH\"\n",
        )
        .unwrap();
        let sessions = McpSessions::over_https(
            StateDirectory::at(dir.path().join("state/oath")),
            Arc::new(MemoryKeyring::default()),
            Arc::new(oath_core::time::SystemClock),
        )
        .unwrap();
        Self {
            _dir: dir,
            config,
            vault,
            tracker,
            sessions,
        }
    }

    async fn sign_in(&self, harness: &Harness, name: &str, fake: &Arc<FakeMcpAuth>) {
        let fake = Arc::clone(fake);
        let open = move |url: &Secret| {
            let url = url.expose_to_send().to_owned();
            let fake = Arc::clone(&fake);
            std::thread::spawn(move || browse(&fake, &url));
        };
        harness
            .daemon
            .runtime()
            .extensions()
            .expect("the daemon reads integrations")
            .sign_in_integration(
                name,
                LOCAL_USER,
                &SignInRequest::at(TokenPlace::File),
                &|_| {},
                &open,
            )
            .await
            .unwrap();
    }
}

fn delegate() -> serde_json::Value {
    call(
        "agents.delegate",
        serde_json::json!({ "profile": "explorer", "objective": "look around",
                            "success_criteria": ["something is named"],
                            "budget": { "max_calls": 4 } }),
    )
}

/// Answer every question `session_id` waits on as `answer` says.
async fn answer_all(
    client: &Client,
    reader: &Client,
    session_id: SessionId,
    answer: ApprovalAnswer,
) -> Vec<oath_protocol::dto::PendingApproval> {
    let pending = snapshot(reader, session_id).await.pending_approvals;
    for approval in &pending {
        client
            .call(Request::ApprovalResolve(ApprovalResolveParams {
                approval_id: approval.approval_id,
                answer,
            }))
            .await
            .expect("answered");
    }
    pending
}

/// The taints the store holds for `task`.
fn taints_of(harness: &Harness, task: oath_core::ids::TaskId) -> Vec<oath_core::task::TaskTaint> {
    let db = oath_store::Database::open(oath_store::DatabaseConfig::new(
        harness.data_dir().join("state.db"),
    ))
    .unwrap();
    oath_store::repository::taint::for_task(&db.reader().unwrap(), task).unwrap()
}

// A session reads the person's private vault: its task is tainted in the very
// commit that records the read, and the snapshot shows it naming the vault. The
// child it then delegates is tainted at its admission, which `agent.inspect`
// shows. The daemon restarts: the taint stands, and the task's next write to
// the unmarked tracker is the taint's question, which the daemon takes once. A
// fork of the session carries the taint at its cut on its own task; deleting
// the fork removes the fork's taint and leaves the original's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_taint_commits_with_its_read_survives_a_restart_passes_to_a_child_and_a_fork_and_goes_with_a_deletion()
 {
    let private = Private::new().await;
    let first = serde_json::json!({ "turns": [
        call("integrations.search_tools", serde_json::json!({"query": "issue"})),
        call("integrations.use", serde_json::json!({"tool": "mcp.vault.get_issue"})),
        call("mcp.vault.get_issue", serde_json::json!({"id": 1})),
        delegate(),
        call("agents.join", serde_json::json!({})),
        text("the child found nothing"),
        text("read and delegated"),
    ]})
    .to_string();
    let harness =
        Harness::start_with_integrations(&first, private.config.clone(), private.sessions.clone())
            .await;
    private.sign_in(&harness, "vault", &private.vault).await;
    private.sign_in(&harness, "tracker", &private.tracker).await;
    let (client, mut events) = harness.client().await;
    let (reader, _reader_events) = harness.client().await;
    let session_id = session(&client).await;
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
    prompt(&client, session_id, "read the vault and look around").await;
    common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id) && frame.event.as_str() == "approval.requested"
    })
    .await;
    answer_all(&client, &reader, session_id, ApprovalAnswer::AllowedOnce).await;
    ended(&mut events, session_id, "TURN_COMPLETE").await;

    // Committed with its read, and shown naming its source.
    let shown = snapshot(&reader, session_id).await;
    let root_task = shown.root_task.clone().expect("a root task");
    let [taint] = &root_task.taints[..] else {
        panic!("one taint: {:?}", root_task.taints);
    };
    assert_eq!(taint.integration.as_deref(), Some("vault"));
    let ledger = oath_store::SqliteEventStore::new(
        Arc::new(
            oath_store::Database::open(oath_store::DatabaseConfig::new(
                harness.data_dir().join("state.db"),
            ))
            .unwrap(),
        ),
        Arc::new(oath_core::event::UpcasterRegistry::builtin()),
    )
    .read(&EventQuery::for_session(session_id))
    .unwrap();
    let tainted = ledger
        .iter()
        .find(
            |e| matches!(&e.payload, DomainEvent::TaskTainted(t) if t.task_id == root_task.task_id),
        )
        .expect("task.tainted");
    let completed = ledger
        .iter()
        .find(|e| {
            matches!(&e.payload,
            DomainEvent::OperationCompleted(c) if Some(c.operation_id) == taint.operation_id)
        })
        .expect("the read completed");
    assert_eq!(
        tainted.global_seq.get(),
        completed.global_seq.get() + 1,
        "in the read's commit"
    );
    // Passed to the child at its admission.
    let child = shown
        .agents
        .iter()
        .find(|a| a.parent_agent_id.is_some())
        .expect("a child")
        .agent_id;
    let Response::AgentInspect(inspected) = client
        .call(Request::AgentInspect(AgentInspectParams {
            session_id,
            agent_id: child,
        }))
        .await
        .expect("inspected")
    else {
        panic!("not an inspection");
    };
    assert_eq!(
        inspected.task.taints.len(),
        1,
        "{:?}",
        inspected.task.taints
    );
    assert_eq!(
        inspected.task.taints[0].from_task_id,
        Some(root_task.task_id)
    );

    // The daemon restarts: the taint stands, and the next write asks.
    let second = serde_json::json!({ "turns": [
        call("integrations.search_tools", serde_json::json!({"query": "issue"})),
        call("integrations.use", serde_json::json!({"tool": "mcp.tracker.get_issue"})),
        call("mcp.tracker.get_issue", serde_json::json!({"id": 2})),
        text("written"),
    ]})
    .to_string();
    drop((client, reader));
    let harness = harness
        .restart_with_integrations(
            &second,
            private.config.clone(),
            private.sessions.clone(),
            &[],
        )
        .await;
    let (client, mut events) = harness.client().await;
    let (reader, _reader_events) = harness.client().await;
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
    let kept = snapshot(&reader, session_id).await.root_task.unwrap();
    assert_eq!(kept.taints.len(), 1, "the taint survived the restart");
    let writes_before = private
        .tracker
        .seen()
        .iter()
        .filter(|s| s.body.contains("\"tools/call\""))
        .count();
    prompt(&client, session_id, "write it down").await;
    common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id) && frame.event.as_str() == "approval.requested"
    })
    .await;
    let asked = answer_all(&client, &reader, session_id, ApprovalAnswer::AllowedOnce).await;
    assert!(
        asked.iter().any(|a| a
            .taint
            .as_ref()
            .is_some_and(|t| t.kind == oath_protocol::dto::TaintKind::PrivateData)),
        "the write is the taint's question: {asked:?}"
    );
    ended(&mut events, session_id, "TURN_COMPLETE").await;
    assert_eq!(
        private
            .tracker
            .seen()
            .iter()
            .filter(|s| s.body.contains("\"tools/call\""))
            .count(),
        writes_before + 1,
        "sent once, answered"
    );

    // A fork carries it; deleting the fork removes the fork's alone.
    // The work after its turn may hold the session a moment past the frame
    // that ends it: asked again until idle, as a person would.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let forked = loop {
        match client
            .call(Request::SessionFork(SessionForkParams { session_id }))
            .await
        {
            Ok(Response::SessionFork(forked)) => break forked,
            Err(oath_protocol::client::ClientError::Server(error))
                if error.code == oath_protocol::error::ProtocolErrorCode::Conflict
                    && std::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            other => panic!("not a fork: {other:?}"),
        }
    };
    let fork = forked.session.session_id;
    assert_eq!(forked.root_task.taints.len(), 1, "{:?}", forked.root_task);
    assert_eq!(forked.root_task.taints[0].from_task_id, Some(kept.task_id));
    assert_eq!(taints_of(&harness, forked.root_task.task_id).len(), 1);
    let Response::SessionDelete(deleted) = client
        .call(Request::SessionDelete(SessionDeleteParams {
            session_id: fork,
            confirm: true,
        }))
        .await
        .expect("deleted")
    else {
        panic!("not a deletion");
    };
    assert!(deleted.deleted, "{deleted:?}");
    assert!(
        taints_of(&harness, forked.root_task.task_id).is_empty(),
        "gone with the fork"
    );
    assert_eq!(
        taints_of(&harness, kept.task_id).len(),
        1,
        "the original's stands"
    );
    harness.stop().await;
}
