//! A person's acts about authority, over the real socket.
//!
//! The acceptance criterion: an approval answered over the protocol records
//! who answered it, taken from the socket and never from the client. Around
//! it, the other four methods, the refusals that keep a person to what is
//! theirs, and a connection with no peer identity acting on nothing.

mod common;

use std::sync::Arc;

use common::Harness;
use oath_core::capability::{ApprovalRisk, ApprovalStatus, GrantStatus, ResourceScope};
use oath_core::ids::{PrincipalId, SessionId};
use oath_core::principal::{LOCAL_USER, Principal, PrincipalKind, PrincipalStatus};
use oath_core::time::{Clock, SystemClock};
use oath_execution::ApprovalDesk;
use oath_execution::CapabilityRequest;
use oath_protocol::client::{Client, ClientError};
use oath_protocol::command::{
    ApprovalResolveParams, GrantRevokeParams, PolicyExplainParams, Request, Response,
    SessionCreateParams, WorkspaceTrustParams,
};
use oath_protocol::dto::{ApprovalAnswer, PolicyVerdictSummary, RuleStanding};
use oath_protocol::error::ProtocolErrorCode;
use oath_store::repository::{approval, grant, session, trust};
use oath_store::{Database, DatabaseConfig, EventWriter, StateMutation, paths};

/// A second handle on the daemon's store, as another process on the host
/// would have: for setting up what no client method creates yet.
struct Store {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<dyn Clock>,
}

impl Store {
    fn open(harness: &Harness) -> Self {
        let db = Arc::new(
            Database::open(DatabaseConfig::new(paths::database_path(
                &harness.data_dir(),
            )))
            .expect("open the daemon's store"),
        );
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), Arc::clone(&clock), 16));
        Self { db, writer, clock }
    }

    /// Raise an approval for `session`'s root agent, asked of `principal`.
    fn raise(
        &self,
        session_id: SessionId,
        principal: PrincipalId,
    ) -> oath_core::ids::ApprovalRequestId {
        let reader = self.db.reader().unwrap();
        let session = session::get(&reader, session_id).unwrap().unwrap();
        let request = CapabilityRequest {
            principal_id: principal,
            agent_id: session.root_agent_id.unwrap(),
            task_id: session.current_task_id.unwrap(),
            session_id: Some(session_id),
            workspace_id: None,
            capability: "network.connect".parse().unwrap(),
            resource_scope: ResourceScope::Nothing,
            operation: None,
        };
        ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.clock),
        )
        .raise(
            &request,
            None,
            "cargo fetch wants crates.io",
            ApprovalRisk::Medium,
        )
        .expect("raise")
        .id
    }

    fn other_principal(&self) -> PrincipalId {
        let principal = Principal {
            id: self.writer.ids().next(),
            kind: PrincipalKind::User,
            display_name: Some("someone else".into()),
            tenant_scope: None,
            status: PrincipalStatus::Active,
            created_at: self.clock.now(),
        };
        self.writer
            .commit(
                oath_core::event::NewEvent::builder(
                    oath_core::event::StreamRef::system(),
                    self.clock.now(),
                    oath_core::event::DomainEvent::PolicyRuleRevoked(
                        oath_core::event::PolicyRuleRevoked {
                            rule_id: self.writer.ids().next(),
                            reason: "a carrier event for the principal row; never read".into(),
                        },
                    ),
                )
                .build(),
                vec![StateMutation::InsertPrincipal(Box::new(principal.clone()))],
            )
            .expect("insert a principal");
        principal.id
    }
}

async fn session(client: &Client) -> SessionId {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "authority".into(),
        }))
        .await
        .expect("create")
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    }
}

fn code(error: ClientError) -> ProtocolErrorCode {
    match error {
        ClientError::Server(error) => error.code,
        other => panic!("not a protocol error: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_answered_over_the_socket_records_who_answered() {
    // Roadmap: "an approval answered over the protocol records who answered
    // it". The answerer is the principal the socket identified, and the request
    // carries no field that could say otherwise.
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    let store = Store::open(&harness);
    let approval_id = store.raise(session_id, LOCAL_USER);

    let answered = client
        .call(Request::ApprovalResolve(ApprovalResolveParams {
            approval_id,
            answer: ApprovalAnswer::AllowedOnce,
        }))
        .await
        .expect("answer");
    let Response::ApprovalResolve(result) = answered else {
        panic!("{answered:?}");
    };
    assert!(result.grant_id.is_some(), "allow once mints a grant");
    let request = approval::get(&store.db.reader().unwrap(), approval_id)
        .unwrap()
        .unwrap();
    assert_eq!(request.status, ApprovalStatus::Resolved);
    assert_eq!(request.resolved_by, Some(LOCAL_USER));

    // Once answered, it stays answered.
    let again = client
        .call(Request::ApprovalResolve(ApprovalResolveParams {
            approval_id,
            answer: ApprovalAnswer::Denied,
        }))
        .await
        .unwrap_err();
    assert_eq!(code(again), ProtocolErrorCode::Conflict);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_raised_for_someone_else_is_not_yours_to_answer() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    let store = Store::open(&harness);
    let someone = store.other_principal();
    let approval_id = store.raise(session_id, someone);
    let refused = client
        .call(Request::ApprovalResolve(ApprovalResolveParams {
            approval_id,
            answer: ApprovalAnswer::AllowedSession,
        }))
        .await
        .unwrap_err();
    assert_eq!(code(refused), ProtocolErrorCode::Conflict);
    let request = approval::get(&store.db.reader().unwrap(), approval_id)
        .unwrap()
        .unwrap();
    assert_eq!(request.status, ApprovalStatus::Pending, "still unanswered");
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_workspace_is_trusted_and_untrusted_by_its_path() {
    // Trust names the canonical directory, a withdrawal keeps the record, and
    // the path must be one the host can read the same way the client meant it.
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let path = harness.workspace().to_str().unwrap().to_owned();
    let call = |method: fn(WorkspaceTrustParams) -> Request, path: String| {
        let client = &client;
        async move { client.call(method(WorkspaceTrustParams { path })).await }
    };

    let Response::WorkspaceTrust(trusted) =
        call(Request::WorkspaceTrust, path.clone()).await.unwrap()
    else {
        panic!()
    };
    let Response::WorkspaceTrust(again) =
        call(Request::WorkspaceTrust, path.clone()).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(
        again.trust_id, trusted.trust_id,
        "trusting twice is one record"
    );
    let store = Store::open(&harness);
    let record = trust::get(&store.db.reader().unwrap(), trusted.trust_id)
        .unwrap()
        .unwrap();
    assert_eq!(record.granted_by, LOCAL_USER);

    let Response::WorkspaceUntrust(withdrawn) =
        call(Request::WorkspaceUntrust, path.clone()).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(withdrawn.withdrawn, Some(trusted.trust_id));
    let kept = trust::get(&store.db.reader().unwrap(), trusted.trust_id)
        .unwrap()
        .unwrap();
    assert!(
        kept.revoked_at.is_some(),
        "kept, with its withdrawal stamped"
    );
    let Response::WorkspaceUntrust(nothing) = call(Request::WorkspaceUntrust, path).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(nothing.withdrawn, None);

    let relative = call(Request::WorkspaceTrust, "workspace".into())
        .await
        .unwrap_err();
    assert_eq!(code(relative), ProtocolErrorCode::InvalidRequest);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_explain_says_which_rule_decided() {
    // Which rule matched, and what became of it.
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    let store = Store::open(&harness);
    let rule = oath_core::capability::PolicyRule {
        id: store.writer.ids().next(),
        scope: oath_core::capability::PolicyScope::Global,
        effect: oath_core::capability::PolicyEffect::Deny,
        matcher: oath_core::capability::PolicyMatcher::Capability {
            capability: "network.connect".parse().unwrap(),
            resource: oath_core::capability::ResourceMatch::Any,
        },
        constraints: oath_core::capability::GrantConstraints::default(),
        source: oath_core::capability::PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: Some("/home/user/.config/oath/policies/net.toml".into()),
        created_at: store.clock.now(),
        revoked_at: None,
    };
    store
        .writer
        .commit(
            oath_core::event::NewEvent::builder(
                oath_core::event::StreamRef::system(),
                store.clock.now(),
                oath_core::event::DomainEvent::PolicyRuleCreated(
                    oath_core::event::PolicyRuleCreated::from(&rule),
                ),
            )
            .build(),
            vec![StateMutation::InsertPolicyRule(Box::new(rule.clone()))],
        )
        .unwrap();

    let Response::PolicyExplain(explained) = client
        .call(Request::PolicyExplain(PolicyExplainParams {
            session_id,
            capability: "network.connect".into(),
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(explained.verdict, PolicyVerdictSummary::Deny);
    assert_eq!(explained.decisive_rule_id, Some(rule.id));
    assert_eq!(explained.considered.len(), 1);
    assert_eq!(explained.considered[0].standing, RuleStanding::Decisive);
    assert_eq!(explained.considered[0].file, rule.provenance);

    let unknown = client
        .call(Request::PolicyExplain(PolicyExplainParams {
            session_id,
            capability: "nonsense.read".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(code(unknown), ProtocolErrorCode::InvalidRequest);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_is_revoked_once_and_only_by_whoever_holds_it() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    let store = Store::open(&harness);
    let approval_id = store.raise(session_id, LOCAL_USER);
    let Response::ApprovalResolve(result) = client
        .call(Request::ApprovalResolve(ApprovalResolveParams {
            approval_id,
            answer: ApprovalAnswer::AllowedSession,
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    let grant_id = result.grant_id.expect("a session grant");

    let revoke = |grant_id| {
        let client = &client;
        async move {
            client
                .call(Request::GrantRevoke(GrantRevokeParams {
                    grant_id,
                    reason: "no longer needed".into(),
                }))
                .await
        }
    };
    assert!(matches!(
        revoke(grant_id).await.unwrap(),
        Response::GrantRevoke
    ));
    let revoked = grant::get(&store.db.reader().unwrap(), grant_id)
        .unwrap()
        .unwrap();
    assert_eq!(revoked.status, GrantStatus::Revoked);
    assert_eq!(
        code(revoke(grant_id).await.unwrap_err()),
        ProtocolErrorCode::Conflict
    );
    assert_eq!(
        code(revoke(store.writer.ids().next()).await.unwrap_err()),
        ProtocolErrorCode::NotFound
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_with_no_peer_identity_acts_on_no_authority() {
    // A transport with no peer identity of its own identifies no principal.
    // Served over stdio's shape, an in-memory pipe, it may still ask questions
    // but may not answer, trust, untrust or revoke.
    use oath_protocol::transport::{FrameReader, FrameWriter, Listener};
    let harness = Harness::start().await;
    let (client_side, host_side) = tokio::io::duplex(64 * 1024);
    let (host_read, host_write) = tokio::io::split(host_side);
    let listener = Listener::Stdio(std::sync::Mutex::new(Some((
        FrameReader::new(Box::new(host_read) as Box<dyn tokio::io::AsyncRead + Send + Unpin>),
        FrameWriter::new(Box::new(host_write) as Box<dyn tokio::io::AsyncWrite + Send + Unpin>),
    ))));
    let daemon = Arc::clone(&harness.daemon);
    let stop = oath_daemon::Shutdown::new();
    let stopping = stop.clone();
    let served = tokio::spawn(async move { daemon.serve_on(listener, stopping).await });

    let (client_read, client_write) = tokio::io::split(client_side);
    let mut reader = FrameReader::new(client_read);
    let mut writer = FrameWriter::new(client_write);
    let ask = |id: &'static str, method: &'static str, params: serde_json::Value| {
        let frame = serde_json::json!({
            "protocol": oath_protocol::envelope::ProtocolVersion::CURRENT.major,
            "id": id, "method": method, "params": params,
        });
        (id, frame)
    };
    let (hello_id, hello) = ask(
        "hello",
        "connection.hello",
        serde_json::json!({
            "protocol": oath_protocol::envelope::ProtocolVersion::CURRENT,
            "client_name": "stdio", "capabilities": [],
        }),
    );
    writer.write(&hello).await.unwrap();
    // Negotiation first, answered before anything else is sent.
    loop {
        let value: serde_json::Value = reader.read().await.unwrap().unwrap();
        if value.get("id").and_then(|v| v.as_str()) == Some(hello_id) {
            break;
        }
    }
    let (trust_id, trust_frame) = ask(
        "trust",
        "workspace.trust",
        serde_json::json!({ "path": harness.workspace().to_str().unwrap() }),
    );
    writer.write(&trust_frame).await.unwrap();
    let mut answered = None;
    while answered.is_none() {
        let value: serde_json::Value = reader.read().await.unwrap().unwrap();
        if value.get("id").and_then(|v| v.as_str()) == Some(trust_id) {
            answered = Some(value);
        }
    }
    let response: oath_protocol::envelope::ResponseEnvelope =
        serde_json::from_value(answered.unwrap()).unwrap();
    assert_eq!(
        response.error.expect("refused").code,
        ProtocolErrorCode::UnauthorizedClient
    );
    let store = Store::open(&harness);
    let subject = oath_core::workspace::WorkspaceTrustSubject::repository_path(
        std::fs::canonicalize(harness.workspace())
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap();
    assert!(
        trust::find_in_force(&store.db.reader().unwrap(), &subject)
            .unwrap()
            .is_none()
    );

    stop.trigger();
    let _ = served.await;
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answered_approval_resumes_the_waiting_turn_on_its_own() {
    // The prompt's turn waits on a question; answering it over the socket is
    // all a client does, and the host resumes the same call without the model
    // asking again.
    let script = serde_json::json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
          "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                      "arguments": "{\"path\":\"notes.txt\"}" }] },
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "read it" }] }
    ]})
    .to_string();
    let harness = Harness::start_with(&script).await;
    std::fs::write(harness.workspace().join("notes.txt"), "hello\n").unwrap();
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    let store = Store::open(&harness);
    let rule = oath_core::capability::PolicyRule {
        id: store.writer.ids().next(),
        scope: oath_core::capability::PolicyScope::Global,
        effect: oath_core::capability::PolicyEffect::RequireApproval,
        matcher: oath_core::capability::PolicyMatcher::Capability {
            capability: "filesystem.read".parse().unwrap(),
            resource: oath_core::capability::ResourceMatch::Any,
        },
        constraints: oath_core::capability::GrantConstraints::default(),
        source: oath_core::capability::PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: None,
        created_at: store.clock.now(),
        revoked_at: None,
    };
    store
        .writer
        .commit(
            oath_core::event::NewEvent::builder(
                oath_core::event::StreamRef::system(),
                store.clock.now(),
                oath_core::event::DomainEvent::PolicyRuleCreated(
                    oath_core::event::PolicyRuleCreated::from(&rule),
                ),
            )
            .build(),
            vec![StateMutation::InsertPolicyRule(Box::new(rule))],
        )
        .unwrap();

    client
        .call(Request::SessionPrompt(
            oath_protocol::command::SessionPromptParams {
                session_id,
                text: "read notes.txt".into(),
                attachments: Vec::new(),
            },
        ))
        .await
        .expect("the prompt is answered while its turn waits");
    let reader = store.db.reader().unwrap();
    let task_id = session::get(&reader, session_id)
        .unwrap()
        .unwrap()
        .current_task_id
        .unwrap();
    let waiting = approval::list_for_task(&reader, task_id).unwrap();
    drop(reader);
    assert_eq!(waiting.len(), 1);

    client
        .call(Request::ApprovalResolve(ApprovalResolveParams {
            approval_id: waiting[0].id,
            answer: ApprovalAnswer::AllowedOnce,
        }))
        .await
        .unwrap();

    // The host resumes in the background; give it a bounded while.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let turns = session::list_turns(&store.db.reader().unwrap(), session_id).unwrap();
        if turns.last().map(|t| t.status) == Some(oath_core::session::TurnStatus::Completed) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the turn never resumed: {turns:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let events = oath_store::SqliteEventStore::from_writer(&store.writer);
    let types: Vec<String> =
        oath_store::EventStore::read(&events, &oath_store::EventQuery::for_session(session_id))
            .unwrap()
            .iter()
            .map(|e| e.event_type.as_str().to_owned())
            .collect();
    assert_eq!(
        types.iter().filter(|t| *t == "tool.call.requested").count(),
        1
    );
    assert_eq!(types.iter().filter(|t| *t == "turn.resumed").count(), 1);
    assert!(types.contains(&"operation.completed".to_owned()));
    harness.stop().await;
}
