//! A person's acts about authority, over the real socket.
//!
//! The acceptance criterion: an approval answered over the protocol records
//! who answered it, taken from the socket and never from the client. Around
//! it, the other four methods, the refusals that keep a person to what is
//! theirs, and a connection with no peer identity acting on nothing.

use crate::common;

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
            process: None,
            launching: None,
            publishing: None,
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
            workspace: None,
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
    // An approval answered over the protocol records who answered it. The
    // answerer is the principal the socket identified, and the request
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
    // Beside it, the host's built-in rule that asks about a process's
    // network, weaker and overridden.
    assert_eq!(explained.considered.len(), 2);
    assert_eq!(explained.considered[0].standing, RuleStanding::Decisive);
    assert_eq!(explained.considered[0].file, rule.provenance);
    assert_eq!(
        explained.considered[1].rule_id,
        oath_core::capability::BUILT_IN_PROCESS_ELEVATION_RULE
    );
    assert_eq!(explained.considered[1].standing, RuleStanding::Overridden);
    assert_eq!(explained.considered[1].by_rule_id, Some(rule.id));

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

// Over the socket, a `policy` answer's rule is listed with the approval it
// answered and its session, the session's grants with the default set as their
// origin; withdrawn by its person, it leaves the listing, is shown withdrawn
// when every rule is asked for, and a second withdrawal and an unknown rule are
// refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standing_answer_is_listed_and_withdrawn_over_the_socket() {
    use oath_protocol::command::{GrantListParams, PolicyRuleRevokeParams, PolicyRulesParams};
    use oath_protocol::dto::AuthorityOrigin;
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    let store = Store::open(&harness);
    let approval_id = store.raise(session_id, LOCAL_USER);
    let Response::ApprovalResolve(result) = client
        .call(Request::ApprovalResolve(ApprovalResolveParams {
            approval_id,
            answer: ApprovalAnswer::AllowedPolicy,
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    let rule_id = result.policy_rule_id.expect("a standing rule");
    let rules = |all| {
        let client = &client;
        async move {
            match client
                .call(Request::PolicyRules(PolicyRulesParams { all }))
                .await
                .unwrap()
            {
                Response::PolicyRules(listed) => listed.rules,
                other => panic!("{other:?}"),
            }
        }
    };
    let listed = rules(false).await;
    let rule = listed
        .iter()
        .find(|r| r.rule_id == rule_id)
        .expect("the answer's rule is listed");
    assert_eq!(rule.subject, "network.connect");
    assert_eq!(
        rule.origin,
        AuthorityOrigin::Answer {
            approval_id,
            answer: Some(ApprovalAnswer::AllowedPolicy),
            session_id: Some(session_id),
            answered_at: approval::get(&store.db.reader().unwrap(), approval_id)
                .unwrap()
                .unwrap()
                .resolved_at,
        }
    );
    assert!(rule.withdrawn_at.is_none());

    let Response::GrantList(grants) = client
        .call(Request::GrantList(GrantListParams {
            session_id: Some(session_id),
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(
        !grants.grants.is_empty()
            && grants
                .grants
                .iter()
                .all(|g| g.session_id == Some(session_id)),
        "{grants:?}"
    );
    assert!(
        grants
            .grants
            .iter()
            .any(|g| g.origin == AuthorityOrigin::DefaultSet && g.resource.starts_with("folder ")),
        "the default set's grants, each over the session's folder: {grants:?}"
    );

    let withdraw = |rule_id| {
        let client = &client;
        async move {
            client
                .call(Request::PolicyRuleRevoke(PolicyRuleRevokeParams {
                    rule_id,
                    reason: None,
                }))
                .await
        }
    };
    let Response::PolicyRuleRevoke(withdrawn) = withdraw(rule_id).await.unwrap() else {
        panic!()
    };
    assert_eq!(withdrawn.rule_id, rule_id);
    assert!(!rules(false).await.iter().any(|r| r.rule_id == rule_id));
    assert!(
        rules(true)
            .await
            .iter()
            .any(|r| r.rule_id == rule_id && r.withdrawn_at == Some(withdrawn.withdrawn_at))
    );
    assert_eq!(
        code(withdraw(rule_id).await.unwrap_err()),
        ProtocolErrorCode::Conflict
    );
    assert_eq!(
        code(withdraw(store.writer.ids().next()).await.unwrap_err()),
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
    // Every act on authority, not only one: each is refused before anything it
    // names is looked at.
    let path = harness.workspace().to_str().unwrap().to_owned();
    for (id, method, params) in [
        (
            "answer",
            "approval.resolve",
            serde_json::json!({
                "approval_id": oath_core::ids::ApprovalRequestId::generate(),
                "answer": "ALLOWED_ONCE",
            }),
        ),
        (
            "trust",
            "workspace.trust",
            serde_json::json!({ "path": path }),
        ),
        (
            "untrust",
            "workspace.untrust",
            serde_json::json!({ "path": path }),
        ),
        (
            "revoke",
            "grant.revoke",
            serde_json::json!({
                "grant_id": oath_core::ids::GrantId::generate(),
                "reason": "test",
            }),
        ),
        // Closing a session and every act on memory are the person's own, and
        // need a person.
        (
            "close",
            "session.close",
            serde_json::json!({ "session_id": SessionId::generate() }),
        ),
        (
            "remember",
            "memory.remember",
            serde_json::json!({
                "content": "x", "kind": "FACT", "scope": "EVERYWHERE",
                "session_id": null, "path": null,
            }),
        ),
        (
            "forget",
            "memory.forget",
            serde_json::json!({
                "memory_id": oath_core::ids::MemoryId::generate(),
                "proposal_id": null,
            }),
        ),
        (
            "pin",
            "memory.pin",
            serde_json::json!({ "memory_id": oath_core::ids::MemoryId::generate() }),
        ),
        (
            "correct",
            "memory.correct",
            serde_json::json!({
                "memory_id": oath_core::ids::MemoryId::generate(), "content": "y",
            }),
        ),
        (
            "scope",
            "memory.answer_scope",
            serde_json::json!({
                "question_id": oath_core::ids::MemoryScopeQuestionId::generate(),
                "answer": "PROJECT",
            }),
        ),
        (
            "consolidate",
            "memory.consolidate",
            serde_json::json!({ "session_id": SessionId::generate() }),
        ),
        // A pin is the person's act on their session.
        (
            "pin_route",
            "session.pin_route",
            serde_json::json!({
                "session_id": SessionId::generate(),
                "target": { "kind": "PROVIDER", "provider": "OPENAI" },
            }),
        ),
        (
            "unpin_route",
            "session.unpin_route",
            serde_json::json!({ "session_id": SessionId::generate() }),
        ),
        // A person's standing answers and live grants are theirs to see, and a
        // withdrawal is their act.
        ("rules", "policy.rules", serde_json::json!({})),
        ("grants", "grant.list", serde_json::json!({})),
        (
            "withdraw",
            "policy.rule.revoke",
            serde_json::json!({ "rule_id": oath_core::ids::PolicyRuleId::generate() }),
        ),
        // Restarting a session's kernel is its person's act, recorded with who
        // asked.
        (
            "restart",
            "kernel.restart",
            serde_json::json!({ "session_id": SessionId::generate(), "clean": true }),
        ),
        // Both inspections disclose a person's memory, and need a person too.
        (
            "context",
            "context.inspect",
            serde_json::json!({
                "session_id": SessionId::generate(), "turn_id": null, "manifest_id": null,
            }),
        ),
        (
            "inspect",
            "memory.inspect",
            serde_json::json!({
                "memory_id": null, "scope": null, "kind": null, "veracity": null,
                "currency": null, "pinned": null, "limit": null, "after": null,
            }),
        ),
    ] {
        let (id, frame) = ask(id, method, params);
        writer.write(&frame).await.unwrap();
        let mut answered = None;
        while answered.is_none() {
            let value: serde_json::Value = reader.read().await.unwrap().unwrap();
            if value.get("id").and_then(|v| v.as_str()) == Some(id) {
                answered = Some(value);
            }
        }
        let response: oath_protocol::envelope::ResponseEnvelope =
            serde_json::from_value(answered.unwrap()).unwrap();
        assert_eq!(
            response.error.expect("refused").code,
            ProtocolErrorCode::UnauthorizedClient,
            "{method} acted with no identified principal"
        );
    }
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
                integration_prompt: None,
                intent: None,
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

/// A script whose first response reads a file, then answers.
fn read_then_answer() -> String {
    serde_json::json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
          "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                      "arguments": "{\"path\":\"notes.txt\"}" }] },
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "read it" }] }
    ]})
    .to_string()
}

impl Store {
    /// A user rule that makes every read ask first.
    fn require_approval_to_read(&self) {
        let rule = oath_core::capability::PolicyRule {
            id: self.writer.ids().next(),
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
            created_at: self.clock.now(),
            revoked_at: None,
        };
        self.writer
            .commit(
                oath_core::event::NewEvent::builder(
                    oath_core::event::StreamRef::system(),
                    self.clock.now(),
                    oath_core::event::DomainEvent::PolicyRuleCreated(
                        oath_core::event::PolicyRuleCreated::from(&rule),
                    ),
                )
                .build(),
                vec![StateMutation::InsertPolicyRule(Box::new(rule))],
            )
            .unwrap();
    }

    fn questions(&self, session_id: SessionId) -> Vec<oath_core::capability::ApprovalRequest> {
        let reader = self.db.reader().unwrap();
        let task_id = session::get(&reader, session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap();
        approval::list_for_task(&reader, task_id).unwrap()
    }

    fn last_turn(&self, session_id: SessionId) -> Option<oath_core::session::TurnStatus> {
        session::list_turns(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .last()
            .map(|t| t.status)
    }
}

/// Prompt `session_id` to read, which waits on a question.
async fn prompt_to_read(client: &Client, session_id: SessionId) {
    client
        .call(Request::SessionPrompt(
            oath_protocol::command::SessionPromptParams {
                session_id,
                text: "read notes.txt".into(),
                attachments: Vec::new(),
                integration_prompt: None,
                intent: None,
            },
        ))
        .await
        .expect("the prompt is answered while its turn waits");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_turn_answered_while_no_daemon_ran_is_resumed_when_one_starts() {
    // Before this was fixed, an answer given while the daemon was down
    // stranded the turn, because the daemon resumed only straight after an
    // answer it received.
    let harness = Harness::start_with(&read_then_answer()).await;
    std::fs::write(harness.workspace().join("notes.txt"), "hello\n").unwrap();
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    let store = Store::open(&harness);
    store.require_approval_to_read();
    prompt_to_read(&client, session_id).await;
    let held = store.questions(session_id);
    assert_eq!(held.len(), 1);
    drop(client);

    // Answered by another process while no daemon serves: the daemon is
    // stopped before the answer and the next starts after it. (Answering
    // while a daemon served let that daemon resume the turn itself, on a
    // script with nothing left in it, which is what made this test flaky.)
    let resolve = || {
        ApprovalDesk::new(
            Arc::clone(&store.db),
            Arc::clone(&store.writer),
            Arc::clone(&store.clock),
        )
        .resolve(
            held[0].id,
            oath_core::capability::ApprovalResolution::Denied,
            LOCAL_USER,
        )
        .unwrap();
    };
    let harness = harness
        .restart_after(
            &serde_json::json!({ "turns": [
                { "kind": "RESPOND", "finish_reason": "STOP",
                  "items": [{ "kind": "ASSISTANT_TEXT", "text": "I was not allowed" }] }
            ]})
            .to_string(),
            resolve,
        )
        .await;

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while store.last_turn(session_id) != Some(oath_core::session::TurnStatus::Completed) {
        assert!(
            std::time::Instant::now() < deadline,
            "the turn was never resumed: {:?}",
            store.last_turn(session_id)
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_resume_is_served_and_refused_while_a_question_is_pending() {
    // `session.resume` resumes a waiting turn, and is refused, naming the
    // approval, while any of its questions is still pending.
    let harness = Harness::start_with(&read_then_answer()).await;
    std::fs::write(harness.workspace().join("notes.txt"), "hello\n").unwrap();
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    let store = Store::open(&harness);
    store.require_approval_to_read();
    prompt_to_read(&client, session_id).await;
    let held = store.questions(session_id);

    let refused = client
        .call(Request::SessionResume(
            oath_protocol::command::SessionResumeParams {
                session_id,
                intent: None,
            },
        ))
        .await
        .unwrap_err();
    match refused {
        ClientError::Server(error) => {
            assert_eq!(error.code, ProtocolErrorCode::Conflict);
            assert!(
                error.message.contains(&held[0].id.to_string()),
                "{}",
                error.message
            );
        }
        other => panic!("{other:?}"),
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_a_waiting_session_over_the_socket_withdraws_its_question() {
    // Before this was fixed, a cancel reached nothing, and a later answer
    // resumed the cancelled work.
    let harness = Harness::start_with(&read_then_answer()).await;
    std::fs::write(harness.workspace().join("notes.txt"), "hello\n").unwrap();
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    let store = Store::open(&harness);
    store.require_approval_to_read();
    prompt_to_read(&client, session_id).await;
    let held = store.questions(session_id);
    assert_eq!(
        store.last_turn(session_id),
        Some(oath_core::session::TurnStatus::Waiting)
    );

    client
        .call(Request::SessionCancel(
            oath_protocol::command::SessionCancelParams {
                session_id,
                reason: None,
                turn_id: None,
                message: None,
            },
        ))
        .await
        .unwrap();
    assert_eq!(
        store.last_turn(session_id),
        Some(oath_core::session::TurnStatus::Cancelled)
    );
    assert_eq!(
        store.questions(session_id)[0].status,
        ApprovalStatus::Cancelled
    );
    let answered = client
        .call(Request::ApprovalResolve(ApprovalResolveParams {
            approval_id: held[0].id,
            answer: ApprovalAnswer::AllowedOnce,
        }))
        .await
        .unwrap_err();
    assert_eq!(code(answered), ProtocolErrorCode::Conflict);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_learns_what_a_turn_waits_for_from_the_socket_alone() {
    // No client could learn the approval id without reading the host's
    // database. The waiting turn says which questions, and the snapshot says
    // what each asks.
    let harness = Harness::start_with(&read_then_answer()).await;
    std::fs::write(harness.workspace().join("notes.txt"), "hello\n").unwrap();
    let (client, mut events) = harness.client().await;
    let session_id = session(&client).await;
    let store = Store::open(&harness);
    store.require_approval_to_read();
    client
        .call(Request::SessionAttach(
            oath_protocol::command::SessionAttachParams {
                session_id,
                cursor: None,
            },
        ))
        .await
        .unwrap();
    prompt_to_read(&client, session_id).await;

    let requested = common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id) && frame.event.as_str() == "approval.requested"
    })
    .await;
    let waiting = common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id) && frame.event.as_str() == "turn.waiting"
    })
    .await;
    let named: Vec<String> = waiting.data["approval_ids"]
        .as_array()
        .expect("the frame names the approvals")
        .iter()
        .map(|id| id.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(named.len(), 1);

    let attached = client
        .call(Request::SessionAttach(
            oath_protocol::command::SessionAttachParams {
                session_id,
                cursor: None,
            },
        ))
        .await
        .unwrap();
    let Response::SessionAttach(attached) = attached else {
        panic!("{attached:?}");
    };
    let pending = &attached.snapshot.pending_approvals;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].approval_id.to_string(), named[0]);
    assert_eq!(pending[0].capability, "filesystem.read");
    assert!(pending[0].expires_at.is_some());
    // The question says what each answer reaches before one is chosen, the
    // frame and the snapshot alike: every answer, the three grants over the
    // resource asked about and the standing rule over the root it would be made
    // for, here the same workspace.
    let reach = &pending[0].reach;
    assert_eq!(
        reach.iter().map(|r| r.answer).collect::<Vec<_>>(),
        [
            ApprovalAnswer::Denied,
            ApprovalAnswer::AllowedOnce,
            ApprovalAnswer::AllowedTask,
            ApprovalAnswer::AllowedSession,
            ApprovalAnswer::AllowedPolicy
        ]
    );
    assert!(
        reach[1..]
            .iter()
            .all(|r| r.resource.as_deref() == Some(pending[0].resource.as_str())),
        "{reach:?}"
    );
    assert_eq!(
        serde_json::from_value::<Vec<oath_protocol::dto::ApprovalReach>>(
            requested.data["reach"].clone()
        )
        .unwrap(),
        *reach
    );

    // And it can answer with nothing else.
    client
        .call(Request::ApprovalResolve(ApprovalResolveParams {
            approval_id: pending[0].approval_id,
            answer: ApprovalAnswer::AllowedOnce,
        }))
        .await
        .unwrap();
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_recovers_workspaces_before_it_serves() {
    // Recovery at host start was tested only by calling it directly. A view
    // directory nothing records, and a staging directory a crash left, are gone
    // by the time a restarted daemon answers.
    let harness = Harness::start().await;
    let views = harness.data_dir().join("workspaces");
    let harness = harness.restart_with("{\"turns\":[]}").await;
    std::fs::create_dir_all(views.join(".staging").join("half-made")).unwrap();
    std::fs::create_dir_all(views.join("stray-view").join("src")).unwrap();
    std::fs::write(views.join("stray-view").join("src").join("lib.rs"), "x").unwrap();

    let harness = harness.restart_with("{\"turns\":[]}").await;
    let (client, _events) = harness.client().await;
    session(&client).await;
    assert!(
        !views.join("stray-view").exists(),
        "an unrecorded view was left"
    );
    assert!(
        !views.join(".staging").join("half-made").exists(),
        "a staging directory was left"
    );
    harness.stop().await;
}
