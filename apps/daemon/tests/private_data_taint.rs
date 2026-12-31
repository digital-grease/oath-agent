//! A task's taint over the socket: shown in the snapshot on its task, on
//! `agent.inspect`'s task and on the question it causes, which names it and its
//! source and is answered once, for the task, or no.

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use common::Harness;
use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::capability::{ApprovalRisk, IntegrationItem, ResourceScope};
use oath_core::event::{
    DomainEvent, ExtensionInstalled, InstallCause, NewEvent, StreamRef, TaskTainted,
};
use oath_core::extension::{
    DataClass, Extension, ExtensionClass, ExtensionIdentity, ExtensionSource, ExtensionStatus,
    Integration, IntegrationConfig, IntegrationTransport, WorkspaceRequest,
};
use oath_core::ids::{ExtensionId, SessionId};
use oath_core::principal::LOCAL_USER;
use oath_core::task::{TaintKind, TaskTaint};
use oath_core::time::{Clock as _, SystemClock};
use oath_protocol::client::Client;
use oath_protocol::command::{
    AgentInspectParams, ApprovalResolveParams, Request, Response, SessionAttachParams,
    SessionCreateParams, SessionPromptParams,
};
use oath_protocol::dto::{ApprovalAnswer, SessionSnapshot};
use oath_store::{Database, DatabaseConfig, EventWriter, StateMutation};

fn script() -> String {
    serde_json::json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": "hello" }] }
    ] })
    .to_string()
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

/// An MCP integration of the person's, recorded beside the daemon as its
/// sync records one, marked `data`.
fn integration(writer: &EventWriter, name: &str, data: Option<DataClass>) -> ExtensionId {
    let now = SystemClock.now();
    let extension = Extension {
        id: ExtensionId::generate(),
        identity: ExtensionIdentity {
            class: ExtensionClass::ExternalIntegration,
            publisher: "person".into(),
            name: name.into(),
            version: "0.0.0".into(),
            digest: ContentDigest::new(DigestAlgorithm::Blake3, vec![3; 32]).unwrap(),
        },
        source: ExtensionSource::User,
        location: format!("/config/{name}"),
        workspace_id: None,
        session_id: None,
        status: ExtensionStatus::Available,
        enabled_digest: None,
        installed_identity: None,
        created_at: now,
        updated_at: now,
    };
    writer
        .commit(
            NewEvent::builder(
                StreamRef::extension(extension.id),
                now,
                DomainEvent::ExtensionInstalled(ExtensionInstalled {
                    extension_id: extension.id,
                    identity: extension.identity.clone(),
                    source: extension.source,
                    cause: InstallCause::Discovered,
                }),
            )
            .build(),
            vec![
                StateMutation::RecordExtension(Box::new(extension.clone())),
                StateMutation::RecordIntegration(Box::new(Integration {
                    extension_id: extension.id,
                    name: name.into(),
                    config: IntegrationConfig {
                        transport: IntegrationTransport::Http,
                        command: Vec::new(),
                        directory: None,
                        url: Some(format!("https://{name}.example/mcp")),
                        credential: None,
                        header: None,
                        description: None,
                        workspace: WorkspaceRequest::None,
                        read: Vec::new(),
                        include: vec!["*".into()],
                        exclude: Vec::new(),
                        resources: true,
                        prompts: true,
                        data,
                        declared: oath_core::extension::LaunchDeclaration::default(),
                        pin: Vec::new(),
                    },
                    catalog_version: 0,
                    protocol_version: None,
                    server_description: None,
                    program: Vec::new(),
                })),
            ],
        )
        .unwrap();
    extension.id
}

// A tainted task's snapshot shows its taint, naming the private integration;
// `agent.inspect` shows it on the agent's task; the question its write raises
// is in the snapshot naming the taint and its source, and the daemon takes once
// or for the task for it and refuses an answer for the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_taint_is_shown_on_its_task_its_agent_and_its_question() {
    let harness = Harness::start_with(&script()).await;
    let (client, _events) = harness.client().await;
    let session_id = match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "triage".into(),
            workspace: None,
        }))
        .await
        .unwrap()
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    };
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "hello".into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let before = loop {
        let shown = snapshot(&client, session_id).await;
        if shown.current_turn_id.is_none() {
            break shown;
        }
        assert!(std::time::Instant::now() < deadline, "the turn never ended");
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    let task = before.root_task.as_ref().unwrap();
    assert!(task.taints.is_empty(), "clean");
    let task_id = task.task_id;
    let root = before
        .agents
        .iter()
        .find(|agent| agent.depth == 0)
        .unwrap()
        .agent_id;

    // The root task reads private data, as a call's result records it; then
    // its write to an unmarked integration asks.
    let db =
        Arc::new(Database::open(DatabaseConfig::new(harness.data_dir().join("state.db"))).unwrap());
    let writer = EventWriter::new(Arc::clone(&db), Arc::new(SystemClock), 16);
    let notes = integration(&writer, "notes", Some(DataClass::Private));
    let tracker = integration(&writer, "tracker", None);
    let taint = TaskTaint {
        task_id,
        kind: TaintKind::PrivateData,
        source: oath_core::task::TaintSource::Integration(notes),
        operation_id: None,
        from_task_id: None,
        tainted_at: SystemClock.now(),
    };
    writer
        .commit(
            NewEvent::builder(
                StreamRef::task(task_id),
                SystemClock.now(),
                DomainEvent::TaskTainted(TaskTainted::from(&taint)),
            )
            .session(session_id)
            .build(),
            vec![StateMutation::InsertTaskTaint(taint)],
        )
        .unwrap();
    let asked = oath_execution::ApprovalDesk::new(
        Arc::clone(&db),
        Arc::new(EventWriter::new(Arc::clone(&db), Arc::new(SystemClock), 16)),
        Arc::new(SystemClock),
    )
    .raise(
        &oath_execution::CapabilityRequest {
            principal_id: LOCAL_USER,
            agent_id: root,
            task_id,
            session_id: Some(session_id),
            workspace_id: None,
            capability: "integration.mcp.write".parse().unwrap(),
            resource_scope: ResourceScope::integration_item(
                tracker,
                IntegrationItem::Tool("close_issue".into()),
            ),
            operation: None,
            process: None,
            launching: None,
            publishing: None,
        },
        None,
        "close an issue",
        ApprovalRisk::Unknown,
    )
    .unwrap();

    let shown = snapshot(&client, session_id).await;
    let taints = &shown.root_task.as_ref().unwrap().taints;
    assert_eq!(taints.len(), 1);
    assert_eq!(taints[0].integration.as_deref(), Some("notes"));
    assert_eq!(taints[0].integration_id, Some(notes));
    let pending = shown
        .pending_approvals
        .iter()
        .find(|p| p.approval_id == asked.id)
        .expect("the question is pending");
    assert_eq!(pending.taint.as_ref(), Some(&taints[0]));
    assert!(
        pending
            .reason
            .contains("private data from integration notes"),
        "{}",
        pending.reason
    );
    assert!(!pending.offers(ApprovalAnswer::AllowedSession));

    let inspected = match client
        .call(Request::AgentInspect(AgentInspectParams {
            session_id,
            agent_id: root,
        }))
        .await
        .unwrap()
    {
        Response::AgentInspect(result) => result,
        other => panic!("{other:?}"),
    };
    assert_eq!(&inspected.task.taints, taints);

    for wide in [
        ApprovalAnswer::AllowedSession,
        ApprovalAnswer::AllowedPolicy,
    ] {
        assert!(
            client
                .call(Request::ApprovalResolve(ApprovalResolveParams {
                    approval_id: asked.id,
                    answer: wide,
                }))
                .await
                .is_err(),
            "{wide:?} is refused"
        );
    }
    let answered = client
        .call(Request::ApprovalResolve(ApprovalResolveParams {
            approval_id: asked.id,
            answer: ApprovalAnswer::AllowedTask,
        }))
        .await
        .unwrap();
    assert!(
        matches!(answered, Response::ApprovalResolve(_)),
        "{answered:?}"
    );
    harness.stop().await;
}
