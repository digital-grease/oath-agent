//! The session lifecycle acceptance over the real socket: snapshot half.
//!
//! A client's snapshot is the daemon's to build, so this half is here; the
//! runtime's acceptance (`crates/runtime/tests/session_lifecycle_acceptance.rs`)
//! holds the other six criteria and events.

use std::sync::Arc;

use crate::common;

use common::Harness;
use oath_core::event::{DomainEvent, NewEvent, ProcessEnded, ProcessStarted, StreamRef};
use oath_core::ids::{ProcessId, SessionId};
use oath_core::process::{CommandLine, Process, ProcessLifecycleClass, ProcessStatus};
use oath_core::session::TurnStatus;
use oath_core::time::{Clock as _, SystemClock};
use oath_protocol::client::{Client, ClientError};
use oath_protocol::command::{
    QuestionAnswerParams, Request, Response, SessionAttachParams, SessionCreateParams,
    SessionDeleteParams, SessionDetachParams, SessionListParams, SessionPromptParams,
};
use oath_protocol::dto::SessionSnapshot;
use oath_protocol::error::ProtocolErrorCode;
use oath_store::repository::process::ProcessEnd;
use oath_store::{Database, DatabaseConfig, EventWriter, StateMutation};

/// Words only the session the test deletes ever holds.
const PHRASE: &str = "kestrel-granite-twelve";

fn script(turns: &[serde_json::Value]) -> String {
    serde_json::json!({ "turns": turns }).to_string()
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn ask(question: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "person.ask",
                    "arguments": serde_json::json!({
                        "question": question, "choices": ["main", "dev"]
                    }).to_string() }]
    })
}

async fn session(client: &Client, objective: &str) -> SessionId {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: objective.into(),
            workspace: None,
        }))
        .await
        .expect("create")
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    }
}

async fn prompt(client: &Client, session_id: SessionId, text: &str) {
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: text.into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .expect("prompt");
}

/// The session's snapshot, read on `client`, which then lets it go.
async fn snapshot(client: &Client, session_id: SessionId) -> Result<SessionSnapshot, ClientError> {
    let attached = client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await?;
    client
        .call(Request::SessionDetach(SessionDetachParams { session_id }))
        .await?;
    match attached {
        Response::SessionAttach(result) => Ok(result.snapshot),
        other => panic!("{other:?}"),
    }
}

async fn listed(client: &Client) -> Vec<SessionId> {
    match client
        .call(Request::SessionList(SessionListParams {
            archived: true,
            ..SessionListParams::default()
        }))
        .await
        .expect("list")
    {
        Response::SessionList(result) => result.sessions.iter().map(|s| s.session_id).collect(),
        other => panic!("{other:?}"),
    }
}

/// The store, opened beside the daemon's, as other daemon tests open it.
fn store(harness: &Harness) -> (Arc<Database>, EventWriter) {
    let db =
        Arc::new(Database::open(DatabaseConfig::new(harness.data_dir().join("state.db"))).unwrap());
    let writer = EventWriter::new(Arc::clone(&db), Arc::new(SystemClock), 16);
    (db, writer)
}

/// Poll until `done` holds, or fail after a while.
async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

/// Whether the session's latest turn has completed.
fn last_turn_completed(db: &Database, session_id: SessionId) -> bool {
    oath_store::repository::session::list_turns(&db.reader().unwrap(), session_id)
        .unwrap()
        .last()
        .is_some_and(|turn| turn.status == TurnStatus::Completed)
}

/// A process of the session's root, recorded as a supervisor registers one
/// with nothing behind it, as a host that stopped while it ran leaves it;
/// its command line holds the session's words, which no client is shown.
fn left_running(harness: &Harness, session_id: SessionId) -> ProcessId {
    let (db, writer) = store(harness);
    let reader = db.reader().unwrap();
    let session = oath_store::repository::session::get(&reader, session_id)
        .unwrap()
        .unwrap();
    let workspace_id = oath_store::repository::workspace::of_session(&reader, session_id)
        .unwrap()
        .unwrap()
        .id;
    drop(reader);
    let task_id = session.current_task_id.unwrap();
    let now = SystemClock.now();
    let sandbox = oath_core::sandbox::Sandbox {
        id: writer.ids().next(),
        backend: oath_core::sandbox::SandboxBackendKind::Bubblewrap,
        workspace_id: Some(workspace_id),
        task_id: Some(task_id),
        plugin_instance_id: None,
        spec_digest: oath_core::artifact::ContentDigest::new(
            oath_core::artifact::DigestAlgorithm::Blake3,
            vec![5; 32],
        )
        .unwrap(),
        spec: oath_core::sandbox::SandboxSpec {
            given: None,
            shared_loopback: false,
            landlock: None,
            path: Vec::new(),
            secrets: Vec::new(),
            mounts: Vec::new(),
            network: oath_core::sandbox::NetworkPolicy::Off,
            limits: oath_core::sandbox::ResourceLimits {
                tasks_max: None,
                cpu_weight: None,
                memory_max_bytes: None,
                memory_swap_max_bytes: None,
                max_processes: 256,
                max_open_files: 1024,
                max_file_size_bytes: 1 << 30,
                core_dump_bytes: 0,
            },
            environment: vec!["PATH".into()],
            syscall_filter: None,
            browser: None,
        },
        status: oath_core::sandbox::SandboxStatus::Active,
        created_at: now,
        ended_at: None,
    };
    let process = Process {
        by_person: false,
        applied_syscall_filter: None,
        limit_reached: None,
        id: writer.ids().next(),
        owner_agent_id: session.root_agent_id,
        task_id: Some(task_id),
        workspace_id: Some(workspace_id),
        plugin_instance_id: None,
        sandbox_id: sandbox.id,
        operation_id: None,
        command: CommandLine {
            program: "builder".into(),
            args: vec![format!("--label={PHRASE}")],
        },
        lifecycle_class: ProcessLifecycleClass::Attached,
        supervisor_backend: None,
        supervisor_identity: None,
        status: ProcessStatus::Running,
        started_at: now,
        ended_at: None,
        stdout_artifact_id: None,
        stderr_artifact_id: None,
        exit_code: None,
    };
    writer
        .commit(
            NewEvent::builder(
                StreamRef::task(task_id),
                now,
                DomainEvent::ProcessStarted(ProcessStarted {
                    applied_syscall_filter: None,
                    process_id: process.id,
                    sandbox_id: sandbox.id,
                    backend: sandbox.backend,
                    spec_digest: sandbox.spec_digest.clone(),
                    command: process.command.clone(),
                    lifecycle_class: process.lifecycle_class,
                    operation_id: None,
                }),
            )
            .session(session_id)
            .task(task_id)
            .agent(session.root_agent_id.unwrap())
            .build(),
            vec![
                StateMutation::InsertSandbox(Box::new(sandbox)),
                StateMutation::InsertProcess(Box::new(process.clone())),
            ],
        )
        .unwrap();
    process.id
}

/// Record the exit of a process [`left_running`] recorded.
fn end(harness: &Harness, session_id: SessionId, process_id: ProcessId) {
    let (db, writer) = store(harness);
    let process = oath_store::repository::process::get(&db.reader().unwrap(), process_id)
        .unwrap()
        .unwrap();
    let end = ProcessEnd {
        by_person: false,
        limit_reached: None,
        status: ProcessStatus::Exited,
        exit_code: Some(0),
        stdout_artifact_id: None,
        stderr_artifact_id: None,
    };
    writer
        .commit(
            NewEvent::builder(
                StreamRef::task(process.task_id.unwrap()),
                SystemClock.now(),
                DomainEvent::ProcessEnded(ProcessEnded {
                    by_person: false,
                    limit_reached: None,
                    process_id,
                    status: end.status,
                    exit_code: end.exit_code,
                    stdout_artifact_id: None,
                    stderr_artifact_id: None,
                }),
            )
            .session(session_id)
            .task(process.task_id.unwrap())
            .agent(process.owner_agent_id.unwrap())
            .build(),
            vec![StateMutation::EndProcess { process_id, end }],
        )
        .unwrap();
}

// A client's snapshot lists the session's running processes, by identity and
// never by what they run, and its pending questions, the agent's words to the
// person. Once the person deletes the session, no snapshot carries what it
// held: it is attached and listed no more, and a surviving session's snapshot,
// before and after the daemon restarts, holds none of its identities or words.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_lists_processes_and_questions_and_never_a_deleted_sessions() {
    let question = format!("Should {PHRASE} go to main?");
    let harness = Harness::start_with(&script(&[
        text("ready"),
        ask(&question),
        text("noted"),
        text("the survivor is fine"),
    ]))
    .await;
    let (client, _events) = harness.client().await;
    // Snapshots are read on a connection of their own: a detach ends the
    // following connection's subscription.
    let (reader, _reader_events) = harness.client().await;
    let (db, _) = store(&harness);
    let doomed = session(&client, "ask about it").await;
    prompt(&client, doomed, "get ready").await;
    eventually("the first turn ends", || last_turn_completed(&db, doomed)).await;
    let process_id = left_running(&harness, doomed);
    prompt(&client, doomed, "ask me").await;
    eventually("the question is asked", || {
        oath_store::repository::person_question::list_pending_for_session(
            &db.reader().unwrap(),
            doomed,
        )
        .unwrap()
        .len()
            == 1
    })
    .await;

    let held = snapshot(&reader, doomed).await.unwrap();
    assert_eq!(
        held.processes
            .iter()
            .map(|p| p.process_id)
            .collect::<Vec<_>>(),
        vec![process_id],
        "its running process"
    );
    assert_eq!(held.pending_questions.len(), 1, "its pending question");
    let pending = &held.pending_questions[0];
    assert_eq!(
        pending.question, question,
        "the agent's words to the person"
    );
    let shown = serde_json::to_string(&held.processes).unwrap();
    for withheld in ["builder", "--label"] {
        assert!(!shown.contains(withheld), "{withheld} reached the client");
    }

    // The session settles, so it may be deleted: the person answers, its
    // turn ends, and its process exits.
    client
        .call(Request::QuestionAnswer(QuestionAnswerParams {
            question_id: pending.question_id,
            answer: format!("{PHRASE} goes to dev"),
            attachments: Vec::new(),
        }))
        .await
        .expect("answer");
    eventually("the answered turn ends", || {
        last_turn_completed(&db, doomed)
    })
    .await;
    end(&harness, doomed, process_id);
    let survivor = session(&client, "stays").await;
    prompt(&client, survivor, "how is it").await;
    eventually("the survivor's turn ends", || {
        last_turn_completed(&db, survivor)
    })
    .await;
    let needles = [
        doomed.to_string(),
        process_id.to_string(),
        pending.question_id.to_string(),
        PHRASE.to_owned(),
    ];
    let carries = |snapshot: &SessionSnapshot| {
        let json = serde_json::to_string(snapshot).unwrap();
        needles
            .iter()
            .filter(|n| json.contains(n.as_str()))
            .cloned()
            .collect::<Vec<_>>()
    };

    match client
        .call(Request::SessionDelete(SessionDeleteParams {
            session_id: doomed,
            confirm: true,
        }))
        .await
        .expect("delete")
    {
        Response::SessionDelete(result) => assert!(result.deleted),
        other => panic!("{other:?}"),
    }
    let not_found = |result: Result<SessionSnapshot, ClientError>| match result {
        Err(ClientError::Server(error)) => assert_eq!(error.code, ProtocolErrorCode::NotFound),
        other => panic!("a deleted session's snapshot: {other:?}"),
    };
    not_found(snapshot(&reader, doomed).await);
    assert_eq!(listed(&client).await, vec![survivor]);
    assert_eq!(
        carries(&snapshot(&reader, survivor).await.unwrap()),
        Vec::<String>::new()
    );
    drop((client, reader));

    let harness = harness.restart_with(&script(&[])).await;
    let (client, _events) = harness.client().await;
    not_found(snapshot(&client, doomed).await);
    assert_eq!(listed(&client).await, vec![survivor]);
    assert_eq!(
        carries(&snapshot(&client, survivor).await.unwrap()),
        Vec::<String>::new(),
        "nor after a restart"
    );
}
