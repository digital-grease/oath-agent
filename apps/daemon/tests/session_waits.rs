//! A turn waiting on its person's answer and on a background process, over
//! the real socket.
//!
//! The person answers with `question.answer` or with their next prompt, and
//! the daemon resumes the turn that waited; the snapshot lists the
//! questions still pending and the session's processes that have not ended,
//! by identity alone. A turn whose process ended while no daemon ran is
//! resumed by the next daemon at its start.

use std::sync::Arc;

use crate::common;

use common::Harness;
use oath_core::event::{DomainEvent, NewEvent, ProcessStarted, StreamRef};
use oath_core::ids::{ProcessId, SessionId};
use oath_core::process::{CommandLine, Process, ProcessLifecycleClass, ProcessStatus};
use oath_core::session::TurnStatus;
use oath_core::time::{Clock as _, SystemClock};
use oath_protocol::client::{Client, ClientError};
use oath_protocol::command::{
    QuestionAnswerParams, Request, Response, SessionAttachParams, SessionCreateParams,
    SessionDetachParams, SessionPromptParams,
};
use oath_protocol::dto::{ProcessLifecycle, SessionSnapshot};
use oath_protocol::error::ProtocolErrorCode;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

fn script(turns: &[serde_json::Value]) -> String {
    serde_json::json!({ "turns": turns }).to_string()
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

fn ask() -> serde_json::Value {
    call(
        "person.ask",
        serde_json::json!({ "question": "Which branch?", "choices": ["main", "dev"] }),
    )
}

async fn session(client: &Client) -> SessionId {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "the waits".into(),
            workspace: None,
        }))
        .await
        .expect("create")
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    }
}

async fn prompt(client: &Client, session_id: SessionId, text: &str) -> Response {
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: text.into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .expect("prompt")
}

async fn snapshot(client: &Client, session_id: SessionId) -> SessionSnapshot {
    let attached = client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
    client
        .call(Request::SessionDetach(SessionDetachParams { session_id }))
        .await
        .expect("detach");
    match attached {
        Response::SessionAttach(result) => result.snapshot,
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

// The question is in the snapshot, words and choices, and its frame reaches a
// client following the session; `question.answer` records the identified
// person's answer, the daemon resumes the turn, and the question leaves the
// snapshot. A second answer is a conflict.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_question_is_in_the_snapshot_and_its_answer_over_the_socket_resumes_the_turn() {
    let harness = Harness::start_with(&script(&[ask(), text("on dev")])).await;
    let (client, mut events) = harness.client().await;
    // Snapshots are read on a connection of their own: a detach ends the
    // following connection's subscription.
    let (reader, _reader_events) = harness.client().await;
    let session_id = session(&client).await;
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
    prompt(&client, session_id, "open the pull request").await;
    let asked = common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id) && frame.event.as_str() == "session.question.asked"
    })
    .await;
    assert_eq!(asked.data["question"], "Which branch?");

    let waiting = snapshot(&reader, session_id).await;
    assert_eq!(waiting.pending_questions.len(), 1);
    let pending = &waiting.pending_questions[0];
    assert_eq!(pending.question, "Which branch?");
    assert_eq!(pending.choices, vec!["main".to_owned(), "dev".to_owned()]);
    assert_eq!(asked.data["question_id"], pending.question_id.to_string());
    assert!(waiting.current_turn_id.is_some(), "its turn waits");

    let Response::QuestionAnswer(answered) = client
        .call(Request::QuestionAnswer(QuestionAnswerParams {
            question_id: pending.question_id,
            answer: "dev".into(),
            attachments: Vec::new(),
        }))
        .await
        .expect("answer")
    else {
        panic!("not an answer's result");
    };
    assert_eq!(answered.session_id, session_id);
    common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id)
            && frame.event.as_str() == "session.question.answered"
            && frame.data["answer"] == "dev"
    })
    .await;
    common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id)
            && frame.event.as_str() == "turn.completed"
            && frame.data["outcome"] == "TURN_COMPLETE"
    })
    .await;
    let after = snapshot(&reader, session_id).await;
    assert!(after.pending_questions.is_empty());
    assert!(after.current_turn_id.is_none());

    match client
        .call(Request::QuestionAnswer(QuestionAnswerParams {
            question_id: pending.question_id,
            answer: "main".into(),
            attachments: Vec::new(),
        }))
        .await
    {
        Err(ClientError::Server(error)) => assert_eq!(error.code, ProtocolErrorCode::Conflict),
        other => panic!("a second answer was not refused: {other:?}"),
    }
}

// The person's next prompt to a session whose turn waits on their answer is the
// answer, recorded at the position the prompt is answered with, and the waiting
// turn goes on: no new turn starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_persons_next_prompt_answers_over_the_socket_and_the_waiting_turn_goes_on() {
    let harness = Harness::start_with(&script(&[ask(), text("on main")])).await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    prompt(&client, session_id, "open the pull request").await;
    let question_id = snapshot(&client, session_id).await.pending_questions[0].question_id;

    let Response::SessionPrompt(recorded) = prompt(&client, session_id, "main").await else {
        panic!("not a prompt's result");
    };
    let (db, writer) = store(&harness);
    let events = oath_store::SqliteEventStore::from_writer(&writer)
        .read(&EventQuery::for_session(session_id))
        .unwrap();
    let answer = events
        .iter()
        .find(|e| matches!(e.payload, DomainEvent::PersonQuestionAnswered(_)))
        .expect("the prompt was recorded as the answer");
    assert_eq!(
        recorded.cursor,
        oath_protocol::cursor::EventCursor::from_global_seq(answer.global_seq)
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.event_type.as_str() == "turn.started")
            .count(),
        1,
        "no new turn started"
    );
    let asked = oath_store::repository::person_question::get(&db.reader().unwrap(), question_id)
        .unwrap()
        .unwrap();
    assert_eq!(asked.answer.as_deref(), Some("main"));
    let turns =
        oath_store::repository::session::list_turns(&db.reader().unwrap(), session_id).unwrap();
    assert_eq!(turns.len(), 1);
    assert_eq!(turns[0].status, TurnStatus::Completed);
}

/// Record, beside the daemon, a process of `session_id`'s root agent with
/// no process behind it, as a host that stopped while it ran leaves one.
fn left_running(harness: &Harness, session_id: SessionId, process_id: ProcessId) {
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
            vec![3; 32],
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
        id: process_id,
        owner_agent_id: session.root_agent_id,
        task_id: Some(task_id),
        workspace_id: Some(workspace_id),
        plugin_instance_id: None,
        sandbox_id: sandbox.id,
        operation_id: None,
        command: CommandLine {
            program: "server".into(),
            args: vec!["--token=not-for-clients".into()],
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
                    process_id,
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
                StateMutation::InsertProcess(Box::new(process)),
            ],
        )
        .unwrap();
}

// The snapshot lists the session's processes that have not ended, by identity,
// agent, the call that started it, lifecycle class and start, and never by what
// it runs. A turn waiting on one whose host stopped is resumed by the next
// daemon at its start, its recovery having recorded the process `LOST`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_process_is_listed_by_identity_alone_and_its_loss_resumes_the_turn_at_the_next_start() {
    let process_id = ProcessId::generate();
    let harness = Harness::start_with(&script(&[
        text("ready"),
        call(
            "process.wait",
            serde_json::json!({ "process_ids": [process_id] }),
        ),
        text("unused"),
    ]))
    .await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    prompt(&client, session_id, "get ready").await;
    left_running(&harness, session_id, process_id);
    prompt(&client, session_id, "wait for the server").await;

    let waiting = snapshot(&client, session_id).await;
    assert_eq!(waiting.processes.len(), 1);
    let shown = &waiting.processes[0];
    assert_eq!(shown.process_id, process_id);
    assert_eq!(
        Some(shown.agent_id),
        waiting.agents.first().map(|a| a.agent_id)
    );
    assert_eq!(shown.lifecycle_class, ProcessLifecycle::Attached);
    assert!(shown.operation_id.is_none(), "no call started it");
    let json = serde_json::to_string(&waiting).unwrap();
    for withheld in ["server", "not-for-clients", "sandbox"] {
        assert!(!json.contains(withheld), "{withheld} reached the client");
    }
    assert!(waiting.current_turn_id.is_some(), "the turn waits on it");
    drop(client);

    let harness = harness
        .restart_with(&script(&[text("the server was lost")]))
        .await;
    let (db, _) = store(&harness);
    eventually("the waiting turn is resumed at start", || {
        oath_store::repository::session::list_turns(&db.reader().unwrap(), session_id)
            .unwrap()
            .last()
            .is_some_and(|turn| turn.status == TurnStatus::Completed)
    })
    .await;
    assert_eq!(
        oath_store::repository::process::get(&db.reader().unwrap(), process_id)
            .unwrap()
            .unwrap()
            .status,
        ProcessStatus::Lost
    );
    let (client, _events) = harness.client().await;
    assert!(snapshot(&client, session_id).await.processes.is_empty());
}

// A real process the root started is listed while it runs, by the call that
// started it, and leaves the snapshot once it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_running_process_is_listed_with_the_call_that_started_it_until_it_ends() {
    let harness = Harness::start_with(&script(&[
        call(
            "process.start",
            serde_json::json!({
                "argv": ["sh", "-c", "while [ ! -e release ]; do sleep 0.02; done"]
            }),
        ),
        text("started"),
    ]))
    .await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    prompt(&client, session_id, "start the server").await;

    let running = snapshot(&client, session_id).await;
    assert_eq!(running.processes.len(), 1, "{:?}", running.processes);
    assert!(running.processes[0].operation_id.is_some());
    let json = serde_json::to_string(&running).unwrap();
    assert!(
        !json.contains("release"),
        "its command line reached the client"
    );

    std::fs::write(harness.workspace().join("release"), "").unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !snapshot(&client, session_id).await.processes.is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "the process never ended"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

/// A daemon assembled over a store whose identifiers are seeded, so a
/// second run of the same scenario mints the same ones, serving a socket
/// in `dir`; and what stops it.
struct Seeded {
    endpoint: oath_protocol::transport::Endpoint,
    shutdown: oath_daemon::Shutdown,
    server: tokio::task::JoinHandle<()>,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
}

impl Seeded {
    fn start(dir: &std::path::Path, turns: &[serde_json::Value]) -> Self {
        let workspace = dir.join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let db = Arc::new(Database::open(DatabaseConfig::new(dir.join("state.db"))).unwrap());
        let clock: Arc<dyn oath_core::time::Clock> = Arc::new(SystemClock);
        let writer = Arc::new(
            EventWriter::new(Arc::clone(&db), Arc::clone(&clock), 256)
                .with_ids(Arc::new(oath_core::ids::SeededIds::new(1_603))),
        );
        let artifacts: Arc<dyn oath_store::artifact::ArtifactStore> = Arc::new(
            oath_store::artifact::LocalCasArtifactStore::open(
                dir.join("artifacts"),
                Arc::clone(&db),
                Arc::clone(&clock),
            )
            .unwrap(),
        );
        let config = oath_runtime::RuntimeConfig::new(
            &workspace,
            oath_runtime::ModelSource::Scripted {
                script: script(turns),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(oath_runtime::tool_capabilities())
        .unwrap()
        .with_state_dir(dir.join("state"));
        let runtime = Arc::new(
            oath_runtime::InProcessSessionRuntime::new(
                Arc::clone(&db),
                Arc::clone(&writer),
                Arc::clone(&artifacts),
                Arc::clone(&clock),
                config,
            )
            .unwrap(),
        );
        let daemon = oath_daemon::Daemon::with_parts(
            Arc::clone(&db),
            Arc::clone(&writer),
            artifacts,
            runtime,
            clock,
            "seeded".to_owned(),
        );
        let endpoint = oath_protocol::transport::Endpoint::unix(dir.join("s"));
        let listener = oath_protocol::transport::listen(&endpoint).unwrap();
        let shutdown = oath_daemon::Shutdown::new();
        let stopping = shutdown.clone();
        let server = tokio::spawn(async move {
            daemon.serve_on(listener, stopping).await.unwrap();
        });
        Self {
            endpoint,
            shutdown,
            server,
            db,
            writer,
        }
    }

    async fn client(&self) -> (Client, oath_protocol::client::EventStream) {
        Client::connect(&self.endpoint, "test", Vec::new())
            .await
            .unwrap()
    }

    async fn stop(self) {
        self.shutdown.trigger();
        tokio::time::timeout(std::time::Duration::from_secs(20), self.server)
            .await
            .expect("the daemon wound down")
            .unwrap();
    }
}

/// A command that runs until the workspace holds a file named `release`,
/// then exits 3.
fn released_when() -> serde_json::Value {
    serde_json::json!({
        "argv": ["sh", "-c", "while [ ! -e release ]; do sleep 0.02; done; exit 3"]
    })
}

// A serving daemon is told of a background process's end once it is recorded,
// and resumes the session's turn that waits on it, as it resumes one after an
// answered approval; the call's result says how the process ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_serving_daemon_resumes_the_turn_a_process_end_lets_go_on() {
    let turns = |process_id: ProcessId| {
        vec![
            call("process.start", released_when()),
            call(
                "process.wait",
                serde_json::json!({ "process_ids": [process_id] }),
            ),
            text("the server stopped"),
        ]
    };
    // A first run over the same seed finds the identifier the start mints.
    let probe_dir = crate::common::tempdir().unwrap();
    let probe = Seeded::start(probe_dir.path(), &turns(ProcessId::generate()));
    let (client, _events) = probe.client().await;
    let session_id = session(&client).await;
    prompt(&client, session_id, "start it and wait").await;
    let process_id = oath_store::SqliteEventStore::from_writer(&probe.writer)
        .read(&EventQuery::for_session(session_id))
        .unwrap()
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ProcessStarted(s) => Some(s.process_id),
            _ => None,
        })
        .expect("the probe started a process");
    std::fs::write(probe_dir.path().join("workspace/release"), "").unwrap();
    drop(client);
    probe.stop().await;

    let dir = crate::common::tempdir().unwrap();
    let daemon = Seeded::start(dir.path(), &turns(process_id));
    let (client, mut events) = daemon.client().await;
    let (reader, _reader_events) = daemon.client().await;
    let session_id = session(&client).await;
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
    prompt(&client, session_id, "start it and wait").await;
    let waiting = snapshot(&reader, session_id).await;
    assert!(
        waiting.processes.iter().any(|p| p.process_id == process_id),
        "the second run started the same process: {:?}",
        waiting.processes
    );
    let turn_id = waiting.current_turn_id.expect("its turn waits");
    let waited =
        common::wait_for(&mut events, |frame| frame.event.as_str() == "turn.waiting").await;
    assert_eq!(waited.data["process_ids"][0], process_id.to_string());

    std::fs::write(dir.path().join("workspace/release"), "").unwrap();
    common::wait_for(&mut events, |frame| {
        frame.event.as_str() == "turn.completed"
            && frame.data["turn_id"] == turn_id.to_string()
            && frame.data["outcome"] == "TURN_COMPLETE"
    })
    .await;
    let reader_events = oath_store::SqliteEventStore::from_writer(&daemon.writer)
        .read(&EventQuery::for_session(session_id))
        .unwrap();
    let said = reader_events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::OperationCompleted(c) => match &c.observation {
                oath_core::event::ContentRef::Inline { text, .. }
                    if text.contains("waited for ended") =>
                {
                    Some(text.clone())
                }
                _ => None,
            },
            _ => None,
        })
        .expect("the wait answered");
    assert!(said.contains("Exited with exit code 3"), "{said}");
    assert_eq!(
        oath_store::repository::process::get(&daemon.db.reader().unwrap(), process_id)
            .unwrap()
            .unwrap()
            .status,
        ProcessStatus::Exited
    );
    drop(client);
    daemon.stop().await;
}
