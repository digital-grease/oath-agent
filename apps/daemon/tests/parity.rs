//! Criterion: "embedded and daemon paths pass same core tests".
//!
//! The design requires both modes to exist them to "implement same semantic
//! contract". This runs one scenario twice, once against an in-process
//! `SessionRuntime` and once through a socket, and compares what each left in
//! its ledger.
//!
//! What is compared is the durable record rather than the return values: two
//! paths that agreed on what they said and disagreed on what they wrote would be
//! the failure that matters, makes the ledger the thing a later process reads.

use crate::common;

use std::sync::Arc;

use common::{ANSWERS, Harness};
use oath_core::ids::SessionId;
use oath_core::time::{Clock, SystemClock};
use oath_protocol::command::{
    Request, Response, SessionCreateParams, SessionListParams, SessionPromptParams,
};
use oath_runtime::{
    InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime, tool_capabilities,
};
use oath_store::artifact::LocalCasArtifactStore;
use oath_store::repository::{session as session_repo, task as task_repo};
use oath_store::{
    Database, DatabaseConfig, EventQuery, EventStore, EventWriter, SqliteEventStore, paths,
};

/// What one scenario leaves behind, with identifiers removed.
///
/// Identifiers differ between two runs by construction; everything else must
/// not.
#[derive(Debug, PartialEq, Eq)]
struct Record {
    objective: String,
    task_status: String,
    session_status: String,
    events: Vec<String>,
}

/// The scenario both paths run.
const PROMPTS: [&str; 2] = ["first question", "second question"];
const OBJECTIVE: &str = "answer two questions";

/// What the scenario must produce, written down independently of either path.
///
/// Without this the test compares two runs against each other, and a defect
/// present in both — as the `(name, version)` profile collision was — passes
/// while nothing works. The expectation is own vertical slice restated: a
/// session, then per prompt a user message, a turn, a context compilation, an
/// invocation, an answer, and a completion.
fn expected_events() -> Vec<&'static str> {
    let mut expected = vec!["session.created"];
    // The root's grants are records from the session's start, one issued per
    // capability the host configures, and both paths configure the same.
    expected.extend(std::iter::repeat_n(
        "capability.grant.issued",
        tool_capabilities().len(),
    ));
    for turn in 0..PROMPTS.len() {
        expected.push("session.user_message.received");
        if turn == 0 {
            // The session is called by its first prompt, and by no later one.
            expected.push("session.title.set");
        }
        expected.push("turn.started");
        if turn == 0 {
            // The task leaves CREATED once, when work first begins on it.
            expected.push("task.state.updated");
        }
        expected.push("context.demand.planned");
        if turn == 0 {
            // The task's first decision begins the lease its later turns
            // keep.
            expected.push("inference.route.lease.started");
        }
        expected.extend([
            "inference.route.selected",
            "context.compilation.started",
            "context.compiled",
            "inference.invocation.started",
            "inference.invocation.completed",
            "session.assistant_message.completed",
            "turn.completed",
            // Each root turn's end is a quiescent point, checkpointed.
            "runtime.checkpoint.created",
        ]);
    }
    expected
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_embedded_and_daemon_paths_leave_the_same_durable_record() {
    let embedded = run_embedded().await;
    let over_a_socket = run_over_a_socket().await;

    // Each against the expectation first, so a defect in *both* paths cannot
    // pass by making them agree.
    assert_eq!(
        embedded.events,
        expected_events(),
        "the embedded path wrote the ledger the scenario calls for"
    );
    assert_eq!(
        over_a_socket.events,
        expected_events(),
        "and so did the daemon path"
    );
    // The task is still RUNNING: a turn that answered is not a task that is
    // finished, which is the distinction keep between a loop outcome and a task
    // status.
    assert_eq!(embedded.task_status, "Running");
    assert_eq!(embedded.session_status, "Active");

    assert_eq!(
        embedded, over_a_socket,
        "a session driven through the daemon must be indistinguishable, afterwards, \
         from one driven in process"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_created_at_the_same_moment_both_succeed() {
    // The records a session reuses — the local principal and the root profile —
    // are read on one connection and written on another, so two creations racing
    // on a fresh database can both decide to write one and collide on a unique
    // key. Serially this never happens, which is why the test above cannot see
    // it.
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let client = Arc::new(client);

    let mut racing = Vec::new();
    for objective in ["at once one", "at once two", "at once three"] {
        let client = Arc::clone(&client);
        racing.push(tokio::spawn(async move {
            client
                .call(Request::SessionCreate(SessionCreateParams {
                    principal_id: None,
                    objective: objective.to_owned(),
                    workspace: None,
                }))
                .await
        }));
    }

    let mut created = Vec::new();
    for attempt in racing {
        match attempt.await.expect("the task ran").expect("create") {
            Response::SessionCreate(result) => created.push(result.session),
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(created.len(), 3, "every concurrent creation succeeded");

    // And they share the one local principal, which is the record they raced to
    // write.
    let principal = created[0].principal_id;
    assert!(
        created
            .iter()
            .all(|session| session.principal_id == principal),
        "one principal, not one per session"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_daemon_serves_many_sessions() {
    // The registry, `session.list`, and "one long turn cannot stall another
    // session's" are all unreachable if a host can only ever hold one session.
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;

    let mut created = Vec::new();
    for objective in ["first", "second", "third"] {
        created.push(
            match client
                .call(Request::SessionCreate(SessionCreateParams {
                    principal_id: None,
                    objective: objective.to_owned(),
                    workspace: None,
                }))
                .await
                .expect("create")
            {
                Response::SessionCreate(result) => result.session.session_id,
                other => panic!("unexpected {other:?}"),
            },
        );
    }
    assert_eq!(created.len(), 3);

    let listed = match client
        .call(Request::SessionList(SessionListParams::default()))
        .await
        .expect("list")
    {
        Response::SessionList(result) => result.sessions,
        other => panic!("unexpected {other:?}"),
    };
    for session_id in &created {
        assert!(
            listed
                .iter()
                .any(|session| session.session_id == *session_id),
            "every session the host created is one it can find again"
        );
    }
    harness.stop().await;
}

/// Run the scenario with the runtime in this process.
async fn run_embedded() -> Record {
    let dir = crate::common::tempdir().expect("temp dir");
    let data_dir = dir.path().join("data");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&workspace).unwrap();

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let db = Arc::new(
        Database::open(DatabaseConfig::new(paths::database_path(&data_dir))).expect("open"),
    );
    let writer = Arc::new(EventWriter::new(Arc::clone(&db), Arc::clone(&clock), 256));
    let artifacts = Arc::new(
        LocalCasArtifactStore::open(
            paths::artifact_root(&data_dir),
            Arc::clone(&db),
            Arc::clone(&clock),
        )
        .expect("artifact store"),
    );
    let config = RuntimeConfig::new(
        &workspace,
        ModelSource::Scripted {
            script: ANSWERS.to_owned(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(
        tool_capabilities()
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    )
    .expect("runtime config");
    let runtime = InProcessSessionRuntime::new(
        Arc::clone(&db),
        Arc::clone(&writer),
        artifacts,
        clock,
        config,
    )
    .expect("runtime");

    let session_id = runtime.create_session(OBJECTIVE).await.expect("create");
    for prompt in PROMPTS {
        runtime
            .prompt(session_id, prompt, oath_runtime::Cancellation::new())
            .await
            .expect("prompt");
    }
    record(&db, &SqliteEventStore::from_writer(&writer), session_id)
}

/// Run the same scenario through a socket.
async fn run_over_a_socket() -> Record {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;

    let session_id = match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: OBJECTIVE.to_owned(),
            workspace: None,
        }))
        .await
        .expect("create")
    {
        Response::SessionCreate(result) => result.session.session_id,
        other => panic!("unexpected {other:?}"),
    };
    for prompt in PROMPTS {
        client
            .call(Request::SessionPrompt(SessionPromptParams {
                session_id,
                text: prompt.to_owned(),
                attachments: Vec::new(),
                integration_prompt: None,
                intent: None,
            }))
            .await
            .expect("prompt");
    }

    // Listing is a daemon-only read here, and the point of checking it is that
    // the session the client created is one the host can find again.
    let listed = match client
        .call(Request::SessionList(SessionListParams::default()))
        .await
        .expect("list")
    {
        Response::SessionList(result) => result.sessions,
        other => panic!("unexpected {other:?}"),
    };
    assert!(
        listed
            .iter()
            .any(|session| session.session_id == session_id),
        "a created session is listed"
    );

    // Read the durable record from a *different* handle on the database, the way
    // a later process would, while the daemon still holds its own.
    let db = Arc::new(
        Database::open(DatabaseConfig::new(paths::database_path(
            &harness.data_dir(),
        )))
        .expect("reopen"),
    );
    let events = SqliteEventStore::new(
        Arc::clone(&db),
        Arc::new(oath_core::event::UpcasterRegistry::builtin()),
    );
    let record = record(&db, &events, session_id);
    drop(db);
    harness.stop().await;
    record
}

/// The durable outcome, with identifiers dropped.
fn record(db: &Arc<Database>, events: &dyn EventStore, session_id: SessionId) -> Record {
    let reader = db.reader().expect("reader");
    let session = session_repo::get(&reader, session_id)
        .expect("read session")
        .expect("the session exists");
    let task_id = session.current_task_id.expect("a root task");
    let task = task_repo::get(&reader, task_id)
        .expect("read task")
        .expect("the task exists");
    let state = task_repo::get_state(&reader, task_id)
        .expect("read state")
        .expect("the state exists");

    let events = events
        .read(&EventQuery::for_session(session_id))
        .expect("read the ledger")
        .into_iter()
        .map(|envelope| envelope.event_type.to_string())
        .collect();

    Record {
        objective: task.objective,
        task_status: format!("{:?}", state.status),
        session_status: format!("{:?}", session.status),
        events,
    }
}
