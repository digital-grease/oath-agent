//! The person's notifier, run by a serving daemon: once per question raised and
//! once per root turn's end, the two told apart by their kind, with the
//! environment it is given and nothing of the daemon's own; a program that runs
//! too long ended; and a question waiting for its person however long it waits,
//! a fixed clock advanced a week.

use std::sync::Arc;
use std::time::Duration;

use crate::common;

use oath_core::time::FixedClock;
use oath_protocol::client::Client;
use oath_protocol::command::{
    QuestionAnswerParams, Request, Response, SessionAttachParams, SessionCreateParams,
    SessionDetachParams, SessionPromptParams,
};
use oath_store::{Database, DatabaseConfig, EventWriter};

fn script() -> String {
    let ask = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "person.ask",
                    "arguments": serde_json::json!({ "question": "Which secret branch?" }).to_string() }]
    });
    let said = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": "on dev" }]
    });
    serde_json::json!({ "turns": [ask, said] }).to_string()
}

/// A daemon on a fixed clock, its notifier `command`.
struct Served {
    endpoint: oath_protocol::transport::Endpoint,
    shutdown: oath_daemon::Shutdown,
    server: tokio::task::JoinHandle<()>,
    clock: Arc<FixedClock>,
}

impl Served {
    fn start(dir: &std::path::Path, command: Vec<String>, wait: Duration) -> Self {
        let workspace = dir.join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let db = Arc::new(Database::open(DatabaseConfig::new(dir.join("state.db"))).unwrap());
        let fixed = Arc::new(FixedClock::new(
            oath_core::time::Timestamp::from_unix_nanos(1_800_000_000_000_000_000).unwrap(),
            1_000_000,
        ));
        let clock: Arc<dyn oath_core::time::Clock> = fixed.clone();
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), Arc::clone(&clock), 256));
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
            oath_runtime::ModelSource::Scripted { script: script() },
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
            writer,
            artifacts,
            runtime,
            clock,
            "notified".to_owned(),
        );
        let settings = oath_runtime::settings::NotifySettings {
            bell: false,
            command: Some(command),
        };
        let notifier = oath_runtime::notify::Notifier::new(
            &settings,
            vec![("PATH".into(), "/usr/bin:/bin".into())],
            db,
        )
        .expect("a program is named")
        .with_wait(wait);
        daemon.notify_with(notifier);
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
            clock: fixed,
        }
    }

    async fn client(&self) -> (Client, oath_protocol::client::EventStream) {
        Client::connect(&self.endpoint, "test", Vec::new())
            .await
            .unwrap()
    }

    async fn stop(self) {
        self.shutdown.trigger();
        tokio::time::timeout(Duration::from_secs(20), self.server)
            .await
            .expect("the daemon wound down")
            .unwrap();
    }
}

/// What the notifier wrote, a line a run.
fn runs(path: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn attached(client: &Client, session_id: oath_core::ids::SessionId) {
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
}

async fn snapshot(
    client: &Client,
    session_id: oath_core::ids::SessionId,
) -> oath_protocol::dto::SessionSnapshot {
    let Response::SessionAttach(result) = client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach")
    else {
        panic!("not an attach");
    };
    client
        .call(Request::SessionDetach(SessionDetachParams { session_id }))
        .await
        .expect("detach");
    result.snapshot
}

// A notifier a person configured runs once for the question and once for the
// turn's end, the two told apart by their kind, the line naming no content,
// with only the environment it is given; and the question waits for its person
// a week on a fixed clock, nothing but the person answering it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_notifier_runs_once_per_question_and_once_per_turns_end_and_answers_nothing() {
    let dir = common::tempdir().unwrap();
    let ran = dir.path().join("ran.txt");
    let environment = dir.path().join("environment.txt");
    let served = Served::start(
        dir.path(),
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "env >> '{}'; printf '%s|%s|%s\\n' \"$1\" \"$2\" \"$3\" >> '{}'",
                environment.display(),
                ran.display()
            ),
            "notify".to_owned(),
        ],
        Duration::from_secs(10),
    );
    let (client, mut events) = served.client().await;
    let (reader, _reader_events) = served.client().await;
    let Response::SessionCreate(created) = client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "the notifier".into(),
            workspace: None,
        }))
        .await
        .expect("create")
    else {
        panic!("not a session");
    };
    let session_id = created.session.session_id;
    let short = oath_core::ids::short_form(&session_id);
    attached(&client, session_id).await;
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "open the pull request".into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .expect("prompt");
    let asked = common::wait_for(&mut events, |frame| {
        frame.event.as_str() == "session.question.asked"
    })
    .await;
    eventually("the question notified", || runs(&ran).len() == 1).await;
    assert_eq!(runs(&ran), [format!("waiting|{short}|asks you a question")]);

    // A week on, the question still waits for its person, and nothing ran
    // again for it.
    served.clock.advance(Duration::from_secs(7 * 24 * 60 * 60));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        snapshot(&reader, session_id).await.pending_questions.len(),
        1,
        "it waits"
    );
    assert_eq!(runs(&ran).len(), 1, "notified once");

    let question_id = asked.data["question_id"].as_str().unwrap().parse().unwrap();
    client
        .call(Request::QuestionAnswer(QuestionAnswerParams {
            question_id,
            answer: "dev".into(),
            attachments: Vec::new(),
        }))
        .await
        .expect("answer");
    common::wait_for(&mut events, |frame| {
        frame.event.as_str() == "turn.completed"
    })
    .await;
    eventually("the turn's end notified", || runs(&ran).len() == 2).await;
    assert_eq!(
        runs(&ran),
        [
            format!("waiting|{short}|asks you a question"),
            format!("finished|{short}|turn completed"),
        ]
    );
    // Its environment is the one it was given, and nothing of the
    // daemon's: no home, no credential variable.
    let seen = std::fs::read_to_string(&environment).unwrap();
    assert!(seen.contains("PATH=/usr/bin:/bin"), "{seen}");
    for leaked in ["HOME=", "USER=", "CARGO", "XDG_"] {
        assert!(
            !seen.contains(leaked),
            "{leaked} reached the notifier: {seen}"
        );
    }
    assert!(
        !runs(&ran).iter().any(|run| run.contains("secret")),
        "no content"
    );
    // The snapshot's usage says its total has no price, the scripted model
    // declaring none.
    let usage = snapshot(&reader, session_id).await.usage;
    assert!(usage.invocations > 0, "{usage:?}");
    assert_eq!(usage.priced, Some(oath_protocol::dto::Priced::Unpriced));
    served.stop().await;
}

// A notifier that runs past its bound is ended, never retried, and the turn's
// end is not held up by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_notifier_past_its_bound_is_ended_and_not_retried() {
    let dir = common::tempdir().unwrap();
    let started = dir.path().join("started.txt");
    let served = Served::start(
        dir.path(),
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            // The program itself sleeps, so ending it leaves nothing.
            format!("echo $$ >> '{}'; exec sleep 30", started.display()),
            "notify".to_owned(),
        ],
        Duration::from_millis(200),
    );
    let (client, mut events) = served.client().await;
    let Response::SessionCreate(created) = client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "the notifier".into(),
            workspace: None,
        }))
        .await
        .expect("create")
    else {
        panic!("not a session");
    };
    let session_id = created.session.session_id;
    attached(&client, session_id).await;
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "open the pull request".into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .expect("prompt");
    common::wait_for(&mut events, |frame| {
        frame.event.as_str() == "session.question.asked"
    })
    .await;
    eventually("the notifier started", || runs(&started).len() == 1).await;
    let pid: u32 = runs(&started)[0].trim().parse().unwrap();
    // Ended and reaped: its process is gone.
    eventually("the notifier was ended", || {
        !std::path::Path::new(&format!("/proc/{pid}")).exists()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(runs(&started).len(), 1, "never retried");
    served.stop().await;
}
