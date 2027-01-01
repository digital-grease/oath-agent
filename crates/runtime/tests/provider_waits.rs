//! A turn that waits for a provider's limit to pass.
//!
//! Through real sessions against loopback stubs speaking the Chat Completions
//! format, on the system's clock, since what is tested is that time passes: a
//! turn whose only route is limited waits as long as its provider said and goes
//! on; one with another route never waits; and one whose time, or whose
//! person, ends the wait stops with it. Each wait here is a second or two.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oath_core::event::{DomainEvent, EventEnvelope, InferenceWaiting};
use oath_core::inference::RetryReason;
use oath_core::session::LoopOutcome;
use oath_core::time::SystemClock;
use oath_runtime::extensions::ExtensionDirectories;
use oath_runtime::live::RetryTiming;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// What a stub answers one request with: a status, and headers.
#[derive(Clone)]
struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
}

/// An answer of `ready`.
fn ready() -> Reply {
    Reply {
        status: 200,
        headers: Vec::new(),
    }
}

/// A limit, `status`, asking for `wait` milliseconds where it asks for any.
fn limited(status: u16, wait: Option<u64>) -> Reply {
    Reply {
        status,
        headers: wait
            .map(|ms| vec![("retry-after-ms", ms.to_string())])
            .unwrap_or_default(),
    }
}

/// A loopback server answering each request with the next of `replies`, the
/// last again once they run out, and noting when each came.
async fn stub(replies: Vec<Reply>) -> (String, Arc<Mutex<Vec<Instant>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().unwrap()
    );
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let replies = Arc::new(Mutex::new(VecDeque::from(replies)));
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            let replies = Arc::clone(&replies);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&raw);
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text[..end]
                            .to_lowercase()
                            .lines()
                            .find_map(|l| {
                                l.strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if raw.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                log.lock().unwrap().push(Instant::now());
                let reply = {
                    let mut replies = replies.lock().unwrap();
                    if replies.len() > 1 {
                        replies.pop_front().unwrap()
                    } else {
                        replies.front().unwrap().clone()
                    }
                };
                let body = if reply.status == 200 {
                    json!({
                        "id": "chatcmpl-1",
                        "object": "chat.completion",
                        "choices": [{
                            "index": 0,
                            "message": { "role": "assistant", "content": "ready" },
                            "finish_reason": "stop"
                        }]
                    })
                } else {
                    json!({ "error": { "message": "come back later" } })
                }
                .to_string();
                let headers: String = reply
                    .headers
                    .iter()
                    .map(|(name, value)| format!("{name}: {value}\r\n"))
                    .collect();
                let _ = socket
                    .write_all(
                        format!(
                            "HTTP/1.1 {} X\r\ncontent-type: application/json\r\n{headers}\
                             content-length: {}\r\nconnection: close\r\n\r\n{body}",
                            reply.status,
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (url, seen)
}

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
}

impl Lab {
    /// A host whose model is served by each of `deployments`, a name and its
    /// endpoint, in order.
    fn new(deployments: &[(&str, &str)]) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("work")).unwrap();
        std::fs::create_dir_all(dir.path().join("config")).unwrap();
        let mut text = String::from(
            "schema_version = 1\n[models.box]\nfamily = \"box\"\nversion = \"1\"\n\
             context_limit = 128000\noutput_limit = 4096\ntools = true\n",
        );
        for (name, endpoint) in deployments {
            text.push_str(&format!(
                "[deployments.{name}]\nmodel = \"box\"\nprovider = \"openai_compatible\"\n\
                 provider_model = \"box\"\nendpoint = \"{endpoint}\"\nlocal_network = true\n"
            ));
        }
        std::fs::write(dir.path().join("config").join("models.toml"), text).unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(SystemClock);
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(dir.path().join("artifacts"), Arc::clone(&db), clock)
                .unwrap(),
        );
        Self {
            dir,
            db,
            writer,
            artifacts,
        }
    }

    /// A runtime that prefers another route past a tenth of a second, and
    /// waits `patience` in all where there is none.
    fn runtime(&self, patience: Duration, limit: Option<Duration>) -> Arc<InProcessSessionRuntime> {
        let config = RuntimeConfig::new(self.dir.path().join("work"), ModelSource::Configured)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_extension_directories(ExtensionDirectories {
                system: None,
                user: Some(self.dir.path().join("config")),
                project: false,
            })
            .with_retry_timing(RetryTiming {
                backoff: [Duration::ZERO; 2],
                longest_wait: Duration::from_millis(100),
                patience: Some(patience),
            });
        config.held.take(|held| {
            held.limits.resources.max_wall_time_ms =
                limit.map(|limit| u64::try_from(limit.as_millis()).unwrap());
        });
        Arc::new(
            InProcessSessionRuntime::new(
                Arc::clone(&self.db),
                Arc::clone(&self.writer),
                Arc::clone(&self.artifacts),
                Arc::new(SystemClock),
                config,
            )
            .unwrap(),
        )
    }

    fn events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
    }

    fn waits(&self) -> Vec<InferenceWaiting> {
        self.events()
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::InferenceWaiting(waiting) => Some(waiting),
                _ => None,
            })
            .collect()
    }
}

async fn turn(rt: &InProcessSessionRuntime) -> oath_runtime::TurnOutcome {
    let session = rt.create_session("work").await.unwrap();
    rt.prompt(session, "are you ready?", Cancellation::new())
        .await
        .unwrap()
}

const PATIENT: Duration = Duration::from_secs(60);

// With one deployment, a limit its provider names a wait for is waited out, and
// the turn goes on and answers: said as the wait begins, for what and until
// when.
#[tokio::test]
async fn a_turn_with_one_route_waits_as_long_as_its_provider_said_and_goes_on() {
    for (status, class) in [
        (429, RetryReason::RateLimit),
        (503, RetryReason::Overloaded),
    ] {
        let (url, seen) = stub(vec![limited(status, Some(1_300)), ready()]).await;
        let lab = Lab::new(&[("box", &url)]);
        let outcome = turn(&lab.runtime(PATIENT, None)).await;
        assert_eq!(
            outcome.outcome,
            LoopOutcome::TurnComplete,
            "{status}: {:?}",
            outcome.failure
        );
        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            seen.len(),
            2,
            "{status}: asked once more, not over and over"
        );
        assert!(
            seen[1] - seen[0] >= Duration::from_millis(1_250),
            "{status}: {:?}",
            seen[1] - seen[0]
        );
        let waits = lab.waits();
        assert_eq!(waits.len(), 1, "{status}");
        assert_eq!(waits[0].deployment, "box");
        assert_eq!(waits[0].error_class, class);
    }
}

// A limit that names no wait is waited for too, where it used to end the turn:
// the chain waited a second for a deployment held out for a minute.
#[tokio::test]
async fn a_limit_that_names_no_wait_is_waited_out() {
    let (url, seen) = stub(vec![limited(429, None), limited(429, None), ready()]).await;
    let lab = Lab::new(&[("box", &url)]);
    let outcome = turn(&lab.runtime(PATIENT, None)).await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3);
    let (first, second) = (seen[1] - seen[0], seen[2] - seen[1]);
    assert!(first >= Duration::from_millis(1_900), "{first:?}");
    assert!(
        second >= Duration::from_millis(3_900),
        "each longer than the last: {second:?}"
    );
}

// Another route is taken at once, and nothing is waited for.
#[tokio::test]
async fn a_limited_route_gives_way_to_another_without_a_wait() {
    let (limited_url, _) = stub(vec![limited(429, Some(60_000))]).await;
    let (other, seen) = stub(vec![ready()]).await;
    let lab = Lab::new(&[("a-limited", &limited_url), ("b-other", &other)]);
    let began = Instant::now();
    let outcome = turn(&lab.runtime(PATIENT, None)).await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert!(began.elapsed() < Duration::from_secs(20));
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(lab.waits().is_empty());
}

// A turn whose own running time ends before the limit passes ends at once,
// saying so, rather than sleeping through what is left of it.
#[tokio::test]
async fn a_wait_past_the_turns_own_time_is_not_begun() {
    let (url, seen) = stub(vec![limited(429, Some(300_000)), ready()]).await;
    let lab = Lab::new(&[("box", &url)]);
    let began = Instant::now();
    let outcome =
        turn(&lab.runtime(Duration::from_secs(3_600), Some(Duration::from_secs(60)))).await;
    assert!(began.elapsed() < Duration::from_secs(20));
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    let why = outcome.failure.unwrap();
    assert!(
        why.contains("the turn's own running time ends before then"),
        "{why}"
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(lab.waits().is_empty());
}

// A limit that never passes ends the turn once it has waited as long as it may.
#[tokio::test]
async fn a_limit_that_never_passes_ends_the_turn_in_the_end() {
    let (url, _) = stub(vec![limited(429, Some(1_000))]).await;
    let lab = Lab::new(&[("box", &url)]);
    let outcome = turn(&lab.runtime(Duration::from_millis(2_500), None)).await;
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    let why = outcome.failure.unwrap();
    assert!(why.contains("the turn has waited"), "{why}");
    assert!(!lab.waits().is_empty());
}

// A server that does not answer at all is no limit to wait out: the turn says
// so at once.
#[tokio::test]
async fn a_server_that_is_not_there_is_not_waited_for() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let lab = Lab::new(&[(
        "box",
        &format!("http://127.0.0.1:{port}/v1/chat/completions"),
    )]);
    let began = Instant::now();
    let outcome = turn(&lab.runtime(PATIENT, None)).await;
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    assert!(began.elapsed() < Duration::from_secs(20));
    assert!(lab.waits().is_empty());
}

// A person who cancels a turn that waits ends it there.
#[tokio::test]
async fn a_turn_that_waits_is_cancelled_at_once() {
    let (url, _) = stub(vec![limited(429, Some(600_000)), ready()]).await;
    let lab = Lab::new(&[("box", &url)]);
    let rt = lab.runtime(Duration::from_secs(3_600), None);
    let session = rt.create_session("work").await.unwrap();
    let cancellation = Cancellation::new();
    let running = {
        let (rt, cancellation) = (Arc::clone(&rt), cancellation.clone());
        tokio::spawn(async move { rt.prompt(session, "are you ready?", cancellation).await })
    };
    while lab.waits().is_empty() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let asked = Instant::now();
    cancellation.cancel();
    let outcome = running.await.unwrap().unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Cancelled);
    assert!(asked.elapsed() < Duration::from_secs(10));
}

/// An answer saying that `left` of a limit of `limit` tokens is left, whole
/// again in `whole`.
fn leaving(limit: u64, left: u64, whole: &str) -> Reply {
    Reply {
        status: 200,
        headers: vec![
            ("x-ratelimit-limit-tokens", limit.to_string()),
            ("x-ratelimit-remaining-tokens", left.to_string()),
            ("x-ratelimit-reset-tokens", whole.to_owned()),
        ],
    }
}

// Told that a limit is spent, the next call waits for it to refill rather than
// be refused at it, and says so where the wait is long enough to be read; the
// provider is never asked for what it said it has not got.
#[tokio::test]
async fn a_call_waits_its_turn_for_a_limit_its_provider_said_is_spent() {
    // A limit that every prompt takes the whole of, so its reset is the wait.
    let (url, seen) = stub(vec![
        // Long enough that much of it is left on a machine that is busy with other things.
        leaving(100, 0, "9s"),
        leaving(100, 0, "1s"),
        leaving(100, 100, "0s"),
    ])
    .await;
    let lab = Lab::new(&[("box", &url)]);
    let rt = lab.runtime(PATIENT, None);
    for _ in 0..3 {
        assert_eq!(turn(&rt).await.outcome, LoopOutcome::TurnComplete);
    }
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3, "none was refused");
    let (first, second) = (seen[1] - seen[0], seen[2] - seen[1]);
    assert!(first >= Duration::from_millis(8_500), "{first:?}");
    assert!(second >= Duration::from_millis(500), "{second:?}");
    let waits = lab.waits();
    assert_eq!(waits.len(), 1, "a wait of a second is not told: {waits:?}");
    assert_eq!(waits[0].deployment, "box");
    assert_eq!(waits[0].error_class, RetryReason::RateLimit);
}

// A limit that would be back only much later holds no call: its provider says
// whether it takes it.
#[tokio::test]
async fn a_limit_long_in_coming_is_its_providers_to_judge() {
    let (url, seen) = stub(vec![leaving(100, 0, "6h"), ready()]).await;
    let lab = Lab::new(&[("box", &url)]);
    let rt = lab.runtime(PATIENT, None);
    let began = Instant::now();
    for _ in 0..2 {
        assert_eq!(turn(&rt).await.outcome, LoopOutcome::TurnComplete);
    }
    assert!(began.elapsed() < Duration::from_secs(20));
    assert_eq!(seen.lock().unwrap().len(), 2);
    assert!(lab.waits().is_empty());
}
