//! What a call is expected to send, where being a little wrong would matter.
//!
//! Through real sessions against a loopback stub speaking the Messages format
//! and its way to count a prompt: the provider is asked to count one near a
//! ceiling, a window or a dearer price, and no other; what it counts decides;
//! a prompt it counts past the window is never sent; and a person is told once
//! before a call costs what a long prompt does.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::inference::ServingNote;
use oath_core::session::LoopOutcome;
use oath_core::time::SystemClock;
use oath_inference::credential::{CredentialError, CredentialResolver, CredentialSource, Secret};
use oath_runtime::extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug)]
struct Key;

impl CredentialResolver for Key {
    fn resolve(&self, _: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        Ok(Secret::new("sk-count-test".to_owned()))
    }
}

/// Which of the provider's two ways a request was sent, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    ToCount,
    ToAnswer,
}

/// A loopback server that counts each prompt at the next of `counts`, the last
/// again once they run out, and answers each call `ready`, its prompt `used`
/// tokens.
async fn stub(counts: Vec<u64>, used: u64) -> (String, Arc<Mutex<Vec<Asked>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/messages", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let counts = Arc::new(Mutex::new(VecDeque::from(counts)));
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let (log, counts) = (Arc::clone(&log), Arc::clone(&counts));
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
                let counting =
                    String::from_utf8_lossy(&raw).starts_with("POST /v1/messages/count_tokens ");
                log.lock().unwrap().push(if counting {
                    Asked::ToCount
                } else {
                    Asked::ToAnswer
                });
                let body = if counting {
                    let mut counts = counts.lock().unwrap();
                    let count = if counts.len() > 1 {
                        counts.pop_front()
                    } else {
                        counts.front().copied()
                    };
                    json!({ "input_tokens": count.unwrap() })
                } else {
                    json!({
                        "id": "msg_1", "type": "message", "role": "assistant",
                        "model": "live", "stop_reason": "end_turn", "stop_sequence": null,
                        "content": [{ "type": "text", "text": "ready" }],
                        "usage": { "input_tokens": used, "output_tokens": 10 }
                    })
                }
                .to_string();
                let _ = socket
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                             content-length: {}\r\nconnection: close\r\n\r\n{body}",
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
    rt: InProcessSessionRuntime,
    writer: Arc<EventWriter>,
    seen: Arc<Mutex<Vec<Asked>>>,
    _dir: crate::scratch::Scratch,
}

impl Lab {
    /// A host whose one deployment is priced by `pricing`, its provider
    /// counting `counts` and then answering, a turn held to `ceiling` input
    /// tokens where it is.
    async fn new(pricing: &str, counts: Vec<u64>, used: u64, ceiling: Option<u64>) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let (folder, config) = (dir.path().join("work"), dir.path().join("config"));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::create_dir_all(&config).unwrap();
        let (url, seen) = stub(counts, used).await;
        std::fs::write(
            config.join("models.toml"),
            format!(
                "schema_version = 1\n[models.live]\nfamily = \"live\"\nversion = \"1\"\n\
                 context_limit = 200000\noutput_limit = 4096\ntools = true\n\
                 [deployments.live]\nmodel = \"live\"\nprovider = \"anthropic\"\n\
                 provider_model = \"live\"\nendpoint = \"{url}\"\ncredential = \"key\"\n\
                 {pricing}\n"
            ),
        )
        .unwrap();
        std::fs::write(
            config.join("credentials.toml"),
            "schema_version = 1\n[credentials.key]\ndeployment = \"live\"\n\
             keyring = { service = \"oath\", account = \"live\" }\n",
        )
        .unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(SystemClock);
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        let config = RuntimeConfig::new(folder, ModelSource::Configured)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_extension_directories(ExtensionDirectories {
                system: None,
                user: Some(config),
                project: false,
            });
        config
            .held
            .take(|held| held.limits.resources.max_input_tokens = ceiling);
        let rt = InProcessSessionRuntime::with_credential_resolver(
            db,
            Arc::clone(&writer),
            artifacts,
            clock,
            config,
            Arc::new(Key),
        )
        .unwrap();
        Self {
            rt,
            writer,
            seen,
            _dir: dir,
        }
    }

    fn events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
    }

    fn asked(&self) -> Vec<Asked> {
        self.seen.lock().unwrap().clone()
    }

    /// What each call was admitted to send.
    fn admitted(&self) -> Vec<u64> {
        self.events()
            .into_iter()
            .filter_map(|event| match event.payload {
                DomainEvent::InferenceInvocationStarted(started) => {
                    Some(started.admitted.unwrap().input_tokens)
                }
                _ => None,
            })
            .collect()
    }
}

async fn turns(lab: &Lab, count: usize) -> Vec<oath_runtime::TurnOutcome> {
    let session = lab.rt.create_session("work").await.unwrap();
    let mut out = Vec::new();
    for _ in 0..count {
        out.push(
            lab.rt
                .prompt(session, "are you ready?", Cancellation::new())
                .await
                .unwrap(),
        );
    }
    out
}

const FLAT: &str = "pricing = { input = 1.0, output = 2.0 }";

/// What the host expects its first prompt to send, which nothing counts: the
/// line the other tests are drawn beside.
async fn expected() -> u64 {
    let lab = Lab::new(FLAT, vec![1], 5_000, None).await;
    assert_eq!(turns(&lab, 1).await[0].outcome, LoopOutcome::TurnComplete);
    assert_eq!(
        lab.asked(),
        [Asked::ToAnswer],
        "nothing near is not counted"
    );
    lab.admitted()[0]
}

// Near a ceiling the provider's count decides, not the host's estimate: a turn
// the estimate would refuse goes, and one the count refuses never does.
#[tokio::test]
async fn near_a_ceiling_the_providers_count_decides() {
    let expected = expected().await;
    let ceiling = Some(expected - 1);
    let lab = Lab::new(FLAT, vec![expected / 2], expected / 2, ceiling).await;
    let outcome = &turns(&lab, 1).await[0];
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(lab.asked(), [Asked::ToCount, Asked::ToAnswer]);
    assert_eq!(lab.admitted(), [expected / 2]);

    let lab = Lab::new(FLAT, vec![expected], expected, ceiling).await;
    let outcome = &turns(&lab, 1).await[0];
    assert_ne!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(lab.asked(), [Asked::ToCount], "never sent");
}

// A prompt its provider counts past the window is compacted before it is sent,
// not sent to be refused.
#[tokio::test]
async fn a_prompt_counted_past_its_window_is_never_sent() {
    let over = expected().await;
    let long = format!(
        "pricing = {{ input = 1.0, output = 2.0, long_over = {over}, long_input = 2.0, \
         long_output = 3.0 }}"
    );
    let lab = Lab::new(&long, vec![300_000, 5_000], 5_000, None).await;
    let outcome = &turns(&lab, 1).await[0];
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let asked = lab.asked();
    assert_eq!(asked[0], Asked::ToCount);
    assert_eq!(
        asked.iter().filter(|a| **a == Asked::ToAnswer).count(),
        1,
        "{asked:?}"
    );
    assert_eq!(asked.last(), Some(&Asked::ToAnswer));
}

// Before a call costs what a long prompt does its person is told, once for as
// long as it stays so; and it is priced as what it is.
#[tokio::test]
async fn a_person_is_told_once_before_a_long_prompt_costs_more() {
    let over = expected().await / 2;
    let long = format!(
        "pricing = {{ input = 1.0, output = 2.0, long_over = {over}, long_input = 2.0, \
         long_output = 3.0 }}"
    );
    let lab = Lab::new(&long, vec![1], over + 1, None).await;
    for outcome in turns(&lab, 2).await {
        assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    }
    let events = lab.events();
    let at = |wanted: fn(&DomainEvent) -> bool| {
        events
            .iter()
            .enumerate()
            .filter(|(_, event)| wanted(&event.payload))
            .map(|(at, _)| at)
            .collect::<Vec<_>>()
    };
    let told = at(|event| {
        matches!(
            event,
            DomainEvent::InferenceNoted(noted)
                if noted.deployment == "live"
                    && matches!(noted.note, ServingNote::LongPrompt { .. })
        )
    });
    let answered = at(|event| matches!(event, DomainEvent::InferenceInvocationCompleted(_)));
    assert_eq!(told.len(), 1, "once");
    assert_eq!(answered.len(), 2);
    assert!(told[0] < answered[0], "before it is spent");
    let DomainEvent::InferenceInvocationCompleted(first) = &events[answered[0]].payload else {
        unreachable!()
    };
    assert_eq!(first.usage.cost_micros, Some((over + 1) * 2 + 10 * 3));
}
