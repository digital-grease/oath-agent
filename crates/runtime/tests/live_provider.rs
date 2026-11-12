//! A turn through the first live provider adapter.
//!
//! Acceptance: "a live provider answers a turn, with its credential resolved by
//! the broker rather than read by the session worker."
//!
//! In CI the provider is a loopback server speaking the Messages API, and these
//! tests show the wiring: the runtime builds the adapter from host
//! configuration, the credential is resolved per call and reaches the request
//! header, the route decision names the binding, and the material appears
//! nowhere the host keeps anything. The last test is the same turn against the
//! real API, ignored by default and run by hand.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use oath_core::event::{DomainEvent, GlobalSeq};
use oath_core::ids::{CredentialBindingId, SessionId};
use oath_core::inference::{Modality, ModelConstraints, ReasoningIntensity};
use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_inference::anthropic::{AnthropicDeployment, DEFAULT_ENDPOINT};
use oath_inference::credential::{
    CredentialBinding, CredentialError, CredentialResolver, CredentialSource, Secret,
};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::inference;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const KEY: &str = "sk-ant-runtime-test-9f8e7d6c5b4a";

/// A resolver that answers with a fixed key and counts how often it is asked.
#[derive(Debug, Default)]
struct CountingResolver {
    asked: Mutex<u32>,
}

impl CredentialResolver for CountingResolver {
    fn resolve(&self, _: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        *self.asked.lock().unwrap() += 1;
        Ok(Secret::new(KEY.to_owned()))
    }
}

/// A loopback server that answers every request with `body`, and records the
/// raw bytes it was sent.
async fn serve(body: Value) -> (String, Arc<Mutex<Vec<String>>>) {
    serve_after(body, Duration::ZERO).await
}

/// As [`serve`], answering only after `delay`.
async fn serve_after(body: Value, delay: Duration) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/messages", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let body = body.clone();
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&raw);
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text[..end]
                            .lines()
                            .find_map(|l| {
                                l.to_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(str::to_owned)
                            })
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if raw.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&raw).into_owned());
                tokio::time::sleep(delay).await;
                let payload = body.to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nrequest-id: req_rt\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (url, seen)
}

fn deployment(endpoint: &str, model: &str, binding: CredentialBindingId) -> AnthropicDeployment {
    AnthropicDeployment {
        model: model.to_owned(),
        endpoint: endpoint.to_owned(),
        constraints: ModelConstraints {
            context_limit: 200_000,
            output_limit: 4_096,
            supported_modalities: vec![Modality::Text],
            supported_reasoning: vec![ReasoningIntensity::Medium],
            supports_tools: true,
            supports_structured_output: true,
            image_long_edge: None,
        },
        binding: CredentialBinding::for_provider(
            binding,
            "anthropic",
            "anthropic",
            Some("ANTHROPIC_API_KEY".into()),
        ),
        timeout: Duration::from_secs(120),
    }
}

struct Host {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    runtime: InProcessSessionRuntime,
}

fn host(deployment: AnthropicDeployment, resolver: Option<Arc<dyn CredentialResolver>>) -> Host {
    let dir = crate::scratch::tempdir().unwrap();
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let db = Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
    let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
    let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
    let artifacts: Arc<dyn ArtifactStore> = Arc::new(
        LocalCasArtifactStore::open(dir.path().join("artifacts"), Arc::clone(&db), clock.clone())
            .unwrap(),
    );
    let config = RuntimeConfig::new(&workspace, ModelSource::Anthropic(deployment))
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap();
    let runtime = match resolver {
        Some(resolver) => InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&db),
            Arc::clone(&writer),
            artifacts,
            clock,
            config,
            resolver,
        ),
        None => InProcessSessionRuntime::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            artifacts,
            clock,
            config,
        ),
    }
    .unwrap();
    Host {
        dir,
        db,
        writer,
        runtime,
    }
}

async fn one_turn(host: &Host, prompt: &str) -> (SessionId, oath_runtime::TurnOutcome) {
    let session = host
        .runtime
        .create_session("answer one question")
        .await
        .unwrap();
    let outcome = host
        .runtime
        .prompt(session, prompt, Cancellation::new())
        .await
        .unwrap();
    (session, outcome)
}

/// Every byte the host keeps, under its data directory.
fn everything_kept(root: &std::path::Path) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                bytes.extend(std::fs::read(&path).unwrap_or_default());
            }
        }
    }
    bytes
}

#[tokio::test]
async fn a_turn_is_answered_through_the_live_adapter_with_a_brokered_credential() {
    let (url, seen) = serve(json!({
        "id": "msg_rt",
        "type": "message",
        "role": "assistant",
        "content": [{ "type": "text", "text": "ready" }],
        "stop_reason": "end_turn",
        "usage": { "input_tokens": 50, "output_tokens": 1 }
    }))
    .await;
    let binding = CredentialBindingId::generate();
    let resolver = Arc::new(CountingResolver::default());
    let host = host(
        deployment(&url, "claude-test-model", binding),
        Some(resolver.clone() as Arc<dyn CredentialResolver>),
    );
    let (_, outcome) = one_turn(&host, "are you ready?").await;

    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(outcome.assistant_message.as_deref(), Some("ready"));

    // Resolved by the resolver at the call, and sent in the header.
    assert_eq!(*resolver.asked.lock().unwrap(), 1);
    let request = &seen.lock().unwrap()[0];
    assert!(
        request
            .to_lowercase()
            .contains(&format!("x-api-key: {KEY}").to_lowercase())
    );

    // The route decision names the binding, never the material.
    let events = oath_store::SqliteEventStore::from_writer(&host.writer)
        .read(&EventQuery::after(GlobalSeq::new(0)))
        .unwrap();
    let route_id = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::RouteSelected(r) => Some(r.route_decision_id),
            _ => None,
        })
        .unwrap();
    let route = inference::get_route(&host.db.reader().unwrap(), route_id)
        .unwrap()
        .unwrap();
    assert_eq!(route.selected_credential_binding_id, Some(binding));

    // Invariant 5: the material is in no event, no row, no artifact and no file
    // the host keeps.
    let kept = everything_kept(host.dir.path());
    assert!(
        !kept.windows(KEY.len()).any(|w| w == KEY.as_bytes()),
        "the credential was persisted"
    );
}

#[tokio::test]
async fn a_credential_that_cannot_be_resolved_fails_the_turn_and_sends_nothing() {
    #[derive(Debug)]
    struct Nothing;
    impl CredentialResolver for Nothing {
        fn resolve(
            &self,
            name: &str,
            sources: &[CredentialSource],
        ) -> Result<Secret, CredentialError> {
            Err(CredentialError::NotFound {
                binding: name.to_owned(),
                sources: sources.len(),
            })
        }
    }
    let (url, seen) = serve(json!({})).await;
    let host = host(
        deployment(&url, "claude-test-model", CredentialBindingId::generate()),
        Some(Arc::new(Nothing)),
    );
    let (_, outcome) = one_turn(&host, "are you ready?").await;
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    let failure = outcome.failure.unwrap_or_default();
    // Told in its class's next step.
    assert!(failure.contains("check the key"), "{failure}");
    assert!(seen.lock().unwrap().is_empty(), "nothing left the host");
}

fn invocations(host: &Host) -> Vec<oath_core::inference::InferenceInvocation> {
    oath_store::SqliteEventStore::from_writer(&host.writer)
        .read(&EventQuery::after(GlobalSeq::new(0)))
        .unwrap()
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::InferenceInvocationStarted(s) => Some(s.invocation_id),
            _ => None,
        })
        .map(|id| {
            inference::get_invocation(&host.db.reader().unwrap(), id)
                .unwrap()
                .unwrap()
        })
        .collect()
}

#[tokio::test]
async fn a_cancellation_during_a_live_call_abandons_it_and_records_it_cancelled() {
    // The call in flight is abandoned and the provider asked to stop; the turn
    // does not wait for the answer, and nothing that arrives later is treated
    // as final.
    let (url, _) = serve_after(
        json!({
            "id": "msg_late",
            "type": "message",
            "role": "assistant",
            "content": [{ "type": "text", "text": "too late" }],
            "stop_reason": "end_turn",
            "usage": { "input_tokens": 50, "output_tokens": 2 }
        }),
        Duration::from_secs(30),
    )
    .await;
    let host = host(
        deployment(&url, "claude-test-model", CredentialBindingId::generate()),
        Some(Arc::new(CountingResolver::default())),
    );
    let session = host.runtime.create_session("answer slowly").await.unwrap();
    let cancellation = Cancellation::new();
    let raise = cancellation.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        raise.cancel();
    });
    let outcome = tokio::time::timeout(
        Duration::from_secs(10),
        host.runtime.prompt(session, "take your time", cancellation),
    )
    .await
    .expect("the turn stopped promptly, not when the provider answered")
    .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Cancelled);
    assert_eq!(
        outcome.assistant_message, None,
        "the late answer is not final"
    );
    let invocation = &invocations(&host)[0];
    assert_eq!(
        invocation.status,
        oath_core::inference::InvocationStatus::Cancelled
    );
}

#[tokio::test]
async fn tokens_billed_for_a_refused_answer_are_accounted_for() {
    // A 200 response stopped at the context window was billed, and the failed
    // invocation records what it cost rather than zero.
    let (url, _) = serve(json!({
        "id": "msg_full",
        "type": "message",
        "role": "assistant",
        "content": [{ "type": "text", "text": "partial" }],
        "stop_reason": "model_context_window_exceeded",
        "usage": { "input_tokens": 1234, "output_tokens": 56 }
    }))
    .await;
    let host = host(
        deployment(&url, "claude-test-model", CredentialBindingId::generate()),
        Some(Arc::new(CountingResolver::default())),
    );
    let (_, outcome) = one_turn(&host, "fill the window").await;
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    let first = &invocations(&host)[0];
    assert_eq!(first.status, oath_core::inference::InvocationStatus::Failed);
    assert_eq!(first.usage.input_tokens, 1234);
    assert_eq!(first.usage.output_tokens, 56);
    assert!(first.usage.provider_reported);
}

/// The acceptance criterion, against the real API. Ignored by default.
///
/// Run with `OATH_LIVE_ANTHROPIC_MODEL=<model> cargo test -p oath-runtime
/// --test integration live_provider::live -- --ignored`, with the key in the keyring entry
/// `oath`/`anthropic` or in `ANTHROPIC_API_KEY`. The host's own resolver reads
/// it; this test never sees it.
#[tokio::test]
#[ignore = "calls the live Anthropic API; run by hand with a key and a model"]
async fn live_a_provider_answers_a_turn() {
    let model = std::env::var("OATH_LIVE_ANTHROPIC_MODEL")
        .expect("set OATH_LIVE_ANTHROPIC_MODEL to the model to call");
    let binding = CredentialBindingId::generate();
    let host = host(deployment(DEFAULT_ENDPOINT, &model, binding), None);
    let (_, outcome) = one_turn(&host, "Reply with the single word: ready").await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert!(
        outcome
            .assistant_message
            .as_deref()
            .is_some_and(|m| !m.trim().is_empty()),
        "{outcome:?}"
    );
}
