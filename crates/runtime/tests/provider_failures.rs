//! A provider's failure told and routed.
//!
//! Through real sessions against loopback stubs speaking the Chat
//! Completions format: each failure is named on `turn.completed`'s ending
//! by its deployment, its endpoint's host, its class and its next step; a
//! chain that fails names every attempt; and a model the server says it
//! does not have falls back, holds its deployment out, and is tried again
//! once its hold has passed.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::inference::{HealthState, RetryReason};
use oath_core::session::{LoopOutcome, TurnEnding};
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("work")).unwrap();
        std::fs::create_dir_all(dir.path().join("config")).unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    /// The person's `models.toml`: one model, `box`, served by each of
    /// `deployments`, a name and its endpoint, in order.
    fn deployments(&self, deployments: &[(&str, &str)]) {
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
        std::fs::write(self.dir.path().join("config").join("models.toml"), text).unwrap();
    }

    fn runtime(&self) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(self.dir.path().join("work"), ModelSource::Configured)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_extension_directories(ExtensionDirectories {
                system: None,
                user: Some(self.dir.path().join("config")),
                project: false,
            })
            // A retry waits nothing here, so a chain runs at once.
            .with_retry_timing(oath_runtime::live::RetryTiming {
                backoff: [Duration::ZERO; 2],
                longest_wait: Duration::from_secs(30),
            });
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
    }

    /// The last turn's ending, as `turn.completed` recorded it.
    fn ending(&self) -> TurnEnding {
        self.events()
            .iter()
            .rev()
            .find_map(|e| match &e.payload {
                DomainEvent::TurnCompleted(done) => Some(done.clone()),
                _ => None,
            })
            .expect("a turn ended")
            .ending
            .expect("an ending")
    }
}

async fn turn(rt: &InProcessSessionRuntime) -> oath_runtime::TurnOutcome {
    let session = rt.create_session("work").await.unwrap();
    rt.prompt(session, "are you ready?", Cancellation::new())
        .await
        .unwrap()
}

/// A loopback server answering every request with `status` and `body`, and
/// counting what it was sent.
async fn stub(status: u16, body: Value) -> (String, Arc<Mutex<usize>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().unwrap()
    );
    let seen = Arc::new(Mutex::new(0));
    let count = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let count = Arc::clone(&count);
            let body = body.to_string();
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
                *count.lock().unwrap() += 1;
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (url, seen)
}

/// A Chat Completions answer of `text`, reporting no usage.
fn answer(text: &str) -> Value {
    json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": text },
            "finish_reason": "stop"
        }]
    })
}

/// A loopback port nothing listens on.
fn closed_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A loopback server presenting a certificate for `127.0.0.1` no store
/// trusts.
async fn untrusted_tls() -> u16 {
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(socket).await;
            });
        }
    });
    port
}

// Against stubs that refuse the connection, present a bad certificate, answer
// `401` with and without the provider's error, `402`, `404` for the model,
// `413`, `429` and `500`, each failure names the deployment, the endpoint's
// host, a class and the next step, on the record every client reads.
#[tokio::test]
async fn each_provider_failure_names_its_deployment_host_class_and_next_step() {
    let error = |message: &str| json!({ "error": { "message": message } });
    let cases: Vec<(String, RetryReason, &str, &str)> = vec![
        (
            format!("http://127.0.0.1:{}/v1/chat/completions", closed_port()),
            RetryReason::Network,
            "the connection was refused",
            "is the server running? `oath model probe box`",
        ),
        (
            format!(
                "https://127.0.0.1:{}/v1/chat/completions",
                untrusted_tls().await
            ),
            RetryReason::Network,
            "the certificate was not accepted",
            "is the server running? `oath model probe box`",
        ),
        (
            stub(401, error("invalid api key")).await.0,
            RetryReason::Authentication,
            "invalid api key",
            "check the key: `oath model key status`",
        ),
        (
            stub(401, json!({})).await.0,
            RetryReason::Authentication,
            "a proxy between here and the endpoint may be removing the credential",
            "check the key: `oath model key status`",
        ),
        (
            stub(402, error("payment required")).await.0,
            RetryReason::Authorization,
            "payment required",
            "the account cannot use this model or has no credit",
        ),
        (
            stub(404, error("model 'box' not found")).await.0,
            RetryReason::NotFound,
            "model 'box' not found",
            "the provider does not serve `box` at `127.0.0.1`: `oath model discover box`",
        ),
        (
            stub(413, error("request entity too large")).await.0,
            RetryReason::InvalidRequest,
            "request entity too large",
            "the provider refused the request as malformed",
        ),
        (
            stub(429, error("slow down")).await.0,
            RetryReason::RateLimit,
            "slow down",
            "wait, or add a deployment to fall back to",
        ),
        (
            stub(500, error("it broke")).await.0,
            RetryReason::ProviderInternal,
            "it broke",
            "the provider failed on its side",
        ),
    ];
    for (endpoint, class, said, next) in cases {
        let lab = Lab::new();
        lab.deployments(&[("box", &endpoint)]);
        let outcome = turn(&lab.runtime()).await;
        assert_eq!(outcome.outcome, LoopOutcome::Failed, "{endpoint}");
        let ending = lab.ending();
        assert!(!ending.attempts.is_empty(), "{class:?}");
        for attempt in &ending.attempts {
            assert_eq!(attempt.deployment, "box");
            assert_eq!(attempt.endpoint_host.as_deref(), Some("127.0.0.1"));
            assert_eq!(attempt.error_class, class);
        }
        let last = ending.attempts.last().unwrap();
        assert!(
            last.message.as_deref().unwrap_or_default().contains(said),
            "{class:?}: {:?}",
            last.message
        );
        assert!(
            ending
                .detail
                .starts_with("the provider failed on box (127.0.0.1): "),
            "{}",
            ending.detail
        );
        assert!(
            ending.detail.contains(said) && ending.detail.contains(next),
            "{class:?}: {}",
            ending.detail
        );
        assert_eq!(
            outcome.failure.as_deref(),
            Some(ending.detail.as_str()),
            "the in-process command says what every client is sent"
        );
        assert!(!ending.detail.contains("/v1/chat/completions"));
    }
}

// A chain that fails names every attempt, not its last: the primary's rejected
// credential, then the fallback's rate limit, whose retry its cooldown refuses.
#[tokio::test]
async fn a_chain_failing_on_its_primarys_credential_and_its_fallbacks_rate_names_both() {
    let lab = Lab::new();
    let (primary, _) = stub(401, json!({ "error": { "message": "bad key" } })).await;
    let (fallback, _) = stub(429, json!({ "error": { "message": "slow down" } })).await;
    lab.deployments(&[("a-primary", &primary), ("b-fallback", &fallback)]);
    let outcome = turn(&lab.runtime()).await;
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    let ending = lab.ending();
    let tried: Vec<(&str, RetryReason)> = ending
        .attempts
        .iter()
        .map(|a| (a.deployment.as_str(), a.error_class))
        .collect();
    assert_eq!(
        tried,
        [
            ("a-primary", RetryReason::Authentication),
            ("b-fallback", RetryReason::RateLimit),
        ]
    );
    assert!(
        ending.detail.contains(
            "tried, in order: a-primary (127.0.0.1) AUTHENTICATION, b-fallback (127.0.0.1) \
             RATE_LIMIT"
        ),
        "{}",
        ending.detail
    );
    assert!(
        ending
            .detail
            .starts_with("the provider failed on b-fallback (127.0.0.1): slow down (429); wait"),
        "{}",
        ending.detail
    );
}

// A model the server says it does not have falls back at once, never retried on
// its route; the deployment's circuit opens, recorded with the class, so the
// next turn goes straight to the fallback; once the hold has passed, one trial
// reaches it again.
#[tokio::test]
async fn a_missing_model_falls_back_and_its_deployment_is_tried_again_after_its_hold() {
    let lab = Lab::new();
    let (missing, asked) = stub(404, json!({ "error": "model 'box' not found" })).await;
    let (serving, _) = stub(200, answer("ready")).await;
    lab.deployments(&[("missing", &missing), ("serving", &serving)]);
    let rt = lab.runtime();
    let outcome = turn(&rt).await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(outcome.assistant_message.as_deref(), Some("ready"));
    assert_eq!(*asked.lock().unwrap(), 1, "never retried on its route");
    let changed: Vec<_> = lab
        .events()
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::DeploymentHealthChanged(changed) => Some(changed.clone()),
            _ => None,
        })
        .filter(|changed| changed.to == HealthState::OpenCircuit)
        .collect();
    assert_eq!(changed.len(), 1, "{changed:?}");
    assert_eq!(changed[0].error_class, Some(RetryReason::NotFound));

    let outcome = turn(&rt).await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(*asked.lock().unwrap(), 1, "held out within its hold");

    lab.clock
        .advance(oath_inference::health::NOT_FOUND_HOLD + Duration::from_secs(1));
    let outcome = turn(&rt).await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(
        *asked.lock().unwrap(),
        2,
        "one trial once its hold had passed"
    );
}
