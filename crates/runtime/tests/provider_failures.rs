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

/// A key of no shape the secret gate's patterns know, which the host's
/// resolver hands out from the environment.
const PLAIN: &str = "plainwords4wren9harbor";

/// A key shaped as Anthropic's, which the patterns know, never sent.
const SHAPED: &str = "sk-ant-api03-wordsQ7w9e2r4t6y8u0i1o3p5a7s9d2f4g6h8j0k2";

/// The variable [`PLAIN`]'s binding names.
const VARIABLE: &str = "OATH_PROVIDER_WORDS_KEY";

/// A keyring holding nothing, so no test reaches the person's.
#[derive(Debug)]
struct NoKeyring;

impl oath_execution::credential::Keyring for NoKeyring {
    fn get(
        &self,
        _service: &str,
        _account: &str,
    ) -> Result<Option<oath_execution::credential::Secret>, String> {
        Ok(None)
    }
}

/// An environment holding [`PLAIN`] as [`VARIABLE`], and nothing else.
#[derive(Debug)]
struct HandsOut;

impl oath_execution::credential::Environment for HandsOut {
    fn get(&self, variable: &str) -> Option<oath_execution::credential::Secret> {
        (variable == VARIABLE).then(|| oath_execution::credential::Secret::new(PLAIN.to_owned()))
    }
}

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

    /// The person's files: one model, `box`, served by `box` at
    /// `endpoint`, its key the binding `box-key` reads from
    /// [`VARIABLE`].
    fn keyed(&self, endpoint: &str) {
        std::fs::write(
            self.dir.path().join("config").join("models.toml"),
            format!(
                "schema_version = 1\n[models.box]\nfamily = \"box\"\nversion = \"1\"\n\
                 context_limit = 128000\noutput_limit = 4096\ntools = true\n\
                 [deployments.box]\nmodel = \"box\"\nprovider = \"openai_compatible\"\n\
                 provider_model = \"box\"\nendpoint = \"{endpoint}\"\nlocal_network = true\n\
                 credential = \"box-key\"\n"
            ),
        )
        .unwrap();
        std::fs::write(
            self.dir.path().join("config").join("credentials.toml"),
            format!(
                "schema_version = 1\n[credentials.box-key]\ndeployment = \"box\"\n\
                 environment = \"{VARIABLE}\"\n"
            ),
        )
        .unwrap();
    }

    /// A runtime whose credentials the host's own resolver hands out, from
    /// an environment holding [`PLAIN`] alone and no keyring.
    fn runtime_handing_out(&self) -> InProcessSessionRuntime {
        let resolver = oath_execution::credential::HostCredentialResolver::new(
            Arc::new(NoKeyring),
            Arc::new(HandsOut),
        );
        InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            self.config(),
            Arc::new(resolver),
        )
        .unwrap()
    }

    fn runtime(&self) -> InProcessSessionRuntime {
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            self.config(),
        )
        .unwrap()
    }

    fn config(&self) -> RuntimeConfig {
        RuntimeConfig::new(self.dir.path().join("work"), ModelSource::Configured)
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
                // A test waits for no limit to pass.
                patience: Some(std::time::Duration::ZERO),
            })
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
    answering(status, "application/json", body.to_string()).await
}

/// A loopback server answering every request with `status` and `body` of
/// `kind`, and counting what it was sent.
async fn answering(status: u16, kind: &'static str, body: String) -> (String, Arc<Mutex<usize>>) {
    replying(vec![(None, status, kind, body)]).await
}

/// A reply: the words a request must hold for it, where it is not for
/// every request, its status, its content type and its body.
type Reply = (Option<&'static str>, u16, &'static str, String);

/// A loopback server answering each request with the first of `replies`
/// for it, and counting what it was sent.
async fn replying(replies: Vec<Reply>) -> (String, Arc<Mutex<usize>>) {
    let replies = Arc::new(replies);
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
                let asked = String::from_utf8_lossy(&raw);
                let Some((_, status, kind, body)) = replies
                    .iter()
                    .find(|(when, ..)| when.is_none_or(|words| asked.contains(words)))
                else {
                    return;
                };
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: {kind}\r\n\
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
            "check the credential: `oath model key status`",
        ),
        (
            stub(401, json!({})).await.0,
            RetryReason::Authentication,
            "a proxy between here and the endpoint may be removing the credential",
            "check the credential: `oath model key status`",
        ),
        (
            stub(402, error("payment required")).await.0,
            RetryReason::Billing,
            "payment required",
            "the account is out of credit or at a limit on its spending",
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

// ("mark that one unhealthy"): an account the provider says cannot pay, a
// `402`, falls back at once, and its deployment is held out: the next turn's
// route excludes it, saying why, and once the hold has passed it is tried once,
// since a person adds credit without telling the host.
#[tokio::test]
async fn a_refused_payment_falls_back_and_its_deployment_is_tried_again_after_its_hold() {
    let lab = Lab::new();
    let (unpaid, asked) = stub(402, json!({ "error": { "message": "payment required" } })).await;
    let (serving, _) = stub(200, answer("ready")).await;
    // Routed in their names' order, the unpaid first.
    lab.deployments(&[("a-unpaid", &unpaid), ("b-serving", &serving)]);
    let rt = lab.runtime();
    for _ in 0..2 {
        let outcome = turn(&rt).await;
        assert_eq!(
            outcome.outcome,
            LoopOutcome::TurnComplete,
            "{:?}",
            outcome.failure
        );
        assert_eq!(outcome.assistant_message.as_deref(), Some("ready"));
    }
    assert_eq!(*asked.lock().unwrap(), 1, "held out within its hold");
    let unpaid_id =
        oath_store::repository::catalog::find_deployment(&lab.db.reader().unwrap(), "a-unpaid")
            .unwrap()
            .unwrap()
            .id;
    let routes: Vec<oath_core::inference::RouteDecision> = lab
        .events()
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::RouteSelected(r) => Some(r.route_decision_id),
            _ => None,
        })
        .map(|id| {
            oath_store::repository::inference::get_route(&lab.db.reader().unwrap(), id)
                .unwrap()
                .unwrap()
        })
        .collect();
    let last = routes.last().expect("the second turn was routed");
    assert!(
        last.exclusions
            .iter()
            .any(|e| e.deployment_id == unpaid_id && e.reason.contains("out of credit")),
        "{:?}",
        last.exclusions
    );
    lab.clock
        .advance(oath_inference::health::BILLING_HOLD + Duration::from_secs(1));
    turn(&rt).await;
    assert_eq!(*asked.lock().unwrap(), 2, "one trial once it had passed");
}

// Finding: a provider's words echoing the key it was sent, one of no shape a
// pattern knows that the host's resolver handed out, and naming another the
// patterns know, reach neither the turn's ending, its attempts, its outcome nor
// any event: refused as the stream opens, and failed in a frame of a stream
// begun.
#[tokio::test]
async fn a_key_the_provider_echoes_reaches_no_ending_outcome_or_event() {
    let words = format!("the key {PLAIN} is refused here; {SHAPED} was revoked");
    let refused = json!({ "error": { "message": words } }).to_string();
    let framed = format!(
        "data: {}\n\n",
        json!({ "error": { "message": words, "code": 401 } })
    );
    for (status, kind, body) in [
        (401, "application/json", refused),
        (200, "text/event-stream", framed),
    ] {
        let lab = Lab::new();
        let (endpoint, asked) = answering(status, kind, body).await;
        lab.keyed(&endpoint);
        let outcome = turn(&lab.runtime_handing_out()).await;
        assert_eq!(outcome.outcome, LoopOutcome::Failed, "{kind}");
        assert!(
            *asked.lock().unwrap() >= 1,
            "{kind}: the provider was asked"
        );
        let ending = lab.ending();
        let said = ending
            .attempts
            .last()
            .and_then(|a| a.message.clone())
            .unwrap_or_default();
        assert!(said.contains("is refused here"), "{kind}: {said}");
        let ledger: String = lab
            .events()
            .iter()
            .map(|e| serde_json::to_string(&e.payload).unwrap())
            .collect();
        for (what, text) in [
            ("the ending", ending.detail.as_str()),
            ("the attempt", said.as_str()),
            (
                "the outcome",
                outcome.failure.as_deref().unwrap_or_default(),
            ),
            ("the ledger", ledger.as_str()),
        ] {
            for key in [PLAIN, SHAPED, "4wren9harbor", "s9d2f4g6h8j0k2"] {
                assert!(!text.contains(key), "{kind}: {key} reached {what}: {text}");
            }
        }
        assert!(
            outcome
                .failure
                .as_deref()
                .unwrap_or_default()
                .contains("[secret redacted]"),
            "{kind}: the handed-out key is said to be withheld: {:?}",
            outcome.failure
        );
    }
}

// A probe's failure, refused at its basic call or ended there by a refused
// credential, and what each check saw, reach neither what the person is told
// nor any event with a key the provider echoed.
#[tokio::test]
async fn a_key_the_provider_echoes_reaches_no_probes_words_or_event() {
    let words = format!("the key {PLAIN} is refused here; {SHAPED} was revoked");
    let refusal = |status: u16| {
        (
            None,
            status,
            "application/json",
            json!({ "error": { "message": words } }).to_string(),
        )
    };
    let ready = (
        Some("Reply with the single word READY."),
        200,
        "application/json",
        answer("READY").to_string(),
    );
    let window = (
        Some("Remember this word:"),
        200,
        "application/json",
        answer("READY").to_string(),
    );
    for (replies, said) in [
        // Refused as a request: the basic check failed.
        (vec![refusal(400)], "the basic check failed"),
        // A refused credential concludes nothing.
        (vec![refusal(401)], "could not be concluded"),
        // Answered, then every other check refused, the window answered:
        // what each check saw.
        (vec![ready, window, refusal(400)], ""),
    ] {
        let lab = Lab::new();
        let (endpoint, _) = replying(replies).await;
        lab.keyed(&endpoint);
        let rt = lab.runtime_handing_out();
        let told = match rt.probe(oath_core::principal::LOCAL_USER, "box").await {
            Ok(probed) => {
                assert!(said.is_empty(), "{said}: {:?}", probed.report);
                let seen: Vec<String> = probed
                    .report
                    .checks
                    .iter()
                    .map(|c| c.detail.clone())
                    .collect();
                assert!(
                    seen.iter().any(|d| d.contains("is refused here")),
                    "{seen:?}"
                );
                seen.join("\n")
            }
            Err(error) => {
                let told = error.to_string();
                assert!(told.contains(said) && !said.is_empty(), "{told}");
                told
            }
        };
        let ledger: String = lab
            .events()
            .iter()
            .map(|e| serde_json::to_string(&e.payload).unwrap())
            .collect();
        for (what, text) in [("what is told", &told), ("the ledger", &ledger)] {
            for key in [PLAIN, "4wren9harbor", SHAPED] {
                assert!(!text.contains(key), "{key} reached {what}: {text}");
            }
        }
    }
}
