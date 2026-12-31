//! Deployments on a person's ChatGPT plan, declared and routed.
//!
//! The account is kept in a test's own state directory, renewed at a fake
//! issuer, and the plan route is a loopback server; nothing reaches OpenAI.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::inference::{CostSource, HealthState};
use oath_core::secret::Secret;
use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_execution::account::{
    AccountKeyring, AccountRecord, AccountStore, AccountTokens, RECORD_VERSION, StateDirectory,
    TokenPlace,
};
use oath_execution::credential::Keyring;
use oath_inference::chatgpt::Issuer;
use oath_inference::chatgpt::testing::FakeIssuer;
use oath_inference::credential::{CredentialError, CredentialResolver, CredentialSource};
use oath_runtime::eval::mining::{AgentBound, EvalBudget};
use oath_runtime::extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, PlanIssuer, RuntimeConfig, RuntimeError,
    SessionRuntime, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::inference;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ACCESS: &str = "access-plan-0123456789";
const KEY: &str = "sk-openai-paid-0123456789";

#[derive(Debug, Default)]
pub(crate) struct MemoryKeyring(Mutex<HashMap<String, String>>);

impl Keyring for MemoryKeyring {
    fn get(&self, _service: &str, account: &str) -> Result<Option<Secret>, String> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(account)
            .cloned()
            .map(Secret::new))
    }
}

impl AccountKeyring for MemoryKeyring {
    fn set(&self, _service: &str, account: &str, material: &Secret) -> Result<(), String> {
        self.0
            .lock()
            .unwrap()
            .insert(account.to_owned(), material.expose_to_send().to_owned());
        Ok(())
    }

    fn delete(&self, _service: &str, account: &str) -> Result<(), String> {
        self.0.lock().unwrap().remove(account);
        Ok(())
    }
}

/// An API key for a deployment billed per token.
#[derive(Debug)]
struct Key;

impl CredentialResolver for Key {
    fn resolve(&self, _: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        Ok(Secret::new(KEY.to_owned()))
    }
}

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
    accounts: AccountStore,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("work")).unwrap();
        std::fs::create_dir_all(dir.path().join("config")).unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(
            Timestamp::from_unix_nanos(1_800_000_000_000_000_000).unwrap(),
            1_000_000,
        ));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        let accounts = AccountStore::new(
            StateDirectory::at(dir.path().join("state")),
            Arc::new(MemoryKeyring::default()),
        );
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
            accounts,
        }
    }

    fn config_dir(&self) -> PathBuf {
        self.dir.path().join("config")
    }

    /// Keep account `chatgpt`, signed in with its plan allowed, its access
    /// good for an hour.
    fn sign_in(&self) {
        let mut record = AccountRecord {
            schema_version: RECORD_VERSION,
            account: "chatgpt".into(),
            issuer: "https://auth.test".into(),
            subject: "user-test".into(),
            email: Some("person@example.com".into()),
            client_id: "oaiapp_test".into(),
            ext_agent_host_id: "urn:uuid:00000000-0000-4000-8000-000000000001".into(),
            scopes: vec!["chatgpt.tokens.use.direct".into(), "offline_access".into()],
            access_expires_at: Some(1_800_003_600),
            earliest_refresh_at: None,
            saved_at: "2027-01-15T08:00:00Z".into(),
            tokens: None,
        };
        self.accounts
            .save_anywhere(
                &mut record,
                &AccountTokens {
                    id_token: None,
                    access: Secret::new(ACCESS.into()),
                    refresh: Some(Secret::new("refresh-0".into())),
                },
                TokenPlace::Keyring,
            )
            .unwrap();
    }

    fn files(&self, models: &str, credentials: &str) {
        std::fs::write(self.config_dir().join("models.toml"), models).unwrap();
        std::fs::write(self.config_dir().join("credentials.toml"), credentials).unwrap();
    }

    fn config(&self, plan_endpoint: &str) -> RuntimeConfig {
        RuntimeConfig::new(self.dir.path().join("work"), ModelSource::Configured)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_extension_directories(ExtensionDirectories {
                system: None,
                user: Some(self.config_dir()),
                project: false,
            })
            .with_retry_timing(oath_runtime::live::RetryTiming {
                backoff: [std::time::Duration::ZERO; 2],
                longest_wait: std::time::Duration::from_secs(30),
                // A test waits for no limit to pass.
                patience: Some(std::time::Duration::ZERO),
            })
            .with_plan_issuer(PlanIssuer {
                issuer: Issuer {
                    api: plan_endpoint
                        .strip_suffix("/responses")
                        .expect("a Responses endpoint")
                        .to_owned(),
                    ..oath_inference::chatgpt::testing::issuer()
                },
                transport: Some(Arc::new(FakeIssuer::default())),
                clock: Some(self.clock.clone()),
            })
    }

    fn try_runtime(&self, config: RuntimeConfig) -> Result<InProcessSessionRuntime, RuntimeError> {
        InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
            Arc::new(Key),
        )
    }

    fn events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
    }

    fn invocations(&self) -> Vec<oath_core::inference::InferenceInvocation> {
        self.events()
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::InferenceInvocationStarted(s) => Some(s.invocation_id),
                _ => None,
            })
            .map(|id| {
                inference::get_invocation(&self.db.reader().unwrap(), id)
                    .unwrap()
                    .unwrap()
            })
            .collect()
    }
}

/// A loopback server at `path`, answering each request with the next of
/// `replies`, the last again once they run out, and keeping what it was
/// sent.
async fn server(
    path: &str,
    replies: Vec<(u16, serde_json::Value)>,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}{path}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let replies = Arc::new(Mutex::new(std::collections::VecDeque::from(replies)));
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            let (status, body) = {
                let mut replies = replies.lock().unwrap();
                if replies.len() > 1 {
                    replies.pop_front().unwrap()
                } else {
                    replies.front().cloned().unwrap()
                }
            };
            let body = body.to_string();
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
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (url, seen)
}

fn answered(text: &str) -> serde_json::Value {
    json!({
        "id": "resp_plan", "object": "response", "status": "completed",
        "output": [{ "type": "message", "role": "assistant",
                     "content": [{ "type": "output_text", "text": text }] }],
        "usage": { "input_tokens": 10, "output_tokens": 1 }
    })
}

fn limited() -> serde_json::Value {
    json!({ "error": {
        "type": "invalid_request_error",
        "code": "subscription_sharing_usage_limit_exceeded",
        "message": "limit", "param": null
    }})
}

const MODEL: &str = "schema_version = 1\n[models.gpt]\nfamily = \"gpt\"\nversion = \"1\"\n\
                     context_limit = 128000\noutput_limit = 4096\ntools = true\n";

fn plan_deployment(endpoint: &str, extra: &str) -> String {
    format!(
        "[deployments.gpt-plan]\nmodel = \"gpt\"\nprovider = \"openai\"\n\
         provider_model = \"model-plan\"\nendpoint = \"{endpoint}\"\ncredential = \"gpt-plan\"\n{extra}"
    )
}

const PLAN_BINDING: &str = "schema_version = 1\n[credentials.gpt-plan]\ndeployment = \"gpt-plan\"\n\
                            type = \"SUBSCRIPTION\"\naccount = \"chatgpt\"\n";

async fn turn(rt: &InProcessSessionRuntime, message: &str) -> oath_runtime::TurnOutcome {
    let session = rt.create_session("work").await.unwrap();
    rt.prompt(session, message, Cancellation::new())
        .await
        .unwrap()
}

// A deployment on a plan answers a turn on the plan route, its account's access
// the bearer and in no record; the call costs nothing per token and says it is
// the plan's.
#[tokio::test]
async fn a_plan_deployment_answers_a_turn_on_the_plan_route() {
    let lab = Lab::new();
    lab.sign_in();
    let (url, seen) = server("/v1/responses", vec![(200, answered("ready"))]).await;
    lab.files(
        &format!("{MODEL}{}", plan_deployment(&url, "")),
        PLAN_BINDING,
    );
    let rt = lab
        .try_runtime(lab.config(&url).with_accounts(lab.accounts.clone()))
        .unwrap();
    let outcome = turn(&rt, "are you ready?").await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );

    let request = seen.lock().unwrap()[0].clone();
    assert!(
        request
            .to_lowercase()
            .contains(&format!("authorization: bearer {ACCESS}").to_lowercase())
    );
    assert!(request.contains("\"stream\":true") && !request.contains("max_output_tokens"));
    let usage = lab.invocations()[0].usage;
    assert_eq!(
        (usage.cost_micros, usage.cost_source),
        (Some(0), Some(CostSource::Plan))
    );
    let ledger = lab
        .events()
        .iter()
        .map(|e| serde_json::to_string(&e.payload).unwrap())
        .collect::<String>();
    assert!(!ledger.contains(ACCESS), "no token is recorded");
}

// Owner: a plan's limit never moves the work to a deployment billed per token,
// however much better it scores; the paid one is never asked, the plan is
// paused, and the person is told where to manage usage.
#[tokio::test]
async fn a_plans_limit_never_moves_the_work_to_a_paid_deployment() {
    let lab = Lab::new();
    lab.sign_in();
    let (plan_url, _) = server("/v1/responses", vec![(429, limited())]).await;
    let (paid_url, paid_seen) = server("/v1/responses", vec![(200, answered("paid"))]).await;
    let paid = format!(
        "[deployments.gpt-paid]\nmodel = \"gpt\"\nprovider = \"openai\"\n\
         provider_model = \"model-paid\"\nendpoint = \"{paid_url}\"\ncredential = \"gpt-key\"\n\
         pricing = {{ input = 2.0, output = 8.0 }}\n"
    );
    lab.files(
        &format!("{MODEL}{}{paid}", plan_deployment(&plan_url, "")),
        &format!(
            "{PLAN_BINDING}[credentials.gpt-key]\ndeployment = \"gpt-paid\"\nenvironment = \"OPENAI_API_KEY\"\n"
        ),
    );
    let rt = lab
        .try_runtime(lab.config(&plan_url).with_accounts(lab.accounts.clone()))
        .unwrap();
    let outcome = turn(&rt, "are you ready?").await;
    assert_ne!(outcome.outcome, LoopOutcome::TurnComplete);
    assert!(
        paid_seen.lock().unwrap().is_empty(),
        "the paid deployment was never asked"
    );
    let failure = format!("{:?}", outcome.failure);
    assert!(
        failure.contains("https://chatgpt.com/settings/usage"),
        "{failure}"
    );
    assert!(lab.events().iter().any(|e| matches!(
        &e.payload,
        DomainEvent::DeploymentHealthChanged(changed) if changed.to == HealthState::Cooldown
    )));

    // The next turn, the plan still paused, is held off the paid one too.
    let again = turn(&rt, "and now?").await;
    assert_ne!(again.outcome, LoopOutcome::TurnComplete);
    assert!(paid_seen.lock().unwrap().is_empty());
}

// A plan serves an `openai` deployment alone, at the plan's one endpoint, with
// no price, on a host that keeps accounts; anything else refuses the host,
// naming why.
#[tokio::test]
async fn a_plan_deployment_that_breaks_a_rule_refuses_the_host() {
    let lab = Lab::new();
    let (url, _) = server("/v1/responses", vec![(200, answered("x"))]).await;
    let refused = |models: String| {
        lab.files(&models, PLAN_BINDING);
        let config = lab.config(&url).with_accounts(lab.accounts.clone());
        lab.try_runtime(config).err().map(|e| e.to_string())
    };
    let elsewhere = "http://127.0.0.1:1/v1/responses";
    assert!(
        refused(format!("{MODEL}{}", plan_deployment(elsewhere, "")))
            .is_some_and(|e| e.contains("served at")),
        "another endpoint"
    );
    assert!(
        refused(format!(
            "{MODEL}{}",
            plan_deployment(&url, "pricing = { input = 1.0, output = 1.0 }\n")
        ))
        .is_some_and(|e| e.contains("price")),
        "a price"
    );
    // A plan is asked as its account: what would be sent of neither is refused, not dropped.
    for unsent in [
        "identify = true\n",
        "headers = { OpenAI-Project = \"proj_1\" }\n",
    ] {
        assert!(
            refused(format!("{MODEL}{}", plan_deployment(&url, unsent)))
                .is_some_and(|e| e.contains("carries neither")),
            "{unsent}"
        );
    }
    // A host given no accounts is given its own (`with_host_credentials`), as
    // the host's keyring is read for a key; which is not this test's to read.
    let anthropic = format!(
        "{MODEL}[deployments.gpt-plan]\nmodel = \"gpt\"\nprovider = \"anthropic\"\n\
         provider_model = \"x\"\nendpoint = \"{url}\"\ncredential = \"gpt-plan\"\n"
    );
    assert!(
        refused(anthropic).is_some_and(|e| e.contains("openai")),
        "another provider"
    );
}

// Owner: the eval agent uses a plan deployment only when eval.toml names it,
// never choosing it as free.
#[test]
fn background_work_uses_a_plan_only_when_named_for_it() {
    let lab = Lab::new();
    lab.files(
        &format!(
            "{MODEL}{}",
            plan_deployment("https://api.openai.com/v1/responses", "")
        ),
        PLAN_BINDING,
    );
    let directories = ExtensionDirectories {
        system: None,
        user: Some(lab.config_dir()),
        project: false,
    };
    let declarations = oath_runtime::models::read_declarations(&directories).unwrap();
    let bound = AgentBound {
        calls: 8,
        input: 64_000,
        output: 4_000,
    };
    let unnamed = EvalBudget::default().agent(
        &declarations,
        0,
        bound,
        &oath_runtime::policy_files::PolicyDirectories::none(),
        Arc::new(Key),
        &directories,
    );
    assert!(unnamed.is_err(), "never chosen as free");
    let named = EvalBudget {
        monthly_micros: None,
        deployment: Some("gpt-plan".into()),
    }
    .agent(
        &declarations,
        0,
        bound,
        &oath_runtime::policy_files::PolicyDirectories::none(),
        Arc::new(Key),
        &directories,
    )
    .expect("named for the job, it serves");
    assert_eq!(named.bound_micros, 0, "a plan costs the budget nothing");
}

// A deployment is on a plan when the binding it selects is a subscription; one
// that selects a key is priced by its key, however many subscription bindings
// also name it, and an evaluation budget spent stops it.
#[test]
fn a_deployment_that_selects_a_key_is_priced_per_token() {
    let lab = Lab::new();
    lab.files(
        &format!(
            "{MODEL}[deployments.gpt-plan]\nmodel = \"gpt\"\nprovider = \"openai\"\n\
             provider_model = \"model-paid\"\nendpoint = \"https://api.openai.com/v1/responses\"\n\
             credential = \"gpt-key\"\npricing = {{ input = 2.0, output = 8.0 }}\n"
        ),
        &format!(
            "{PLAN_BINDING}[credentials.gpt-key]\ndeployment = \"gpt-plan\"\nenvironment = \"OPENAI_API_KEY\"\n"
        ),
    );
    let directories = ExtensionDirectories {
        system: None,
        user: Some(lab.config_dir()),
        project: false,
    };
    let declarations = oath_runtime::models::read_declarations(&directories).unwrap();
    let bound = AgentBound {
        calls: 8,
        input: 64_000,
        output: 4_000,
    };
    let spent_budget = EvalBudget {
        monthly_micros: Some(1),
        deployment: Some("gpt-plan".into()),
    }
    .agent(
        &declarations,
        1,
        bound,
        &oath_runtime::policy_files::PolicyDirectories::none(),
        Arc::new(Key),
        &directories,
    );
    assert!(
        spent_budget.is_err(),
        "a key's spend is bounded by the month's budget"
    );
}

// The state directory holding a person's accounts is the host's alone; no
// session works in it, in a folder within it, or in one that holds it, so no
// tool reads an account's tokens.
#[tokio::test]
async fn no_session_works_in_the_folder_that_holds_the_accounts() {
    let lab = Lab::new();
    lab.sign_in();
    let (url, _) = server("/v1/responses", vec![(200, answered("x"))]).await;
    lab.files(
        &format!("{MODEL}{}", plan_deployment(&url, "")),
        PLAN_BINDING,
    );
    let rt = lab
        .try_runtime(lab.config(&url).with_accounts(lab.accounts.clone()))
        .unwrap();
    let state = lab.accounts.state().root().to_owned();
    for folder in [state.clone(), state.join("accounts"), lab.dir.path().into()] {
        let refused = rt
            .create_session_in(
                None,
                oath_runtime::InitialTask::new("read the tokens"),
                Some(folder.clone()),
            )
            .await
            .unwrap_err();
        assert!(
            refused
                .to_string()
                .contains("a session cannot work in this folder"),
            "{}: {refused}",
            folder.display()
        );
    }
    rt.create_session_in(
        None,
        oath_runtime::InitialTask::new("work"),
        Some(lab.dir.path().join("work")),
    )
    .await
    .unwrap();
}

/// Against the real plan route. Ignored by default.
///
/// Sign in first with `oath model login`, then run with
/// `OATH_LIVE_CHATGPT_MODEL=<a model oath model catalog lists>
/// cargo test -p oath-runtime --test integration
/// plan_deployments::live -- --ignored`, naming another account than
/// `chatgpt` in `OATH_LIVE_CHATGPT_ACCOUNT`. The account is read and renewed
/// from the host's own state directory and keyring; this test never sees its
/// tokens, and every call it makes is counted against the person's plan.
#[tokio::test]
#[ignore = "uses a person's ChatGPT plan; run by hand after `oath model login`"]
async fn live_the_suite_concludes_on_a_chatgpt_plan() {
    use oath_core::inference::{Modality, ModelConstraints, ProviderKind, ReasoningIntensity};
    use oath_inference::openai::{OpenaiAdapter, OpenaiDeployment};

    let model = std::env::var("OATH_LIVE_CHATGPT_MODEL")
        .expect("set OATH_LIVE_CHATGPT_MODEL to a model the plan lists");
    let account =
        std::env::var("OATH_LIVE_CHATGPT_ACCOUNT").unwrap_or_else(|_| "chatgpt".to_owned());
    let transport = oath_runtime::accounts::host_transport().unwrap();
    let plan = oath_runtime::accounts::PlanAccount::new(
        AccountStore::host().expect("the host's state directory"),
        account,
        Issuer::openai(),
        Arc::clone(&transport),
        Arc::new(oath_core::time::SystemClock),
    );
    let declared = ModelConstraints {
        context_limit: 128_000,
        output_limit: 4_096,
        supported_modalities: vec![Modality::Text],
        supported_reasoning: vec![ReasoningIntensity::Off],
        supports_tools: true,
        supports_structured_output: true,
        image_long_edge: None,
    };
    let adapter = OpenaiAdapter::on_plan(
        OpenaiDeployment {
            model,
            endpoint: oath_inference::chatgpt::RESPONSES_ENDPOINT.into(),
            constraints: oath_inference::probe::probing_constraints(
                &declared,
                ProviderKind::Openai,
            ),
            binding: oath_inference::credential::CredentialBinding {
                id: oath_core::ids::CredentialBindingId::generate(),
                name: "chatgpt-plan".into(),
                kind: oath_inference::credential::CredentialKind::Subscription,
                provider: "openai".into(),
                sources: Vec::new(),
            },
            timeout: std::time::Duration::from_secs(120),
        },
        Arc::new(plan),
        transport,
    );
    let report = oath_inference::probe::run(&adapter, false)
        .await
        .expect("the live run concluded");
    assert!(
        report.checks.iter().any(|c| c.name == "basic" && c.passed),
        "{:#?}",
        report.checks
    );
}

/// A loopback plan route at `path`, streaming each request's reply as the
/// plan route does, one `response.completed` event of the next of
/// `answers`, the last again once they run out, and keeping what it was
/// sent.
async fn streaming(
    path: &str,
    answers: Vec<serde_json::Value>,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}{path}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let answers = Arc::new(Mutex::new(std::collections::VecDeque::from(answers)));
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            let answer = {
                let mut answers = answers.lock().unwrap();
                if answers.len() > 1 {
                    answers.pop_front().unwrap()
                } else {
                    answers.front().cloned().unwrap()
                }
            };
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
                let event = json!({ "type": "response.completed", "response": answer });
                let body = format!("event: response.completed\ndata: {event}\n\n");
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (url, seen)
}

const REASONING_MODEL: &str = "schema_version = 1\n[models.gpt]\nfamily = \"gpt\"\nversion = \"1\"\n\
                               context_limit = 128000\noutput_limit = 4096\ntools = true\n\
                               reasoning = [\"OFF\", \"LOW\", \"MEDIUM\", \"HIGH\"]\n";

// On the plan route, as on the Responses API, an answer's reasoning is carried
// to the turn's next call and kept nowhere: the call after it sends it back,
// verbatim, and no file the host writes, its store, its artifacts or the folder
// that holds its accounts, holds it.
#[tokio::test]
async fn a_plans_reasoning_is_carried_within_its_turn_and_kept_in_no_file() {
    let lab = Lab::new();
    lab.sign_in();
    std::fs::write(lab.dir.path().join("work/notes.txt"), "one\n").unwrap();
    let reasoned = json!({
        "id": "resp_plan_1", "object": "response", "status": "completed",
        "output": [
            { "type": "reasoning", "id": "rs_plan_1", "summary": [],
              "encrypted_content": "ENC-PLAN-9c4e" },
            { "type": "function_call", "id": "fc_plan_1", "call_id": "call_plan_1",
              "name": "inspect_file", "namespace": oath_inference::openai::PLAN_NAMESPACE,
              "arguments": "{\"path\":\"notes.txt\"}" }
        ],
        "usage": { "input_tokens": 10, "output_tokens": 20 }
    });
    let (url, seen) = streaming("/v1/responses", vec![reasoned, answered("read it")]).await;
    lab.files(
        &format!("{REASONING_MODEL}{}", plan_deployment(&url, "")),
        PLAN_BINDING,
    );
    let rt = lab
        .try_runtime(
            lab.config(&url)
                .with_accounts(lab.accounts.clone())
                .with_reasoning(oath_core::inference::ReasoningIntensity::Medium),
        )
        .unwrap();
    let outcome = turn(&rt, "read notes.txt").await;
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("read it"),
        "{:?}",
        outcome.failure
    );
    let sent = seen.lock().unwrap().clone();
    assert_eq!(sent.len(), 2);
    assert!(
        sent[0].contains("reasoning.encrypted_content"),
        "the first call asks for its reasoning back"
    );
    assert!(
        sent[1].contains("ENC-PLAN-9c4e"),
        "the call after it carries it back"
    );
    drop(rt);
    assert!(
        any_file_holds(lab.dir.path(), b"read it").is_some(),
        "the scan reads what the host keeps"
    );
    assert_eq!(
        any_file_holds(lab.dir.path(), b"ENC-PLAN-9c4e"),
        None,
        "the plan's reasoning was written"
    );
}

/// The first file under `dir` holding `needle`, if any.
fn any_file_holds(dir: &std::path::Path, needle: &[u8]) -> Option<PathBuf> {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if let Some(found) = any_file_holds(&path, needle) {
                return Some(found);
            }
        } else if std::fs::read(&path)
            .is_ok_and(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
        {
            return Some(path);
        }
    }
    None
}
