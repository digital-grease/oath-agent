//! The deployments `models.toml` declares, recorded and routed.
//!
//! A host reads the system's and the person's configuration directories,
//! never a project's. Each model and deployment is recorded the first time
//! its name is, found by it after, and recorded again only when what it says
//! changes; one a file stops declaring is kept, unavailable. A live
//! deployment's key is the binding `credentials.toml` declares for it, and
//! nothing else. Memory is curated only by a deployment that names a memory
//! workload.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::inference::{DeploymentStatus, ProviderKind};
use oath_core::memory::ProposalStatus;
use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_inference::credential::{CredentialError, CredentialResolver, CredentialSource, Secret};
use oath_runtime::extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, RuntimeError,
    SessionRuntime, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{catalog, credential, inference, memory as memory_repo};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const KEY: &str = "sk-ant-configured-test-1a2b3c4d";

#[derive(Debug, Default)]
struct Resolver {
    asked: Mutex<Vec<(String, Vec<CredentialSource>)>>,
}

impl CredentialResolver for Resolver {
    fn resolve(&self, name: &str, sources: &[CredentialSource]) -> Result<Secret, CredentialError> {
        self.asked
            .lock()
            .unwrap()
            .push((name.to_owned(), sources.to_vec()));
        Ok(Secret::new(KEY.to_owned()))
    }
}

struct Lab {
    dir: tempfile::TempDir,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

fn respond(text: &str) -> serde_json::Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }]
    })
}

fn propose(content: &str) -> serde_json::Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{
            "kind": "TOOL_CALL",
            "call_id": "1",
            "name": "memory.propose",
            "arguments": json!({ "content": content, "type": "DECISION" }).to_string()
        }]
    })
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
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

    fn config_dir(&self) -> PathBuf {
        self.dir.path().join("config")
    }

    /// Write the person's `models.toml`.
    fn models(&self, text: &str) {
        std::fs::write(self.config_dir().join("models.toml"), text).unwrap();
    }

    /// Write the person's `credentials.toml`.
    fn credentials(&self, text: &str) {
        std::fs::write(self.config_dir().join("credentials.toml"), text).unwrap();
    }

    /// A script file answering `turns`, by its absolute path.
    fn script(&self, name: &str, turns: &[serde_json::Value]) -> PathBuf {
        let path = self.dir.path().join(format!("{name}.json"));
        std::fs::write(&path, json!({ "turns": turns }).to_string()).unwrap();
        path
    }

    fn try_runtime(
        &self,
        model: ModelSource,
        resolver: Arc<dyn CredentialResolver>,
    ) -> Result<InProcessSessionRuntime, RuntimeError> {
        let config = RuntimeConfig::new(self.dir.path().join("work"), model)
            .granting(tool_capabilities())
            .unwrap()
            .with_extension_directories(ExtensionDirectories {
                system: None,
                user: Some(self.config_dir()),
                project: false,
            });
        InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
            resolver,
        )
    }

    fn runtime(&self) -> InProcessSessionRuntime {
        self.try_runtime(ModelSource::Configured, Arc::new(Resolver::default()))
            .unwrap()
    }

    fn events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
    }

    fn count(&self, name: &str) -> usize {
        self.events()
            .iter()
            .filter(|e| e.payload.type_name() == name)
            .count()
    }

    fn route(&self) -> oath_core::inference::RouteDecision {
        let id = self
            .events()
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::RouteSelected(r) => Some(r.route_decision_id),
                _ => None,
            })
            .expect("a route was selected");
        inference::get_route(&self.db.reader().unwrap(), id)
            .unwrap()
            .unwrap()
    }
}

fn scripted_file(entries: &[(&str, &Path, &str)]) -> String {
    let mut text = String::from(
        "schema_version = 1\n\n[models.fake]\nfamily = \"scripted\"\nversion = \"1\"\n\
         context_limit = 128000\noutput_limit = 8192\ntools = true\nstructured_output = true\n\
         reasoning = [\"OFF\"]\n",
    );
    for (name, script, extra) in entries {
        text.push_str(&format!(
            "\n[deployments.{name}]\nmodel = \"fake\"\nprovider = \"scripted\"\nscript = \"{}\"\n{extra}\n",
            script.display()
        ));
    }
    text
}

async fn turn(
    rt: &InProcessSessionRuntime,
    message: &str,
) -> (oath_core::ids::SessionId, oath_runtime::TurnOutcome) {
    let session = rt.create_session("work").await.unwrap();
    let outcome = rt
        .prompt(session, message, Cancellation::new())
        .await
        .unwrap();
    (session, outcome)
}

// A declared deployment is routed to, and its decision names the records its
// name found.
#[tokio::test]
async fn a_turn_routes_to_a_declared_deployment_and_its_decision_names_its_records() {
    let lab = Lab::new();
    let script = lab.script("agent", &[respond("ready")]);
    lab.models(&scripted_file(&[("homelab", &script, "")]));
    let rt = lab.runtime();
    let (_, outcome) = turn(&rt, "are you ready?").await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(outcome.assistant_message.as_deref(), Some("ready"));

    let reader = lab.db.reader().unwrap();
    let deployment = catalog::find_deployment(&reader, "homelab")
        .unwrap()
        .unwrap();
    let model = catalog::find_model(&reader, "fake").unwrap().unwrap();
    let route = lab.route();
    assert_eq!(route.selected_deployment_id, deployment.id);
    assert_eq!(route.selected_model_id, model.id);
    assert!(deployment.config_digest.is_some());
    assert_eq!(model.capability_claims.len(), 3, "tools, schema, reasoning");
}

// Identity is found, not minted again, and an unchanged declaration records
// nothing on a later start.
#[test]
fn a_declaration_is_recorded_once_and_found_by_name_on_every_start() {
    let lab = Lab::new();
    let script = lab.script("agent", &[]);
    lab.models(&scripted_file(&[("homelab", &script, "")]));
    drop(lab.runtime());
    let first = catalog::find_deployment(&lab.db.reader().unwrap(), "homelab")
        .unwrap()
        .unwrap();
    drop(lab.runtime());
    let second = catalog::find_deployment(&lab.db.reader().unwrap(), "homelab")
        .unwrap()
        .unwrap();
    assert_eq!(first, second);
    assert_eq!(lab.count("inference.model.recorded"), 1);
    assert_eq!(lab.count("inference.deployment.recorded"), 1);
}

// A changed declaration is recorded again under its identity, with its new
// digest, and a claim it no longer makes is not kept.
#[test]
fn a_changed_declaration_is_recorded_again_under_its_identity() {
    let lab = Lab::new();
    let script = lab.script("agent", &[]);
    lab.models(&scripted_file(&[("homelab", &script, "tools = true\n")]));
    drop(lab.runtime());
    let reader = lab.db.reader().unwrap();
    let before = catalog::find_deployment(&reader, "homelab")
        .unwrap()
        .unwrap();
    let claims_before = catalog::claims(
        &reader,
        oath_core::inference::ClaimSubject::Deployment {
            deployment_id: before.id,
        },
    )
    .unwrap();
    drop(reader);
    assert_eq!(claims_before.len(), 1);

    lab.models(&scripted_file(&[("homelab", &script, "slots = 2\n")]));
    drop(lab.runtime());
    let reader = lab.db.reader().unwrap();
    let after = catalog::find_deployment(&reader, "homelab")
        .unwrap()
        .unwrap();
    assert_eq!(after.id, before.id);
    assert_eq!(after.slots, Some(2));
    assert_ne!(after.config_digest, before.config_digest);
    let claims_after = catalog::claims(
        &reader,
        oath_core::inference::ClaimSubject::Deployment {
            deployment_id: after.id,
        },
    )
    .unwrap();
    assert!(
        claims_after.is_empty(),
        "the declaration no longer claims tools"
    );
    assert_eq!(lab.count("inference.deployment.recorded"), 2);
    assert_eq!(
        lab.count("inference.model.recorded"),
        1,
        "the model did not change"
    );
}

// A deployment the file stops declaring is kept, unavailable, once; the
// shorthand's, which no file declared, is left as it is.
#[test]
fn a_deployment_no_longer_declared_is_kept_unavailable_and_the_shorthands_is_left() {
    let lab = Lab::new();
    let shorthand = ModelSource::Scripted {
        script: json!({ "turns": [] }).to_string(),
    };
    drop(
        lab.try_runtime(shorthand, Arc::new(Resolver::default()))
            .unwrap(),
    );
    let script = lab.script("agent", &[]);
    lab.models(&scripted_file(&[
        ("homelab", &script, ""),
        ("spare", &script, ""),
    ]));
    drop(lab.runtime());
    lab.models(&scripted_file(&[("homelab", &script, "")]));
    drop(lab.runtime());
    drop(lab.runtime());

    let reader = lab.db.reader().unwrap();
    let spare = catalog::find_deployment(&reader, "spare").unwrap().unwrap();
    assert_eq!(spare.status, DeploymentStatus::Unavailable);
    let scripted = catalog::find_deployment(&reader, "scripted")
        .unwrap()
        .unwrap();
    assert_eq!(scripted.status, DeploymentStatus::Available);
    assert_eq!(scripted.config_digest, None);
    assert_eq!(lab.count("inference.deployment.unavailable"), 1);

    // Declared again, it is available under the identity it had.
    drop(reader);
    lab.models(&scripted_file(&[
        ("homelab", &script, ""),
        ("spare", &script, ""),
    ]));
    drop(lab.runtime());
    let back = catalog::find_deployment(&lab.db.reader().unwrap(), "spare")
        .unwrap()
        .unwrap();
    assert_eq!(back.id, spare.id);
    assert_eq!(back.status, DeploymentStatus::Available);
}

// A file that is refused refuses the host, saying which and why, and so does a
// provider this build has no adapter for yet.
#[test]
fn a_refused_file_or_a_provider_without_an_adapter_refuses_the_host() {
    let lab = Lab::new();
    lab.models("schema_version = 1\n[models.x]\nfamily = 1\n");
    let error = lab
        .try_runtime(ModelSource::Configured, Arc::new(Resolver::default()))
        .unwrap_err();
    assert!(error.to_string().contains("models.toml"), "{error}");

    lab.models(
        "schema_version = 1\n[models.gpt]\nfamily = \"gpt\"\nversion = \"5\"\n\
         context_limit = 400000\noutput_limit = 128000\n\
         [deployments.direct]\nmodel = \"gpt\"\nprovider = \"openai\"\n\
         provider_model = \"gpt-5\"\ncredential = \"openai\"\n",
    );
    lab.credentials(
        "schema_version = 1\n[credentials.openai]\ndeployment = \"direct\"\n\
         environment = \"OPENAI_API_KEY\"\n",
    );
    let error = lab
        .try_runtime(ModelSource::Configured, Arc::new(Resolver::default()))
        .unwrap_err();
    assert!(error.to_string().contains("no adapter"), "{error}");
}

/// A loopback server speaking the Messages API, answering `text` and keeping
/// what it was sent.
async fn messages_server(text: &str) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/messages", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let body = json!({
        "id": "msg_cfg",
        "type": "message",
        "role": "assistant",
        "content": [{ "type": "text", "text": text }],
        "stop_reason": "end_turn",
        "usage": { "input_tokens": 10, "output_tokens": 1 }
    })
    .to_string();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            let body = body.clone();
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
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (url, seen)
}

fn anthropic_file(endpoint: &str) -> String {
    format!(
        "schema_version = 1\n[models.sonnet]\nfamily = \"claude\"\nversion = \"4.5\"\n\
         context_limit = 200000\noutput_limit = 4096\ntools = true\n\
         [deployments.direct]\nmodel = \"sonnet\"\nprovider = \"anthropic\"\n\
         provider_model = \"claude-sonnet-4-5-20250929\"\nendpoint = \"{endpoint}\"\n\
         credential = \"work-key\"\n"
    )
}

// A live deployment's key is the binding credentials.toml declares for it,
// resolved per call from that binding's sources; the provider is asked for the
// deployment's name for the model, and the decision names the stored binding.
#[tokio::test]
async fn a_live_deployment_uses_the_binding_declared_for_it_and_its_providers_name() {
    let lab = Lab::new();
    let (url, seen) = messages_server("ready").await;
    lab.models(&anthropic_file(&url));
    lab.credentials(
        "schema_version = 1\n[credentials.work-key]\ndeployment = \"direct\"\n\
         keyring = { service = \"oath\", account = \"work\" }\n",
    );
    let resolver = Arc::new(Resolver::default());
    let rt = lab
        .try_runtime(ModelSource::Configured, resolver.clone())
        .unwrap();
    let (_, outcome) = turn(&rt, "are you ready?").await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );

    let asked = resolver.asked.lock().unwrap().clone();
    assert_eq!(
        asked,
        [(
            "work-key".to_owned(),
            vec![CredentialSource::Keyring {
                service: "oath".into(),
                account: "work".into()
            }]
        )]
    );
    let request = seen.lock().unwrap()[0].clone();
    assert!(request.contains("claude-sonnet-4-5-20250929"));
    assert!(
        request
            .to_lowercase()
            .contains(&format!("x-api-key: {KEY}").to_lowercase())
    );

    let reader = lab.db.reader().unwrap();
    let binding = credential::find(&reader, "work-key").unwrap().unwrap();
    let deployment = catalog::find_deployment(&reader, "direct")
        .unwrap()
        .unwrap();
    assert_eq!(deployment.provider, ProviderKind::Anthropic);
    assert_eq!(deployment.credential_binding_id, Some(binding.id));
    assert_eq!(lab.route().selected_credential_binding_id, Some(binding.id));
}

// A deployment can use only a binding declared for it: one for an integration,
// or for another deployment, or none at all, refuses the host rather than
// sending a key where it was not meant to go.
#[test]
fn a_binding_not_declared_for_the_deployment_refuses_the_host() {
    for credentials in [
        "",
        "schema_version = 1\n[credentials.work-key]\nintegration = \"direct\"\nenvironment = \"K\"\n",
        "schema_version = 1\n[credentials.work-key]\ndeployment = \"other\"\nenvironment = \"K\"\n",
    ] {
        let lab = Lab::new();
        lab.models(&anthropic_file("https://api.example/v1/messages"));
        if !credentials.is_empty() {
            lab.credentials(credentials);
        }
        let error = lab
            .try_runtime(ModelSource::Configured, Arc::new(Resolver::default()))
            .unwrap_err();
        assert!(error.to_string().contains("work-key"), "{error}");
        assert!(
            catalog::find_deployment(&lab.db.reader().unwrap(), "direct")
                .unwrap()
                .is_none(),
            "nothing was recorded for it"
        );
    }
}

// Memory is curated by a deployment that names a memory workload, and by no
// other; the agent's turn never routes there.
#[tokio::test]
async fn only_a_deployment_naming_a_memory_workload_curates() {
    let lab = Lab::new();
    let agent = lab.script(
        "agent",
        &[propose("releases ship on Tuesdays"), respond("noted")],
    );
    let curator = lab.script(
        "curator",
        &[respond(
            r#"{"action":"PROMOTE","merge_into":null,"stated_by_person":true,"reason":"said"}"#,
        )],
    );
    lab.models(&scripted_file(&[
        ("agent", &agent, ""),
        (
            "curator",
            &curator,
            "workloads = [\"MEMORY_EXTRACTION\", \"MEMORY_CONSOLIDATION\"]\n",
        ),
    ]));
    let rt = lab.runtime();
    let (session, _) = turn(&rt, "we ship releases on Tuesdays").await;
    let reader = lab.db.reader().unwrap();
    let proposals = memory_repo::proposals_for_session(&reader, session, None).unwrap();
    assert_eq!(proposals[0].status, ProposalStatus::Accepted);
    let curator_id = catalog::find_deployment(&reader, "curator")
        .unwrap()
        .unwrap()
        .id;
    let first = lab.route();
    assert_ne!(first.selected_deployment_id, curator_id, "the agent's turn");
    assert!(
        first
            .exclusions
            .iter()
            .any(|e| e.deployment_id == curator_id)
    );
}

// With no deployment naming a memory workload, the rules curate alone and an
// inference stays shadow.
#[tokio::test]
async fn without_a_memory_deployment_the_rules_curate_alone() {
    let lab = Lab::new();
    let agent = lab.script(
        "agent",
        &[propose("the parser is quadratic"), respond("noted")],
    );
    lab.models(&scripted_file(&[("agent", &agent, "")]));
    let rt = lab.runtime();
    let (session, _) = turn(&rt, "the parser is slow on big files").await;
    let proposals =
        memory_repo::proposals_for_session(&lab.db.reader().unwrap(), session, None).unwrap();
    assert_eq!(proposals[0].status, ProposalStatus::Shadow);
}
