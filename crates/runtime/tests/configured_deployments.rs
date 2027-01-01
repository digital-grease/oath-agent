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

pub(crate) struct Lab {
    pub(crate) dir: crate::scratch::Scratch,
    pub(crate) db: Arc<Database>,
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
    pub(crate) fn new() -> Self {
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

    fn config_dir(&self) -> PathBuf {
        self.dir.path().join("config")
    }

    /// Write the person's `models.toml`.
    pub(crate) fn models(&self, text: &str) {
        std::fs::write(self.config_dir().join("models.toml"), text).unwrap();
    }

    /// Write the person's `credentials.toml`.
    pub(crate) fn credentials(&self, text: &str) {
        std::fs::write(self.config_dir().join("credentials.toml"), text).unwrap();
    }

    /// A script file answering `turns`, by its absolute path.
    pub(crate) fn script(&self, name: &str, turns: &[serde_json::Value]) -> PathBuf {
        let path = self.dir.path().join(format!("{name}.json"));
        std::fs::write(&path, json!({ "turns": turns }).to_string()).unwrap();
        path
    }

    fn try_runtime(
        &self,
        model: ModelSource,
        resolver: Arc<dyn CredentialResolver>,
    ) -> Result<InProcessSessionRuntime, RuntimeError> {
        self.try_runtime_with(model, None, resolver)
    }

    fn try_runtime_with(
        &self,
        model: ModelSource,
        curator: Option<ModelSource>,
        resolver: Arc<dyn CredentialResolver>,
    ) -> Result<InProcessSessionRuntime, RuntimeError> {
        let mut config = RuntimeConfig::new(self.dir.path().join("work"), model)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_extension_directories(ExtensionDirectories {
                system: None,
                user: Some(self.config_dir()),
                project: false,
            })
            // A retry waits nothing here, so a chain runs at once.
            .with_retry_timing(oath_runtime::live::RetryTiming {
                backoff: [std::time::Duration::ZERO; 2],
                longest_wait: std::time::Duration::from_secs(30),
                // A test waits for no limit to pass.
                patience: Some(std::time::Duration::ZERO),
            });
        if let Some(curator) = curator {
            config = config.with_curator(curator);
        }
        InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
            resolver,
        )
    }

    /// A runtime whose `[memory] curator` names `curator`.
    fn try_runtime_curated_by(
        &self,
        model: ModelSource,
        curator: &str,
    ) -> Result<InProcessSessionRuntime, RuntimeError> {
        let config = RuntimeConfig::new(self.dir.path().join("work"), model)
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
            .with_curator_deployment(curator);
        InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
            Arc::new(Resolver::default()),
        )
    }

    fn runtime(&self) -> InProcessSessionRuntime {
        self.try_runtime(ModelSource::Configured, Arc::new(Resolver::default()))
            .unwrap()
    }

    /// A runtime whose host prefers `level` for a session that sets none,
    /// as a person's `[turn] reasoning` makes one, reading profile files
    /// from `profiles` where it names a directory.
    fn runtime_preferring(
        &self,
        level: oath_core::inference::ReasoningIntensity,
        profiles: Option<PathBuf>,
    ) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(self.dir.path().join("work"), ModelSource::Configured)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_extension_directories(ExtensionDirectories {
                system: None,
                user: Some(self.config_dir()),
                project: false,
            })
            .with_profile_directories(oath_runtime::profiles::ProfileDirectories {
                system: None,
                user: profiles,
                project: false,
            })
            .with_retry_timing(oath_runtime::live::RetryTiming {
                backoff: [std::time::Duration::ZERO; 2],
                longest_wait: std::time::Duration::from_secs(30),
                // A test waits for no limit to pass.
                patience: Some(std::time::Duration::ZERO),
            })
            .with_reasoning(level);
        InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
            Arc::new(Resolver::default()),
        )
        .unwrap()
    }

    /// A runtime with a place of its own for its children's views.
    pub(crate) fn runtime_with_children(&self) -> InProcessSessionRuntime {
        self.runtime_with(|config| config)
    }

    /// As [`Self::runtime_with_children`], configured further by `more`.
    pub(crate) fn runtime_with(
        &self,
        more: impl FnOnce(RuntimeConfig) -> RuntimeConfig,
    ) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(self.dir.path().join("work"), ModelSource::Configured)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_state_dir(self.dir.path().join("state"))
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
            more(config),
            Arc::new(Resolver::default()),
        )
        .unwrap()
    }

    pub(crate) fn events(&self) -> Vec<EventEnvelope> {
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

    /// Every decision recorded, in order.
    fn routes(&self) -> Vec<oath_core::inference::RouteDecision> {
        self.events()
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::RouteSelected(r) => Some(r.route_decision_id),
                _ => None,
            })
            .map(|id| {
                inference::get_route(&self.db.reader().unwrap(), id)
                    .unwrap()
                    .unwrap()
            })
            .collect()
    }

    /// Every invocation recorded, in order.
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

    /// Every change of health recorded, in order.
    fn health(&self) -> Vec<oath_core::event::DeploymentHealthChanged> {
        self.events()
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::DeploymentHealthChanged(changed) => Some(changed.clone()),
                _ => None,
            })
            .collect()
    }

    /// What each completed operation told its model, in order.
    pub(crate) fn results(&self) -> Vec<String> {
        self.events()
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::OperationCompleted(done) => match &done.observation {
                    oath_core::event::ContentRef::Inline { text, .. } => Some(text.clone()),
                    stored => stored
                        .artifact_id()
                        .map(|id| String::from_utf8(self.artifacts.get(id).unwrap()).unwrap()),
                },
                _ => None,
            })
            .collect()
    }

    /// Every lease begun, in order, as it stands now.
    pub(crate) fn leases(&self) -> Vec<oath_core::inference::RouteLease> {
        self.events()
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::RouteLeaseStarted(started) => Some(started.lease.id),
                _ => None,
            })
            .map(|id| {
                catalog::get_lease(&self.db.reader().unwrap(), id)
                    .unwrap()
                    .unwrap()
            })
            .collect()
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

pub(crate) async fn turn(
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

// A file that is refused refuses the host, saying which and why.
#[test]
fn a_refused_file_refuses_the_host() {
    let lab = Lab::new();
    lab.models("schema_version = 1\n[models.x]\nfamily = 1\n");
    let error = lab
        .try_runtime(ModelSource::Configured, Arc::new(Resolver::default()))
        .unwrap_err();
    assert!(error.to_string().contains("models.toml"), "{error}");
}

/// A loopback server at `path`, answering each request with the next of
/// `replies`, as a status and a body, the last again once they run out, and
/// keeping what it was sent.
pub(crate) async fn loopback_server(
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

/// A Messages API answer of `text`.
fn messages_answer(text: &str) -> serde_json::Value {
    json!({
        "id": "msg_cfg",
        "type": "message",
        "role": "assistant",
        "content": [{ "type": "text", "text": text }],
        "stop_reason": "end_turn",
        "usage": { "input_tokens": 10, "output_tokens": 1 }
    })
}

/// A Responses API answer of `text`.
fn responses_answer(text: &str) -> serde_json::Value {
    json!({
        "id": "resp_cfg",
        "object": "response",
        "status": "completed",
        "output": [{
            "type": "message",
            "role": "assistant",
            "content": [{ "type": "output_text", "text": text }]
        }],
        "usage": {
            "input_tokens": 10,
            "input_tokens_details": { "cached_tokens": 0 },
            "output_tokens": 1
        }
    })
}

/// A loopback server speaking the Messages API, answering `text`.
async fn messages_server(text: &str) -> (String, Arc<Mutex<Vec<String>>>) {
    loopback_server("/v1/messages", vec![(200, messages_answer(text))]).await
}

// The conversation on one provider and its workers on another: a child's calls go to
// the deployment named for workers, a Gemini model's here, and the conversation's own
// never do. Its answer goes back to it as it wrote it, step for step, with what its
// call returned, and none of it is kept at Google.
#[tokio::test]
async fn a_worker_runs_on_the_model_named_for_workers() {
    let call = |name: &str, arguments: serde_json::Value| {
        json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [{
            "kind": "TOOL_CALL", "call_id": "1", "name": name,
            "arguments": arguments.to_string() }] })
    };
    let lab = Lab::new();
    std::fs::write(lab.dir.path().join("work/notes.txt"), "the lamp is lit\n").unwrap();
    let talks = lab.script(
        "talks",
        &[
            call(
                "agents.delegate",
                json!({ "profile": "explorer", "objective": "say what notes.txt holds",
                        "budget": { "max_calls": 4 } }),
            ),
            call("agents.join", json!({})),
            respond("the lamp is lit"),
        ],
    );
    let report = json!({ "summary": "it says the lamp is lit", "findings": [], "unresolved": [] })
        .to_string();
    let steps = json!([
        { "type": "thought", "signature": "signed-by-google" },
        { "type": "function_call", "id": "g1", "name": "inspect_file",
          "arguments": { "path": "notes.txt" } },
    ]);
    let usage = json!({ "total_input_tokens": 900, "total_cached_tokens": 0,
                        "total_output_tokens": 9, "total_thought_tokens": 30 });
    let (url, seen) = loopback_server(
        "/v1beta/interactions",
        vec![
            (
                200,
                json!({ "id": "v1_a", "status": "requires_action", "steps": steps,
                        "usage": usage, "service_tier": "standard" }),
            ),
            (
                200,
                json!({ "id": "v1_b", "status": "completed", "service_tier": "standard",
                        "steps": [{ "type": "model_output",
                                    "content": [{ "type": "text", "text": report }] }],
                        "usage": usage }),
            ),
        ],
    )
    .await;
    lab.models(&format!(
        "{}\n[models.gemini]\nfamily = \"gemini\"\nversion = \"4\"\ncontext_limit = 1048576\n\
         output_limit = 65536\ntools = true\nstructured_output = true\nreasoning = [\"LOW\", \"HIGH\"]\n\
         [deployments.works]\nmodel = \"gemini\"\nprovider = \"google\"\n\
         provider_model = \"gemini-4-neon\"\nendpoint = \"{url}\"\ncredential = \"google\"\n\
         workloads = [\"AGENT_SUBTASK\"]\n",
        scripted_file(&[("talks", &talks, "")]),
    ));
    lab.credentials(
        "schema_version = 1\n[credentials.google]\ndeployment = \"works\"\n\
         environment = \"GEMINI_API_KEY\"\n",
    );
    let rt = lab.runtime_with_children();
    let (_, outcome) = turn(&rt, "what do the notes say?").await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let bodies: Vec<serde_json::Value> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|raw| serde_json::from_str(raw.split_once("\r\n\r\n").unwrap().1).unwrap())
        .collect();
    assert_eq!(bodies.len(), 2, "the worker's two calls, and no other");
    for body in &bodies {
        assert_eq!(body["model"], "gemini-4-neon");
        assert_eq!(body["store"], false);
    }
    let input = bodies[1]["input"].as_array().unwrap();
    assert_eq!(input[1..3], *steps.as_array().unwrap());
    assert_eq!(input[3]["type"], "function_result");
    assert_eq!(input[3]["call_id"], "g1");
    assert!(
        input[3]["result"]
            .as_str()
            .unwrap()
            .contains("the lamp is lit"),
        "{}",
        input[3]
    );
    assert_eq!(input.len(), 4);
    let workloads: Vec<_> = lab.leases().iter().map(|l| l.workload_class).collect();
    use oath_core::inference::WorkloadClass as W;
    assert!(
        workloads.contains(&W::AgentForeground) && workloads.contains(&W::AgentSubtask),
        "{workloads:?}"
    );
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
            // A keyring entry's next source is the binding's protected
            // file.
            vec![
                CredentialSource::Keyring {
                    service: "oath".into(),
                    account: "work".into()
                },
                CredentialSource::ProtectedFile
            ]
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

    // The curator held a lease of its own for the pass, naming no agent, and
    // the pass's end ended it.
    let curators: Vec<_> = lab
        .leases()
        .into_iter()
        .filter(|lease| lease.agent_id.is_none())
        .collect();
    assert_eq!(curators.len(), 1, "{curators:?}");
    let pass = &curators[0];
    assert_eq!(pass.deployment_id, curator_id);
    assert_eq!(
        pass.workload_class,
        oath_core::inference::WorkloadClass::MemoryExtraction
    );
    assert_eq!(pass.task_id, None);
    assert_eq!(
        pass.end_reason,
        Some(oath_core::inference::LeaseEndReason::TaskEnded)
    );
    assert!(
        lab.routes()
            .iter()
            .any(|d| d.selected_deployment_id == curator_id && d.route_lease_id == Some(pass.id))
    );
}

// `[memory] curator` names the one deployment that curates; another declaring a
// memory workload curates nothing, and one declaring only memory is left out.
#[tokio::test]
async fn the_named_curator_alone_curates() {
    let lab = Lab::new();
    let agent = lab.script(
        "agent",
        &[propose("releases ship on Tuesdays"), respond("noted")],
    );
    let other = lab.script("other", &[respond(PROMOTE)]);
    let named = lab.script("named", &[respond(PROMOTE)]);
    let memory = "workloads = [\"MEMORY_EXTRACTION\", \"MEMORY_CONSOLIDATION\"]\n";
    lab.models(&scripted_file(&[
        ("agent", &agent, ""),
        ("other", &other, memory),
        ("named", &named, memory),
    ]));
    let rt = lab
        .try_runtime_curated_by(ModelSource::Configured, "named")
        .unwrap();
    let (session, _) = turn(&rt, "we ship releases on Tuesdays").await;
    let (status, _) = curated(&lab, session);
    assert_eq!(status, ProposalStatus::Accepted);
    let reader = lab.db.reader().unwrap();
    let id = |name: &str| catalog::find_deployment(&reader, name).unwrap().unwrap().id;
    let routes = curator_routes(&lab);
    assert!(!routes.is_empty());
    assert!(
        routes
            .iter()
            .all(|d| d.selected_deployment_id == id("named")),
        "{routes:?}"
    );
    assert!(
        routes.iter().all(|d| d
            .candidate_scores
            .iter()
            .all(|c| c.deployment_id != id("other"))
            && d.exclusions.iter().all(|e| e.deployment_id != id("other"))),
        "the other memory deployment is no candidate: {routes:?}"
    );
    // Nor an agent's: a deployment that declared only memory serves nothing
    // once another curates, and is left out rather than serving every agent
    // workload.
    assert!(
        lab.routes().iter().all(|d| d
            .candidate_scores
            .iter()
            .all(|c| c.deployment_id != id("other"))),
        "{:?}",
        lab.routes()
    );
}

// With the agent the flags' shorthand, the named curator is read from
// models.toml for the memory workloads alone, so no agent's turn reaches it,
// whatever else it declares.
#[tokio::test]
async fn a_named_curator_beside_the_flags_agent_serves_memory_alone() {
    let lab = Lab::new();
    let named = lab.script("named", &[respond(PROMOTE)]);
    lab.models(&scripted_file(&[(
        "named",
        &named,
        "workloads = [\"AGENT_FOREGROUND\", \"MEMORY_EXTRACTION\", \"MEMORY_CONSOLIDATION\"]\n",
    )]));
    let agent = ModelSource::Scripted {
        script: json!({ "turns": [propose("releases ship on Tuesdays"), respond("noted")] })
            .to_string(),
    };
    let rt = lab.try_runtime_curated_by(agent, "named").unwrap();
    let (session, _) = turn(&rt, "we ship releases on Tuesdays").await;
    let (status, _) = curated(&lab, session);
    assert_eq!(status, ProposalStatus::Accepted);
    let named = catalog::find_deployment(&lab.db.reader().unwrap(), "named")
        .unwrap()
        .unwrap()
        .id;
    let curator: Vec<_> = curator_routes(&lab).iter().map(|d| d.id).collect();
    for route in lab.routes().iter().filter(|d| !curator.contains(&d.id)) {
        assert!(
            route
                .candidate_scores
                .iter()
                .all(|c| c.deployment_id != named),
            "an agent's turn reached the curator: {route:?}"
        );
    }
}

// Naming a deployment is not consenting for it: one declaring no memory
// workload, or one no file declares, refuses the runtime rather than curating
// with it.
#[test]
fn a_named_curator_must_declare_a_memory_workload() {
    let lab = Lab::new();
    let agent = lab.script("agent", &[respond("noted")]);
    lab.models(&scripted_file(&[("agent", &agent, "")]));
    let error = lab
        .try_runtime_curated_by(ModelSource::Configured, "agent")
        .unwrap_err()
        .to_string();
    assert!(error.contains("declares no memory workload"), "{error}");
    let error = lab
        .try_runtime_curated_by(ModelSource::Configured, "nobody")
        .unwrap_err()
        .to_string();
    assert!(error.contains("no models.toml declares"), "{error}");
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

/// Deny `setting` by a trusted global rule.
fn deny(lab: &Lab, setting: oath_core::capability::PolicySetting) {
    rule(
        lab,
        setting,
        oath_core::capability::PolicyEffect::Deny,
        oath_core::capability::PolicyLayer::User,
    );
}

/// A trusted global rule about `setting`, from `source`.
fn rule(
    lab: &Lab,
    setting: oath_core::capability::PolicySetting,
    effect: oath_core::capability::PolicyEffect,
    source: oath_core::capability::PolicyLayer,
) {
    use oath_core::capability::{GrantConstraints, PolicyMatcher, PolicyRule, PolicyScope};
    let rule = PolicyRule {
        id: oath_core::ids::PolicyRuleId::generate(),
        scope: PolicyScope::Global,
        effect,
        matcher: PolicyMatcher::Setting { setting },
        constraints: GrantConstraints::default(),
        source,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: None,
        created_at: Timestamp::UNIX_EPOCH,
        revoked_at: None,
    };
    lab.writer
        .commit(
            oath_core::event::NewEvent::builder(
                oath_core::event::StreamRef::system(),
                Timestamp::UNIX_EPOCH,
                DomainEvent::PolicyRuleCreated(oath_core::event::PolicyRuleCreated::from(&rule)),
            )
            .build(),
            vec![oath_store::StateMutation::InsertPolicyRule(Box::new(rule))],
        )
        .unwrap();
}

/// The person's acts over `lab`'s store, as the CLI and the daemon take
/// them.
fn authority(lab: &Lab) -> oath_runtime::host_commands::HostAuthority {
    oath_runtime::host_commands::HostAuthority::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone(),
    )
}

/// Pin `session` as a person does.
fn pin(
    lab: &Lab,
    session: oath_core::ids::SessionId,
    kind: oath_core::session::RoutePinKind,
    target: &str,
) {
    let (_, changed) = authority(lab)
        .pin_route(oath_core::principal::LOCAL_USER, session, kind, target)
        .unwrap();
    assert!(changed);
}

/// Two Anthropic deployments of one model, one at the loopback server and
/// one in the cloud, both bound to the same key.
fn local_and_cloud(lab: &Lab, url: &str, extra: &str) {
    lab.models(&format!(
        "{}\n[deployments.cloud]\nmodel = \"sonnet\"\nprovider = \"anthropic\"\n\
         provider_model = \"claude-sonnet-4-5\"\nendpoint = \"https://api.example/v1/messages\"\n\
         credential = \"cloud-key\"\n{extra}",
        anthropic_file(url).replace(
            "credential = \"work-key\"\n",
            &format!("credential = \"work-key\"\n{extra}")
        )
    ));
    lab.credentials(
        "schema_version = 1\n[credentials.work-key]\ndeployment = \"direct\"\nenvironment = \"K\"\n\
         [credentials.cloud-key]\ndeployment = \"cloud\"\nenvironment = \"K\"\n",
    );
}

// Where a deployment is reached is recorded beside what its operator declared,
// from its address.
#[test]
fn a_deployment_records_where_its_address_says_it_is_reached() {
    let lab = Lab::new();
    local_and_cloud(&lab, "http://127.0.0.1:9/v1/messages", "");
    drop(lab.runtime());
    let reader = lab.db.reader().unwrap();
    let tags = |name: &str| {
        catalog::find_deployment(&reader, name)
            .unwrap()
            .unwrap()
            .policy_tags
    };
    assert_eq!(tags("direct"), [oath_core::inference::PolicyTag::Local]);
    assert_eq!(tags("cloud"), [oath_core::inference::PolicyTag::Cloud]);
}

// With the cloud denied, a turn routes to the local deployment though the cloud
// one is configured first, and the cloud one is recorded excluded by the
// setting.
#[tokio::test]
async fn with_the_cloud_denied_a_turn_routes_to_the_local_deployment() {
    let lab = Lab::new();
    let (url, seen) = messages_server("local").await;
    local_and_cloud(&lab, &url, "");
    deny(&lab, oath_core::capability::PolicySetting::RoutingCloud);
    let rt = lab.runtime();
    let (_, outcome) = turn(&rt, "hello").await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
    let route = lab.route();
    let reader = lab.db.reader().unwrap();
    let local = catalog::find_deployment(&reader, "direct")
        .unwrap()
        .unwrap();
    let cloud = catalog::find_deployment(&reader, "cloud").unwrap().unwrap();
    assert_eq!(route.selected_deployment_id, local.id);
    assert!(
        route
            .exclusions
            .iter()
            .any(|e| e.deployment_id == cloud.id && e.reason.contains("inference.routing.cloud"))
    );
}

// A provider denied leaves no route, and the turn ends blocked by policy,
// having sent nothing.
#[tokio::test]
async fn a_denied_provider_leaving_no_route_blocks_the_turn() {
    let lab = Lab::new();
    let (url, seen) = messages_server("never").await;
    local_and_cloud(&lab, &url, "");
    deny(
        &lab,
        oath_core::capability::PolicySetting::ProviderAnthropic,
    );
    let rt = lab.runtime();
    let (_, outcome) = turn(&rt, "hello").await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::PolicyBlocked,
        "{:?}",
        outcome.failure
    );
    assert!(seen.lock().unwrap().is_empty());
}

// A session's pin keeps its turns within it, and one nothing satisfies blocks
// the turn rather than escaping.
#[tokio::test]
async fn a_sessions_pin_is_kept_and_one_nothing_satisfies_blocks() {
    let lab = Lab::new();
    let agent = lab.script("agent", &[respond("pinned")]);
    let other = lab.script("other", &[respond("unpinned")]);
    lab.models(&format!(
        "{}\n[models.second]\nfamily = \"scripted\"\nversion = \"2\"\ncontext_limit = 128000\n\
         output_limit = 8192\ntools = true\nquality = {{ AGENT_FOREGROUND = 500 }}\n\
         [deployments.preferred]\nmodel = \"second\"\nprovider = \"scripted\"\nscript = \"{}\"\n",
        scripted_file(&[("homelab", &agent, "")]),
        other.display()
    ));
    let rt = lab.runtime();
    let session = rt.create_session("work").await.unwrap();
    pin(
        &lab,
        session,
        oath_core::session::RoutePinKind::Model,
        "fake",
    );
    let outcome = rt
        .prompt(session, "hello", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("pinned"),
        "despite the other's quality"
    );

    let session = rt.create_session("work").await.unwrap();
    pin(
        &lab,
        session,
        oath_core::session::RoutePinKind::Provider,
        "anthropic",
    );
    let outcome = rt
        .prompt(session, "hello", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::PolicyBlocked,
        "{:?}",
        outcome.failure
    );
}

// A model's configured quality for the workload decides between candidates, and
// the decision's policy version is the digest of the configuration it read.
#[tokio::test]
async fn configured_quality_decides_and_the_decision_names_what_it_read() {
    let lab = Lab::new();
    let low = lab.script("low", &[respond("low")]);
    let high = lab.script("high", &[respond("high")]);
    let file = |second_quality: u32| {
        format!(
            "{}\n[models.second]\nfamily = \"scripted\"\nversion = \"2\"\ncontext_limit = 128000\n\
             output_limit = 8192\ntools = true\nquality = {{ AGENT_FOREGROUND = {second_quality} }}\n\
             [deployments.second]\nmodel = \"second\"\nprovider = \"scripted\"\nscript = \"{}\"\n",
            scripted_file(&[("first", &low, "")]),
            high.display()
        )
    };
    lab.models(&file(500));
    let rt = lab.runtime();
    let (_, outcome) = turn(&rt, "hello").await;
    assert_eq!(outcome.assistant_message.as_deref(), Some("high"));
    let version = lab.route().policy_version;
    assert!(version.starts_with("blake3:"), "{version}");
    drop(rt);

    lab.models(&file(501));
    let rt = lab.runtime();
    let _ = turn(&rt, "hello").await;
    let versions: Vec<String> = lab
        .events()
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::RouteSelected(r) => Some(r.route_decision_id),
            _ => None,
        })
        .map(|id| {
            inference::get_route(&lab.db.reader().unwrap(), id)
                .unwrap()
                .unwrap()
                .policy_version
        })
        .collect();
    assert_eq!(versions.len(), 2);
    assert_ne!(versions[0], versions[1], "the configuration changed");
}

// An invocation its provider did not cost is costed at the deployment's
// configured price, and says the price is where it came from.
#[tokio::test]
async fn an_invocation_is_costed_at_its_deployments_configured_price() {
    let lab = Lab::new();
    let (url, _) = messages_server("ready").await;
    lab.models(&format!(
        "{}pricing = {{ input = 3.0, output = 15.0 }}\n",
        anthropic_file(&url)
    ));
    lab.credentials(
        "schema_version = 1\n[credentials.work-key]\ndeployment = \"direct\"\nenvironment = \"K\"\n",
    );
    let rt = lab.runtime();
    let (_, outcome) = turn(&rt, "are you ready?").await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let invocation_id = lab
        .events()
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::InferenceInvocationStarted(s) => Some(s.invocation_id),
            _ => None,
        })
        .unwrap();
    let invocation = inference::get_invocation(&lab.db.reader().unwrap(), invocation_id)
        .unwrap()
        .unwrap();
    // Ten input tokens at 3 and one output token at 15, per million.
    assert_eq!(invocation.usage.cost_micros, Some(45));
    assert_eq!(
        invocation.usage.cost_source,
        Some(oath_core::inference::CostSource::Price)
    );
}

/// One scripted model of default quality, `homelab`, and a better one,
/// `preferred`, of the model `second`.
fn two_qualities(agent: &Path, other: &Path) -> String {
    format!(
        "{}\n[models.second]\nfamily = \"scripted\"\nversion = \"2\"\ncontext_limit = 128000\n\
         output_limit = 8192\ntools = true\nquality = {{ AGENT_FOREGROUND = 500 }}\n\
         [deployments.preferred]\nmodel = \"second\"\nprovider = \"scripted\"\nscript = \"{}\"\n",
        scripted_file(&[("homelab", agent, "")]),
        other.display()
    )
}

// An agent holds one lease for its task, and every decision its turns make
// under it names it; the session's close ends it, since nothing of the session
// holds a route past it.
#[tokio::test]
async fn a_tasks_turns_hold_one_lease_until_its_session_closes() {
    let lab = Lab::new();
    let script = lab.script("agent", &[respond("one"), respond("two")]);
    lab.models(&scripted_file(&[("homelab", &script, "")]));
    let rt = lab.runtime();
    let session = rt.create_session("work").await.unwrap();
    for message in ["first", "second"] {
        let outcome = rt
            .prompt(session, message, Cancellation::new())
            .await
            .unwrap();
        assert_eq!(
            outcome.outcome,
            LoopOutcome::TurnComplete,
            "{:?}",
            outcome.failure
        );
    }

    let leases = lab.leases();
    assert_eq!(leases.len(), 1, "{leases:?}");
    let lease = &leases[0];
    let record = oath_store::repository::session::get(&lab.db.reader().unwrap(), session)
        .unwrap()
        .unwrap();
    assert_eq!(lease.agent_id, record.root_agent_id);
    assert_eq!(lease.task_id, record.current_task_id);
    assert_eq!(lease.session_id, session);
    assert_eq!(lease.ended_at, None, "held between the task's turns");
    let routes = lab.routes();
    assert_eq!(routes.len(), 2);
    assert!(routes.iter().all(|d| d.route_lease_id == Some(lease.id)));

    rt.close_session(record.principal_id, session, &Cancellation::new())
        .await
        .unwrap();
    let ended = catalog::get_lease(&lab.db.reader().unwrap(), lease.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        ended.end_reason,
        Some(oath_core::inference::LeaseEndReason::TaskEnded)
    );
    assert!(ended.ended_at.is_some());
}

// A person's pin elsewhere ends a task's lease, `PIN`, and the decision that
// follows begins another within the pin and names it.
#[tokio::test]
async fn a_pin_elsewhere_ends_a_tasks_lease_and_the_next_decision_begins_another() {
    let lab = Lab::new();
    let agent = lab.script("agent", &[respond("pinned")]);
    let other = lab.script("other", &[respond("preferred")]);
    lab.models(&two_qualities(&agent, &other));
    let rt = lab.runtime();
    let session = rt.create_session("work").await.unwrap();
    let first = rt
        .prompt(session, "hello", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(first.assistant_message.as_deref(), Some("preferred"));
    pin(
        &lab,
        session,
        oath_core::session::RoutePinKind::Model,
        "fake",
    );
    let second = rt
        .prompt(session, "again", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(second.assistant_message.as_deref(), Some("pinned"));

    let leases = lab.leases();
    assert_eq!(leases.len(), 2, "{leases:?}");
    let reader = lab.db.reader().unwrap();
    let homelab = catalog::find_deployment(&reader, "homelab")
        .unwrap()
        .unwrap();
    assert_eq!(
        leases[0].end_reason,
        Some(oath_core::inference::LeaseEndReason::Pin)
    );
    assert_eq!(leases[1].deployment_id, homelab.id);
    assert_eq!(leases[1].ended_at, None);
    assert_eq!(leases[1].task_id, leases[0].task_id, "the same task");
    let routes = lab.routes();
    assert_eq!(routes[0].route_lease_id, Some(leases[0].id));
    assert_eq!(routes[1].route_lease_id, Some(leases[1].id));
}

// A lease a stopped host left open ends, `HOST_RESTART`, when the next host
// starts, and that host's first decision begins another.
#[tokio::test]
async fn a_stopped_hosts_leases_end_at_the_next_start() {
    let lab = Lab::new();
    let script = lab.script("agent", &[respond("ready")]);
    lab.models(&scripted_file(&[("homelab", &script, "")]));
    let rt = lab.runtime();
    let session = rt.create_session("work").await.unwrap();
    rt.prompt(session, "hello", Cancellation::new())
        .await
        .unwrap();
    drop(rt);

    assert_eq!(
        oath_runtime::leases::recover_leases(
            &lab.db,
            &lab.writer,
            lab.clock.as_ref(),
            &oath_store::DeferredCause::none(),
        )
        .unwrap(),
        1
    );
    assert_eq!(
        oath_runtime::leases::recover_leases(
            &lab.db,
            &lab.writer,
            lab.clock.as_ref(),
            &oath_store::DeferredCause::none(),
        )
        .unwrap(),
        0,
        "a lease ends once"
    );
    let rt = lab.runtime();
    rt.prompt(session, "hello again", Cancellation::new())
        .await
        .unwrap();
    let leases = lab.leases();
    assert_eq!(leases.len(), 2, "{leases:?}");
    assert_eq!(
        leases[0].end_reason,
        Some(oath_core::inference::LeaseEndReason::HostRestart)
    );
    assert_eq!(leases[1].ended_at, None);
    assert_eq!(lab.routes()[1].route_lease_id, Some(leases[1].id));
}

fn fail(class: &str) -> serde_json::Value {
    json!({ "kind": "FAIL", "class": class, "message": format!("the provider said {class}") })
}

/// Two deployments of the one model, `first` and `second`, in that order.
fn first_and_second(lab: &Lab, first: &[serde_json::Value], second: &[serde_json::Value]) {
    let a = lab.script("first", first);
    let b = lab.script("second", second);
    lab.models(&scripted_file(&[("first", &a, ""), ("second", &b, "")]));
}

// An availability failure retries its route, as a new decision and invocation
// that names the attempt it retries, and an answer ends the chain; the lease
// holds through it.
#[tokio::test]
async fn an_overloaded_route_is_tried_again_and_its_answer_ends_the_chain() {
    let lab = Lab::new();
    first_and_second(&lab, &[fail("OVERLOADED"), respond("recovered")], &[]);
    let rt = lab.runtime();
    let (_, outcome) = turn(&rt, "hello").await;
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("recovered"),
        "{:?}",
        outcome.failure
    );

    let invocations = lab.invocations();
    assert_eq!(invocations.len(), 2);
    assert_eq!(
        invocations[0].error_class,
        Some(oath_core::inference::RetryReason::Overloaded)
    );
    assert_eq!(
        invocations[1].attempt_index,
        invocations[0].attempt_index + 1
    );
    assert_eq!(
        invocations[1].retry_of_invocation_id,
        Some(invocations[0].id)
    );
    assert_eq!(invocations[1].error_class, None);
    let routes = lab.routes();
    assert_eq!(routes[0].fallback_step, None);
    assert_eq!(
        routes[1].fallback_step,
        Some(oath_core::inference::FallbackStep::SameRoute)
    );
    assert_eq!(
        routes[1].selected_deployment_id,
        routes[0].selected_deployment_id
    );
    assert_eq!(lab.leases().len(), 1, "held through the retry");
}

// A route that keeps failing is given up after two retries, its circuit opens,
// its lease ends, and the chain moves to the same model on another deployment.
#[tokio::test]
async fn a_route_that_keeps_failing_falls_back_to_its_model_elsewhere() {
    let lab = Lab::new();
    first_and_second(
        &lab,
        &[
            fail("OVERLOADED"),
            fail("PROVIDER_INTERNAL"),
            fail("TIMEOUT"),
        ],
        &[respond("from the second")],
    );
    let rt = lab.runtime();
    let (_, outcome) = turn(&rt, "hello").await;
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("from the second"),
        "{:?}",
        outcome.failure
    );
    let reader = lab.db.reader().unwrap();
    let first = catalog::find_deployment(&reader, "first").unwrap().unwrap();
    let second = catalog::find_deployment(&reader, "second")
        .unwrap()
        .unwrap();
    use oath_core::inference::FallbackStep;
    let steps: Vec<_> = lab.routes().iter().map(|d| d.fallback_step).collect();
    assert_eq!(
        steps,
        [
            None,
            Some(FallbackStep::SameRoute),
            Some(FallbackStep::SameRoute),
            Some(FallbackStep::SameModelDeployment)
        ]
    );
    assert_eq!(lab.routes()[3].selected_deployment_id, second.id);
    assert!(
        lab.health().iter().any(|h| h.deployment_id == first.id
            && h.to == oath_core::inference::HealthState::OpenCircuit),
        "{:?}",
        lab.health()
    );
    let leases = lab.leases();
    assert_eq!(leases.len(), 2);
    assert_eq!(
        leases[0].end_reason,
        Some(oath_core::inference::LeaseEndReason::RouteFailed)
    );
    assert_eq!(leases[1].deployment_id, second.id);
}

// The constraint the person set is compiled at their own standing, whole at P2,
// in every call of a chain that changes route, on the deployment it fell back
// to as on the one it began on.
#[tokio::test]
async fn a_persons_constraint_is_compiled_on_every_route_of_a_chain_that_falls_back() {
    let lab = Lab::new();
    first_and_second(
        &lab,
        &[
            fail("OVERLOADED"),
            fail("PROVIDER_INTERNAL"),
            fail("TIMEOUT"),
        ],
        &[respond("from the second")],
    );
    let rt = lab.runtime();
    let session = rt
        .create_session_with(
            None,
            oath_runtime::InitialTask::new("work")
                .with_constraints(vec!["never push on a Friday".to_owned()]),
        )
        .await
        .unwrap();
    let outcome = rt
        .prompt(session, "hello", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("from the second"),
        "{:?}",
        outcome.failure
    );
    let reader = lab.db.reader().unwrap();
    let manifests: Vec<_> = lab
        .events()
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ContextCompiled(c) => Some(c.context_manifest_id),
            _ => None,
        })
        .map(|id| inference::get_manifest(&reader, id).unwrap().unwrap())
        .collect();
    let routes: std::collections::BTreeSet<_> = manifests
        .iter()
        .map(|m| {
            inference::get_route(&reader, m.route_decision_id)
                .unwrap()
                .unwrap()
                .selected_deployment_id
        })
        .collect();
    assert_eq!(routes.len(), 2, "compiled on both deployments");
    for manifest in &manifests {
        let persons = manifest
            .selected_fragments
            .iter()
            .find(|f| f.source_ref.ends_with("/user_constraints"))
            .expect("the person's constraint on every route");
        assert_eq!(
            persons.context_authority,
            oath_core::context::ContextAuthority::UserConstraint
        );
        assert_eq!(persons.fidelity, oath_core::context::Fidelity::Full);
        assert_eq!(
            persons.priority,
            Some(oath_core::context::ContextPriority::Anchors)
        );
    }
}

// A refusal returned as an error is the model's answer: the turn ends refused,
// the invocation completed with a refusal, and no other route is asked.
#[tokio::test]
async fn a_refusal_returned_as_an_error_ends_the_turn_refused_and_asks_no_one_else() {
    let lab = Lab::new();
    first_and_second(&lab, &[fail("SAFETY_REFUSAL")], &[respond("shopped")]);
    let rt = lab.runtime();
    let (_, outcome) = turn(&rt, "hello").await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::Refused,
        "{:?}",
        outcome.failure
    );
    let invocations = lab.invocations();
    assert_eq!(invocations.len(), 1, "no second attempt");
    assert_eq!(
        invocations[0].status,
        oath_core::inference::InvocationStatus::Completed
    );
    assert_eq!(
        invocations[0].finish_reason,
        Some(oath_core::inference::FinishReason::Refusal)
    );
    assert!(lab.health().is_empty(), "a refusal says nothing of health");
}

// The multi-provider routing acceptance, against loopback servers: a refusal
// the Messages API answers with, as an item of a completed answer, ends the
// turn refused, and the Responses deployment beside it, there to be shopped to,
// is never asked. The error form is above: no live provider sends one this
// harness can provoke, so the scripted model raises it.
#[tokio::test]
async fn a_providers_refusal_ends_the_turn_and_shops_nowhere() {
    let lab = Lab::new();
    let (messages, first) = loopback_server(
        "/v1/messages",
        vec![(
            200,
            json!({
                "id": "msg_refused",
                "type": "message",
                "role": "assistant",
                "content": [],
                "stop_reason": "refusal",
                "usage": { "input_tokens": 10, "output_tokens": 1 }
            }),
        )],
    )
    .await;
    let (responses, second) =
        loopback_server("/v1/responses", vec![(200, responses_answer("shopped"))]).await;
    two_providers(&lab, &messages, &responses);
    let rt = lab.runtime();
    let (_, outcome) = turn(&rt, "hello").await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::Refused,
        "{:?}",
        outcome.failure
    );
    assert_eq!(first.lock().unwrap().len(), 1);
    assert!(
        second.lock().unwrap().is_empty(),
        "no route was shopped for"
    );
    assert_eq!(lab.invocations().len(), 1, "no second attempt");
}

/// A refusal the model answers with, for `category`.
fn decline(category: &str) -> serde_json::Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "REFUSAL",
        "items": [{ "kind": "REFUSAL", "message": "I would rather not", "category": category }]
    })
}

/// Two models of the scripted provider, `strict`, preferred, and `other`, with
/// `strict` naming `other` to answer where it declines if `named`.
fn strict_and_other(
    lab: &Lab,
    strict: &[serde_json::Value],
    other: &[serde_json::Value],
    named: bool,
) {
    let (a, b) = (lab.script("strict", strict), lab.script("other", other));
    let model = |name: &str, quality: u32, extra: &str| {
        format!(
            "[models.{name}]\nfamily = \"{name}\"\nversion = \"1\"\ncontext_limit = 128000\n\
             output_limit = 8192\ntools = true\nquality = {{ AGENT_FOREGROUND = {quality} }}\n{extra}"
        )
    };
    lab.models(&format!(
        "schema_version = 1\n{}{}[deployments.a]\nmodel = \"strict\"\nprovider = \"scripted\"\n\
         script = \"{}\"\n[deployments.b]\nmodel = \"other\"\nprovider = \"scripted\"\n\
         script = \"{}\"\n",
        model(
            "strict",
            900,
            if named {
                "after_refusal = \"other\"\n"
            } else {
                ""
            }
        ),
        model("other", 100, ""),
        a.display(),
        b.display()
    ));
}

/// Every refusal recorded, in order.
fn refusals(lab: &Lab) -> Vec<oath_core::event::InferenceRefused> {
    lab.events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::InferenceRefused(refused) => Some(refused),
            _ => None,
        })
        .collect()
}

/// Why each turn ended, where it says.
fn endings(lab: &Lab) -> Vec<String> {
    lab.events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::TurnCompleted(completed) => completed.ending.map(|ending| ending.detail),
            _ => None,
        })
        .collect()
}

// A model its person named beforehand answers where another declines, once,
// said as it is; and for the rest of the task, whose conversation still holds
// what was declined, until the person pins a model.
#[tokio::test]
async fn a_model_named_beforehand_answers_where_another_declines() {
    let lab = Lab::new();
    strict_and_other(
        &lab,
        &[decline("cyber"), respond("strict again")],
        &[respond("other answers"), respond("other goes on")],
        true,
    );
    let rt = lab.runtime();
    let session = rt.create_session("work").await.unwrap();
    let say = async |message: &str| {
        rt.prompt(session, message, Cancellation::new())
            .await
            .unwrap()
    };
    let first = say("read this exploit").await;
    assert_eq!(
        first.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        first.failure
    );
    assert_eq!(first.assistant_message.as_deref(), Some("other answers"));
    let refused = refusals(&lab);
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].model, "strict");
    assert_eq!(refused[0].category.as_deref(), Some("cyber"));
    assert_eq!(refused[0].answered_by.as_deref(), Some("other"));
    assert!(!refused[0].blocked);
    assert_eq!(
        say("and then?").await.assistant_message.as_deref(),
        Some("other goes on"),
        "the task stays with the model that answered"
    );
    pin(
        &lab,
        session,
        oath_core::session::RoutePinKind::Model,
        "strict",
    );
    assert_eq!(
        say("once more").await.assistant_message.as_deref(),
        Some("strict again"),
        "a pin since is the person's choice"
    );
}

// A pin to the very model that declines does not stand in the way of the one
// its person named for when it does.
#[tokio::test]
async fn a_pin_to_the_model_that_declines_lets_the_one_named_for_it_answer() {
    let lab = Lab::new();
    strict_and_other(&lab, &[decline("bio")], &[respond("other answers")], true);
    let rt = lab.runtime();
    let session = rt.create_session("work").await.unwrap();
    pin(
        &lab,
        session,
        oath_core::session::RoutePinKind::Model,
        "strict",
    );
    let outcome = rt
        .prompt(session, "read this", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.assistant_message.as_deref(), Some("other answers"));
}

// No model is asked in another's place unless its person named one; nor for
// what a policy blocked, nor for a request no model would answer; and one named
// that declines too is the last asked.
#[tokio::test]
async fn no_model_is_asked_in_anothers_place_but_the_one_named_and_only_once() {
    for (first, second, named, asked) in [
        (decline("cyber"), respond("shopped"), false, 1),
        (fail("CONTENT_POLICY"), respond("shopped"), true, 1),
        (decline("reasoning_extraction"), respond("shopped"), true, 1),
        (decline("cyber"), decline("cyber"), true, 2),
    ] {
        let lab = Lab::new();
        strict_and_other(&lab, &[first], &[second], named);
        let rt = lab.runtime();
        let (_, outcome) = turn(&rt, "hello").await;
        assert_eq!(
            outcome.outcome,
            LoopOutcome::Refused,
            "{:?}",
            outcome.failure
        );
        assert_eq!(lab.invocations().len(), asked);
        let refused = refusals(&lab);
        assert_eq!(refused.len(), asked);
        assert_eq!(refused.last().unwrap().answered_by, None);
        let said = endings(&lab).pop().unwrap();
        assert!(
            said.contains("I would rather not") || said.contains("the provider said"),
            "{said}"
        );
    }
}

// The model named, but not there to be asked, leaves the refusal standing and
// says so.
#[tokio::test]
async fn a_named_model_that_cannot_be_asked_leaves_the_refusal_standing() {
    let lab = Lab::new();
    strict_and_other(&lab, &[decline("cyber")], &[], true);
    let text = std::fs::read_to_string(lab.config_dir().join("models.toml")).unwrap();
    lab.models(&text.replace(
        "[models.other]\n",
        "[models.other]\nlifecycle = \"DISABLED\"\n",
    ));
    let rt = lab.runtime();
    let (_, outcome) = turn(&rt, "hello").await;
    assert_eq!(outcome.outcome, LoopOutcome::Refused);
    let said = endings(&lab).pop().unwrap();
    assert!(
        said.contains("`other`, named to answer in its place, could not be asked"),
        "{said}"
    );
}

// What a model declined is left out of what later turns are shown, the task's
// objective where that is its words among it, since a conversation that still
// holds it is declined again; a note stands in its place, and the ledger keeps
// it.
#[tokio::test]
async fn what_was_declined_is_left_out_of_what_later_turns_are_shown() {
    let lab = Lab::new();
    let mut refused = messages_answer("");
    refused["content"] = json!([
        { "type": "text", "text": "partial-words" },
    ]);
    refused["stop_reason"] = json!("refusal");
    refused["stop_details"] =
        json!({ "type": "refusal", "category": "bio", "explanation": "It names a pathogen." });
    let (url, seen) = loopback_server(
        "/v1/messages",
        vec![(200, refused), (200, messages_answer("hello"))],
    )
    .await;
    lab.models(&anthropic_file(&url));
    lab.credentials(
        "schema_version = 1\n[credentials.work-key]\ndeployment = \"direct\"\nenvironment = \"K\"\n",
    );
    let rt = lab.runtime();
    let asked = "grow the zarquon culture";
    let session = rt.create_session(asked).await.unwrap();
    let first = rt
        .prompt(session, asked, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(first.outcome, LoopOutcome::Refused, "{:?}", first.failure);
    let said = endings(&lab).pop().unwrap();
    assert!(
        said.contains("`sonnet` declined this (bio): It names a pathogen."),
        "{said}"
    );
    assert_eq!(
        lab.count("session.assistant_message.completed"),
        0,
        "what it had written is no answer"
    );
    let second = rt
        .prompt(session, "say hello instead", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(second.outcome, LoopOutcome::TurnComplete);
    let sent = seen.lock().unwrap().clone();
    assert_eq!(sent.len(), 2);
    assert!(sent[0].contains("zarquon"));
    assert!(!sent[1].contains("zarquon"), "{}", sent[1]);
    assert!(!sent[1].contains("partial-words"));
    assert!(sent[1].contains("a model declined what the person asked here"));
    assert!(sent[1].contains("say hello instead"));
    assert!(
        lab.events()
            .iter()
            .any(|e| serde_json::to_string(&e.payload)
                .unwrap()
                .contains("zarquon")),
        "the ledger keeps it"
    );
}

// A rejected credential is never tried again; the chain moves on at once, and
// later decisions exclude it as `CREDENTIAL_FAILED`.
#[tokio::test]
async fn a_rejected_credential_moves_on_and_is_not_tried_again() {
    let lab = Lab::new();
    first_and_second(
        &lab,
        &[fail("AUTHENTICATION")],
        &[respond("one"), respond("two")],
    );
    let rt = lab.runtime();
    let session = rt.create_session("work").await.unwrap();
    for message in ["hello", "again"] {
        let outcome = rt
            .prompt(session, message, Cancellation::new())
            .await
            .unwrap();
        assert_eq!(
            outcome.outcome,
            LoopOutcome::TurnComplete,
            "{:?}",
            outcome.failure
        );
    }
    let routes = lab.routes();
    assert_eq!(
        routes[1].fallback_step,
        Some(oath_core::inference::FallbackStep::SameModelDeployment),
        "no retry of the rejected route"
    );
    let first = catalog::find_deployment(&lab.db.reader().unwrap(), "first")
        .unwrap()
        .unwrap();
    assert!(
        routes[2]
            .exclusions
            .iter()
            .any(|e| e.deployment_id == first.id && e.reason.starts_with("CREDENTIAL_FAILED")),
        "{:?}",
        routes[2].exclusions
    );
    assert_eq!(lab.invocations().len(), 3);
}

// A chain makes at most six invocations, then the turn fails and says so.
#[tokio::test]
async fn a_chain_is_spent_after_six_invocations() {
    let lab = Lab::new();
    let down = [fail("OVERLOADED"), fail("OVERLOADED"), fail("OVERLOADED")];
    first_and_second(&lab, &down, &down);
    let rt = lab.runtime();
    let (_, outcome) = turn(&rt, "hello").await;
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    let failure = outcome.failure.unwrap_or_default();
    assert!(failure.contains("6 invocations"), "{failure}");
    assert_eq!(lab.invocations().len(), 6);
}

// With every route given up, the turn fails, naming the provider's failure and
// each deployment and why it was excluded.
#[tokio::test]
async fn with_nowhere_left_to_go_the_turn_fails_naming_each_route() {
    let lab = Lab::new();
    let only = lab.script("only", &[fail("UNSUPPORTED_PARAMETER")]);
    lab.models(&scripted_file(&[("only", &only, "")]));
    let rt = lab.runtime();
    let (_, outcome) = turn(&rt, "hello").await;
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    let failure = outcome.failure.unwrap_or_default();
    assert!(failure.contains("UNSUPPORTED_PARAMETER"), "{failure}");
    assert!(failure.contains("only: "), "{failure}");
    assert_eq!(
        lab.invocations()[0].error_class,
        Some(oath_core::inference::RetryReason::UnsupportedParameter)
    );
}

// Fifth step: below the workload's minimum only where
// `inference.routing.degraded_fallback` permits, which a project's own `ALLOW`
// cannot do, trusted or not.
#[tokio::test]
async fn a_degraded_fallback_needs_the_setting_and_no_project_can_give_it() {
    use oath_core::capability::{PolicyEffect, PolicyLayer, PolicySetting};
    let file = |lab: &Lab| {
        let strong = lab.script("strong", &[fail("AUTHENTICATION")]);
        let weak = lab.script("weak", &[respond("weak")]);
        lab.models(&format!(
            "{}\n[models.small]\nfamily = \"scripted\"\nversion = \"2\"\ncontext_limit = 128000\n\
             output_limit = 8192\ntools = true\nquality = {{ AGENT_FOREGROUND = 40 }}\n\
             [deployments.weak]\nmodel = \"small\"\nprovider = \"scripted\"\nscript = \"{}\"\n\
             [routing]\nminimum_quality = {{ AGENT_FOREGROUND = 80 }}\n",
            scripted_file(&[("strong", &strong, "")]),
            weak.display()
        ));
    };

    let lab = Lab::new();
    file(&lab);
    let (_, outcome) = turn(&lab.runtime(), "hello").await;
    assert_eq!(outcome.outcome, LoopOutcome::Failed, "silence denies it");
    assert!(
        outcome
            .failure
            .unwrap_or_default()
            .contains("minimum quality"),
        "and the failure says why"
    );

    let lab = Lab::new();
    file(&lab);
    rule(
        &lab,
        PolicySetting::RoutingDegradedFallback,
        PolicyEffect::Allow,
        PolicyLayer::Workspace,
    );
    let (_, outcome) = turn(&lab.runtime(), "hello").await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::Failed,
        "a project cannot permit it"
    );

    let lab = Lab::new();
    file(&lab);
    rule(
        &lab,
        PolicySetting::RoutingDegradedFallback,
        PolicyEffect::Allow,
        PolicyLayer::User,
    );
    let (_, outcome) = turn(&lab.runtime(), "hello").await;
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("weak"),
        "{:?}",
        outcome.failure
    );
    assert_eq!(
        lab.routes().last().unwrap().fallback_step,
        Some(oath_core::inference::FallbackStep::DegradedModel)
    );
}

const PROMOTE: &str =
    r#"{"action":"PROMOTE","merge_into":null,"stated_by_person":true,"reason":"said"}"#;

/// The curations of the session's one proposal, and its status.
fn curated(
    lab: &Lab,
    session: oath_core::ids::SessionId,
) -> (ProposalStatus, Vec<oath_core::memory::MemoryCuration>) {
    let reader = lab.db.reader().unwrap();
    let proposals = memory_repo::proposals_for_session(&reader, session, None).unwrap();
    assert_eq!(proposals.len(), 1, "{proposals:?}");
    (
        proposals[0].status,
        memory_repo::curations(&reader, proposals[0].id).unwrap(),
    )
}

/// The curator's decisions, in order: those of no turn and no agent.
fn curator_routes(lab: &Lab) -> Vec<oath_core::inference::RouteDecision> {
    lab.events()
        .iter()
        .filter(|e| e.turn_id.is_none() && e.agent_id.is_none())
        .filter_map(|e| match &e.payload {
            DomainEvent::RouteSelected(r) => Some(r.route_decision_id),
            _ => None,
        })
        .map(|id| {
            inference::get_route(&lab.db.reader().unwrap(), id)
                .unwrap()
                .unwrap()
        })
        .collect()
}

// The curator is routed by the one router and falls back as an agent does: its
// failing route is retried twice, then given up for another model serving
// memory, and the curation names the model that answered it.
#[tokio::test]
async fn the_curators_call_falls_back_as_an_agents_does() {
    let lab = Lab::new();
    let agent = lab.script(
        "agent",
        &[propose("releases ship on Tuesdays"), respond("noted")],
    );
    let failing = lab.script(
        "failing",
        &[fail("OVERLOADED"), fail("OVERLOADED"), fail("OVERLOADED")],
    );
    let spare = lab.script("spare", &[respond(PROMOTE)]);
    let memory = "workloads = [\"MEMORY_EXTRACTION\", \"MEMORY_CONSOLIDATION\"]\n";
    lab.models(&format!(
        "{}\n[models.other]\nfamily = \"scripted\"\nversion = \"2\"\ncontext_limit = 128000\n\
         output_limit = 8192\ntools = true\n\
         [deployments.spare]\nmodel = \"other\"\nprovider = \"scripted\"\nscript = \"{}\"\n{memory}",
        scripted_file(&[("agent", &agent, ""), ("failing", &failing, memory)]),
        spare.display()
    ));
    let rt = lab.runtime();
    let (session, _) = turn(&rt, "we ship releases on Tuesdays").await;

    let (status, curations) = curated(&lab, session);
    assert_eq!(status, ProposalStatus::Accepted, "{curations:?}");
    assert_eq!(
        curations.last().unwrap().curator_version,
        "model/scripted-2",
        "the model that answered"
    );
    let reader = lab.db.reader().unwrap();
    let failing_id = catalog::find_deployment(&reader, "failing")
        .unwrap()
        .unwrap()
        .id;
    let spare_id = catalog::find_deployment(&reader, "spare")
        .unwrap()
        .unwrap()
        .id;
    use oath_core::inference::FallbackStep;
    let routes = curator_routes(&lab);
    assert_eq!(
        routes.iter().map(|d| d.fallback_step).collect::<Vec<_>>(),
        [
            None,
            Some(FallbackStep::SameRoute),
            Some(FallbackStep::SameRoute),
            Some(FallbackStep::CompatibleModel)
        ]
    );
    assert_eq!(routes[0].selected_deployment_id, failing_id);
    assert_eq!(routes[3].selected_deployment_id, spare_id);

    // Each attempt is its own invocation, naming the one it retries, and the
    // failed ones record their class.
    let invocations: Vec<_> = lab
        .invocations()
        .into_iter()
        .filter(|i| routes.iter().any(|d| d.id == i.route_decision_id))
        .collect();
    assert_eq!(invocations.len(), 4);
    for pair in invocations.windows(2) {
        assert_eq!(pair[1].retry_of_invocation_id, Some(pair[0].id));
        assert_eq!(pair[1].attempt_index, pair[0].attempt_index + 1);
        assert_eq!(
            pair[0].error_class,
            Some(oath_core::inference::RetryReason::Overloaded)
        );
    }
    assert_eq!(invocations[3].error_class, None);
}

// A refusal returned to the curator is its model's answer: its invocation
// completes as a refusal, no other route is asked, and the proposal stays
// shadow.
#[tokio::test]
async fn a_curators_refusal_asks_no_one_else_and_keeps_the_proposal_shadow() {
    let lab = Lab::new();
    let agent = lab.script(
        "agent",
        &[propose("releases ship on Tuesdays"), respond("noted")],
    );
    let refusing = lab.script("refusing", &[fail("SAFETY_REFUSAL")]);
    let spare = lab.script("spare", &[respond(PROMOTE)]);
    let memory = "workloads = [\"MEMORY_EXTRACTION\"]\n";
    lab.models(&scripted_file(&[
        ("agent", &agent, ""),
        ("refusing", &refusing, memory),
        ("spare", &spare, memory),
    ]));
    let rt = lab.runtime();
    let (session, _) = turn(&rt, "we ship releases on Tuesdays").await;

    let (status, _) = curated(&lab, session);
    assert_eq!(status, ProposalStatus::Shadow);
    let routes = curator_routes(&lab);
    assert_eq!(routes.len(), 1, "no other route asked");
    let invocation = lab
        .invocations()
        .into_iter()
        .find(|i| i.route_decision_id == routes[0].id)
        .unwrap();
    assert_eq!(
        invocation.status,
        oath_core::inference::InvocationStatus::Completed
    );
    assert_eq!(
        invocation.finish_reason,
        Some(oath_core::inference::FinishReason::Refusal)
    );
    assert_eq!(invocation.error_class, None);
    assert!(
        lab.health()
            .iter()
            .all(|h| h.deployment_id != routes[0].selected_deployment_id),
        "a refusal says nothing of health"
    );
}

// The flags' agent and curator deployments are routed by one router, each
// recorded among the other's candidates and excluded by the workloads it
// serves, so neither reaches the other's.
#[tokio::test]
async fn the_shorthands_agent_and_curator_share_one_router_and_never_each_others_route() {
    let lab = Lab::new();
    let script = |turns: &[serde_json::Value]| ModelSource::Scripted {
        script: json!({ "turns": turns }).to_string(),
    };
    let rt = lab
        .try_runtime_with(
            script(&[propose("releases ship on Tuesdays"), respond("noted")]),
            Some(script(&[respond(PROMOTE)])),
            Arc::new(Resolver::default()),
        )
        .unwrap();
    let (session, _) = turn(&rt, "we ship releases on Tuesdays").await;
    let (status, _) = curated(&lab, session);
    assert_eq!(status, ProposalStatus::Accepted);

    let reader = lab.db.reader().unwrap();
    let agent_id = catalog::find_deployment(&reader, "scripted")
        .unwrap()
        .unwrap()
        .id;
    let curator_id = catalog::find_deployment(&reader, "scripted-curator")
        .unwrap()
        .unwrap()
        .id;
    let curator = curator_routes(&lab);
    assert_eq!(curator.len(), 1);
    assert_eq!(curator[0].selected_deployment_id, curator_id);
    assert!(
        curator[0]
            .exclusions
            .iter()
            .any(|e| e.deployment_id == agent_id)
    );
    let agent = lab.route();
    assert_eq!(agent.selected_deployment_id, agent_id);
    assert!(
        agent
            .exclusions
            .iter()
            .any(|e| e.deployment_id == curator_id)
    );
}

// One host's observations serve every workload: a rate limit the curator met
// cools a deployment the agent shares, and the agent's next turn routes
// elsewhere.
#[tokio::test]
async fn a_rate_limit_the_curator_meets_cools_the_route_for_the_agent_too() {
    let lab = Lab::new();
    let shared = lab.script(
        "shared",
        &[
            propose("releases ship on Tuesdays"),
            respond("noted"),
            fail("RATE_LIMIT"),
        ],
    );
    let spare = lab.script("spare", &[respond("from the spare")]);
    lab.models(&scripted_file(&[
        (
            "shared",
            &shared,
            "workloads = [\"AGENT_FOREGROUND\", \"MEMORY_EXTRACTION\"]\n",
        ),
        ("spare", &spare, ""),
    ]));
    let rt = lab.runtime();
    let (session, _) = turn(&rt, "we ship releases on Tuesdays").await;
    let (status, curations) = curated(&lab, session);
    assert_eq!(status, ProposalStatus::Shadow, "{curations:?}");
    let shared_id = catalog::find_deployment(&lab.db.reader().unwrap(), "shared")
        .unwrap()
        .unwrap()
        .id;
    assert!(
        lab.health()
            .iter()
            .any(|h| h.deployment_id == shared_id
                && h.to == oath_core::inference::HealthState::Cooldown),
        "{:?}",
        lab.health()
    );

    let outcome = rt
        .prompt(session, "and on Fridays?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("from the spare"),
        "{:?}",
        outcome.failure
    );
}

fn overflow(input_tokens: Option<u64>) -> serde_json::Value {
    let mut turn = fail("CONTEXT_OVERFLOW");
    if let Some(tokens) = input_tokens {
        turn["input_tokens"] = json!(tokens);
    }
    turn
}

/// Every manifest compiled, in order.
fn manifests(lab: &Lab) -> Vec<oath_core::context::ContextManifest> {
    lab.events()
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ContextCompiled(c) => Some(c.context_manifest_id),
            _ => None,
        })
        .map(|id| {
            inference::get_manifest(&lab.db.reader().unwrap(), id)
                .unwrap()
                .unwrap()
        })
        .collect()
}

// The multi-provider routing acceptance: context overflow compacts before a
// model switch. An overflow on the first route is met by a checkpoint forced on
// that route, covering everything before a quarter-length tail, and the first
// route answers; the second is never asked.
#[tokio::test]
async fn an_overflow_is_met_by_a_forced_checkpoint_on_its_route_not_by_another() {
    let lab = Lab::new();
    let mut first: Vec<_> = (1..=4).map(|n| respond(&format!("noted {n}"))).collect();
    first.push(overflow(None));
    first.push(respond("after compaction"));
    let a = lab.script("first", &first);
    let b = lab.script("second", &[respond("from the second")]);
    lab.models(&scripted_file(&[("first", &a, ""), ("second", &b, "")]));
    let rt = lab.runtime();
    let session = rt.create_session("work").await.unwrap();
    for n in 1..=4 {
        rt.prompt(session, &format!("point {n}"), Cancellation::new())
            .await
            .unwrap();
    }
    assert_eq!(
        lab.count("context.checkpoint.created"),
        0,
        "eight messages, none due yet"
    );

    let outcome = rt
        .prompt(session, "and now?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("after compaction"),
        "{:?}",
        outcome.failure
    );
    assert_eq!(lab.count("context.checkpoint.created"), 1, "forced");
    let reader = lab.db.reader().unwrap();
    let first_id = catalog::find_deployment(&reader, "first")
        .unwrap()
        .unwrap()
        .id;
    let routes = lab.routes();
    assert!(
        routes.iter().all(|d| d.selected_deployment_id == first_id),
        "the second is never routed to"
    );
    assert_eq!(
        routes.last().unwrap().fallback_step,
        Some(oath_core::inference::FallbackStep::SameRoute)
    );
    // Everything before the tail is the checkpoint's, so the compacted
    // compilation shows fewer messages than the one that overflowed.
    let compiled = manifests(&lab);
    let transcript = |m: &oath_core::context::ContextManifest| {
        m.selected_fragments
            .iter()
            .find(|f| f.source_ref == "session:transcript")
            .map(|f| f.token_cost)
    };
    let (overflowed, compacted) = (&compiled[compiled.len() - 2], &compiled[compiled.len() - 1]);
    assert!(
        transcript(compacted) < transcript(overflowed),
        "{:?} then {:?}",
        transcript(overflowed),
        transcript(compacted)
    );
}

// The multi-provider routing acceptance, against loopback servers has every
// criterion run, and found missing by the sweep: a Messages API overflow, as
// the provider words it, is met by a checkpoint forced on that route, which
// answers; the Responses deployment, there to be switched to, is never asked.
#[tokio::test]
async fn a_providers_overflow_compacts_on_its_route_before_any_switch() {
    let lab = Lab::new();
    let mut replies: Vec<(u16, serde_json::Value)> = (1..=4)
        .map(|n| (200, messages_answer(&format!("noted {n}"))))
        .collect();
    replies.push((
        400,
        json!({
            "type": "error",
            "error": {
                "type": "invalid_request_error",
                "message": "prompt is too long: 250000 tokens > 200000 maximum"
            }
        }),
    ));
    replies.push((200, messages_answer("after compaction")));
    let (messages, first) = loopback_server("/v1/messages", replies).await;
    let (responses, second) = loopback_server(
        "/v1/responses",
        vec![(200, responses_answer("from the second"))],
    )
    .await;
    two_providers(&lab, &messages, &responses);
    let rt = lab.runtime();
    let session = rt.create_session("work").await.unwrap();
    for n in 1..=4 {
        rt.prompt(session, &format!("point {n}"), Cancellation::new())
            .await
            .unwrap();
    }
    let outcome = rt
        .prompt(session, "and now?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("after compaction"),
        "{:?}",
        outcome.failure
    );
    assert_eq!(lab.count("context.checkpoint.created"), 1, "forced");
    // A prompt near what its provider holds is counted before it is sent, which
    // asks for no answer.
    let asked = first
        .lock()
        .unwrap()
        .iter()
        .filter(|sent| sent.contains("max_tokens"))
        .count();
    assert_eq!(asked, 6, "every call was the first's");
    assert!(
        second.lock().unwrap().is_empty(),
        "the second is never asked"
    );
    let overflowed = lab
        .invocations()
        .into_iter()
        .find(|i| i.error_class == Some(oath_inference::error::ErrorClass::ContextOverflow.into()))
        .expect("the overflow is recorded on its invocation");
    assert_eq!(
        overflowed.status,
        oath_core::inference::InvocationStatus::Failed
    );
}

// What the provider counted of an overflow corrects the route's estimate, so
// the same material is estimated larger when compiled again.
#[tokio::test]
async fn an_overflows_count_corrects_its_routes_estimate() {
    let lab = Lab::new();
    let only = lab.script("only", &[overflow(Some(20_000)), respond("fitted")]);
    lab.models(&scripted_file(&[("only", &only, "")]));
    let (_, outcome) = turn(&lab.runtime(), "hello").await;
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("fitted"),
        "{:?}",
        outcome.failure
    );
    let compiled = manifests(&lab);
    assert_eq!(compiled.len(), 2);
    let cost = |m: &oath_core::context::ContextManifest, source: &str| {
        m.selected_fragments
            .iter()
            .find(|f| f.source_ref == source)
            .map(|f| f.token_cost)
            .unwrap()
    };
    let policy = compiled[0]
        .selected_fragments
        .iter()
        .find(|f| f.kind == oath_core::context::FragmentKind::Policy)
        .map(|f| f.source_ref.clone())
        .expect("a policy fragment");
    assert!(
        cost(&compiled[1], &policy) > cost(&compiled[0], &policy),
        "{} then {}",
        cost(&compiled[0], &policy),
        cost(&compiled[1], &policy)
    );
}

// An overflow its compaction did not cure asks for a larger route. Another
// deployment of the same window is no remedy, and each decision says why it was
// passed over.
#[tokio::test]
async fn an_overflow_compaction_did_not_cure_moves_to_a_larger_window() {
    let lab = Lab::new();
    let small_a = lab.script("small-a", &[overflow(None), overflow(None)]);
    let small_b = lab.script("small-b", &[respond("from the same window")]);
    let large = lab.script("large", &[respond("from the larger")]);
    let model = |name: &str, window: u64, quality: u32| {
        format!(
            "\n[models.{name}]\nfamily = \"scripted\"\nversion = \"{name}\"\n\
             context_limit = {window}\noutput_limit = 8192\ntools = true\n\
             quality = {{ AGENT_FOREGROUND = {quality} }}\n"
        )
    };
    let deployment = |name: &str, model: &str, script: &Path| {
        format!(
            "\n[deployments.{name}]\nmodel = \"{model}\"\nprovider = \"scripted\"\nscript = \"{}\"\n",
            script.display()
        )
    };
    lab.models(&format!(
        "schema_version = 1\n{}{}{}{}{}",
        model("small", 128_000, 90),
        model("large", 200_000, 80),
        deployment("small-a", "small", &small_a),
        deployment("small-b", "small", &small_b),
        deployment("large", "large", &large),
    ));
    let (_, outcome) = turn(&lab.runtime(), "hello").await;
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("from the larger"),
        "{:?}",
        outcome.failure
    );
    let reader = lab.db.reader().unwrap();
    let small_b_id = catalog::find_deployment(&reader, "small-b")
        .unwrap()
        .unwrap()
        .id;
    let last = lab.routes().pop().unwrap();
    let passed_over = last
        .exclusions
        .iter()
        .find(|e| e.deployment_id == small_b_id)
        .expect("small-b was a candidate");
    assert!(
        passed_over.reason.contains("is below the required 128001"),
        "{}",
        passed_over.reason
    );
    assert_eq!(
        lab.invocations().len(),
        3,
        "two on small-a, then the larger"
    );
}

/// A Messages deployment `claude` at `messages` and a Responses deployment
/// `gpt` at `responses`, of two models, the first scoring higher, each with
/// a key bound to it.
fn two_providers(lab: &Lab, messages: &str, responses: &str) {
    lab.models(&format!(
        "schema_version = 1\n\
         [models.sonnet]\nfamily = \"claude\"\nversion = \"4.5\"\ncontext_limit = 200000\n\
         output_limit = 4096\ntools = true\nquality = {{ AGENT_FOREGROUND = 90 }}\n\
         [models.gpt]\nfamily = \"gpt\"\nversion = \"5\"\ncontext_limit = 400000\n\
         output_limit = 8192\ntools = true\nquality = {{ AGENT_FOREGROUND = 80 }}\n\
         [deployments.claude]\nmodel = \"sonnet\"\nprovider = \"anthropic\"\n\
         provider_model = \"claude-test\"\nendpoint = \"{messages}\"\ncredential = \"claude-key\"\n\
         [deployments.gpt]\nmodel = \"gpt\"\nprovider = \"openai\"\n\
         provider_model = \"gpt-test\"\nendpoint = \"{responses}\"\ncredential = \"gpt-key\"\n"
    ));
    lab.credentials(
        "schema_version = 1\n\
         [credentials.claude-key]\ndeployment = \"claude\"\n\
         keyring = { service = \"oath\", account = \"claude\" }\n\
         [credentials.gpt-key]\ndeployment = \"gpt\"\n\
         keyring = { service = \"oath\", account = \"gpt\" }\n",
    );
}

// A deployment of `openai` is reached through the Responses API, its key bound
// to it and sent as a bearer token, its model asked for by the deployment's
// name for it, and nothing stored at the provider.
#[tokio::test]
async fn an_openai_deployment_answers_through_the_responses_api() {
    let lab = Lab::new();
    let (messages, _) = messages_server("unused").await;
    let (responses, seen) =
        loopback_server("/v1/responses", vec![(200, responses_answer("ready"))]).await;
    two_providers(&lab, &messages, &responses);
    let rt = lab.runtime();
    let session = rt.create_session("work").await.unwrap();
    pin(
        &lab,
        session,
        oath_core::session::RoutePinKind::Provider,
        "openai",
    );
    let outcome = rt
        .prompt(session, "are you ready?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("ready"),
        "{:?}",
        outcome.failure
    );
    let sent = seen.lock().unwrap()[0].clone();
    assert!(
        sent.to_lowercase()
            .contains(&format!("authorization: bearer {KEY}").to_lowercase()),
        "the key, as a bearer token"
    );
    let body: serde_json::Value =
        serde_json::from_str(&sent[sent.find("\r\n\r\n").unwrap() + 4..]).unwrap();
    assert_eq!(body["model"], "gpt-test");
    assert_eq!(body["store"], false);
    let reader = lab.db.reader().unwrap();
    let binding = credential::find(&reader, "gpt-key").unwrap().unwrap();
    let route = lab.route();
    assert_eq!(route.selected_credential_binding_id, Some(binding.id));
    assert_eq!(
        catalog::find_deployment(&reader, "gpt")
            .unwrap()
            .unwrap()
            .provider,
        ProviderKind::Openai
    );
}

// The multi-provider routing acceptance: a route switches providers without
// session loss. A session whose first provider fails mid-task finishes on the
// second, which is shown what the first heard, from the same records.
#[tokio::test]
async fn a_session_whose_first_provider_fails_finishes_on_the_second_from_the_same_records() {
    let lab = Lab::new();
    let overloaded = json!({
        "type": "error",
        "error": { "type": "overloaded_error", "message": "busy" }
    });
    let (messages, _) = loopback_server(
        "/v1/messages",
        vec![(200, messages_answer("noted")), (529, overloaded)],
    )
    .await;
    let (responses, seen) = loopback_server(
        "/v1/responses",
        vec![(200, responses_answer("the code word is heron"))],
    )
    .await;
    two_providers(&lab, &messages, &responses);
    let rt = lab.runtime();
    let session = rt.create_session("work").await.unwrap();
    let first = rt
        .prompt(
            session,
            "remember: the code word is heron",
            Cancellation::new(),
        )
        .await
        .unwrap();
    assert_eq!(first.assistant_message.as_deref(), Some("noted"));

    let second = rt
        .prompt(session, "what is the code word?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        second.assistant_message.as_deref(),
        Some("the code word is heron"),
        "{:?}",
        second.failure
    );
    let asked = seen.lock().unwrap()[0].clone();
    assert!(
        asked.contains("the code word is heron") && asked.contains("noted"),
        "the second provider is shown the session's history from the records"
    );
    let reader = lab.db.reader().unwrap();
    let gpt = catalog::find_deployment(&reader, "gpt").unwrap().unwrap();
    let last = lab.routes().pop().unwrap();
    assert_eq!(last.selected_deployment_id, gpt.id);
    assert_eq!(
        last.fallback_step,
        Some(oath_core::inference::FallbackStep::CompatibleModel)
    );
}

/// A Chat Completions answer of `text`, with no usage reported.
fn chat_answer(text: &str) -> serde_json::Value {
    json!({
        "id": "chatcmpl-cfg",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": text },
            "finish_reason": "stop"
        }]
    })
}

// A compatible deployment on this machine, confined to this host's network and
// naming no credential, is reached over plain HTTP, sends no key, and is
// recorded where its address is.
#[tokio::test]
async fn a_compatible_deployment_on_this_hosts_network_answers_with_no_key() {
    let lab = Lab::new();
    let (url, seen) = loopback_server(
        "/v1/chat/completions",
        vec![(200, chat_answer("from the box"))],
    )
    .await;
    lab.models(&format!(
        "schema_version = 1\n[models.qwen]\nfamily = \"qwen\"\nversion = \"3\"\n\
         context_limit = 32000\noutput_limit = 2048\ntools = true\n\
         [deployments.box]\nmodel = \"qwen\"\nprovider = \"openai_compatible\"\n\
         provider_model = \"qwen3:8b\"\nendpoint = \"{url}\"\nlocal_network = true\n"
    ));
    let rt = lab.runtime();
    let (_, outcome) = turn(&rt, "hello").await;
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("from the box"),
        "{:?}",
        outcome.failure
    );
    let sent = seen.lock().unwrap()[0].to_lowercase();
    assert!(!sent.contains("authorization:"), "no key is sent");
    assert!(sent.contains("qwen3:8b"));
    let reader = lab.db.reader().unwrap();
    let deployment = catalog::find_deployment(&reader, "box").unwrap().unwrap();
    assert_eq!(deployment.provider, ProviderKind::OpenaiCompatible);
    assert!(deployment.local_network);
    assert!(
        deployment
            .policy_tags
            .contains(&oath_core::inference::PolicyTag::Local)
    );
    // None reported, none taken as the provider's.
    let invocation = lab.invocations().pop().unwrap();
    assert!(!invocation.usage.provider_reported);
}

// Where a deployment is is where its connections go. A deployment named by a
// host its endpoint cannot place is recorded where its operator's flag puts it,
// `LAN`, until a call reaches it on this machine, and is then recorded again,
// `LOCAL`, before anything routes again; another call there records nothing
// more. The host, `127.1`, is a name to the endpoint's rule, which reads only
// an address's full form, and 127.0.0.1 to the system's resolver, which reads
// the short one too.
#[tokio::test]
async fn a_deployment_is_recorded_again_where_its_connection_went() {
    use oath_core::inference::PolicyTag;
    let lab = Lab::new();
    let (url, seen) = loopback_server(
        "/v1/chat/completions",
        vec![(200, chat_answer("from the box"))],
    )
    .await;
    let named = url.replace("127.0.0.1", "127.1");
    lab.models(&format!(
        "schema_version = 1\n[models.qwen]\nfamily = \"qwen\"\nversion = \"3\"\n\
         context_limit = 32000\noutput_limit = 2048\ntools = true\n\
         [deployments.box]\nmodel = \"qwen\"\nprovider = \"openai_compatible\"\n\
         provider_model = \"qwen3:8b\"\nendpoint = \"{named}\"\nlocal_network = true\n"
    ));
    let rt = lab.runtime();
    let place = || {
        catalog::find_deployment(&lab.db.reader().unwrap(), "box")
            .unwrap()
            .unwrap()
            .place()
    };
    assert_eq!(place(), Some(PolicyTag::Lan), "as its flag places it");
    let recorded = lab.count("inference.deployment.recorded");

    let (_, outcome) = turn(&rt, "hello").await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(place(), Some(PolicyTag::Local), "where the call went");
    assert_eq!(lab.count("inference.deployment.recorded"), recorded + 1);
    let again = lab
        .events()
        .into_iter()
        .rev()
        .find_map(|e| match e.payload {
            DomainEvent::InferenceDeploymentRecorded(r) => Some(r.deployment),
            _ => None,
        })
        .unwrap();
    assert_eq!(again.policy_tags, [PolicyTag::Local]);
    assert!(again.local_network, "nothing else of it changed");

    let (_, outcome) = turn(&rt, "and again").await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(
        lab.count("inference.deployment.recorded"),
        recorded + 1,
        "no change, no record"
    );
}

// A pin is the person's act on a session of theirs that is still live, naming a
// model the host has recorded or a provider kind. The same pin twice, or an
// unpin of nothing, records nothing; each change is one event on the session's
// stream, attributed to the person.
#[tokio::test]
async fn a_person_pins_only_their_live_session_to_what_the_host_has_recorded() {
    use oath_core::session::RoutePinKind;
    let lab = Lab::new();
    let script = lab.script("agent", &[respond("one")]);
    lab.models(&scripted_file(&[("homelab", &script, "")]));
    let rt = lab.runtime();
    let session = rt.create_session("work").await.unwrap();
    let person = oath_core::principal::LOCAL_USER;
    let acts = authority(&lab);

    for (kind, target) in [
        (RoutePinKind::Model, "Not A Name"),
        (RoutePinKind::Provider, "gemini"),
        (RoutePinKind::Provider, "OPENAI"),
    ] {
        assert!(
            matches!(
                acts.pin_route(person, session, kind, target),
                Err(RuntimeError::Refused(_))
            ),
            "{target}"
        );
    }
    assert!(matches!(
        acts.pin_route(person, session, RoutePinKind::Model, "opus"),
        Err(RuntimeError::NotFound(_))
    ));
    let stranger = oath_core::ids::PrincipalId::generate();
    assert!(matches!(
        acts.pin_route(stranger, session, RoutePinKind::Model, "fake"),
        Err(RuntimeError::Refused(_))
    ));
    assert!(matches!(
        acts.pin_route(
            person,
            oath_core::ids::SessionId::generate(),
            RoutePinKind::Model,
            "fake"
        ),
        Err(RuntimeError::SessionNotFound(_))
    ));
    assert_eq!(
        lab.count("session.route.pinned"),
        0,
        "a refusal records nothing"
    );

    let (pinned, changed) = acts
        .pin_route(person, session, RoutePinKind::Model, "fake")
        .unwrap();
    assert!(changed);
    assert_eq!(pinned.principal_id, person);
    let (again, changed) = acts
        .pin_route(person, session, RoutePinKind::Model, "fake")
        .unwrap();
    assert!(!changed);
    assert_eq!(again, pinned);
    let (moved, changed) = acts
        .pin_route(person, session, RoutePinKind::Provider, "scripted")
        .unwrap();
    assert!(changed);
    assert_eq!(lab.count("session.route.pinned"), 2);
    let pinned_event = lab
        .events()
        .into_iter()
        .rev()
        .find(|e| e.payload.type_name() == "session.route.pinned")
        .unwrap();
    assert_eq!(pinned_event.principal_id, Some(person));
    assert_eq!(pinned_event.session_id, Some(session));
    let stored = oath_store::repository::session::get(&lab.db.reader().unwrap(), session)
        .unwrap()
        .unwrap();
    assert_eq!(stored.route_pin, Some(moved.clone()));

    assert!(matches!(
        acts.unpin_route(stranger, session),
        Err(RuntimeError::Refused(_))
    ));
    assert_eq!(acts.unpin_route(person, session).unwrap(), Some(moved));
    assert_eq!(acts.unpin_route(person, session).unwrap(), None);
    assert_eq!(lab.count("session.route.unpinned"), 1);

    // A session that has ended routes nothing more, so it is not pinned.
    rt.close(person, session, Cancellation::new())
        .await
        .unwrap();
    assert!(matches!(
        acts.pin_route(person, session, RoutePinKind::Model, "fake"),
        Err(RuntimeError::Refused(_))
    ));
}

/// The Anthropic deployment of [`anthropic_file`], its model taking `OFF`,
/// `LOW`, `MEDIUM` and `HIGH`, at `url`, bound to a key in the environment.
fn reasoning_anthropic(lab: &Lab, url: &str) {
    lab.models(&anthropic_file(url).replace(
        "tools = true\n",
        "tools = true\nreasoning = [\"OFF\", \"LOW\", \"MEDIUM\", \"HIGH\"]\n",
    ));
    lab.credentials(
        "schema_version = 1\n[credentials.work-key]\ndeployment = \"direct\"\nenvironment = \"K\"\n",
    );
}

/// The effort each request `seen` asked of the provider, in order: its
/// `output_config.effort`, or `off` where it turned thinking off.
fn efforts(seen: &Mutex<Vec<String>>) -> Vec<String> {
    seen.lock()
        .unwrap()
        .iter()
        .map(|raw| {
            let body: serde_json::Value =
                serde_json::from_str(raw.split_once("\r\n\r\n").unwrap().1).unwrap();
            match body.pointer("/output_config/effort") {
                Some(effort) => effort.as_str().unwrap().to_owned(),
                None => {
                    assert_eq!(body["thinking"]["type"], "disabled", "{body}");
                    "off".to_owned()
                }
            }
        })
        .collect()
}

// A turn asks the host's default where its session sets none, the session's own
// once a person sets it, from the next route decision, and the nearest level
// the deployment offers where it lacks it; each decision records the level
// asked of the provider beside the one preferred, and the request carries the
// first.
#[tokio::test]
async fn a_turn_asks_the_hosts_level_then_the_sessions_and_the_nearest_one_offered() {
    use oath_core::inference::ReasoningIntensity::{High, Low, Max, Medium, Off};
    let lab = Lab::new();
    let (url, seen) = messages_server("thought").await;
    reasoning_anthropic(&lab, &url);
    let rt = lab.runtime_preferring(Medium, None);
    let acts = authority(&lab).with_default_reasoning(Some(Medium));
    let person = oath_core::principal::LOCAL_USER;
    // What a person may choose among is what the deployment takes, each in order.
    let [takes] = &rt.models_take()[..] else {
        panic!("one model");
    };
    assert_eq!(takes.reasoning, [Off, Low, Medium, High]);
    assert_eq!(
        takes.speeds,
        [
            oath_core::inference::Speed::Standard,
            oath_core::inference::Speed::Fast
        ]
    );
    assert_eq!(
        takes.providers,
        [oath_core::inference::ProviderKind::Anthropic]
    );
    let session = rt.create_session("work").await.unwrap();
    let prompt = |text: &'static str| {
        let rt = &rt;
        async move {
            let outcome = rt.prompt(session, text, Cancellation::new()).await.unwrap();
            assert_eq!(
                outcome.outcome,
                LoopOutcome::TurnComplete,
                "{:?}",
                outcome.failure
            );
        }
    };
    prompt("one").await;
    // `None` returns the session to the host's default.
    for level in [Some(High), Some(Max), Some(Off), None, Some(Low)] {
        let (own, changed) = acts.set_reasoning(person, session, level).unwrap();
        assert!(changed, "{level:?}");
        assert_eq!(own.map(|own| own.level), level);
        prompt("again").await;
    }
    assert_eq!(
        efforts(&seen),
        ["medium", "high", "high", "off", "medium", "low"],
        "the nearest offered for Max"
    );
    let decisions: Vec<_> = lab
        .routes()
        .iter()
        .map(|route| (route.reasoning_effort, route.reasoning_asked))
        .collect();
    assert_eq!(
        decisions,
        [
            (Medium, Some(Medium)),
            (High, Some(High)),
            (High, Some(Max)),
            (Off, Some(Off)),
            (Medium, Some(Medium)),
            (Low, Some(Low)),
        ]
    );
    let recorded: Vec<_> = lab
        .events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::RouteSelected(selected) => {
                Some((selected.reasoning_effort, selected.reasoning_asked))
            }
            _ => None,
        })
        .collect();
    assert_eq!(recorded, decisions, "the ledger says what the rows say");
    assert_eq!(lab.count("session.reasoning.set"), 5);
}

// A person sets how fast their session's calls are served, from the next; none returns them
// to each deployment's own, the same again records nothing, and another's session is not
// theirs to set.
#[tokio::test]
async fn a_sessions_speed_is_its_persons_and_goes_with_its_calls() {
    use oath_core::inference::Speed::{Fast, Standard};
    let lab = Lab::new();
    let (url, seen) = messages_server("thought").await;
    reasoning_anthropic(&lab, &url);
    let rt = lab.runtime();
    let acts = authority(&lab);
    let person = oath_core::principal::LOCAL_USER;
    let session = rt.create_session("work").await.unwrap();
    for (speed, changed) in [
        (None, false),
        (Some(Fast), true),
        (Some(Fast), false),
        (Some(Standard), true),
        (None, true),
    ] {
        let (own, was) = acts.set_speed(person, session, speed).unwrap();
        assert_eq!((own.map(|own| own.speed), was), (speed, changed));
        rt.prompt(session, "go on", Cancellation::new())
            .await
            .unwrap();
    }
    let speeds: Vec<bool> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|raw| raw.contains("\"speed\":\"fast\""))
        .collect();
    assert_eq!(speeds, [false, true, true, false, false]);
    assert_eq!(lab.count("session.speed.set"), 3);
    let stranger = oath_core::ids::PrincipalId::generate();
    assert!(matches!(
        acts.set_speed(stranger, session, Some(Fast)),
        Err(RuntimeError::Refused(_))
    ));
}

// A host built with no default, as an embedding's or a test's is, asks a
// deployment for the least it offers and records no preference.
#[tokio::test]
async fn a_host_with_no_default_asks_for_the_least_and_records_no_preference() {
    let lab = Lab::new();
    let (url, seen) = messages_server("plain").await;
    reasoning_anthropic(&lab, &url);
    let rt = lab
        .try_runtime(ModelSource::Configured, Arc::new(Resolver::default()))
        .unwrap();
    let (_, outcome) = turn(&rt, "hello").await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(efforts(&seen), ["off"]);
    let route = lab.route();
    assert_eq!(
        route.reasoning_effort,
        oath_core::inference::ReasoningIntensity::Off
    );
    assert_eq!(route.reasoning_asked, None);
}

// A profile's requirements reach its agent's intent, so the root profile a
// person's file gives a level is routed at it, over the person's own
// preference, and never approximated.
#[tokio::test]
async fn a_root_profiles_reasoning_requirement_stands_over_the_persons_level() {
    use oath_core::inference::ReasoningIntensity::{High, Low};
    let lab = Lab::new();
    let (url, seen) = messages_server("required").await;
    reasoning_anthropic(&lab, &url);
    let profiles = lab.dir.path().join("profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    std::fs::write(
        profiles.join("root.toml"),
        "schema_version = 1\nname = \"root\"\nversion = 2\n\
         role = \"Works one task in one workspace\"\nepistemic_role = \"IMPLEMENTER\"\n\
         instructions = \"Plan first.\"\n[inference]\nreasoning = \"LOW\"\n",
    )
    .unwrap();
    let rt = lab.runtime_preferring(High, Some(profiles));
    let session = rt.create_session("work").await.unwrap();
    authority(&lab)
        .set_reasoning(oath_core::principal::LOCAL_USER, session, Some(High))
        .unwrap();
    let outcome = rt
        .prompt(session, "hello", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(efforts(&seen), ["low"]);
    let route = lab.route();
    assert_eq!(route.reasoning_effort, Low);
    assert_eq!(
        route.reasoning_asked, None,
        "a requirement, not a preference"
    );
}

// The session's level is its person's to set, and only while it can still
// route; setting the level it has, or returning to the default with none,
// records nothing.
#[tokio::test]
async fn a_person_sets_only_their_live_sessions_reasoning_and_the_same_level_records_nothing() {
    use oath_core::inference::ReasoningIntensity::High;
    let lab = Lab::new();
    let script = lab.script("agent", &[respond("one")]);
    lab.models(&scripted_file(&[("homelab", &script, "")]));
    let rt = lab.runtime();
    let session = rt.create_session("work").await.unwrap();
    let person = oath_core::principal::LOCAL_USER;
    let acts = authority(&lab);
    let stranger = oath_core::ids::PrincipalId::generate();
    assert!(matches!(
        acts.set_reasoning(stranger, session, Some(High)),
        Err(RuntimeError::Refused(_))
    ));
    assert!(matches!(
        acts.set_reasoning(person, oath_core::ids::SessionId::generate(), Some(High)),
        Err(RuntimeError::SessionNotFound(_))
    ));
    assert_eq!(
        acts.set_reasoning(person, session, None).unwrap(),
        (None, false)
    );
    assert_eq!(lab.count("session.reasoning.set"), 0, "nothing changed");

    let (own, changed) = acts.set_reasoning(person, session, Some(High)).unwrap();
    assert!(changed);
    let own = own.unwrap();
    assert_eq!((own.level, own.principal_id), (High, person));
    let (again, changed) = acts.set_reasoning(person, session, Some(High)).unwrap();
    assert!(!changed);
    assert_eq!(again, Some(own));
    assert_eq!(lab.count("session.reasoning.set"), 1);
    let event = lab
        .events()
        .into_iter()
        .find(|e| e.payload.type_name() == "session.reasoning.set")
        .unwrap();
    assert_eq!(event.principal_id, Some(person));
    assert_eq!(event.session_id, Some(session));
    assert!(matches!(
        event.payload,
        DomainEvent::SessionReasoningSet(oath_core::event::SessionReasoningSet {
            level: Some(High),
            set_by,
            ..
        }) if set_by == person
    ));
    let stored = |lab: &Lab| {
        oath_store::repository::session::get(&lab.db.reader().unwrap(), session)
            .unwrap()
            .unwrap()
            .reasoning
    };
    assert_eq!(stored(&lab), Some(own));
    assert_eq!(
        acts.set_reasoning(person, session, None).unwrap(),
        (None, true)
    );
    assert_eq!(stored(&lab), None);
    assert_eq!(lab.count("session.reasoning.set"), 2);

    // A session that has ended routes nothing more.
    rt.close(person, session, Cancellation::new())
        .await
        .unwrap();
    assert!(matches!(
        acts.set_reasoning(person, session, Some(High)),
        Err(RuntimeError::Refused(_))
    ));
}

// The current route a person is shown is the root's open lease, by its model's
// configured name and its provider; none before its first turn, and none once
// its session's close has ended it.
#[tokio::test]
async fn the_current_route_is_the_roots_open_lease_by_model_and_provider() {
    let lab = Lab::new();
    let script = lab.script("agent", &[respond("one")]);
    lab.models(&scripted_file(&[("homelab", &script, "")]));
    let rt = lab.runtime();
    let session = rt.create_session("work").await.unwrap();
    assert_eq!(
        oath_runtime::inspect::current_route(&lab.db, session).unwrap(),
        None
    );
    rt.prompt(session, "hello", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        oath_runtime::inspect::current_route(&lab.db, session).unwrap(),
        Some(("fake".to_owned(), ProviderKind::Scripted))
    );
    rt.close(
        oath_core::principal::LOCAL_USER,
        session,
        Cancellation::new(),
    )
    .await
    .unwrap();
    assert_eq!(
        oath_runtime::inspect::current_route(&lab.db, session).unwrap(),
        None
    );
}

/// A Responses API answer that reasoned, its reasoning encrypted as
/// `encrypted`, and called `inspect.file` on `path`, as `call_id`.
fn responses_reasoned_call(call_id: &str, encrypted: &str, path: &str) -> serde_json::Value {
    json!({
        "id": format!("resp_{call_id}"),
        "object": "response",
        "status": "completed",
        "output": [
            {
                "type": "reasoning", "id": format!("rs_{call_id}"), "summary": [],
                "encrypted_content": encrypted
            },
            {
                "type": "function_call", "id": format!("fc_{call_id}"), "call_id": call_id,
                "name": "inspect_file", "arguments": json!({ "path": path }).to_string(),
                "status": "completed"
            }
        ],
        "usage": {
            "input_tokens": 10,
            "input_tokens_details": { "cached_tokens": 0 },
            "output_tokens": 50,
            "output_tokens_details": { "reasoning_tokens": 40 }
        }
    })
}

/// The OpenAI deployments `endpoints` name, in order, each of one model that
/// reasons, each bound to a key of its own.
fn reasoning_openai(lab: &Lab, endpoints: &[(&str, &str)]) {
    let mut models = String::from(
        "schema_version = 1\n\
         [models.gpt]\nfamily = \"gpt\"\nversion = \"5\"\ncontext_limit = 400000\n\
         output_limit = 8192\ntools = true\nreasoning = [\"OFF\", \"LOW\", \"MEDIUM\", \"HIGH\"]\n\
         quality = { AGENT_FOREGROUND = 80 }\n",
    );
    let mut credentials = String::from("schema_version = 1\n");
    for (name, endpoint) in endpoints {
        models.push_str(&format!(
            "[deployments.{name}]\nmodel = \"gpt\"\nprovider = \"openai\"\n\
             provider_model = \"gpt-test\"\nendpoint = \"{endpoint}\"\ncredential = \"{name}-key\"\n"
        ));
        credentials.push_str(&format!(
            "[credentials.{name}-key]\ndeployment = \"{name}\"\n\
             keyring = {{ service = \"oath\", account = \"{name}\" }}\n"
        ));
    }
    lab.models(&models);
    lab.credentials(&credentials);
}

/// The bodies of the requests `seen`, in order.
fn bodies(seen: &Mutex<Vec<String>>) -> Vec<serde_json::Value> {
    seen.lock()
        .unwrap()
        .iter()
        .map(|raw| serde_json::from_str(raw.split_once("\r\n\r\n").unwrap().1).unwrap())
        .collect()
}

/// Each input item of `body` after its policy and the user input, as its type
/// and its call or item id.
fn shape(body: &serde_json::Value) -> Vec<String> {
    body["input"].as_array().unwrap()[2..]
        .iter()
        .map(|item| {
            let kind = item["type"].as_str().unwrap();
            match item["type"].as_str() {
                Some("reasoning") => format!("{kind} {}", item["id"].as_str().unwrap()),
                _ => kind.to_owned(),
            }
        })
        .collect()
}

/// Whether any file under `dir` holds `needle`'s bytes.
fn any_file_holds(dir: &Path, needle: &[u8]) -> Option<PathBuf> {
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

/// How much of its turn's reasoning each invocation carried, oldest
/// first, as its record and its completion both say: `(items, withheld)`.
fn carried_counts(lab: &Lab) -> Vec<Option<(u32, u32)>> {
    let pair = |counts: Option<oath_core::inference::ReasoningCarriedCounts>| {
        counts.map(|c| (c.items(), c.withheld()))
    };
    let completions: Vec<_> = lab
        .events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::InferenceInvocationCompleted(c) => Some(c),
            _ => None,
        })
        .collect();
    completions
        .iter()
        .map(|completed| {
            let record =
                inference::get_invocation(&lab.db.reader().unwrap(), completed.invocation_id)
                    .unwrap()
                    .unwrap();
            assert_eq!(
                record.reasoning_carried, completed.reasoning_carried,
                "the record says as the completion"
            );
            pair(completed.reasoning_carried)
        })
        .collect()
}

// A turn keeps each answer's reasoning in memory and sends it to each later
// call of the turn on its deployment, verbatim, right before the call it led
// to, the answers in order; nothing of it reaches the ledger, the current state
// or the artifacts, and the next turn starts with none.
#[tokio::test]
async fn a_turns_later_calls_carry_its_answers_reasoning_and_nothing_stores_it() {
    let lab = Lab::new();
    std::fs::write(lab.dir.path().join("work/notes.txt"), "one\ntwo\n").unwrap();
    let (url, seen) = loopback_server(
        "/v1/responses",
        vec![
            (
                200,
                responses_reasoned_call("c1", "ENC-ONE-7f3a", "notes.txt"),
            ),
            (
                200,
                responses_reasoned_call("c2", "ENC-TWO-7f3a", "notes.txt"),
            ),
            (200, responses_answer("read twice")),
        ],
    )
    .await;
    reasoning_openai(&lab, &[("gpt", &url)]);
    let rt = lab.runtime_preferring(oath_core::inference::ReasoningIntensity::Medium, None);
    let session = rt.create_session("work").await.unwrap();
    let outcome = rt
        .prompt(session, "read notes.txt twice", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("read twice"),
        "{:?}",
        outcome.failure
    );
    let sent = bodies(&seen);
    assert_eq!(sent.len(), 3);
    for body in &sent {
        assert_eq!(body["reasoning"]["effort"], "medium");
        assert_eq!(body["include"], json!(["reasoning.encrypted_content"]));
    }
    assert!(shape(&sent[0]).is_empty(), "{:?}", shape(&sent[0]));
    assert_eq!(
        shape(&sent[1]),
        ["reasoning rs_c1", "function_call", "function_call_output"]
    );
    assert_eq!(
        shape(&sent[2]),
        [
            "reasoning rs_c1",
            "function_call",
            "function_call_output",
            "reasoning rs_c2",
            "function_call",
            "function_call_output",
        ]
    );
    assert_eq!(
        sent[2]["input"][5]["encrypted_content"], "ENC-TWO-7f3a",
        "as the provider gave it"
    );
    // Of the proposal: each call's record counts what it carried, the first
    // none, and nothing withheld.
    assert_eq!(carried_counts(&lab), [None, Some((1, 0)), Some((2, 0))]);

    // The next turn's first call carries none.
    let (url, again) = loopback_server("/v1/responses", vec![(200, responses_answer("yes"))]).await;
    reasoning_openai(&lab, &[("gpt", &url)]);
    drop(rt);
    let rt = lab.runtime_preferring(oath_core::inference::ReasoningIntensity::Medium, None);
    rt.prompt(session, "still there?", Cancellation::new())
        .await
        .unwrap();
    assert!(
        !again.lock().unwrap()[0].contains("ENC-"),
        "a new turn starts with none"
    );

    drop(rt);
    assert!(
        any_file_holds(lab.dir.path(), b"read twice").is_some(),
        "the scan finds what the store keeps, the answer's text"
    );
    for marker in ["ENC-ONE-7f3a", "ENC-TWO-7f3a"] {
        assert_eq!(
            any_file_holds(lab.dir.path(), marker.as_bytes()),
            None,
            "{marker} was written"
        );
    }
}

// An evaluation export of a session whose turn carried reasoning holds none of
// it. The trace bundle a person may export from the session, saved, reopened
// and read through at the fullest visibility, names the turn's calls and holds
// no reasoning, and no file the export directory keeps does.
#[tokio::test]
async fn an_evaluation_export_of_a_session_that_reasoned_holds_none_of_its_reasoning() {
    let lab = Lab::new();
    std::fs::write(lab.dir.path().join("work/notes.txt"), "one\ntwo\n").unwrap();
    let (url, _seen) = loopback_server(
        "/v1/responses",
        vec![
            (
                200,
                responses_reasoned_call("c1", "ENC-EXPORT-5b1d", "notes.txt"),
            ),
            (200, responses_answer("read once")),
        ],
    )
    .await;
    reasoning_openai(&lab, &[("gpt", &url)]);
    let rt = lab.runtime_preferring(oath_core::inference::ReasoningIntensity::Medium, None);
    let session = rt.create_session("work").await.unwrap();
    let outcome = rt
        .prompt(session, "read notes.txt", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.assistant_message.as_deref(), Some("read once"));
    assert_eq!(carried_counts(&lab), [None, Some((1, 0))], "it carried");
    let task = rt.snapshot(session).await.unwrap().task.unwrap().id;
    drop(rt);

    let store = oath_runtime::eval::ReadOnlyStore::new(
        Arc::clone(&lab.db),
        oath_store::SqliteEventStore::from_writer(&lab.writer),
        Arc::clone(&lab.artifacts),
    );
    let access = oath_telemetry::trace::TraceAccess::new(oath_core::principal::LOCAL_USER)
        .at(oath_telemetry::redaction::TraceVisibility::Full);
    let records = store.load(session, task).unwrap();
    let projected =
        oath_telemetry::trace::project(&records, &access, oath_core::time::Clock::now(&*lab.clock))
            .expect("discoverable");
    let exported = crate::scratch::tempdir().unwrap();
    let exports = oath_runtime::eval::ExportDirectory::open(
        exported.path(),
        oath_runtime::eval::ExportPurpose::UserRequested,
    )
    .unwrap();
    let saved = exports
        .save_bundle(&projected, &oath_runtime::eval::Placement::Search)
        .unwrap();
    let opened = exports.open_bundle(&store, &access, &saved.id).unwrap();
    assert!(
        !opened.activity.tool_calls.is_empty(),
        "the bundle names the turn's call"
    );
    let mut read = serde_json::to_vec(&opened).unwrap();
    for handle in opened.content_handles() {
        if let Ok(content) = exports.read_content(&store, &access, &saved.id, handle) {
            read.extend_from_slice(&content);
        }
    }
    assert!(
        read.windows(b"read once".len()).any(|w| w == b"read once"),
        "what the export reads through holds the turn's answer"
    );
    assert!(
        !read
            .windows(b"ENC-EXPORT-5b1d".len())
            .any(|w| w == b"ENC-EXPORT-5b1d"),
        "the export read the turn's reasoning"
    );
    assert!(any_file_holds(exported.path(), saved.id.as_str().as_bytes()).is_some());
    assert_eq!(
        any_file_holds(exported.path(), b"ENC-EXPORT-5b1d"),
        None,
        "an exported file holds the turn's reasoning"
    );
    assert_eq!(any_file_holds(lab.dir.path(), b"ENC-EXPORT-5b1d"), None);
}

/// A Messages API answer that thought, its thinking signed `signature`, and
/// called `inspect.file` on `path`, as `id`.
fn messages_thought_call(id: &str, signature: &str, path: &str) -> serde_json::Value {
    json!({
        "id": format!("msg_{id}"),
        "type": "message",
        "role": "assistant",
        "content": [
            { "type": "thinking", "thinking": format!("THOUGHT-{id}"), "signature": signature },
            { "type": "tool_use", "id": id, "name": "inspect_file", "input": { "path": path } }
        ],
        "stop_reason": "tool_use",
        "usage": { "input_tokens": 10, "output_tokens": 50 }
    })
}

/// Each message after the user message of a Messages body, as its role and
/// each block's kind, a thinking block by its signature.
fn messages_shape(body: &serde_json::Value) -> Vec<String> {
    body["messages"].as_array().unwrap()[1..]
        .iter()
        .map(|message| {
            let blocks: Vec<String> = message["content"]
                .as_array()
                .unwrap()
                .iter()
                .map(|block| match block["type"].as_str().unwrap() {
                    "thinking" => format!("thinking {}", block["signature"].as_str().unwrap()),
                    kind => kind.to_owned(),
                })
                .collect();
            format!(
                "{}: {}",
                message["role"].as_str().unwrap(),
                blocks.join(", ")
            )
        })
        .collect()
}

// On the Messages API a turn keeps each answer's signed thinking in memory and
// sends it to each later call of the turn, verbatim, right before the call it
// led to, its results then the API's own pairs, under the beta that drops a
// block whose prefix changed; nothing of it reaches the ledger, the current
// state or the artifacts, and the next turn starts with none.
#[tokio::test]
async fn a_turns_later_calls_carry_its_answers_thinking_and_nothing_stores_it() {
    let lab = Lab::new();
    std::fs::write(lab.dir.path().join("work/notes.txt"), "one\ntwo\n").unwrap();
    let (url, seen) = loopback_server(
        "/v1/messages",
        vec![
            (
                200,
                messages_thought_call("toolu_1", "SIG-ONE-7f3a", "notes.txt"),
            ),
            (
                200,
                messages_thought_call("toolu_2", "SIG-TWO-7f3a", "notes.txt"),
            ),
            (200, messages_answer("read twice")),
        ],
    )
    .await;
    reasoning_anthropic(&lab, &url);
    let rt = lab.runtime_preferring(oath_core::inference::ReasoningIntensity::Medium, None);
    let session = rt.create_session("work").await.unwrap();
    let outcome = rt
        .prompt(session, "read notes.txt twice", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("read twice"),
        "{:?}",
        outcome.failure
    );
    let raw = seen.lock().unwrap().clone();
    let sent = bodies(&seen);
    assert_eq!(sent.len(), 3);
    for body in &sent {
        assert_eq!(body["output_config"]["effort"], "medium");
        assert_eq!(body["thinking"]["type"], "adaptive");
    }
    assert!(messages_shape(&sent[0]).is_empty());
    assert_eq!(
        messages_shape(&sent[1]),
        [
            "assistant: thinking SIG-ONE-7f3a, tool_use",
            "user: tool_result"
        ]
    );
    assert_eq!(
        messages_shape(&sent[2]),
        [
            "assistant: thinking SIG-ONE-7f3a, tool_use",
            "user: tool_result",
            "assistant: thinking SIG-TWO-7f3a, tool_use",
            "user: tool_result",
        ]
    );
    assert_eq!(
        sent[2]["messages"][3]["content"][0]["thinking"], "THOUGHT-toolu_2",
        "as the model wrote it"
    );
    assert_eq!(
        sent[1]["thinking"]["block_binding"]["prefix_mismatch_behavior"],
        "drop_block"
    );
    // The beta that lets a call say what becomes of what it carries.
    let says_so = |call: usize| {
        raw[call]
            .to_lowercase()
            .contains(oath_inference::anthropic::THINKING_BINDING_BETA)
    };
    assert!(!says_so(0), "the first call carries nothing");
    assert!(says_so(1));
    // Of the proposal: each call's record counts what it carried, the first
    // none, and nothing withheld.
    assert_eq!(carried_counts(&lab), [None, Some((1, 0)), Some((2, 0))]);

    // The next turn's first call carries none.
    let (url, again) = loopback_server("/v1/messages", vec![(200, messages_answer("yes"))]).await;
    reasoning_anthropic(&lab, &url);
    drop(rt);
    let rt = lab.runtime_preferring(oath_core::inference::ReasoningIntensity::Medium, None);
    rt.prompt(session, "still there?", Cancellation::new())
        .await
        .unwrap();
    assert!(
        !again.lock().unwrap()[0].contains("SIG-"),
        "a new turn starts with none"
    );

    drop(rt);
    assert!(
        any_file_holds(lab.dir.path(), b"read twice").is_some(),
        "the scan finds what the store keeps, the answer's text"
    );
    for marker in [
        "SIG-ONE-7f3a",
        "SIG-TWO-7f3a",
        "THOUGHT-toolu_1",
        "THOUGHT-toolu_2",
    ] {
        assert_eq!(
            any_file_holds(lab.dir.path(), marker.as_bytes()),
            None,
            "{marker} was written"
        );
    }
}

// What a model says beside a call goes back with that call, in its place, and
// changes nothing before it, so none of the turn's thinking is let go of for it.
#[tokio::test]
async fn what_a_model_says_beside_a_call_lets_go_of_none_of_its_thinking() {
    let lab = Lab::new();
    std::fs::write(lab.dir.path().join("work/notes.txt"), "one\ntwo\n").unwrap();
    let mut saying = messages_thought_call("toolu_0", "SIG-ZERO-7f3a", "notes.txt");
    saying["content"]
        .as_array_mut()
        .unwrap()
        .insert(1, json!({ "type": "text", "text": "Reading it first." }));
    let (url, seen) = loopback_server(
        "/v1/messages",
        vec![
            (200, saying),
            (
                200,
                messages_thought_call("toolu_1", "SIG-ONE-7f3a", "notes.txt"),
            ),
            (200, messages_answer("read twice")),
        ],
    )
    .await;
    reasoning_anthropic(&lab, &url);
    let rt = lab.runtime_preferring(oath_core::inference::ReasoningIntensity::Medium, None);
    let session = rt.create_session("work").await.unwrap();
    rt.prompt(session, "read notes.txt twice", Cancellation::new())
        .await
        .unwrap();
    let sent = bodies(&seen);
    assert_eq!(sent.len(), 3);
    // Its text, whatever is marked in it for the provider's cache.
    let opening = |body: &serde_json::Value| -> Vec<serde_json::Value> {
        let content = body["messages"][0]["content"].as_array().unwrap();
        content.iter().map(|part| part["text"].clone()).collect()
    };
    for later in &sent[1..] {
        assert_eq!(opening(later), opening(&sent[0]));
    }
    assert_eq!(
        messages_shape(&sent[2]),
        [
            "assistant: thinking SIG-ZERO-7f3a, text, tool_use",
            "user: tool_result",
            "assistant: thinking SIG-ONE-7f3a, tool_use",
            "user: tool_result",
        ]
    );
    assert_eq!(
        sent[2]["messages"][1]["content"][1]["text"],
        "Reading it first."
    );
    assert_eq!(carried_counts(&lab), [None, Some((1, 0)), Some((2, 0))]);
}

// A task's new state is said in the next call's user message, which a thinking
// block's signature binds. The thinking given before that change is let go of,
// never sent to be dropped with every block after it, and what is given after it
// is carried.
#[tokio::test]
async fn a_change_to_the_user_message_lets_go_of_the_thinking_before_it_and_carries_what_follows() {
    let lab = Lab::new();
    std::fs::write(lab.dir.path().join("work/notes.txt"), "one\ntwo\n").unwrap();
    let (unused, _) = loopback_server("/v1/messages", Vec::new()).await;
    reasoning_anthropic(&lab, &unused);
    let rt = lab.runtime_preferring(oath_core::inference::ReasoningIntensity::Medium, None);
    let session = rt.create_session("work").await.unwrap();
    let task = rt.snapshot(session).await.unwrap().task.unwrap();
    drop(rt);
    let mut updating = messages_thought_call("toolu_1", "SIG-ONE-7f3a", "notes.txt");
    updating["content"][1]["name"] = json!("task_update");
    updating["content"][1]["input"] = json!({
        "task_id": task.id.to_string(),
        "expected_task_state_version": 2,
        "status": "RUNNING",
        "current": ["reading the notes"],
    });
    let (url, seen) = loopback_server(
        "/v1/messages",
        vec![
            (
                200,
                messages_thought_call("toolu_0", "SIG-ZERO-7f3a", "notes.txt"),
            ),
            (200, updating),
            (
                200,
                messages_thought_call("toolu_2", "SIG-TWO-7f3a", "notes.txt"),
            ),
            (200, messages_answer("read thrice")),
        ],
    )
    .await;
    reasoning_anthropic(&lab, &url);
    let rt = lab.runtime_preferring(oath_core::inference::ReasoningIntensity::Medium, None);
    let outcome = rt
        .prompt(session, "read notes.txt thrice", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("read thrice"),
        "{:?}",
        outcome.failure
    );
    let sent = bodies(&seen);
    assert_eq!(sent.len(), 4);
    assert_eq!(sent[1]["messages"][0], sent[0]["messages"][0]);
    assert_ne!(
        sent[2]["messages"][0], sent[1]["messages"][0],
        "the task's new state is in the next user message"
    );
    assert_eq!(
        messages_shape(&sent[1]),
        [
            "assistant: thinking SIG-ZERO-7f3a, tool_use",
            "user: tool_result"
        ]
    );
    assert_eq!(
        messages_shape(&sent[2]),
        [
            "assistant: tool_use",
            "user: tool_result",
            "assistant: tool_use",
            "user: tool_result",
        ],
        "both answers' thinking was given before the change"
    );
    assert_eq!(
        sent[2]["thinking"],
        json!({ "type": "adaptive", "display": "updates" })
    );
    assert_eq!(
        messages_shape(&sent[3]),
        [
            "assistant: tool_use",
            "user: tool_result",
            "assistant: tool_use",
            "user: tool_result",
            "assistant: thinking SIG-TWO-7f3a, tool_use",
            "user: tool_result",
        ],
        "the thinking given since the change is carried"
    );
    assert_eq!(
        carried_counts(&lab),
        [None, Some((1, 0)), None, Some((1, 0))]
    );
}

// Thinking the provider dropped it drops again at every call, and every block
// after it with it, so the turn lets go of it, and of every answer's before it,
// and carries what was given since.
#[tokio::test]
async fn a_turn_lets_go_of_thinking_its_provider_dropped_and_carries_what_follows() {
    let lab = Lab::new();
    std::fs::write(lab.dir.path().join("work/notes.txt"), "one\ntwo\n").unwrap();
    let mut dropping = messages_thought_call("toolu_1", "SIG-ONE-7f3a", "notes.txt");
    dropping["input_transformations"] = json!([
        { "type": "thinking_dropped", "path": "messages.1.content.0", "reason": "prefix_binding_mismatch" }
    ]);
    let (url, seen) = loopback_server(
        "/v1/messages",
        vec![
            (
                200,
                messages_thought_call("toolu_0", "SIG-ZERO-7f3a", "notes.txt"),
            ),
            (200, dropping),
            (200, messages_answer("read twice")),
        ],
    )
    .await;
    reasoning_anthropic(&lab, &url);
    let rt = lab.runtime_preferring(oath_core::inference::ReasoningIntensity::Medium, None);
    let session = rt.create_session("work").await.unwrap();
    let outcome = rt
        .prompt(session, "read notes.txt twice", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("read twice"),
        "{:?}",
        outcome.failure
    );
    let sent = bodies(&seen);
    assert_eq!(sent.len(), 3);
    assert_eq!(
        messages_shape(&sent[1]),
        [
            "assistant: thinking SIG-ZERO-7f3a, tool_use",
            "user: tool_result"
        ]
    );
    assert_eq!(
        messages_shape(&sent[2]),
        [
            "assistant: tool_use",
            "user: tool_result",
            "assistant: thinking SIG-ONE-7f3a, tool_use",
            "user: tool_result",
        ]
    );
    assert_eq!(carried_counts(&lab), [None, Some((1, 1)), Some((1, 0))]);
}

// Reasoning is one deployment's. A turn whose route falls back to the model on
// another deployment sends it none of what the first gave, and its retries on
// the first carry it.
#[tokio::test]
async fn a_call_on_another_deployment_carries_none_of_the_first_ones_reasoning() {
    let lab = Lab::new();
    std::fs::write(lab.dir.path().join("work/notes.txt"), "one\n").unwrap();
    let overloaded = json!({ "error": { "type": "server_error", "message": "busy" } });
    let (first, first_seen) = loopback_server(
        "/v1/responses",
        vec![
            (
                200,
                responses_reasoned_call("c1", "ENC-FIRST-7f3a", "notes.txt"),
            ),
            (503, overloaded.clone()),
            (503, overloaded.clone()),
            (503, overloaded),
        ],
    )
    .await;
    let (second, second_seen) = loopback_server(
        "/v1/responses",
        vec![(200, responses_answer("from the second"))],
    )
    .await;
    reasoning_openai(&lab, &[("first", &first), ("second", &second)]);
    let rt = lab.runtime_preferring(oath_core::inference::ReasoningIntensity::Medium, None);
    let session = rt.create_session("work").await.unwrap();
    let outcome = rt
        .prompt(session, "read notes.txt", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("from the second"),
        "{:?}",
        outcome.failure
    );
    let retried = bodies(&first_seen);
    assert_eq!(retried.len(), 4, "the answer, then three attempts");
    for body in &retried[1..] {
        assert_eq!(shape(body)[0], "reasoning rs_c1", "its own deployment's");
    }
    let elsewhere = bodies(&second_seen);
    assert_eq!(elsewhere.len(), 1);
    assert_eq!(
        shape(&elsewhere[0]),
        ["function_call", "function_call_output"]
    );
    assert!(!elsewhere[0].to_string().contains("ENC-FIRST"));
}

// A call whose provider set aside the reasoning it was sent records that it
// carried it and that it was withheld, counts alone: neither the provider's
// reason nor anything of the reasoning reaches the store. A call that fails
// carried nothing it can say, and records none.
#[tokio::test]
async fn a_calls_record_counts_the_reasoning_its_provider_set_aside() {
    let lab = Lab::new();
    std::fs::write(lab.dir.path().join("work/notes.txt"), "one\n").unwrap();
    let mut withheld = responses_answer("read once");
    withheld["input_transformations"] = json!([{
        "id": "rs_c1", "type": "reasoning", "action": "removed",
        "reason": "model_mismatch-7f3a"
    }]);
    let overloaded = json!({ "error": { "type": "server_error", "message": "busy" } });
    let (url, _seen) = loopback_server(
        "/v1/responses",
        vec![
            (
                200,
                responses_reasoned_call("c1", "ENC-SET-ASIDE-7f3a", "notes.txt"),
            ),
            (503, overloaded),
            (200, withheld),
        ],
    )
    .await;
    reasoning_openai(&lab, &[("gpt", &url)]);
    let rt = lab.runtime_preferring(oath_core::inference::ReasoningIntensity::Medium, None);
    let session = rt.create_session("work").await.unwrap();
    let outcome = rt
        .prompt(session, "read notes.txt", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("read once"),
        "{:?}",
        outcome.failure
    );
    assert_eq!(
        carried_counts(&lab),
        [None, None, Some((1, 1))],
        "the answer, the failed retry, then the call answered"
    );
    drop(rt);
    for marker in ["ENC-SET-ASIDE-7f3a", "model_mismatch-7f3a"] {
        assert_eq!(
            any_file_holds(lab.dir.path(), marker.as_bytes()),
            None,
            "{marker} was written"
        );
    }
}

/// A scripted answer calling `tool` with `arguments`.
fn call(tool: &str, arguments: serde_json::Value) -> serde_json::Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{
            "kind": "TOOL_CALL",
            "call_id": "1",
            "name": tool,
            "arguments": arguments.to_string()
        }]
    })
}

/// A scripted answer meeting the suite's schema.
fn met() -> serde_json::Value {
    json!({
        "kind": "RESPOND",
        "items": [{ "kind": "STRUCTURED_OUTPUT", "value": { "word": "oath", "count": 3 } }]
    })
}

/// A scripted deployment of a model that declares text alone.
fn plain_scripted(script: &Path) -> String {
    format!(
        "schema_version = 1\n\n[models.plain]\nfamily = \"scripted\"\nversion = \"1\"\n\
         context_limit = 128000\noutput_limit = 8192\n\
         \n[deployments.probed]\nmodel = \"plain\"\nprovider = \"scripted\"\nscript = \"{}\"\n",
        script.display()
    )
}

/// The probed deployment's claims, by capability and source.
fn probed_claims(lab: &Lab) -> Vec<(String, String, serde_json::Value, Option<String>)> {
    let reader = lab.db.reader().unwrap();
    let deployment = catalog::find_deployment(&reader, "probed")
        .unwrap()
        .unwrap();
    catalog::claims(
        &reader,
        oath_core::inference::ClaimSubject::Deployment {
            deployment_id: deployment.id,
        },
    )
    .unwrap()
    .into_iter()
    .map(|c| {
        (
            c.capability,
            serde_json::to_value(c.source)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned(),
            c.value,
            c.test_version,
        )
    })
    .collect()
}

// A probe records what it found on the deployment, discovered either way and
// verified where every check passed, in one commit; a later probe that fails a
// verified capability withdraws it, and what it found absent narrows the
// declaration. A host that starts again routes by what was recorded.
#[tokio::test]
async fn a_probe_records_what_it_found_and_a_failed_verification_is_withdrawn() {
    let lab = Lab::new();
    let capable = lab.script(
        "capable",
        &[
            respond("READY"),
            // The streaming checks.
            respond("READY"),
            call("contract_echo", json!({ "text": "oath" })),
            call("contract_echo", json!({ "text": "oath" })),
            call("contract_sum", json!({ "a": 2, "b": 3 })),
            respond("lantern"),
            met(),
            met(),
            met(),
            respond("READY"),
            respond("READY"),
        ],
    );
    lab.models(&plain_scripted(&capable));
    let rt = lab.runtime();
    let before = lab.count("inference.capability.recorded");
    let probed = rt
        .probe(oath_core::principal::LOCAL_USER, "probed")
        .await
        .unwrap();
    assert!(
        !probed.confined,
        "the scripted model sends nothing anywhere"
    );
    assert!(
        probed.window.is_none(),
        "only a Chat Completions deployment is asked its window"
    );
    assert!(
        probed.report.checks.iter().all(|c| c.passed),
        "{:#?}",
        probed.report.checks
    );
    assert_eq!(
        probed.recorded.len(),
        6,
        "each capability discovered and verified"
    );
    assert_eq!(lab.count("inference.capability.recorded") - before, 6);
    let claims = probed_claims(&lab);
    for capability in ["tools", "structured_output"] {
        assert!(
            claims.contains(&(capability.into(), "DISCOVERED".into(), json!(true), None)),
            "{claims:?}"
        );
        assert!(
            claims.contains(&(
                capability.into(),
                "VERIFIED".into(),
                json!(true),
                Some(oath_inference::probe::SUITE_VERSION.into())
            )),
            "{claims:?}"
        );
    }
    let recorded = lab
        .events()
        .into_iter()
        .rev()
        .find(|e| e.payload.type_name() == "inference.capability.recorded")
        .unwrap();
    assert_eq!(
        recorded.principal_id,
        Some(oath_core::principal::LOCAL_USER)
    );
    drop(rt);

    // The next host reads it: the deployment now does what it declared not.
    let reader = lab.db.reader().unwrap();
    let model = catalog::find_model(&reader, "plain").unwrap().unwrap();
    let deployment = catalog::find_deployment(&reader, "probed")
        .unwrap()
        .unwrap();
    let held = catalog::claims(
        &reader,
        oath_core::inference::ClaimSubject::Deployment {
            deployment_id: deployment.id,
        },
    )
    .unwrap();
    drop(reader);
    let constraints = oath_inference::catalog::constraints_of(&model, &deployment, &held);
    assert!(constraints.supports_tools && constraints.supports_structured_output);

    // A second probe, against a deployment that no longer calls tools.
    let failing = lab.script(
        "failing",
        &[
            respond("READY"),
            respond("READY"),
            fail("UNSUPPORTED_PARAMETER"),
            fail("UNSUPPORTED_PARAMETER"),
            fail("UNSUPPORTED_PARAMETER"),
            fail("UNSUPPORTED_PARAMETER"),
            met(),
            met(),
            met(),
            respond("READY"),
            respond("READY"),
        ],
    );
    lab.models(&plain_scripted(&failing));
    let rt = lab.runtime();
    let probed = rt
        .probe(oath_core::principal::LOCAL_USER, "probed")
        .await
        .unwrap();
    assert_eq!(probed.withdrawn, vec!["tools".to_owned()]);
    assert_eq!(lab.count("inference.capability.withdrawn"), 1);
    let claims = probed_claims(&lab);
    assert!(claims.contains(&("tools".into(), "DISCOVERED".into(), json!(false), None)));
    assert!(
        !claims
            .iter()
            .any(|(c, source, _, _)| c == "tools" && source == "VERIFIED"),
        "{claims:?}"
    );
    let reader = lab.db.reader().unwrap();
    let held = catalog::claims(
        &reader,
        oath_core::inference::ClaimSubject::Deployment {
            deployment_id: deployment.id,
        },
    )
    .unwrap();
    assert!(!oath_inference::catalog::constraints_of(&model, &deployment, &held).supports_tools);
}

/// A scripted deployment of a model that declares an image.
fn seeing_scripted(script: &Path) -> String {
    format!(
        "schema_version = 1\n\n[models.seeing]\nfamily = \"scripted\"\nversion = \"1\"\n\
         context_limit = 128000\noutput_limit = 8192\nmodalities = [\"TEXT\", \"IMAGE\"]\n\
         \n[deployments.probed]\nmodel = \"seeing\"\nprovider = \"scripted\"\nscript = \"{}\"\n",
        script.display()
    )
}

// (its items 4 and 7), ("where claimed"): a deployment whose model declares
// `IMAGE` is asked the image check at every probe, however an earlier one found
// it, so one found once not to read the image, and narrowed out of images for
// it, is restored when a later probe finds it does. A defect it would catch:
// the probe's adapter built over the narrowed constraints, so the check is
// never asked again and the first finding stands for good.
#[tokio::test]
async fn a_deployment_found_once_not_to_read_an_image_is_asked_again_and_restored() {
    let lab = Lab::new();
    let run = |colour: &str| {
        vec![
            respond("READY"),
            respond("READY"),
            call("contract_echo", json!({ "text": "oath" })),
            call("contract_echo", json!({ "text": "oath" })),
            call("contract_sum", json!({ "a": 2, "b": 3 })),
            respond("lantern"),
            met(),
            met(),
            met(),
            respond("READY"),
            respond("READY"),
            respond(colour),
        ]
    };
    let routed_images = |lab: &Lab| {
        let reader = lab.db.reader().unwrap();
        let model = catalog::find_model(&reader, "seeing").unwrap().unwrap();
        let deployment = catalog::find_deployment(&reader, "probed")
            .unwrap()
            .unwrap();
        let held = catalog::claims(
            &reader,
            oath_core::inference::ClaimSubject::Deployment {
                deployment_id: deployment.id,
            },
        )
        .unwrap();
        oath_inference::catalog::constraints_of(&model, &deployment, &held)
            .supported_modalities
            .contains(&oath_core::inference::Modality::Image)
    };
    let image_check = |probed: &oath_runtime::probe::Probed| {
        probed
            .report
            .checks
            .iter()
            .find(|c| c.name == "images.tool_result")
            .map(|c| c.passed)
    };

    let wrong = lab.script("wrong", &run("scarlet"));
    lab.models(&seeing_scripted(&wrong));
    let probed = lab
        .runtime()
        .probe(oath_core::principal::LOCAL_USER, "probed")
        .await
        .unwrap();
    assert_eq!(image_check(&probed), Some(false), "{:#?}", probed.report);
    assert!(!routed_images(&lab), "narrowed out by what was found");

    let right = lab.script("right", &run("red"));
    lab.models(&seeing_scripted(&right));
    let probed = lab
        .runtime()
        .probe(oath_core::principal::LOCAL_USER, "probed")
        .await
        .unwrap();
    assert_eq!(
        image_check(&probed),
        Some(true),
        "asked again: {:#?}",
        probed.report
    );
    let claims = probed_claims(&lab);
    assert!(
        claims.contains(&(
            "image_tool_results".into(),
            "DISCOVERED".into(),
            json!(true),
            None
        )),
        "{claims:?}"
    );
    assert!(routed_images(&lab), "restored by what was found");
}

// A probe whose call of a tool is answered with nothing, no text and no call,
// concludes nothing: what an earlier probe verified stands, nothing is recorded
// or withdrawn, and the deployment is still routed a turn offering a tool.
// Found when a plan route answered a probe so, once, just after it streamed the
// same call, and the probe withdrew the deployment's tools, routing every turn
// offering one away from it.
#[tokio::test]
async fn a_probe_answered_with_nothing_keeps_what_an_earlier_probe_verified() {
    let lab = Lab::new();
    let capable = lab.script(
        "capable",
        &[
            respond("READY"),
            respond("READY"),
            call("contract_echo", json!({ "text": "oath" })),
            call("contract_echo", json!({ "text": "oath" })),
            call("contract_sum", json!({ "a": 2, "b": 3 })),
            respond("lantern"),
            met(),
            met(),
            met(),
            respond("READY"),
            respond("READY"),
        ],
    );
    lab.models(&plain_scripted(&capable));
    lab.runtime()
        .probe(oath_core::principal::LOCAL_USER, "probed")
        .await
        .unwrap();
    let verified = probed_claims(&lab);
    assert!(
        verified.contains(&(
            "tools".into(),
            "VERIFIED".into(),
            json!(true),
            Some(oath_inference::probe::SUITE_VERSION.into())
        )),
        "{verified:?}"
    );

    let empty = lab.script(
        "empty",
        &[
            respond("READY"),
            respond("READY"),
            call("contract_echo", json!({ "text": "oath" })),
            json!({ "kind": "RESPOND", "finish_reason": "STOP", "items": [] }),
        ],
    );
    lab.models(&plain_scripted(&empty));
    let rt = lab.runtime();
    let (recorded, withdrawn) = (
        lab.count("inference.capability.recorded"),
        lab.count("inference.capability.withdrawn"),
    );
    match rt.probe(oath_core::principal::LOCAL_USER, "probed").await {
        Err(RuntimeError::Probe(oath_inference::probe::ProbeError::Inconclusive {
            check,
            error,
        })) => {
            assert_eq!(check, "tools.call");
            assert!(
                error.message.contains("answered with nothing"),
                "{}",
                error.message
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(lab.count("inference.capability.recorded"), recorded);
    assert_eq!(lab.count("inference.capability.withdrawn"), withdrawn);
    assert_eq!(probed_claims(&lab), verified, "every claim as it was");
    drop(rt);
    let reader = lab.db.reader().unwrap();
    let model = catalog::find_model(&reader, "plain").unwrap().unwrap();
    let deployment = catalog::find_deployment(&reader, "probed")
        .unwrap()
        .unwrap();
    let held = catalog::claims(
        &reader,
        oath_core::inference::ClaimSubject::Deployment {
            deployment_id: deployment.id,
        },
    )
    .unwrap();
    assert!(oath_inference::catalog::constraints_of(&model, &deployment, &held).supports_tools);
}

// A run that concludes nothing records nothing; a name no file declares is not
// found; and a host routing the flags' shorthand has no configured deployment
// to probe.
#[tokio::test]
async fn a_probe_that_concludes_nothing_records_nothing() {
    let lab = Lab::new();
    let down = lab.script("down", &[fail("OVERLOADED")]);
    lab.models(&plain_scripted(&down));
    let rt = lab.runtime();
    let before = lab.count("inference.capability.recorded");
    assert!(matches!(
        rt.probe(oath_core::principal::LOCAL_USER, "probed").await,
        Err(RuntimeError::Probe(_))
    ));
    assert_eq!(lab.count("inference.capability.recorded"), before);
    assert!(
        probed_claims(&lab)
            .iter()
            .all(|(_, source, _, _)| source == "DECLARED")
    );
    assert!(matches!(
        rt.probe(oath_core::principal::LOCAL_USER, "elsewhere")
            .await,
        Err(RuntimeError::NotFound(_))
    ));
}

// `oath model probe` asks a Chat Completions deployment the window it serves,
// its suite's run done, and reports what it served beside what it declares: the
// word at the front of a prompt near its window never came back, and the count
// it reported is the window. Reported, never recorded as a claim.
#[tokio::test]
async fn a_probe_reports_the_window_a_compatible_server_serves() {
    let lab = Lab::new();
    let mut cut = chat_answer("READY");
    cut["usage"] = json!({ "prompt_tokens": 900, "completion_tokens": 1 });
    let (url, seen) = loopback_server("/v1/chat/completions", vec![(200, cut)]).await;
    lab.models(&format!(
        "schema_version = 1\n[models.qwen]\nfamily = \"qwen\"\nversion = \"3\"\n\
         context_limit = 32000\noutput_limit = 2048\n\
         [deployments.box]\nmodel = \"qwen\"\nprovider = \"openai_compatible\"\n\
         provider_model = \"qwen3:8b\"\nendpoint = \"{url}\"\n"
    ));
    let rt = lab.runtime();
    let probed = rt
        .probe(oath_core::principal::LOCAL_USER, "box")
        .await
        .unwrap();
    let window = probed
        .window
        .expect("asked of a Chat Completions deployment");
    assert_eq!(window.declared, 32_000);
    assert!(!window.sentinel_returned);
    assert_eq!(window.served(), Some(900));
    let asked = seen.lock().unwrap().last().cloned().unwrap();
    assert!(
        asked.contains(oath_inference::probe::WINDOW_SENTINEL),
        "the window's prompt was the last asked"
    );
    assert!(
        probed
            .recorded
            .iter()
            .all(|claim| !claim.capability.contains("window")),
        "{:?}",
        probed.recorded
    );
}

// A probe obeys the routing policy the host's own layers set: a provider denied
// is not probed, nor, with the cloud denied, a deployment placed outside this
// host's network; and nothing is sent.
#[tokio::test]
async fn a_probe_obeys_the_hosts_routing_policy() {
    use oath_core::capability::PolicySetting;
    let lab = Lab::new();
    let (url, seen) =
        loopback_server("/v1/chat/completions", vec![(200, chat_answer("READY"))]).await;
    lab.models(&format!(
        "schema_version = 1\n[models.qwen]\nfamily = \"qwen\"\nversion = \"3\"\n\
         context_limit = 32000\noutput_limit = 2048\n\
         [deployments.box]\nmodel = \"qwen\"\nprovider = \"openai_compatible\"\n\
         provider_model = \"qwen3:8b\"\nendpoint = \"{url}\"\n\
         [deployments.far]\nmodel = \"qwen\"\nprovider = \"openai_compatible\"\n\
         provider_model = \"qwen3:8b\"\nendpoint = \"https://models.example/v1/chat/completions\"\n"
    ));
    let rt = lab.runtime();
    deny(&lab, PolicySetting::RoutingCloud);
    assert!(matches!(
        rt.probe(oath_core::principal::LOCAL_USER, "far").await,
        Err(RuntimeError::Refused(_))
    ));
    deny(&lab, PolicySetting::ProviderOpenaiCompatible);
    assert!(matches!(
        rt.probe(oath_core::principal::LOCAL_USER, "box").await,
        Err(RuntimeError::Refused(_))
    ));
    assert!(seen.lock().unwrap().is_empty(), "nothing was sent");
    assert_eq!(lab.count("inference.capability.recorded"), 0);
}
