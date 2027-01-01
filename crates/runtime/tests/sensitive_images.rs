//! Images classed to stay on the host, through real sessions.
//!
//! An image artifact classed `SENSITIVE` or `SECRET_ADJACENT` reaches no
//! model but one this host reaches at a loopback or a private address, or
//! the scripted model in its own process. `artifact.view` shows it to such a
//! route and refuses it to any other, saying why; the call after the view
//! asks routing for such a route at every step, and where none that takes
//! an image can be had, a person's pin to the cloud included, the image is
//! withheld and the call planned again without it, its line saying why. A
//! `NORMAL` image goes as before. What the host stores from a source its
//! person marked `data = "private"` is classed `SENSITIVE` as it is stored.

use std::path::Path;
use std::sync::Arc;

use oath_core::artifact::{ArtifactKind, ArtifactRef, ArtifactRole};
use oath_core::context::ContextManifest;
use oath_core::event::{ContentRef, DomainEvent, NewEvent, StreamRef, UserMessageReceived};
use oath_core::ids::{ArtifactId, SessionId, TurnId};
use oath_core::inference::{Modality, RouteDecision};
use oath_core::sensitivity::Sensitivity;
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock as _, FixedClock, Timestamp};
use oath_runtime::extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{
    ArtifactCatalog as _, ArtifactStore, LocalCasArtifactStore, PutRequest,
};
use oath_store::repository::{inference, session as session_repo};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

use crate::artifact_view::{FixedKey, PNG_BASE64, anthropic, images_in, message, messages_api};

/// A one-pixel PNG.
pub(crate) const PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0xDA, 0x63, 0x64, 0xF8, 0xCF, 0x50,
    0x0F, 0x00, 0x03, 0x86, 0x01, 0x80, 0x5A, 0x34, 0x7D, 0x6B, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

/// Where a deployment in the cloud is configured: a name nothing here
/// routes to, so a call that reached it would fail the test.
pub(crate) const CLOUD: &str = "https://api.example/v1/messages";

pub(crate) struct Lab {
    pub(crate) dir: crate::scratch::Scratch,
    pub(crate) db: Arc<Database>,
    pub(crate) writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    pub(crate) clock: Arc<FixedClock>,
}

impl Lab {
    pub(crate) fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace")).unwrap();
        std::fs::create_dir_all(dir.path().join("config")).unwrap();
        std::fs::write(dir.path().join("workspace/notes.txt"), "a note\n").unwrap();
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

    fn config(&self, model: ModelSource) -> RuntimeConfig {
        RuntimeConfig::new(self.dir.path().join("workspace"), model)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_extension_directories(ExtensionDirectories {
                system: None,
                user: Some(self.dir.path().join("config")),
                project: false,
            })
            .with_retry_timing(oath_runtime::live::RetryTiming {
                backoff: [std::time::Duration::ZERO; 2],
                longest_wait: std::time::Duration::from_secs(30),
                // A test waits for no limit to pass.
                patience: Some(std::time::Duration::ZERO),
            })
    }

    /// A host over `model`, every live deployment's key a fixed one.
    pub(crate) fn runtime(&self, model: ModelSource) -> InProcessSessionRuntime {
        InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            self.config(model),
            Arc::new(FixedKey),
        )
        .unwrap()
    }

    /// A host driven by `turns` on one scripted deployment taking an image.
    pub(crate) fn scripted(&self, turns: &[Value]) -> InProcessSessionRuntime {
        self.runtime(ModelSource::Scripted {
            script: json!({ "turns": turns, "modalities": [Modality::Text, Modality::Image] })
                .to_string(),
        })
    }

    /// The person's `models.toml` and `credentials.toml`, every live
    /// deployment bound to a key of its own.
    fn models(&self, models: &str, live: &[&str]) {
        std::fs::write(self.dir.path().join("config/models.toml"), models).unwrap();
        let credentials: String = live
            .iter()
            .map(|name| {
                format!("[credentials.{name}-key]\ndeployment = \"{name}\"\nenvironment = \"K\"\n")
            })
            .collect();
        std::fs::write(
            self.dir.path().join("config/credentials.toml"),
            format!("schema_version = 1\n{credentials}"),
        )
        .unwrap();
    }

    /// A script file answering `turns`, by its path.
    fn script(&self, name: &str, turns: &[Value]) -> std::path::PathBuf {
        let path = self.dir.path().join(format!("{name}.json"));
        std::fs::write(&path, json!({ "turns": turns }).to_string()).unwrap();
        path
    }

    /// A session, made by a host with nothing to say.
    async fn session(&self) -> SessionId {
        self.scripted(&[])
            .create_session("look at the plot")
            .await
            .unwrap()
    }

    /// A PNG classed `sensitivity`, referenced by `session_id`'s events.
    pub(crate) fn image(&self, session_id: SessionId, sensitivity: Sensitivity) -> ArtifactId {
        self.image_shown(session_id, sensitivity, false)
    }

    /// The same, its person's yes letting a model be shown it where `by_yes`.
    fn image_shown(
        &self,
        session_id: SessionId,
        sensitivity: Sensitivity,
        by_yes: bool,
    ) -> ArtifactId {
        let id = self
            .artifacts
            .put(
                PNG,
                PutRequest::new(ArtifactKind::Blob, "image/png")
                    .sensitivity(sensitivity)
                    .shown_by_yes(by_yes),
            )
            .unwrap()
            .id;
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(session_id),
                    self.clock.now(),
                    DomainEvent::UserMessageReceived(UserMessageReceived {
                        files: Vec::new(),
                        integration_prompt: None,
                        integration_prompt_answer: None,
                        content: ContentRef::inline("here is a plot").unwrap(),
                        attachments: Vec::new(),
                    }),
                )
                .session(session_id)
                .artifact(ArtifactRef::new(id, ArtifactRole::Output))
                .build(),
                Vec::new(),
            )
            .unwrap();
        id
    }

    fn last_turn(&self, session: SessionId) -> TurnId {
        session_repo::list_turns(&self.db.reader().unwrap(), session)
            .unwrap()
            .last()
            .unwrap()
            .id
    }

    pub(crate) fn manifests(&self, session: SessionId) -> Vec<ContextManifest> {
        inference::list_manifests_for_turn(&self.db.reader().unwrap(), self.last_turn(session))
            .unwrap()
    }

    /// The demand a manifest was compiled for: its modalities and whether
    /// it required a local route.
    pub(crate) fn asked(&self, manifest: &ContextManifest) -> (Vec<Modality>, bool) {
        let demand = inference::get_demand(&self.db.reader().unwrap(), manifest.context_demand_id)
            .unwrap()
            .unwrap();
        (
            demand.modality_requirements,
            demand.local_deployment_required,
        )
    }

    pub(crate) fn route(&self, manifest: &ContextManifest) -> RouteDecision {
        inference::get_route(&self.db.reader().unwrap(), manifest.route_decision_id)
            .unwrap()
            .unwrap()
    }

    /// Every route decision of `session`'s last turn, a decision no
    /// compilation followed included.
    pub(crate) fn decisions(&self, session: SessionId) -> Vec<RouteDecision> {
        let turn = self.last_turn(session);
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_stream(StreamRef::turn(turn)))
            .unwrap()
            .into_iter()
            .filter_map(|e| match e.payload {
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

    pub(crate) fn deployment(&self, name: &str) -> oath_core::ids::DeploymentId {
        oath_store::repository::catalog::find_deployment(&self.db.reader().unwrap(), name)
            .unwrap()
            .unwrap()
            .id
    }

    /// How each `artifact.view` of `session` ended: its observation, or
    /// its error.
    pub(crate) fn views(&self, session: SessionId) -> Vec<Result<String, String>> {
        let events = oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap();
        events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == "artifact.view" => {
                    Some(r.operation_id)
                }
                _ => None,
            })
            .map(|operation| {
                events
                    .iter()
                    .find_map(|e| match &e.payload {
                        DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                            Some(Ok(format!("{:?}", c.observation)))
                        }
                        payload => payload
                            .operation_ending()
                            .filter(|(id, _, _)| *id == operation)
                            .map(|(_, _, error)| Err(error.to_owned())),
                    })
                    .expect("the view ended")
            })
            .collect()
    }

    /// A person's rule: using `capability` needs their approval.
    fn require_approval(&self, capability: &str) {
        use oath_core::capability::{
            GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
            ResourceMatch,
        };
        let rule = PolicyRule {
            id: self.writer.ids().next(),
            scope: PolicyScope::Global,
            effect: PolicyEffect::RequireApproval,
            matcher: PolicyMatcher::Capability {
                capability: capability.parse().unwrap(),
                resource: ResourceMatch::Any,
            },
            constraints: GrantConstraints::default(),
            source: PolicyLayer::User,
            priority: 0,
            trusted: true,
            approved_by: None,
            provenance: None,
            created_at: self.clock.now(),
            revoked_at: None,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    self.clock.now(),
                    DomainEvent::PolicyRuleCreated(oath_core::event::PolicyRuleCreated::from(
                        &rule,
                    )),
                )
                .build(),
                vec![oath_store::StateMutation::InsertPolicyRule(Box::new(rule))],
            )
            .unwrap();
    }

    /// Answer the session's one pending question yes, once.
    fn allow(&self, session: SessionId) {
        let reader = self.db.reader().unwrap();
        let pending = oath_store::repository::approval::list_pending_for_session(&reader, session)
            .unwrap()
            .into_iter()
            .next()
            .expect("a question is pending");
        oath_execution::ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn oath_core::time::Clock>,
        )
        .resolve(
            pending.id,
            oath_core::capability::ApprovalResolution::AllowedOnce,
            oath_core::principal::LOCAL_USER,
        )
        .unwrap();
    }
}

fn call(id: &str, name: &str, arguments: Value) -> Value {
    json!({ "kind": "TOOL_CALL", "call_id": id, "name": name, "arguments": arguments.to_string() })
}

fn calls(items: Vec<Value>) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": items })
}

pub(crate) fn view(artifact: ArtifactId) -> Value {
    calls(vec![call(
        "v",
        "artifact.view",
        json!({ "artifact_id": artifact }),
    )])
}

fn read_notes() -> Value {
    calls(vec![call(
        "r",
        "inspect.file",
        json!({ "path": "notes.txt" }),
    )])
}

pub(crate) fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

pub(crate) fn overloaded() -> Value {
    json!({ "kind": "FAIL", "class": "OVERLOADED", "message": "busy" })
}

/// The reason the fragment of `manifest` that is an `artifact.view`'s
/// result was kept with.
pub(crate) fn view_reason(manifest: &ContextManifest) -> &str {
    &manifest
        .selected_fragments
        .iter()
        .find(|f| f.source_ref.contains("(artifact.view)"))
        .expect("the view's result is in the context")
        .reason
}

/// A model of the scripted family taking `modalities`, of `quality` for the
/// foreground.
fn model(name: &str, modalities: &str, quality: u32) -> String {
    format!(
        "[models.{name}]\nfamily = \"{name}\"\nversion = \"1\"\ncontext_limit = 128000\n\
         output_limit = 8192\ntools = true\nreasoning = [\"OFF\"]\nmodalities = [{modalities}]\n\
         quality = {{ AGENT_FOREGROUND = {quality} }}\n\n"
    )
}

fn scripted_deployment(name: &str, model: &str, script: &Path) -> String {
    format!(
        "[deployments.{name}]\nmodel = \"{model}\"\nprovider = \"scripted\"\nscript = \"{}\"\n\n",
        script.display()
    )
}

fn anthropic_deployment(name: &str, model: &str, endpoint: &str) -> String {
    format!(
        "[deployments.{name}]\nmodel = \"{model}\"\nprovider = \"anthropic\"\n\
         provider_model = \"claude-test\"\nendpoint = \"{endpoint}\"\ncredential = \"{name}-key\"\n\n"
    )
}

const SEEING: &str = "\"TEXT\", \"IMAGE\"";
const READING: &str = "\"TEXT\"";

// On a route that stays on the host, the scripted model in the host's own
// process, an image classed `SENSITIVE` or `SECRET_ADJACENT` is shown as a
// `NORMAL` one is, and each call that carries it asks routing for a local route; a
// `NORMAL` image's asks for none.
#[tokio::test]
async fn a_sensitive_image_is_shown_to_a_local_route_and_its_call_asks_for_one() {
    for (sensitivity, local) in [
        (Sensitivity::Sensitive, true),
        (Sensitivity::SecretAdjacent, true),
        (Sensitivity::Normal, false),
    ] {
        let lab = Lab::new();
        let session = lab.session().await;
        let image = lab.image(session, sensitivity);
        let host = lab.scripted(&[view(image), read_notes(), text("a single pixel")]);
        let outcome = host
            .prompt(session, "what does the plot show?", Cancellation::new())
            .await
            .unwrap();
        assert_eq!(
            outcome.outcome,
            LoopOutcome::TurnComplete,
            "{sensitivity:?}: {:?}",
            outcome.failure
        );
        let views = lab.views(session);
        assert!(views[0].is_ok(), "{sensitivity:?}: {views:?}");
        let manifests = lab.manifests(session);
        assert_eq!(manifests.len(), 3);
        for manifest in &manifests[1..] {
            assert!(
                view_reason(manifest).contains(&format!("with its IMAGE {image}")),
                "{sensitivity:?}: {}",
                view_reason(manifest)
            );
            assert_eq!(
                lab.asked(manifest),
                (vec![Modality::Text, Modality::Image], local),
                "{sensitivity:?}"
            );
        }
    }
}

// Through the live Anthropic adapter: a deployment at a loopback address stays
// on the host, so an image classed `SENSITIVE` is viewed and sent to it beside
// its result, its bytes whole, the call confined to this host's network and
// reaching it there.
#[tokio::test]
async fn a_sensitive_image_reaches_a_live_model_at_a_loopback_address() {
    let lab = Lab::new();
    let session = lab.session().await;
    let image = lab.image(session, Sensitivity::Sensitive);
    let (url, seen) = messages_api(vec![
        message(
            json!([{ "type": "tool_use", "id": "t1", "name": "artifact_view",
                     "input": { "artifact_id": image } }]),
            "tool_use",
        ),
        message(
            json!([{ "type": "text", "text": "a single pixel" }]),
            "end_turn",
        ),
    ])
    .await;
    let host = lab.runtime(anthropic(url, &[Modality::Text, Modality::Image]));
    let outcome = host
        .prompt(session, "what does the plot show?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let sent = seen.lock().unwrap().clone();
    assert_eq!(sent.len(), 2);
    let shown = images_in(&sent[1]);
    assert_eq!(shown.len(), 1, "{}", sent[1]);
    assert_eq!(shown[0].1["source"]["data"], PNG_BASE64);
    let manifests = lab.manifests(session);
    assert!(
        lab.asked(&manifests[1]).1,
        "its call asked for a local route"
    );
}

// One its person said a model may be shown asks for no local route, though it is classed as it
// was; and what is cut from it, an artifact of its own, is classed and let out as it is.
#[tokio::test]
async fn an_image_its_person_let_be_shown_asks_for_no_local_route_nor_does_a_part_of_it() {
    let lab = Lab::new();
    let session = lab.session().await;
    let image = lab.image_shown(session, Sensitivity::Sensitive, true);
    let (url, seen) = messages_api(vec![
        message(
            json!([{ "type": "tool_use", "id": "t1", "name": "artifact_view",
                     "input": { "artifact_id": image } },
                   { "type": "tool_use", "id": "t2", "name": "artifact_view",
                     "input": { "artifact_id": image, "region": [0, 0, 1000, 1000] } }]),
            "tool_use",
        ),
        message(
            json!([{ "type": "text", "text": "a single pixel" }]),
            "end_turn",
        ),
    ])
    .await;
    let host = lab.runtime(anthropic(url, &[Modality::Text, Modality::Image]));
    let outcome = host
        .prompt(session, "what does the plot show?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let sent = seen.lock().unwrap().clone();
    assert_eq!(images_in(&sent[1]).len(), 2, "{}", sent[1]);
    let manifests = lab.manifests(session);
    assert_eq!(
        lab.asked(&manifests[1]),
        (vec![Modality::Text, Modality::Image], false)
    );
    let kept: Vec<(String, bool)> = lab
        .db
        .reader()
        .unwrap()
        .prepare("SELECT sensitivity, shown_by_yes FROM artifacts WHERE mime_type = 'image/png'")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(kept.len(), 2, "itself, and its part: {kept:?}");
    assert!(
        kept.iter()
            .all(|(class, shown)| class == "SENSITIVE" && *shown),
        "{kept:?}"
    );
}

// A view is judged by the route whose answer called it, as that route stands. A
// view held for its person's answer, its route's deployment moved to the cloud
// meanwhile, is refused the image classed `SENSITIVE` once answered, saying
// why, and shown nothing; the turn goes on, and the call after carries no image
// and asks for none. Nothing reached the cloud.
#[tokio::test]
async fn a_view_judged_by_a_route_reaching_its_model_in_the_cloud_is_refused() {
    let lab = Lab::new();
    lab.require_approval("artifact.read");
    let session = lab.session().await;
    let image = lab.image(session, Sensitivity::Sensitive);
    let (url, _seen) = messages_api(vec![message(
        json!([{ "type": "tool_use", "id": "t1", "name": "artifact_view",
                 "input": { "artifact_id": image } }]),
        "tool_use",
    )])
    .await;
    let words = lab.script("words", &[text("I was not shown it")]);
    let declare = |seer: u32, endpoint: &str| {
        lab.models(
            &format!(
                "schema_version = 1\n\n{}{}{}{}",
                model("seer", SEEING, seer),
                model("reader", READING, 10),
                anthropic_deployment("near", "seer", endpoint),
                scripted_deployment("words", "reader", &words),
            ),
            &["near"],
        );
    };
    declare(90, &url);
    let waited = lab
        .runtime(ModelSource::Configured)
        .prompt(session, "what does the plot show?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{:?}", waited.failure);
    let near = lab.deployment("near");

    // The person moves `near` to the cloud, and the host restarts.
    declare(5, CLOUD);
    let host = lab.runtime(ModelSource::Configured);
    assert_eq!(lab.deployment("near"), near, "the same deployment");
    lab.allow(session);
    let resumed = host.resume(session, Cancellation::new()).await.unwrap();
    assert_eq!(
        resumed.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        resumed.failure
    );
    assert_eq!(
        resumed.assistant_message.as_deref(),
        Some("I was not shown it")
    );
    let views = lab.views(session);
    let Err(refused) = &views[0] else {
        panic!("the view was not refused: {views:?}");
    };
    assert!(refused.contains("classed SENSITIVE"), "{refused}");
    assert!(
        refused.contains("a loopback or a private address"),
        "{refused}"
    );
    let manifests = lab.manifests(session);
    let after = manifests.last().unwrap();
    assert_eq!(lab.asked(after), (vec![Modality::Text], false));
    assert!(!view_reason(after).contains("IMAGE"));
    assert!(
        lab.decisions(session)
            .iter()
            .skip(1)
            .all(|d| d.selected_deployment_id != near),
        "nothing went to the cloud"
    );
}

/// `eyes`, a scripted deployment taking an image; `far`, one in the cloud
/// taking an image, weaker than every other; `words`, a scripted one
/// taking text.
pub(crate) fn local_cloud_and_words(lab: &Lab, eyes: &[Value], words: &[Value]) {
    let eyes = lab.script("eyes", eyes);
    let words = lab.script("words", words);
    lab.models(
        &format!(
            "schema_version = 1\n\n{}{}{}{}{}{}",
            model("seer", SEEING, 90),
            model("distant", SEEING, 5),
            model("reader", READING, 10),
            scripted_deployment("eyes", "seer", &eyes),
            anthropic_deployment("far", "distant", CLOUD),
            scripted_deployment("words", "reader", &words),
        ),
        &["far"],
    );
}

// A call carrying an image classed `SENSITIVE` whose local route fails falls
// back through every step without reaching the cloud deployment that takes an
// image, each decision saying why it was excluded; with no local route that
// takes an image left, the image is withheld, its line saying why, and the call
// planned again without it is answered by a local deployment. A defect it would
// catch: the fallback's later steps routing to any deployment that takes an
// image, which would send the person's image to the cloud.
#[tokio::test]
async fn a_call_falling_back_from_a_local_route_withholds_a_sensitive_image_from_the_cloud() {
    let lab = Lab::new();
    let session = lab.session().await;
    let image = lab.image(session, Sensitivity::Sensitive);
    local_cloud_and_words(
        &lab,
        &[
            view(image),
            overloaded(),
            overloaded(),
            overloaded(),
            overloaded(),
        ],
        &[text("I could not see it")],
    );
    let outcome = lab
        .runtime(ModelSource::Configured)
        .prompt(session, "what does the plot show?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("I could not see it")
    );
    assert!(lab.views(session)[0].is_ok(), "shown to the local route");

    let (eyes, far) = (lab.deployment("eyes"), lab.deployment("far"));
    let decisions = lab.decisions(session);
    assert!(
        decisions.iter().all(|d| d.selected_deployment_id != far),
        "nothing went to the cloud"
    );
    assert!(
        decisions.iter().any(|d| d.fallback_step.is_some()),
        "the call fell back"
    );
    assert!(
        decisions.iter().any(|d| d
            .exclusions
            .iter()
            .any(|e| e.deployment_id == far && e.reason.starts_with("LOCAL_REQUIRED"))),
        "the cloud excluded, saying why"
    );
    let manifests = lab.manifests(session);
    for manifest in &manifests {
        let (modalities, local) = lab.asked(manifest);
        if modalities.contains(&Modality::Image) {
            assert!(local);
            assert_eq!(lab.route(manifest).selected_deployment_id, eyes);
        }
    }
    let answered = manifests.last().unwrap();
    assert_eq!(lab.asked(answered), (vec![Modality::Text], false));
    let reason = view_reason(answered);
    assert!(
        reason.contains("its image withheld: classed SENSITIVE"),
        "{reason}"
    );
    assert!(
        reason.contains("a loopback or a private address"),
        "{reason}"
    );
}

// A person's pin to the cloud is no way round it. An image classed `SENSITIVE`
// viewed on a local route before a wait, the person pinning the session to the
// cloud's provider meanwhile, is withheld from the call after the wait, saying
// why, rather than sent there; the call planned again without it is answered
// within the pin, by a deployment at a loopback address, sent no image.
#[tokio::test]
async fn a_pin_to_the_cloud_withholds_a_sensitive_image_rather_than_send_it_there() {
    let lab = Lab::new();
    lab.require_approval("filesystem.read");
    let session = lab.session().await;
    let image = lab.image(session, Sensitivity::Sensitive);
    let eyes = lab.script(
        "eyes",
        &[calls(vec![
            call("v", "artifact.view", json!({ "artifact_id": image })),
            call("r", "inspect.file", json!({ "path": "notes.txt" })),
        ])],
    );
    let (url, seen) = messages_api(vec![message(
        json!([{ "type": "text", "text": "seen without it" }]),
        "end_turn",
    )])
    .await;
    lab.models(
        &format!(
            "schema_version = 1\n\n{}{}{}{}{}{}",
            model("seer", SEEING, 90),
            model("distant", SEEING, 5),
            model("reader", READING, 50),
            scripted_deployment("eyes", "seer", &eyes),
            anthropic_deployment("far", "distant", CLOUD),
            anthropic_deployment("near", "reader", &url),
        ),
        &["far", "near"],
    );
    let host = lab.runtime(ModelSource::Configured);
    let waited = host
        .prompt(session, "what does the plot show?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{:?}", waited.failure);
    assert!(lab.views(session)[0].is_ok(), "shown to the local route");

    oath_runtime::host_commands::HostAuthority::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone(),
    )
    .pin_route(
        oath_core::principal::LOCAL_USER,
        session,
        oath_core::session::RoutePinKind::Provider,
        "anthropic",
    )
    .unwrap();
    lab.allow(session);
    let resumed = host.resume(session, Cancellation::new()).await.unwrap();
    assert_eq!(
        resumed.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        resumed.failure
    );
    assert_eq!(
        resumed.assistant_message.as_deref(),
        Some("seen without it")
    );
    let far = lab.deployment("far");
    let decisions = lab.decisions(session);
    assert!(decisions.iter().all(|d| d.selected_deployment_id != far));
    let reason = view_reason(lab.manifests(session).last().unwrap()).to_owned();
    assert!(
        reason.contains("its image withheld: classed SENSITIVE"),
        "{reason}"
    );
    assert!(reason.contains("the session's pin"), "{reason}");
    let sent = seen.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert!(images_in(&sent[0]).is_empty(), "{}", sent[0]);
    assert!(
        sent[0].to_string().contains("classed SENSITIVE"),
        "the line says why"
    );
    let answered = lab.manifests(session).pop().unwrap();
    assert_eq!(
        lab.route(&answered).selected_deployment_id,
        lab.deployment("near")
    );
}

// The class is the artifact's record's, read at the view and at each
// compilation, so it follows the image into a fork: the fork's view of its
// parent's image classed `SENSITIVE`, before the cut, asks its call for a local
// route as the parent's would.
#[tokio::test]
async fn a_fork_viewing_its_parents_sensitive_image_asks_for_a_local_route() {
    let lab = Lab::new();
    let parent = lab.session().await;
    let image = lab.image(parent, Sensitivity::Sensitive);
    let outcome = lab
        .scripted(&[text("noted")])
        .prompt(parent, "keep the plot", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    let person = session_repo::get(&lab.db.reader().unwrap(), parent)
        .unwrap()
        .unwrap()
        .principal_id;
    let forked = lab.scripted(&[]).fork(person, parent).unwrap();
    let outcome = lab
        .scripted(&[view(image), text("a single pixel")])
        .prompt(
            forked.session_id,
            "what did the plot show?",
            Cancellation::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert!(lab.views(forked.session_id)[0].is_ok());
    let manifests = lab.manifests(forked.session_id);
    assert_eq!(
        lab.asked(&manifests[1]),
        (vec![Modality::Text, Modality::Image], true)
    );
}

// What the host stores from the answer of an integration its person marked
// `data = "private"`, a tool's image, a resource's items and a prompt's answer
// and its media, is classed `SENSITIVE` as it is stored; an unmarked
// integration's, `NORMAL`.
#[tokio::test(flavor = "multi_thread")]
async fn what_a_private_integration_answers_is_stored_sensitive_and_an_unmarked_ones_normal() {
    use crate::mcp_resources_prompts::{Script, server};
    use crate::private_data_taint::{Lab as Private, drive};
    let script = || {
        let mut script = Script::plain();
        script.tool_result = vec![
            json!({"type": "text", "text": "issue 7 is open"}),
            json!({"type": "image", "data": PNG_BASE64, "mimeType": "image/png"}),
        ];
        script.reads.insert(
            "tracker://changelog".into(),
            json!([
                {"uri": "tracker://changelog", "mimeType": "text/markdown", "text": "v1"},
                {"uri": "tracker://changelog/logo", "mimeType": "image/png", "blob": PNG_BASE64}
            ]),
        );
        script
    };
    let ((notes, _), (tracker, _)) = (server(script()).await, server(script()).await);
    let lab = Private::new(notes, tracker, 71);
    for (integration, class) in [
        ("notes", Sensitivity::Sensitive),
        ("tracker", Sensitivity::Normal),
    ] {
        let rt = lab.runtime(&[
            crate::mcp_resources_prompts::call(
                "integrations.search_tools",
                json!({"query": "issue"}),
            ),
            crate::mcp_resources_prompts::call(
                "integrations.use",
                json!({"tool": format!("mcp.{integration}.get_issue")}),
            ),
            crate::mcp_resources_prompts::call(
                &format!("mcp.{integration}.get_issue"),
                json!({"id": 2}),
            ),
            crate::mcp_resources_prompts::call(
                "integrations.read_resource",
                json!({"integration": integration, "uri": "tracker://changelog"}),
            ),
            crate::mcp_resources_prompts::text("read"),
            crate::mcp_resources_prompts::text("triaged"),
        ]);
        let session = rt.create_session(integration).await.unwrap();
        drive(&lab, &rt, session, "read it", |_| {
            oath_core::capability::ApprovalResolution::AllowedOnce
        })
        .await;
        rt.prompt_invoking(
            session,
            "",
            oath_runtime::integration_prompts::PromptRequest {
                integration: integration.into(),
                prompt: "triage".into(),
                arguments: [("issue".to_owned(), "42".to_owned())].into(),
            },
            Cancellation::new(),
            Some(oath_core::principal::LOCAL_USER),
        )
        .await
        .unwrap();

        let events = oath_store::SqliteEventStore::from_writer(&lab.writer)
            .read(&EventQuery::for_session(session))
            .unwrap();
        let operation = |tool: &str| {
            let id = events
                .iter()
                .find_map(|e| match &e.payload {
                    DomainEvent::ToolCallRequested(r) if r.tool_name == tool => {
                        Some(r.operation_id)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{integration}: {tool} was called"));
            events
                .iter()
                .find(|e| {
                    matches!(&e.payload, DomainEvent::OperationCompleted(c) if c.operation_id == id)
                })
                .unwrap_or_else(|| panic!("{integration}: {tool} completed"))
                .artifact_refs
                .iter()
                .map(|r| r.artifact_id)
                .collect::<Vec<_>>()
        };
        let called = operation(&format!("mcp.{integration}.get_issue"));
        let read = operation("integrations.read_resource");
        let prompted: Vec<ArtifactId> = events
            .iter()
            .filter(|e| {
                matches!(&e.payload, DomainEvent::UserMessageReceived(m)
                    if m.integration_prompt_answer.is_some())
            })
            .flat_map(|e| e.artifact_refs.iter().map(|r| r.artifact_id))
            .collect();
        let catalog = oath_store::artifact::SqliteArtifactCatalog::new(Arc::clone(&lab.db));
        for (what, stored, at_least) in [
            ("the tool's image", &called, 1),
            ("the resource's items", &read, 2),
            ("the prompt's answer and its media", &prompted, 2),
        ] {
            assert!(
                stored.len() >= at_least,
                "{integration}: {what}: {stored:?}"
            );
            for id in stored {
                let record = catalog.get(*id).unwrap().unwrap();
                assert_eq!(record.sensitivity, class, "{integration}: {what}: {id}");
            }
        }
    }
}
