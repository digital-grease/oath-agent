//! `artifact.view` through real sessions.
//!
//! The model is shown one image artifact of its session once: in the model
//! call after the call that viewed it, beside that call's result, priced as
//! an image in the context's budget and asking routing for a route that
//! takes one; every later call carries the result's line alone. A route that
//! takes no image refuses the view, saying why; an image of another session,
//! an SVG renamed as PNG and one too large are refused before anything is
//! shown; and a call that would carry an image no route that takes one can
//! serve goes on without it, its line saying why.

use std::path::Path;
use std::sync::Arc;

use oath_core::artifact::{ArtifactKind, ArtifactRef, ArtifactRole};
use oath_core::context::{ContextManifest, Fidelity, SelectedFragment};
use oath_core::event::{ContentRef, DomainEvent, NewEvent, StreamRef, UserMessageReceived};
use oath_core::ids::{ArtifactId, SessionId, TurnId};
use oath_core::inference::Modality;
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock as _, FixedClock, Timestamp};
use oath_runtime::extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore, PutRequest};
use oath_store::repository::{inference, session as session_repo};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

/// A one-pixel PNG.
const PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0xDA, 0x63, 0x64, 0xF8, 0xCF, 0x50,
    0x0F, 0x00, 0x03, 0x86, 0x01, 0x80, 0x5A, 0x34, 0x7D, 0x6B, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

const SVG: &[u8] = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";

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

    fn runtime(&self, model: ModelSource) -> InProcessSessionRuntime {
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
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
                }),
        )
        .unwrap()
    }

    /// A host driven by `turns` on one scripted deployment taking
    /// `modalities`.
    fn scripted(&self, turns: &[Value], modalities: &[Modality]) -> InProcessSessionRuntime {
        self.runtime(ModelSource::Scripted {
            script: json!({ "turns": turns, "modalities": modalities }).to_string(),
        })
    }

    /// A session, made by a host with nothing to say.
    async fn session(&self) -> SessionId {
        self.scripted(&[], &[Modality::Text])
            .create_session("look at the plot")
            .await
            .unwrap()
    }

    /// `bytes` stored as `media_type`, and referenced by `session_id`'s
    /// events, as a display's are.
    fn image(&self, session_id: SessionId, bytes: &[u8], media_type: &str) -> ArtifactId {
        let id = self
            .artifacts
            .put(bytes, PutRequest::new(ArtifactKind::Display, media_type))
            .unwrap()
            .id;
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(session_id),
                    self.clock.now(),
                    DomainEvent::UserMessageReceived(UserMessageReceived {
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

    fn turns(&self, session: SessionId) -> Vec<TurnId> {
        session_repo::list_turns(&self.db.reader().unwrap(), session)
            .unwrap()
            .into_iter()
            .map(|turn| turn.id)
            .collect()
    }

    fn manifests(&self, turn: TurnId) -> Vec<ContextManifest> {
        inference::list_manifests_for_turn(&self.db.reader().unwrap(), turn).unwrap()
    }

    fn modalities(&self, manifest: &ContextManifest) -> Vec<Modality> {
        inference::get_demand(&self.db.reader().unwrap(), manifest.context_demand_id)
            .unwrap()
            .unwrap()
            .modality_requirements
    }

    /// How each `artifact.view` ended: its observation, or its error.
    fn views(&self, session: SessionId) -> Vec<Result<String, String>> {
        let events = oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap();
        let viewing: Vec<_> = events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == "artifact.view" => {
                    Some(r.operation_id)
                }
                _ => None,
            })
            .collect();
        viewing
            .iter()
            .map(|operation| {
                events
                    .iter()
                    .find_map(|e| match &e.payload {
                        DomainEvent::OperationCompleted(c) if c.operation_id == *operation => {
                            match &c.observation {
                                ContentRef::Inline { text, .. } => Some(Ok(text.clone())),
                                ContentRef::Artifact { digest_text, .. } => {
                                    Some(Ok(digest_text.clone()))
                                }
                            }
                        }
                        payload => payload
                            .operation_ending()
                            .filter(|(id, _, _)| id == operation)
                            .map(|(_, _, error)| Err(error.to_owned())),
                    })
                    .expect("the view ended")
            })
            .collect()
    }
}

fn call(id: &str, name: &str, arguments: Value) -> Value {
    json!({ "kind": "TOOL_CALL", "call_id": id, "name": name, "arguments": arguments.to_string() })
}

fn calls(items: Vec<Value>) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": items })
}

fn view(artifact: ArtifactId) -> Value {
    calls(vec![call(
        "v",
        "artifact.view",
        json!({ "artifact_id": artifact }),
    )])
}

fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

/// The fragment of `manifest` that is an `artifact.view`'s result.
fn view_fragment(manifest: &ContextManifest) -> &SelectedFragment {
    manifest
        .selected_fragments
        .iter()
        .find(|f| f.source_ref.contains("(artifact.view)"))
        .expect("the view's result is in the context")
}

// An image goes with its view's result into the next model call alone. That
// call's demand asks for `IMAGE`, its manifest says the image went and prices
// it as one; the scripted model, which refuses an image named without its bytes
// as a live adapter does, was given them, or the turn would have failed; and
// the call after carries the result's line, asking for no image.
#[tokio::test]
async fn an_image_goes_with_its_views_result_into_the_next_model_call_alone() {
    let lab = Lab::new();
    let session = lab.session().await;
    let image = lab.image(session, PNG, "image/png");
    let host = lab.scripted(
        &[
            view(image),
            calls(vec![call(
                "r",
                "inspect.file",
                json!({ "path": "notes.txt" }),
            )]),
            text("a single pixel"),
        ],
        &[Modality::Text, Modality::Image],
    );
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
    let views = lab.views(session);
    let [Ok(line)] = views.as_slice() else {
        panic!("the view did not complete: {views:?}");
    };
    assert!(line.contains("image/png, 1x1 pixels, 70 bytes"), "{line}");

    let turn = *lab.turns(session).last().unwrap();
    let manifests = lab.manifests(turn);
    assert_eq!(manifests.len(), 3, "the view, the read, the answer");
    assert_eq!(lab.modalities(&manifests[0]), vec![Modality::Text]);

    let shown = view_fragment(&manifests[1]);
    assert_eq!(shown.fidelity, Fidelity::Full);
    assert!(
        shown.reason.contains(&format!("with its IMAGE {image}")),
        "{}",
        shown.reason
    );
    assert!(shown.token_cost >= oath_core::image::ESTIMATED_IMAGE_TOKENS);
    assert_eq!(
        lab.modalities(&manifests[1]),
        vec![Modality::Text, Modality::Image]
    );

    let later = view_fragment(&manifests[2]);
    assert!(!later.reason.contains("IMAGE"), "{}", later.reason);
    assert!(later.token_cost < oath_core::image::ESTIMATED_IMAGE_TOKENS);
    assert_eq!(lab.modalities(&manifests[2]), vec![Modality::Text]);
}

// A session whose route takes no image is refused the view, saying why, and
// nothing is shown or asked for; the turn goes on.
#[tokio::test]
async fn a_view_on_a_route_that_takes_no_image_is_refused_saying_why() {
    let lab = Lab::new();
    let session = lab.session().await;
    let image = lab.image(session, PNG, "image/png");
    let host = lab.scripted(&[view(image), text("no image then")], &[Modality::Text]);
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
    let views = lab.views(session);
    let Err(error) = &views[0] else {
        panic!("the view was not refused: {views:?}");
    };
    assert!(error.contains("does not accept IMAGE"), "{error}");
    let turn = *lab.turns(session).last().unwrap();
    for manifest in lab.manifests(turn) {
        assert_eq!(lab.modalities(&manifest), vec![Modality::Text]);
    }
}

// Adversarial: an image of another session, an SVG renamed as PNG and an image
// past the bound are each refused, saying why, and the call after them carries
// no image and asks for none.
#[tokio::test]
async fn another_sessions_image_an_svg_renamed_png_and_an_oversized_image_are_refused() {
    let lab = Lab::new();
    let session = lab.session().await;
    let other = lab.session().await;
    let theirs = lab.image(other, PNG, "image/png");
    let renamed = lab.image(session, SVG, "image/png");
    let mut big = PNG.to_vec();
    big.resize(
        usize::try_from(oath_core::image::MAX_VIEW_BYTES).unwrap() + 1,
        0,
    );
    let oversized = lab.image(session, &big, "image/png");
    let host = lab.scripted(
        &[
            calls(vec![
                call("a", "artifact.view", json!({ "artifact_id": theirs })),
                call("b", "artifact.view", json!({ "artifact_id": renamed })),
                call("c", "artifact.view", json!({ "artifact_id": oversized })),
            ]),
            text("none could be shown"),
        ],
        &[Modality::Text, Modality::Image],
    );
    let outcome = host
        .prompt(session, "show me the images", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let views = lab.views(session);
    let errors: Vec<&String> = views.iter().filter_map(|v| v.as_ref().err()).collect();
    assert_eq!(errors.len(), 3, "{views:?}");
    assert!(errors[0].contains("no artifact"), "{}", errors[0]);
    assert!(
        errors[1].contains("recorded as image/png, but its bytes"),
        "{}",
        errors[1]
    );
    assert!(errors[2].contains("above the"), "{}", errors[2]);
    let turn = *lab.turns(session).last().unwrap();
    let manifests = lab.manifests(turn);
    assert!(
        manifests
            .iter()
            .all(|m| lab.modalities(m) == vec![Modality::Text])
    );
    assert!(
        manifests
            .iter()
            .flat_map(|m| &m.selected_fragments)
            .all(|f| !f.reason.contains("with its IMAGE"))
    );
}

/// `models.toml` declaring two scripted deployments: `eyes`, whose model
/// takes an image and is preferred, and `words`, whose model takes text.
fn two_deployments(eyes: &Path, words: &Path) -> String {
    format!(
        "schema_version = 1\n\n\
         [models.seer]\nfamily = \"scripted\"\nversion = \"1\"\ncontext_limit = 128000\n\
         output_limit = 8192\ntools = true\nreasoning = [\"OFF\"]\n\
         modalities = [\"TEXT\", \"IMAGE\"]\nquality = {{ AGENT_FOREGROUND = 90 }}\n\n\
         [models.reader]\nfamily = \"scripted\"\nversion = \"1\"\ncontext_limit = 128000\n\
         output_limit = 8192\ntools = true\nreasoning = [\"OFF\"]\n\
         quality = {{ AGENT_FOREGROUND = 10 }}\n\n\
         [deployments.eyes]\nmodel = \"seer\"\nprovider = \"scripted\"\nscript = \"{}\"\n\n\
         [deployments.words]\nmodel = \"reader\"\nprovider = \"scripted\"\nscript = \"{}\"\n",
        eyes.display(),
        words.display()
    )
}

// A call that would carry an image is routed only where an image is taken, a
// hard filter; when the one route that takes it fails and none other does, the
// image is withheld rather than the turn failed: the call is planned again
// without it, asking for no image, routed to a deployment that takes text, and
// its context says why the image is not there.
#[tokio::test]
async fn with_no_route_that_takes_an_image_left_the_image_is_withheld_and_the_turn_goes_on() {
    let lab = Lab::new();
    let session = lab.session().await;
    let image = lab.image(session, PNG, "image/png");
    let overloaded = json!({ "kind": "FAIL", "class": "OVERLOADED", "message": "busy" });
    let eyes = lab.dir.path().join("eyes.json");
    std::fs::write(
        &eyes,
        json!({ "turns": [view(image), overloaded, overloaded, overloaded, overloaded] })
            .to_string(),
    )
    .unwrap();
    let words = lab.dir.path().join("words.json");
    std::fs::write(
        &words,
        json!({ "turns": [text("I could not see it")] }).to_string(),
    )
    .unwrap();
    std::fs::write(
        lab.dir.path().join("config/models.toml"),
        two_deployments(&eyes, &words),
    )
    .unwrap();
    let host = lab.runtime(ModelSource::Configured);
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
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("I could not see it")
    );
    assert!(lab.views(session)[0].is_ok());

    let turn = *lab.turns(session).last().unwrap();
    let manifests = lab.manifests(turn);
    let answered = manifests.last().unwrap();
    assert_eq!(lab.modalities(answered), vec![Modality::Text]);
    let withheld = view_fragment(answered);
    assert!(withheld.fidelity < Fidelity::Full);
    assert!(
        withheld
            .reason
            .contains("its image withheld: no route that accepts IMAGE"),
        "{}",
        withheld.reason
    );
    // Every call that asked for an image went to the deployment that takes
    // one.
    let reader = lab.db.reader().unwrap();
    let eyes = oath_store::repository::catalog::find_deployment(&reader, "eyes")
        .unwrap()
        .unwrap();
    for manifest in &manifests {
        if lab.modalities(manifest).contains(&Modality::Image) {
            let route = inference::get_route(&reader, manifest.route_decision_id)
                .unwrap()
                .unwrap();
            assert_eq!(route.selected_deployment_id, eyes.id);
        }
    }
    assert!(
        manifests
            .iter()
            .any(|m| lab.modalities(m).contains(&Modality::Image)),
        "the image was asked for before it was withheld"
    );
}

/// [`PNG`], as base64.
pub(crate) const PNG_BASE64: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

/// A loopback Messages API answering `replies` in order, and every request
/// body it was sent.
pub(crate) async fn messages_api(
    replies: Vec<Value>,
) -> (String, Arc<std::sync::Mutex<Vec<Value>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/messages", listener.local_addr().unwrap());
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let replies = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from(
        replies,
    )));
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            let replies = Arc::clone(&replies);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 65536];
                let (head, length) = loop {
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
                        break (end + 4, length);
                    }
                };
                while raw.len() < head + length {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                }
                let body: Value = serde_json::from_slice(&raw[head..]).unwrap_or(Value::Null);
                log.lock().unwrap().push(body);
                let reply = replies
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| json!({ "type": "error" }))
                    .to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nrequest-id: req_view\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (url, seen)
}

pub(crate) fn message(content: Value, stop: &str) -> Value {
    json!({
        "id": "msg_view", "type": "message", "role": "assistant", "model": "m",
        "content": content, "stop_reason": stop,
        "usage": { "input_tokens": 50, "output_tokens": 5 }
    })
}

pub(crate) fn anthropic(url: String, modalities: &[Modality]) -> ModelSource {
    ModelSource::Anthropic(oath_inference::anthropic::AnthropicDeployment {
        model: "claude-view-test".to_owned(),
        endpoint: url,
        constraints: oath_core::inference::ModelConstraints {
            context_limit: 200_000,
            output_limit: 4_096,
            supported_modalities: modalities.to_vec(),
            supported_reasoning: vec![oath_core::inference::ReasoningIntensity::Medium],
            supports_tools: true,
            supports_structured_output: true,
            image_long_edge: None,
        },
        binding: oath_inference::credential::CredentialBinding::for_provider(
            oath_core::ids::CredentialBindingId::generate(),
            "anthropic",
            "anthropic",
            Some("ANTHROPIC_API_KEY".into()),
        ),
        timeout: std::time::Duration::from_secs(60),
    })
}

#[derive(Debug)]
pub(crate) struct FixedKey;

impl oath_inference::credential::CredentialResolver for FixedKey {
    fn resolve(
        &self,
        _: &str,
        _: &[oath_inference::credential::CredentialSource],
    ) -> Result<oath_inference::credential::Secret, oath_inference::credential::CredentialError>
    {
        Ok(oath_inference::credential::Secret::new(
            "sk-ant-view-test".to_owned(),
        ))
    }
}

impl Lab {
    fn live(&self, model: ModelSource) -> InProcessSessionRuntime {
        InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            RuntimeConfig::new(self.dir.path().join("workspace"), model)
                .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
                .granting(tool_capabilities())
                .unwrap(),
            Arc::new(FixedKey),
        )
        .unwrap()
    }
}

/// The images a Messages API request carries, and the text part each
/// follows: in its user message, after a result headed by its call there,
/// and within a `tool_result`, after its text, where the turn's calls go as
/// pairs, with thinking on as off.
pub(crate) fn images_in(body: &Value) -> Vec<(String, Value)> {
    let after_text = |parts: &[Value]| -> Vec<(String, Value)> {
        parts
            .windows(2)
            .filter(|pair| pair[1]["type"] == "image")
            .map(|pair| {
                (
                    pair[0]["text"].as_str().unwrap_or_default().to_owned(),
                    pair[1].clone(),
                )
            })
            .collect()
    };
    let messages = body["messages"].as_array().cloned().unwrap_or_default();
    let mut shown = messages
        .first()
        .and_then(|first| first["content"].as_array())
        .map(|parts| after_text(parts))
        .unwrap_or_default();
    for message in messages.iter().skip(1).filter(|m| m["role"] == "user") {
        for block in message["content"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            if block["type"] == "tool_result"
                && let Some(parts) = block["content"].as_array()
            {
                shown.extend(after_text(parts));
            }
        }
    }
    shown
}

/// Whether `body`'s images all go within the `tool_result` of the call
/// whose result showed them.
fn within_results(body: &Value) -> bool {
    let first = body["messages"][0]["content"].to_string();
    !first.contains("\"image\"") && !images_in(body).is_empty()
}

// Through the live Anthropic adapter over a loopback server: a deployment that
// takes an image is offered `artifact.view`; the call after the view carries
// the image as the Messages API documents one, its bytes whole, within the
// `tool_result` of the view, right after its text, which names its operation;
// and the call after that carries the result's line and no image.
#[tokio::test]
async fn the_live_adapter_sends_the_image_beside_its_result_once() {
    let lab = Lab::new();
    let session = lab.session().await;
    let image = lab.image(session, PNG, "image/png");
    let (url, seen) = messages_api(vec![
        message(
            json!([{ "type": "tool_use", "id": "t1", "name": "artifact_view",
                     "input": { "artifact_id": image } }]),
            "tool_use",
        ),
        message(
            json!([{ "type": "tool_use", "id": "t2", "name": "inspect_file",
                     "input": { "path": "notes.txt" } }]),
            "tool_use",
        ),
        message(
            json!([{ "type": "text", "text": "a single pixel" }]),
            "end_turn",
        ),
    ])
    .await;
    let host = lab.live(anthropic(url, &[Modality::Text, Modality::Image]));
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
    assert_eq!(sent.len(), 3, "the view, the read, the answer");
    let offered: Vec<&str> = sent[0]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(offered.contains(&"artifact_view"), "{offered:?}");

    assert!(images_in(&sent[0]).is_empty());
    let shown = images_in(&sent[1]);
    assert_eq!(shown.len(), 1, "{}", sent[1]);
    let (before, block) = &shown[0];
    assert_eq!(block["source"]["type"], "base64");
    assert_eq!(block["source"]["media_type"], "image/png");
    assert_eq!(block["source"]["data"], PNG_BASE64);
    assert!(within_results(&sent[1]), "beside its result: {}", sent[1]);
    assert!(
        before.contains("(artifact.view) follows this result"),
        "{before}"
    );
    assert!(images_in(&sent[2]).is_empty(), "once: {}", sent[2]);
    assert!(
        sent[2]
            .to_string()
            .contains("image/png, 1x1 pixels, 70 bytes"),
        "the line stays"
    );
}

// (its item 8), through the live Anthropic adapter over a loopback server:
// eight views in one answer, each image just under `MAX_VIEW_BYTES`, are never
// sent together. The call after them carries the first five, at most
// `MAX_CALL_IMAGE_BYTES` in all, and a request well under the Messages API's 32
// MB; the other three go as their lines, each saying why, and the turn goes on.
// A defect it would catch: every image a context selects sent whatever they
// hold together, so eight such views make a request of about 33.5 MB, which the
// provider refuses and the turn fails.
#[tokio::test]
async fn the_images_of_one_call_never_pass_the_bound_together_and_the_rest_go_as_their_lines() {
    let lab = Lab::new();
    let session = lab.session().await;
    let near_the_bound = usize::try_from(oath_core::image::MAX_VIEW_BYTES).unwrap() - 8;
    let images: Vec<ArtifactId> = (0..8_u8)
        .map(|i| {
            let mut bytes = PNG.to_vec();
            bytes.resize(near_the_bound, 0);
            bytes.push(i);
            lab.image(session, &bytes, "image/png")
        })
        .collect();
    let uses: Vec<Value> = images
        .iter()
        .enumerate()
        .map(|(i, image)| {
            json!({ "type": "tool_use", "id": format!("t{i}"), "name": "artifact_view",
                    "input": { "artifact_id": image } })
        })
        .collect();
    let (url, seen) = messages_api(vec![
        message(Value::Array(uses), "tool_use"),
        message(
            json!([{ "type": "text", "text": "five of them shown" }]),
            "end_turn",
        ),
    ])
    .await;
    let host = lab.live(anthropic(url, &[Modality::Text, Modality::Image]));
    let outcome = host
        .prompt(session, "look at every plot", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert!(
        lab.views(session).iter().all(Result::is_ok),
        "every view completed"
    );
    let sent = seen.lock().unwrap().clone();
    assert_eq!(sent.len(), 2, "the views, then the answer");
    let shown = images_in(&sent[1]);
    assert_eq!(shown.len(), 5, "the first five");
    let carried: u64 = shown
        .iter()
        .map(|(_, block)| {
            let data = block["source"]["data"].as_str().unwrap();
            // Base64's own length, unpadded, three bytes in every four.
            (data.trim_end_matches('=').len() as u64 * 3) / 4
        })
        .sum();
    assert!(
        carried <= oath_core::image::MAX_CALL_IMAGE_BYTES,
        "{carried} bytes of images in one call"
    );
    let request = sent[1].to_string();
    assert!(
        request.len() < 32_000_000,
        "a request of {} bytes",
        request.len()
    );
    assert_eq!(
        request
            .matches("the images of this call would hold more than 16 MiB together")
            .count(),
        3,
        "the other three go as their lines, saying why"
    );
    let turn = *lab.turns(session).last().unwrap();
    let manifests = lab.manifests(turn);
    let withheld = manifests[1]
        .selected_fragments
        .iter()
        .filter(|f| f.reason.contains("its image withheld"))
        .count();
    assert_eq!(withheld, 3, "{:#?}", manifests[1].selected_fragments);
}

// A host none of whose deployments takes an image does not offer
// `artifact.view`, a tool that could only be refused.
#[tokio::test]
async fn a_host_whose_routes_take_no_image_does_not_offer_the_view() {
    let lab = Lab::new();
    let session = lab.session().await;
    let (url, seen) = messages_api(vec![message(
        json!([{ "type": "text", "text": "hello" }]),
        "end_turn",
    )])
    .await;
    let host = lab.live(anthropic(url, &[Modality::Text]));
    let outcome = host
        .prompt(session, "hello", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let sent = seen.lock().unwrap().clone();
    let offered: Vec<&str> = sent[0]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(!offered.contains(&"artifact_view"), "{offered:?}");
    assert!(offered.contains(&"artifact_read"), "{offered:?}");
}

impl Lab {
    /// A person's rule: reading a file needs their approval.
    fn require_approval_to_read(&self) {
        use oath_core::capability::{
            GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
            ResourceMatch,
        };
        let rule = PolicyRule {
            id: self.writer.ids().next(),
            scope: PolicyScope::Global,
            effect: PolicyEffect::RequireApproval,
            matcher: PolicyMatcher::Capability {
                capability: "filesystem.read".parse().unwrap(),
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
        let task = session_repo::get(&reader, session)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap();
        let pending = oath_store::repository::approval::list_for_task(&reader, task)
            .unwrap()
            .into_iter()
            .find(|a| a.status == oath_core::capability::ApprovalStatus::Pending)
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

// An image viewed in an answer that also raised a question goes with its result
// into the call after the wait, read again on resuming and checked as before:
// the turn's next model call is the one it was for, whenever it is made.
#[tokio::test]
async fn an_image_viewed_before_a_wait_goes_with_the_call_after_it() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let session = lab.session().await;
    let image = lab.image(session, PNG, "image/png");
    let host = lab.scripted(
        &[
            calls(vec![
                call("v", "artifact.view", json!({ "artifact_id": image })),
                call("r", "inspect.file", json!({ "path": "notes.txt" })),
            ]),
            text("seen after the wait"),
        ],
        &[Modality::Text, Modality::Image],
    );
    let waited = host
        .prompt(session, "what does the plot show?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{:?}", waited.failure);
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
        Some("seen after the wait")
    );
    let turn = *lab.turns(session).last().unwrap();
    let manifests = lab.manifests(turn);
    assert_eq!(manifests.len(), 2);
    let shown = view_fragment(&manifests[1]);
    assert!(
        shown.reason.contains(&format!("with its IMAGE {image}")),
        "{}",
        shown.reason
    );
    assert_eq!(
        lab.modalities(&manifests[1]),
        vec![Modality::Text, Modality::Image]
    );
}

// Once means once across a wait too: an image the call after its view carried
// is not read again on resuming, and the call after the wait carries the view's
// line alone.
#[tokio::test]
async fn an_image_sent_before_a_wait_is_not_sent_again_after_it() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let session = lab.session().await;
    let image = lab.image(session, PNG, "image/png");
    let host = lab.scripted(
        &[
            view(image),
            calls(vec![call(
                "r",
                "inspect.file",
                json!({ "path": "notes.txt" }),
            )]),
            text("seen once"),
        ],
        &[Modality::Text, Modality::Image],
    );
    let waited = host
        .prompt(session, "what does the plot show?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{:?}", waited.failure);
    lab.allow(session);
    let resumed = host.resume(session, Cancellation::new()).await.unwrap();
    assert_eq!(
        resumed.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        resumed.failure
    );
    let turn = *lab.turns(session).last().unwrap();
    let manifests = lab.manifests(turn);
    assert_eq!(manifests.len(), 3);
    assert!(
        view_fragment(&manifests[1])
            .reason
            .contains("with its IMAGE")
    );
    let after = view_fragment(&manifests[2]);
    assert!(!after.reason.contains("IMAGE"), "{}", after.reason);
    assert_eq!(lab.modalities(&manifests[2]), vec![Modality::Text]);
}
