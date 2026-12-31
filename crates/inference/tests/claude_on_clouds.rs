//! The same models reached through a cloud: what a call says at each address, how it proves
//! who is calling there, and that its answer is read as the provider's own is.
//!
//! No address here is reached. A transport stands in for all of them, keeping what each was
//! sent and answering as each cloud's page says it does.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt as _;
use oath_core::context::{ContextAuthority, SemanticContext, SemanticMessage, SemanticRole};
use oath_core::ids::{ContextManifestId, CredentialBindingId, InvocationId};
use oath_core::inference::{FinishReason, Modality, ModelConstraints, ReasoningIntensity};
use oath_core::secret::Secret;
use oath_core::time::Timestamp;
use oath_inference::access::Access;
use oath_inference::anthropic::{AnthropicAdapter, AnthropicDeployment};
use oath_inference::aws::{Session, SessionSource};
use oath_inference::contract::{
    InferenceRequest, InferenceResult, ProviderAdapter, StreamEvent, ToolDescriptor,
};
use oath_inference::credential::{CredentialBinding, TokenError, TokenSource};
use oath_inference::error::{ErrorClass, ProviderError};
use oath_inference::google::{GoogleAdapter, GoogleDeployment};
use oath_inference::http::{HttpResponse, HttpTransport, Reach, StreamingResponse, TransportError};
use oath_inference::openai::{OpenaiAdapter, OpenaiDeployment};
use serde_json::{Value, json};

const REGION: &str = "https://bedrock-runtime.us-west-2.amazonaws.com";

/// One request as it was sent.
struct Sent {
    url: String,
    headers: Vec<(String, String)>,
    body: Value,
}

impl Sent {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(known, _)| known == name)
            .map(|(_, value)| value.as_str())
    }
}

/// An answer: its status, its headers and its body.
type Answer = (u16, Vec<(&'static str, &'static str)>, Vec<u8>);

/// Every cloud's addresses, answering in turn.
#[derive(Default)]
struct Clouds {
    answers: Mutex<VecDeque<Answer>>,
    sent: Mutex<Vec<Sent>>,
}

impl std::fmt::Debug for Clouds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Clouds")
    }
}

impl Clouds {
    fn answering(answers: Vec<Answer>) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.into()),
            sent: Mutex::default(),
        })
    }

    fn sent(&self) -> Vec<Sent> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }
}

#[async_trait::async_trait]
impl HttpTransport for Clouds {
    async fn post(
        &self,
        url: &str,
        headers: Vec<(http::HeaderName, http::HeaderValue)>,
        body: Vec<u8>,
        _: Duration,
        _: Reach,
    ) -> Result<HttpResponse, TransportError> {
        self.sent.lock().unwrap().push(Sent {
            url: url.to_owned(),
            headers: headers
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
                .collect(),
            body: serde_json::from_slice(&body).unwrap(),
        });
        let (status, headers, body) = self
            .answers
            .lock()
            .unwrap()
            .pop_front()
            .expect("asked no more than is answered");
        Ok(HttpResponse {
            status,
            headers: headers
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
            body,
            peer: None,
        })
    }

    async fn post_streaming(
        &self,
        url: &str,
        headers: Vec<(http::HeaderName, http::HeaderValue)>,
        body: Vec<u8>,
        timeout: Duration,
        reach: Reach,
    ) -> Result<StreamingResponse, TransportError> {
        self.post(url, headers, body, timeout, reach)
            .await
            .map(StreamingResponse::from)
    }
}

/// Sessions of Amazon's, another once one is refused.
#[derive(Debug, Default)]
struct Sessions(Mutex<u32>);

#[async_trait::async_trait]
impl SessionSource for Sessions {
    async fn session(&self) -> Result<Arc<Session>, TokenError> {
        Ok(Arc::new(Session {
            access_key_id: format!("KEY{}", self.0.lock().unwrap()),
            secret_access_key: Secret::new("hidden".to_owned()),
            session_token: Some(Secret::new("session".to_owned())),
        }))
    }

    async fn refused(&self, _: &Session) {
        *self.0.lock().unwrap() += 1;
    }

    fn now(&self) -> Timestamp {
        Timestamp::parse_rfc3339("2026-12-29T12:00:00Z").unwrap()
    }
}

/// Access of a person's own, counted to a project of theirs.
#[derive(Debug)]
struct Theirs;

#[async_trait::async_trait]
impl TokenSource for Theirs {
    fn account(&self) -> &str {
        "theirs"
    }

    async fn access(&self) -> Result<Secret, TokenError> {
        Ok(Secret::new("ya29.theirs".to_owned()))
    }

    fn quota_project(&self) -> Option<String> {
        Some("mine".to_owned())
    }
}

fn binding() -> CredentialBinding {
    CredentialBinding::for_provider(CredentialBindingId::generate(), "cloud", "cloud", None)
}

fn constraints() -> ModelConstraints {
    ModelConstraints {
        context_limit: 200_000,
        output_limit: 8_192,
        supported_modalities: vec![Modality::Text],
        supported_reasoning: vec![ReasoningIntensity::Off, ReasoningIntensity::High],
        supports_tools: true,
        supports_structured_output: true,
        image_long_edge: None,
    }
}

fn claude(endpoint: &str, model: &str, access: Access, clouds: &Arc<Clouds>) -> AnthropicAdapter {
    AnthropicAdapter::reached_by(
        AnthropicDeployment {
            model: model.to_owned(),
            endpoint: endpoint.to_owned(),
            constraints: constraints(),
            binding: binding(),
            timeout: Duration::from_secs(10),
        },
        access,
        Arc::clone(clouds) as Arc<dyn HttpTransport>,
    )
}

fn request() -> InferenceRequest {
    let message =
        |role, text: &str| SemanticMessage::text(role, ContextAuthority::ActiveTaskState, text);
    InferenceRequest::new(
        InvocationId::generate(),
        SemanticContext::new(
            ContextManifestId::generate(),
            vec![
                message(SemanticRole::SystemPolicy, "POLICY"),
                message(SemanticRole::CurrentUser, "say hello"),
            ],
        ),
        ReasoningIntensity::High,
    )
    .with_tools(vec![ToolDescriptor {
        name: "inspect.file".into(),
        description: "read a file".into(),
        input_schema: json!({ "type": "object", "properties": { "path": { "type": "string" } } }),
    }])
}

/// The events of a Messages answer that says `Hello`.
fn events() -> Vec<Value> {
    vec![
        json!({ "type": "message_start", "message": {
            "id": "msg_1", "type": "message", "role": "assistant", "content": [],
            "usage": { "input_tokens": 12, "output_tokens": 1 } } }),
        json!({ "type": "content_block_start", "index": 0,
                "content_block": { "type": "text", "text": "" } }),
        json!({ "type": "content_block_delta", "index": 0,
                "delta": { "type": "text_delta", "text": "Hello" } }),
        json!({ "type": "content_block_stop", "index": 0 }),
        json!({ "type": "message_delta", "delta": { "stop_reason": "end_turn" },
                "usage": { "output_tokens": 3 } }),
        json!({ "type": "message_stop" }),
    ]
}

fn as_sse(events: &[Value]) -> Answer {
    let text: String = events
        .iter()
        .map(|event| {
            format!(
                "event: {}\ndata: {event}\n\n",
                event["type"].as_str().unwrap()
            )
        })
        .collect();
    (
        200,
        vec![("content-type", "text/event-stream")],
        text.into_bytes(),
    )
}

/// A frame of Amazon's, as its page lays one out.
fn frame(headers: &[(&str, &str)], payload: &Value) -> Vec<u8> {
    let crc = |bytes: &[u8]| {
        !bytes.iter().fold(!0_u32, |crc, byte| {
            (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
                if crc & 1 == 1 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                }
            })
        })
    };
    let payload = payload.to_string().into_bytes();
    let named: Vec<u8> = headers
        .iter()
        .flat_map(|(name, value)| {
            let mut one = vec![u8::try_from(name.len()).unwrap()];
            one.extend(name.as_bytes());
            one.push(7);
            one.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
            one.extend(value.as_bytes());
            one
        })
        .collect();
    let length = u32::try_from(16 + named.len() + payload.len()).unwrap();
    let mut out = length.to_be_bytes().to_vec();
    out.extend(u32::try_from(named.len()).unwrap().to_be_bytes());
    out.extend(crc(&out).to_be_bytes());
    out.extend(named);
    out.extend(payload);
    out.extend(crc(&out).to_be_bytes());
    out
}

fn as_frames(events: &[Value], then: Option<Vec<u8>>) -> Answer {
    use base64::Engine as _;
    let mut bytes: Vec<u8> = events
        .iter()
        .flat_map(|event| {
            let event = base64::engine::general_purpose::STANDARD.encode(event.to_string());
            frame(
                &[(":event-type", "chunk"), (":message-type", "event")],
                &json!({ "bytes": event }),
            )
        })
        .collect();
    bytes.extend(then.unwrap_or_default());
    (
        200,
        vec![("content-type", "application/vnd.amazon.eventstream")],
        bytes,
    )
}

async fn streamed(adapter: &dyn ProviderAdapter) -> Result<InferenceResult, ProviderError> {
    let mut stream = adapter.stream(request()).await?;
    let mut done = None;
    while let Some(event) = stream.next().await {
        if let StreamEvent::Completed(result) = event? {
            done = Some(*result);
        }
    }
    Ok(done.expect("a stream ends in its result"))
}

// Amazon's older endpoint: the model in the path, its colon encoded, what a header says in the
// body, the request signed, and its framed stream read as the provider's own.
#[tokio::test]
async fn amazons_older_endpoint_is_spoken_to_in_its_own_way() {
    let clouds = Clouds::answering(vec![as_frames(&events(), None)]);
    let adapter = claude(
        &format!("{REGION}/model"),
        "global.anthropic.claude-opus-5-6",
        Access::signed(Arc::new(Sessions::default())),
        &clouds,
    );
    let result = streamed(&adapter).await.unwrap();
    assert_eq!(result.finish_reason, FinishReason::Stop);
    assert_eq!(result.usage.input_tokens, 12);
    let sent = &clouds.sent()[0];
    assert_eq!(
        sent.url,
        format!("{REGION}/model/global.anthropic.claude-opus-5-6/invoke-with-response-stream")
    );
    assert_eq!(sent.body["anthropic_version"], "2026-10-21");
    assert!(sent.body["anthropic_beta"].is_array(), "{}", sent.body);
    for absent in ["model", "stream"] {
        assert!(sent.body[absent].is_null(), "{absent}");
    }
    for absent in ["anthropic-version", "anthropic-beta", "x-api-key"] {
        assert_eq!(sent.header(absent), None, "{absent}");
    }
    let proof = sent.header("authorization").unwrap();
    assert!(
        proof.starts_with("AWS4-HMAC-SHA256 Credential=KEY0/20261229/us-west-2/bedrock/"),
        "{proof}"
    );
    assert!(proof.contains("SignedHeaders=content-type;host;x-amz-date;x-amz-security-token"));
    assert!(!proof.contains("hidden"));
    assert_eq!(sent.header("x-amz-security-token"), Some("session"));
}

// A session Amazon says has ended is had again and the call sent once more, signed anew,
// though its status is no `401`; and one it has no permission for is not.
#[tokio::test]
async fn a_session_that_ended_is_had_again_and_a_refusal_is_not_sent_again() {
    let refused = |name: &'static str| -> Answer {
        (
            403,
            vec![("x-amzn-errortype", name)],
            br#"{"message":"The security token included in the request is expired"}"#.to_vec(),
        )
    };
    let clouds = Clouds::answering(vec![
        refused("ExpiredTokenException:http://internal.amazon.com/"),
        as_frames(&events(), None),
        refused("AccessDeniedException"),
    ]);
    let adapter = claude(
        &format!("{REGION}/model"),
        "us.anthropic.claude-opus-5-5",
        Access::signed(Arc::new(Sessions::default())),
        &clouds,
    );
    streamed(&adapter).await.unwrap();
    let sent = clouds.sent();
    assert_eq!(sent.len(), 2);
    assert!(sent[1].header("authorization").unwrap().contains("KEY1/"));
    let denied = streamed(&adapter).await.unwrap_err();
    assert_eq!(
        denied.class,
        ErrorClass::Authorization,
        "{}",
        denied.message
    );
    assert_eq!(clouds.sent().len(), 1);
}

// A failure Amazon frames within an answer is that failure, by its own name; a clock that is
// off is told as that, and by how much.
#[tokio::test]
async fn amazons_failures_are_told_as_what_they_are() {
    let throttled = frame(
        &[
            (":exception-type", "throttlingException"),
            (":message-type", "exception"),
        ],
        &json!({ "message": "Too many tokens, please wait" }),
    );
    let clouds = Clouds::answering(vec![
        as_frames(&events()[..3], Some(throttled)),
        (
            403,
            vec![
                ("x-amzn-errortype", "InvalidSignatureException"),
                ("date", "Tue, 29 Dec 2026 11:40:00 GMT"),
            ],
            br#"{"message":"Signature not yet current: 20261229T120000Z"}"#.to_vec(),
        ),
        as_frames(&events()[..4], None),
    ]);
    let adapter = claude(
        &format!("{REGION}/model"),
        "global.anthropic.claude-opus-5-5",
        Access::signed(Arc::new(Sessions::default())),
        &clouds,
    );
    let failed = streamed(&adapter).await.unwrap_err();
    assert_eq!(failed.class, ErrorClass::RateLimit, "{}", failed.message);
    let clock = streamed(&adapter).await.unwrap_err();
    assert!(
        clock.message.contains("20 minutes ahead of"),
        "{}",
        clock.message
    );
    let cut = streamed(&adapter).await;
    assert!(cut.is_err(), "no answer without its end: {cut:?}");
}

// Google's own Claude: the model and the way of answering in the path, the version in the
// body, a bearer and no key, and the project a person's own access counts to.
#[tokio::test]
async fn googles_claude_is_spoken_to_in_its_own_way() {
    let endpoint = "https://aiplatform.us.rep.googleapis.com/v1/projects/p/locations/us/\
                    publishers/anthropic/models";
    let clouds = Clouds::answering(vec![
        as_sse(&events()),
        (200, Vec::new(), br#"{"input_tokens":21}"#.to_vec()),
    ]);
    let adapter = claude(
        endpoint,
        "claude-haiku-4-5@20251001",
        Access::tokens(Arc::new(Theirs)),
        &clouds,
    );
    streamed(&adapter).await.unwrap();
    assert_eq!(adapter.count_input_tokens(&request()).await, Some(21));
    let sent = clouds.sent();
    assert_eq!(
        sent[0].url,
        format!("{endpoint}/claude-haiku-4-5@20251001:streamRawPredict")
    );
    assert_eq!(sent[0].body["anthropic_version"], "2026-10-21");
    assert!(sent[0].body["model"].is_null());
    assert_eq!(sent[0].body["stream"], true);
    assert_eq!(sent[0].header("authorization"), Some("Bearer ya29.theirs"));
    assert_eq!(sent[0].header("x-goog-user-project"), Some("mine"));
    assert_eq!(sent[0].header("x-api-key"), None);
    assert_eq!(sent[1].url, format!("{endpoint}/count-tokens:rawPredict"));
    assert_eq!(sent[1].body["model"], "claude-haiku-4-5@20251001");
}

// Anthropic reached through Amazon asks which workspace, and is otherwise its own API: what a
// person has every request carry goes with it.
#[tokio::test]
async fn anthropic_through_amazon_is_asked_in_a_workspace() {
    let clouds = Clouds::answering(vec![as_sse(&events())]);
    let beside = [("x-gateway".to_owned(), "team".to_owned())].into();
    let adapter = claude(
        "https://aws-external-anthropic.us-east-1.api.aws/v1/messages",
        "claude-opus-5-5",
        Access::signed(Arc::new(Sessions::default()))
            .with_headers(oath_inference::access::beside(&beside)),
        &clouds,
    )
    .in_workspace(Some("wrkspc_01".to_owned()))
    .known_as(Some("someone".to_owned()));
    streamed(&adapter).await.unwrap();
    let sent = &clouds.sent()[0];
    assert_eq!(sent.header("anthropic-workspace-id"), Some("wrkspc_01"));
    assert_eq!(sent.header("anthropic-version"), Some("2026-10-21"));
    assert_eq!(sent.header("x-gateway"), Some("team"));
    assert_eq!(sent.body["metadata"]["user_id"], "someone");
    assert_eq!(sent.body["model"], "claude-opus-5-5");
    let proof = sent.header("authorization").unwrap();
    assert!(
        proof.contains("/us-east-1/aws-external-anthropic/"),
        "{proof}"
    );
}

// OpenAI's models at the two clouds that serve them: signed for the one, and in the key's own
// header for the other.
#[tokio::test]
async fn openais_models_are_reached_through_two_clouds() {
    #[derive(Debug)]
    struct Key;
    impl oath_inference::credential::CredentialResolver for Key {
        fn resolve(
            &self,
            _: &str,
            _: &[oath_inference::credential::CredentialSource],
        ) -> Result<Secret, oath_inference::credential::CredentialError> {
            Ok(Secret::new("azure-key".to_owned()))
        }
    }
    let answer = || -> Answer {
        let body = json!({
            "id": "resp_1", "status": "completed", "usage": { "input_tokens": 3, "output_tokens": 1 },
            "output": [{ "type": "message", "role": "assistant",
                         "content": [{ "type": "output_text", "text": "Hello" }] }]
        });
        (200, Vec::new(), body.to_string().into_bytes())
    };
    for (endpoint, access, name, value) in [
        (
            format!("{REGION}/openai/v1/responses"),
            Access::signed(Arc::new(Sessions::default())),
            "authorization",
            "AWS4-HMAC-SHA256 Credential=KEY0/20261229/us-west-2/bedrock/",
        ),
        (
            "https://mine.openai.azure.com/openai/v1/responses".to_owned(),
            Access::key(Arc::new(Key)),
            "api-key",
            "azure-key",
        ),
        (
            "https://mine.services.ai.azure.com/openai/v1/responses".to_owned(),
            Access::tokens(Arc::new(Theirs)),
            "authorization",
            "Bearer ya29",
        ),
    ] {
        let clouds = Clouds::answering(vec![answer()]);
        let adapter = OpenaiAdapter::reached_by(
            OpenaiDeployment {
                model: "global.openai.gpt-6.1-terra".to_owned(),
                endpoint: endpoint.clone(),
                constraints: constraints(),
                binding: binding(),
                timeout: Duration::from_secs(10),
            },
            access,
            Arc::clone(&clouds) as Arc<dyn HttpTransport>,
        );
        adapter.invoke(request()).await.unwrap();
        let sent = &clouds.sent()[0];
        assert_eq!(sent.url, endpoint);
        assert_eq!(sent.body["store"], false);
        let said = sent.header(name).unwrap();
        assert!(said.starts_with(value), "{said}");
    }
}

// Gemini on Google Cloud is the same adapter at another address, by a bearer.
#[tokio::test]
async fn gemini_on_google_cloud_takes_a_bearer() {
    let endpoint = "https://aiplatform.googleapis.com/v1/projects/p/locations/global/interactions";
    let clouds = Clouds::answering(vec![(
        403,
        Vec::new(),
        br#"{"error":{"code":"permission_denied","message":"not for you"}}"#.to_vec(),
    )]);
    let adapter = GoogleAdapter::reached_by(
        GoogleDeployment {
            model: "gemini-4-neon".to_owned(),
            endpoint: endpoint.to_owned(),
            constraints: constraints(),
            binding: binding(),
            timeout: Duration::from_secs(10),
        },
        Access::tokens(Arc::new(Theirs)),
        Arc::clone(&clouds) as Arc<dyn HttpTransport>,
    );
    let denied = streamed(&adapter).await.unwrap_err();
    assert_eq!(denied.class, ErrorClass::Authorization);
    let sent = &clouds.sent()[0];
    assert_eq!(sent.url, endpoint);
    assert_eq!(sent.header("authorization"), Some("Bearer ya29.theirs"));
    assert_eq!(sent.header("x-goog-api-key"), None);
    assert_eq!(sent.body["store"], false);
}
