//! The Interactions adapter against a loopback server: what it sends, what it reads
//! of an answer, and what it makes of a failure.

use crate::support::{Reply, Server};

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt as _;
use oath_core::context::{
    AnsweredCall, ContextAuthority, SemanticContext, SemanticMessage, SemanticRole,
};
use oath_core::ids::{ContextManifestId, CredentialBindingId, InvocationId};
use oath_core::inference::{FinishReason, Modality, ModelConstraints, ReasoningIntensity};
use oath_inference::contract::{
    CarriedReasoning, ElementMark, InferenceOutputItem, InferenceRequest, InferenceResult,
    ProviderAdapter, ReasoningState, StreamEvent, ToolDescriptor,
};
use oath_inference::credential::{
    CredentialBinding, CredentialError, CredentialResolver, CredentialSource, Secret,
};
use oath_inference::error::{Billed, ErrorClass, Retryability};
use oath_inference::google::{GoogleAdapter, GoogleDeployment};
use oath_inference::http::HyperTransport;
use serde_json::{Value, json};

const PATH: &str = "/v1beta/interactions";

#[derive(Debug)]
struct Key;

impl CredentialResolver for Key {
    fn resolve(&self, _: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        Ok(Secret::new("a-test-key-0123456789".to_owned()))
    }
}

fn adapter(url: &str) -> GoogleAdapter {
    GoogleAdapter::new(
        GoogleDeployment {
            model: "gemini-test-model".into(),
            endpoint: url.into(),
            constraints: ModelConstraints {
                context_limit: 1_048_576,
                output_limit: 65_536,
                supported_modalities: vec![Modality::Text, Modality::Image],
                supported_reasoning: vec![ReasoningIntensity::Low, ReasoningIntensity::High],
                supports_tools: true,
                supports_structured_output: true,
                image_long_edge: None,
            },
            binding: CredentialBinding::for_provider(
                CredentialBindingId::generate(),
                "google",
                "google",
                None,
            ),
            timeout: Duration::from_secs(10),
        },
        Arc::new(Key),
        Arc::new(HyperTransport::new().unwrap()),
    )
}

// Gemini 4 takes `minimal` of Google's own API and not on Google Cloud, where it is refused
// before it is sent.
#[tokio::test]
async fn a_level_google_cloud_does_not_take_is_not_sent_there() {
    let deployment = |endpoint: &str| GoogleDeployment {
        model: "gemini-4-flash".into(),
        endpoint: endpoint.into(),
        constraints: adapter(endpoint).constraints().clone(),
        binding: CredentialBinding::for_provider(
            CredentialBindingId::generate(),
            "google",
            "google",
            None,
        ),
        timeout: Duration::from_millis(1),
    };
    let ask = async |endpoint: &str| {
        let adapter = GoogleAdapter::new(
            deployment(endpoint),
            Arc::new(Key),
            Arc::new(HyperTransport::new().unwrap()),
        );
        let mut request = request_of(Vec::new());
        request.reasoning = ReasoningIntensity::Minimal;
        adapter.invoke(request).await.unwrap_err().class
    };
    let cloud = "https://aiplatform.googleapis.com/v1/projects/p/locations/global/interactions";
    assert_eq!(ask(cloud).await, ErrorClass::UnsupportedParameter);
    assert_ne!(
        ask("http://127.0.0.1:1/v1beta/interactions").await,
        ErrorClass::UnsupportedParameter
    );
}

fn said(role: SemanticRole, text: &str) -> SemanticMessage {
    SemanticMessage::text(role, ContextAuthority::ActiveTaskState, text)
}

/// The result of the turn's model call `response`'s one call, `read(path)`.
fn result(response: u32, path: &str) -> SemanticMessage {
    said(SemanticRole::ToolObservation, &format!("what {path} holds")).answering(AnsweredCall {
        call_id: format!("operation_{response}"),
        tool: "inspect.file".into(),
        arguments: json!({ "path": path }).to_string(),
        response,
        failed: response == 1,
        place: None,
    })
}

fn request_of(mut more: Vec<SemanticMessage>) -> InferenceRequest {
    let mut messages = vec![
        said(SemanticRole::SystemPolicy, "POLICY: be careful"),
        said(SemanticRole::CurrentUser, "USER: read the files"),
    ];
    messages.append(&mut more);
    InferenceRequest::new(
        InvocationId::generate(),
        SemanticContext::new(ContextManifestId::generate(), messages),
        ReasoningIntensity::High,
    )
    .with_tools(vec![ToolDescriptor {
        name: "inspect.file".into(),
        description: "read a file".into(),
        input_schema: json!({ "type": "object", "required": ["path"],
            "additionalProperties": false,
            "properties": { "path": { "type": "string", "minLength": 1 },
                            "last_line": { "type": "integer", "minimum": 1 } } }),
    }])
    .reasoning_by_default(true)
    .keeping_reasoning(true)
}

fn begun(index: u64, step: Value) -> Value {
    json!({ "event_type": "step.start", "index": index, "step": step })
}

fn more(index: u64, delta: Value) -> Value {
    json!({ "event_type": "step.delta", "index": index, "delta": delta })
}

fn ended(index: u64) -> Value {
    json!({ "event_type": "step.stop", "index": index })
}

fn usage(input: u64, cached: u64, output: u64, thought: u64) -> Value {
    json!({ "total_input_tokens": input, "total_cached_tokens": cached,
            "total_output_tokens": output, "total_thought_tokens": thought })
}

fn over(status: &str, usage: Value) -> Value {
    json!({ "event_type": "interaction.completed", "interaction": {
        "id": "v1_abc", "status": status, "usage": usage, "service_tier": "standard" } })
}

fn told(token: &str, usage: Value) -> Value {
    json!({ "event_type": "interaction.status_update", "interaction_id": "v1_abc",
            "status": "in_progress", "continuation_token": token, "usage": usage })
}

/// An answer that thinks, says a word and calls `inspect.file` for `path` under the
/// provider's own identity `id`.
fn calling(id: &str, path: &str) -> Vec<Value> {
    vec![
        begun(0, json!({ "type": "thought" })),
        more(
            0,
            json!({ "type": "thought_signature", "signature": format!("sig-{id}") }),
        ),
        ended(0),
        begun(1, json!({ "type": "model_output" })),
        more(1, json!({ "type": "text", "text": "Reading " })),
        more(1, json!({ "type": "text", "text": path })),
        ended(1),
        begun(
            2,
            json!({ "type": "function_call", "id": id, "name": "inspect_file",
                         "arguments": {} }),
        ),
        more(
            2,
            json!({ "type": "arguments_delta", "arguments": "{\"path\":" }),
        ),
        more(
            2,
            json!({ "type": "arguments_delta", "arguments": format!("\"{path}\"}}") }),
        ),
        ended(2),
        over("requires_action", usage(5_000, 1_000, 20, 300)),
    ]
}

fn steps_of(id: &str, path: &str) -> Vec<Value> {
    vec![
        json!({ "type": "thought", "signature": format!("sig-{id}") }),
        json!({ "type": "model_output",
                "content": [{ "type": "text", "text": format!("Reading {path}") }] }),
        json!({ "type": "function_call", "id": id, "name": "inspect_file",
                "arguments": { "path": path } }),
    ]
}

fn answering() -> Vec<Value> {
    vec![
        begun(0, json!({ "type": "model_output" })),
        more(0, json!({ "type": "text", "text": "done" })),
        ended(0),
        over("completed", usage(100, 0, 5, 0)),
    ]
}

fn refusing(status: u16, code: &str, message: &str) -> Reply {
    Reply::new(
        status,
        json!({ "error": { "code": code, "message": message } }),
        "date",
        "Mon, 28 Dec 2026 07:30:00 GMT",
    )
}

async fn state_of(id: &str, path: &str) -> ReasoningState {
    let server = Server::start(Reply::events(&calling(id, path)), PATH).await;
    adapter(&server.url)
        .invoke(request_of(Vec::new()))
        .await
        .unwrap()
        .reasoning_state
        .expect("the answer goes back whole")
}

// What leaves the host: the person's work never kept at the provider, whoever asks;
// the key in its own header; a call held to its tool's schema and sent in pieces;
// what a schema asks that Google would drop in silence said in words; and the model
// told in no other way than its own to think.
#[tokio::test]
async fn every_call_says_that_nothing_of_it_is_kept() {
    let server = Server::start(Reply::events(&calling("c1", "a.py")), PATH).await;
    let adapter = adapter(&server.url);
    let turns = adapter.invoke(request_of(Vec::new())).await.unwrap();
    let mut alone = request_of(Vec::new()).keeping_reasoning(false);
    alone.tools.clear();
    let mut watched = request_of(Vec::new()).watched_by_a_person(true);
    watched.reasoning = ReasoningIntensity::Low;
    let _ = adapter.invoke(alone).await;
    let _ = adapter.invoke(watched).await;
    let sent = server.requests();
    for request in &sent {
        assert_eq!(request.body["store"], false);
        assert_eq!(request.headers["x-goog-api-key"], "a-test-key-0123456789");
        assert!(!request.headers.contains_key("authorization"));
    }
    let body = &sent[0].body;
    assert_eq!(body["system_instruction"], "POLICY: be careful");
    assert_eq!(body["input"].as_array().unwrap().len(), 1);
    assert_eq!(body["input"][0]["type"], "user_input");
    assert_eq!(
        body["generation_config"],
        json!({ "max_output_tokens": 65_536, "thinking_level": "high",
                "tool_choice": "validated", "stream_function_call_arguments": true })
    );
    assert_eq!(
        body["tools"][0]["parameters"]["properties"],
        json!({ "path": { "type": "string", "description": "At least 1 characters." },
                "last_line": { "type": "integer", "minimum": 1 } })
    );
    assert!(
        body.get("cache_control").is_none(),
        "the next call reads it"
    );
    // Nothing comes after it, so nothing is written for no reader.
    assert_eq!(sent[1].body["cache_control"], json!({ "mode": "off" }));
    assert_eq!(
        sent[2].body["generation_config"]["thinking_summaries"],
        "auto"
    );

    assert_eq!(turns.finish_reason, FinishReason::ToolCall);
    assert_eq!(turns.text(), "Reading a.py");
    let InferenceOutputItem::ToolCall(call) = &turns.items[1] else {
        panic!("a call: {:?}", turns.items);
    };
    assert_eq!(call.name, "inspect.file");
    assert_eq!(call.arguments, r#"{"path":"a.py"}"#);
    // What was not read from the cache may have been written to it, which Google
    // does not say: counted so, it is never counted less than it cost. Thoughts are
    // billed as the output they are.
    let usage = turns.usage;
    assert_eq!(
        (usage.input_tokens, usage.cache_write_tokens),
        (0, Some(4_000))
    );
    assert_eq!(usage.cached_input_tokens, Some(1_000));
    assert_eq!(
        (usage.output_tokens, usage.thinking_tokens),
        (320, Some(300))
    );
}

// The turn's newest answers go back as they came, step for step under Google's own
// identities, each call answered after them all; an answer before one that is not
// held goes as text with it, so none stands with a gap before it.
#[tokio::test]
async fn an_answer_goes_back_whole_or_as_text_and_never_after_a_gap() {
    let (first, last) = (state_of("c0", "a.py").await, state_of("c2", "c.py").await);
    let server = Server::start(Reply::events(&answering()), PATH).await;
    let adapter = adapter(&server.url);
    let turn = || {
        request_of(vec![
            result(0, "a.py"),
            result(1, "b.py"),
            result(2, "c.py"),
        ])
    };
    adapter
        .invoke(
            turn()
                .carrying(CarriedReasoning::sent(0, first.clone()))
                .carrying(CarriedReasoning::sent(2, last.clone())),
        )
        .await
        .unwrap();
    let sent = server.requests()[0].body["input"].clone();
    let input = sent.as_array().unwrap();
    let opening = input[0]["content"][0]["text"].as_str().unwrap();
    for path in ["a.py", "b.py"] {
        assert!(opening.contains(&format!("what {path} holds")), "{opening}");
    }
    assert!(!opening.contains("what c.py holds"));
    assert_eq!(input[1..4], steps_of("c2", "c.py"));
    assert_eq!(
        input[4..],
        [
            json!({ "type": "function_result", "call_id": "c2", "name": "inspect_file",
                 "is_error": false, "result": "what c.py holds" })
        ]
    );
    // Held whole, every one goes back, and a failure is said to be one.
    let middle = state_of("c1", "b.py").await;
    adapter
        .invoke(
            turn()
                .carrying(CarriedReasoning::sent(0, first))
                .carrying(CarriedReasoning::sent(1, middle))
                .carrying(CarriedReasoning::sent(2, last)),
        )
        .await
        .unwrap();
    let sent = server.requests()[1].body["input"].clone();
    assert_eq!(sent.as_array().unwrap().len(), 1 + 3 * 4);
    assert_eq!(sent[8]["is_error"], true);
}

// An answer that holds what the host sends no model, a character nobody sees or its
// own elements' mark, is not sent back as it is.
#[tokio::test]
async fn an_answer_that_holds_what_is_never_sent_goes_back_as_text() {
    let mark = ElementMark::of("a workspace");
    for path in ["a\u{200b}.py".to_owned(), format!("<x {}>", mark.as_str())] {
        let server = Server::start(Reply::events(&calling("c0", &path)), PATH).await;
        let answer = adapter(&server.url)
            .invoke(request_of(Vec::new()).marked(mark.clone()))
            .await
            .unwrap();
        assert!(answer.reasoning_state.is_none(), "{path:?}");
    }
}

// A server that will not read an earlier answer's steps is asked once more with all
// of it as text, and the turn lets go of them.
#[tokio::test]
async fn a_server_that_misses_a_signature_is_sent_text_once() {
    let state = state_of("c0", "a.py").await;
    let server = Server::answering(
        |body| {
            if body["input"].as_array().unwrap().len() > 1 {
                refusing(
                    400,
                    "invalid_request",
                    "Tool call part is missing thought_signature.",
                )
            } else {
                Reply::events(&answering())
            }
        },
        PATH,
    )
    .await;
    let answer = adapter(&server.url)
        .invoke(request_of(vec![result(0, "a.py")]).carrying(CarriedReasoning::sent(0, state)))
        .await
        .unwrap();
    assert_eq!(answer.text(), "done");
    assert_eq!(server.requests().len(), 2);
    let carried = answer.reasoning_carried.unwrap();
    assert_eq!((carried.sent, carried.let_go), (1, vec![0]));
}

// What a server refuses by name is left out for good; everything else of the request
// stands.
#[tokio::test]
async fn what_a_server_refuses_by_name_is_not_sent_again() {
    let server = Server::answering(
        |body| {
            let config = &body["generation_config"];
            if config.get("stream_function_call_arguments").is_some() {
                refusing(
                    400,
                    "parameter_unknown",
                    "Unknown parameter 'generation_config.stream_function_call_arguments'",
                )
            } else if config["tool_choice"] == "validated" {
                refusing(400, "invalid_request", "'validated' is not supported")
            } else {
                Reply::events(&answering())
            }
        },
        PATH,
    )
    .await;
    let adapter = adapter(&server.url);
    adapter.invoke(request_of(Vec::new())).await.unwrap();
    assert_eq!(server.requests().len(), 3);
    adapter.invoke(request_of(Vec::new())).await.unwrap();
    let sent = server.requests();
    assert_eq!(sent.len(), 4);
    assert_eq!(sent[3].body["generation_config"]["tool_choice"], "auto");
    assert_eq!(sent[3].body["generation_config"]["thinking_level"], "high");
}

// A picture looked at closely is read at Google's finest resolution, and counted at
// what that costs; a model that has none is sent it as any other from then on.
#[tokio::test]
async fn a_picture_looked_at_closely_is_read_at_the_finest_resolution() {
    let shown = |closely: bool| {
        let artifact_id = oath_core::ids::ArtifactId::generate();
        let mut message = said(SemanticRole::ToolObservation, "a picture");
        message.attachments.push(oath_core::context::Attachment {
            artifact_id,
            modality: Modality::Image,
            mime_type: "image/png".to_owned(),
            sensitivity: oath_core::sensitivity::Sensitivity::Normal,
            shown_by_yes: false,
            pixels: None,
            closely,
            whole: None,
        });
        request_of(vec![message]).with_attachment(oath_inference::contract::AttachmentContent {
            artifact_id,
            media_type: "image/png".to_owned(),
            bytes: oath_inference::probe::CHECK_IMAGE.into(),
        })
    };
    let resolution = |body: &Value| {
        body["input"][0]["content"]
            .as_array()
            .unwrap()
            .iter()
            .find(|part| part["type"] == "image")
            .unwrap()
            .get("resolution")
            .cloned()
    };
    let server = Server::answering(
        |body| {
            if body.to_string().contains("ultra_high") {
                refusing(400, "invalid_request", "Unknown value for 'resolution'")
            } else {
                Reply::events(&answering())
            }
        },
        PATH,
    )
    .await;
    let adapter = adapter(&server.url);
    let estimate = |closely| adapter.estimate_input_tokens(&shown(closely)).unwrap();
    assert!((1_120..1_200).contains(&(estimate(true) - estimate(false))));
    for closely in [false, true, true] {
        adapter.invoke(shown(closely)).await.unwrap();
    }
    let asked: Vec<_> = server
        .requests()
        .iter()
        .map(|sent| resolution(&sent.body))
        .collect();
    assert_eq!(asked, [None, Some(json!("ultra_high")), None, None]);
}

/// What `parts` answers, each call the next, with what it was sent.
async fn in_parts(parts: Vec<Reply>) -> (GoogleAdapter, Server) {
    let parts = Mutex::new(parts.into_iter());
    let server = Server::answering(
        move |_| parts.lock().unwrap().next().expect("no more is asked for"),
        PATH,
    )
    .await;
    (adapter(&server.url), server)
}

async fn gone_on(adapter: &GoogleAdapter, cut: InferenceResult, most: u64) -> InferenceResult {
    assert_eq!(cut.finish_reason, FinishReason::Length);
    let mut again =
        request_of(Vec::new()).going_on_with(cut.unfinished.expect("a token to go on with"));
    again.max_output_tokens = Some(most);
    adapter.invoke(again).await.unwrap()
}

// An answer Google cut off at its limit is gone on with by its token: the same
// request and nothing of what was written, its limit counting both parts, which are
// one answer, a call cut inside its arguments whole.
#[tokio::test]
async fn an_answer_cut_off_is_one_answer_with_the_rest_of_it() {
    let mut first = calling("c0", "a.py");
    first.truncate(9);
    let mut cut = over("incomplete", usage(5_000, 0, 100, 900));
    cut["interaction"]["continuation_token"] = json!("token-1");
    first.push(cut);
    let rest = vec![
        begun(
            0,
            json!({ "type": "function_call", "id": "c0", "name": "inspect_file",
                         "arguments": {} }),
        ),
        more(
            0,
            json!({ "type": "arguments_delta", "arguments": "\"a.py\"}" }),
        ),
        ended(0),
        over("requires_action", usage(6_000, 5_000, 10, 0)),
    ];
    let (adapter, server) = in_parts(vec![Reply::events(&first), Reply::events(&rest)]).await;
    let mut asked = request_of(Vec::new());
    asked.max_output_tokens = Some(1_000);
    let cut = adapter.invoke(asked).await.unwrap();
    let whole = gone_on(&adapter, cut, 2_000).await;
    let sent = server.requests();
    assert_eq!(sent[1].body["continuation_token"], "token-1");
    assert_eq!(sent[1].body["input"], sent[0].body["input"]);
    assert_eq!(sent[1].body["store"], false);
    assert_eq!(
        sent[1].body["generation_config"]["max_output_tokens"], 3_000,
        "what is used, and what it may write"
    );
    assert_eq!(whole.finish_reason, FinishReason::ToolCall);
    assert_eq!(whole.text(), "Reading a.py");
    assert!(
        matches!(&whole.items[1], InferenceOutputItem::ToolCall(call)
                 if call.arguments == r#"{"path":"a.py"}"#),
        "{:?}",
        whole.items
    );
    assert_eq!(
        whole.usage.output_tokens, 10,
        "each part is charged of its own"
    );
    assert!(whole.reasoning_state.is_some(), "and goes back whole");
}

// A stream lost past a point Google goes on from is an answer cut off there: what came
// after that point is written again, and what came before it is not.
#[tokio::test]
async fn a_stream_lost_past_a_point_it_goes_on_from_is_gone_on_with_from_there() {
    let lost = [
        begun(0, json!({ "type": "model_output" })),
        more(0, json!({ "type": "text", "text": "one " })),
        told("token-2", usage(5_000, 0, 66_000, 0)),
        more(0, json!({ "type": "text", "text": "tw" })),
    ];
    let rest = [
        begun(0, json!({ "type": "model_output" })),
        more(0, json!({ "type": "text", "text": "two" })),
        ended(0),
        over("completed", usage(6_000, 5_000, 1, 0)),
    ];
    let (adapter, server) =
        in_parts(vec![Reply::events(&lost).cut_off(), Reply::events(&rest)]).await;
    let cut = adapter.invoke(request_of(Vec::new())).await.unwrap();
    assert_eq!(cut.usage.output_tokens, 66_000);
    let whole = gone_on(&adapter, cut, 1_000).await;
    assert_eq!(server.requests()[1].body["continuation_token"], "token-2");
    assert_eq!(whole.text(), "one two");
    assert_eq!(whole.finish_reason, FinishReason::Stop);

    // Before any such point there is nothing to go on with, and what had arrived is
    // kept with the failure.
    let server = Server::start(Reply::events(&lost[..2]).cut_off(), PATH).await;
    let error = super::google_adapter::adapter(&server.url)
        .invoke(request_of(Vec::new()))
        .await
        .unwrap_err();
    assert_eq!(error.class, ErrorClass::Network);
    assert_eq!(error.arrived().unwrap().text, "one ");
    assert_eq!(error.billed, Billed::Unknown);
}

// Each of Google's codes is one class however it comes, before a stream or in one: a
// refusal is no outage, a day's limit says when the day ends, and an answer the model
// wrote badly is asked for again and says nothing of the provider's health.
#[tokio::test]
async fn a_code_is_one_class_whether_it_comes_before_a_stream_or_in_one() {
    use ErrorClass as C;
    for (status, code, message, class) in [
        (401, "authentication", "", C::Authentication),
        (403, "permission_denied", "", C::Authorization),
        (402, "payment_required", "", C::Billing),
        (
            400,
            "failed_precondition",
            "Billing is disabled",
            C::Billing,
        ),
        (404, "model_not_found", "", C::NotFound),
        (429, "rate_limit_exceeded", "", C::RateLimit),
        (429, "quota_exceeded", "", C::RateLimit),
        (503, "service_unavailable", "", C::Overloaded),
        (500, "api_error", "", C::ProviderInternal),
        (504, "deadline_exceeded", "", C::Timeout),
        (400, "safety", "Input blocked: safety", C::SafetyRefusal),
        (400, "prohibited_content", "", C::ContentPolicy),
        (400, "malformed_function_call", "", C::Unknown),
        (400, "invalid_request", "no such thing", C::InvalidRequest),
    ] {
        let before = Server::start(refusing(status, code, message), PATH).await;
        let error = adapter(&before.url)
            .invoke(request_of(Vec::new()))
            .await
            .unwrap_err();
        assert_eq!(error.class, class, "{code}");
        assert_eq!(error.billed, Billed::Reported, "{code}");
        assert_eq!(error.usage, None, "an error status costs nothing");
        let mut stream = Reply::events(&[
            json!({ "event_type": "error", "error": { "code": code, "message": message } }),
        ]);
        stream.headers = vec![("date", "Mon, 28 Dec 2026 07:30:00 GMT".to_owned())];
        let within = Server::start(stream, PATH).await;
        let streamed = adapter(&within.url)
            .invoke(request_of(Vec::new()))
            .await
            .unwrap_err();
        if code != "invalid_request" {
            assert_eq!(streamed.class, class, "{code}, streamed");
        }
        assert_eq!(streamed.billed, Billed::Reported, "nothing had come of it");
        for error in [&error, &streamed] {
            match code {
                "quota_exceeded" => assert_eq!(error.retry_after_ms, Some(30 * 60 * 1_000)),
                "malformed_function_call" => {
                    assert_eq!(error.retryability(), Retryability::RetrySameRoute);
                }
                _ => {}
            }
        }
    }
    // Part way through an answer, what it thought is billed and not said.
    let mut part_way = calling("c0", "a.py");
    part_way.truncate(5);
    part_way.push(json!({ "event_type": "error",
                          "error": { "code": "malformed_function_call", "message": "" } }));
    let server = Server::start(Reply::events(&part_way), PATH).await;
    let error = adapter(&server.url)
        .invoke(request_of(Vec::new()))
        .await
        .unwrap_err();
    assert_eq!(error.billed, Billed::Unknown);
}

// A person who watches is shown the model's words and its thinking, each as what it
// is, as they come, and a call as it is written.
#[tokio::test]
async fn what_a_model_thinks_is_shown_apart_from_what_it_says() {
    let mut events = calling("c0", "a.py");
    events[0] = begun(
        0,
        json!({ "type": "thought", "signature": "",
                "summary": [{ "type": "text", "text": "**Looking**" }] }),
    );
    events.insert(
        1,
        more(
            0,
            json!({ "type": "thought_summary",
                        "content": { "type": "text", "text": "**Reading**" } }),
        ),
    );
    let server = Server::start(Reply::events(&events), PATH).await;
    let mut stream = adapter(&server.url)
        .stream(request_of(Vec::new()).watched_by_a_person(true))
        .await
        .unwrap();
    let (mut thought, mut text, mut arguments, mut calls) =
        (String::new(), String::new(), String::new(), 0);
    let mut answer = None;
    while let Some(event) = stream.next().await {
        match event.unwrap() {
            StreamEvent::ReasoningSummaryDelta { text } => thought.push_str(&text),
            StreamEvent::TextDelta { text: more } => text.push_str(&more),
            StreamEvent::ToolCallDelta {
                arguments: more, ..
            } => arguments.push_str(&more),
            StreamEvent::ToolCallCompleted(_) => calls += 1,
            StreamEvent::Completed(result) => answer = Some(result),
            _ => {}
        }
    }
    assert_eq!(thought, "**Looking**\n\n**Reading**");
    assert_eq!(text, "Reading a.py");
    assert_eq!((arguments.as_str(), calls), (r#"{"path":"a.py"}"#, 1));
    let answer = answer.unwrap();
    assert!(
        !answer
            .items
            .iter()
            .any(|item| matches!(item, InferenceOutputItem::ReasoningSummary { .. })),
        "a summary is kept nowhere"
    );
    assert!(answer.reasoning_state.is_some());
}

// A model that thinks cannot be told not to, and no level is taken for another: what
// Google has none of is refused, and not sent.
#[tokio::test]
async fn a_level_google_has_none_of_is_refused_unsent() {
    let server = Server::start(Reply::events(&answering()), PATH).await;
    let adapter = adapter(&server.url);
    for level in [ReasoningIntensity::Off, ReasoningIntensity::Max] {
        let mut request = request_of(Vec::new());
        request.reasoning = level;
        let error = adapter.invoke(request).await.unwrap_err();
        assert_eq!(error.class, ErrorClass::UnsupportedParameter);
        assert_eq!(error.billed, Billed::NotSent);
    }
    // One that does not think is asked nothing of it.
    let mut request = request_of(Vec::new()).reasoning_by_default(false);
    request.reasoning = ReasoningIntensity::Off;
    adapter.invoke(request).await.unwrap();
    let sent = server.requests();
    assert_eq!(sent.len(), 1);
    assert!(
        sent[0].body["generation_config"]
            .get("thinking_level")
            .is_none()
    );
}

// A value of a schema is asked for in Google's rules, maps of any keys and all, and
// read as the value it is.
#[tokio::test]
async fn a_value_of_a_schema_is_asked_for_in_googles_rules() {
    let schema = json!({ "type": "object", "required": ["counts"],
        "additionalProperties": false,
        "properties": { "counts": { "type": "object",
            "additionalProperties": { "type": "integer", "minimum": 0 } } } });
    let mut events = answering();
    events[1] = more(
        0,
        json!({ "type": "text", "text": "{\"counts\":{\"a\":2}}" }),
    );
    let server = Server::start(Reply::events(&events), PATH).await;
    let adapter = adapter(&server.url);
    assert!(adapter.natively_represents(&schema));
    let answer = adapter
        .invoke(request_of(Vec::new()).with_output_schema(schema.clone()))
        .await
        .unwrap();
    assert_eq!(
        answer.items,
        [InferenceOutputItem::StructuredOutput {
            value: json!({ "counts": { "a": 2 } })
        }]
    );
    let format = server.requests()[0].body["response_format"].clone();
    assert_eq!(format["mime_type"], "application/json");
    assert_eq!(
        format["schema"]["properties"]["counts"]["additionalProperties"],
        json!({ "type": "integer", "minimum": 0 })
    );
}

// A prompt is counted by Google's own count, asked in the shape that takes, of the
// deployment's model.
#[tokio::test]
async fn a_prompt_is_counted_in_the_shape_its_count_takes() {
    let state = state_of("c0", "a.py").await;
    let server = Server::start(
        Reply::new(200, json!({ "totalTokens": 4_321 }), "x-request-id", "r"),
        PATH,
    )
    .await;
    let counted = adapter(&server.url)
        .count_input_tokens(
            &request_of(vec![result(0, "a.py")]).carrying(CarriedReasoning::sent(0, state)),
        )
        .await;
    assert_eq!(counted, Some(4_321));
    let asked = server.requests()[0].body["generateContentRequest"].clone();
    assert_eq!(asked["model"], "models/gemini-test-model");
    let roles: Vec<&str> = asked["contents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|content| content["role"].as_str().unwrap())
        .collect();
    assert_eq!(roles, ["user", "model", "user"]);
    assert_eq!(
        asked["contents"][2]["parts"][0]["functionResponse"]["response"]["result"],
        "what a.py holds"
    );
}

// A call nobody waits for is asked for at half the price of Google too, again while it has no room, and is charged by the tier
// its answer names.
#[tokio::test]
async fn a_call_that_can_wait_is_served_for_less_once_there_is_room() {
    let left = std::sync::atomic::AtomicU32::new(1);
    let server = Server::answering(
        move |body| {
            use std::sync::atomic::Ordering::Relaxed;
            let flex = body["service_tier"] == "flex";
            if flex
                && left
                    .fetch_update(Relaxed, Relaxed, |left| left.checked_sub(1))
                    .is_ok()
            {
                let mut full = refusing(503, "unavailable", "The system is currently at capacity.");
                full.headers.push(("retry-after", "0.02".to_owned()));
                return full;
            }
            let mut events = answering();
            let last = events.last_mut().unwrap();
            last["interaction"]["service_tier"] = json!(if flex { "flex" } else { "standard" });
            Reply::events(&events)
        },
        PATH,
    )
    .await;
    let adapter = adapter(&server.url).served_as(oath_inference::serving::Serving {
        flex: true,
        ..oath_inference::serving::Serving::default()
    });
    let waits = request_of(Vec::new()).waiting(Some(std::time::Duration::from_secs(30)));
    let result = adapter.invoke(waits).await.unwrap();
    assert_eq!(result.usage.price_percent, Some(50));
    let now = adapter.invoke(request_of(Vec::new())).await.unwrap();
    assert_eq!(now.usage.price_percent, None);
    let tiers: Vec<Value> = (server.requests().iter())
        .map(|one| one.body["service_tier"].clone())
        .collect();
    assert_eq!(tiers, [json!("flex"), json!("flex"), Value::Null]);
}
