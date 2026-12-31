//! An answer that did not come whole: one its provider cut off and goes on with,
//! and one whose stream was lost. What it had written, and paid for, is not
//! written again.

use crate::support::{Reply, Server};

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt as _;
use oath_core::context::{ContextAuthority, SemanticContext, SemanticMessage, SemanticRole};
use oath_core::ids::{ContextManifestId, CredentialBindingId, InvocationId};
use oath_core::inference::{FinishReason, Modality, ModelConstraints, ReasoningIntensity};
use oath_inference::anthropic::{AnthropicAdapter, AnthropicDeployment, RESUMPTION_BETA};
use oath_inference::contract::{
    InferenceOutputItem, InferenceRequest, InferenceResult, ProviderAdapter, StreamEvent,
    ToolDescriptor,
};
use oath_inference::credential::{
    CredentialBinding, CredentialError, CredentialResolver, CredentialSource, Secret,
};
use oath_inference::error::{ErrorClass, ProviderError};
use oath_inference::http::HyperTransport;
use oath_inference::openai::{OpenaiAdapter, OpenaiDeployment};
use serde_json::{Value, json};

#[derive(Debug)]
struct Key;

impl CredentialResolver for Key {
    fn resolve(&self, _: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        Ok(Secret::new("a-test-key-0123456789".to_owned()))
    }
}

fn constraints() -> ModelConstraints {
    ModelConstraints {
        context_limit: 200_000,
        output_limit: 4_096,
        supported_modalities: vec![Modality::Text],
        supported_reasoning: vec![ReasoningIntensity::Off, ReasoningIntensity::Medium],
        supports_tools: true,
        supports_structured_output: true,
        image_long_edge: None,
    }
}

fn binding(provider: &str) -> CredentialBinding {
    CredentialBinding::for_provider(CredentialBindingId::generate(), provider, provider, None)
}

fn anthropic(url: &str) -> AnthropicAdapter {
    AnthropicAdapter::new(
        AnthropicDeployment {
            model: "claude-test-model".into(),
            endpoint: url.into(),
            constraints: constraints(),
            binding: binding("anthropic"),
            timeout: Duration::from_secs(10),
        },
        Arc::new(Key),
        Arc::new(HyperTransport::new().unwrap()),
    )
}

fn openai(url: &str) -> OpenaiAdapter {
    OpenaiAdapter::new(
        OpenaiDeployment {
            model: "gpt-test-model".into(),
            endpoint: url.into(),
            constraints: constraints(),
            binding: binding("openai"),
            timeout: Duration::from_secs(10),
        },
        Arc::new(Key),
        Arc::new(HyperTransport::new().unwrap()),
    )
}

fn request() -> InferenceRequest {
    let message = |role, content: &str| {
        SemanticMessage::text(role, ContextAuthority::ActiveTaskState, content)
    };
    InferenceRequest::new(
        InvocationId::generate(),
        SemanticContext::new(
            ContextManifestId::generate(),
            vec![
                message(SemanticRole::SystemPolicy, "POLICY: be careful"),
                message(SemanticRole::CurrentUser, "USER: write the file"),
            ],
        ),
        ReasoningIntensity::Medium,
    )
    .with_tools(vec![ToolDescriptor {
        name: "files.write".into(),
        description: "write a file".into(),
        input_schema: json!({ "type": "object", "properties": { "text": { "type": "string" } } }),
    }])
    .keeping_reasoning(true)
}

fn start() -> Value {
    json!({ "type": "message_start", "message": {
        "id": "msg_1", "type": "message", "role": "assistant", "content": [],
        "usage": { "input_tokens": 120, "output_tokens": 1 }
    }})
}

fn begun(index: u64, block: Value) -> Value {
    json!({ "type": "content_block_start", "index": index, "content_block": block })
}

fn written(index: u64, kind: &str, field: &str, text: &str) -> Value {
    json!({ "type": "content_block_delta", "index": index, "delta": { "type": kind, field: text } })
}

fn again(mut delta: Value) -> Value {
    delta["replayed"] = json!(true);
    delta
}

fn done(index: u64) -> Value {
    json!({ "type": "content_block_stop", "index": index })
}

fn ending(delta: Value, output: u64) -> [Value; 2] {
    [
        json!({ "type": "message_delta", "delta": delta, "usage": { "output_tokens": output } }),
        json!({ "type": "message_stop" }),
    ]
}

/// A thought, a whole text and a call cut off inside its arguments, with a
/// token to go on with where `token` gives one.
fn cut_inside_a_call(token: Option<&str>) -> Vec<Value> {
    let mut events = vec![
        start(),
        begun(
            0,
            json!({ "type": "thinking", "thinking": "", "signature": "" }),
        ),
        written(0, "signature_delta", "signature", "SIG-1"),
        done(0),
        begun(1, json!({ "type": "text", "text": "" })),
        written(1, "text_delta", "text", "Writing it now."),
        done(1),
        begun(
            2,
            json!({ "type": "tool_use", "id": "toolu_1", "name": "files_write", "input": {} }),
        ),
        written(2, "input_json_delta", "partial_json", "{\"text\":\"one "),
        json!({ "type": "content_block_stop", "index": 2, "incomplete": true }),
    ];
    let mut delta = json!({ "stop_reason": "max_tokens" });
    if let Some(token) = token {
        delta["stop_details"] = json!({
            "type": "max_tokens",
            "resumption": { "type": "available", "token": token },
        });
    }
    events.extend(ending(delta, 4_096));
    events
}

/// The stream's events before its end, and its answer or how it failed.
async fn streamed(
    adapter: &dyn ProviderAdapter,
    request: InferenceRequest,
) -> (Vec<StreamEvent>, Result<InferenceResult, ProviderError>) {
    let mut stream = adapter.stream(request).await.unwrap();
    let mut events = Vec::new();
    while let Some(event) = stream.next().await {
        match event {
            Ok(StreamEvent::Completed(result)) => return (events, Ok(*result)),
            Ok(event) => events.push(event),
            Err(error) => return (events, Err(error)),
        }
    }
    panic!("the stream ended with neither an answer nor a failure");
}

/// The answer's text and the arguments of its calls.
fn held(result: &InferenceResult) -> (String, Vec<String>) {
    let calls = result.tool_calls();
    (
        result.text(),
        calls.iter().map(|call| call.arguments.clone()).collect(),
    )
}

// An answer cut off inside a call's arguments is gone on with: the same call,
// after the blocks that were whole and none of the one that was not, with the
// token, for what more it may write. Its answer is the whole of both, the call
// read whole, what came again shown once, and what it cost is its own.
#[tokio::test]
async fn an_answer_cut_off_inside_a_call_is_gone_on_with_and_read_whole() {
    let mut rest = vec![
        start(),
        begun(
            0,
            json!({ "type": "tool_use", "id": "toolu_1", "name": "files_write", "input": {} }),
        ),
        again(written(
            0,
            "input_json_delta",
            "partial_json",
            "{\"text\":\"one ",
        )),
        written(0, "input_json_delta", "partial_json", "two\"}"),
        done(0),
    ];
    rest.extend(ending(json!({ "stop_reason": "tool_use" }), 9));
    let server = Server::answering(
        move |body| {
            if body["resumption"].get("token").is_some() {
                Reply::events(&rest)
            } else {
                Reply::events(&cut_inside_a_call(Some("TOKEN-1")))
            }
        },
        "/v1/messages",
    )
    .await;
    let adapter = anthropic(&server.url);
    let (_, cut) = streamed(&adapter, request()).await;
    let cut = cut.unwrap();
    assert_eq!(cut.finish_reason, FinishReason::Length);
    assert_eq!(cut.usage.output_tokens, 4_096);
    let unfinished = cut.unfinished.clone().expect("its provider gave a token");
    assert!(!format!("{cut:?}").contains("TOKEN-1"), "never in a log");

    let mut more = request().going_on_with(unfinished);
    more.max_output_tokens = Some(900);
    let (events, whole) = streamed(&adapter, more).await;
    let whole = whole.unwrap();
    assert_eq!(whole.finish_reason, FinishReason::ToolCall);
    assert_eq!(
        held(&whole),
        (
            "Writing it now.".to_owned(),
            vec!["{\"text\":\"one two\"}".to_owned()]
        )
    );
    assert_eq!(whole.unfinished, None);
    assert_eq!(whole.usage.output_tokens, 9, "what this call cost alone");
    assert_eq!(whole.reasoning_state.expect("its thought is kept").len(), 1);
    let pieces: Vec<&str> = events
        .iter()
        .filter_map(|event| match event {
            StreamEvent::ToolCallDelta { arguments, .. } => Some(arguments.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(pieces, ["two\"}"], "what came again was shown already");

    let sent = server.requests();
    assert_eq!(sent.len(), 2);
    assert!(sent[1].headers["anthropic-beta"].contains(RESUMPTION_BETA));
    assert_eq!(
        sent[0].headers["anthropic-beta"],
        sent[1].headers["anthropic-beta"]
    );
    let (first, mut second) = (sent[0].body.clone(), sent[1].body.clone());
    assert_eq!(first["resumption"], json!({ "type": "enabled" }));
    assert_eq!(
        second["resumption"],
        json!({ "type": "enabled", "token": "TOKEN-1" })
    );
    assert_eq!(second["max_tokens"], 900);
    let last = second["messages"].as_array_mut().unwrap().pop().unwrap();
    assert_eq!(
        last,
        json!({ "role": "assistant", "content": [
            { "type": "thinking", "thinking": "", "signature": "SIG-1" },
            { "type": "text", "text": "Writing it now." },
        ]})
    );
    second["resumption"] = first["resumption"].clone();
    second["max_tokens"] = first["max_tokens"].clone();
    assert_eq!(first, second, "and nothing else of the call changed");
}

// An answer cut off again while it is gone on with goes on from there, every
// whole block of either call in the one message after the same request.
#[tokio::test]
async fn an_answer_cut_off_twice_is_gone_on_with_from_the_second() {
    let server = Server::answering(
        |body| {
            let mut events = vec![start(), begun(0, json!({ "type": "text", "text": "" }))];
            let text = |text| written(0, "text_delta", "text", text);
            let available = |token| {
                json!({ "stop_reason": "max_tokens", "stop_details": {
                    "type": "max_tokens",
                    "resumption": { "type": "available", "token": token },
                }})
            };
            match body["resumption"]["token"].as_str() {
                None => {
                    events.extend([text("one"), done(0)]);
                    events.extend(ending(available("A"), 10));
                }
                Some("A") => {
                    events.extend([text(" two"), done(0)]);
                    events.extend(ending(available("B"), 10));
                }
                Some(_) => {
                    events.extend([text(" three"), done(0)]);
                    events.extend(ending(json!({ "stop_reason": "end_turn" }), 10));
                }
            }
            Reply::events(&events)
        },
        "/v1/messages",
    )
    .await;
    let adapter = anthropic(&server.url);
    let mut answer = streamed(&adapter, request()).await.1.unwrap();
    while let Some(unfinished) = answer.unfinished.take() {
        answer = streamed(&adapter, request().going_on_with(unfinished))
            .await
            .1
            .unwrap();
    }
    assert_eq!(answer.text(), "one two three");
    let sent = server.requests();
    let messages = sent[2].body["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 2, "one message holds the whole answer");
    assert_eq!(messages[1]["content"].as_array().unwrap().len(), 2);
}

// Where its provider gives no token, an answer cut off leaves nothing to go on
// with: a result of a schema is never asked to.
#[tokio::test]
async fn an_answer_without_a_token_or_of_a_schema_is_not_gone_on_with() {
    let server = Server::start(Reply::events(&cut_inside_a_call(None)), "/v1/messages").await;
    let adapter = anthropic(&server.url);
    let cut = streamed(&adapter, request()).await.1.unwrap();
    assert_eq!(cut.finish_reason, FinishReason::Length);
    assert_eq!(cut.unfinished, None);
    let schema = request().with_output_schema(json!({
        "type": "object", "properties": {}, "additionalProperties": false
    }));
    let _ = streamed(&adapter, schema).await;
    assert!(server.requests()[1].body.get("resumption").is_none());
}

// A server that knows nothing of it is asked without it from then on, whether it
// says so or only that the request is wrong; and where a call without it is
// refused too, that was not why, and the next is asked again.
#[tokio::test]
async fn a_server_that_does_not_know_it_is_asked_without_it() {
    for said in [
        "resumption: Extra inputs are not permitted",
        "Invalid request",
    ] {
        let server = Server::answering(
            move |body| {
                if body.get("resumption").is_some() {
                    Reply::new(
                        400,
                        json!({ "type": "error", "error": {
                            "type": "invalid_request_error", "message": said
                        }}),
                        "request-id",
                        "req_err",
                    )
                } else {
                    Reply::events(&cut_inside_a_call(None))
                }
            },
            "/v1/messages",
        )
        .await;
        let adapter = anthropic(&server.url);
        streamed(&adapter, request()).await.1.unwrap();
        streamed(&adapter, request()).await.1.unwrap();
        assert_eq!(server.requests().len(), 3, "{said}: asked once with it");
    }
    let server = Server::start(
        Reply::new(
            400,
            json!({ "type": "error", "error": {
                "type": "invalid_request_error", "message": "Invalid request"
            }}),
            "request-id",
            "req_err",
        ),
        "/v1/messages",
    )
    .await;
    let adapter = anthropic(&server.url);
    assert!(adapter.stream(request()).await.is_err());
    let asked = server.requests().len();
    assert!(adapter.stream(request()).await.is_err());
    assert!(server.requests()[asked].body.get("resumption").is_some());
}

// A stream lost part way keeps what had arrived of its answer with its failure:
// its text, cut where it stopped, and the calls that were whole, and none that
// was not.
#[tokio::test]
async fn a_stream_lost_part_way_keeps_what_had_arrived() {
    let call = |index, id: &str, arguments: &str| {
        [
            begun(
                index,
                json!({ "type": "tool_use", "id": id, "name": "files_write", "input": {} }),
            ),
            written(index, "input_json_delta", "partial_json", arguments),
        ]
    };
    let mut events = vec![
        start(),
        begun(0, json!({ "type": "text", "text": "" })),
        written(0, "text_delta", "text", "Half an"),
        done(0),
    ];
    events.extend(call(1, "toolu_1", "{\"text\":\"a\"}"));
    events.extend(call(2, "toolu_2", "{\"text\":\"b"));
    let server = Server::start(Reply::events(&events).cut_off(), "/v1/messages").await;
    let failed = streamed(&anthropic(&server.url), request())
        .await
        .1
        .unwrap_err();
    assert_eq!(failed.class, ErrorClass::Network);
    let arrived = failed.arrived().expect("some of it arrived");
    assert_eq!(arrived.text, "Half an");
    let calls: Vec<&str> = arrived
        .calls
        .iter()
        .map(|call| call.arguments.as_str())
        .collect();
    assert_eq!(calls, ["{\"text\":\"a\"}"]);
    assert_eq!(arrived.calls[0].name, "files.write");

    let server = Server::start(
        Reply::events(&[
            json!({ "type": "response.output_text.delta", "output_index": 0, "delta": "Half an" }),
            json!({ "type": "response.output_item.done", "output_index": 1, "item": {
                "type": "function_call", "id": "fc_1", "call_id": "call_1",
                "name": "files_write", "arguments": "{}", "status": "completed"
            }}),
        ])
        .cut_off(),
        "/v1/responses",
    )
    .await;
    let failed = streamed(&openai(&server.url), request())
        .await
        .1
        .unwrap_err();
    let arrived = failed.arrived().expect("some of it arrived");
    assert_eq!((arrived.text.as_str(), arrived.calls.len()), ("Half an", 1));

    let server = Server::start(Reply::events(&[start()]).cut_off(), "/v1/messages").await;
    let failed = streamed(&anthropic(&server.url), request())
        .await
        .1
        .unwrap_err();
    assert_eq!(failed.arrived(), None, "nothing had");
}

// An answer that filled its model's window is an overflow, and keeps what it
// had written.
#[tokio::test]
async fn an_answer_that_filled_the_window_keeps_what_it_had_written() {
    let mut events = vec![
        start(),
        begun(0, json!({ "type": "text", "text": "" })),
        written(0, "text_delta", "text", "As far as it got"),
        done(0),
    ];
    events.extend(ending(
        json!({ "stop_reason": "model_context_window_exceeded" }),
        40,
    ));
    let server = Server::start(Reply::events(&events), "/v1/messages").await;
    let failed = streamed(&anthropic(&server.url), request())
        .await
        .1
        .unwrap_err();
    assert_eq!(failed.class, ErrorClass::ContextOverflow);
    assert_eq!(failed.arrived().unwrap().text, "As far as it got");
}

// One adapter's unfinished answer is no other's to go on with: refused before
// anything is sent.
#[tokio::test]
async fn an_unfinished_answer_of_another_adapters_is_never_sent() {
    let mut events = cut_inside_a_call(Some("TOKEN-1"));
    let server = Server::start(Reply::events(&events), "/v1/messages").await;
    let cut = streamed(&anthropic(&server.url), request())
        .await
        .1
        .unwrap();
    events.clear();
    let scripted = oath_inference::scripted::ScriptedModel::new(vec![
        oath_inference::scripted::ScriptedResponse::text("half")
            .that_goes_on()
            .into_turn(),
    ]);
    let theirs = scripted
        .invoke(request())
        .await
        .unwrap()
        .unfinished
        .unwrap();
    let refused = anthropic(&server.url)
        .invoke(request().going_on_with(theirs))
        .await
        .unwrap_err();
    assert_eq!(refused.class, ErrorClass::InvalidRequest);
    assert_eq!(server.requests().len(), 1);
    assert!(matches!(
        cut.items.as_slice(),
        [
            InferenceOutputItem::AssistantText { .. },
            InferenceOutputItem::ToolCall(_)
        ]
    ));
}
