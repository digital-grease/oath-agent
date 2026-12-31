//! What a model says beside its answer as it works: what it writes for its
//! person, which is kept, and its reasoning, which is shown and never is.

use crate::support::{Instead, Reply, Server};

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt as _;
use oath_core::context::{ContextAuthority, SemanticContext, SemanticMessage, SemanticRole};
use oath_core::ids::{ContextManifestId, CredentialBindingId, InvocationId};
use oath_core::inference::{FinishReason, Modality, ModelConstraints, ReasoningIntensity};
use oath_inference::anthropic::{
    AnthropicAdapter, AnthropicDeployment, DEFAULT_ENDPOINT, TITLES_BETA, UPDATES_BETA,
};
use oath_inference::compatible::{CompatibleAdapter, CompatibleDeployment};
use oath_inference::configuration::ThinkingShown;
use oath_inference::contract::{
    CarriedReasoning, InferenceOutputItem, InferenceRequest, InferenceResult, ProviderAdapter,
    StreamEvent, ToolDescriptor,
};
use oath_inference::credential::{
    CredentialBinding, CredentialError, CredentialResolver, CredentialSource, Secret,
};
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

fn claude(endpoint: &str) -> AnthropicDeployment {
    AnthropicDeployment {
        model: "claude-test-model".into(),
        endpoint: endpoint.into(),
        constraints: constraints(),
        binding: binding("anthropic"),
        timeout: Duration::from_secs(10),
    }
}

/// An adapter for Anthropic's own address, reaching `server` there.
fn anthropic(server: &Server) -> AnthropicAdapter {
    AnthropicAdapter::new(
        claude(DEFAULT_ENDPOINT),
        Arc::new(Key),
        Instead::at(&server.url),
    )
}

fn openai(server: &Server) -> OpenaiAdapter {
    OpenaiAdapter::new(
        OpenaiDeployment {
            model: "gpt-test-model".into(),
            endpoint: oath_inference::openai::DEFAULT_ENDPOINT.into(),
            constraints: constraints(),
            binding: binding("openai"),
            timeout: Duration::from_secs(10),
        },
        Arc::new(Key),
        Instead::at(&server.url),
    )
}

fn compatible(server: &Server) -> CompatibleAdapter {
    CompatibleAdapter::new(
        CompatibleDeployment {
            model: "local-model".into(),
            endpoint: server.url.clone(),
            constraints: constraints(),
            binding: None,
            timeout: Duration::from_secs(10),
            reach: oath_inference::http::Reach::Anywhere,
            request: serde_json::Map::new(),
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
                message(SemanticRole::CurrentUser, "USER: read the file"),
            ],
        ),
        ReasoningIntensity::Medium,
    )
    .with_tools(vec![ToolDescriptor {
        name: "inspect.file".into(),
        description: "read a file".into(),
        input_schema: json!({ "type": "object", "properties": { "path": { "type": "string" } } }),
    }])
    .keeping_reasoning(true)
}

/// The turn's next request: its one call, made by its first answer, and what
/// that answer left.
fn after(result: &InferenceResult) -> InferenceRequest {
    let mut next = request();
    let call = result.tool_calls()[0];
    next.context.messages.push(
        SemanticMessage::text(
            SemanticRole::ToolObservation,
            ContextAuthority::ActiveTaskState,
            "the file",
        )
        .answering(oath_core::context::AnsweredCall {
            call_id: call.call_id.clone(),
            tool: call.name.clone(),
            arguments: call.arguments.clone(),
            response: 0,
            failed: false,
            place: None,
        }),
    );
    next.carrying(CarriedReasoning::sent(
        0,
        result
            .reasoning_state
            .clone()
            .expect("the answer left some"),
    ))
}

/// What the stream showed beside its answer, each piece as it was said to be,
/// and the answer.
async fn shown(
    adapter: &dyn ProviderAdapter,
    request: InferenceRequest,
) -> (Vec<(&'static str, String)>, InferenceResult) {
    let mut stream = adapter.stream(request).await.unwrap();
    let mut shown = Vec::new();
    while let Some(event) = stream.next().await {
        match event.unwrap() {
            StreamEvent::ProgressDelta { text } => shown.push(("progress", text)),
            StreamEvent::ReasoningSummaryDelta { text } => shown.push(("reasoning", text)),
            StreamEvent::TextDelta { text } => shown.push(("answer", text)),
            StreamEvent::Completed(result) => return (shown, *result),
            _ => {}
        }
    }
    panic!("the stream did not end");
}

fn progress(result: &InferenceResult) -> Vec<&str> {
    result
        .items
        .iter()
        .filter_map(|item| match item {
            InferenceOutputItem::Progress { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

/// A Messages stream of `thought`, an update after it and then a call.
fn thinking_then_a_call(thought: &str, update: &str) -> Vec<Value> {
    let block = |index: u64, text: &str, signature: &str| {
        let mut events = vec![json!({ "type": "content_block_start", "index": index,
            "content_block": { "type": "thinking", "thinking": "", "signature": "" } })];
        if !text.is_empty() {
            events.push(json!({ "type": "content_block_delta", "index": index,
                "delta": { "type": "thinking_delta", "thinking": text } }));
        }
        events.push(json!({ "type": "content_block_delta", "index": index,
            "delta": { "type": "signature_delta", "signature": signature } }));
        events.push(json!({ "type": "content_block_stop", "index": index }));
        events
    };
    let mut events = vec![json!({ "type": "message_start", "message": {
        "id": "msg_1", "type": "message", "role": "assistant", "content": [],
        "usage": { "input_tokens": 120, "output_tokens": 1 }
    }})];
    events.extend(block(0, thought, "SIG-THOUGHT"));
    events.extend(block(1, update, "SIG-UPDATE"));
    events.extend([
        json!({ "type": "content_block_start", "index": 2, "content_block": {
            "type": "tool_use", "id": "toolu_1", "name": "inspect_file", "input": {} } }),
        json!({ "type": "content_block_delta", "index": 2, "delta": {
            "type": "input_json_delta", "partial_json": "{\"path\":\"a.py\"}" } }),
        json!({ "type": "content_block_stop", "index": 2 }),
        json!({ "type": "message_delta", "delta": { "stop_reason": "tool_use" },
                "usage": { "output_tokens": 30 } }),
        json!({ "type": "message_stop" }),
    ]);
    events
}

// What a Claude model writes for its person between its steps is asked for by
// name, comes as it is written, is an item of its own and no part of the answer,
// and goes back to the model in its place, as it was signed.
#[tokio::test]
async fn what_a_model_writes_as_it_works_is_shown_kept_and_sent_back_in_its_place() {
    let server = Server::start(
        Reply::events(&thinking_then_a_call("", "Reading the parser first.")),
        "/v1/messages",
    )
    .await;
    let adapter = anthropic(&server);
    let (said, result) = shown(&adapter, request()).await;
    assert_eq!(said, [("progress", "Reading the parser first.".to_owned())]);
    assert_eq!(progress(&result), ["Reading the parser first."]);
    assert_eq!(result.text(), "");
    assert_eq!(result.finish_reason, FinishReason::ToolCall);
    let sent = &server.requests()[0];
    assert_eq!(sent.body["thinking"]["display"], "updates");
    assert!(sent.headers["anthropic-beta"].contains(UPDATES_BETA));

    shown(&adapter, after(&result)).await;
    let answered = &server.requests()[1].body["messages"][1]["content"];
    let kinds: Vec<&str> = answered
        .as_array()
        .unwrap()
        .iter()
        .map(|block| block["type"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["thinking", "thinking", "tool_use"]);
    assert_eq!(answered[1]["thinking"], "Reading the parser first.");
}

// What its provider writes in an update's place where the model was cut off is
// not the model's word, and is neither shown nor kept.
#[tokio::test]
async fn what_stands_for_an_update_cut_off_is_not_shown() {
    let server = Server::start(
        Reply::events(&thinking_then_a_call(
            "",
            "This part of the response was interrupted before it finished.",
        )),
        "/v1/messages",
    )
    .await;
    let (said, result) = shown(&anthropic(&server), request()).await;
    assert!(said.is_empty(), "{said:?}");
    assert!(progress(&result).is_empty());
}

// Another server may take a display's name and give its model's reasoning all
// the same, so what comes from one is shown as reasoning and is never an item to
// be kept.
#[tokio::test]
async fn another_servers_thinking_is_never_taken_for_what_its_model_writes_for_a_person() {
    let server = Server::start(
        Reply::events(&thinking_then_a_call("private", "more of it")),
        "/v1/messages",
    )
    .await;
    let adapter = AnthropicAdapter::new(
        claude(&server.url),
        Arc::new(Key),
        Arc::new(HyperTransport::new().unwrap()),
    );
    let (said, result) = shown(&adapter, request()).await;
    assert_eq!(
        said,
        [
            ("reasoning", "private".to_owned()),
            ("reasoning", "\n\nmore of it".to_owned())
        ]
    );
    assert_eq!(result.items.len(), 1, "the call alone: {:?}", result.items);
    // A gateway to Anthropic's is taken at its person's word.
    let adapter = AnthropicAdapter::new(
        claude(&server.url),
        Arc::new(Key),
        Arc::new(HyperTransport::new().unwrap()),
    )
    .with_thinking_shown(ThinkingShown::Updates);
    let (_, result) = shown(&adapter, request()).await;
    assert_eq!(progress(&result), ["private", "more of it"]);
}

// A model whose provider cannot tell the two apart refuses the display by name,
// and is asked for a summary of its reasoning from then on, where a person
// watches: shown, and in no item.
#[tokio::test]
async fn a_model_without_updates_is_asked_for_a_summary_where_a_person_watches() {
    let server = Server::answering(
        |body| {
            if body["thinking"]["display"] == "updates" {
                Reply::new(
                    400,
                    json!({ "type": "error", "error": { "type": "invalid_request_error",
                        "message": "thinking.adaptive.display: Input should be 'summarized', 'omitted'"
                    }}),
                    "request-id",
                    "req_err",
                )
            } else {
                Reply::events(&thinking_then_a_call("weighing two files", ""))
            }
        },
        "/v1/messages",
    )
    .await;
    let adapter = anthropic(&server);
    let watched = request().watched_by_a_person(true);
    let (said, result) = shown(&adapter, watched).await;
    assert_eq!(said, [("reasoning", "weighing two files".to_owned())]);
    assert_eq!(result.items.len(), 1);
    shown(&adapter, request()).await;
    let asked: Vec<Value> = server
        .requests()
        .iter()
        .map(|sent| sent.body["thinking"]["display"].clone())
        .collect();
    assert_eq!(asked, [json!("updates"), json!("summarized"), Value::Null]);
}

// What is shown is the deployment's person's to say.
#[tokio::test]
async fn a_deployment_asks_for_what_its_person_said_and_no_more() {
    let server = Server::start(
        Reply::events(&thinking_then_a_call("Weighing two files\n", "")),
        "/v1/messages",
    )
    .await;
    for (shows, display) in [
        (ThinkingShown::Titles, json!("titles")),
        (ThinkingShown::Summaries, json!("summarized")),
        (ThinkingShown::Off, Value::Null),
    ] {
        let adapter = anthropic(&server).with_thinking_shown(shows);
        let (said, _) = shown(&adapter, request().watched_by_a_person(true)).await;
        assert_eq!(said[0].0, "reasoning");
        let sent = server.requests().pop().unwrap();
        assert_eq!(
            sent.body["thinking"]
                .get("display")
                .cloned()
                .unwrap_or_default(),
            display
        );
        assert_eq!(
            sent.headers["anthropic-beta"].contains(TITLES_BETA),
            shows == ThinkingShown::Titles
        );
    }
}

/// A Responses stream of a thought summarized in two parts, commentary and a
/// call.
fn commentary_then_a_call() -> Vec<Value> {
    let part = |index: u64| {
        json!({ "type": "response.reasoning_summary_part.added", "item_id": "rs_1",
            "output_index": 0, "summary_index": index,
            "part": { "type": "summary_text", "text": "" } })
    };
    let summary = |index: u64, text: &str| {
        json!({ "type": "response.reasoning_summary_text.delta", "item_id": "rs_1",
            "output_index": 0, "summary_index": index, "delta": text })
    };
    let output = json!([
        { "type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "SEALED" },
        { "type": "message", "id": "msg_1", "role": "assistant", "phase": "commentary",
          "status": "completed",
          "content": [{ "type": "output_text", "text": "Reading it first." }] },
        { "type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "inspect_file",
          "arguments": "{\"path\":\"a.py\"}", "status": "completed" },
    ]);
    vec![
        part(0),
        summary(0, "Which file"),
        part(1),
        summary(1, "The parser"),
        json!({ "type": "response.output_item.added", "output_index": 1,
            "item": { "type": "message", "id": "msg_1", "phase": "commentary" } }),
        json!({ "type": "response.output_text.delta", "output_index": 1,
            "delta": "Reading it first." }),
        json!({ "type": "response.completed", "response": {
            "id": "resp_1", "status": "completed", "output": output,
            "usage": { "input_tokens": 50, "output_tokens": 20 }
        }}),
    ]
}

// An OpenAI model's commentary is what it writes for its person: an item of its
// own, never the answer, and sent back in its place, said to be what it is. A
// summary of its reasoning is asked for where a person watches, and is shown and
// in no item.
#[tokio::test]
async fn commentary_is_no_answer_and_a_summary_is_shown_and_kept_nowhere() {
    let server = Server::start(Reply::events(&commentary_then_a_call()), "/v1/responses").await;
    let adapter = openai(&server);
    let (said, result) = shown(&adapter, request().watched_by_a_person(true)).await;
    assert_eq!(
        said,
        [
            ("reasoning", "Which file".to_owned()),
            ("reasoning", "\n\n".to_owned()),
            ("reasoning", "The parser".to_owned()),
            ("progress", "Reading it first.".to_owned()),
        ]
    );
    assert_eq!(result.text(), "");
    assert_eq!(progress(&result), ["Reading it first."]);
    let state = result.reasoning_state.clone().unwrap();
    assert_eq!(state.len(), 1, "one item of reasoning");
    let sent = &server.requests()[0];
    assert_eq!(sent.body["reasoning"]["summary"], "auto");

    shown(&adapter, after(&result)).await;
    let sent = &server.requests()[1];
    assert!(sent.body["reasoning"].get("summary").is_none(), "unwatched");
    let input = sent.body["input"].as_array().unwrap();
    let kinds: Vec<&str> = input[2..]
        .iter()
        .map(|item| item["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "reasoning",
            "message",
            "function_call",
            "function_call_output"
        ]
    );
    assert_eq!(
        input[3],
        json!({ "type": "message", "role": "assistant", "phase": "commentary",
            "content": [{ "type": "output_text", "text": "Reading it first." }] })
    );
}

// Commentary beside a value of a schema is not read as the value, and an answer
// that is only commentary is no answer.
#[tokio::test]
async fn commentary_is_never_read_as_a_value_or_an_answer() {
    let message = |phase: &str, text: &str| {
        json!({ "type": "message", "role": "assistant", "phase": phase, "status": "completed",
            "content": [{ "type": "output_text", "text": text }] })
    };
    for (output, value, text) in [
        (
            json!([
                message("commentary", "Counting."),
                message("final_answer", "{}")
            ]),
            Some(json!({})),
            "",
        ),
        (json!([message("commentary", "Counting.")]), None, ""),
    ] {
        let server = Server::start(
            Reply::new(
                200,
                json!({ "id": "resp_1", "status": "completed", "output": output,
                    "usage": { "input_tokens": 5, "output_tokens": 2 } }),
                "x-request-id",
                "req_1",
            ),
            "/v1/responses",
        )
        .await;
        let mut asked = request();
        if value.is_some() {
            asked = asked.with_output_schema(json!({
                "type": "object", "properties": {}, "required": [],
                "additionalProperties": false
            }));
        }
        let result = openai(&server).invoke(asked).await.unwrap();
        assert_eq!(progress(&result), ["Counting."]);
        assert_eq!(result.text().trim(), text);
        let found = result.items.iter().find_map(|item| match item {
            InferenceOutputItem::StructuredOutput { value } => Some(value.clone()),
            _ => None,
        });
        assert_eq!(found, value);
    }
}

// An organization OpenAI gives no summaries is asked for none from then on, and
// the call it refused is answered.
#[tokio::test]
async fn an_organization_given_no_summaries_is_answered_without_them() {
    let server = Server::answering(
        |body| {
            if body["reasoning"].get("summary").is_some() {
                Reply::new(
                    400,
                    json!({ "error": {
                        "message": "Your organization must be verified to generate reasoning \
                                    summaries.",
                        "type": "invalid_request_error", "param": "reasoning.summary",
                        "code": "unsupported_value"
                    }}),
                    "x-request-id",
                    "req_1",
                )
            } else {
                Reply::events(&commentary_then_a_call())
            }
        },
        "/v1/responses",
    )
    .await;
    let adapter = openai(&server);
    for _ in 0..2 {
        shown(&adapter, request().watched_by_a_person(true)).await;
    }
    assert_eq!(server.requests().len(), 3, "refused once");
    let adapter = openai(&server).with_thinking_shown(ThinkingShown::Off);
    shown(&adapter, request().watched_by_a_person(true)).await;
    assert_eq!(server.requests().len(), 4, "never asked");
}

// A compatible server's own words of its model's reasoning are shown as they
// come, once where it gives them in two fields.
#[tokio::test]
async fn a_servers_reasoning_is_shown_once_as_it_comes() {
    let chunk = |delta: Value| json!({ "choices": [{ "index": 0, "delta": delta }] });
    let server = Server::start(
        Reply::events(&[
            chunk(json!({ "reasoning_content": "Which ", "reasoning": "Which " })),
            chunk(json!({ "reasoning": "file?" })),
            chunk(json!({ "content": "a.py" })),
            json!({ "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }] }),
        ]),
        "/v1/chat/completions",
    )
    .await;
    let (said, result) = shown(&compatible(&server), request()).await;
    assert_eq!(
        said,
        [
            ("reasoning", "Which ".to_owned()),
            ("reasoning", "file?".to_owned()),
            ("answer", "a.py".to_owned()),
        ]
    );
    assert_eq!(result.items.len(), 1);
}

/// The turn's next request: one answer's two calls, and what it wrote beside
/// them.
fn with_words() -> InferenceRequest {
    let mut next = request();
    let message = |role, content: &str| {
        SemanticMessage::text(role, ContextAuthority::ActiveTaskState, content)
    };
    let call = |id: &str| oath_core::context::AnsweredCall {
        call_id: id.to_owned(),
        tool: "inspect.file".to_owned(),
        arguments: "{}".to_owned(),
        response: 0,
        failed: false,
        place: None,
    };
    next.context.messages.extend([
        message(SemanticRole::ToolObservation, "one").answering(call("operation_a")),
        message(SemanticRole::Transcript, "Reading both.").beside(0),
        message(SemanticRole::ToolObservation, "two").answering(call("operation_b")),
    ]);
    next
}

// What a model wrote beside its calls stands before them as its own words, on
// every wire, and nowhere in what the person's side says; and where its calls
// cannot go as calls, it stands before them in words.
#[tokio::test]
async fn what_a_model_wrote_beside_its_calls_goes_back_before_them() {
    let ok = |body: Value| Reply::new(200, body, "x-request-id", "req_1");
    let server = Server::start(
        ok(json!({ "id": "msg_1", "content": [], "stop_reason": "end_turn", "usage": {} })),
        "/v1/messages",
    )
    .await;
    let claude = anthropic(&server);
    claude.invoke(with_words()).await.unwrap();
    let body = server.requests()[0].body.clone();
    let assistant = &body["messages"][1];
    assert_eq!(assistant["role"], "assistant");
    assert_eq!(
        assistant["content"][0],
        json!({ "type": "text", "text": "Reading both." })
    );
    assert_eq!(assistant["content"].as_array().unwrap().len(), 3);
    assert!(!body["messages"][0].to_string().contains("Reading both."));
    let toolless = with_words().with_tools(Vec::new());
    claude.invoke(toolless).await.unwrap();
    let headed = server.requests()[1].body["messages"].to_string();
    let (words, call) = (
        headed.find("Reading both.").expect("still said"),
        headed.find("the result of your call").unwrap(),
    );
    assert!(words < call, "{headed}");

    let server = Server::start(
        ok(json!({ "id": "resp_1", "status": "completed", "output": [], "usage": {} })),
        "/v1/responses",
    )
    .await;
    openai(&server).invoke(with_words()).await.unwrap();
    let input = server.requests()[0].body["input"].clone();
    assert_eq!(
        input[2],
        json!({ "type": "message", "role": "assistant",
                "content": [{ "type": "output_text", "text": "Reading both." }] })
    );
    assert_eq!(input[3]["type"], "function_call");
    assert_eq!(input.to_string().matches("Reading both.").count(), 1);

    let server = Server::start(
        ok(json!({ "choices": [{ "index": 0, "finish_reason": "stop",
                                 "message": { "role": "assistant", "content": "done" } }] })),
        "/v1/chat/completions",
    )
    .await;
    compatible(&server).invoke(with_words()).await.unwrap();
    let messages = server.requests()[0].body["messages"].clone();
    let assistant = messages
        .as_array()
        .unwrap()
        .iter()
        .find(|message| message["role"] == "assistant")
        .unwrap();
    assert_eq!(assistant["content"], "Reading both.");
    assert_eq!(assistant["tool_calls"].as_array().unwrap().len(), 2);
}

// Where an answer's thinking is carried, what it wrote goes back in its place
// among it, once, since a block after it is signed over it; and where the
// thinking is no longer good, the words still stand.
#[tokio::test]
async fn words_among_carried_thinking_go_back_in_their_place_and_once() {
    let mut events = thinking_then_a_call("", "Checking the parser.");
    // A short remark between the thought and the update.
    let update: Vec<Value> = events
        .split_off(4)
        .into_iter()
        .map(|mut event| {
            if let Some(index) = event["index"].as_u64() {
                event["index"] = json!(index + 1);
            }
            event
        })
        .collect();
    events.extend([
        json!({ "type": "content_block_start", "index": 1,
                "content_block": { "type": "text", "text": "" } }),
        json!({ "type": "content_block_delta", "index": 1,
                "delta": { "type": "text_delta", "text": "Reading both." } }),
        json!({ "type": "content_block_stop", "index": 1 }),
    ]);
    events.extend(update);
    let server = Server::start(Reply::events(&events), "/v1/messages").await;
    let adapter = anthropic(&server);
    let (_, result) = shown(&adapter, request()).await;
    assert_eq!(result.text(), "Reading both.");
    let state = result.reasoning_state.clone().unwrap();
    assert_eq!(state.len(), 2, "two blocks of thinking");
    let next = |instruction: Option<&str>| {
        let mut next = after(&result);
        next.context.messages.push(
            SemanticMessage::text(
                SemanticRole::Transcript,
                ContextAuthority::ActiveTaskState,
                "Reading both.",
            )
            .beside(0),
        );
        if let Some(instruction) = instruction {
            next.context.messages[1].content = instruction.to_owned();
        }
        next
    };
    let kinds = |call: usize| -> Vec<String> {
        server.requests()[call].body["messages"][1]["content"]
            .as_array()
            .unwrap()
            .iter()
            .map(|block| block["type"].as_str().unwrap().to_owned())
            .collect()
    };
    shown(&adapter, next(None)).await;
    assert_eq!(kinds(1), ["thinking", "text", "thinking", "tool_use"]);
    shown(&adapter, next(Some("USER: read another"))).await;
    assert_eq!(kinds(2), ["text", "tool_use"]);
}
