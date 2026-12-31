//! What a model writes held to a schema: written as each provider takes it, and
//! judged by the one that was given.

use crate::support::{Reply, Server};

use std::sync::Arc;
use std::time::Duration;

use oath_core::context::{ContextAuthority, SemanticContext, SemanticMessage, SemanticRole};
use oath_core::ids::{ContextManifestId, CredentialBindingId, InvocationId};
use oath_core::inference::{Modality, ModelConstraints, ReasoningIntensity};
use oath_inference::anthropic::{AnthropicAdapter, AnthropicDeployment};
use oath_inference::compatible::{CompatibleAdapter, CompatibleDeployment};
use oath_inference::contract::{
    InferenceOutputItem, InferenceRequest, InferenceResult, ProviderAdapter, ToolDescriptor,
};
use oath_inference::credential::{
    CredentialBinding, CredentialError, CredentialResolver, CredentialSource, Secret,
};
use oath_inference::error::{ErrorClass, Retryability};
use oath_inference::http::HyperTransport;
use oath_inference::openai::{OpenaiAdapter, OpenaiDeployment};
use oath_inference::validation::{JsonSchemaValidator, SchemaValidator as _};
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
        supported_reasoning: vec![ReasoningIntensity::Off],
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

fn compatible(url: &str) -> CompatibleAdapter {
    CompatibleAdapter::new(
        CompatibleDeployment {
            model: "local-model".into(),
            endpoint: url.into(),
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

/// A request that offers one tool, whose second field may be left out.
fn request() -> InferenceRequest {
    InferenceRequest::new(
        InvocationId::generate(),
        SemanticContext::new(
            ContextManifestId::generate(),
            vec![SemanticMessage::text(
                SemanticRole::CurrentUser,
                ContextAuthority::ActiveTaskState,
                "USER: go",
            )],
        ),
        ReasoningIntensity::Off,
    )
    .with_tools(vec![ToolDescriptor {
        name: "inspect.file".into(),
        description: "read a file".into(),
        input_schema: json!({ "type": "object", "additionalProperties": false,
            "properties": { "path": { "type": "string" }, "from": { "type": "integer" } },
            "required": ["path"] }),
    }])
}

/// A result of a count from 1, and one of two notes, which may be left out.
fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "count": { "type": "integer", "minimum": 1 },
            "note": { "oneOf": [{ "type": "string" }, { "type": "integer" }] },
        },
        "required": ["count"],
    })
}

fn refusal(status: u16, body: Value) -> Reply {
    Reply::new(status, body, "request-id", "req_err")
}

fn value(result: &InferenceResult) -> Value {
    match result.items.as_slice() {
        [InferenceOutputItem::StructuredOutput { value }] => value.clone(),
        items => panic!("not one value: {items:?}"),
    }
}

fn message(text: &str, stop: &str) -> Value {
    json!({ "id": "msg_1", "content": [{ "type": "text", "text": text }], "stop_reason": stop,
            "usage": { "input_tokens": 5, "output_tokens": 3 } })
}

fn response(output: Value) -> Value {
    json!({ "id": "resp_1", "status": "completed", "output": output,
            "usage": { "input_tokens": 5, "output_tokens": 3 } })
}

// A schema a provider would refuse as it was given is sent in what the provider
// takes, and what comes back holds by the one given.
#[tokio::test]
async fn a_schema_is_sent_as_its_provider_takes_it_and_judged_as_it_was_given() {
    let server = Server::start(
        Reply::new(
            200,
            message("{\"count\": 2}", "end_turn"),
            "request-id",
            "r",
        ),
        "/v1/messages",
    )
    .await;
    let adapter = anthropic(&server.url);
    assert!(adapter.natively_represents(&schema()));
    let result = adapter
        .invoke(request().with_output_schema(schema()))
        .await
        .unwrap();
    assert_eq!(value(&result), json!({ "count": 2 }));
    let sent = server.requests()[0].body["output_config"]["format"]["schema"].clone();
    assert_eq!(
        sent["properties"]["count"],
        json!({ "type": "integer", "description": "At least 1." })
    );
    assert!(sent["properties"]["note"].get("anyOf").is_some());
    assert_eq!(sent["additionalProperties"], false);
    assert_eq!(sent["required"], json!(["count"]));

    let said = json!([{ "type": "message", "role": "assistant", "status": "completed",
        "content": [{ "type": "output_text", "text": "{\"count\": 2, \"note\": null}" }] }]);
    let server = Server::start(
        Reply::new(200, response(said), "x-request-id", "r"),
        "/v1/responses",
    )
    .await;
    let result = openai(&server.url)
        .invoke(request().with_output_schema(schema()))
        .await
        .unwrap();
    assert_eq!(value(&result), json!({ "count": 2 }), "left out, not null");
    JsonSchemaValidator
        .validate(&schema(), &value(&result))
        .unwrap();
    let sent = server.requests()[0].body["text"]["format"]["schema"].clone();
    assert_eq!(sent["required"], json!(["count", "note"]));
    assert_eq!(sent["properties"]["count"]["minimum"], 1);
}

// A schema its provider refuses all the same is asked for of it no more: its
// deployment is then one that cannot hold to it, and the call is worth making
// again, routed so.
#[tokio::test]
async fn a_schema_its_provider_refuses_is_one_it_cannot_hold_to_from_then_on() {
    let refused = refusal(
        400,
        json!({ "type": "error", "error": { "type": "invalid_request_error",
            "message": "output_config.format.schema: Schema is too complex for compilation." } }),
    );
    let server = Server::start(refused, "/v1/messages").await;
    let adapter = anthropic(&server.url);
    let error = adapter
        .invoke(request().with_output_schema(schema()))
        .await
        .unwrap_err();
    assert_eq!(error.class, ErrorClass::UnsupportedParameter);
    assert_eq!(error.retryability(), Retryability::RetrySameRoute);
    assert!(!adapter.natively_represents(&schema()));
    let mut other = schema();
    other["title"] = json!("another");
    assert!(adapter.natively_represents(&other), "that one alone");
}

// An answer its provider could not hold to its schema is discarded whole, its
// calls too, and asked for again.
#[tokio::test]
async fn an_answer_not_held_to_its_schema_is_discarded_and_asked_for_again() {
    let server = Server::start(
        Reply::new(
            200,
            message("{\"count\":", "schema_enforcement_failed"),
            "request-id",
            "r",
        ),
        "/v1/messages",
    )
    .await;
    let error = anthropic(&server.url).invoke(request()).await.unwrap_err();
    assert_eq!(error.retryability(), Retryability::RetrySameRoute);
    assert!(error.message.contains("discarded"), "{}", error.message);
    assert_eq!(error.usage.map(|usage| usage.output_tokens), Some(3));
}

// A call's arguments come back as its tool takes them: a null that stands for a
// field left out is left out, and every other byte is as the model wrote it.
#[tokio::test]
async fn a_calls_null_for_a_field_left_out_is_left_out() {
    let called = |arguments: &str| {
        json!([{ "type": "function_call", "call_id": "call_1", "name": "inspect_file",
                 "arguments": arguments, "status": "completed" }])
    };
    for (written, given) in [
        (r#"{"path": "a.py", "from": null}"#, r#"{"path":"a.py"}"#),
        (
            r#"{"path": "a.py",  "from": 3}"#,
            r#"{"path": "a.py",  "from": 3}"#,
        ),
        (r#"{"path": null}"#, r#"{"path": null}"#),
    ] {
        let server = Server::start(
            Reply::new(200, response(called(written)), "x-request-id", "r"),
            "/v1/responses",
        )
        .await;
        let result = openai(&server.url).invoke(request()).await.unwrap();
        assert_eq!(result.tool_calls()[0].arguments, given);

        let chat = json!({ "choices": [{ "index": 0, "finish_reason": "tool_calls", "message": {
            "role": "assistant", "content": null, "tool_calls": [{ "id": "call_1",
            "type": "function", "function": { "name": "inspect_file", "arguments": written } }] } }] });
        let server = Server::start(
            Reply::new(200, chat, "x-request-id", "r"),
            "/v1/chat/completions",
        )
        .await;
        let result = compatible(&server.url).invoke(request()).await.unwrap();
        assert_eq!(result.tool_calls()[0].arguments, given);
    }
}

// A server that cannot hold a call to its tool's schema is asked to no more, and
// the call it refused is answered.
#[tokio::test]
async fn a_server_that_cannot_hold_a_call_to_its_schema_is_asked_to_once() {
    let server = Server::answering(
        |body| {
            if body["tools"][0].get("strict").is_none() {
                refusal(
                    400,
                    json!({ "error": { "message": "Invalid schema for function 'inspect_file'",
                        "param": "tools[0].parameters", "code": "invalid_function_parameters" } }),
                )
            } else {
                Reply::new(200, response(json!([])), "x-request-id", "r")
            }
        },
        "/v1/responses",
    )
    .await;
    let adapter = openai(&server.url);
    adapter.invoke(request()).await.unwrap();
    adapter.invoke(request()).await.unwrap();
    let sent = server.requests();
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[2].body["tools"][0]["strict"], false);

    for said in ["strict is not a valid field", "Failed to compile grammar"] {
        let server = Server::answering(
            move |body| {
                if body["tools"][0]["function"].get("strict").is_some() {
                    refusal(
                        if said.starts_with("strict") { 400 } else { 500 },
                        json!({ "error": { "message": said } }),
                    )
                } else {
                    Reply::new(
                        200,
                        json!({ "choices": [{ "index": 0, "finish_reason": "stop",
                            "message": { "role": "assistant", "content": "done" } }] }),
                        "x-request-id",
                        "r",
                    )
                }
            },
            "/v1/chat/completions",
        )
        .await;
        let adapter = compatible(&server.url);
        adapter.invoke(request()).await.unwrap();
        adapter.invoke(request()).await.unwrap();
        let sent = server.requests();
        assert_eq!(sent.len(), 3, "{said}");
        assert_eq!(
            sent[2].body["tools"][0]["function"]["parameters"],
            request().tools[0].input_schema,
            "as it was given"
        );
    }
}

// An example a tool gives of its calls goes where its provider has a place for
// one, and after what the tool does where it has none; one its own schema would
// not take, which a provider refuses the whole request for, goes nowhere.
#[tokio::test]
async fn an_example_of_a_call_goes_where_its_provider_wants_it() {
    let mut asked = request();
    let bare = asked.tools[0].input_schema.clone();
    asked.tools[0].input_schema["examples"] = json!([{ "path": "a.py" }, { "file": "a.py" }]);
    let server = Server::start(
        Reply::new(200, message("done", "end_turn"), "request-id", "r"),
        "/v1/messages",
    )
    .await;
    anthropic(&server.url).invoke(asked.clone()).await.unwrap();
    let tool = server.requests()[0].body["tools"][0].clone();
    assert_eq!(tool["input_examples"], json!([{ "path": "a.py" }]));
    assert_eq!(tool["input_schema"], bare);

    let refusing = Server::answering(
        |body| {
            if body["tools"][0].get("input_examples").is_some() {
                refusal(
                    400,
                    json!({ "type": "error", "error": { "type": "invalid_request_error",
                        "message": "tools.0.input_examples: Extra inputs are not permitted" } }),
                )
            } else {
                Reply::new(200, message("done", "end_turn"), "request-id", "r")
            }
        },
        "/v1/messages",
    )
    .await;
    anthropic(&refusing.url)
        .invoke(asked.clone())
        .await
        .unwrap();
    let told = "read a file\nFor example: {\"path\":\"a.py\"}";
    assert_eq!(refusing.requests()[1].body["tools"][0]["description"], told);

    let server = Server::start(
        Reply::new(200, response(json!([])), "x-request-id", "r"),
        "/v1/responses",
    )
    .await;
    openai(&server.url).invoke(asked).await.unwrap();
    let tool = server.requests()[0].body["tools"][0].clone();
    assert_eq!(tool["description"], told);
    assert_eq!(tool["parameters"], bare);
}
