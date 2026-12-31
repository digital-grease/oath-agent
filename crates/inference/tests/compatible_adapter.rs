//! The compatible adapter against a loopback server that speaks the Chat
//! Completions wire format.
//!
//! A wire format, not a provider: the tests check that nothing is assumed of
//! a server it was not told, that what a deployment declares is sent in the
//! format's terms, that each common server's way of failing is read, and
//! that plain HTTP goes beyond loopback only where the operator confined a
//! deployment to this host's network.

use crate::support;

use std::sync::Arc;
use std::time::Duration;

use oath_core::context::{ContextAuthority, SemanticContext, SemanticMessage, SemanticRole};
use oath_core::ids::{ContextManifestId, CredentialBindingId, InvocationId};
use oath_core::inference::{
    FinishReason, Modality, ModelConstraints, PolicyTag, ProviderKind, ReasoningIntensity,
    ServingNote,
};
use oath_inference::compatible::{CompatibleAdapter, CompatibleDeployment};
use oath_inference::contract::{
    InferenceOutputItem, InferenceRequest, ProviderAdapter, ToolDescriptor,
};
use oath_inference::credential::{
    CredentialBinding, CredentialError, CredentialResolver, CredentialSource, Secret,
};
use oath_inference::error::{Billed, ErrorClass};
use oath_inference::http::{HyperTransport, Reach};
use serde_json::{Value, json};

const KEY: &str = "local-server-token-0123";

const PATH: &str = "/v1/chat/completions";

// What a failed call was billed is known by how far it got: a call that never
// left the host was billed nothing, an error status nothing, and a stream lost
// mid-answer perhaps more than the usage its server had sent, which the
// failure keeps.
#[tokio::test]
async fn what_a_failed_call_was_billed_is_known_by_how_far_it_got() {
    use futures_util::StreamExt as _;
    let unsent = support::Server::start(ok(json!({})), PATH).await;
    let error = plain(&unsent.url)
        .invoke(with_tool(request(ReasoningIntensity::Off)))
        .await
        .unwrap_err();
    assert_eq!(error.class, ErrorClass::UnsupportedParameter);
    assert_eq!(error.billed, Billed::NotSent);
    assert!(unsent.requests().is_empty());

    let refused = support::Server::start(
        failing(503, json!({ "error": { "message": "loading the model" } })),
        PATH,
    )
    .await;
    let error = plain(&refused.url)
        .invoke(request(ReasoningIntensity::Off))
        .await
        .unwrap_err();
    assert_eq!(error.billed, Billed::Reported, "{}", error.message);
    let error = plain(&refused.url)
        .stream(request(ReasoningIntensity::Off))
        .await
        .err()
        .unwrap();
    assert_eq!(error.billed, Billed::Reported, "{}", error.message);

    let lost = support::Server::start(
        support::Reply::events(&[json!({
            "id": "chatcmpl-1", "object": "chat.completion.chunk",
            "choices": [{ "index": 0, "delta": { "content": "Half an" } }],
            "usage": { "prompt_tokens": 50, "completion_tokens": 2 }
        })])
        .cut_off(),
        PATH,
    )
    .await;
    let mut stream = plain(&lost.url)
        .stream(request(ReasoningIntensity::Off))
        .await
        .unwrap();
    let mut failed = None;
    while let Some(event) = stream.next().await {
        if let Err(error) = event {
            failed = Some(error);
        }
    }
    let failed = failed.expect("the stream fails");
    assert_eq!(failed.class, ErrorClass::Network, "{}", failed.message);
    assert_eq!(failed.billed, Billed::Unknown);
    assert_eq!(failed.usage.map(|usage| usage.input_tokens), Some(50));
}

fn ok(body: Value) -> support::Reply {
    support::Reply::new(200, body, "x-request-id", "req_0001")
}

fn failing(status: u16, body: Value) -> support::Reply {
    support::Reply::new(status, body, "x-request-id", "req_err")
}

#[derive(Debug)]
struct Fixed;

impl CredentialResolver for Fixed {
    fn resolve(&self, _: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        Ok(Secret::new(KEY.to_owned()))
    }
}

/// What a deployment declares: by default, text and nothing else.
fn constraints(
    tools: bool,
    structured: bool,
    reasoning: &[ReasoningIntensity],
) -> ModelConstraints {
    ModelConstraints {
        context_limit: 32_000,
        output_limit: 2_048,
        supported_modalities: vec![Modality::Text],
        supported_reasoning: reasoning.to_vec(),
        supports_tools: tools,
        supports_structured_output: structured,
        image_long_edge: None,
    }
}

fn deployment(url: &str, constraints: ModelConstraints) -> CompatibleDeployment {
    CompatibleDeployment {
        model: "qwen3:8b".into(),
        endpoint: url.into(),
        constraints,
        binding: None,
        timeout: Duration::from_secs(10),
        reach: Reach::Anywhere,
        request: serde_json::Map::new(),
    }
}

fn adapter(deployment: CompatibleDeployment) -> CompatibleAdapter {
    CompatibleAdapter::new(
        deployment,
        Arc::new(Fixed),
        Arc::new(HyperTransport::new().unwrap()),
    )
}

fn plain(url: &str) -> CompatibleAdapter {
    adapter(deployment(
        url,
        constraints(false, false, &[ReasoningIntensity::Off]),
    ))
}

fn message(role: SemanticRole, content: &str) -> SemanticMessage {
    SemanticMessage::text(role, ContextAuthority::ActiveTaskState, content)
}

fn request(reasoning: ReasoningIntensity) -> InferenceRequest {
    InferenceRequest::new(
        InvocationId::generate(),
        SemanticContext::new(
            ContextManifestId::generate(),
            vec![
                message(SemanticRole::SystemPolicy, "POLICY: be careful"),
                message(SemanticRole::AgentContract, "CONTRACT: work the task"),
                message(SemanticRole::MemoryEvidence, "MEMORY: the build uses make"),
                message(SemanticRole::CurrentUser, "USER: count the files"),
            ],
        ),
        reasoning,
    )
}

fn with_tool(request: InferenceRequest) -> InferenceRequest {
    request.with_tools(vec![ToolDescriptor {
        name: "inspect.file".into(),
        description: "read a file".into(),
        input_schema: json!({ "type": "object", "properties": { "path": { "type": "string" } } }),
    }])
}

/// `request` with its turn's three calls, over two answers, the last
/// failed, each with its result.
fn with_calls(mut request: InferenceRequest) -> InferenceRequest {
    let call = |id: &str, path: &str, response, failed| oath_core::context::AnsweredCall {
        call_id: id.to_owned(),
        tool: "inspect.file".to_owned(),
        arguments: format!(r#"{{"path":"{path}"}}"#),
        response,
        failed,
        place: None,
    };
    request.context.messages.extend([
        message(SemanticRole::ToolObservation, "RESULT A").answering(call(
            "operation_a",
            "a.py",
            0,
            false,
        )),
        message(SemanticRole::ToolObservation, "RESULT B").answering(call(
            "operation_b",
            "b.py",
            0,
            false,
        )),
        message(SemanticRole::ToolObservation, "RESULT C: no such file").answering(call(
            "operation_c",
            "c.py",
            1,
            true,
        )),
    ]);
    request
}

fn completion(message: Value, finish: &str, usage: Option<Value>) -> Value {
    let mut body = json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "choices": [{ "index": 0, "message": message, "finish_reason": finish }]
    });
    if let Some(usage) = usage {
        body["usage"] = usage;
    }
    body
}

fn said(text: &str) -> Value {
    completion(
        json!({ "role": "assistant", "content": text }),
        "stop",
        None,
    )
}

// ── What is sent ──────────────────────────────────────────────────────────

#[tokio::test]
async fn policy_is_the_system_message_and_nothing_undeclared_is_sent() {
    // Memory and the person's words never gain system standing; a server
    // declared to do nothing is asked for nothing, and with no credential named
    // no header carries one.
    let server = support::Server::start(ok(said("4")), PATH).await;
    let adapter = plain(&server.url);
    assert_eq!(adapter.provider_kind(), ProviderKind::OpenaiCompatible);
    adapter
        .invoke(request(ReasoningIntensity::Off))
        .await
        .unwrap();
    let sent = &server.requests()[0];
    assert!(!sent.headers.contains_key("authorization"));
    let messages = sent.body["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["role"], "system");
    let system = messages[0]["content"].as_str().unwrap();
    assert!(system.contains("POLICY") && system.contains("CONTRACT"));
    assert!(!system.contains("MEMORY") && !system.contains("USER"));
    assert_eq!(messages[1]["role"], "user");
    assert!(
        messages[1]["content"]
            .as_str()
            .unwrap()
            .contains("<memory_evidence>\nMEMORY: the build uses make\n</memory_evidence>")
    );
    assert_eq!(sent.body["model"], "qwen3:8b");
    assert_eq!(sent.body["max_tokens"], 2_048);
    assert_eq!(sent.body["stream"], false);
    for undeclared in ["tools", "reasoning_effort", "response_format"] {
        assert!(sent.body.get(undeclared).is_none(), "{undeclared}");
    }
}

// Each answer's calls are an assistant message of its `tool_calls`, then a
// `tool` message for what each returned, after the user message.
#[tokio::test]
async fn a_turns_calls_go_as_tool_calls_and_tool_messages_after_the_user_message() {
    let server = support::Server::start(ok(said("done")), PATH).await;
    adapter(deployment(
        &server.url,
        constraints(true, false, &[ReasoningIntensity::Off]),
    ))
    .invoke(with_calls(with_tool(request(ReasoningIntensity::Off))))
    .await
    .unwrap();
    let messages = server.requests()[0].body["messages"]
        .as_array()
        .unwrap()
        .clone();
    let roles: Vec<&str> = messages
        .iter()
        .map(|m| m["role"].as_str().unwrap())
        .collect();
    assert_eq!(
        roles,
        [
            "system",
            "user",
            "assistant",
            "tool",
            "tool",
            "assistant",
            "tool"
        ]
    );
    assert!(!messages[1].to_string().contains("RESULT"));
    assert_eq!(
        messages[2]["tool_calls"],
        json!([
            { "id": "operation_a", "type": "function", "function": { "name": "inspect_file", "arguments": r#"{"path":"a.py"}"# } },
            { "id": "operation_b", "type": "function", "function": { "name": "inspect_file", "arguments": r#"{"path":"b.py"}"# } },
        ])
    );
    assert_eq!(messages[2]["content"], "");
    assert_eq!(
        messages[3],
        json!({ "role": "tool", "tool_call_id": "operation_a", "content": "RESULT A" })
    );
    assert_eq!(messages[5]["tool_calls"][0]["id"], "operation_c");
    assert_eq!(messages[6]["tool_call_id"], "operation_c");
}

/// A deployment that reasons, and an adapter for it at `url`.
fn reasoner(url: &str) -> CompatibleAdapter {
    adapter(deployment(
        url,
        constraints(
            true,
            false,
            &[ReasoningIntensity::Off, ReasoningIntensity::Low],
        ),
    ))
}

fn roles(body: &Value) -> Vec<&str> {
    body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["role"].as_str().unwrap())
        .collect()
}

const PAIRED: [&str; 7] = [
    "system",
    "user",
    "assistant",
    "tool",
    "tool",
    "assistant",
    "tool",
];

// A turn's calls go as calls whatever level its model reasons at; a server that
// refuses them so, or whose template cannot render them, is sent the call again
// with each result headed by its call in the user message, its person told once,
// and never again otherwise.
#[tokio::test]
async fn a_reasoning_models_calls_go_as_calls_until_its_server_refuses_them() {
    let server = support::Server::start(ok(said("done")), PATH).await;
    let asked = || with_calls(with_tool(request(ReasoningIntensity::Low)));
    reasoner(&server.url).invoke(asked()).await.unwrap();
    assert_eq!(roles(&server.requests()[0].body), PAIRED);

    for (status, refusal) in [
        (400, "Conversation roles must alternate user/assistant"),
        (500, "Jinja Exception: tool calls are not supported here"),
    ] {
        let server = support::Server::answering(
            move |body| {
                if roles(body).contains(&"tool") {
                    failing(status, json!({ "error": { "message": refusal } }))
                } else {
                    ok(said("done"))
                }
            },
            PATH,
        )
        .await;
        let adapter = reasoner(&server.url);
        let result = adapter.invoke(asked()).await.unwrap();
        assert_eq!(result.text(), "done");
        assert_eq!(result.learned, Some(ServingNote::CallsAsText), "{refusal}");
        assert_eq!(adapter.invoke(asked()).await.unwrap().learned, None);
        let sent = server.requests();
        assert_eq!(sent.len(), 3, "refused once: {refusal}");
        for sent in &sent[1..] {
            assert_eq!(roles(&sent.body), ["system", "user"]);
            let user = sent.body["messages"][1]["content"].as_str().unwrap();
            assert!(
                user.contains(
                    r#"the result of your call inspect.file {"path":"a.py"} (call operation_a):"#
                ),
                "{user}"
            );
        }
    }
}

// The reasoning an answer's calls came with goes back with them, in the field
// its server gave it in, streamed or whole; a server that takes none is sent the
// call without it, its calls still calls; and one that refuses a call for want
// of it is not held never to take one.
#[tokio::test]
async fn an_answers_reasoning_goes_back_with_its_calls_in_the_field_it_came_in() {
    let call = json!([{
        "id": "call_1", "type": "function",
        "function": { "name": "inspect_file", "arguments": r#"{"path":"a.py"}"# }
    }]);
    for field in ["reasoning_content", "reasoning"] {
        let mut message = json!({ "role": "assistant", "content": "", "tool_calls": call });
        message[field] = json!("look in a.py first");
        let whole = completion(message, "tool_calls", None);
        let first = support::Server::start(ok(whole), PATH).await;
        let kept = reasoner(&first.url)
            .invoke(with_tool(request(ReasoningIntensity::Low)).keeping_reasoning(true))
            .await
            .unwrap();
        let state = kept.reasoning_state.expect("the answer reasoned");
        assert_eq!(state.tokens(), 6, "estimated, its server counting none");

        // The answer that made one call, `operation_c`, carries it.
        let carrying = || {
            with_calls(with_tool(request(ReasoningIntensity::Low)))
                .keeping_reasoning(true)
                .carrying(oath_inference::contract::CarriedReasoning::sent(
                    1,
                    state.clone(),
                ))
        };
        let server = support::Server::start(ok(said("done")), PATH).await;
        let result = reasoner(&server.url).invoke(carrying()).await.unwrap();
        assert_eq!(result.reasoning_carried.unwrap().sent, 1);
        let body = &server.requests()[0].body;
        assert_eq!(roles(body), PAIRED);
        assert_eq!(body["messages"][5][field], "look in a.py first");
        assert!(body["messages"][2].get(field).is_none(), "its own alone");

        let strict = support::Server::answering(
            move |body| {
                if body.to_string().contains("look in a.py first") {
                    failing(
                        400,
                        json!({ "error": { "message": "Extra inputs are not permitted" } }),
                    )
                } else {
                    ok(said("done"))
                }
            },
            PATH,
        )
        .await;
        let adapter = reasoner(&strict.url);
        let result = adapter.invoke(carrying()).await.unwrap();
        assert_eq!(result.learned, Some(ServingNote::ReasoningNotCarried));
        assert_eq!(result.reasoning_carried.unwrap().let_go, [1]);
        adapter.invoke(carrying()).await.unwrap();
        // It named nothing, so it was tried first without holding a call to its
        // schema, which was not it, and is asked for again.
        let sent = strict.requests();
        assert_eq!(sent.len(), 4);
        assert_eq!(roles(&sent[3].body), PAIRED, "its calls are still calls");
        assert_eq!(sent[3].body["tools"][0]["function"]["strict"], true);
    }

    let wanting = support::Server::answering(
        |body| {
            if roles(body).contains(&"tool") {
                failing(
                    400,
                    json!({ "error": { "message": "Missing `reasoning_content` field" } }),
                )
            } else {
                ok(said("done"))
            }
        },
        PATH,
    )
    .await;
    let adapter = reasoner(&wanting.url);
    for _ in 0..2 {
        let asked = with_calls(with_tool(request(ReasoningIntensity::Low)));
        assert_eq!(adapter.invoke(asked).await.unwrap().learned, None);
    }
    assert_eq!(wanting.requests().len(), 4, "asked each time");
}

#[tokio::test]
async fn a_named_credential_goes_only_in_the_header() {
    let server = support::Server::start(ok(said("ok")), PATH).await;
    let mut declared = deployment(
        &server.url,
        constraints(false, false, &[ReasoningIntensity::Off]),
    );
    declared.binding = Some(CredentialBinding::for_provider(
        CredentialBindingId::generate(),
        "box",
        "openai_compatible",
        None,
    ));
    let adapter = adapter(declared);
    adapter
        .invoke(request(ReasoningIntensity::Off))
        .await
        .unwrap();
    let sent = &server.requests()[0];
    assert_eq!(sent.headers["authorization"], format!("Bearer {KEY}"));
    assert!(!sent.body.to_string().contains(KEY));
    assert!(!format!("{adapter:?}").contains(KEY));
}

#[tokio::test]
async fn tools_and_a_schema_are_sent_only_where_declared() {
    // Assume nothing from the wire format's name.
    let server = support::Server::start(ok(said("ok")), PATH).await;
    let error = plain(&server.url)
        .invoke(with_tool(request(ReasoningIntensity::Off)))
        .await
        .unwrap_err();
    assert_eq!(error.class, ErrorClass::UnsupportedParameter);
    let schema = json!({
        "type": "object",
        "properties": { "n": { "type": "integer" } },
        "required": ["n"],
        "additionalProperties": false
    });
    let undeclared = plain(&server.url);
    assert!(!undeclared.natively_represents(&schema));
    let error = undeclared
        .invoke(request(ReasoningIntensity::Off).with_output_schema(schema.clone()))
        .await
        .unwrap_err();
    assert_eq!(error.class, ErrorClass::UnsupportedParameter);
    assert!(server.requests().is_empty(), "nothing undeclared is sent");

    let declared = adapter(deployment(
        &server.url,
        constraints(true, true, &[ReasoningIntensity::Off]),
    ));
    declared
        .invoke(with_tool(request(ReasoningIntensity::Off)).with_output_schema(schema.clone()))
        .await
        .unwrap();
    let sent = &server.requests()[0];
    assert_eq!(
        sent.body["tools"][0],
        json!({
            "type": "function",
            "function": {
                "name": "inspect_file",
                "description": "read a file",
                "parameters": {
                    "type": "object",
                    "properties": { "path": { "type": ["string", "null"] } },
                    "required": ["path"],
                    "additionalProperties": false
                },
                "strict": true
            }
        }),
        "held to its schema, a field that may be left out allowed to be null"
    );
    assert_eq!(
        sent.body["response_format"],
        json!({ "type": "json_schema", "json_schema": { "name": "result", "schema": schema, "strict": true } })
    );
}

#[tokio::test]
async fn a_reasoning_effort_is_sent_only_at_a_declared_level() {
    // The compatible adapter maps nothing unless a deployment declares its
    // server takes an effort.
    let server = support::Server::start(ok(said("ok")), PATH).await;
    let declared = adapter(deployment(
        &server.url,
        constraints(
            false,
            false,
            &[ReasoningIntensity::Off, ReasoningIntensity::Medium],
        ),
    ));
    declared
        .invoke(request(ReasoningIntensity::Medium))
        .await
        .unwrap();
    assert_eq!(server.requests()[0].body["reasoning_effort"], "medium");
    let error = declared
        .invoke(request(ReasoningIntensity::High))
        .await
        .unwrap_err();
    assert_eq!(error.class, ErrorClass::UnsupportedParameter);
    assert_eq!(
        server.requests().len(),
        1,
        "the undeclared level is not sent"
    );
}

// A model that reasons unless told not to is told not to, and a server that knows no such
// word is asked again without it and not told so again; what the server's operator has every
// request carry goes with it.
#[tokio::test]
async fn a_model_that_reasons_by_default_is_told_not_to() {
    let server = support::Server::answering(
        |body| {
            if body["reasoning_effort"] == "none" {
                let said = "reasoning_effort: 'none' is not one of low, high";
                failing(400, json!({ "error": { "message": said } }))
            } else {
                ok(said("ok"))
            }
        },
        PATH,
    )
    .await;
    let mut theirs = deployment(
        &server.url,
        constraints(false, false, &[ReasoningIntensity::Off]),
    );
    theirs.request.insert("min_p".to_owned(), json!(0.05));
    let adapter = adapter(theirs);
    for _ in 0..2 {
        let mut asked = request(ReasoningIntensity::Off);
        asked.reasons_by_default = true;
        adapter.invoke(asked).await.unwrap();
    }
    let sent = server.requests();
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[0].body["reasoning_effort"], "none");
    assert!(sent[1].body["reasoning_effort"].is_null());
    assert!(sent[2].body["reasoning_effort"].is_null());
    assert_eq!(sent[2].body["min_p"], 0.05);
}

// ── Where it may connect ──────────────────────────────────────────────────

#[tokio::test]
async fn plain_http_beyond_loopback_needs_the_local_network_flag() {
    // Refused before connecting, so nothing is sent in the clear.
    let unflagged = plain("http://192.168.1.20:8000/v1/chat/completions");
    let error = unflagged
        .invoke(request(ReasoningIntensity::Off))
        .await
        .unwrap_err();
    assert_eq!(error.class, ErrorClass::InvalidRequest);
    assert!(error.message.contains("loopback"), "{}", error.message);

    let mut off_network = deployment(
        "http://8.8.8.8:8000/v1/chat/completions",
        constraints(false, false, &[ReasoningIntensity::Off]),
    );
    off_network.reach = Reach::ThisNetwork { plain_http: true };
    let error = adapter(off_network)
        .invoke(request(ReasoningIntensity::Off))
        .await
        .unwrap_err();
    assert_eq!(error.class, ErrorClass::InvalidRequest);
    assert!(
        error.message.contains("not on this host's network"),
        "{}",
        error.message
    );
}

#[tokio::test]
async fn a_flagged_deployment_reaches_a_server_on_this_hosts_network() {
    let server = support::Server::start(ok(said("from the box")), PATH).await;
    let mut flagged = deployment(
        &server.url,
        constraints(false, false, &[ReasoningIntensity::Off]),
    );
    flagged.reach = Reach::ThisNetwork { plain_http: true };
    let result = adapter(flagged)
        .invoke(request(ReasoningIntensity::Off))
        .await
        .unwrap();
    assert_eq!(result.text(), "from the box");
}

// With the cloud denied, an unflagged deployment's call connects only on this
// host's network, plain HTTP still only to loopback; an answer, and an error
// the server returned, say where the connection went.
#[tokio::test]
async fn a_call_confined_by_policy_connects_only_here_and_says_where_it_went() {
    let server = support::Server::start(ok(said("from here")), PATH).await;
    let result = plain(&server.url)
        .invoke(request(ReasoningIntensity::Off).within_this_network(true))
        .await
        .unwrap();
    assert_eq!(result.text(), "from here");
    assert_eq!(result.reached, Some(PolicyTag::Local));

    let busy = support::Server::start(
        failing(503, json!({ "error": { "message": "loading model" } })),
        PATH,
    )
    .await;
    let error = plain(&busy.url)
        .invoke(request(ReasoningIntensity::Off))
        .await
        .unwrap_err();
    assert_eq!(error.reached, Some(PolicyTag::Local));

    for off in [
        "https://8.8.8.8/v1/chat/completions",
        "http://192.168.1.20:8000/v1/chat/completions",
    ] {
        let error = plain(off)
            .invoke(request(ReasoningIntensity::Off).within_this_network(true))
            .await
            .unwrap_err();
        assert_eq!(error.class, ErrorClass::InvalidRequest, "{off}");
        assert_eq!(error.reached, None, "{off} connected nowhere");
    }
}

// ── What is made of the answer ────────────────────────────────────────────

#[tokio::test]
async fn usage_is_the_servers_only_where_it_reports_one() {
    let server = support::Server::start(ok(said("ok")), PATH).await;
    let result = plain(&server.url)
        .invoke(request(ReasoningIntensity::Off))
        .await
        .unwrap();
    assert!(!result.usage.provider_reported);
    assert_eq!(result.finish_reason, FinishReason::Stop);

    let reported = completion(
        json!({ "role": "assistant", "content": "ok" }),
        "stop",
        Some(json!({ "prompt_tokens": 50, "completion_tokens": 7, "total_tokens": 57 })),
    );
    let server = support::Server::start(ok(reported), PATH).await;
    let result = plain(&server.url)
        .invoke(request(ReasoningIntensity::Off))
        .await
        .unwrap();
    assert!(result.usage.provider_reported);
    assert_eq!(result.usage.input_tokens, 50);
    assert_eq!(result.usage.output_tokens, 7);
    assert_eq!(result.provider_request_id.as_deref(), Some("req_0001"));
}

#[tokio::test]
async fn a_tool_call_comes_back_under_its_catalogue_name() {
    let body = completion(
        json!({
            "role": "assistant",
            "content": null,
            "tool_calls": [{
                "id": "call_1",
                "type": "function",
                "function": { "name": "inspect_file", "arguments": "{\"path\":\"a.rs\"}" }
            }]
        }),
        "tool_calls",
        None,
    );
    let server = support::Server::start(ok(body), PATH).await;
    let result = adapter(deployment(
        &server.url,
        constraints(true, false, &[ReasoningIntensity::Off]),
    ))
    .invoke(with_tool(request(ReasoningIntensity::Off)))
    .await
    .unwrap();
    assert_eq!(result.finish_reason, FinishReason::ToolCall);
    let [InferenceOutputItem::ToolCall(call)] = result.items.as_slice() else {
        panic!("{:?}", result.items);
    };
    assert_eq!(call.name, "inspect.file");
    assert_eq!(call.call_id, "call_1");
    assert_eq!(
        serde_json::from_str::<Value>(&call.arguments).unwrap(),
        json!({ "path": "a.rs" })
    );
}

#[tokio::test]
async fn a_refusal_is_a_refusal_item_and_not_an_error() {
    let body = completion(
        json!({ "role": "assistant", "content": null, "refusal": "No." }),
        "stop",
        None,
    );
    let server = support::Server::start(ok(body), PATH).await;
    let result = plain(&server.url)
        .invoke(request(ReasoningIntensity::Off))
        .await
        .unwrap();
    assert_eq!(result.finish_reason, FinishReason::Refusal);
    assert_eq!(
        result.items,
        vec![InferenceOutputItem::Refusal {
            message: "No.".into(),
            category: None,
        }]
    );
}

#[tokio::test]
async fn each_servers_failures_are_normalized() {
    // The format has no common error code, so each server's way of saying it is
    // read where the adapter classifies the failure.
    let cases = [
        (
            failing(
                400,
                json!({
                    "object": "error",
                    "message": "This model's maximum context length is 4096 tokens. However, you \
                                requested 5000 tokens (4900 in the messages, 100 in the completion).",
                    "type": "BadRequestError",
                    "code": 400
                }),
            ),
            ErrorClass::ContextOverflow,
            Some(5000),
        ),
        (
            failing(
                400,
                json!({ "error": {
                    "code": 400,
                    "message": "the request exceeds the available context size, try increasing it",
                    "type": "exceed_context_size_error",
                    "n_prompt_tokens": 9000,
                    "n_ctx": 8192
                }}),
            ),
            ErrorClass::ContextOverflow,
            Some(9000),
        ),
        // A model the server has not loaded is the deployment's, not the
        // request's.
        (
            failing(404, json!({ "error": "model 'qwen3:8b' not found" })),
            ErrorClass::NotFound,
            None,
        ),
        // Any other 4xx is the request's, never `UNKNOWN`.
        (
            failing(405, json!({ "detail": "Method Not Allowed" })),
            ErrorClass::InvalidRequest,
            None,
        ),
        (
            failing(401, json!({ "error": { "message": "bad token" } })),
            ErrorClass::Authentication,
            None,
        ),
        (
            failing(503, json!({ "detail": "loading model" })),
            ErrorClass::Overloaded,
            None,
        ),
        (
            failing(500, json!({ "error": { "message": "CUDA out of memory" } })),
            ErrorClass::ProviderInternal,
            None,
        ),
    ];
    for (reply, class, counted) in cases {
        let server = support::Server::start(reply, PATH).await;
        let error = plain(&server.url)
            .invoke(request(ReasoningIntensity::Off))
            .await
            .unwrap_err();
        assert_eq!(error.class, class, "{}", error.message);
        assert_eq!(error.reported_input_tokens(), counted, "{}", error.message);
    }
}

#[tokio::test]
async fn a_response_with_no_choice_is_not_quietly_an_empty_answer() {
    let server = support::Server::start(ok(json!({ "id": "x", "choices": [] })), PATH).await;
    let error = plain(&server.url)
        .invoke(request(ReasoningIntensity::Off))
        .await
        .unwrap_err();
    assert_eq!(error.class, ErrorClass::Unknown);
}
