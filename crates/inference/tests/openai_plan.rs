//! The Responses adapter on a person's ChatGPT plan, against a loopback server:
//! what the plan route takes, and what its errors become.

use crate::support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use oath_core::context::{ContextAuthority, SemanticContext, SemanticMessage, SemanticRole};
use oath_core::ids::{ContextManifestId, CredentialBindingId, InvocationId};
use oath_core::inference::{CostSource, Modality, ModelConstraints, ReasoningIntensity};
use oath_inference::contract::{
    InferenceOutputItem, InferenceRequest, ProviderAdapter, ToolDescriptor,
};
use oath_inference::credential::{CredentialBinding, Secret, TokenError, TokenSource};
use oath_inference::error::{Billed, ErrorClass};
use oath_inference::http::HyperTransport;
use oath_inference::openai::{OpenaiAdapter, OpenaiDeployment, PLAN_NAMESPACE};
use serde_json::{Value, json};

/// An account's access, as a token source gives it: one token, or a
/// failure, and how often it was asked.
#[derive(Debug)]
struct Plan {
    answer: Result<&'static str, TokenError>,
    asked: Mutex<u32>,
    refused: Mutex<Vec<String>>,
}

impl Plan {
    fn giving(token: &'static str) -> Arc<Self> {
        Arc::new(Self {
            answer: Ok(token),
            asked: Mutex::new(0),
            refused: Mutex::new(Vec::new()),
        })
    }

    fn failing(error: TokenError) -> Arc<Self> {
        Arc::new(Self {
            answer: Err(error),
            asked: Mutex::new(0),
            refused: Mutex::new(Vec::new()),
        })
    }
}

#[async_trait::async_trait]
impl TokenSource for Plan {
    fn account(&self) -> &str {
        "chatgpt"
    }

    async fn access(&self) -> Result<Secret, TokenError> {
        *self.asked.lock().unwrap() += 1;
        match &self.answer {
            Ok(token) => Ok(Secret::new((*token).to_owned())),
            Err(TokenError::SignedOut(why)) => Err(TokenError::SignedOut(why.clone())),
            Err(TokenError::Unavailable(why)) => Err(TokenError::Unavailable(why.clone())),
        }
    }

    async fn refused(&self, access: &Secret) {
        self.refused
            .lock()
            .unwrap()
            .push(access.expose_to_send().to_owned());
    }
}

fn adapter(url: &str, plan: Arc<Plan>) -> OpenaiAdapter {
    on_account(url, plan)
}

fn on_account(url: &str, plan: Arc<dyn TokenSource>) -> OpenaiAdapter {
    OpenaiAdapter::on_plan(
        OpenaiDeployment {
            model: "model-plan".into(),
            endpoint: url.into(),
            constraints: ModelConstraints {
                context_limit: 200_000,
                output_limit: 8_192,
                supported_modalities: vec![Modality::Text],
                supported_reasoning: vec![ReasoningIntensity::Off, ReasoningIntensity::Medium],
                supports_tools: true,
                supports_structured_output: true,
                image_long_edge: None,
            },
            binding: CredentialBinding {
                id: CredentialBindingId::generate(),
                name: "gpt-plan".into(),
                kind: oath_inference::credential::CredentialKind::Subscription,
                provider: "openai".into(),
                sources: Vec::new(),
            },
            timeout: Duration::from_secs(10),
        },
        plan,
        Arc::new(HyperTransport::new().unwrap()),
    )
}

fn request() -> InferenceRequest {
    let mut request = InferenceRequest::new(
        InvocationId::generate(),
        SemanticContext::new(
            ContextManifestId::generate(),
            vec![
                SemanticMessage::text(
                    SemanticRole::SystemPolicy,
                    ContextAuthority::ActiveTaskState,
                    "POLICY",
                ),
                SemanticMessage::text(
                    SemanticRole::CurrentUser,
                    ContextAuthority::ActiveTaskState,
                    "count the files",
                ),
            ],
        ),
        ReasoningIntensity::Medium,
    )
    .with_tools(vec![ToolDescriptor {
        name: "inspect.file".into(),
        description: "read a file".into(),
        input_schema: json!({ "type": "object", "properties": { "path": { "type": "string" } } }),
    }]);
    // A turn's output ceiling, which the plan route cannot carry.
    request.max_output_tokens = Some(500);
    request
}

fn completed(output: Value) -> Value {
    json!({
        "id": "resp_plan",
        "object": "response",
        "status": "completed",
        "output": output,
        "incomplete_details": null,
        "usage": { "input_tokens": 120, "output_tokens": 30 }
    })
}

fn call_in(namespace: &str) -> Value {
    json!({
        "type": "function_call", "id": "fc_1", "call_id": "call_1",
        "name": "inspect_file", "namespace": namespace,
        "arguments": "{\"path\":\"src/lib.rs\"}"
    })
}

async fn server(reply: support::Reply) -> support::Server {
    support::Server::start(reply, "/v1/responses").await
}

// OpenAI's preview limitations: the plan route is streamed and stored nowhere,
// takes no output limit, offers its tools in one namespace, and carries the
// account's access as its bearer; a call costs nothing per token and says so.
#[tokio::test]
async fn the_plan_route_is_streamed_unlimited_and_offers_its_tools_in_a_namespace() {
    let server = server(support::Reply::new(
        200,
        completed(json!([call_in(PLAN_NAMESPACE)])),
        "x-request-id",
        "req_plan",
    ))
    .await;
    let plan = Plan::giving("access-plan");
    let answer = adapter(&server.url, Arc::clone(&plan))
        .invoke(request())
        .await
        .unwrap();
    let InferenceOutputItem::ToolCall(call) = &answer.items[0] else {
        panic!("{:?}", answer.items);
    };
    assert_eq!(call.name, "inspect.file");
    assert_eq!(answer.usage.cost_micros, Some(0));
    assert_eq!(answer.usage.cost_source, Some(CostSource::Plan));
    assert_eq!(*plan.asked.lock().unwrap(), 1);

    let sent = &server.requests()[0];
    assert_eq!(sent.headers["authorization"], "Bearer access-plan");
    let body = &sent.body;
    assert_eq!(body["stream"], true);
    assert_eq!(body["store"], false);
    for absent in [
        "max_output_tokens",
        "temperature",
        "top_p",
        "metadata",
        "user",
        "truncation",
        "previous_response_id",
    ] {
        assert!(body.get(absent).is_none(), "{absent} is not sent: {body}");
    }
    assert_eq!(body["input"][0]["role"], "developer");
    assert_eq!(body["input"][0]["content"][0]["text"], "POLICY");
    assert!(
        body["input"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["role"] != "system"),
        "no system message: {body}"
    );
    let tools = body["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["type"], "namespace");
    assert_eq!(tools[0]["name"], PLAN_NAMESPACE);
    assert_eq!(tools[0]["tools"][0]["name"], "inspect_file");
}

// A streamed plan answer is read as any stream is, its usage the plan's; a call
// in a namespace that was not offered is not one.
#[tokio::test]
async fn a_streamed_plan_answer_is_read_and_a_foreign_namespace_refused() {
    let answer = completed(json!([{
        "type": "message", "id": "m", "role": "assistant", "status": "completed",
        "content": [{ "type": "output_text", "text": "three", "annotations": [] }]
    }]));
    let server = server(support::Reply::events(&[
        json!({ "type": "response.output_text.delta", "output_index": 0, "delta": "three" }),
        json!({ "type": "response.completed", "response": answer }),
    ]))
    .await;
    let result = adapter(&server.url, Plan::giving("access-plan"))
        .invoke(request())
        .await
        .unwrap();
    assert!(
        matches!(&result.items[0], InferenceOutputItem::AssistantText { text } if text == "three")
    );
    assert_eq!(result.usage.cost_source, Some(CostSource::Plan));

    let foreign = server_with_call("elsewhere").await;
    let refused = adapter(&foreign.url, Plan::giving("access-plan"))
        .invoke(request())
        .await
        .unwrap_err();
    assert_eq!(refused.class, ErrorClass::Unknown);
}

// On the plan route, which always streams, an answer's reasoning is read from
// the response its stream ends with and goes back right before its call, in the
// tools' namespace; a route that refuses the state before it streams is sent
// the call again without it.
#[tokio::test]
async fn a_plans_streamed_reasoning_is_kept_and_carried_and_a_refusal_of_it_sent_without() {
    let reasoning = json!({
        "type": "reasoning", "id": "rs_plan", "summary": [], "encrypted_content": "ENC-PLAN"
    });
    let answer = completed(json!([reasoning.clone(), call_in(PLAN_NAMESPACE)]));
    let first = server(support::Reply::events(&[
        json!({ "type": "response.completed", "response": answer }),
    ]))
    .await;
    let plan = Plan::giving("access-plan");
    let kept = adapter(&first.url, Arc::clone(&plan))
        .invoke(request().keeping_reasoning(true))
        .await
        .unwrap();
    assert_eq!(
        first.requests()[0].body["include"],
        json!(["reasoning.encrypted_content"])
    );
    let state = kept.reasoning_state.expect("kept from the stream's answer");
    // The plan said nothing of its reasoning's tokens: its text, estimated.
    assert_eq!(state.tokens(), 3);

    let mut carrying = request()
        .keeping_reasoning(true)
        .carrying(oath_inference::contract::CarriedReasoning::sent(0, state));
    carrying.context.messages.insert(
        1,
        SemanticMessage::text(
            SemanticRole::ToolObservation,
            ContextAuthority::ExternalEvidence,
            "3 files",
        )
        .answering(oath_core::context::AnsweredCall {
            call_id: "operation_1".to_owned(),
            tool: "inspect.file".to_owned(),
            arguments: r#"{"path":"src/lib.rs"}"#.to_owned(),
            response: 0,
            failed: false,
        }),
    );
    let refusing = support::Server::answering(
        |body| {
            if body.get("include").is_some() || body.to_string().contains("ENC-PLAN") {
                support::Reply::new(
                    400,
                    json!({ "error": {
                        "type": "invalid_request_error",
                        "code": "subscription_sharing_unsupported_capability",
                        "message": "unsupported on this route",
                        "param": "include",
                    }}),
                    "x-request-id",
                    "req_refused",
                )
            } else {
                support::Reply::events(&[json!({
                    "type": "response.completed",
                    "response": completed(json!([{
                        "type": "message", "id": "m", "role": "assistant", "status": "completed",
                        "content": [{ "type": "output_text", "text": "three", "annotations": [] }]
                    }])),
                })])
            }
        },
        "/v1/responses",
    )
    .await;
    let carried = server(support::Reply::events(&[json!({
        "type": "response.completed",
        "response": completed(json!([])),
    })]))
    .await;
    let _ = adapter(&carried.url, Arc::clone(&plan))
        .invoke(carrying.clone())
        .await;
    let input = carried.requests()[0].body["input"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(input[2], reasoning, "verbatim, right before its call");
    assert_eq!(input[3]["type"], "function_call");
    assert_eq!(input[3]["namespace"], PLAN_NAMESPACE);

    let answered = adapter(&refusing.url, plan).invoke(carrying).await.unwrap();
    assert_eq!(answered.text(), "three");
    let lost = answered.reasoning_carried.unwrap();
    assert_eq!((lost.sent, lost.withheld.len()), (1, 1));
    assert_eq!(lost.let_go, [0]);
    let sent = refusing.requests();
    assert_eq!(sent.len(), 2);
    assert!(sent[1].body.get("include").is_none());
    assert!(!sent[1].body.to_string().contains("ENC-PLAN"));
}

/// A stream delivering each of `items` whole, then ending with `ending`.
fn delivering(items: &[Value], ending: &Value) -> support::Reply {
    let mut events: Vec<Value> = items
        .iter()
        .enumerate()
        .map(|(at, item)| {
            json!({ "type": "response.output_item.done", "output_index": at, "item": item })
        })
        .collect();
    events.push(json!({ "type": "response.completed", "response": ending }));
    support::Reply::events(&events)
}

// The live check of 2026-11-21: the plan answered the probe's carried check
// with its call and none of the reasoning it was asked to keep. A streamed
// answer is each item its stream delivered whole, then each of its last
// response's the stream did not deliver, so a last response listing fewer
// items, or less in them, takes nothing from the answer, and an item it
// lists that was delivered is not read twice.
#[tokio::test]
async fn a_plans_answer_is_what_its_stream_delivered_whole_where_its_last_response_lists_less() {
    let reasoning = json!({
        "type": "reasoning", "id": "rs_plan", "summary": [], "encrypted_content": "ENC-PLAN"
    });
    let thin = json!({ "type": "reasoning", "id": "rs_plan", "summary": [] });
    let call = call_in(PLAN_NAMESPACE);
    for (shape, listed) in [
        ("none listed", json!([])),
        ("its reasoning listed thin", json!([thin, call.clone()])),
        ("its reasoning left out", json!([call.clone()])),
        ("all listed", json!([reasoning.clone(), call.clone()])),
    ] {
        let server = server(delivering(
            &[reasoning.clone(), call.clone()],
            &completed(listed),
        ))
        .await;
        let result = adapter(&server.url, Plan::giving("access-plan"))
            .invoke(request().keeping_reasoning(true))
            .await
            .unwrap();
        assert_eq!(result.tool_calls().len(), 1, "{shape}: {:?}", result.items);
        assert_eq!(result.tool_calls()[0].name, "inspect.file", "{shape}");
        let state = result
            .reasoning_state
            .unwrap_or_else(|| panic!("{shape}: {:?}", result.reasoning_unkept));
        assert_eq!(state.len(), 1, "{shape}");
        assert_eq!(result.reasoning_unkept, None, "{shape}");
    }

    // An item the stream never delivered whole is its last response's: here
    // the answer's text, which the reasoning led to, so none is kept.
    let text = json!({
        "type": "message", "id": "m", "role": "assistant", "status": "completed",
        "content": [{ "type": "output_text", "text": "three", "annotations": [] }]
    });
    let server = server(delivering(
        std::slice::from_ref(&reasoning),
        &completed(json!([reasoning.clone(), text])),
    ))
    .await;
    let result = adapter(&server.url, Plan::giving("access-plan"))
        .invoke(request().keeping_reasoning(true))
        .await
        .unwrap();
    assert_eq!(result.text(), "three");
    assert!(result.tool_calls().is_empty());
    assert_eq!(result.reasoning_state, None);
    assert_eq!(
        result.reasoning_unkept,
        Some(oath_inference::contract::ReasoningUnkept::NotBeforeACall)
    );
}

/// An account whose access is another each time one is refused.
#[derive(Debug, Default)]
struct Renewing(Mutex<Vec<String>>);

#[async_trait::async_trait]
impl TokenSource for Renewing {
    fn account(&self) -> &str {
        "chatgpt"
    }

    async fn access(&self) -> Result<Secret, TokenError> {
        Ok(Secret::new(format!(
            "access-{}",
            self.0.lock().unwrap().len()
        )))
    }

    async fn refused(&self, access: &Secret) {
        self.0
            .lock()
            .unwrap()
            .push(access.expose_to_send().to_owned());
    }
}

// Access the plan route refuses is renewed and the same call sent once more, so
// access ended early costs no turn; refused again, the call fails.
#[tokio::test]
async fn a_call_whose_access_the_plan_route_refuses_is_sent_once_more_renewed() {
    for refusals in [1, 9] {
        let seen = std::sync::atomic::AtomicUsize::new(0);
        let server = support::Server::answering(
            move |_| {
                if seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < refusals {
                    support::Reply::new(
                        401,
                        json!({ "error": { "type": "invalid_request_error",
                                           "code": "invalid_token", "message": "expired" }}),
                        "x-request-id",
                        "req_refused",
                    )
                } else {
                    support::Reply::events(&[json!({
                        "type": "response.completed", "response": completed(json!([])),
                    })])
                }
            },
            "/v1/responses",
        )
        .await;
        let account = Arc::new(Renewing::default());
        let answered = on_account(&server.url, Arc::clone(&account) as Arc<dyn TokenSource>)
            .invoke(request())
            .await;
        let sent: Vec<String> = server
            .requests()
            .iter()
            .map(|sent| sent.headers["authorization"].clone())
            .collect();
        assert_eq!(sent, ["Bearer access-0", "Bearer access-1"]);
        let refused = account.0.lock().unwrap().clone();
        if refusals == 1 {
            answered.unwrap();
            assert_eq!(refused, ["access-0"]);
        } else {
            assert_eq!(answered.unwrap_err().class, ErrorClass::Authentication);
            assert_eq!(refused, ["access-0", "access-1"]);
        }
    }
}

// The first live sign-in, 2026-11-12: OpenAI's plan route answered `200`
// with its stream and no content type, which the adapter read as one JSON
// body and refused. A plan's answer is read however its stream is typed.
#[tokio::test]
async fn a_plan_answer_streamed_with_no_content_type_is_read() {
    let answer = completed(json!([{
        "type": "message", "id": "m", "role": "assistant", "status": "completed",
        "content": [{ "type": "output_text", "text": "three", "annotations": [] }]
    }]));
    let server = server(support::Reply::events_untyped(&[
        json!({ "type": "response.created", "sequence_number": 0 }),
        json!({ "type": "response.output_text.delta", "output_index": 0, "delta": "three" }),
        json!({ "type": "response.completed", "response": answer }),
    ]))
    .await;
    let result = adapter(&server.url, Plan::giving("access-plan"))
        .invoke(request())
        .await
        .unwrap();
    assert!(
        matches!(&result.items[0], InferenceOutputItem::AssistantText { text } if text == "three")
    );
    assert_eq!(result.usage.cost_source, Some(CostSource::Plan));
}

async fn server_with_call(namespace: &str) -> support::Server {
    server(support::Reply::new(
        200,
        completed(json!([call_in(namespace)])),
        "x-request-id",
        "req",
    ))
    .await
}

// OpenAI's errors page: a plan's limit is its own class and tells the person
// where to manage usage; a capability the plan lacks names its parameter;
// admission refusals are classified by their status.
#[tokio::test]
async fn a_plans_errors_are_classified_and_say_what_to_do() {
    let limit = |status: u16, code: &str, param: Value| {
        support::Reply::new(
            status,
            json!({ "error": { "type": "invalid_request_error", "code": code, "message": "m", "param": param } }),
            "x-request-id",
            "req_limit",
        )
    };
    for (reply, class, says) in [
        (
            limit(
                429,
                "subscription_sharing_usage_limit_exceeded",
                Value::Null,
            ),
            ErrorClass::UsageLimit,
            "https://chatgpt.com/settings/usage",
        ),
        (
            limit(
                400,
                "subscription_sharing_unsupported_capability",
                json!("tools[0]"),
            ),
            ErrorClass::UnsupportedParameter,
            "tools[0]",
        ),
        (
            limit(403, "subscription_sharing_user_not_eligible", Value::Null),
            ErrorClass::Authorization,
            "not available",
        ),
        (
            limit(401, "subscription_sharing_invalid_user", Value::Null),
            ErrorClass::Authentication,
            "oath model login",
        ),
        (
            limit(503, "subscription_sharing_usage_unavailable", Value::Null),
            ErrorClass::Overloaded,
            "could not be checked",
        ),
        (
            support::Reply::new(
                401,
                json!({ "detail": "direct permission not accepted" }),
                "x-request-id",
                "r",
            ),
            ErrorClass::Authentication,
            "direct permission not accepted",
        ),
    ] {
        let server = server(reply).await;
        let plan = Plan::giving("access-plan");
        let error = adapter(&server.url, Arc::clone(&plan))
            .invoke(request())
            .await
            .unwrap_err();
        assert_eq!(error.class, class, "{error}");
        assert!(error.to_string().contains(says), "{error}");
        // A refused access token is reported, so the next call renews it first;
        // no other failure is.
        let refused = plan.refused.lock().unwrap().clone();
        if class == ErrorClass::Authentication {
            assert_eq!(refused, vec!["access-plan".to_owned()]);
        } else {
            assert!(refused.is_empty(), "{class:?}");
        }
    }

    // The same limit arriving in a stream after it began.
    let server = server(support::Reply::events(&[
        json!({ "type": "response.output_text.delta", "output_index": 0, "delta": "par" }),
        json!({ "type": "response.failed", "response": {
            "id": "resp", "status": "failed", "output": [],
            "error": { "code": "subscription_sharing_usage_limit_exceeded", "message": "limit" },
            "usage": { "input_tokens": 10, "output_tokens": 1 }
        }}),
    ]))
    .await;
    let error = adapter(&server.url, Plan::giving("access-plan"))
        .invoke(request())
        .await
        .unwrap_err();
    assert_eq!(error.class, ErrorClass::UsageLimit);
}

// An account signed out is a credential refused, the person told to sign in,
// and nothing is sent; an issuer that could not renew it now is an outage.
#[tokio::test]
async fn an_account_without_access_sends_nothing() {
    let server = server(support::Reply::new(
        200,
        completed(json!([])),
        "x-request-id",
        "r",
    ))
    .await;
    let signed_out = adapter(
        &server.url,
        Plan::failing(TokenError::SignedOut(
            "sign in again with `oath model login --account chatgpt`".into(),
        )),
    )
    .invoke(request())
    .await
    .unwrap_err();
    assert_eq!(signed_out.class, ErrorClass::Authentication);
    assert!(signed_out.to_string().contains("oath model login"));
    assert_eq!(signed_out.billed, Billed::NotSent);
    let outage = adapter(
        &server.url,
        Plan::failing(TokenError::Unavailable("the issuer is down".into())),
    )
    .invoke(request())
    .await
    .unwrap_err();
    assert_eq!(outage.class, ErrorClass::Network);
    // A network failure, and billed nothing: it was the renewal, never the
    // call, that failed.
    assert_eq!(outage.billed, Billed::NotSent);
    assert!(server.requests().is_empty(), "nothing was sent");
}
