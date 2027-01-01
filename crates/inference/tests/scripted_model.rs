//! Tests for the deterministic scripted model.
//!
//! These double as a demonstration of what a later agent-loop test can rely on:
//! a model that answers identically every run, and that can be made to fail in
//! ways a live provider will not reliably reproduce on demand.

use futures_util::StreamExt;

use oath_core::context::{ContextAuthority, SemanticRole};
use oath_core::ids::{ContextManifestId, InvocationId, RouteDecisionId};
use oath_core::inference::{FinishReason, Modality, ProviderStateRef, ReasoningIntensity, Usage};
use oath_inference::contract::{
    InferenceOutputItem, InferenceRequest, ModelConstraints, ProviderAdapter, SemanticContext,
    SemanticMessage, StreamEvent, ToolDescriptor,
};
use oath_inference::error::{Billed, ErrorClass, ProviderError, Retryability};
use oath_inference::scripted::{ScriptedModel, ScriptedResponse, ScriptedTurn};

fn request(text: &str) -> InferenceRequest {
    InferenceRequest::new(
        InvocationId::generate(),
        SemanticContext::new(
            ContextManifestId::generate(),
            vec![SemanticMessage::text(
                SemanticRole::CurrentUser,
                ContextAuthority::CurrentUserInstruction,
                text,
            )],
        ),
        ReasoningIntensity::Medium,
    )
}

/// A response in which the model declines *inside* output it still returns.
///
/// Spelled out rather than built from a constructor because `ScriptedResponse`
/// offers none: `Refusal` is the variant added, and a test that has to name
/// every field is a test that notices when the shape changes again.
fn declines_in_response(message: &str) -> ScriptedResponse {
    ScriptedResponse {
        items: vec![InferenceOutputItem::Refusal {
            message: message.to_owned(),
            category: None,
        }],
        finish_reason: FinishReason::Refusal,
        usage: Usage::default(),
        provider_state: None,
        reasoning_state: None,
        provider_request_id: None,
        provider_response_id: None,
        goes_on: false,
        found: None,
    }
}

#[tokio::test]
async fn the_same_script_produces_the_same_answer_every_run() {
    // The whole point: an agent-loop test asserts on the runtime, not on a
    // model's mood.
    for _ in 0..3 {
        let model = ScriptedModel::answering("forty two");
        let response = model.invoke(request("what is the answer?")).await.unwrap();
        assert_eq!(response.text(), "forty two");
        assert_eq!(response.finish_reason, FinishReason::Stop);
        assert_eq!(
            response.usage.input_tokens, 4,
            "19 characters at 4 chars/token"
        );
        assert!(response.usage.provider_reported);
    }
}

#[tokio::test]
async fn turns_are_consumed_in_order() {
    let model = ScriptedModel::new(vec![
        ScriptedResponse::tool_call("call_1", "inspect.file", r#"{"path":"a.rs"}"#).into_turn(),
        ScriptedResponse::text("a.rs looks fine").into_turn(),
    ]);

    let first = model.invoke(request("look at a.rs")).await.unwrap();
    assert_eq!(first.finish_reason, FinishReason::ToolCall);
    assert_eq!(first.tool_calls().len(), 1);
    assert_eq!(first.tool_calls()[0].name, "inspect.file");

    let second = model.invoke(request("and?")).await.unwrap();
    assert_eq!(second.text(), "a.rs looks fine");
    assert_eq!(model.remaining(), 0);
}

#[tokio::test]
async fn an_unplanned_extra_call_fails_loudly() {
    // A silent default answer would let a runtime bug (an extra model call)
    // pass a test that only checks the final output.
    let model = ScriptedModel::answering("only once");
    model.invoke(request("go")).await.unwrap();

    let err = model.invoke(request("again")).await.unwrap_err();
    assert_eq!(err.class, ErrorClass::InvalidRequest);
    assert!(err.message.contains("ran out of turns"));
    // No provider was asked: nothing was billed.
    assert_eq!(err.billed, Billed::NotSent);
}

#[tokio::test]
async fn every_error_class_can_be_provoked_on_demand() {
    // Provoking a rate limit or a refusal against a live provider is
    // unreliable; the fallback paths would otherwise go untested.
    for class in [
        ErrorClass::RateLimit,
        ErrorClass::Overloaded,
        ErrorClass::Authentication,
        ErrorClass::ContextOverflow,
        ErrorClass::SafetyRefusal,
        ErrorClass::Network,
    ] {
        let model = ScriptedModel::new(vec![ScriptedTurn::Fail(
            ProviderError::new(class, "scripted failure").with_retry_after_ms(250),
        )]);
        let err = model.invoke(request("go")).await.unwrap_err();
        assert_eq!(err.class, class);
        assert_eq!(err.retry_after_ms, Some(250));
    }
}

#[tokio::test]
async fn a_refusal_is_terminal_rather_than_an_availability_failure() {
    // A safety refusal must not send the router shopping for a model that will
    // comply.
    let model = ScriptedModel::new(vec![ScriptedTurn::Fail(ProviderError::new(
        ErrorClass::SafetyRefusal,
        "declined",
    ))]);
    let err = model
        .invoke(request("do something disallowed"))
        .await
        .unwrap_err();
    assert!(err.class.is_refusal());
    assert_eq!(err.retryability(), Retryability::Terminal);
    assert_ne!(err.retryability(), Retryability::TryAnotherDeployment);
}

#[tokio::test]
async fn a_refusal_inside_a_response_is_not_a_refused_call() {
    // A provider may decline *within* a response it still returns. That
    // declining is an `InferenceOutputItem::Refusal` on a successful call, not
    // an `ErrorClass::SafetyRefusal` failure, and the loop must be able to tell
    // them apart: one is a result with a finish reason and usage to record, the
    // other is a call that produced nothing at all. Both are refusals, so
    // neither may be routed around.
    let in_response = ScriptedModel::new(vec![
        declines_in_response("I can't help with that").into_turn(),
    ]);
    let response = in_response
        .invoke(request("do something disallowed"))
        .await
        .expect("declining inside a response is still a response, not a failed call");

    assert_eq!(response.finish_reason, FinishReason::Refusal);
    assert!(matches!(
        response.items[0],
        InferenceOutputItem::Refusal { .. }
    ));
    assert_eq!(
        response.text(),
        "",
        "a refusal is not assistant text the loop may act on"
    );
    assert!(
        response.tool_calls().is_empty(),
        "a declining model asked for nothing"
    );
    assert!(
        response.usage.output_tokens > 0,
        "a declined response is still generated output the budget must account for"
    );

    // The same verdict expressed as a failed call: a class, and nothing to
    // record against the invocation.
    let refused_call = ScriptedModel::new(vec![ScriptedTurn::Fail(ProviderError::new(
        ErrorClass::SafetyRefusal,
        "declined",
    ))]);
    let err = refused_call
        .invoke(request("do something disallowed"))
        .await
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::SafetyRefusal);

    // The two agree on the one thing — a refusal is an answer, not an outage —
    // and disagree on everything else.
    assert!(err.class.is_refusal());
    assert_eq!(err.retryability(), Retryability::Terminal);
    assert_ne!(response.finish_reason, FinishReason::Error);
}

#[tokio::test]
async fn a_streamed_refusal_completes_where_a_refused_call_never_opens() {
    // The same distinction on the streaming path. A refusal has no delta
    // sequence, but it still ends in a completion: a stream that ended in an
    // error instead would tell the loop the call failed, which is a different
    // fact about the world and drives different handling.
    let in_response = ScriptedModel::new(vec![
        declines_in_response("policy forbids that").into_turn(),
    ]);
    let mut events = in_response.stream(request("go")).await.unwrap();
    let mut deltas = 0;
    let mut completion = None;
    let mut errored = false;
    while let Some(event) = events.next().await {
        match event {
            Ok(StreamEvent::TextDelta { .. }) => deltas += 1,
            Ok(StreamEvent::Completed(response)) => completion = Some(*response),
            Ok(_) => {}
            Err(_) => errored = true,
        }
    }
    assert_eq!(deltas, 0, "a refusal is not text to render as it arrives");
    assert!(!errored, "declining is not a stream failure");
    let completion = completion.expect("a declined response is still a completion");
    assert!(matches!(
        completion.items[0],
        InferenceOutputItem::Refusal { .. }
    ));
    assert_eq!(completion.finish_reason, FinishReason::Refusal);

    // A refused *call* never yields a stream to read at all.
    let refused_call = ScriptedModel::new(vec![ScriptedTurn::Fail(ProviderError::new(
        ErrorClass::SafetyRefusal,
        "declined",
    ))]);
    // (`InferenceStream` is not `Debug`, so the error is matched out rather
    // than unwrapped.)
    let Err(err) = refused_call.stream(request("go")).await else {
        panic!("a refused call must not hand back a stream to read");
    };
    assert_eq!(err.class, ErrorClass::SafetyRefusal);
}

#[tokio::test]
async fn an_unsupported_reasoning_level_is_rejected_not_approximated() {
    // Unsupported levels are not silently invented.
    let model = ScriptedModel::answering("unused").with_constraints(ModelConstraints {
        context_limit: 1_000,
        output_limit: 100,
        supported_modalities: vec![Modality::Text],
        supported_reasoning: vec![ReasoningIntensity::Off],
        supports_tools: false,
        supports_structured_output: false,
        image_long_edge: None,
    });

    let mut req = request("think hard");
    req.reasoning = ReasoningIntensity::Max;
    let err = model.invoke(req).await.unwrap_err();
    assert_eq!(err.class, ErrorClass::UnsupportedParameter);
    assert_eq!(
        model.remaining(),
        1,
        "a rejected request consumes no scripted turn"
    );
    // Refused as a real adapter refuses it, before anything is sent.
    assert_eq!(err.billed, Billed::NotSent);
}

#[tokio::test]
async fn context_overflow_is_reported_before_the_script_is_consulted() {
    let model = ScriptedModel::answering("unused").with_constraints(ModelConstraints {
        context_limit: 4,
        output_limit: 100,
        supported_modalities: vec![Modality::Text],
        supported_reasoning: vec![ReasoningIntensity::Medium],
        supports_tools: true,
        supports_structured_output: true,
        image_long_edge: None,
    });

    let err = model.invoke(request(&"x".repeat(400))).await.unwrap_err();
    assert_eq!(err.class, ErrorClass::ContextOverflow);
    assert!(err.class.prefers_compaction_over_rerouting());
}

#[tokio::test]
async fn an_unsupported_modality_is_refused() {
    let model = ScriptedModel::answering("unused");
    let mut req = request("describe this");
    req.context.messages[0]
        .attachments
        .push(oath_inference::contract::Attachment {
            artifact_id: oath_core::ids::ArtifactId::generate(),
            modality: Modality::Audio,
            mime_type: "audio/wav".into(),
            sensitivity: oath_core::sensitivity::Sensitivity::Normal,
            shown_by_yes: false,
            pixels: None,
            closely: false,
            whole: None,
        });
    let err = model.invoke(req).await.unwrap_err();
    assert_eq!(err.class, ErrorClass::UnsupportedParameter);
}

#[tokio::test]
async fn tools_and_schemas_are_rejected_when_unsupported() {
    let model = ScriptedModel::answering("unused").with_constraints(ModelConstraints {
        context_limit: 1_000,
        output_limit: 100,
        supported_modalities: vec![Modality::Text],
        supported_reasoning: vec![ReasoningIntensity::Medium],
        supports_tools: false,
        supports_structured_output: false,
        image_long_edge: None,
    });

    let with_tools = request("go").with_tools(vec![ToolDescriptor {
        name: "patch".into(),
        description: "apply a patch".into(),
        input_schema: serde_json::json!({"type": "object"}),
    }]);
    assert_eq!(
        model.invoke(with_tools).await.unwrap_err().class,
        ErrorClass::InvalidToolSchema
    );

    let with_schema = request("go").with_output_schema(serde_json::json!({"type": "object"}));
    assert_eq!(
        model.invoke(with_schema).await.unwrap_err().class,
        ErrorClass::UnsupportedParameter
    );
}

#[tokio::test]
async fn streaming_and_non_streaming_agree_on_the_completion() {
    // Deltas are transient, the completion is durable. They must describe the
    // same answer or a test could pass on one path and fail on the other.
    let script =
        || vec![ScriptedResponse::text("hello there, this is a longer answer").into_turn()];

    let direct = ScriptedModel::new(script())
        .invoke(request("hi"))
        .await
        .unwrap();

    let streaming = ScriptedModel::new(script());
    let mut events = streaming.stream(request("hi")).await.unwrap();
    let mut text = String::new();
    let mut completion = None;
    let mut saw_usage = false;
    while let Some(event) = events.next().await {
        match event.unwrap() {
            StreamEvent::TextDelta { text: delta } => text.push_str(&delta),
            StreamEvent::UsageUpdate(_) => saw_usage = true,
            StreamEvent::Completed(response) => completion = Some(*response),
            _ => {}
        }
    }

    let completion = completion.expect("a stream always ends with a completion");
    assert_eq!(text, direct.text());
    assert_eq!(completion.text(), direct.text());
    assert_eq!(completion.usage, direct.usage);
    assert!(saw_usage);
}

#[tokio::test]
async fn a_streamed_tool_call_completes_before_the_stream_does() {
    let model = ScriptedModel::new(vec![
        ScriptedResponse::tool_call("c1", "exec", "{}").into_turn(),
    ]);
    let mut events = model.stream(request("run the tests")).await.unwrap();

    let mut completed_call = None;
    let mut finished = false;
    while let Some(event) = events.next().await {
        match event.unwrap() {
            StreamEvent::ToolCallCompleted(call) => completed_call = Some(call),
            StreamEvent::Completed(_) => {
                assert!(
                    completed_call.is_some(),
                    "the call completes before the stream does"
                );
                finished = true;
            }
            _ => {}
        }
    }
    assert!(finished);
    assert_eq!(completed_call.unwrap().name, "exec");
}

#[tokio::test]
async fn the_stream_is_byte_identical_across_runs() {
    let render = || async {
        let model = ScriptedModel::new(vec![
            ScriptedResponse::text("deterministic output that is long enough to be chunked")
                .into_turn(),
        ]);
        let mut events = model.stream(request("go")).await.unwrap();
        let mut deltas = Vec::new();
        while let Some(event) = events.next().await {
            if let StreamEvent::TextDelta { text } = event.unwrap() {
                deltas.push(text);
            }
        }
        deltas
    };
    assert_eq!(render().await, render().await);
}

#[tokio::test]
async fn requests_are_recorded_for_assertions() {
    let model = ScriptedModel::new(vec![
        ScriptedResponse::text("one").into_turn(),
        ScriptedResponse::text("two").into_turn(),
    ]);
    let route = RouteDecisionId::generate();

    model.invoke(request("first")).await.unwrap();
    let mut second = request("second").with_tools(vec![ToolDescriptor {
        name: "inspect.file".into(),
        description: "read a file".into(),
        input_schema: serde_json::json!({}),
    }]);
    second.provider_state = Some(ProviderStateRef {
        route_decision_id: route,
        handle: "resp_1".into(),
    });
    model.invoke(second).await.unwrap();

    let recorded = model.invocations();
    assert_eq!(recorded.len(), 2);
    assert!(!recorded[0].had_provider_state);
    assert!(recorded[1].had_provider_state);
    assert_eq!(recorded[1].tool_names, vec!["inspect.file"]);
    assert_eq!(recorded[1].reasoning, ReasoningIntensity::Medium);
}

#[tokio::test]
async fn continuation_state_is_optional_in_both_directions() {
    // A route may hand one back, and the runtime must work identically without
    // one.
    let route = RouteDecisionId::generate();
    let stateful = ScriptedModel::new(vec![
        ScriptedResponse::text("with state")
            .with_provider_state(ProviderStateRef {
                route_decision_id: route,
                handle: "resp_9".into(),
            })
            .into_turn(),
    ]);
    let with_state = stateful.invoke(request("go")).await.unwrap();
    assert_eq!(
        with_state
            .provider_state
            .as_ref()
            .unwrap()
            .route_decision_id,
        route
    );

    let stateless = ScriptedModel::answering("with state");
    let without = stateless.invoke(request("go")).await.unwrap();
    assert!(without.provider_state.is_none());
    assert_eq!(
        without.text(),
        with_state.text(),
        "the answer does not depend on the handle"
    );
}

#[tokio::test]
async fn provider_identifiers_are_reported_without_being_relied_on() {
    // Gave `InferenceResult` the provider's own request and response ids, for
    // support and diagnostics only. Like continuation state they are optional in
    // both directions: present when the provider supplies them, absent when it
    // does not, and never something the answer depends on.
    let reported = ScriptedModel::new(vec![
        ScriptedResponse {
            provider_request_id: Some("req_abc".to_owned()),
            provider_response_id: Some("resp_abc".to_owned()),
            ..ScriptedResponse::text("same answer either way")
        }
        .into_turn(),
    ]);
    let with_ids = reported.invoke(request("go")).await.unwrap();
    assert_eq!(with_ids.provider_request_id.as_deref(), Some("req_abc"));
    assert_eq!(with_ids.provider_response_id.as_deref(), Some("resp_abc"));

    let silent = ScriptedModel::answering("same answer either way");
    let without_ids = silent.invoke(request("go")).await.unwrap();
    assert!(without_ids.provider_request_id.is_none());
    assert!(without_ids.provider_response_id.is_none());
    assert_eq!(
        without_ids.text(),
        with_ids.text(),
        "the answer does not depend on the provider's own identifiers"
    );
    assert_eq!(without_ids.usage, with_ids.usage);
}

#[tokio::test]
async fn cancellation_is_recorded() {
    let model = ScriptedModel::answering("unused");
    let invocation = InvocationId::generate();
    model.cancel(invocation).await.unwrap();
    assert_eq!(model.cancellations(), vec![invocation]);
}

#[tokio::test]
async fn a_scripted_usage_overrides_the_estimate() {
    let usage = Usage {
        input_tokens: 111,
        output_tokens: 222,
        cost_micros: Some(5),
        ..Usage::default()
    };
    let model = ScriptedModel::new(vec![
        ScriptedResponse::text("x").with_usage(usage).into_turn(),
    ]);
    let response = model.invoke(request("go")).await.unwrap();
    assert_eq!(response.usage, usage);
}

#[tokio::test]
async fn structured_output_round_trips() {
    let model = ScriptedModel::new(vec![
        ScriptedResponse::structured(serde_json::json!({"verdict": "ok", "count": 3})).into_turn(),
    ]);
    let response = model
        .invoke(request("classify").with_output_schema(serde_json::json!({"type": "object"})))
        .await
        .unwrap();
    match &response.items[0] {
        InferenceOutputItem::StructuredOutput { value } => assert_eq!(value["count"], 3),
        other => panic!("expected structured output, got {other:?}"),
    }
}

#[tokio::test]
async fn the_context_a_model_was_given_is_recoverable() {
    // The loop must put a tool result back into the next request with its role
    // and authority intact (53-context-rendering). A message count cannot
    // express that; the messages can.
    let model = ScriptedModel::answering("done");
    let mut req = request("what does a.rs contain?");
    req.context.messages.push(SemanticMessage::text(
        SemanticRole::ToolObservation,
        ContextAuthority::ExternalEvidence,
        "fn main() {}",
    ));
    model.invoke(req).await.unwrap();

    let recorded = &model.invocations()[0];
    assert_eq!(recorded.context.messages.len(), 2);
    assert!(recorded.context.messages[1].content.contains("fn main"));
    assert_eq!(
        recorded.context.messages[1].role,
        SemanticRole::ToolObservation
    );
    assert_eq!(
        recorded.context.messages[1].authority,
        ContextAuthority::ExternalEvidence,
        "a tool observation must not arrive as a directive"
    );
    assert!(!recorded.context.messages[1].authority.is_directive());
}

#[tokio::test]
async fn a_stream_can_end_in_an_error_rather_than_a_completion() {
    // Provider abstraction: partial output is not treated as final. A double
    // that can only ever end in Completed cannot express that.
    let model = ScriptedModel::new(vec![
        ScriptedResponse::text("here is the first part of the ans")
            .then_fail(ProviderError::new(ErrorClass::Network, "connection reset")),
    ]);

    let mut events = model.stream(request("go")).await.unwrap();
    let mut text = String::new();
    let mut ended_with_error = None;
    let mut completed = false;
    while let Some(event) = events.next().await {
        match event {
            Ok(StreamEvent::TextDelta { text: delta }) => text.push_str(&delta),
            Ok(StreamEvent::Completed(_)) => completed = true,
            Ok(_) => {}
            Err(e) => ended_with_error = Some(e),
        }
    }

    assert!(!text.is_empty(), "the partial output was delivered");
    assert!(!completed, "a failed stream must not report a completion");
    assert_eq!(ended_with_error.unwrap().class, ErrorClass::Network);
}

#[tokio::test]
async fn cancelling_truncates_the_stream() {
    // A cancelled stream must be distinguishable from a completed one, or the
    // loop cannot honour "partial output is not final".
    let model = ScriptedModel::new(vec![ScriptedResponse::text("word ".repeat(40)).into_turn()]);
    let req = request("go");
    let invocation = req.invocation_id;

    let mut events = model.stream(req).await.unwrap();
    let first = events.next().await.expect("at least one delta arrives");
    assert!(matches!(first, Ok(StreamEvent::TextDelta { .. })));

    model.cancel(invocation).await.unwrap();

    let mut completed = false;
    let mut remaining = 0;
    while let Some(event) = events.next().await {
        remaining += 1;
        if matches!(event, Ok(StreamEvent::Completed(_))) {
            completed = true;
        }
    }
    assert_eq!(remaining, 0, "a cancelled stream yields nothing further");
    assert!(!completed, "a cancelled stream never reports a completion");
    assert_eq!(model.cancellations(), vec![invocation]);
}
