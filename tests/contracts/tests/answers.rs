//! What each adapter makes of an answer its provider cut off, a stream that
//! goes quiet, and a prompt a compatible server cut short without saying so:
//! every adapter against a loopback server writing its wire format's raw
//! answer, piece by piece, with its pauses. No network, no credential, and no
//! test waits out a production bound: each adapter is held to bounds of a
//! fraction of a second.

use std::time::{Duration, Instant};

use oath_contracts::{Ending, Frame, Server, Wire, bounded, declared};
use oath_core::context::{ContextAuthority, SemanticContext, SemanticMessage, SemanticRole};
use oath_core::ids::{ContextManifestId, InvocationId};
use oath_core::inference::{FinishReason, ProviderKind, ReasoningIntensity};
use oath_inference::ProviderAdapter;
use oath_inference::contract::{InferenceRequest, InferenceResult, StreamEvent, ToolDescriptor};
use oath_inference::error::{ErrorClass, ProviderError, StreamBound};
use oath_inference::sse::StreamBounds;
use serde_json::{Value, json};

/// Bounds a test can wait out: a fifth of a second for the first event, and
/// a little more between the answer's.
const BOUNDS: StreamBounds = StreamBounds {
    first_event: Duration::from_millis(300),
    stall: Duration::from_millis(600),
    stall_set: true,
    longest: None,
};

/// The three live wire formats, a plan's being the Responses API's.
const WIRES: [Wire; 3] = [Wire::Messages, Wire::Responses, Wire::ChatCompletions];

fn echo() -> ToolDescriptor {
    ToolDescriptor {
        name: "contract_echo".into(),
        description: "Echo a piece of text back.".into(),
        input_schema: json!({ "type": "object", "properties": { "text": { "type": "string" } } }),
    }
}

fn sum() -> ToolDescriptor {
    ToolDescriptor {
        name: "contract_sum".into(),
        description: "Add two integers.".into(),
        input_schema: json!({ "type": "object" }),
    }
}

/// A request offering `contract_echo` and `contract_sum`.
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
        ReasoningIntensity::Off,
    )
    .with_tools(vec![echo(), sum()])
}

/// What a stream delivered: its text deltas, and how it ended.
async fn streamed(
    adapter: &dyn ProviderAdapter,
    request: InferenceRequest,
) -> (Vec<String>, Result<InferenceResult, ProviderError>) {
    use futures_util::StreamExt as _;
    let mut stream = match adapter.stream(request).await {
        Ok(stream) => stream,
        Err(error) => return (Vec::new(), Err(error)),
    };
    let mut texts = Vec::new();
    while let Some(event) = stream.next().await {
        match event {
            Ok(StreamEvent::TextDelta { text }) => texts.push(text),
            Ok(StreamEvent::Completed(result)) => return (texts, Ok(*result)),
            Ok(_) => {}
            Err(error) => return (texts, Err(error)),
        }
    }
    (
        texts,
        Err(ProviderError::new(ErrorClass::Unknown, "no ending")),
    )
}

/// The answer `frames` stream to `wire`'s adapter.
async fn answer(wire: Wire, frames: Vec<Frame>) -> Result<InferenceResult, ProviderError> {
    let server = Server::start_frames(wire, "text/event-stream", frames, Ending::Close).await;
    let adapter = bounded(wire, &server.url, BOUNDS);
    streamed(adapter.as_ref(), request("go")).await.1
}

/// Whether `arguments` are one complete JSON object, the only arguments a
/// call is run with.
fn complete(arguments: &str) -> bool {
    serde_json::from_str::<serde_json::Map<String, Value>>(arguments).is_ok()
}

fn arguments(result: &InferenceResult) -> Vec<String> {
    result
        .tool_calls()
        .iter()
        .map(|call| call.arguments.clone())
        .collect()
}

// ── Each wire's raw answers ─────────────────────────────────────────────────

/// An Anthropic stream: one tool block whose input streams as `pieces`,
/// stopping for `stop`.
fn messages_call(pieces: &[&str], stop: &str) -> Vec<Frame> {
    let mut frames = vec![
        Frame::event(
            Some("message_start"),
            &json!({ "type": "message_start", "message": { "id": "msg_1", "type": "message",
                "role": "assistant", "content": [], "usage": { "input_tokens": 40, "output_tokens": 1 } } }),
        ),
        Frame::event(
            Some("content_block_start"),
            &json!({ "type": "content_block_start", "index": 0, "content_block": {
                "type": "tool_use", "id": "toolu_1", "name": "contract_echo", "input": {} } }),
        ),
    ];
    for piece in pieces {
        frames.push(Frame::event(
            Some("content_block_delta"),
            &json!({ "type": "content_block_delta", "index": 0,
                     "delta": { "type": "input_json_delta", "partial_json": piece } }),
        ));
    }
    frames.extend([
        Frame::event(
            Some("content_block_stop"),
            &json!({ "type": "content_block_stop", "index": 0 }),
        ),
        Frame::event(
            Some("message_delta"),
            &json!({ "type": "message_delta", "delta": { "stop_reason": stop },
                     "usage": { "output_tokens": 9 } }),
        ),
        Frame::event(Some("message_stop"), &json!({ "type": "message_stop" })),
    ]);
    frames
}

/// A Responses stream: one function call whose arguments stream as
/// `pieces`, its item `status`, ending `terminal` with `incomplete`.
fn responses_call(
    pieces: &[&str],
    arguments: Option<&str>,
    status: &str,
    incomplete: Option<&str>,
) -> Vec<Frame> {
    let mut item = json!({ "type": "function_call", "id": "fc_1", "call_id": "call_1",
                           "name": "contract_echo", "status": status });
    if let Some(arguments) = arguments {
        item["arguments"] = json!(arguments);
    }
    let mut frames = vec![
        Frame::event(
            Some("response.created"),
            &json!({ "type": "response.created", "response": { "id": "resp_1", "status": "in_progress" } }),
        ),
        Frame::event(
            Some("response.output_item.added"),
            &json!({ "type": "response.output_item.added", "output_index": 0, "item": {
                "type": "function_call", "id": "fc_1", "call_id": "call_1",
                "name": "contract_echo", "arguments": "" } }),
        ),
    ];
    for piece in pieces {
        frames.push(Frame::event(
            Some("response.function_call_arguments.delta"),
            &json!({ "type": "response.function_call_arguments.delta", "output_index": 0,
                     "item_id": "fc_1", "delta": piece }),
        ));
    }
    let terminal = if incomplete.is_some() {
        "response.incomplete"
    } else {
        "response.completed"
    };
    frames.push(Frame::event(
        Some(terminal),
        &json!({ "type": terminal, "response": {
            "id": "resp_1", "object": "response",
            "status": if incomplete.is_some() { "incomplete" } else { "completed" },
            "incomplete_details": incomplete.map(|reason| json!({ "reason": reason })),
            "output": [item],
            "usage": { "input_tokens": 40, "input_tokens_details": { "cached_tokens": 0 },
                       "output_tokens": 9 } } }),
    ));
    frames
}

/// One Chat Completions chunk of `delta`, finishing for `finish` where it
/// says.
fn chunk(delta: &Value, finish: Option<&str>) -> Frame {
    Frame::event(
        None,
        &json!({ "id": "chatcmpl-1", "choices": [{ "index": 0, "delta": delta, "finish_reason": finish }] }),
    )
}

/// A Chat Completions delta of one tool call's piece.
fn call_delta(call: Value) -> Value {
    json!({ "tool_calls": [call] })
}

/// A Chat Completions stream: one call whose arguments stream as `pieces`,
/// finishing for `finish`, then `[DONE]`.
fn chat_call(pieces: &[&str], finish: Option<&str>) -> Vec<Frame> {
    let mut frames = vec![
        chunk(&json!({ "role": "assistant" }), None),
        chunk(
            &call_delta(json!({ "index": 0, "id": "call_1", "type": "function",
                                "function": { "name": "contract_echo", "arguments": "" } })),
            None,
        ),
    ];
    for piece in pieces {
        frames.push(chunk(
            &call_delta(json!({ "index": 0, "function": { "arguments": piece } })),
            None,
        ));
    }
    if finish.is_some() {
        frames.push(chunk(&json!({}), finish));
    }
    frames.push(Frame::done());
    frames
}

// ──: an answer cut off ────────────────────────────────────────────────

// An answer stopped at its output limit with a call whose arguments are
// incomplete JSON says it was cut off, on every wire, and its call keeps the
// arguments as they came: never a complete object, so never run.
#[tokio::test]
async fn an_answer_cut_off_with_incomplete_arguments_says_so_on_every_wire() {
    let partial = ["{\"text\": \"oa"];
    for (wire, frames) in [
        (Wire::Messages, messages_call(&partial, "max_tokens")),
        (
            Wire::Responses,
            responses_call(
                &partial,
                Some(partial[0]),
                "incomplete",
                Some("max_output_tokens"),
            ),
        ),
        (Wire::ChatCompletions, chat_call(&partial, Some("length"))),
    ] {
        let result = answer(wire, frames).await.unwrap();
        assert_eq!(result.finish_reason, FinishReason::Length, "{wire:?}");
        let arguments = arguments(&result);
        assert_eq!(arguments, [partial[0]], "{wire:?}: kept as it came");
        assert!(!complete(&arguments[0]), "{wire:?}");
    }
}

// Empty and absent arguments under `LENGTH` are never given `{}` by any
// adapter, streamed or whole; only a call the provider finished with empty
// arguments is, its way of calling a tool that takes none.
#[tokio::test]
async fn empty_or_absent_arguments_cut_off_are_never_taken_for_an_empty_object() {
    // Streamed, empty.
    for (wire, frames) in [
        (Wire::Messages, messages_call(&[], "max_tokens")),
        (
            Wire::Responses,
            responses_call(&[], Some(""), "incomplete", Some("max_output_tokens")),
        ),
        (Wire::ChatCompletions, chat_call(&[], Some("length"))),
    ] {
        let result = answer(wire, frames).await.unwrap();
        assert_eq!(result.finish_reason, FinishReason::Length, "{wire:?}");
        assert_eq!(arguments(&result), [""], "{wire:?}: empty, cut off");
    }
    // Streamed, absent: Responses names none on its item.
    let result = answer(
        Wire::Responses,
        responses_call(&[], None, "incomplete", Some("max_output_tokens")),
    )
    .await
    .unwrap();
    assert_eq!(arguments(&result), [""], "absent, cut off");
    // Whole, absent.
    for (wire, body) in [
        (
            Wire::Messages,
            json!({ "id": "msg_1", "type": "message", "role": "assistant",
                    "content": [{ "type": "tool_use", "id": "t", "name": "contract_echo" }],
                    "stop_reason": "max_tokens", "usage": { "input_tokens": 40, "output_tokens": 9 } }),
        ),
        (
            Wire::Responses,
            json!({ "id": "resp_1", "status": "incomplete",
                    "incomplete_details": { "reason": "max_output_tokens" },
                    "output": [{ "type": "function_call", "id": "fc", "call_id": "c",
                                 "name": "contract_echo", "status": "incomplete" }],
                    "usage": { "input_tokens": 40, "output_tokens": 9 } }),
        ),
        (
            Wire::ChatCompletions,
            json!({ "id": "chatcmpl-1", "choices": [{ "index": 0, "finish_reason": "length",
                    "message": { "role": "assistant", "content": null, "tool_calls": [{
                        "id": "c", "type": "function", "function": { "name": "contract_echo" } }] } }],
                    "usage": { "prompt_tokens": 40, "completion_tokens": 9 } }),
        ),
    ] {
        let server = Server::start_with(wire, body).await;
        let adapter = bounded(wire, &server.url, BOUNDS);
        let result = adapter.invoke(request("go")).await.unwrap();
        assert_eq!(result.finish_reason, FinishReason::Length, "{wire:?}");
        assert_eq!(arguments(&result), [""], "{wire:?}: absent, whole");
    }
    // Finished, absent: never guessed at, finished or not.
    let result = answer(
        Wire::Responses,
        responses_call(&[], None, "completed", None),
    )
    .await
    .unwrap();
    assert_eq!(result.finish_reason, FinishReason::ToolCall);
    assert_eq!(arguments(&result), [""], "absent, finished");
    // Finished, empty: the one case given `{}`.
    for (wire, frames) in [
        (Wire::Messages, messages_call(&[], "tool_use")),
        (
            Wire::Responses,
            responses_call(&[], Some(""), "completed", None),
        ),
        (Wire::ChatCompletions, chat_call(&[], Some("tool_calls"))),
    ] {
        let result = answer(wire, frames).await.unwrap();
        assert_eq!(result.finish_reason, FinishReason::ToolCall, "{wire:?}");
        assert_eq!(arguments(&result), ["{}"], "{wire:?}: finished, empty");
    }
}

// A call of an answer cut off is never announced as a completed call on the
// stream, which says so only of a finished one.
#[tokio::test]
async fn a_cut_off_call_is_never_announced_completed() {
    use futures_util::StreamExt as _;
    for (finish, announced) in [("length", 0), ("tool_calls", 1)] {
        let server = Server::start_frames(
            Wire::ChatCompletions,
            "text/event-stream",
            chat_call(&["{\"text\":\"oath\"}"], Some(finish)),
            Ending::Close,
        )
        .await;
        let adapter = bounded(Wire::ChatCompletions, &server.url, BOUNDS);
        let mut stream = adapter.stream(request("go")).await.unwrap();
        let mut completed = 0;
        while let Some(event) = stream.next().await {
            if matches!(event, Ok(StreamEvent::ToolCallCompleted(_))) {
                completed += 1;
            }
        }
        assert_eq!(completed, announced, "{finish}");
    }
}

// Chat Completions reports `LENGTH` whenever its finish says so, calls or none,
// whole and streamed; never `TOOL_CALL` first.
#[tokio::test]
async fn chat_completions_length_with_calls_is_reported_length() {
    let result = answer(
        Wire::ChatCompletions,
        chat_call(&["{\"text\":\"oath\"}"], Some("length")),
    )
    .await
    .unwrap();
    assert_eq!(result.finish_reason, FinishReason::Length);
    let server = Server::start_with(
        Wire::ChatCompletions,
        json!({ "id": "chatcmpl-1", "choices": [{ "index": 0, "finish_reason": "length",
                "message": { "role": "assistant", "content": "partly", "tool_calls": [{
                    "id": "c", "type": "function",
                    "function": { "name": "contract_echo", "arguments": "{\"text\":\"oath\"}" } }] } }] }),
    )
    .await;
    let adapter = bounded(Wire::ChatCompletions, &server.url, BOUNDS);
    let whole = adapter.invoke(request("go")).await.unwrap();
    assert_eq!(whole.finish_reason, FinishReason::Length);
    assert_eq!(whole.text(), "partly");
}

// A Responses call whose status is not `completed` was not finished, whatever
// the response says around it, so the answer's finish is never `TOOL_CALL`.
#[tokio::test]
async fn a_responses_call_not_completed_is_never_a_finished_call() {
    for status in ["in_progress", "incomplete"] {
        let result = answer(
            Wire::Responses,
            responses_call(
                &["{\"text\":\"oath\"}"],
                Some("{\"text\":\"oath\"}"),
                status,
                None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(result.finish_reason, FinishReason::Unknown, "{status}");
    }
    let finished = answer(
        Wire::Responses,
        responses_call(
            &["{\"text\":\"oath\"}"],
            Some("{\"text\":\"oath\"}"),
            "completed",
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(finished.finish_reason, FinishReason::ToolCall);
}

// ──: Chat Completions' partial calls ───────────────────────────────────

// Two parallel calls whose deltas name no `index` are filed by their calls'
// ids, never merged under one.
#[tokio::test]
async fn two_parallel_calls_without_an_index_are_kept_apart_by_their_ids() {
    let result = answer(
        Wire::ChatCompletions,
        vec![
            chunk(
                &call_delta(
                    json!({ "id": "a", "function": { "name": "contract_echo", "arguments": "" } }),
                ),
                None,
            ),
            chunk(
                &call_delta(
                    json!({ "id": "b", "function": { "name": "contract_sum", "arguments": "" } }),
                ),
                None,
            ),
            chunk(
                &call_delta(json!({ "id": "a", "function": { "arguments": "{\"text\":" } })),
                None,
            ),
            chunk(
                &call_delta(json!({ "id": "b", "function": { "arguments": "{\"a\":2,\"b\":3}" } })),
                None,
            ),
            // Neither: the latest call's.
            chunk(
                &call_delta(json!({ "function": { "arguments": "" } })),
                None,
            ),
            chunk(
                &call_delta(json!({ "id": "a", "function": { "arguments": "\"oath\"}" } })),
                Some("tool_calls"),
            ),
            Frame::done(),
        ],
    )
    .await
    .unwrap();
    let calls: Vec<(String, String, String)> = result
        .tool_calls()
        .iter()
        .map(|c| (c.call_id.clone(), c.name.clone(), c.arguments.clone()))
        .collect();
    assert_eq!(
        calls,
        [
            (
                "a".into(),
                "contract_echo".into(),
                "{\"text\":\"oath\"}".into()
            ),
            (
                "b".into(),
                "contract_sum".into(),
                "{\"a\":2,\"b\":3}".into()
            ),
        ]
    );
}

// Two parallel calls whose deltas name their `index` are filed by it, however
// their deltas interleave.
#[tokio::test]
async fn two_parallel_calls_by_index_are_kept_apart_however_they_interleave() {
    let result = answer(
        Wire::ChatCompletions,
        vec![
            chunk(
                &call_delta(json!({ "index": 0, "id": "a", "function": { "name": "contract_echo", "arguments": "{\"te" } })),
                None,
            ),
            chunk(
                &call_delta(json!({ "index": 1, "id": "b", "function": { "name": "contract_sum", "arguments": "{\"a\":2," } })),
                None,
            ),
            chunk(
                &call_delta(json!({ "index": 0, "function": { "arguments": "xt\":\"oath\"}" } })),
                None,
            ),
            chunk(
                &call_delta(json!({ "index": 1, "function": { "arguments": "\"b\":3}" } })),
                Some("tool_calls"),
            ),
            Frame::done(),
        ],
    )
    .await
    .unwrap();
    assert_eq!(
        arguments(&result),
        ["{\"text\":\"oath\"}", "{\"a\":2,\"b\":3}"]
    );
}

// A call whose deltas name neither `index` nor id at first is given the id that
// arrives later, and stays one call.
#[tokio::test]
async fn a_call_without_an_index_is_given_the_id_that_arrives_after_it() {
    let result = answer(
        Wire::ChatCompletions,
        vec![
            chunk(
                &call_delta(
                    json!({ "function": { "name": "contract_echo", "arguments": "{\"text\":" } }),
                ),
                None,
            ),
            chunk(
                &call_delta(json!({ "id": "late", "function": { "arguments": "\"oath\"}" } })),
                Some("tool_calls"),
            ),
            Frame::done(),
        ],
    )
    .await
    .unwrap();
    let calls = result.tool_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].call_id, "late");
    assert_eq!(calls[0].arguments, "{\"text\":\"oath\"}");
}

// A name repeated on every delta is set once; a call whose id and name come
// after its first argument chunk is still one call; a delta naming neither
// `index` nor id is the latest call's.
#[tokio::test]
async fn a_name_is_set_once_and_a_late_id_and_name_find_their_call() {
    let named_each_time = answer(
        Wire::ChatCompletions,
        vec![
            chunk(
                &call_delta(json!({ "index": 0, "id": "c", "function": { "name": "contract_echo", "arguments": "{\"text\"" } })),
                None,
            ),
            chunk(
                &call_delta(json!({ "index": 0, "function": { "name": "contract_echo", "arguments": ":\"oath\"}" } })),
                Some("tool_calls"),
            ),
            Frame::done(),
        ],
    )
    .await
    .unwrap();
    assert_eq!(named_each_time.tool_calls()[0].name, "contract_echo");
    assert_eq!(arguments(&named_each_time), ["{\"text\":\"oath\"}"]);

    let late = answer(
        Wire::ChatCompletions,
        vec![
            chunk(
                &call_delta(json!({ "index": 0, "function": { "arguments": "{\"te" } })),
                None,
            ),
            chunk(
                &call_delta(json!({ "index": 0, "id": "c", "function": { "name": "contract_echo", "arguments": "xt\":" } })),
                None,
            ),
            chunk(
                &call_delta(json!({ "function": { "arguments": "\"oath\"}" } })),
                Some("tool_calls"),
            ),
            Frame::done(),
        ],
    )
    .await
    .unwrap();
    let calls = late.tool_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].call_id, "c");
    assert_eq!(calls[0].name, "contract_echo");
    assert_eq!(calls[0].arguments, "{\"text\":\"oath\"}");
}

// One call given a second, different name is two answers in one, and the answer
// is refused as malformed.
#[tokio::test]
async fn a_call_given_a_different_name_refuses_the_answer() {
    let refused = answer(
        Wire::ChatCompletions,
        vec![
            chunk(
                &call_delta(json!({ "index": 0, "id": "c", "function": { "name": "contract_echo", "arguments": "{" } })),
                None,
            ),
            chunk(
                &call_delta(json!({ "index": 0, "function": { "name": "contract_sum", "arguments": "}" } })),
                Some("tool_calls"),
            ),
            Frame::done(),
        ],
    )
    .await
    .unwrap_err();
    assert_eq!(refused.class, ErrorClass::Unknown);
    assert!(refused.message.contains("malformed"), "{}", refused.message);
    let two_ids = answer(
        Wire::ChatCompletions,
        vec![
            chunk(
                &call_delta(json!({ "index": 0, "id": "c", "function": { "name": "contract_echo", "arguments": "{" } })),
                None,
            ),
            chunk(
                &call_delta(json!({ "index": 0, "id": "d", "function": { "arguments": "}" } })),
                Some("tool_calls"),
            ),
            Frame::done(),
        ],
    )
    .await
    .unwrap_err();
    assert!(two_ids.message.contains("two ids"), "{}", two_ids.message);
}

// A stream that reaches `[DONE]` without a finish, a call unterminated in it,
// may have been cut anywhere: `UNKNOWN`, never `TOOL_CALL`, its arguments as
// they came.
#[tokio::test]
async fn done_without_a_finish_is_unknown_and_its_partial_call_kept_as_it_came() {
    let result = answer(Wire::ChatCompletions, chat_call(&["{\"text\": \"oa"], None))
        .await
        .unwrap();
    assert_eq!(result.finish_reason, FinishReason::Unknown);
    assert_eq!(arguments(&result), ["{\"text\": \"oa"]);
}

// `arguments: ""` for a tool that takes none, in an answer that finished, is
// `{}`, the providers' way of calling it.
#[tokio::test]
async fn empty_arguments_of_a_finished_call_are_an_empty_object() {
    for finish in ["tool_calls", "stop"] {
        let result = answer(Wire::ChatCompletions, chat_call(&[""], Some(finish)))
            .await
            .unwrap();
        assert_eq!(result.finish_reason, FinishReason::ToolCall, "{finish}");
        assert_eq!(arguments(&result), ["{}"], "{finish}");
    }
}

// A usage-only frame in the middle of a call is skipped, the call whole around
// it and the usage kept.
#[tokio::test]
async fn a_usage_only_frame_mid_call_is_skipped() {
    let mut frames = chat_call(&["{\"text\":", "\"oath\"}"], Some("tool_calls"));
    frames.insert(
        3,
        Frame::event(
            None,
            &json!({ "id": "chatcmpl-1", "choices": [],
                     "usage": { "prompt_tokens": 40, "completion_tokens": 2 } }),
        ),
    );
    let result = answer(Wire::ChatCompletions, frames).await.unwrap();
    assert_eq!(arguments(&result), ["{\"text\":\"oath\"}"]);
    assert!(result.usage.provider_reported);
    assert_eq!(result.usage.input_tokens, 40);
}

// A frame with no `choices` is read for an error, classed by the status it
// gives, and ends the answer as that error.
#[tokio::test]
async fn a_frame_with_no_choices_is_read_for_its_error() {
    for (frame, class) in [
        (
            json!({ "error": { "message": "the model crashed", "code": 503 } }),
            ErrorClass::Overloaded,
        ),
        (
            json!({ "object": "error", "message": "This model's maximum context length is 4096 tokens",
                    "type": "BadRequestError", "code": 400 }),
            ErrorClass::ContextOverflow,
        ),
        (
            json!({ "message": "internal failure", "status": 500 }),
            ErrorClass::ProviderInternal,
        ),
    ] {
        let mut frames = chat_call(&["{\"text\":"], None);
        frames.insert(3, Frame::event(None, &frame));
        let error = answer(Wire::ChatCompletions, frames).await.unwrap_err();
        assert_eq!(error.class, class, "{frame}: {}", error.message);
    }
}

// ──: a stalled stream ─────────────────────────────────────────────────

/// What `frames`, then a server that says nothing more, stream to `wire`'s
/// adapter under [`BOUNDS`], and how long it took.
async fn quiet(wire: Wire, frames: Vec<Frame>) -> (Vec<String>, ProviderError, Duration) {
    let server = Server::start_frames(wire, "text/event-stream", frames, Ending::Hold).await;
    let adapter = bounded(wire, &server.url, BOUNDS);
    let began = Instant::now();
    let (texts, ended) = streamed(adapter.as_ref(), request("go")).await;
    let error = ended.expect_err("a quiet stream is no answer");
    (texts, error, began.elapsed())
}

// A head and then nothing ends at the first-event bound on every adapter,
// `TIMEOUT`, saying which bound, far before the call's deadline.
#[tokio::test]
async fn a_head_then_nothing_ends_at_the_first_event_bound_on_every_adapter() {
    for wire in WIRES {
        let (texts, error, took) = quiet(wire, Vec::new()).await;
        assert!(texts.is_empty());
        assert_eq!(error.class, ErrorClass::Timeout, "{wire:?}");
        assert_eq!(error.stalled, Some(StreamBound::FirstEvent), "{wire:?}");
        assert!(
            error.message.contains("300ms"),
            "{wire:?}: {}",
            error.message
        );
        assert!(took >= BOUNDS.first_event, "{wire:?}: {took:?}");
        assert!(took < Duration::from_secs(5), "{wire:?}: {took:?}");
    }
}

// Comments and `ping` events keep a connection alive and carry nothing of the
// answer, so a stream of them alone ends at the stall bound on every adapter.
#[tokio::test]
async fn comments_and_pings_alone_end_at_the_stall_bound_on_every_adapter() {
    for wire in WIRES {
        let mut frames = Vec::new();
        for _ in 0..40 {
            frames.push(Frame::comment());
            frames.push(Frame::Wait(Duration::from_millis(50)));
            if wire == Wire::Messages {
                frames.push(Frame::event(Some("ping"), &json!({ "type": "ping" })));
                frames.push(Frame::Wait(Duration::from_millis(50)));
            }
        }
        let (texts, error, took) = quiet(wire, frames).await;
        assert!(texts.is_empty(), "{wire:?}");
        assert_eq!(
            error.stalled,
            Some(StreamBound::Stall),
            "{wire:?}: {}",
            error.message
        );
        assert!(took >= BOUNDS.stall, "{wire:?}: {took:?}");
        assert!(took < Duration::from_secs(5), "{wire:?}: {took:?}");
    }
}

// A stall after text has begun ends the stream at the stall bound on every
// adapter; the text it sent was the stream's, and the call ends in the error,
// never an answer.
#[tokio::test]
async fn a_stall_after_text_is_a_timeout_and_never_an_answer_on_every_adapter() {
    for (wire, frames) in [
        (
            Wire::Messages,
            vec![
                Frame::event(
                    Some("message_start"),
                    &json!({ "type": "message_start", "message": { "id": "m", "type": "message",
                        "role": "assistant", "content": [], "usage": { "input_tokens": 4 } } }),
                ),
                Frame::event(
                    Some("content_block_start"),
                    &json!({ "type": "content_block_start", "index": 0,
                             "content_block": { "type": "text", "text": "" } }),
                ),
                Frame::event(
                    Some("content_block_delta"),
                    &json!({ "type": "content_block_delta", "index": 0,
                             "delta": { "type": "text_delta", "text": "Hel" } }),
                ),
                Frame::event(
                    Some("content_block_delta"),
                    &json!({ "type": "content_block_delta", "index": 0,
                             "delta": { "type": "text_delta", "text": "lo" } }),
                ),
            ],
        ),
        (
            Wire::Responses,
            vec![
                Frame::event(
                    Some("response.created"),
                    &json!({ "type": "response.created", "response": { "id": "r" } }),
                ),
                Frame::event(
                    Some("response.output_text.delta"),
                    &json!({ "type": "response.output_text.delta", "output_index": 0, "delta": "Hel" }),
                ),
                Frame::event(
                    Some("response.output_text.delta"),
                    &json!({ "type": "response.output_text.delta", "output_index": 0, "delta": "lo" }),
                ),
            ],
        ),
        (
            Wire::ChatCompletions,
            vec![
                chunk(&json!({ "content": "Hel" }), None),
                chunk(&json!({ "content": "lo" }), None),
            ],
        ),
    ] {
        let (texts, error, _) = quiet(wire, frames).await;
        assert_eq!(texts, ["Hel", "lo"], "{wire:?}");
        assert_eq!(error.class, ErrorClass::Timeout, "{wire:?}");
        assert_eq!(error.stalled, Some(StreamBound::Stall), "{wire:?}");
        assert!(
            error.message.contains("600ms"),
            "{wire:?}: {}",
            error.message
        );
    }
}

// ──: a prompt a compatible server cut short ─────────────────────────────

/// A request the host estimates above the small-prompt exemption, whatever
/// the server's tokenizer counts.
fn long_request() -> InferenceRequest {
    request(&"the river ran on past the mill and the fields. ".repeat(600))
}

// A server that keeps only the end of a long prompt, reporting the small count
// it kept, is judged to have overflowed without saying so, the window it served
// what it reported; one reporting a count within the estimate's tolerance is
// not.
#[tokio::test]
async fn a_server_dropping_the_front_is_judged_and_one_within_tolerance_is_not() {
    use oath_inference::health::silent_overflow;
    let dropping = Server::start_window(1_000).await;
    let adapter = bounded(Wire::ChatCompletions, &dropping.url, BOUNDS);
    let request = long_request();
    let estimated = adapter.estimate_input_tokens(&request).unwrap();
    assert!(estimated > oath_inference::health::SILENT_OVERFLOW_MIN_ESTIMATE);
    let result = adapter.invoke(request.clone()).await.unwrap();
    assert_eq!(
        silent_overflow(ProviderKind::OpenaiCompatible, estimated, &result.usage),
        Some(1_000)
    );

    let whole = Server::start_window(1_000_000).await;
    let adapter = bounded(Wire::ChatCompletions, &whole.url, BOUNDS);
    let result = adapter.invoke(request).await.unwrap();
    assert!(result.usage.provider_reported);
    assert_eq!(
        silent_overflow(ProviderKind::OpenaiCompatible, estimated, &result.usage),
        None,
        "a tokenizer counting fewer than the estimate is within its tolerance"
    );
}

// Anthropic and Responses refuse an overlong prompt rather than cut it, and a
// small count from either is never judged.
#[tokio::test]
async fn anthropic_and_responses_are_not_judged_for_a_small_count() {
    use oath_inference::health::silent_overflow;
    for (wire, body) in [
        (
            Wire::Messages,
            json!({ "id": "m", "type": "message", "role": "assistant",
                    "content": [{ "type": "text", "text": "ok" }], "stop_reason": "end_turn",
                    "usage": { "input_tokens": 10, "output_tokens": 1 } }),
        ),
        (
            Wire::Responses,
            json!({ "id": "r", "status": "completed", "output": [{ "type": "message", "id": "m",
                    "role": "assistant", "content": [{ "type": "output_text", "text": "ok" }] }],
                    "usage": { "input_tokens": 10, "output_tokens": 1 } }),
        ),
    ] {
        let server = Server::start_with(wire, body).await;
        let adapter = bounded(wire, &server.url, BOUNDS);
        let request = long_request();
        let estimated = adapter.estimate_input_tokens(&request).unwrap();
        let result = adapter.invoke(request).await.unwrap();
        assert_eq!(
            silent_overflow(adapter.provider_kind(), estimated, &result.usage),
            None,
            "{wire:?}"
        );
    }
}

// The window probe finds a front-dropping server's window, the word at its
// prompt's front lost and the count it reported what it serves, and a server
// serving its declared window passes.
#[tokio::test]
async fn the_window_probe_finds_a_front_dropping_servers_window() {
    let dropping = Server::start_window(2_000).await;
    let adapter = bounded(Wire::ChatCompletions, &dropping.url, BOUNDS);
    let found = oath_inference::probe::window(adapter.as_ref(), false)
        .await
        .unwrap();
    assert_eq!(found.declared, declared().context_limit);
    assert!(!found.sentinel_returned);
    assert_eq!(found.served(), Some(2_000));
    assert!(found.sent > 2_000 && found.sent < found.declared);
    let sent = dropping.requests();
    assert_eq!(sent.len(), 1, "one call, asked only now");
    assert!(
        sent[0].body["messages"][0]["content"]
            .as_str()
            .is_some_and(|front| front.contains(oath_inference::probe::WINDOW_SENTINEL)),
        "the word is at the prompt's very front"
    );

    let whole = Server::start_window(1_000_000).await;
    let adapter = bounded(Wire::ChatCompletions, &whole.url, BOUNDS);
    let found = oath_inference::probe::window(adapter.as_ref(), false)
        .await
        .unwrap();
    assert!(found.sentinel_returned);
    assert_eq!(found.served(), None);
}

// A window call answered with nothing concludes nothing, rather than being read
// as a server that lost the word from its prompt's front and serves only the
// count it reported.
#[tokio::test]
async fn a_window_call_answered_with_nothing_concludes_nothing() {
    let empty = Server::start_with(
        Wire::ChatCompletions,
        json!({ "id": "c", "object": "chat.completion",
                "choices": [{ "index": 0, "message": { "role": "assistant", "content": "" },
                              "finish_reason": "stop" }],
                "usage": { "prompt_tokens": 2_000, "completion_tokens": 0, "total_tokens": 2_000 } }),
    )
    .await;
    let adapter = bounded(Wire::ChatCompletions, &empty.url, BOUNDS);
    let concluded = oath_inference::probe::window(adapter.as_ref(), false).await;
    assert!(
        matches!(
            &concluded,
            Err(oath_inference::probe::ProbeError::Inconclusive { check, .. }) if check == "window"
        ),
        "{concluded:?}"
    );
}
