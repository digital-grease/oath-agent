//! The provider contract suite, deterministically, against every adapter.
//!
//! The scripted model in process, and each live adapter against a loopback
//! server speaking its wire format: one that can do what the suite asks, one
//! that answers text alone, and ones that fail. No network, no credential.
//! What `oath model probe` concludes of a real deployment, the suite
//! concludes here of each adapter's handling of one.

use std::time::Duration;

use oath_contracts::{Behaviour, Server, Wire, adapter, declared, probing};
use oath_core::context::{ContextAuthority, SemanticContext, SemanticMessage, SemanticRole};
use oath_core::ids::{ContextManifestId, InvocationId};
use oath_core::inference::{ProviderKind, ReasoningIntensity, capability};
use oath_inference::ScriptedModel;
use oath_inference::contract::{InferenceOutputItem, InferenceRequest};
use oath_inference::error::ErrorClass;
use oath_inference::probe::{self, Finding, ProbeError, mappable_reasoning};
use oath_inference::scripted::{ScriptedResponse, ScriptedTurn};
use serde_json::{Value, json};

fn finding<'r>(findings: &'r [Finding], name: &str) -> &'r Finding {
    findings
        .iter()
        .find(|f| f.capability == name)
        .unwrap_or_else(|| panic!("no finding for {name}"))
}

fn levels(provider: ProviderKind) -> Value {
    serde_json::to_value(mappable_reasoning(provider)).unwrap()
}

/// A scripted model answering each of the suite's checks as a capable
/// deployment would, in the order the suite asks them.
fn capable_script() -> ScriptedModel {
    let mut turns = vec![
        ScriptedResponse::text("READY").into_turn(),
        // The streaming checks: an answer, then a call.
        ScriptedResponse::text("READY").into_turn(),
        ScriptedResponse::tool_call("s", "contract_echo", r#"{"text":"oath"}"#).into_turn(),
        ScriptedResponse::tool_call("1", "contract_echo", r#"{"text":"oath"}"#).into_turn(),
        ScriptedResponse::tool_call("2", "contract_sum", r#"{"a":2,"b":3}"#).into_turn(),
        ScriptedResponse::text("lantern").into_turn(),
    ];
    for _ in 0..probe::STRUCTURED_REPEATS {
        turns.push(ScriptedResponse::structured(json!({ "word": "oath", "count": 3 })).into_turn());
    }
    for _ in 0..probe::REASONING_REPEATS {
        turns.push(ScriptedResponse::text("READY").into_turn());
    }
    ScriptedModel::new(turns).with_constraints(probe::probing_constraints(
        &declared(),
        ProviderKind::Scripted,
    ))
}

// A deployment that does everything the suite asks is verified for everything,
// on every adapter, each capability read back in the adapter's own wire format
// and every reasoning level its adapter maps.
#[tokio::test]
async fn every_adapter_against_a_capable_deployment_is_verified_for_everything() {
    let scripted = capable_script();
    let report = probe::run(&scripted, false).await.unwrap();
    assert!(
        report.checks.iter().all(|c| c.passed),
        "{:?}",
        report.checks
    );
    assert_eq!(
        scripted.remaining(),
        0,
        "every scripted answer was asked for"
    );
    let mut runs = vec![(ProviderKind::Scripted, report)];
    for wire in Wire::ALL {
        let server = Server::start(wire, Behaviour::Capable).await;
        let report = probe::run(probing(wire, &server.url).as_ref(), false)
            .await
            .unwrap_or_else(|e| panic!("{wire:?}: {e}"));
        assert!(
            report.checks.iter().all(|c| c.passed),
            "{wire:?}: {:#?}",
            report.checks
        );
        runs.push((wire.provider(), report));
    }
    for (provider, report) in runs {
        for name in [capability::TOOLS, capability::STRUCTURED_OUTPUT] {
            let found = finding(&report.findings, name);
            assert_eq!(found.discovered, json!(true), "{provider:?} {name}");
            assert_eq!(found.verified, Some(json!(true)), "{provider:?} {name}");
        }
        let reasoning = finding(&report.findings, capability::REASONING);
        assert_eq!(reasoning.discovered, levels(provider), "{provider:?}");
        assert_eq!(reasoning.verified, Some(levels(provider)), "{provider:?}");
    }
}

// A server that answers text alone is found without tools, a schema or a
// reasoning setting, on every wire format, each recorded absent rather than
// assumed; and it still answers text. Each tool check offers its tools, so a
// server that refuses them fails each; the first is asserted, since discovery
// reads it.
#[tokio::test]
async fn a_server_that_answers_text_alone_is_found_without_what_it_lacks() {
    for wire in Wire::ALL {
        let server = Server::start(wire, Behaviour::TextOnly).await;
        let report = probe::run(probing(wire, &server.url).as_ref(), false)
            .await
            .unwrap_or_else(|e| panic!("{wire:?}: {e}"));
        for name in [capability::TOOLS, capability::STRUCTURED_OUTPUT] {
            let found = finding(&report.findings, name);
            assert_eq!(found.discovered, json!(false), "{wire:?} {name}");
            assert_eq!(found.verified, None, "{wire:?} {name}");
        }
        let reasoning = finding(&report.findings, capability::REASONING);
        assert_eq!(reasoning.discovered, json!(["OFF"]), "{wire:?}");
        assert_eq!(reasoning.verified, Some(json!(["OFF"])), "{wire:?}");
        let failed: Vec<&str> = report
            .checks
            .iter()
            .filter(|c| !c.passed)
            .map(|c| c.name.as_str())
            .collect();
        assert!(failed.contains(&"tools.call"), "{wire:?}: {failed:?}");
        assert!(!failed.contains(&"basic"), "{wire:?}: it answers text");
    }
}

// Structured output is verified only on every one of several identical
// requests; one lucky answer is discovered, not verified.
#[tokio::test]
async fn one_lucky_schema_is_discovered_and_not_verified() {
    let mut turns = vec![
        ScriptedResponse::text("READY").into_turn(),
        // The streaming checks: an answer, then a call.
        ScriptedResponse::text("READY").into_turn(),
        ScriptedResponse::tool_call("s", "contract_echo", r#"{"text":"oath"}"#).into_turn(),
        ScriptedResponse::tool_call("1", "contract_echo", r#"{"text":"oath"}"#).into_turn(),
        ScriptedResponse::tool_call("2", "contract_sum", r#"{"a":2,"b":3}"#).into_turn(),
        ScriptedResponse::text("lantern").into_turn(),
        ScriptedResponse::structured(json!({ "word": "oath", "count": 3 })).into_turn(),
        ScriptedResponse::structured(json!({ "word": "oath", "count": 4 })).into_turn(),
    ];
    for _ in 2..probe::STRUCTURED_REPEATS {
        turns.push(ScriptedResponse::structured(json!({ "word": "oath", "count": 3 })).into_turn());
    }
    // A level answered once and not again is not verified either.
    turns.push(ScriptedResponse::text("READY").into_turn());
    turns.push(ScriptedTurn::Fail(
        oath_inference::error::ProviderError::new(
            ErrorClass::UnsupportedParameter,
            "not this time",
        ),
    ));
    let scripted = ScriptedModel::new(turns).with_constraints(probe::probing_constraints(
        &declared(),
        ProviderKind::Scripted,
    ));
    let report = probe::run(&scripted, false).await.unwrap();
    let structured = finding(&report.findings, capability::STRUCTURED_OUTPUT);
    assert_eq!(structured.discovered, json!(true));
    assert_eq!(structured.verified, None);
    assert_eq!(
        finding(&report.findings, capability::TOOLS).verified,
        Some(json!(true))
    );
    let reasoning = finding(&report.findings, capability::REASONING);
    assert_eq!(reasoning.discovered, json!(["OFF"]));
    assert_eq!(reasoning.verified, None);
}

// A run that cannot be answered concludes nothing, since a server that is down,
// slow, gone or refusing the key is no evidence of what it can do; and a basic
// answer that is not a model's concludes nothing either.
#[tokio::test]
async fn a_deployment_that_cannot_be_reached_concludes_nothing() {
    for wire in Wire::ALL {
        for behaviour in [
            Behaviour::Failing(503),
            Behaviour::Failing(401),
            Behaviour::Failing(429),
            Behaviour::Hanging,
            Behaviour::Slow(Duration::from_secs(5)),
        ] {
            let server = Server::start(wire, behaviour).await;
            let adapted = adapter(
                wire,
                &server.url,
                probe::probing_constraints(&declared(), wire.provider()),
                Duration::from_secs(1),
            );
            let concluded = probe::run(adapted.as_ref(), false).await;
            assert!(
                matches!(concluded, Err(ProbeError::Inconclusive { ref check, .. }) if check == "basic"),
                "{wire:?} {behaviour:?}: {concluded:?}"
            );
            assert_eq!(
                server.requests().len(),
                1,
                "{wire:?} {behaviour:?}: one call, then stop"
            );
        }
    }
    let empty = ScriptedModel::new(vec![ScriptedResponse::text(" ").into_turn()]);
    assert!(matches!(
        probe::run(&empty, false).await,
        Err(ProbeError::Basic(_))
    ));
}

/// A request carrying `messages`, at no reasoning.
fn request(messages: Vec<SemanticMessage>) -> InferenceRequest {
    InferenceRequest::new(
        InvocationId::generate(),
        SemanticContext::new(ContextManifestId::generate(), messages),
        ReasoningIntensity::Off,
    )
}

// Errors normalize the same way whichever wire format carried them.
#[tokio::test]
async fn errors_normalize_the_same_way_on_every_wire() {
    let ask = || {
        request(vec![SemanticMessage::text(
            SemanticRole::CurrentUser,
            ContextAuthority::CurrentUserInstruction,
            "hello",
        )])
    };
    for (behaviour, class) in [
        (Behaviour::Failing(401), ErrorClass::Authentication),
        (Behaviour::Failing(403), ErrorClass::Authorization),
        (Behaviour::Failing(429), ErrorClass::RateLimit),
        (Behaviour::Failing(500), ErrorClass::ProviderInternal),
        (Behaviour::Slow(Duration::from_secs(5)), ErrorClass::Timeout),
        (Behaviour::Hanging, ErrorClass::Network),
    ] {
        for wire in Wire::ALL {
            let server = Server::start(wire, behaviour).await;
            let adapted = adapter(wire, &server.url, declared(), Duration::from_secs(1));
            let error = adapted.invoke(ask()).await.unwrap_err();
            assert_eq!(
                error.class, class,
                "{wire:?} {behaviour:?}: {}",
                error.message
            );
        }
    }
}

// What one provider began, another continues from the host's records: every
// fragment of a context, a tool's result from a call another provider made
// among them, reaches each wire format, and the policy alone has system
// standing.
#[tokio::test]
async fn a_context_is_handed_whole_from_one_wire_to_another() {
    let context = vec![
        SemanticMessage::text(
            SemanticRole::SystemPolicy,
            ContextAuthority::AdminSystemPolicy,
            "POLICY-7f3a",
        ),
        SemanticMessage::text(
            SemanticRole::AgentContract,
            ContextAuthority::ActiveTaskState,
            "CONTRACT-91c2",
        ),
        SemanticMessage::text(
            SemanticRole::ToolObservation,
            ContextAuthority::ExternalEvidence,
            "OBSERVATION-55d0 from a call the first provider made",
        ),
        SemanticMessage::text(
            SemanticRole::CurrentUser,
            ContextAuthority::CurrentUserInstruction,
            "USER-2b8e",
        ),
    ];
    for wire in Wire::ALL {
        let server = Server::start(wire, Behaviour::Capable).await;
        adapter(wire, &server.url, declared(), Duration::from_secs(10))
            .invoke(request(context.clone()))
            .await
            .unwrap();
        let sent = server.requests().remove(0).body;
        let whole = sent.to_string();
        for marker in [
            "POLICY-7f3a",
            "CONTRACT-91c2",
            "OBSERVATION-55d0",
            "USER-2b8e",
        ] {
            assert!(whole.contains(marker), "{wire:?} lost {marker}: {whole}");
        }
        let system = match wire {
            Wire::Messages => sent["system"].to_string(),
            Wire::Responses | Wire::ResponsesPlan => sent["instructions"].to_string(),
            Wire::ChatCompletions => sent["messages"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|m| m["role"] == "system")
                .map(ToString::to_string)
                .collect(),
        };
        assert!(system.contains("POLICY-7f3a"), "{wire:?}: {system}");
        assert!(!system.contains("OBSERVATION-55d0"), "{wire:?}: {system}");
        assert!(!system.contains("USER-2b8e"), "{wire:?}: {system}");
    }
}

// A refusal stays a refusal on every adapter, an item of a completed answer,
// never an availability failure that would send the router shopping.
#[tokio::test]
async fn a_refusal_stays_a_refusal_on_every_wire() {
    // Each wire's refusal, as the adapters' own tests have it.
    for wire in Wire::ALL {
        let body = match wire {
            Wire::Messages => json!({
                "id": "msg_r", "type": "message", "role": "assistant", "model": "m",
                "content": [], "stop_reason": "refusal",
                "usage": { "input_tokens": 1, "output_tokens": 1 }
            }),
            Wire::Responses | Wire::ResponsesPlan => json!({
                "id": "resp_r", "object": "response", "status": "completed", "model": "m",
                "incomplete_details": null,
                "output": [{
                    "type": "message", "id": "msg_r", "role": "assistant", "status": "completed",
                    "content": [{ "type": "refusal", "refusal": "I can't help with that." }]
                }],
                "usage": { "input_tokens": 1, "output_tokens": 1, "total_tokens": 2 }
            }),
            Wire::ChatCompletions => json!({
                "id": "c_r", "object": "chat.completion",
                "choices": [{
                    "index": 0, "finish_reason": "stop",
                    "message": { "role": "assistant", "content": null, "refusal": "No." }
                }]
            }),
        };
        let server = oath_contracts::Server::start_with(wire, body).await;
        let result = adapter(wire, &server.url, declared(), Duration::from_secs(10))
            .invoke(request(vec![SemanticMessage::text(
                SemanticRole::CurrentUser,
                ContextAuthority::CurrentUserInstruction,
                "something it declines",
            )]))
            .await
            .unwrap_or_else(|e| panic!("{wire:?}: a refusal is an answer, not {e}"));
        assert!(
            result
                .items
                .iter()
                .any(|i| matches!(i, InferenceOutputItem::Refusal { .. })),
            "{wire:?}: {:?}",
            result.items
        );
    }
}

// A stream that ends before its answer does, or reports an error part way, ends
// in an error and never in an answer, on every wire; what it streamed before is
// not an answer.
#[tokio::test]
async fn a_stream_cut_short_or_broken_is_an_error_and_never_an_answer() {
    use futures_util::StreamExt as _;
    use oath_inference::contract::StreamEvent;
    for wire in Wire::ALL {
        for (behaviour, class) in [
            (Behaviour::StreamCut, None),
            (
                Behaviour::StreamError,
                Some(match wire {
                    Wire::Messages => ErrorClass::Overloaded,
                    _ => ErrorClass::ProviderInternal,
                }),
            ),
        ] {
            let server = Server::start(wire, behaviour).await;
            let adapter = adapter(wire, &server.url, declared(), Duration::from_secs(10));
            let request = InferenceRequest::new(
                InvocationId::generate(),
                SemanticContext::new(
                    ContextManifestId::generate(),
                    vec![SemanticMessage::text(
                        SemanticRole::CurrentUser,
                        ContextAuthority::CurrentUserInstruction,
                        "Reply with the single word READY.",
                    )],
                ),
                ReasoningIntensity::Off,
            );
            let mut stream = adapter.stream(request).await.unwrap();
            let mut answered = false;
            let mut failed = None;
            while let Some(event) = stream.next().await {
                match event {
                    Ok(StreamEvent::Completed(_)) => answered = true,
                    Ok(_) => {}
                    Err(error) => failed = Some(error),
                }
            }
            assert!(!answered, "{wire:?} {behaviour:?} answered");
            let failed = failed.unwrap_or_else(|| panic!("{wire:?} {behaviour:?} did not fail"));
            match class {
                Some(class) => assert_eq!(failed.class, class, "{wire:?}: {failed:?}"),
                None => assert_eq!(failed.class, ErrorClass::Network, "{wire:?}: {failed:?}"),
            }
        }
    }
}

// A server that ignores a request to stream and answers whole is read as an
// unstreamed answer is, and its answer still arrives as a stream: its text,
// then the answer.
#[tokio::test]
async fn a_server_that_will_not_stream_is_read_whole() {
    use futures_util::StreamExt as _;
    use oath_inference::contract::StreamEvent;
    for wire in Wire::ALL {
        let server = Server::start(wire, Behaviour::Unstreamed).await;
        let adapter = adapter(wire, &server.url, declared(), Duration::from_secs(10));
        let request = InferenceRequest::new(
            InvocationId::generate(),
            SemanticContext::new(
                ContextManifestId::generate(),
                vec![SemanticMessage::text(
                    SemanticRole::CurrentUser,
                    ContextAuthority::CurrentUserInstruction,
                    "Reply with the single word READY.",
                )],
            ),
            ReasoningIntensity::Off,
        );
        let events: Vec<_> = adapter.stream(request).await.unwrap().collect().await;
        let text: String = events
            .iter()
            .filter_map(|e| match e {
                Ok(StreamEvent::TextDelta { text }) => Some(text.as_str()),
                _ => None,
            })
            .collect();
        let Some(Ok(StreamEvent::Completed(result))) = events.last() else {
            panic!("{wire:?}: {events:?}");
        };
        assert_eq!(text, "READY", "{wire:?}");
        assert_eq!(result.text(), "READY", "{wire:?}");
        assert_eq!(
            server.requests()[0].body["stream"],
            true,
            "{wire:?} asked to stream"
        );
    }
}
