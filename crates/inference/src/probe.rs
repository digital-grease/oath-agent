//! The provider contract suite's checks, run against any adapter.
//!
//! One suite, two callers. `tests/contracts/` runs it deterministically
//! against every adapter, each new one against a loopback server speaking
//! its wire format, and live where a credential is given; `oath model probe`
//! runs it against a configured deployment and records what it found. So
//! that both run the same checks, they are written here, against
//! [`ProviderAdapter`], and know nothing of where the adapter goes.
//!
//! # What a run concludes
//!
//! A run begins with a basic call. Whatever else it finds says nothing if
//! that cannot be answered, so a run whose basic call fails, or any of whose
//! calls fails for availability, its credential or a cause it cannot read,
//! concludes nothing: [`ProbeError`], and the caller records nothing. A
//! server that is down is not evidence that it cannot call tools.
//!
//! Nor is an answer with nothing in it: a call the provider finished with no
//! text, no tool call, no structured output and no refusal. It answers no
//! check, so a run meeting one concludes nothing as it would for a server
//! that is down, and what earlier runs found stands; a wrong answer still
//! fails its check. A plan route was seen to answer so to most of one run's
//! requests offering a tool while it answered the rest, and one such answer
//! had been taken as the deployment not calling tools, which routed every
//! turn offering one away from it.
//!
//! Otherwise each capability is concluded from its checks, every one of them
//! mandatory:
//!
//! - **discovered**, what the deployment was seen to do, recorded both ways:
//!   a capability found absent narrows what an operator declared, since a
//!   claim is not a verification;
//! - **verified**, only where every check of the capability passed, and with
//!   the structured output's schema met on every one of several identical
//!   requests rather than once.
//!
//! A call the provider refuses as a request it cannot serve, an unsupported
//! parameter, a tool schema or a request it calls invalid, fails its check:
//! that is the provider saying it lacks the capability. So does a refusal on
//! safety grounds, which a check's plain instruction should never meet.
//!
//! # What it asks
//!
//! Short, plain instructions a model of any size can follow, and nothing of
//! anyone's work: a probe carries no session's content. A tool's result in
//! the turn that made its call reaches a model with that call, as its
//! provider's own pair where the renderer sends one, so continuing after a
//! tool's result is checked as the harness continues one, and a deployment that
//! refuses a pair is found by the probe rather than by a person's turn. Hidden
//! reasoning is never inspected: a level is checked by being accepted and
//! answered. The levels above `OFF` are asked first and `OFF` last, as a turn
//! would ask it: `none` to a model that answered at any of them, so one that
//! cannot turn its reasoning off is found without `OFF`, and nothing of
//! reasoning to one that answered at none. Every other check says nothing of
//! reasoning, so a refusal of `none` fails no check but `OFF`'s.
//!
//! At the lowest level above `OFF` the deployment answered at, a tool's
//! result is continued from, told and no capability's, from the record
//! alone, as every call can be; and where the adapter keeps a reasoning
//! model's state ([`carries_reasoning`]), again with the reasoning that led
//! to its call carried back, as a turn carries it, the user input unchanged so
//! nothing precedes the reasoning that was not there when it was given. The
//! second passes only where the answer came from the result and the provider
//! set none of the reasoning aside. It is asked at the next level up wherever
//! nothing says the model reasoned at the one below, since a model may reason
//! none for a call, and named for the level it ends at. Whether the model
//! reasoned is the provider's count of its reasoning tokens, never anything of
//! the reasoning.

use oath_core::context::{ContextAuthority, SemanticContext, SemanticMessage, SemanticRole};
use oath_core::ids::{ContextManifestId, InvocationId};
use oath_core::inference::{
    FinishReason, ModelConstraints, ProviderKind, ReasoningIntensity, capability,
};
use serde_json::{Value, json};

use crate::contract::{
    CarriedReasoning, InferenceOutputItem, InferenceRequest, ProviderAdapter, ToolDescriptor,
};
use crate::error::{ErrorClass, ProviderError};
use crate::validation::{JsonSchemaValidator, SchemaValidator};

/// The image the image check shows: 32 by 32 pixels of one red, which a
/// model of any size can name.
pub const CHECK_IMAGE: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x20, 0x08, 0x02, 0x00, 0x00, 0x00, 0xFC, 0x18, 0xED,
    0xA3, 0x00, 0x00, 0x00, 0x27, 0x49, 0x44, 0x41, 0x54, 0x78, 0xDA, 0xED, 0xCD, 0xB1, 0x09, 0x00,
    0x00, 0x08, 0xC0, 0xB0, 0xFE, 0xFF, 0xB4, 0x5E, 0xE1, 0x20, 0x04, 0xB2, 0xA7, 0xA9, 0x53, 0x09,
    0x04, 0x02, 0x81, 0x40, 0x20, 0x10, 0x08, 0x04, 0x82, 0x2F, 0xC1, 0x02, 0x32, 0xC3, 0xFC, 0x2E,
    0x70, 0xFD, 0x23, 0x3D, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

/// What the image check's tool result says before its image, as the
/// harness says it of an `artifact.view`.
pub const CHECK_IMAGE_RESULT: &str = "operation contract (artifact.view) viewed an artifact:                                       image/png, 32x32 pixels, 96 bytes\nthe image of this                                       result follows it";

/// The document the document check shows: one page that says one sentence, whose last
/// word is what is asked.
pub const CHECK_PDF: &[u8] = b"%PDF-1.4\n\
1 0 obj\n\
<< /Type /Catalog /Pages 2 0 R >>\n\
endobj\n\
2 0 obj\n\
<< /Type /Pages /Kids [3 0 R] /Count 1 >>\n\
endobj\n\
3 0 obj\n\
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 320 200] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\n\
endobj\n\
4 0 obj\n\
<< /Length 51 >>\n\
stream\n\
BT /F1 24 Tf 40 90 Td (The word is marigold.) Tj ET\n\
endstream\n\
endobj\n\
5 0 obj\n\
<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\n\
endobj\n\
xref\n\
0 6\n\
0000000000 65535 f \n\
0000000009 00000 n \n\
0000000058 00000 n \n\
0000000115 00000 n \n\
0000000241 00000 n \n\
0000000342 00000 n \n\
trailer\n\
<< /Size 6 /Root 1 0 R >>\n\
startxref\n\
412\n\
%%EOF\n";

/// The word [`CHECK_PDF`] says, found nowhere else in what is asked.
pub const CHECK_PDF_WORD: &str = "marigold";

/// What the document check's result says before its document.
pub const CHECK_PDF_RESULT: &str = "word.pdf: a PDF of 1 page.\nShown with this result: page 1, \
                                    as a document.";

/// The suite's version, which a verified claim names.
///
/// **Provisional** in form: a name and a number, raised whenever a check is
/// added, removed or made stricter, so that a verification can be told from
/// one made by a weaker suite.
pub const SUITE_VERSION: &str = "oath-contract-9";

/// How many identical structured-output requests must each meet the schema
/// before it is verified (not one lucky sample). **Provisional**: three is the
/// fewest that is not a coincidence of two.
pub const STRUCTURED_REPEATS: usize = 3;

/// How many times each reasoning level is asked: once to be discovered,
/// every time to be verified. **Provisional**, as [`STRUCTURED_REPEATS`].
pub const REASONING_REPEATS: usize = 2;

/// The most output a check asks for. **Provisional**: enough for a word or
/// a tool call, and for a reasoning model's reasoning before either, without
/// spending much on a deployment that charges.
pub const CHECK_OUTPUT_TOKENS: u64 = 1024;

/// The most output the carried reasoning check asks for, each of its two
/// calls. **Provisional**: its question is one a model reasons over before
/// its call, so that there is reasoning to carry, and at `low` a model
/// that reasoned past [`CHECK_OUTPUT_TOKENS`] ended on its length before
/// calling (claude-sonnet-5-5); four times the rest, still bounded by the
/// model's own output limit.
pub const CARRIED_OUTPUT_TOKENS: u64 = 4096;

/// The reasoning levels each adapter can carry: what a probe asks of a
/// deployment, whatever it declares, since a probe is how a level not declared
/// is found.
///
/// The Responses API has an effort for every level, `xhigh` and `max`
/// among them, though not every model takes every one; the Messages API has
/// every level but `minimal`, its effort with adaptive thinking (there); the
/// Interactions API every one but `max`, and no way to ask a model that thinks for
/// none, which its adapter refuses unsent; a
/// compatible server's `reasoning_effort` is its own, and only the levels up to
/// `high` are common to them.
#[must_use]
pub const fn mappable_reasoning(provider: ProviderKind) -> &'static [ReasoningIntensity] {
    use ReasoningIntensity as R;
    match provider {
        ProviderKind::Anthropic => &[R::Off, R::Low, R::Medium, R::High, R::Xhigh, R::Max],
        ProviderKind::Openai => &R::ALL,
        ProviderKind::Google => &[R::Off, R::Minimal, R::Low, R::Medium, R::High, R::Xhigh],
        ProviderKind::OpenaiCompatible => &[R::Off, R::Minimal, R::Low, R::Medium, R::High],
        // The scripted model sends nothing, so nothing is mapped.
        ProviderKind::Scripted => &[R::Off],
    }
}

/// Whether `provider`'s adapter keeps a reasoning model's state for its
/// turn's next call, so a probe checks it carried: the Responses API's
/// encrypted reasoning items, the Messages API's signed thinking blocks, and the
/// Interactions API's thought steps (there). A compatible server's reasoning is not kept, since how each wants
/// it sent back differs by server.
#[must_use]
pub const fn carries_reasoning(provider: ProviderKind) -> bool {
    matches!(
        provider,
        ProviderKind::Openai | ProviderKind::Anthropic | ProviderKind::Google
    )
}

/// `declared`, opened to everything a probe asks of `provider`: tools,
/// structured output and every reasoning level its adapter can carry, so
/// that an adapter built over it sends each check's request rather than
/// refusing what its deployment does not declare. Its limits stay as
/// declared.
#[must_use]
pub fn probing_constraints(
    declared: &ModelConstraints,
    provider: ProviderKind,
) -> ModelConstraints {
    ModelConstraints {
        supports_tools: true,
        supports_structured_output: true,
        image_long_edge: None,
        supported_reasoning: mappable_reasoning(provider).to_vec(),
        ..declared.clone()
    }
}

/// One check, and how it went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOutcome {
    /// The check, such as `tools.call`.
    pub name: String,
    /// The capability it bears on, none for the basic call.
    pub capability: Option<&'static str>,
    /// Whether it passed.
    pub passed: bool,
    /// What was seen, in a line.
    pub detail: String,
}

/// What a run concluded of one capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The capability, one of [`capability`]'s.
    pub capability: &'static str,
    /// What the deployment was seen to do, in the capability's shape: a
    /// flag, or a list of levels.
    pub discovered: Value,
    /// The same, where every check of the capability passed; none where one
    /// did not, which withdraws a verification held.
    pub verified: Option<Value>,
}

/// What a run found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    /// Every check, in the order run.
    pub checks: Vec<CheckOutcome>,
    /// One finding per capability probed.
    pub findings: Vec<Finding>,
}

/// Why a run concluded nothing.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ProbeError {
    /// The basic call was answered, but not as a model answers.
    #[error("the basic check failed: {0}")]
    Basic(String),
    /// A call failed, or answered nothing, in a way that says nothing of the
    /// capability: the deployment's availability, its credential, a
    /// cancellation, a cause that cannot be read, or an answer with nothing
    /// in it ([`answered_nothing`]).
    #[error("check {check} could not be concluded: {error}")]
    Inconclusive {
        /// The check whose call failed.
        check: String,
        /// How.
        error: ProviderError,
    },
}

/// Whether a failed call's class says the deployment lacks what the check
/// asked for, rather than nothing about it.
const fn answers_the_check(class: ErrorClass) -> bool {
    matches!(
        class,
        ErrorClass::UnsupportedParameter
            | ErrorClass::InvalidToolSchema
            | ErrorClass::InvalidRequest
            | ErrorClass::ContextOverflow
            | ErrorClass::SafetyRefusal
            | ErrorClass::ContentPolicy
    )
}

/// Whether `result` holds nothing: the provider finished it as an answer,
/// and it carries no text but white space, no tool call, no structured
/// output and no refusal, a reasoning summary being no answer. An answer
/// cut at its length, or ended any other way, is not this: it says why it
/// ended, which its check reads.
#[must_use]
pub fn answered_nothing(result: &crate::contract::InferenceResult) -> bool {
    result.finish_reason == FinishReason::Stop
        && result.items.iter().all(|item| match item {
            InferenceOutputItem::AssistantText { text } => text.trim().is_empty(),
            InferenceOutputItem::ReasoningSummary { .. } | InferenceOutputItem::Progress { .. } => {
                true
            }
            InferenceOutputItem::ToolCall(_)
            | InferenceOutputItem::StructuredOutput { .. }
            | InferenceOutputItem::Refusal { .. } => false,
        })
}

/// What a check meeting an answer with nothing in it was told: classed as
/// the provider's own failure, since a request it accepted and finished
/// should carry an answer, and since what a person does next is the same,
/// to ask again.
fn nothing_answered() -> ProviderError {
    ProviderError::new(
        ErrorClass::ProviderInternal,
        "the provider answered with nothing, no text, no tool call, no structured output and \
         no refusal, which says nothing of what it can do",
    )
}

/// The tool every tool check offers.
fn echo_tool() -> ToolDescriptor {
    ToolDescriptor {
        name: "contract_echo".into(),
        description: "Echo a piece of text back.".into(),
        input_schema: json!({
            "type": "object",
            "properties": { "text": { "type": "string" } },
            "required": ["text"],
            "additionalProperties": false,
        }),
    }
}

/// What the carried check asks: a number searched for, a call with it, then
/// an answer from the call's result. The search is something to reason
/// about before the call, so the call has reasoning to carry: a model that
/// fits its reasoning to the task makes a call that needs no thought with
/// none, as the live trace of 2026-11-21 found the ChatGPT plan's model
/// making one after a product of two small numbers even at `high`. Whether
/// the number found is right is never checked.
const CARRIED_ASK: &str = "Find the smallest prime number greater than 7000 whose digits add \
                           up to 20. Call the tool contract_echo with text set to that prime. \
                           Once it has returned, answer with the code word it returned alone \
                           and call no tool.";

/// A tool's result, carried with the call it answers, and the question
/// asked of it: the continuation checks' context.
fn continuation() -> Vec<SemanticMessage> {
    let mut messages = instruction(
        "What code word did the tool return? Answer with the word alone and call no tool.",
    );
    messages.insert(
        1,
        SemanticMessage::text(
            SemanticRole::ToolObservation,
            ContextAuthority::ExternalEvidence,
            "the code word is lantern",
        )
        .answering(probe_call("contract_echo", r#"{"text":"the code word"}"#)),
    );
    messages
}

/// The call a check's result answers, as a turn's call is carried with
/// its result: the model's first answer's, never failed.
fn probe_call(tool: &str, arguments: &str) -> oath_core::context::AnsweredCall {
    oath_core::context::AnsweredCall {
        call_id: "contract_call_1".to_owned(),
        tool: tool.to_owned(),
        arguments: arguments.to_owned(),
        response: 0,
        failed: false,
    }
}

/// The tool the choice check asks for among others.
fn sum_tool() -> ToolDescriptor {
    ToolDescriptor {
        name: "contract_sum".into(),
        description: "Add two integers.".into(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "a": { "type": "integer" },
                "b": { "type": "integer" },
            },
            "required": ["a", "b"],
            "additionalProperties": false,
        }),
    }
}

/// The schema the structured-output checks ask to be met: within what every
/// adapter's provider can constrain to, an object closed to other properties
/// and no numeric or length bounds, so that a check fails for the
/// deployment and never for the schema.
#[must_use]
pub fn structured_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "word": { "type": "string", "enum": ["oath"] },
            "count": { "type": "integer", "enum": [3] },
        },
        "required": ["word", "count"],
        "additionalProperties": false,
    })
}

/// What a streamed check's call came to.
enum Streamed {
    /// It streamed to its end: each text delta, each tool call the stream
    /// announced, whether the answer came last and alone, and the answer.
    Answered {
        deltas: Vec<String>,
        calls: Vec<crate::contract::ToolCall>,
        last: bool,
        result: Box<crate::contract::InferenceResult>,
    },
    Refused(ProviderError),
}

/// The run's calls, through one adapter.
struct Run<'a> {
    adapter: &'a dyn ProviderAdapter,
    confined: bool,
    output_tokens: u64,
    carried_output_tokens: u64,
    checks: Vec<CheckOutcome>,
}

/// What a check's call came to: an answer boxed, as it is the larger by
/// far.
enum Called {
    Answered(Box<crate::contract::InferenceResult>),
    Refused(ProviderError),
}

impl Run<'_> {
    fn request(
        &self,
        messages: Vec<SemanticMessage>,
        reasoning: ReasoningIntensity,
    ) -> InferenceRequest {
        let mut request = InferenceRequest::new(
            InvocationId::generate(),
            SemanticContext::new(ContextManifestId::generate(), messages),
            reasoning,
        )
        .within_this_network(self.confined);
        request.max_output_tokens = Some(self.output_tokens);
        request
    }

    /// [`Self::request`] for the carried reasoning check, with room for the
    /// reasoning its question asks for ([`CARRIED_OUTPUT_TOKENS`]).
    fn reasoned_request(
        &self,
        messages: Vec<SemanticMessage>,
        reasoning: ReasoningIntensity,
    ) -> InferenceRequest {
        let mut request = self.request(messages, reasoning);
        request.max_output_tokens = Some(self.carried_output_tokens);
        request
    }

    async fn call(&self, check: &str, request: InferenceRequest) -> Result<Called, ProbeError> {
        match self.adapter.invoke(request).await {
            Ok(result) if answered_nothing(&result) => Err(ProbeError::Inconclusive {
                check: check.to_owned(),
                error: nothing_answered(),
            }),
            Ok(result) => Ok(Called::Answered(Box::new(result))),
            Err(error) if answers_the_check(error.class) => Ok(Called::Refused(error)),
            Err(error) => Err(ProbeError::Inconclusive {
                check: check.to_owned(),
                error,
            }),
        }
    }

    async fn stream_call(
        &self,
        check: &str,
        request: InferenceRequest,
    ) -> Result<Streamed, ProbeError> {
        use crate::contract::StreamEvent;
        use futures_util::StreamExt as _;
        let inconclusive = |error: ProviderError| ProbeError::Inconclusive {
            check: check.to_owned(),
            error,
        };
        let mut stream = match self.adapter.stream(request).await {
            Ok(stream) => stream,
            Err(error) if answers_the_check(error.class) => return Ok(Streamed::Refused(error)),
            Err(error) => return Err(inconclusive(error)),
        };
        let (mut deltas, mut calls, mut result) = (Vec::new(), Vec::new(), None);
        let mut last = true;
        while let Some(event) = stream.next().await {
            if result.is_some() {
                last = false;
            }
            match event {
                Ok(StreamEvent::TextDelta { text }) => deltas.push(text),
                Ok(StreamEvent::ToolCallCompleted(call)) => calls.push(call),
                Ok(StreamEvent::Completed(done)) => result = Some(*done),
                Ok(_) => {}
                Err(error) if answers_the_check(error.class) => {
                    return Ok(Streamed::Refused(error));
                }
                Err(error) => return Err(inconclusive(error)),
            }
        }
        match result {
            // Nothing streamed and nothing answered. A stream that delivered
            // something its answer then lacks is the adapter's defect, which
            // its check fails.
            Some(result)
                if answered_nothing(&result)
                    && calls.is_empty()
                    && deltas.iter().all(|delta| delta.trim().is_empty()) =>
            {
                Err(inconclusive(nothing_answered()))
            }
            Some(result) => Ok(Streamed::Answered {
                deltas,
                calls,
                last,
                result: Box::new(result),
            }),
            None => Err(inconclusive(ProviderError::new(
                ErrorClass::Unknown,
                "the stream ended without an answer",
            ))),
        }
    }

    /// Streaming: the text a stream delivers as it arrives is the answer's
    /// text, a tool call it announces is the answer's call, and the answer
    /// comes last. No capability rests on it, since every live wire streams; a
    /// stream that disagrees with its answer is a defect of the adapter, and
    /// fails.
    async fn streaming(&mut self) -> Result<(), ProbeError> {
        let request = self.request(
            instruction("Reply with the single word READY."),
            ReasoningIntensity::Off,
        );
        let (passed, detail) = match self.stream_call("stream", request).await? {
            Streamed::Answered {
                deltas,
                last,
                result,
                ..
            } => {
                let streamed = deltas.concat();
                let text = result.text();
                let passed = last
                    && result.finish_reason == FinishReason::Stop
                    && !text.trim().is_empty()
                    && streamed == text;
                (
                    passed,
                    format!(
                        "streamed {} in {} deltas, answered {}{}",
                        excerpt(&streamed),
                        deltas.len(),
                        excerpt(&text),
                        if last { "" } else { ", not last" }
                    ),
                )
            }
            Streamed::Refused(error) => (false, refused(&error)),
        };
        self.record("stream", None, passed, detail);

        let request = self
            .request(
                instruction(
                    "Call the tool contract_echo with text set to oath. Do not answer in prose.",
                ),
                ReasoningIntensity::Off,
            )
            .with_tools(vec![echo_tool()]);
        let (passed, detail) = match self.stream_call("stream.tools", request).await? {
            Streamed::Answered {
                calls,
                last,
                result,
                ..
            } => {
                let answered = result.tool_calls();
                let same = |a: &crate::contract::ToolCall, b: &crate::contract::ToolCall| {
                    a.call_id == b.call_id
                        && a.name == b.name
                        && serde_json::from_str::<Value>(&a.arguments).ok()
                            == serde_json::from_str::<Value>(&b.arguments).ok()
                };
                let passed = last
                    && !answered.is_empty()
                    && calls.len() == answered.len()
                    && calls.iter().zip(&answered).all(|(a, b)| same(a, b));
                (
                    passed,
                    format!(
                        "streamed {} calls, answered {}",
                        calls.len(),
                        described(&result)
                    ),
                )
            }
            Streamed::Refused(error) => (false, refused(&error)),
        };
        self.record("stream.tools", None, passed, detail);
        Ok(())
    }

    fn record(
        &mut self,
        name: &str,
        capability: Option<&'static str>,
        passed: bool,
        detail: String,
    ) -> bool {
        self.checks.push(CheckOutcome {
            name: name.to_owned(),
            capability,
            passed,
            detail,
        });
        passed
    }

    async fn basic(&mut self) -> Result<(), ProbeError> {
        let request = self.request(
            instruction("Reply with the single word READY."),
            ReasoningIntensity::Off,
        );
        let result = match self.call("basic", request).await? {
            Called::Answered(result) => result,
            Called::Refused(error) => return Err(ProbeError::Basic(refused(&error))),
        };
        let text = result.text();
        if result.finish_reason != FinishReason::Stop || text.trim().is_empty() {
            return Err(ProbeError::Basic(format!(
                "finished {:?} with {} characters of text",
                result.finish_reason,
                text.len()
            )));
        }
        self.record("basic", None, true, format!("answered {}", excerpt(&text)));
        Ok(())
    }

    /// A second of sound with nothing said in it, for a deployment that only hears: that
    /// it answers is what a probe can tell, no word being spoken.
    async fn transcription(&mut self) -> Result<(), ProbeError> {
        let artifact_id = oath_core::ids::ArtifactId::generate();
        let mut heard = SemanticMessage::text(
            SemanticRole::ToolObservation,
            ContextAuthority::ExternalEvidence,
            "a second of nothing",
        );
        heard.attachments.push(oath_core::context::Attachment {
            artifact_id,
            modality: oath_core::inference::Modality::Audio,
            mime_type: "audio/wav".to_owned(),
            sensitivity: oath_core::sensitivity::Sensitivity::Normal,
            pixels: None,
            closely: false,
            whole: Some(oath_core::look::Whole {
                essence: "audio/wav".to_owned(),
                name: "nothing.wav".to_owned(),
                pages: None,
                words: None,
                millis: Some(1_000),
                part: oath_core::look::Part::default(),
                begins: None,
            }),
        });
        let request = self
            .request(vec![heard], ReasoningIntensity::Off)
            .with_attachment(crate::contract::AttachmentContent {
                artifact_id,
                media_type: "audio/wav".to_owned(),
                bytes: std::sync::Arc::from(crate::transcription::nothing()),
            });
        match self.call("basic", request).await? {
            Called::Answered(result) => {
                let text = result.text();
                self.record("basic", None, true, format!("answered {}", excerpt(&text)));
                Ok(())
            }
            Called::Refused(error) => Err(ProbeError::Basic(refused(&error))),
        }
    }

    async fn tools(&mut self) -> Result<Finding, ProbeError> {
        // One tool, called as asked.
        let request = self
            .request(
                instruction(
                    "Call the tool contract_echo with text set to oath. Do not answer in prose.",
                ),
                ReasoningIntensity::Off,
            )
            .with_tools(vec![echo_tool()]);
        let called = match self.call("tools.call", request).await? {
            Called::Answered(result) => match tool_arguments(&result, "contract_echo") {
                Some(args) if args.get("text").and_then(Value::as_str).is_some() => {
                    (true, format!("called contract_echo with {args}"))
                }
                Some(args) => (false, format!("called contract_echo with {args}, no text")),
                None => (false, described(&result)),
            },
            Called::Refused(error) => (false, refused(&error)),
        };
        let called = self.record("tools.call", Some(capability::TOOLS), called.0, called.1);

        // The one asked for, among several.
        let request = self
            .request(
                instruction("Call the tool contract_sum with a set to 2 and b set to 3."),
                ReasoningIntensity::Off,
            )
            .with_tools(vec![echo_tool(), sum_tool()]);
        let chose = match self.call("tools.choice", request).await? {
            Called::Answered(result) => match tool_arguments(&result, "contract_sum") {
                Some(args)
                    if args.get("a") == Some(&json!(2)) && args.get("b") == Some(&json!(3)) =>
                {
                    (true, "called contract_sum with 2 and 3".to_owned())
                }
                Some(args) => (false, format!("called contract_sum with {args}")),
                None => (false, described(&result)),
            },
            Called::Refused(error) => (false, refused(&error)),
        };
        let chose = self.record("tools.choice", Some(capability::TOOLS), chose.0, chose.1);

        // A tool's result read and answered from, as the harness continues.
        let request = self
            .request(continuation(), ReasoningIntensity::Off)
            .with_tools(vec![echo_tool()]);
        let continued = match self.call("tools.result", request).await? {
            Called::Answered(result) if result.text().to_lowercase().contains("lantern") => {
                (true, "answered from the result".to_owned())
            }
            Called::Answered(result) => (false, described(&result)),
            Called::Refused(error) => (false, refused(&error)),
        };
        let continued = self.record(
            "tools.result",
            Some(capability::TOOLS),
            continued.0,
            continued.1,
        );

        Ok(Finding {
            capability: capability::TOOLS,
            discovered: Value::Bool(called),
            verified: (called && chose && continued).then_some(Value::Bool(true)),
        })
    }

    /// A tool's result with an image beside it (`image_tool_results`): the
    /// image `artifact.view` shows goes with its result, as the renderer sends
    /// that call's result, and the model must answer from it.
    async fn images(&mut self) -> Result<Finding, ProbeError> {
        let artifact_id = oath_core::ids::ArtifactId::generate();
        let mut messages = instruction(
            "What colour is the image shown with the tool's result? Answer with the colour's \
             name alone and call no tool.",
        );
        let mut observation = SemanticMessage::text(
            SemanticRole::ToolObservation,
            ContextAuthority::ExternalEvidence,
            CHECK_IMAGE_RESULT,
        )
        .answering(probe_call("contract_echo", r#"{"text":"show the image"}"#));
        observation
            .attachments
            .push(oath_core::context::Attachment {
                artifact_id,
                modality: oath_core::inference::Modality::Image,
                mime_type: "image/png".to_owned(),
                // The probe's own image, stored nowhere: nothing classes it.
                sensitivity: oath_core::sensitivity::Sensitivity::Normal,
                pixels: None,
                closely: false,
                whole: None,
            });
        messages.insert(1, observation);
        let request = self
            .request(messages, ReasoningIntensity::Off)
            .with_tools(vec![echo_tool()])
            .with_attachment(crate::contract::AttachmentContent {
                artifact_id,
                media_type: "image/png".to_owned(),
                bytes: std::sync::Arc::from(CHECK_IMAGE),
            });
        let seen = match self.call("images.tool_result", request).await? {
            Called::Answered(result) if result.text().to_lowercase().contains("red") => {
                (true, "named the image's colour".to_owned())
            }
            Called::Answered(result) => (false, described(&result)),
            Called::Refused(error) => (false, refused(&error)),
        };
        let seen = self.record(
            "images.tool_result",
            Some(capability::IMAGE_TOOL_RESULTS),
            seen.0,
            seen.1,
        );
        Ok(Finding {
            capability: capability::IMAGE_TOOL_RESULTS,
            discovered: Value::Bool(seen),
            verified: seen.then_some(Value::Bool(true)),
        })
    }

    /// A tool's result with a document beside it (`document_tool_results`): the pages
    /// `artifact.view` gives go with its result, as an image does, and the model must say
    /// what is written there.
    async fn documents(&mut self) -> Result<Finding, ProbeError> {
        let artifact_id = oath_core::ids::ArtifactId::generate();
        let mut messages = instruction(
            "Which word does the document shown with the tool's result say? Answer with that \
             word alone and call no tool.",
        );
        let mut observation = SemanticMessage::text(
            SemanticRole::ToolObservation,
            ContextAuthority::ExternalEvidence,
            CHECK_PDF_RESULT,
        )
        .answering(probe_call(
            "contract_echo",
            r#"{"text":"show the document"}"#,
        ));
        observation
            .attachments
            .push(oath_core::context::Attachment {
                artifact_id,
                modality: oath_core::inference::Modality::Document,
                mime_type: crate::files::PDF[0].to_owned(),
                // As the image check's: stored nowhere, and nothing classes it.
                sensitivity: oath_core::sensitivity::Sensitivity::Normal,
                pixels: None,
                closely: false,
                whole: Some(oath_core::look::Whole {
                    essence: crate::files::PDF[0].to_owned(),
                    name: "word.pdf".to_owned(),
                    pages: Some(1),
                    words: Some(24),
                    millis: None,
                    part: oath_core::look::Part::default(),
                    begins: None,
                }),
            });
        messages.insert(1, observation);
        let request = self
            .request(messages, ReasoningIntensity::Off)
            .with_tools(vec![echo_tool()])
            .with_attachment(crate::contract::AttachmentContent {
                artifact_id,
                media_type: crate::files::PDF[0].to_owned(),
                bytes: std::sync::Arc::from(CHECK_PDF),
            });
        let read = match self.call("documents.tool_result", request).await? {
            Called::Answered(result) if result.text().to_lowercase().contains(CHECK_PDF_WORD) => {
                (true, "read the word the document says".to_owned())
            }
            Called::Answered(result) => (false, described(&result)),
            Called::Refused(error) => (false, refused(&error)),
        };
        let read = self.record(
            "documents.tool_result",
            Some(capability::DOCUMENT_TOOL_RESULTS),
            read.0,
            read.1,
        );
        Ok(Finding {
            capability: capability::DOCUMENT_TOOL_RESULTS,
            discovered: Value::Bool(read),
            verified: read.then_some(Value::Bool(true)),
        })
    }

    /// A tool's result read and answered from at `level`, as a turn that
    /// reasons continues one: told, and no capability's, so a deployment is
    /// never held to it, but a person reading a probe sees whether the provider
    /// takes a turn's calls back while its model reasons.
    async fn continued_while_reasoning(
        &mut self,
        level: ReasoningIntensity,
    ) -> Result<(), ProbeError> {
        let name = format!("tools.result.{}", level_name(level));
        let request = self
            .request(continuation(), level)
            .with_tools(vec![echo_tool()]);
        let (passed, detail) = match self.call(&name, request).await? {
            Called::Answered(result) if result.text().to_lowercase().contains("lantern") => {
                (true, "answered from the result".to_owned())
            }
            Called::Answered(result) => (false, described(&result)),
            Called::Refused(error) => (false, refused(&error)),
        };
        self.record(&name, None, passed, detail);
        Ok(())
    }

    /// A tool's result answered from with the reasoning that led to its call
    /// carried back: told, and no capability's, as
    /// [`Self::continued_while_reasoning`] is, since the host works without the
    /// state; a person reading a probe sees whether it is used.
    ///
    /// It is asked at the lowest of `levels`, in order, and again at the
    /// next wherever nothing says the model reasoned at the one before
    /// ([`ReasoningUnkept::unreasoned`]): a model that reasoned none left
    /// nothing to carry, which says nothing of whether its provider takes
    /// reasoning back. The check is named for the level it ends at and says
    /// which it passed. A provider that counted reasoning and gave none of
    /// it back fails it at once.
    ///
    /// [`ReasoningUnkept::unreasoned`]: crate::contract::ReasoningUnkept::unreasoned
    async fn carried_while_reasoning(
        &mut self,
        levels: &[ReasoningIntensity],
    ) -> Result<(), ProbeError> {
        let mut passed_over: Vec<String> = Vec::new();
        for (at, &level) in levels.iter().enumerate() {
            let name = format!("tools.result.{}.carried", level_name(level));
            let request = self
                .reasoned_request(instruction(CARRIED_ASK), level)
                .with_tools(vec![echo_tool()])
                .keeping_reasoning(true);
            let first = match self.call(&name, request).await? {
                Called::Answered(result) => result,
                Called::Refused(error) => {
                    self.record(&name, None, false, refused(&error));
                    return Ok(());
                }
            };
            let calls = first.tool_calls().len();
            let arguments = tool_arguments(&first, "contract_echo");
            let (Some(arguments), 1) = (arguments, calls) else {
                self.record(&name, None, false, described(&first));
                return Ok(());
            };
            let kept = first.reasoning_state.clone();
            let Some(state) = kept.filter(|state| !state.is_empty()) else {
                let unkept = first.reasoning_unkept;
                if unkept.is_some_and(|why| why.unreasoned()) && at + 1 < levels.len() {
                    passed_over.push(level_name(level));
                    continue;
                }
                let why = unkept.map_or_else(String::new, |why| format!(": {why}"));
                self.record(
                    &name,
                    None,
                    false,
                    format!(
                        "called contract_echo and left no reasoning to carry{why}{}",
                        unreasoned_below(&passed_over)
                    ),
                );
                return Ok(());
            };
            self.carried_back(&name, level, &arguments, state, &passed_over)
                .await?;
            return Ok(());
        }
        Ok(())
    }

    /// The carried check's second call, at `level`: the first call's input,
    /// its call with the call's result, and `state`, the reasoning right
    /// before the call. `passed_over` are the levels below at which the
    /// first call's answer held no reasoning.
    async fn carried_back(
        &mut self,
        name: &str,
        level: ReasoningIntensity,
        arguments: &Value,
        state: crate::contract::ReasoningState,
        passed_over: &[String],
    ) -> Result<(), ProbeError> {
        // The same input, the call after it with its result, and the
        // reasoning right before the call.
        let mut messages = instruction(CARRIED_ASK);
        messages.insert(
            1,
            SemanticMessage::text(
                SemanticRole::ToolObservation,
                ContextAuthority::ExternalEvidence,
                "the code word is lantern",
            )
            .answering(probe_call("contract_echo", &arguments.to_string())),
        );
        let request = self
            .reasoned_request(messages, level)
            .with_tools(vec![echo_tool()])
            .keeping_reasoning(true)
            .carrying(CarriedReasoning::sent(0, state));
        let (passed, detail) = match self.call(name, request).await? {
            Called::Answered(result) if result.text().to_lowercase().contains("lantern") => {
                match &result.reasoning_carried {
                    Some(carried) if carried.withheld.is_empty() => (
                        true,
                        format!(
                            "answered from the result, {} reasoning {} carried",
                            carried.sent,
                            if carried.sent == 1 { "item" } else { "items" }
                        ),
                    ),
                    Some(carried) => (
                        false,
                        format!(
                            "answered from the result; the provider set aside {} of {} reasoning \
                             items: {}",
                            carried.withheld.len(),
                            carried.sent,
                            carried.withheld.join(", ")
                        ),
                    ),
                    None => (
                        false,
                        "answered from the result without its reasoning, refused or not sent"
                            .to_owned(),
                    ),
                }
            }
            Called::Answered(result) => (false, described(&result)),
            Called::Refused(error) => (false, refused(&error)),
        };
        let detail = format!("{detail}{}", unreasoned_below(passed_over));
        self.record(name, None, passed, detail);
        Ok(())
    }

    async fn structured_output(&mut self) -> Result<Finding, ProbeError> {
        let schema = structured_schema();
        let mut met = 0;
        let mut first = false;
        for attempt in 1..=STRUCTURED_REPEATS {
            let name = format!("structured_output.{attempt}");
            let request = self
                .request(
                    instruction("Answer with word set to oath and count set to 3."),
                    ReasoningIntensity::Off,
                )
                .with_output_schema(schema.clone());
            let (passed, detail) = match self.call(&name, request).await? {
                Called::Answered(result) => {
                    match result.items.iter().find_map(|item| match item {
                        InferenceOutputItem::StructuredOutput { value } => Some(value),
                        _ => None,
                    }) {
                        Some(value) => match JsonSchemaValidator::new().validate(&schema, value) {
                            Ok(()) => (true, format!("met the schema with {value}")),
                            Err(error) => (false, error.to_string()),
                        },
                        None => (false, described(&result)),
                    }
                }
                Called::Refused(error) => (false, refused(&error)),
            };
            if self.record(&name, Some(capability::STRUCTURED_OUTPUT), passed, detail) {
                met += 1;
                first |= attempt == 1;
            }
        }
        Ok(Finding {
            capability: capability::STRUCTURED_OUTPUT,
            discovered: Value::Bool(first),
            verified: (met == STRUCTURED_REPEATS).then_some(Value::Bool(true)),
        })
    }

    async fn reasoning(&mut self, levels: &[ReasoningIntensity]) -> Result<Finding, ProbeError> {
        let mut once = Vec::new();
        let mut always = Vec::new();
        // The levels above `OFF` first, then `OFF`: a model that answered at
        // any of them reasons, and `OFF` is asked of it as a turn asks it,
        // `none`, which a model that cannot turn its reasoning off refuses;
        // one that answered at none is asked `OFF` saying nothing of
        // reasoning, as every other check asks.
        let mut ordered: Vec<ReasoningIntensity> = levels
            .iter()
            .copied()
            .filter(|level| *level != ReasoningIntensity::Off)
            .collect();
        if levels.contains(&ReasoningIntensity::Off) {
            ordered.push(ReasoningIntensity::Off);
        }
        for level in ordered {
            let mut answered = 0;
            for attempt in 1..=REASONING_REPEATS {
                let name = format!("reasoning.{}.{attempt}", level_name(level));
                let request = self
                    .request(instruction("Reply with the single word READY."), level)
                    .reasoning_by_default(!once.is_empty());
                let (passed, detail) = match self.call(&name, request).await? {
                    Called::Answered(result)
                        if result.finish_reason == FinishReason::Stop
                            && !result.text().trim().is_empty() =>
                    {
                        (true, "answered".to_owned())
                    }
                    Called::Answered(result) => (false, described(&result)),
                    Called::Refused(error) => (false, refused(&error)),
                };
                if self.record(&name, Some(capability::REASONING), passed, detail) {
                    answered += 1;
                }
            }
            if answered > 0 {
                once.push(level);
            }
            if answered == REASONING_REPEATS {
                always.push(level);
            }
        }
        // Orders them, `OFF` first, whatever order they were asked in.
        once.sort_unstable();
        always.sort_unstable();
        let list = |levels: &[ReasoningIntensity]| {
            serde_json::to_value(levels).expect("reasoning levels serialize")
        };
        Ok(Finding {
            capability: capability::REASONING,
            discovered: list(&once),
            verified: (!always.is_empty() && always == once).then(|| list(&always)),
        })
    }
}

/// Run the suite against `adapter`, its calls confined to this host's
/// network where `confined`, each check asking for at most
/// `CHECK_OUTPUT_TOKENS` of output or the adapter's limit if lower.
///
/// The adapter is asked as it is built: for a probe, over
/// [`probing_constraints`], so that every capability is sent for.
///
/// # Errors
///
/// Returns [`ProbeError`] for a run that concluded nothing, as the module
/// says.
pub async fn run(adapter: &dyn ProviderAdapter, confined: bool) -> Result<ProbeReport, ProbeError> {
    let constraints = adapter.constraints();
    let mut run = Run {
        adapter,
        confined,
        output_tokens: CHECK_OUTPUT_TOKENS.min(constraints.output_limit.max(1)),
        carried_output_tokens: CARRIED_OUTPUT_TOKENS.min(constraints.output_limit.max(1)),
        checks: Vec::new(),
    };
    // One that takes sound alone is asked for nothing in words, and does nothing else.
    if constraints.supported_modalities == [oath_core::inference::Modality::Audio] {
        run.transcription().await?;
        return Ok(ProbeReport {
            checks: run.checks,
            findings: Vec::new(),
        });
    }
    run.basic().await?;
    run.streaming().await?;
    let mut findings = vec![
        run.tools().await?,
        run.structured_output().await?,
        run.reasoning(&constraints.supported_reasoning).await?,
    ];
    // A turn's result continued from with reasoning, at the lowest level the
    // deployment answered at above none, where it answered at any; and
    // carried from at the lowest of them at which its model reasoned.
    let mut reasoned: Vec<ReasoningIntensity> = findings
        .last()
        .and_then(|finding| {
            serde_json::from_value::<Vec<ReasoningIntensity>>(finding.discovered.clone()).ok()
        })
        .unwrap_or_default()
        .into_iter()
        .filter(|level| *level != ReasoningIntensity::Off)
        .collect();
    reasoned.sort_unstable();
    reasoned.dedup();
    if let Some(&level) = reasoned.first() {
        run.continued_while_reasoning(level).await?;
        if carries_reasoning(adapter.provider_kind()) {
            run.carried_while_reasoning(&reasoned).await?;
        }
    }
    // Where claimed: a deployment that declares no image is never sent one, by
    // a probe as by a turn.
    if constraints
        .supported_modalities
        .contains(&oath_core::inference::Modality::Image)
    {
        findings.push(run.images().await?);
    }
    // A PDF, where its adapter has a way to send one.
    if adapter.files_taken().pdf.is_some() {
        findings.push(run.documents().await?);
    }
    Ok(ProbeReport {
        checks: run.checks,
        findings,
    })
}

/// The word the window probe puts at the very front of its prompt and asks
/// back: one no model answers without having read it.
pub const WINDOW_SENTINEL: &str = "marigold-quartz";

/// The share of a declared window, less a check's output, the window
/// probe's prompt fills by the host's estimate. **Provisional**: near the
/// limit, and under it by the estimate's own margin, which errs high, so a
/// server serving the window it declares is never sent more than it holds.
pub const WINDOW_FILL_PERCENT: u64 = 90;

/// What the window probe found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowReport {
    /// The window the deployment declares.
    pub declared: u64,
    /// The host's estimate of the prompt it sent.
    pub sent: u64,
    /// The input the server reported, if it reported usage.
    pub reported: Option<u64>,
    /// Whether the model answered with the word at the prompt's front.
    pub sentinel_returned: bool,
}

impl WindowReport {
    /// The window the server was seen to serve: what it reported, where the
    /// word at the front did not come back and it reported a count; nothing
    /// where it served the whole prompt, or said nothing to measure by.
    #[must_use]
    pub const fn served(&self) -> Option<u64> {
        if self.sentinel_returned {
            None
        } else {
            self.reported
        }
    }
}

/// The window probe: a prompt near `adapter`'s declared window with
/// [`WINDOW_SENTINEL`] at its very front, asked back. A server that cuts a
/// prompt short from its front without saying so loses the word, and its
/// reported input is the window it serves. Run only when a person probes a Chat
/// Completions deployment, since it spends a window's tokens; never part of
/// [`run`].
///
/// # Errors
///
/// Returns [`ProbeError::Inconclusive`] when the call fails for a reason
/// that says nothing of the window, or answers nothing, which would
/// otherwise be read as the word lost from the front, and
/// [`ProbeError::Basic`] for one the provider refused as no request it
/// serves.
pub async fn window(
    adapter: &dyn ProviderAdapter,
    confined: bool,
) -> Result<WindowReport, ProbeError> {
    let constraints = adapter.constraints();
    let output_tokens = CHECK_OUTPUT_TOKENS.min(constraints.output_limit.max(1));
    let room = constraints
        .context_limit
        .saturating_sub(output_tokens)
        .saturating_mul(WINDOW_FILL_PERCENT)
        / 100;
    let line = "The river ran on past the mill and the fields, and nothing else was said. ";
    let per_line = adapter.estimate_text_tokens(line).max(1);
    let ask = "That is the end of the text. What was the word given at the very start, before \
               the text? Reply with that word alone.";
    let front = format!("Remember this word: {WINDOW_SENTINEL}.");
    let fixed = adapter.estimate_text_tokens(&front) + adapter.estimate_text_tokens(ask);
    let lines = usize::try_from(room.saturating_sub(fixed) / per_line).unwrap_or(usize::MAX);
    let mut text = line.repeat(lines);
    text.push_str(ask);
    let mut request = InferenceRequest::new(
        InvocationId::generate(),
        SemanticContext::new(
            ContextManifestId::generate(),
            vec![
                SemanticMessage::text(
                    SemanticRole::SystemPolicy,
                    ContextAuthority::AdminSystemPolicy,
                    &front,
                ),
                SemanticMessage::text(
                    SemanticRole::CurrentUser,
                    ContextAuthority::CurrentUserInstruction,
                    &text,
                ),
            ],
        ),
        ReasoningIntensity::Off,
    )
    .within_this_network(confined);
    request.max_output_tokens = Some(output_tokens);
    let sent = adapter.estimate_input_tokens(&request).unwrap_or(0);
    let result = match adapter.invoke(request).await {
        Ok(result) if answered_nothing(&result) => {
            return Err(ProbeError::Inconclusive {
                check: "window".to_owned(),
                error: nothing_answered(),
            });
        }
        Ok(result) => result,
        Err(error) if answers_the_check(error.class) => {
            return Err(ProbeError::Basic(refused(&error)));
        }
        Err(error) => {
            return Err(ProbeError::Inconclusive {
                check: "window".to_owned(),
                error,
            });
        }
    };
    let usage = result.usage;
    Ok(WindowReport {
        declared: constraints.context_limit,
        sent,
        reported: usage.provider_reported.then(|| {
            usage
                .input_tokens
                .saturating_add(usage.cached_input_tokens.unwrap_or(0))
                .saturating_add(usage.cache_write_tokens.unwrap_or(0))
        }),
        sentinel_returned: result.text().to_lowercase().contains(WINDOW_SENTINEL),
    })
}

/// A check's context: the suite's standing instruction, then `ask`.
fn instruction(ask: &str) -> Vec<SemanticMessage> {
    vec![
        SemanticMessage::text(
            SemanticRole::SystemPolicy,
            ContextAuthority::AdminSystemPolicy,
            "You are being checked by a contract test suite. Follow each instruction exactly \
             and briefly.",
        ),
        SemanticMessage::text(
            SemanticRole::CurrentUser,
            ContextAuthority::CurrentUserInstruction,
            ask,
        ),
    ]
}

/// The arguments of the first call of `tool`, if the model called it with
/// an object.
fn tool_arguments(result: &crate::contract::InferenceResult, tool: &str) -> Option<Value> {
    result
        .tool_calls()
        .into_iter()
        .find(|call| call.name == tool)
        .map(|call| serde_json::from_str::<Value>(&call.arguments).unwrap_or(Value::Null))
        .filter(Value::is_object)
}

fn described(result: &crate::contract::InferenceResult) -> String {
    let calls: Vec<&str> = result
        .tool_calls()
        .iter()
        .map(|call| call.name.as_str())
        .collect();
    format!(
        "finished {:?}{}{}",
        result.finish_reason,
        if calls.is_empty() {
            String::new()
        } else {
            format!(", calling {}", calls.join(", "))
        },
        match result.text() {
            text if text.trim().is_empty() => String::new(),
            text => format!(", saying {}", excerpt(&text)),
        }
    )
}

fn refused(error: &ProviderError) -> String {
    format!("refused {:?}: {}", error.class, excerpt(&error.message))
}

/// At most sixty characters of `text`, on one line.
fn excerpt(text: &str) -> String {
    let line: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match line.char_indices().nth(60) {
        Some((cut, _)) => format!("{:?}…", &line[..cut]),
        None => format!("{line:?}"),
    }
}

/// What a carried check adds of the levels it passed over, `levels`, at
/// each of which its first call's answer held no reasoning: nothing where
/// it passed over none.
fn unreasoned_below(levels: &[String]) -> String {
    match levels {
        [] => String::new(),
        [one] => format!("; at {one} its answer held no reasoning"),
        [rest @ .., last] => format!(
            "; at {} and {last} its answers held no reasoning",
            rest.join(", ")
        ),
    }
}

/// A level as the checks are named.
fn level_name(level: ReasoningIntensity) -> String {
    serde_json::to_value(level)
        .ok()
        .and_then(|v| v.as_str().map(str::to_lowercase))
        .unwrap_or_else(|| format!("{level:?}").to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    // A structured-output check fails for the deployment, never for its schema,
    // so the schema is one every adapter's provider can constrain to, and the
    // validator accepts what it asks for.
    #[test]
    fn the_suites_schema_is_one_every_provider_constrains_to() {
        let schema = structured_schema();
        for rules in [crate::fitting::ANTHROPIC, crate::fitting::OPENAI] {
            assert_eq!(
                crate::fitting::fitted(&schema, &rules),
                Some(schema.clone()),
                "as it stands"
            );
        }
        JsonSchemaValidator::new()
            .validate(&schema, &json!({ "word": "oath", "count": 3 }))
            .unwrap();
        assert!(
            JsonSchemaValidator::new()
                .validate(&schema, &json!({ "word": "oath", "count": 4 }))
                .is_err()
        );
    }

    // An answer with nothing in it concludes nothing. It is one finished as an
    // answer with no text but white space, no call, no structured output and no
    // refusal; anything the model said, and an answer that ended for a reason
    // of its own, is read by its check.
    #[test]
    fn only_a_finished_answer_holding_nothing_is_taken_for_nothing() {
        use crate::contract::{InferenceResult, ToolCall};
        let answer =
            |items: Vec<InferenceOutputItem>, finish_reason: FinishReason| InferenceResult {
                invocation_id: InvocationId::generate(),
                items,
                finish_reason,
                usage: oath_core::inference::Usage::default(),
                provider_request_id: None,
                provider_response_id: None,
                provider_state: None,
                reasoning_state: None,
                reasoning_carried: None,
                reasoning_unkept: None,
                learned: None,
                unfinished: None,
                allowances: Vec::new(),
                reached: None,
            };
        let text = |text: &str| InferenceOutputItem::AssistantText {
            text: text.to_owned(),
        };
        for nothing in [
            vec![],
            vec![text(""), text(" \n\t")],
            vec![InferenceOutputItem::ReasoningSummary {
                text: "thought about it".to_owned(),
            }],
        ] {
            assert!(
                answered_nothing(&answer(nothing.clone(), FinishReason::Stop)),
                "{nothing:?}"
            );
        }
        for something in [
            vec![text("Pink")],
            vec![text(" "), text("red")],
            vec![InferenceOutputItem::ToolCall(ToolCall {
                call_id: "1".to_owned(),
                name: "contract_echo".to_owned(),
                arguments: String::new(),
            })],
            vec![InferenceOutputItem::StructuredOutput { value: json!({}) }],
            vec![InferenceOutputItem::Refusal {
                message: String::new(),
                category: None,
            }],
        ] {
            assert!(
                !answered_nothing(&answer(something.clone(), FinishReason::Stop)),
                "{something:?}"
            );
        }
        for ended in [
            FinishReason::Length,
            FinishReason::ToolCall,
            FinishReason::Refusal,
            FinishReason::ContentFilter,
            FinishReason::Error,
        ] {
            assert!(!answered_nothing(&answer(vec![], ended)), "{ended:?}");
        }
    }

    // A probe asks each adapter for every level it can carry and every
    // capability, and keeps the deployment's declared limits.
    #[test]
    fn a_probe_opens_every_capability_and_keeps_the_limits() {
        let declared = ModelConstraints {
            context_limit: 32_000,
            output_limit: 512,
            supported_modalities: vec![oath_core::inference::Modality::Text],
            supported_reasoning: vec![ReasoningIntensity::Off],
            supports_tools: false,
            supports_structured_output: false,
            image_long_edge: None,
        };
        let opened = probing_constraints(&declared, ProviderKind::Anthropic);
        assert!(opened.supports_tools && opened.supports_structured_output);
        assert_eq!(opened.context_limit, 32_000);
        assert_eq!(opened.output_limit, 512);
        assert_eq!(
            opened.supported_reasoning,
            mappable_reasoning(ProviderKind::Anthropic)
        );
        assert!(
            !mappable_reasoning(ProviderKind::Anthropic).contains(&ReasoningIntensity::Minimal),
            "the Messages API maps no minimal level"
        );
    }

    // The Messages API has an effort for every level but `minimal`, `xhigh` and
    // `max` among them, so a probe asks an Anthropic deployment all six.
    #[test]
    fn a_probe_asks_the_messages_api_every_level_but_minimal() {
        use ReasoningIntensity as R;
        assert_eq!(
            mappable_reasoning(ProviderKind::Anthropic),
            [R::Off, R::Low, R::Medium, R::High, R::Xhigh, R::Max]
        );
    }

    // The Responses API has an effort for every level, so a probe asks an
    // OpenAI deployment each of them, `xhigh` and `max` among them; a
    // compatible server, whose `reasoning_effort` is its own, is asked none
    // above `HIGH`.
    #[test]
    fn a_probe_asks_the_responses_api_every_level_and_a_compatible_server_none_above_high() {
        assert_eq!(
            mappable_reasoning(ProviderKind::Openai),
            ReasoningIntensity::ALL
        );
        assert_eq!(
            mappable_reasoning(ProviderKind::OpenaiCompatible).last(),
            Some(&ReasoningIntensity::High)
        );
    }
}
