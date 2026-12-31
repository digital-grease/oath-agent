//! Interpreting provider output into harness actions.
//!
//! Two vocabularies meet here and must not be collapsed. A provider knows five
//! kinds of output item and nothing else; `DirectToolCall`,
//! `PythonExecutionRequest`, `AgentDelegationRequest`, `TaskStateProposal`, and
//! `MemoryProposal` are things only this harness means.
//!
//! This module is the one place that converts between them, and the one place
//! that checks the normalized result is a shape permits: at most one
//! `StructuredOutput`, because an invocation requests at most one schema.
//!
//! # Why harness actions arrive as tool calls
//!
//! Because every harness action arrives as a named tool call, the ones that reach a
//! capability cross the capability broker on the same path as any other tool, and
//! there is no second route to delegation or to a memory write. An alternative
//! design — a distinct output item per harness concept — would oblige every future
//! adapter to hold an opinion about this harness's memory pipeline, which is the
//! coupling exists to prevent.
//!
//! One action reaches no capability. A [`HarnessAction::TaskStateProposal`] is
//! validated by the host against checks rather than authorized, because none of the
//! twelve capability namespaces covers task state deriving one from a tool name.
//! That is a documented tension rather than a gap the implementation may close on
//! its own: minting a namespace is an authority decision, before it can be in code.

use oath_inference::contract::{InferenceOutputItem, InferenceResult, ToolCall};

/// Tool names that carry harness semantics.
///
/// **The design owns this table.** It is reproduced here as data rather than as
/// a `match` arm so that the specification conformance check
/// can compare the two, and so that adding a sixth entry is visibly a change to a
/// specification rather than a line of code someone slipped in.
///
/// Every other tool name is an ordinary [`HarnessAction::DirectToolCall`]; so in
/// as many words, using `workspace.patch` as its example of the ordinary case.
pub const HARNESS_ACTION_TOOLS: &[(&str, &str)] = &[
    ("python.execute", "PythonExecutionRequest"),
    ("agents.delegate", "AgentDelegationRequest"),
    ("task.update", "TaskStateProposal"),
    ("memory.propose", "MemoryProposal"),
];

/// What the loop does with one tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HarnessAction {
    /// Dispatch through the tool catalogue.
    DirectToolCall(ToolCall),
    /// Run code in the persistent Python environment.
    PythonExecutionRequest(ToolCall),
    /// Create a child agent with its own task contract.
    AgentDelegationRequest(ToolCall),
    /// Propose a change to execution state.
    TaskStateProposal(ToolCall),
    /// Propose a memory.
    MemoryProposal(ToolCall),
}

impl HarnessAction {
    /// The tool call this action was derived from.
    #[must_use]
    pub const fn call(&self) -> &ToolCall {
        match self {
            Self::DirectToolCall(call)
            | Self::PythonExecutionRequest(call)
            | Self::AgentDelegationRequest(call)
            | Self::TaskStateProposal(call)
            | Self::MemoryProposal(call) => call,
        }
    }

    /// The action's display name, spells it.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::DirectToolCall(_) => "DirectToolCall",
            Self::PythonExecutionRequest(_) => "PythonExecutionRequest",
            Self::AgentDelegationRequest(_) => "AgentDelegationRequest",
            Self::TaskStateProposal(_) => "TaskStateProposal",
            Self::MemoryProposal(_) => "MemoryProposal",
        }
    }

    /// Whether this build can carry the action out.
    ///
    /// One of the five belongs to a subsystem later work delivers. They are still
    /// *interpreted* here, because the interpretation layer is what owns and a
    /// model that calls `memory.propose` should be told the tool is unavailable
    /// rather than have its call silently treated as an ordinary one.
    ///
    /// A Python execution is available in this build; whether a given host
    /// runs Python is the host's to say, and the loop says it.
    #[must_use]
    pub const fn is_available(&self) -> bool {
        // Every action is available in this build; whether a host offers
        // Python, memory or delegation is the host's to say, and the loop says
        // it.
        matches!(
            self,
            Self::DirectToolCall(_)
                | Self::PythonExecutionRequest(_)
                | Self::TaskStateProposal(_)
                | Self::MemoryProposal(_)
                | Self::AgentDelegationRequest(_)
        )
    }

    /// Which milestone delivers the subsystem this action needs.
    #[must_use]
    pub const fn awaited_milestone(&self) -> Option<&'static str> {
        match self {
            Self::DirectToolCall(_)
            | Self::PythonExecutionRequest(_)
            | Self::TaskStateProposal(_)
            | Self::MemoryProposal(_)
            | Self::AgentDelegationRequest(_) => None,
        }
    }
}

/// Interpret one tool call.
///
/// The tool's *name* selects the action; nothing about the arguments does. That
/// keeps the mapping a lookup rather than a parse, which is why can own it as a
/// table.
#[must_use]
pub fn interpret_call(call: &ToolCall) -> HarnessAction {
    match call.name.as_str() {
        "python.execute" => HarnessAction::PythonExecutionRequest(call.clone()),
        "agents.delegate" => HarnessAction::AgentDelegationRequest(call.clone()),
        "task.update" => HarnessAction::TaskStateProposal(call.clone()),
        "memory.propose" => HarnessAction::MemoryProposal(call.clone()),
        _ => HarnessAction::DirectToolCall(call.clone()),
    }
}

/// A model's declining, or its provider's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declined {
    /// What was said of it, in the model's words or its provider's.
    pub message: String,
    /// The provider's name for what was declined, where it gave one.
    pub category: Option<String>,
    /// Whether the provider's policy or filter stopped it, rather than the
    /// model declining: never sent again, to any model.
    pub blocked: bool,
}

/// Everything the loop takes from one model result.
///
/// Not everything the loop acts on arrives through the tool-name table: a
/// `StructuredOutput` may satisfy a typed deliverable without being a tool call
/// at all. Both routes are represented here so the loop has one thing to look
/// at.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct InterpretedOutput {
    /// The harness actions, in the order the model produced them.
    pub actions: Vec<HarnessAction>,
    /// The assistant's text, concatenated.
    pub assistant_text: String,
    /// Schema-constrained output, when the model produced any.
    pub structured_output: Option<serde_json::Value>,
    /// That it declined, and what was said of it: the whole of the answer,
    /// since nothing else a refused answer holds is one.
    pub refusal: Option<Declined>,
    /// Provider-visible reasoning summaries.
    ///
    /// Private chain-of-thought is not part of the durable contract. A summary
    /// the provider chose to expose is ordinary output, and the runtime never
    /// requires one.
    pub reasoning_summaries: Vec<String>,
    /// What the model wrote for the person as it worked, in order: shown and
    /// recorded, and no part of its answer.
    pub progress: Vec<String>,
}

impl InterpretedOutput {
    /// Whether the model asked for anything to be done.
    #[must_use]
    pub fn has_actions(&self) -> bool {
        !self.actions.is_empty()
    }

    /// Whether the model produced a user-visible answer.
    #[must_use]
    pub fn has_answer(&self) -> bool {
        !self.assistant_text.trim().is_empty()
    }

    /// Whether the model gave nothing to take: no text, whitespace alone
    /// being none, no refusal, no call and no structured value. What it wrote
    /// of its progress is none of them.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.has_answer()
            && !self.has_actions()
            && self.refusal.is_none()
            && self.structured_output.is_none()
    }
}

/// Whether a call's `arguments` are one complete JSON object, the only
/// arguments a call is ever run: anything else, a call cut off, absent
/// arguments, a list or a string, is malformed, never dispatched, and the model
/// is told, as for a tool that does not exist.
#[must_use]
pub fn arguments_complete(arguments: &str) -> bool {
    serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(arguments).is_ok()
}

/// Whether an answer that finished so was cut off before its end, so none
/// of its calls may run and its text is not the turn's answer: at the output
/// limit, or for a reason the provider gave that this build does not know or
/// none at all, a Chat Completions stream that reached `[DONE]` with no finish
/// among them. Read as cut off since nothing says the answer ended.
#[must_use]
pub const fn cut_off(finish_reason: oath_core::inference::FinishReason) -> bool {
    matches!(
        finish_reason,
        oath_core::inference::FinishReason::Length | oath_core::inference::FinishReason::Unknown
    )
}

/// A provider result that does not satisfy the normalized contract.
///
/// Distinct from a provider *failure*, which is an
/// [`oath_inference::error::ErrorClass`]: the call succeeded and returned items,
/// and the items are not a shape permits. The loop cannot act on it and must not
/// guess which part to believe.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NormalizationError {
    /// More than one [`InferenceOutputItem::StructuredOutput`] in one result.
    ///
    /// An invocation requests at most one schema, so a second structured item
    /// answers the same schema with nothing to tell the two apart. Keeping the
    /// first, keeping the last, or merging them are three different guesses
    /// about which one the model meant, and none of them is the reader's to
    /// make.
    #[error("the result carried {count} structured outputs; at most one is permitted")]
    MultipleStructuredOutputs {
        /// How many arrived.
        count: usize,
    },
    /// More than one [`InferenceOutputItem::Refusal`] in one result.
    ///
    /// A result carries at most one refusal, for the same reason it carries at
    /// most one structured output. Two accounts of declining are two answers to
    /// one question.
    #[error("the result carried {count} refusals; at most one is permitted")]
    MultipleRefusals {
        /// How many arrived.
        count: usize,
    },
}

/// Interpret a whole model result.
///
/// # Errors
///
/// Returns [`NormalizationError`] when the items are not a shape permits. The
/// cardinality is checked here rather than in the adapter because this is the
/// layer makes responsible for reading the vocabulary, and checking it once is
/// what keeps every future adapter from having to.
pub fn interpret(result: &InferenceResult) -> Result<InterpretedOutput, NormalizationError> {
    let structured = result
        .items
        .iter()
        .filter(|item| matches!(item, InferenceOutputItem::StructuredOutput { .. }))
        .count();
    let refusals = result
        .items
        .iter()
        .filter(|item| matches!(item, InferenceOutputItem::Refusal { .. }))
        .count();
    if refusals > 1 {
        return Err(NormalizationError::MultipleRefusals { count: refusals });
    }
    // A refusal is the whole of its answer. What came with it, text, a value or
    // a call, was written before the model stopped, and the providers say of
    // each that it is not to be used: a refusal may come after a complete call,
    // and is the one signal that should stop an effect.
    if let Some((message, category)) = result.items.iter().find_map(|item| match item {
        InferenceOutputItem::Refusal { message, category } => Some((message, category)),
        _ => None,
    }) {
        return Ok(InterpretedOutput {
            refusal: Some(Declined {
                message: message.clone(),
                category: category.clone(),
                blocked: result.finish_reason == oath_core::inference::FinishReason::ContentFilter,
            }),
            ..InterpretedOutput::default()
        });
    }
    if structured > 1 {
        return Err(NormalizationError::MultipleStructuredOutputs { count: structured });
    }

    let mut output = InterpretedOutput::default();
    for item in &result.items {
        match item {
            InferenceOutputItem::AssistantText { text } => output.assistant_text.push_str(text),
            InferenceOutputItem::ToolCall(call) => output.actions.push(interpret_call(call)),
            InferenceOutputItem::ReasoningSummary { text } => {
                output.reasoning_summaries.push(text.clone());
            }
            InferenceOutputItem::Progress { text } => output.progress.push(text.clone()),
            // At most one, checked above, so `Option` is the shape rather than a
            // narrowing: this assignment cannot overwrite an earlier value.
            InferenceOutputItem::StructuredOutput { value } => {
                output.structured_output = Some(value.clone());
            }
            // `InferenceOutputItem` is `#[non_exhaustive]`. A variant this build
            // does not know is not silently dropped as text: it is ignored here
            // and the arm exists so adding one is a deliberate edit.
            _ => {}
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::inference::{FinishReason, Usage};

    fn call(name: &str) -> ToolCall {
        ToolCall {
            call_id: "1".into(),
            name: name.into(),
            arguments: "{}".into(),
        }
    }

    fn result(items: Vec<InferenceOutputItem>) -> InferenceResult {
        InferenceResult {
            invocation_id: oath_core::ids::InvocationId::generate(),
            items,
            finish_reason: FinishReason::Stop,
            usage: Usage::default(),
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
            found: None,
        }
    }

    #[test]
    fn the_mapping_matches_the_table_the_agent_loop_owns() {
        // 20. If this drifts, a model's `task.update` becomes an ordinary tool
        // call and the contract-amendment guard is never reached.
        for (name, expected) in HARNESS_ACTION_TOOLS {
            assert_eq!(interpret_call(&call(name)).name(), *expected, "{name}");
        }
        assert_eq!(HARNESS_ACTION_TOOLS.len(), 4);
    }

    #[test]
    fn an_ordinary_tool_call_is_a_direct_tool_call() {
        // The design uses `workspace.patch` as its example of the ordinary
        // case, own tools are ordinary in exactly the same way.
        for name in [
            "workspace.patch",
            "inspect.file",
            "inspect.search",
            "exec",
            "patch",
            "something.nobody.has.written.yet",
        ] {
            assert!(matches!(
                interpret_call(&call(name)),
                HarnessAction::DirectToolCall(_)
            ));
        }
    }

    #[test]
    fn a_harness_action_is_never_mistaken_for_a_direct_tool() {
        // The failure that would matter: `task.update` dispatched through the
        // tool catalogue would write execution state with no validation at all.
        for (name, _) in HARNESS_ACTION_TOOLS {
            assert!(
                !matches!(
                    interpret_call(&call(name)),
                    HarnessAction::DirectToolCall(_)
                ),
                "{name} must not fall through to the tool catalogue"
            );
        }
    }

    #[test]
    fn every_harness_action_is_interpreted_and_available_in_this_build() {
        // The interpretation layer is. Delivered child agents:
        // `agents.delegate` is its own action and available; whether a host
        // offers it is the host's to say.
        let delegate = interpret_call(&call("agents.delegate"));
        assert!(matches!(delegate, HarnessAction::AgentDelegationRequest(_)));
        assert!(delegate.is_available());
        assert!(delegate.awaited_milestone().is_none());

        // Delivered native memory: `memory.propose` is its own action, and
        // available.
        let memory = interpret_call(&call("memory.propose"));
        assert!(matches!(memory, HarnessAction::MemoryProposal(_)));
        assert!(memory.is_available());
        assert_eq!(memory.awaited_milestone(), None);

        // Delivered persistent Python: interpreted as its own action, and
        // available.
        let python = interpret_call(&call("python.execute"));
        assert!(matches!(python, HarnessAction::PythonExecutionRequest(_)));
        assert!(python.is_available());
        assert_eq!(python.awaited_milestone(), None);

        let update = interpret_call(&call("task.update"));
        assert!(update.is_available());
        assert_eq!(update.awaited_milestone(), None);
    }

    #[test]
    fn text_and_tool_calls_can_arrive_together() {
        // "A single response may contain multiple compatible items."
        let interpreted = interpret(&result(vec![
            InferenceOutputItem::AssistantText {
                text: "let me look".into(),
            },
            InferenceOutputItem::ToolCall(call("inspect.file")),
        ]))
        .expect("a well-formed result");
        assert!(interpreted.has_answer());
        assert!(interpreted.has_actions());
        assert_eq!(interpreted.assistant_text, "let me look");
    }

    #[test]
    fn a_second_structured_output_is_refused_rather_than_resolved() {
        // An invocation requests at most one schema, so two structured items
        // answer the same schema. Keeping the first, keeping the last, or
        // merging them are three guesses about which the model meant. The loop
        // makes none of them.
        let refused = interpret(&result(vec![
            InferenceOutputItem::StructuredOutput {
                value: serde_json::json!({ "answer": "first" }),
            },
            InferenceOutputItem::StructuredOutput {
                value: serde_json::json!({ "answer": "second" }),
            },
        ]))
        .expect_err("two structured outputs are not a shape the vocabulary permits");
        assert_eq!(
            refused,
            NormalizationError::MultipleStructuredOutputs { count: 2 }
        );
        // And the message says what was wrong, not merely that something was.
        assert!(refused.to_string().contains("at most one"));
    }

    #[test]
    fn one_structured_output_beside_other_items_is_fine() {
        // The cardinality rule is about `StructuredOutput` alone. "A single
        // response may contain multiple compatible items."
        let interpreted = interpret(&result(vec![
            InferenceOutputItem::AssistantText {
                text: "here it is".into(),
            },
            InferenceOutputItem::StructuredOutput {
                value: serde_json::json!({ "answer": 42 }),
            },
            InferenceOutputItem::ToolCall(oath_inference::contract::ToolCall {
                call_id: "1".into(),
                name: "workspace.patch".into(),
                arguments: "{}".into(),
            }),
        ]))
        .expect("one structured output among others");
        assert!(interpreted.structured_output.is_some());
        assert!(interpreted.has_answer());
        assert_eq!(interpreted.actions.len(), 1);
    }

    #[test]
    fn structured_output_is_not_a_tool_call() {
        // "StructuredOutput may satisfy a typed deliverable without being a tool
        // call." Treating it as one would dispatch a deliverable.
        let interpreted = interpret(&result(vec![InferenceOutputItem::StructuredOutput {
            value: serde_json::json!({ "answer": 42 }),
        }]))
        .expect("a well-formed result");
        assert!(!interpreted.has_actions());
        assert_eq!(
            interpreted.structured_output,
            Some(serde_json::json!({ "answer": 42 }))
        );
    }

    #[test]
    fn a_refusal_is_kept_apart_from_an_answer() {
        // A refusal is not an availability failure, and it is not an answer
        // either. Folding it into assistant text would lose both facts.
        let interpreted = interpret(&result(vec![InferenceOutputItem::Refusal {
            message: "I will not do that".into(),
            category: Some("cyber".into()),
        }]))
        .expect("a well-formed result");
        assert_eq!(
            interpreted.refusal,
            Some(Declined {
                message: "I will not do that".into(),
                category: Some("cyber".into()),
                blocked: false,
            })
        );
        assert!(!interpreted.has_answer());
    }

    // What a refused answer holds beside its refusal, text, a value or a
    // complete call, is no part of an answer: none is shown as one and no call
    // is run. A provider's filter stopping it is told from a model declining.
    #[test]
    fn a_refusal_is_the_whole_of_its_answer() {
        let mut refused = result(vec![
            InferenceOutputItem::AssistantText {
                text: "First, open the".into(),
            },
            InferenceOutputItem::ToolCall(call("exec")),
            InferenceOutputItem::StructuredOutput {
                value: serde_json::json!({ "a": 1 }),
            },
            InferenceOutputItem::Refusal {
                message: "no".into(),
                category: None,
            },
        ]);
        let read = interpret(&refused).expect("a well-formed result");
        assert!(!read.has_actions() && !read.has_answer());
        assert_eq!(read.structured_output, None);
        assert!(read.refusal.is_some_and(|declined| !declined.blocked));
        refused.finish_reason = FinishReason::ContentFilter;
        let read = interpret(&refused).expect("a well-formed result");
        assert!(read.refusal.is_some_and(|declined| declined.blocked));
    }

    #[test]
    fn a_reasoning_summary_is_ordinary_output() {
        // A provider-visible summary may appear; the runtime never requires one
        // and never treats it as the answer.
        let interpreted = interpret(&result(vec![
            InferenceOutputItem::ReasoningSummary {
                text: "considering the options".into(),
            },
            InferenceOutputItem::AssistantText {
                text: "the answer".into(),
            },
        ]))
        .expect("a well-formed result");
        assert_eq!(interpreted.reasoning_summaries.len(), 1);
        assert_eq!(interpreted.assistant_text, "the answer");
    }

    // Only one complete JSON object is a call's arguments.
    #[test]
    fn only_one_complete_json_object_is_a_calls_arguments() {
        for complete in ["{}", "{\"path\":\"a\"}", " { \"a\": [1, {}] } "] {
            assert!(arguments_complete(complete), "{complete}");
        }
        for malformed in [
            "",
            " ",
            "{",
            "{\"path\":\"a",
            "null",
            "[]",
            "\"{}\"",
            "1",
            "{} {}",
        ] {
            assert!(!arguments_complete(malformed), "{malformed:?}");
        }
    }

    // At the output limit, and for a finish nothing says ended the answer, it
    // was cut off; no other finish was.
    #[test]
    fn an_answer_at_its_limit_or_with_no_known_finish_was_cut_off() {
        assert!(cut_off(FinishReason::Length));
        assert!(cut_off(FinishReason::Unknown));
        for finished in [
            FinishReason::Stop,
            FinishReason::ToolCall,
            FinishReason::Refusal,
            FinishReason::ContentFilter,
        ] {
            assert!(!cut_off(finished), "{finished:?}");
        }
    }

    // Whitespace alone is no answer, and an answer with anything else in it is
    // not empty.
    #[test]
    fn an_answer_of_whitespace_alone_is_empty() {
        let empty = interpret(&result(vec![InferenceOutputItem::AssistantText {
            text: " \n\t ".into(),
        }]))
        .unwrap();
        assert!(empty.is_empty());
        assert!(interpret(&result(Vec::new())).unwrap().is_empty());
        for item in [
            InferenceOutputItem::AssistantText { text: "a".into() },
            InferenceOutputItem::ToolCall(call("inspect.file")),
            InferenceOutputItem::Refusal {
                message: String::new(),
                category: None,
            },
            InferenceOutputItem::StructuredOutput {
                value: serde_json::json!({}),
            },
        ] {
            assert!(!interpret(&result(vec![item])).unwrap().is_empty());
        }
    }

    #[test]
    fn several_tool_calls_keep_their_order() {
        // The runtime decides ordering, but it can only do that if the
        // model's order survives interpretation.
        let interpreted = interpret(&result(vec![
            InferenceOutputItem::ToolCall(call("inspect.file")),
            InferenceOutputItem::ToolCall(call("inspect.search")),
            InferenceOutputItem::ToolCall(call("task.update")),
        ]))
        .expect("a well-formed result");
        let names: Vec<&str> = interpreted
            .actions
            .iter()
            .map(|a| a.call().name.as_str())
            .collect();
        assert_eq!(names, vec!["inspect.file", "inspect.search", "task.update"]);
    }
}
