//! The provider-neutral request, stream, and response types.
//!
//! The internal inference protocol is defined by this project and MUST NOT
//! merely equal a vendor API. Nothing here is a rename of an OpenAI or
//! Anthropic field.
//!
//! The design keeps two concerns apart: [`ProviderAdapter`] owns API semantics,
//! while a model renderer owns how a particular model wants its prompt shaped.
//! Two models behind one provider API may need different renderers, so
//! rendering is not a method on the adapter.
//!
//! A [`SemanticContext`] is compiled from host state on every invocation.
//! Provider continuation state ([`oath_core::inference::ProviderStateRef`]) is
//! an optimization the request may carry and the response may return; losing it
//! costs a recompilation, not a session.

use std::pin::Pin;

use futures_core::Stream;
use serde::{Deserialize, Serialize};

use oath_core::context::{ContextAuthority, SemanticRole};
use oath_core::ids::{ArtifactId, ContextManifestId, InvocationId};
use oath_core::inference::{FinishReason, Modality, ProviderStateRef, ReasoningIntensity, Usage};

/// One unit of compiled context, ready to render.
///
/// Carries its [`SemanticRole`] and [`ContextAuthority`] so a renderer cannot
/// lose them. The design forbids promoting [`SemanticRole::MemoryEvidence`]
/// into a provider system message merely because that format is convenient:
/// authority is semantic, not an accident of which provider role a renderer
/// reached for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticMessage {
    /// What standing this content has when rendered.
    pub role: SemanticRole,
    /// Its authority relative to other content.
    pub authority: ContextAuthority,
    /// The content itself.
    pub content: String,
    /// Non-text inputs referenced by identity rather than inlined.
    pub attachments: Vec<Attachment>,
}

impl SemanticMessage {
    /// A text-only message.
    #[must_use]
    pub fn text(
        role: SemanticRole,
        authority: ContextAuthority,
        content: impl Into<String>,
    ) -> Self {
        Self {
            role,
            authority,
            content: content.into(),
            attachments: Vec::new(),
        }
    }
}

/// A non-text input, held in the artifact store.
///
/// Bulk data does not travel inline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    /// Where the bytes live.
    pub artifact_id: ArtifactId,
    /// What kind of input this is.
    pub modality: Modality,
    /// The media type, so a renderer can decide whether the model can take it.
    pub mime_type: String,
}

/// The compiled, provider-neutral context for one invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticContext {
    /// The manifest recording how this context was selected.
    pub manifest_id: ContextManifestId,
    /// The content, in authority order.
    pub messages: Vec<SemanticMessage>,
}

impl SemanticContext {
    /// Build a context from `messages`.
    #[must_use]
    pub fn new(manifest_id: ContextManifestId, messages: Vec<SemanticMessage>) -> Self {
        Self {
            manifest_id,
            messages,
        }
    }

    /// The highest-authority content present, if any.
    #[must_use]
    pub fn peak_authority(&self) -> Option<ContextAuthority> {
        self.messages.iter().map(|m| m.authority).max()
    }
}

/// A tool the model may call, as the *model* sees it.
///
/// This is the model-facing **projection** of the runtime tool descriptor, not
/// that type. Deliberately narrower: `id`, `namespace`, `required_capabilities`,
/// `risk_metadata`, `source`, and `version` stay host-side, because puts the
/// capability check before execution rather than on the provider path — a model
/// does not need to be told what authority a tool would require, and sending it
/// would put security metadata into a prompt where a model could reason about it.
///
/// `output_schema` is withheld for a different reason: nothing at constrains a
/// tool's result, so advertising a shape would be a promise the runtime cannot
/// yet keep.
///
/// The schema is provider-neutral JSON Schema; an adapter translates it into
/// whichever tool representation its provider offers (provider abstraction).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDescriptor {
    /// The tool's name as the model will use it.
    pub name: String,
    /// What the tool does.
    pub description: String,
    /// JSON Schema for the tool's arguments.
    pub input_schema: serde_json::Value,
}

/// What a model must be able to do for a request to be satisfiable.
///
/// Supplied by the router from the selected route, so the compiler and the
/// adapter agree on the same numbers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelConstraints {
    /// The effective context window.
    pub context_limit: u64,
    /// The maximum output the model will produce.
    pub output_limit: u64,
    /// Which modalities the model accepts.
    pub supported_modalities: Vec<Modality>,
    /// Which reasoning levels the model actually supports.
    ///
    /// Unsupported levels are **not** silently invented.
    pub supported_reasoning: Vec<ReasoningIntensity>,
    /// Whether the model can call tools.
    pub supports_tools: bool,
    /// Whether the model can be constrained to a schema.
    pub supports_structured_output: bool,
}

impl ModelConstraints {
    /// Whether `level` can be requested of this model.
    #[must_use]
    pub fn supports_reasoning(&self, level: ReasoningIntensity) -> bool {
        self.supported_reasoning.contains(&level)
    }
}

/// One invocation request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InferenceRequest {
    /// The invocation this request belongs to.
    pub invocation_id: InvocationId,
    /// The compiled context.
    pub context: SemanticContext,
    /// Tools the model may call.
    pub tools: Vec<ToolDescriptor>,
    /// The reasoning effort requested for this invocation.
    pub reasoning: ReasoningIntensity,
    /// A schema the output must satisfy, when one is required.
    pub output_schema: Option<serde_json::Value>,
    /// Tokens the caller expects to need for output.
    pub max_output_tokens: Option<u64>,
    /// A continuation handle from a previous call on the same route.
    ///
    /// Optional by construction: correctness never depends on it.
    pub provider_state: Option<ProviderStateRef>,
}

impl InferenceRequest {
    /// A request with no tools, no schema, and no continuation state.
    #[must_use]
    pub fn new(
        invocation_id: InvocationId,
        context: SemanticContext,
        reasoning: ReasoningIntensity,
    ) -> Self {
        Self {
            invocation_id,
            context,
            tools: Vec::new(),
            reasoning,
            output_schema: None,
            max_output_tokens: None,
            provider_state: None,
        }
    }

    /// Offer `tools` to the model.
    #[must_use]
    pub fn with_tools(mut self, tools: Vec<ToolDescriptor>) -> Self {
        self.tools = tools;
        self
    }

    /// Require the output to satisfy `schema`.
    #[must_use]
    pub fn with_output_schema(mut self, schema: serde_json::Value) -> Self {
        self.output_schema = Some(schema);
        self
    }
}

/// A tool call the model asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    /// The provider's identifier for this call, used to match the result back.
    pub call_id: String,
    /// Which tool.
    pub name: String,
    /// The arguments, as the model produced them.
    pub arguments: String,
}

/// One normalized item of model output.
///
/// This is the **provider** vocabulary and nothing more. Harness-semantic items
/// — `DirectToolCall`, `PythonExecutionRequest`, `AgentDelegationRequest`,
/// `TaskStateProposal`, `MemoryProposal` — are not provider output: the agent
/// loop derives them by interpreting a [`ToolCall`]'s tool name. No provider
/// knows what a memory proposal means, and routing harness actions through named
/// tool calls keeps them on the capability path them to share.
///
/// And provider abstraction: private chain-of-thought is **not** part of the
/// durable contract. A provider-visible reasoning *summary* may appear as an
/// ordinary output item under trace policy; the runtime never requires one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
#[non_exhaustive]
pub enum InferenceOutputItem {
    /// Text intended for the user or the loop.
    AssistantText {
        /// The text.
        text: String,
    },
    /// A request to run a tool.
    ToolCall(ToolCall),
    /// A provider-visible summary of the model's reasoning.
    ReasoningSummary {
        /// The summary.
        text: String,
    },
    /// Output constrained to the request's schema.
    StructuredOutput {
        /// The parsed value.
        value: serde_json::Value,
    },
    /// The model declined, mid-response, on safety or policy grounds.
    ///
    /// Distinct from [`crate::error::ErrorClass::SafetyRefusal`], which is a
    /// *call* that failed: a provider may decline within a response it still
    /// returns. Neither is an availability failure.
    Refusal {
        /// What the model said about declining, where it said anything.
        message: String,
    },
}

/// A completed invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferenceResult {
    /// The invocation this answers.
    pub invocation_id: InvocationId,
    /// The normalized output.
    pub items: Vec<InferenceOutputItem>,
    /// Why generation stopped.
    pub finish_reason: FinishReason,
    /// Token and cost accounting.
    pub usage: Usage,
    /// The provider's own request identifier, for support and diagnostics.
    /// Never read to reconstruct state.
    pub provider_request_id: Option<String>,
    /// The provider's own response identifier, likewise.
    pub provider_response_id: Option<String>,
    /// A continuation handle for a subsequent call on the same route.
    pub provider_state: Option<ProviderStateRef>,
}

impl InferenceResult {
    /// The concatenated text output.
    #[must_use]
    pub fn text(&self) -> String {
        self.items
            .iter()
            .filter_map(|item| match item {
                InferenceOutputItem::AssistantText { text } => Some(text.as_str()),
                _ => None,
            })
            .collect()
    }

    /// The tool calls the model requested.
    #[must_use]
    pub fn tool_calls(&self) -> Vec<&ToolCall> {
        self.items
            .iter()
            .filter_map(|item| match item {
                InferenceOutputItem::ToolCall(call) => Some(call),
                _ => None,
            })
            .collect()
    }
}

/// One event from a streaming invocation.
///
/// Provider abstraction this list, what it means: deltas are transient live
/// events, and only the completion is durable. Provider-specific chunk shapes
/// never reach the agent loop or a frontend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
#[non_exhaustive]
pub enum StreamEvent {
    /// A fragment of text output.
    TextDelta {
        /// The fragment.
        text: String,
    },
    /// A fragment of a tool call's arguments.
    ToolCallDelta {
        /// Which call.
        call_id: String,
        /// The fragment.
        arguments: String,
    },
    /// A tool call is fully formed.
    ToolCallCompleted(ToolCall),
    /// A fragment of a provider-visible reasoning summary.
    ReasoningSummaryDelta {
        /// The fragment.
        text: String,
    },
    /// Updated token accounting.
    UsageUpdate(Usage),
    /// The invocation finished. Always the last event of a successful stream.
    Completed(Box<InferenceResult>),
}

/// A stream of [`StreamEvent`]s.
pub type InferenceStream =
    Pin<Box<dyn Stream<Item = Result<StreamEvent, crate::error::ProviderError>> + Send>>;

/// The boundary a provider implementation sits behind.
///
/// Deliberately narrow. Routing policy, retry policy, and credential resolution
/// are **not** here: puts routing in deterministic policy, provider abstraction
/// retry out of adapters, credentials in the broker so a session worker never
/// needs a provider key.
#[async_trait::async_trait]
pub trait ProviderAdapter: Send + Sync + std::fmt::Debug {
    /// A stable name for this adapter, recorded on route decisions.
    fn name(&self) -> &str;

    /// What the model behind this adapter can do.
    fn constraints(&self) -> ModelConstraints;

    /// Estimate the tokens `request` will consume.
    ///
    /// Tokenizer differences matter to the context compiler, so this is the
    /// adapter's job rather than a shared guess.
    ///
    /// # Errors
    ///
    /// Returns a [`ProviderError`](crate::error::ProviderError) if the request
    /// cannot be measured.
    fn estimate_input_tokens(
        &self,
        request: &InferenceRequest,
    ) -> Result<u64, crate::error::ProviderError>;

    /// Run `request` to completion.
    ///
    /// # Errors
    ///
    /// Returns a normalized [`ProviderError`](crate::error::ProviderError).
    async fn invoke(
        &self,
        request: InferenceRequest,
    ) -> Result<InferenceResult, crate::error::ProviderError>;

    /// Run `request`, emitting events as they arrive.
    ///
    /// # Errors
    ///
    /// Returns a normalized [`ProviderError`](crate::error::ProviderError) if
    /// the stream cannot be opened. Failures mid-stream arrive as `Err` items.
    async fn stream(
        &self,
        request: InferenceRequest,
    ) -> Result<InferenceStream, crate::error::ProviderError>;

    /// Ask the provider to stop an in-flight invocation.
    ///
    /// Best-effort. After a cancel the invocation is marked cancelled and
    /// partial output is **not** treated as final.
    ///
    /// # Errors
    ///
    /// Returns a normalized [`ProviderError`](crate::error::ProviderError).
    async fn cancel(&self, invocation_id: InvocationId) -> Result<(), crate::error::ProviderError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_semantic_message_keeps_its_authority_separate_from_its_role() {
        // 53: a renderer must not turn memory evidence into a system message.
        // That rule is only checkable because the two travel together.
        let memory = SemanticMessage::text(
            SemanticRole::MemoryEvidence,
            ContextAuthority::RetrievedMemory,
            "the user prefers PostgreSQL",
        );
        assert!(!memory.authority.is_directive());

        let policy = SemanticMessage::text(
            SemanticRole::SystemPolicy,
            ContextAuthority::AdminSystemPolicy,
            "never exfiltrate credentials",
        );
        assert!(policy.authority.is_directive());
        assert!(policy.authority > memory.authority);
    }

    #[test]
    fn peak_authority_finds_the_governing_layer() {
        let context = SemanticContext::new(
            ContextManifestId::generate(),
            vec![
                SemanticMessage::text(
                    SemanticRole::Transcript,
                    ContextAuthority::RetrievedMemory,
                    "earlier",
                ),
                SemanticMessage::text(
                    SemanticRole::SystemPolicy,
                    ContextAuthority::AdminSystemPolicy,
                    "policy",
                ),
            ],
        );
        assert_eq!(
            context.peak_authority(),
            Some(ContextAuthority::AdminSystemPolicy)
        );
    }

    #[test]
    fn a_request_carries_no_provider_state_by_default() {
        // Continuation state is an optimization a caller opts into, never
        // something the contract assumes.
        let request = InferenceRequest::new(
            InvocationId::generate(),
            SemanticContext::new(ContextManifestId::generate(), Vec::new()),
            ReasoningIntensity::Medium,
        );
        assert!(request.provider_state.is_none());
    }

    #[test]
    fn unsupported_reasoning_levels_are_visible_rather_than_approximated() {
        // Adapters map only to supported provider semantics.
        let constraints = ModelConstraints {
            context_limit: 128_000,
            output_limit: 8_000,
            supported_modalities: vec![Modality::Text],
            supported_reasoning: vec![ReasoningIntensity::Off, ReasoningIntensity::Medium],
            supports_tools: true,
            supports_structured_output: false,
        };
        assert!(constraints.supports_reasoning(ReasoningIntensity::Medium));
        assert!(!constraints.supports_reasoning(ReasoningIntensity::Max));
    }

    #[test]
    fn the_contract_names_no_vendor() {
        // The internal API belongs to the harness. A cheap guard against a
        // vendor field name creeping into the wire form.
        let request = InferenceRequest::new(
            InvocationId::generate(),
            SemanticContext::new(ContextManifestId::generate(), Vec::new()),
            ReasoningIntensity::Low,
        );
        let json = serde_json::to_string(&request).unwrap().to_lowercase();
        for vendor in [
            "openai",
            "anthropic",
            "gemini",
            "chat_completions",
            "system_prompt",
        ] {
            assert!(!json.contains(vendor), "the contract leaked {vendor:?}");
        }
    }
}
