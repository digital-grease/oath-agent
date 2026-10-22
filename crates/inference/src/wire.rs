//! What every live adapter renders and reads the same way, whatever its wire
//! format.
//!
//! Which fragments have system standing is the harness's rule, not a
//! vendor's: only `SYSTEM_POLICY` and `AGENT_CONTRACT`, and every other
//! fragment goes into one user input in the compiled order, wrapped in an
//! element naming its semantic role. Each adapter puts the two parts where its
//! API keeps them.

use std::collections::HashMap;

use oath_core::context::SemanticRole;

use crate::contract::{InferenceRequest, ToolDescriptor};
use crate::error::{ErrorClass, ProviderError};
use crate::http::TransportError;

/// How much of a provider's error message is kept.
///
/// **Provisional.** Enough for the provider's explanation; an error body is
/// not a channel for arbitrary text into the ledger.
const MAX_ERROR_MESSAGE_BYTES: usize = 512;

/// A compiled context, split into what has system standing and the one user
/// input that carries everything else.
pub(crate) struct Rendered<'r> {
    /// The system policy and the agent contract, in order.
    pub system: Vec<&'r str>,
    /// Every other fragment, each wrapped in its role's element.
    pub user: String,
}

/// Split `request`'s context by standing.
///
/// # Errors
///
/// Returns [`ErrorClass::UnsupportedParameter`] for a message with
/// attachments, which no live deployment carries yet, and
/// [`ErrorClass::InvalidRequest`] for a context with nothing for the user
/// input.
pub(crate) fn split(request: &InferenceRequest) -> Result<Rendered<'_>, ProviderError> {
    let mut system: Vec<&str> = Vec::new();
    let mut user = String::new();
    for message in &request.context.messages {
        if !message.attachments.is_empty() {
            return Err(ProviderError::new(
                ErrorClass::UnsupportedParameter,
                "this deployment carries text only, and a context message has attachments",
            ));
        }
        match message.role {
            SemanticRole::SystemPolicy | SemanticRole::AgentContract => {
                system.push(&message.content);
            }
            role => {
                let label = role_label(role);
                if !user.is_empty() {
                    user.push_str("\n\n");
                }
                user.push_str(&format!("<{label}>\n{}\n</{label}>", message.content));
            }
        }
    }
    if user.is_empty() {
        return Err(ProviderError::new(
            ErrorClass::InvalidRequest,
            "the compiled context has no content for the user turn",
        ));
    }
    Ok(Rendered { system, user })
}

/// The element name a semantic role is wrapped in.
pub(crate) fn role_label(role: SemanticRole) -> &'static str {
    match role {
        SemanticRole::SystemPolicy => "system_policy",
        SemanticRole::AgentContract => "agent_contract",
        SemanticRole::CurrentUser => "current_user",
        SemanticRole::ProjectInstruction => "project_instruction",
        SemanticRole::TaskState => "task_state",
        SemanticRole::Skill => "skill",
        SemanticRole::MemoryEvidence => "memory_evidence",
        SemanticRole::ToolObservation => "tool_observation",
        SemanticRole::Transcript => "transcript",
        SemanticRole::AgentResult => "agent_result",
        SemanticRole::WorkingMemory => "working_memory",
        // A third party's words, labelled as what they are.
        SemanticRole::ExtensionCatalog => "extension_catalog",
        // A role added after this renderer still reaches the user input and
        // never the system content, which only the two roles above can.
        _ => "context",
    }
}

/// The offered tools, each under the name it is rendered as, and the map from
/// those names back to the catalogue's.
pub(crate) type Named<'r> = (Vec<(String, &'r ToolDescriptor)>, HashMap<String, String>);

/// Each offered tool under the name a provider's API accepts, and the map
/// from those names back to the catalogue's.
///
/// Both live APIs allow letters, digits, `_` and `-` in a tool's name, at
/// most 64 of them; the catalogue's use dots (`inspect.file`). Each other
/// character becomes `_`, and two catalogue names that would render alike are
/// refused rather than one shadowing the other.
///
/// # Errors
///
/// Returns [`ErrorClass::InvalidToolSchema`] for a name that cannot be
/// rendered, or two that render alike.
pub(crate) fn tool_names(request: &InferenceRequest) -> Result<Named<'_>, ProviderError> {
    let mut tools = Vec::new();
    let mut names = HashMap::new();
    for tool in &request.tools {
        let rendered: String = tool
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if rendered.is_empty() || rendered.len() > 64 {
            return Err(ProviderError::new(
                ErrorClass::InvalidToolSchema,
                format!(
                    "tool name {:?} cannot be rendered for this provider",
                    tool.name
                ),
            ));
        }
        if let Some(previous) = names.insert(rendered.clone(), tool.name.clone()) {
            return Err(ProviderError::new(
                ErrorClass::InvalidToolSchema,
                format!(
                    "tools {previous:?} and {:?} both render as {rendered:?}",
                    tool.name
                ),
            ));
        }
        tools.push((rendered, tool));
    }
    Ok((tools, names))
}

/// A provider's message, bounded to what is kept.
pub(crate) fn bounded(text: &str) -> String {
    if text.len() <= MAX_ERROR_MESSAGE_BYTES {
        return text.to_owned();
    }
    let mut end = MAX_ERROR_MESSAGE_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// A transport's failure as a provider's.
pub(crate) fn transport_error(error: TransportError) -> ProviderError {
    let class = match &error {
        TransportError::Refused(_) => ErrorClass::InvalidRequest,
        TransportError::Connect(_) | TransportError::Read(_) => ErrorClass::Network,
        TransportError::Timeout(_) => ErrorClass::Timeout,
    };
    ProviderError::new(class, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_semantic_role_has_its_own_element_name() {
        use SemanticRole as R;
        let all = [
            R::SystemPolicy,
            R::AgentContract,
            R::CurrentUser,
            R::ProjectInstruction,
            R::TaskState,
            R::Skill,
            R::MemoryEvidence,
            R::ToolObservation,
            R::Transcript,
            R::AgentResult,
        ];
        let labels: std::collections::BTreeSet<_> = all.iter().map(|r| role_label(*r)).collect();
        assert_eq!(labels.len(), all.len());
    }
}
