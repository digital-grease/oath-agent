//! The capability SDK.
//!
//! The design asks for internal capability families that are conceptually
//! separate from model tool schemas, puts them under the broker:
//!
//! ```text
//!       Direct Tools       Persistent Python
//!             \                 /
//!              Capability SDK
//!                    │
//!             Capability Broker
//! ```
//!
//! The design is why the authority check lives *here* rather than in the
//! direct-tool adapter: a direct action and the equivalent Python action must
//! converge on the same host capability implementation, and they only do if the
//! check is inside the thing they share. A tool adapter that authorized on its
//! own behalf would leave Python a second, unchecked route.
//!
//! Every method here therefore calls the broker before it touches anything, is
//! the rule it enforces: authority comes from a grant, never from text describing
//! a tool.

pub mod agents;
pub mod artifact;
pub mod browser;
pub mod diff;
pub mod dispatch;
pub mod filesystem;
pub mod glob;
pub mod history;
pub mod integration;
pub mod memory;
pub mod process;
pub mod settings;
pub mod web;

use std::sync::Arc;

use oath_core::capability::{Capability, ResourceScope};
use oath_core::ids::{AgentId, ArtifactId, PrincipalId, SessionId, TaskId, WorkspaceId};
use serde::{Deserialize, Serialize};

use crate::broker::{AuthorizationDecision, CapabilityBroker, CapabilityRequest, OperationBinding};
use crate::error::{CapabilityError, CapabilityResult};

/// Who is exercising authority, for one capability call.
///
/// Assembled by the runtime from durable identities, never from anything the
/// model produced. The design keeps these dimensions separate, so they travel
/// separately here too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityContext {
    /// Whose authority is being exercised.
    pub principal_id: PrincipalId,
    /// Which agent is asking.
    pub agent_id: AgentId,
    /// The task it is doing.
    pub task_id: TaskId,
    /// The session it is working in, so session-scoped policy can bind.
    pub session_id: SessionId,
    /// The workspace view it operates against.
    pub workspace_id: WorkspaceId,
    /// The operation the call is made for, when it is made for one.
    ///
    /// A refusal names it and is caused by the event that requested it. Absent
    /// for a check that belongs to no operation.
    pub operation: Option<OperationBinding>,
}

/// Proof that the broker authorized a set of capabilities for one context.
///
/// The design splits a capability call into an authorization and an effect, so
/// the runtime can journal `operation.authorized` between them. The check still
/// happens here, inside the capability SDK, and happens once: a one-use grant
/// is spent when it authorizes, so checking again at the effect would refuse
/// what was just allowed.
///
/// Only this crate can make one. Its fields are private and its constructor
/// is the broker's answer, so an effect cannot be reached with authority
/// nobody granted. Every effect method checks that the token covers what that
/// call needs.
///
/// **One token, one effect.** It is not `Clone`, and every effect method takes
/// it by value, so the decision that spent a one-use grant can drive exactly
/// one effect. That is enforced by the type, not by the caller's discipline:
///
/// ```compile_fail
/// fn copyable<T: Clone>() {}
/// copyable::<oath_execution::Authorization>();
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Authorization {
    context: CapabilityContext,
    granted: Vec<(Capability, oath_core::ids::GrantId)>,
    /// What the process an `exec` or a `process.start` launches was
    /// authorized to hold of its own, when it named any: its identity, the
    /// destinations and the secret references its grants cover.
    process: Option<process::ProcessAuthority>,
    /// The secret paths whose read was authorized, each over its own path: a
    /// file tool reads, patches or sends a secret path only when one of these
    /// is it or a directory it lies within, as resolved when it acts, and a
    /// process's sandbox leaves these unmasked. Boxed, and absent for most
    /// calls: an authorization is held inside a turn's future, which a debug
    /// build polls deep in its stack.
    #[allow(clippy::box_collection)] // One word where a `Vec` is three.
    secret_paths: Option<Box<Vec<String>>>,
    /// What its person was last asked about, as they were shown it: a patch is held to it. Boxed as the
    /// secret paths are.
    asked: Option<Box<oath_core::capability::AskedChange>>,
}

impl Authorization {
    /// Whose authority this is.
    #[must_use]
    pub const fn context(&self) -> &CapabilityContext {
        &self.context
    }

    /// The capabilities authorized, in the order they were checked.
    #[must_use]
    pub fn capabilities(&self) -> Vec<Capability> {
        self.granted.iter().map(|(c, _)| c.clone()).collect()
    }

    /// The grants that authorized them, in the same order.
    #[must_use]
    pub fn grant_ids(&self) -> Vec<oath_core::ids::GrantId> {
        self.granted.iter().map(|(_, g)| *g).collect()
    }

    /// This authorization and `other`, decided for the same context, as one:
    /// a call that needs more than one capability, each decided on its own
    /// (a delegation that sends files reading them under the delegating agent's
    /// grants).
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::InvalidArguments`] for authorizations
    /// decided for different contexts, which never describe one call.
    pub fn joined(mut self, other: Self) -> CapabilityResult<Self> {
        if self.context != other.context {
            return Err(CapabilityError::InvalidArguments {
                detail: "two authorizations for different callers are not one call's".to_owned(),
            });
        }
        // One call launches at most one process of its own.
        if self.process.is_some() && other.process.is_some() {
            return Err(CapabilityError::InvalidArguments {
                detail: "two processes' own authority is not one call's".to_owned(),
            });
        }
        self.granted.extend(other.granted);
        self.process = self.process.or(other.process);
        if let Some(other) = other.secret_paths {
            self.secret_paths
                .get_or_insert_with(Box::default)
                .extend(*other);
        }
        self.asked = self.asked.or(other.asked);
        Ok(self)
    }

    /// This authorization, for a call its person was asked about as `asked`: what it does is what they were
    /// shown, or it does nothing. It only narrows what was authorized.
    #[must_use]
    pub fn as_asked(mut self, asked: Option<Box<oath_core::capability::AskedChange>>) -> Self {
        self.asked = asked;
        self
    }

    /// The change its person was asked about.
    pub(crate) fn asked(&self) -> Option<&oath_core::capability::AskedChange> {
        self.asked.as_deref()
    }

    /// This authorization, its read of the secret path `path` authorized.
    pub(crate) fn reading_secret(mut self, path: String) -> Self {
        self.secret_paths
            .get_or_insert_with(Box::default)
            .push(path);
        self
    }

    /// The secret paths whose read was authorized.
    pub(crate) fn secret_paths(&self) -> &[String] {
        self.secret_paths.as_deref().map_or(&[], Vec::as_slice)
    }

    /// Refuse unless reading the secret path `path` was authorized: over
    /// it, or over a directory it lies within.
    pub(crate) fn require_secret(&self, path: &str) -> CapabilityResult<()> {
        let covered = self.secret_paths().iter().any(|granted| {
            path == granted
                || path
                    .strip_prefix(granted.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        });
        if covered {
            Ok(())
        } else {
            Err(CapabilityError::NotAuthorized {
                capability: crate::secret_paths::secret_path_read(),
            })
        }
    }

    /// What the process this authorizes holds of its own, if it named any:
    /// taken by the effect that launches it.
    pub(crate) const fn process(&self) -> Option<&process::ProcessAuthority> {
        self.process.as_ref()
    }

    /// Refuse unless every one of `needed` was authorized.
    pub(crate) fn require(&self, needed: &[Capability]) -> CapabilityResult<()> {
        for capability in needed {
            if !self.granted.iter().any(|(c, _)| c == capability) {
                return Err(CapabilityError::NotAuthorized {
                    capability: capability.clone(),
                });
            }
        }
        Ok(())
    }
}

impl CapabilityContext {
    /// Ask `broker` whether this context may exercise `capability` over the
    /// workspace it names.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::Denied`] carrying the broker's own reason,
    /// or [`CapabilityError::ApprovalRequired`] or
    /// [`CapabilityError::Unsupported`] for the two outcomes that are answers
    /// rather than refusals.
    pub fn authorize(
        &self,
        broker: &dyn CapabilityBroker,
        capability: &Capability,
    ) -> CapabilityResult<oath_core::ids::GrantId> {
        let request = self.request_for(capability);
        match broker.authorize(&request) {
            AuthorizationDecision::Authorized { grant_id } => Ok(grant_id),
            AuthorizationDecision::Denied { reason } => Err(CapabilityError::Denied {
                capability: capability.clone(),
                reason,
            }),
            AuthorizationDecision::ApprovalRequired => Err(CapabilityError::ApprovalRequired {
                capability: capability.clone(),
                workspace_id: self.workspace_id,
                resource_scope: request.resource_scope,
            }),
            AuthorizationDecision::Unsupported => Err(CapabilityError::Unsupported {
                capability: capability.clone(),
            }),
        }
    }

    /// Ask `broker` for `capability` over `resource_scope` rather than this
    /// context's workspace: an MCP tool's call, decided per integration and
    /// tool. The workspace still binds policy scoped to it.
    ///
    /// # Errors
    ///
    /// As [`CapabilityContext::authorize`].
    pub(crate) fn authorize_scoped(
        &self,
        broker: &dyn CapabilityBroker,
        capability: &Capability,
        resource_scope: ResourceScope,
    ) -> CapabilityResult<Authorization> {
        let mut request = self.request_for(capability);
        request.resource_scope = resource_scope;
        match broker.authorize(&request) {
            AuthorizationDecision::Authorized { grant_id } => Ok(Authorization {
                context: *self,
                granted: vec![(capability.clone(), grant_id)],
                process: None,
                secret_paths: None,
                asked: None,
            }),
            AuthorizationDecision::Denied { reason } => Err(CapabilityError::Denied {
                capability: capability.clone(),
                reason,
            }),
            AuthorizationDecision::ApprovalRequired => Err(CapabilityError::ApprovalRequired {
                capability: capability.clone(),
                workspace_id: self.workspace_id,
                resource_scope: request.resource_scope,
            }),
            AuthorizationDecision::Unsupported => Err(CapabilityError::Unsupported {
                capability: capability.clone(),
            }),
        }
    }
}

impl CapabilityContext {
    /// The broker request for `capability` over this context's workspace.
    pub(crate) fn request_for(&self, capability: &Capability) -> CapabilityRequest {
        CapabilityRequest {
            principal_id: self.principal_id,
            agent_id: self.agent_id,
            task_id: self.task_id,
            session_id: Some(self.session_id),
            workspace_id: Some(self.workspace_id),
            capability: capability.clone(),
            resource_scope: ResourceScope::Workspace {
                workspace_id: self.workspace_id,
            },
            operation: self.operation,
            process: None,
            launching: None,
            publishing: None,
        }
    }

    /// This context, for a call made on behalf of `operation`.
    #[must_use]
    pub const fn for_operation(mut self, operation: OperationBinding) -> Self {
        self.operation = Some(operation);
        self
    }

    /// Ask `broker` for every one of `capabilities`, stopping at the first
    /// that is not authorized, and return the proof.
    ///
    /// # Errors
    ///
    /// As [`CapabilityContext::authorize`], for the first capability refused.
    ///
    /// A capability the broker expects to refuse or ask about is asked for
    /// first, so that a one-use grant is not spent on another capability of
    /// the same call only for the call to stop at this one. The proof lists
    /// them in the order given.
    pub(crate) fn authorize_all(
        &self,
        broker: &dyn CapabilityBroker,
        capabilities: &[Capability],
    ) -> CapabilityResult<Authorization> {
        let requests: Vec<CapabilityRequest> =
            capabilities.iter().map(|c| self.request_for(c)).collect();
        self.authorize_requests(broker, &requests)
    }

    /// Ask `broker` for `workspace.publish` over this context's workspace,
    /// naming what is published and whose act it is, so the built-in evidence
    /// rule can ask its person about a pass without evidence.
    ///
    /// # Errors
    ///
    /// As [`CapabilityContext::authorize`].
    pub fn authorize_publication(
        &self,
        broker: &dyn CapabilityBroker,
        publication: crate::broker::Publication,
    ) -> CapabilityResult<Authorization> {
        let mut request = self.request_for(&crate::isolation::publish_capability());
        request.publishing = Some(publication);
        self.authorize_requests(broker, &[request])
    }

    /// Ask `broker` for every one of `requests`, each this context's, in the
    /// order [`Self::authorize_all`] asks: doubtful first, stopping at the
    /// first not authorized. For a call whose requests are over more than
    /// its workspace: a process's own `network.connect` and secrets beside
    /// its `process.exec`.
    ///
    /// # Errors
    ///
    /// As [`CapabilityContext::authorize`], for the first request refused.
    pub(crate) fn authorize_requests(
        &self,
        broker: &dyn CapabilityBroker,
        requests: &[CapabilityRequest],
    ) -> CapabilityResult<Authorization> {
        let mut order: Vec<usize> = (0..requests.len()).collect();
        if requests.len() > 1 {
            // Stable: doubtful first, otherwise as given.
            order.sort_by_key(|&i| broker.preview(&requests[i]) != Some(false));
        }
        let mut granted = Vec::with_capacity(requests.len());
        for i in order {
            granted.push((i, self.decide(broker, &requests[i])?));
        }
        granted.sort_by_key(|(i, _)| *i);
        Ok(Authorization {
            context: *self,
            granted: granted
                .into_iter()
                .map(|(i, grant_id)| (requests[i].capability.clone(), grant_id))
                .collect(),
            process: None,
            secret_paths: None,
            asked: None,
        })
    }

    /// The broker's answer to `request`, as [`Self::authorize`] gives it.
    fn decide(
        &self,
        broker: &dyn CapabilityBroker,
        request: &CapabilityRequest,
    ) -> CapabilityResult<oath_core::ids::GrantId> {
        match broker.authorize(request) {
            AuthorizationDecision::Authorized { grant_id } => Ok(grant_id),
            AuthorizationDecision::Denied { reason } => Err(CapabilityError::Denied {
                capability: request.capability.clone(),
                reason,
            }),
            AuthorizationDecision::ApprovalRequired => Err(CapabilityError::ApprovalRequired {
                capability: request.capability.clone(),
                workspace_id: self.workspace_id,
                resource_scope: request.resource_scope.clone(),
            }),
            AuthorizationDecision::Unsupported => Err(CapabilityError::Unsupported {
                capability: request.capability.clone(),
            }),
        }
    }
}

impl Authorization {
    /// This authorization, the process it launches holding `process`.
    pub(crate) fn for_process(mut self, process: process::ProcessAuthority) -> Self {
        self.process = Some(process);
        self
    }
}

/// How a capability result is being carried.
///
/// "Every tool implementation should classify result payload: INLINE,
/// SUMMARIZED, ARTIFACT. Large results become artifacts automatically." is the
/// reason it matters — bulk content must not travel in an event payload — and
/// this is the type that makes the classification visible rather than implied by
/// a length check somewhere downstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum ResultPayload {
    /// Small enough to carry whole.
    Inline {
        /// The content.
        text: String,
    },
    /// Too large to carry whole; a bounded preview plus the full content.
    Summarized {
        /// The leading portion, for a reader that will not fetch the rest.
        preview: String,
        /// Where the whole thing lives.
        artifact_id: ArtifactId,
        /// How large the whole thing is.
        total_bytes: u64,
    },
    /// Held only as an artifact.
    Artifact {
        /// Where it lives.
        artifact_id: ArtifactId,
        /// How large it is.
        total_bytes: u64,
    },
}

impl ResultPayload {
    /// The artifact holding the full content, if there is one.
    #[must_use]
    pub const fn artifact_id(&self) -> Option<ArtifactId> {
        match self {
            Self::Inline { .. } => None,
            Self::Summarized { artifact_id, .. } | Self::Artifact { artifact_id, .. } => {
                Some(*artifact_id)
            }
        }
    }

    /// A bounded rendering, suitable for a tool observation.
    #[must_use]
    pub fn preview(&self) -> &str {
        match self {
            Self::Inline { text } => text,
            Self::Summarized { preview, .. } => preview,
            Self::Artifact { .. } => "",
        }
    }
}

/// The largest capability result carried inline rather than stored.
///
/// **Provisional.** The rule — large results become artifacts — and not the
/// number. 4 KiB is half the event payload's inline bound
/// ([`oath_core::event::MAX_INLINE_CONTENT_BYTES`]), which leaves room for a
/// tool observation to be wrapped in a payload that also carries its metadata,
/// and is small enough that a captured build log never qualifies.
pub const MAX_INLINE_RESULT_BYTES: usize = 4 * 1024;

/// How much of an oversized result the preview keeps.
///
/// **Provisional**, for the same reason. Enough for a compiler's first errors,
/// which is the case that motivates having a preview at all.
pub const PREVIEW_BYTES: usize = 1024;

/// Store `bytes` as an artifact when they are too large to carry inline.
///
/// Text is classified by size alone: the point of the bound is that a caller
/// downstream never has to guess whether it can put the value in an event.
///
/// # Errors
///
/// Returns [`CapabilityError::Storage`] if the artifact cannot be written.
pub(crate) fn classify(
    bytes: &[u8],
    kind: oath_core::artifact::ArtifactKind,
    mime_type: &str,
    artifacts: &Arc<dyn oath_store::artifact::ArtifactStore>,
) -> CapabilityResult<ResultPayload> {
    let text = String::from_utf8_lossy(bytes);
    if bytes.len() <= MAX_INLINE_RESULT_BYTES {
        return Ok(ResultPayload::Inline {
            text: text.into_owned(),
        });
    }
    let artifact = artifacts.put(
        bytes,
        oath_store::artifact::PutRequest::new(kind, mime_type),
    )?;
    Ok(ResultPayload::Summarized {
        preview: truncate_on_char_boundary(&text, PREVIEW_BYTES).to_owned(),
        artifact_id: artifact.id,
        total_bytes: bytes.len() as u64,
    })
}

/// The longest prefix of `text` no longer than `limit` bytes that is still valid
/// UTF-8.
///
/// Slicing at a raw byte offset panics mid-character, and a preview that can
/// panic on non-ASCII output is a preview that fails on exactly the input a
/// person most wants to see.
pub(crate) fn truncate_on_char_boundary(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// A content hash, as tools and patch preconditions use it.
///
/// Self-describing (`<algorithm>:<hex>`), because a precondition outlives the
/// call that produced it leaves the digest algorithm unresolved: a bare hex
/// string would become ambiguous the day that decision lands.
///
/// Routed through [`oath_store::artifact::content_digest`] rather than hashing
/// here, so there is one answer to "the hash of these bytes" rather than two
/// that agree until they do not.
#[must_use]
pub fn content_hash(bytes: &[u8]) -> String {
    oath_store::artifact::content_digest(bytes).to_string()
}

/// [`content_hash`] of what has the BLAKE3 digest `digest`, taken a piece at a time.
#[must_use]
pub fn hash_of(digest: [u8; 32]) -> String {
    oath_store::artifact::digest_of(digest).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_never_splits_a_character() {
        let text = "aaaé";
        // Byte 3 is mid-character: the naive slice would panic.
        assert_eq!(truncate_on_char_boundary(text, 4), "aaa");
        assert_eq!(truncate_on_char_boundary(text, 5), "aaaé");
        assert_eq!(truncate_on_char_boundary(text, 99), "aaaé");
    }

    #[test]
    fn a_hash_of_the_same_bytes_agrees_with_the_artifact_store() {
        // The precondition on a patch is compared against a hash the store may
        // also have produced. Two implementations would eventually disagree.
        let bytes = b"fn main() {}\n";
        assert_eq!(
            content_hash(bytes),
            oath_store::artifact::content_digest(bytes).to_string()
        );
        assert!(
            content_hash(bytes).starts_with("blake3:"),
            "a precondition hash names its algorithm, because which algorithm is still open"
        );
    }

    #[test]
    fn an_inline_result_holds_no_artifact() {
        let payload = ResultPayload::Inline {
            text: "ok".to_owned(),
        };
        assert_eq!(payload.artifact_id(), None);
        assert_eq!(payload.preview(), "ok");
    }
}
