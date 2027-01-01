//! Typed capability errors.
//!
//! "Tools return typed errors. […] Avoid forcing the model to parse free-form
//! error prose." adds that a typed error may carry a structured recovery hint,
//! and that a hint is not an instruction overriding policy.
//!
//! The list is introduced with "Examples:", so it is open. What follows is the
//! subset can actually produce, plus one addition explained on its variant. A
//! condition this build cannot reach has no variant, so nothing can start
//! matching on a case that never occurs.

use oath_core::capability::Capability;

use crate::broker::DenialReason;

/// What went wrong in a capability call.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CapabilityError {
    /// Authority refused the request.
    ///
    /// Covers `CapabilityMissing` and `PolicyDenied` as one variant carrying
    /// the broker's own [`DenialReason`], because the broker is the only thing
    /// that can tell them apart and re-deriving the distinction here would
    /// create a second, drifting opinion about it.
    ///
    /// `ApprovalRequired` is deliberately no longer one of them: makes it an
    /// outcome rather than a reason, so it has its own variant below and a
    /// caller can route it without inspecting a refusal.
    #[error("{capability} was refused: {reason}")]
    Denied {
        /// What was asked for.
        capability: Capability,
        /// Why it was refused.
        reason: DenialReason,
    },

    /// The capability could be granted, but a person must decide first.
    ///
    /// Not a refusal. A caller that treats this as one turns "ask the user"
    /// into "no", which is the distinction exists to preserve.
    #[error("{capability} needs an approval before it can proceed")]
    ApprovalRequired {
        /// What was asked for.
        capability: Capability,
        /// The workspace it was asked over: a child's own view for what
        /// acts on its files, so the question, and the grant an answer mints,
        /// are for exactly what was asked.
        workspace_id: oath_core::ids::WorkspaceId,
        /// What it was asked over: the workspace, or an integration's tool, so
        /// a person's answer covers exactly that.
        resource_scope: oath_core::capability::ResourceScope,
    },

    /// What was asked for names machines on a person's own network, and where
    /// each is has to be found before the question can say so.
    ///
    /// Not a refusal, and nothing was decided: whoever asked finds them
    /// ([`crate::egress::own_network::OwnNetwork::find`]) and asks again.
    #[error("where these are on the network is not known yet: {}", names.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))]
    NamesToFind {
        /// The names.
        names: Vec<oath_core::egress::NetworkDestination>,
    },

    /// The authorization presented does not cover what the call needs.
    ///
    /// A programming error in the caller, not a refusal: authority was never
    /// asked for this capability, so there is no decision to report. Kept apart
    /// from [`Self::Denied`] so it can never be mistaken for, or recorded as,
    /// the broker saying no.
    #[error("the authorization presented does not cover {capability}")]
    NotAuthorized {
        /// What the call needed and the authorization lacked.
        capability: Capability,
    },

    /// This build cannot enforce the capability on this platform at all.
    ///
    /// An unsupported platform capability must not become
    /// implicitly allowed. Distinct from [`Self::Denied`] carrying
    /// [`DenialReason::UnenforceableConstraint`], which is a grant whose bound
    /// this build cannot yet account for.
    #[error("{capability} is not enforceable on this platform")]
    Unsupported {
        /// What was asked for.
        capability: Capability,
    },

    /// The path does not exist.
    #[error("{path}: not found")]
    PathNotFound {
        /// The workspace-relative path.
        path: String,
    },

    /// The path resolves outside the workspace root.
    ///
    /// Deliberately **not** [`Self::SandboxDenied`]. This is the capability
    /// layer refusing to resolve a path it was never scoped to, before any
    /// sandbox exists; reporting it as a sandbox denial would name the wrong
    /// enforcement plane.
    #[error("{path}: outside the workspace root")]
    PathOutsideWorkspace {
        /// The path as the caller wrote it.
        path: String,
    },

    /// The path is protected and this capability may not mutate it.
    ///
    /// Arbitrary write access to source files must not imply unrestricted
    /// `.git` mutation. Distinct from [`CapabilityError::Denied`] because no
    /// grant would have helped — the refusal is about *what* was named, not
    /// about who was asking — and distinct from
    /// [`CapabilityError::PathOutsideWorkspace`] because the path is squarely
    /// inside the workspace.
    #[error(
        "{path}: protected; this capability does not mutate repository metadata or policy configuration"
    )]
    ProtectedPath {
        /// The workspace-relative path.
        path: String,
    },

    /// The path is a file the person's own oath configuration is a link to, or
    /// a link on the way to it: no grant would have helped, and it is theirs
    /// to change.
    #[error(
        "{path}: part of this person's own oath configuration, which no agent writes; tell them \
         what to change in it, and why"
    )]
    PersonConfiguration {
        /// The workspace-relative path.
        path: String,
    },

    /// The file changed since the caller last read it.
    ///
    /// Carries both hashes so the caller can recover without guessing.
    /// [`CapabilityError::suggested_tool`] names what to call next.
    #[error("{path}: expected content {expected_hash}, found {current_hash}")]
    StaleRevision {
        /// The workspace-relative path.
        path: String,
        /// The hash the caller wrote against.
        expected_hash: String,
        /// The hash the file actually has.
        current_hash: String,
    },

    /// The patch cannot be applied to the file as it stands.
    #[error("{path}: {detail}")]
    PatchConflict {
        /// The workspace-relative path.
        path: String,
        /// What made it inapplicable.
        detail: String,
    },

    /// The host refused to launch a process it could not confine.
    ///
    /// `SandboxDenied`. Not a refusal of authority: `process.exec` was
    /// authorized, and the second enforcement plane could not be built, so
    /// nothing ran. A failure rather than a denial for the loop's purposes,
    /// because no grant or approval would change the answer.
    #[error("the sandbox could not be enforced: {reason:?}")]
    SandboxDenied {
        /// Why.
        reason: oath_core::sandbox::SandboxDenialReason,
    },

    /// The process could not be started, or could not be waited for.
    #[error("{detail}")]
    ProcessFailed {
        /// What went wrong.
        detail: String,
    },

    /// The operation exceeded its time limit and was stopped.
    #[error("timed out after {after_ms}ms")]
    Timeout {
        /// How long it was given.
        after_ms: u64,
        /// A command's outcome as far as it went: what it printed before
        /// its sandbox was ended, bounded and scrubbed as any run's output,
        /// `timed_out` set and no exit code. `None` for what is no command: an
        /// MCP call's or a skill's.
        outcome: Option<Box<crate::capability::process::ExecOutcome>>,
    },

    /// The work this operation served was cancelled, and the supervisor ended
    /// it before it finished. Like [`CapabilityError::Timeout`], what it did
    /// before it was stopped is not known.
    #[error("cancelled before it finished")]
    Cancelled {
        /// A command's outcome as far as it went, as a timeout's, `cancelled`
        /// set; `None` for what is no command.
        outcome: Option<Box<crate::capability::process::ExecOutcome>>,
    },

    /// The operation's request reached what serves it, and how it ended is
    /// not known: an MCP server's answer was lost, or a skill that could
    /// write the workspace stopped part way. Like [`CapabilityError::Timeout`],
    /// what it did is not known.
    #[error("{detail}")]
    Interrupted {
        /// What happened, and that the effect may have happened.
        detail: String,
    },

    /// What the call named does not exist, or is not the caller's to reach,
    /// which are told apart to no one (another agent's process is not found,
    /// rather than refused).
    #[error("not found: {detail}")]
    NotFound {
        /// What was looked for.
        detail: String,
    },

    /// The arguments do not describe a runnable operation.
    #[error("invalid arguments: {detail}")]
    InvalidArguments {
        /// What is wrong with them.
        detail: String,
    },

    /// The operation is not available in this build.
    #[error("unsupported: {detail}")]
    UnsupportedOperation {
        /// What was asked for, and what it waits on.
        detail: String,
    },

    /// A remote MCP server needs its person to sign in, or to consent to
    /// more, before it serves the call: nothing of the call was sent, or the
    /// server refused it before acting, so the call definitely did not happen.
    /// The model's call is held until the person signs in; a call that cannot
    /// wait fails with this.
    #[error("{detail}")]
    SignInNeeded {
        /// The integration, by its configured name.
        integration: String,
        /// The scopes a new sign-in would ask for, where the server named
        /// any: those granted and those it asks, for more consent.
        scopes: Vec<String>,
        /// What the agent and the person are told, naming no material.
        detail: String,
    },

    /// The person declined to sign in to a remote MCP server a call from
    /// code waited for, so the call was never sent: a refusal of the call,
    /// raised in the code as `oath.SignInDeclined`, a kind of
    /// `CapabilityDenied`.
    #[error(
        "the person declined to sign in to integration {integration}, so the call was not sent"
    )]
    SignInDeclined {
        /// The integration, by its configured name.
        integration: String,
    },

    /// The artifact store or the catalog failed.
    #[error(transparent)]
    Storage(#[from] oath_store::StoreError),

    /// The filesystem failed for a reason the variants above do not name.
    #[error("{path}: {source}")]
    Io {
        /// What was being touched.
        path: String,
        /// The underlying failure.
        #[source]
        source: std::io::Error,
    },
}

impl CapabilityError {
    /// The tool a caller should reach for to recover, where there is one.
    ///
    /// Worked example is exactly this: a `StaleRevision` suggests re-inspecting
    /// the file. A hint is advisory and grants nothing — it cannot override
    /// policy, and following one still crosses the broker.
    #[must_use]
    pub const fn suggested_tool(&self) -> Option<&'static str> {
        match self {
            Self::StaleRevision { .. } | Self::PatchConflict { .. } => Some("inspect.file"),
            _ => None,
        }
    }

    /// The outcome a command stopped by its timeout or a cancellation
    /// carries: what it printed before it was stopped.
    #[must_use]
    pub fn stopped_outcome(&self) -> Option<&crate::capability::process::ExecOutcome> {
        match self {
            Self::Timeout { outcome, .. } | Self::Cancelled { outcome } => outcome.as_deref(),
            _ => None,
        }
    }

    /// Whether authority refused, as opposed to the work failing.
    ///
    /// The agent loop needs the distinction: a refusal is a
    /// [`oath_core::session::LoopOutcome::PolicyBlocked`] condition, a failure
    /// is not.
    #[must_use]
    pub const fn is_denial(&self) -> bool {
        matches!(self, Self::Denied { .. })
    }

    /// The kind a Python host call reports this, so code in the kernel can catch
    /// what it means.
    ///
    /// Anything that kept the call out of bounds it may not cross is `denied`,
    /// whether a grant or the sandbox drew the bound.
    #[must_use]
    pub const fn sdk_kind(&self) -> &'static str {
        match self {
            Self::Denied { .. }
            | Self::NotAuthorized { .. }
            | Self::PathOutsideWorkspace { .. }
            | Self::ProtectedPath { .. }
            | Self::PersonConfiguration { .. }
            | Self::SandboxDenied { .. } => "denied",
            Self::ApprovalRequired { .. } => "approval_required",
            // A call that needs its person to sign in and cannot wait for
            // them, as an approval's: `oath.SignInRequired`.
            Self::SignInNeeded { .. } => "sign_in_required",
            Self::SignInDeclined { .. } => "sign_in_declined",
            Self::PathNotFound { .. } | Self::NotFound { .. } => "not_found",
            Self::InvalidArguments { .. }
            | Self::StaleRevision { .. }
            | Self::PatchConflict { .. } => "invalid_arguments",
            Self::Unsupported { .. } | Self::UnsupportedOperation { .. } => "unsupported",
            Self::ProcessFailed { .. }
            | Self::Timeout { .. }
            | Self::Cancelled { .. }
            | Self::Interrupted { .. }
            | Self::NamesToFind { .. }
            | Self::Storage(_)
            | Self::Io { .. } => "failed",
        }
    }
}

/// The result of a capability call.
pub type CapabilityResult<T> = Result<T, CapabilityError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_is_distinguishable_from_a_failure() {
        // The loop maps one to POLICY_BLOCKED and the other to FAILED, so this
        // is the distinction rests on at the tool boundary.
        let denied = CapabilityError::Denied {
            capability: "filesystem.write".parse().unwrap(),
            reason: DenialReason::NoMatchingGrant,
        };
        assert!(denied.is_denial());

        let failed = CapabilityError::PathNotFound {
            path: "src/missing.rs".into(),
        };
        assert!(!failed.is_denial());
    }

    #[test]
    fn a_stale_revision_says_how_to_recover() {
        let stale = CapabilityError::StaleRevision {
            path: "src/lib.rs".into(),
            expected_hash: "aaa".into(),
            current_hash: "bbb".into(),
        };
        assert_eq!(stale.suggested_tool(), Some("inspect.file"));
        // Both hashes are in the message, so a caller that only logs still has
        // enough to explain the conflict.
        let rendered = stale.to_string();
        assert!(rendered.contains("aaa") && rendered.contains("bbb"));
    }

    #[test]
    fn a_denial_carries_no_recovery_hint() {
        // Hints are not instructions overriding policy. Suggesting a retry
        // after a refusal would be exactly that.
        let denied = CapabilityError::Denied {
            capability: "process.exec".parse().unwrap(),
            reason: DenialReason::EnforcementNotImplemented,
        };
        assert_eq!(denied.suggested_tool(), None);
    }

    // Code learns a call needs a sign-in it cannot wait for, and that its
    // person declined one, each as its own kind, and never as a generic
    // failure.
    #[test]
    fn a_sign_in_needed_or_declined_reaches_code_as_its_own_kind() {
        let needed = CapabilityError::SignInNeeded {
            integration: "github".into(),
            scopes: Vec::new(),
            detail: "sign in with `oath extension login github`".into(),
        };
        assert_eq!(needed.sdk_kind(), "sign_in_required");
        let declined = CapabilityError::SignInDeclined {
            integration: "github".into(),
        };
        assert_eq!(declined.sdk_kind(), "sign_in_declined");
        assert!(declined.to_string().contains("github"));
    }
}
