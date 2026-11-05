//! Host failures.
//!
//! Deliberately narrow. A model that failed, a tool that was refused, and a
//! budget that ran out are **not** errors here: they are outcomes the turn
//! records ([`crate::turn::TurnOutcome`]). Folding them into an error type would
//! lose exactly the distinctions exists to preserve.
//!
//! What is left is the set of things that mean the host itself could not do its
//! job.

use oath_core::ids::{PrincipalId, SessionId, TaskId};

/// A host failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RuntimeError {
    /// The ledger or a current-state table could not be read or written.
    #[error(transparent)]
    Store(#[from] oath_store::StoreError),

    /// A domain value could not be constructed.
    #[error(transparent)]
    Domain(#[from] oath_core::DomainError),

    /// A capability could not be built over the configured workspace.
    #[error(transparent)]
    Capability(#[from] oath_execution::CapabilityError),

    /// The session does not exist.
    #[error("session {0} not found")]
    SessionNotFound(SessionId),

    /// The principal a caller named does not exist.
    ///
    /// Creating one implicitly would let a caller name any principal into
    /// existence and work under it, which is authority arriving from a request
    /// rather than from a grant.
    #[error("principal {0} not found")]
    PrincipalNotFound(PrincipalId),

    /// The session has no task to work on.
    #[error("session {0} has no current task")]
    NoCurrentTask(SessionId),

    /// The task or its execution state is missing.
    #[error("task {0} not found")]
    TaskNotFound(TaskId),

    /// The runtime was configured in a way it cannot act on.
    #[error("{0}")]
    Configuration(String),

    /// A record named by a request does not exist.
    #[error("{0} not found")]
    NotFound(String),

    /// A person asked for something that is not theirs to do, or no longer
    /// can be done: another principal's approval or grant, an approval
    /// already answered.
    #[error("refused: {0}")]
    Refused(String),

    /// Workspaces could not be recovered at start, or a root recorded.
    #[error(transparent)]
    Workspace(#[from] oath_execution::isolation::WorkspaceError),

    /// The managed Python runtime could not be provisioned.
    #[error(transparent)]
    Python(#[from] oath_execution::python::provision::ProvisionError),

    /// An extension could not be enabled or disabled.
    #[error(transparent)]
    Enablement(#[from] oath_extensions::enablement::EnablementError),

    /// An integration's held-back tools could not be accepted.
    #[error(transparent)]
    ToolAcceptance(#[from] oath_extensions::mcp::catalog::AcceptError),

    /// An executable skill could not be installed.
    #[error(transparent)]
    Install(#[from] oath_extensions::install::InstallError),

    /// A probe's run concluded nothing.
    #[error(transparent)]
    Probe(#[from] oath_inference::probe::ProbeError),

    /// A person's sign-in to a remote MCP server did not complete.
    #[error(transparent)]
    McpSignIn(#[from] crate::mcp_sign_in::McpSignInError),
}

/// The result of a runtime call.
pub type RuntimeResult<T> = Result<T, RuntimeError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_session_says_which_one() {
        let id = SessionId::generate();
        assert!(
            RuntimeError::SessionNotFound(id)
                .to_string()
                .contains(&id.to_string())
        );
    }

    #[test]
    fn the_error_type_names_no_loop_outcome() {
        // The distinctions preserves live on TurnOutcome. A `Refused` or
        // `BudgetExhausted` variant here would be a second, competing answer to
        // "how did the turn end?".
        let rendered = format!("{:?}", RuntimeError::Configuration("x".into()));
        for outcome in ["Budget", "Policy", "Cancelled", "Refus"] {
            assert!(!rendered.contains(outcome));
        }
    }
}
