//! What can go wrong inside the daemon, and how it reaches a client.
//!
//! The design separates protocol errors from domain errors, so the conversion at
//! the bottom of this file is where a host failure becomes something a client
//! can act on. It is deliberately narrow: anything not recognised becomes an
//! internal failure with no detail, because a message assembled from a host
//! error is a message that can carry a path, a query, or a credential-adjacent
//! string outward.

use oath_core::ids::SessionId;
use oath_protocol::error::{ProtocolError, ProtocolErrorCode};

/// A daemon failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DaemonError {
    /// The database or ledger could not be read or written.
    #[error(transparent)]
    Store(#[from] oath_store::StoreError),

    /// The runtime could not do its job.
    #[error(transparent)]
    Runtime(#[from] oath_runtime::RuntimeError),

    /// The transport could not be bound, accepted, or written.
    #[error(transparent)]
    Transport(#[from] oath_protocol::transport::TransportError),

    /// No such session.
    #[error("session {0} not found")]
    SessionNotFound(SessionId),

    /// The daemon was configured in a way it cannot act on.
    #[error("{0}")]
    Configuration(String),

    /// The client cannot be served at the version it speaks.
    #[error("this build speaks a different protocol version")]
    ProtocolMismatch {
        /// What the client said, for the log.
        client: String,
    },

    /// The client asked for something its connection does not entitle it to.
    ///
    /// Local peer identity is an OS question: the host reads it from the
    /// socket, and a request that needs a principal the connection was not
    /// identified as, or names one itself, is refused rather than granted on
    /// the client's word.
    #[error("{0}")]
    Unauthorized(String),

    /// A request's parameters are well formed but say something this host
    /// cannot act on: a capability that does not exist, a relative path.
    #[error("{0}")]
    InvalidParams(String),

    /// The method is defined by the protocol and not served by this build.
    ///
    /// This distinct from `UNKNOWN_METHOD`: one says the client is speaking the
    /// wrong protocol, the other is ordinary capability information about a
    /// build.
    #[error("{method} is not served by this build")]
    MethodNotServed {
        /// The method that was asked for.
        method: String,
        /// Where it arrives.
        arrival: &'static str,
    },
}

/// The result of a daemon operation.
pub type DaemonResult<T> = Result<T, DaemonError>;

impl DaemonError {
    /// How this failure is reported to a client.
    ///
    /// Only the shapes a client can do something about carry their message
    /// outward. Everything else is `SESSION_UNAVAILABLE` with a fixed string:
    /// the detail is for the host's log, where `oath-telemetry`'s redaction
    /// applies, not for a socket.
    #[must_use]
    pub fn to_protocol(&self) -> ProtocolError {
        match self {
            Self::SessionNotFound(id) => {
                ProtocolError::new(ProtocolErrorCode::NotFound, format!("no session {id}"))
            }
            Self::Runtime(oath_runtime::RuntimeError::SessionNotFound(id)) => {
                ProtocolError::new(ProtocolErrorCode::NotFound, format!("no session {id}"))
            }
            Self::Runtime(oath_runtime::RuntimeError::PrincipalNotFound(id)) => ProtocolError::new(
                ProtocolErrorCode::NotFound,
                format!("no principal {id}; a client cannot create one by naming it"),
            ),
            Self::Runtime(oath_runtime::RuntimeError::TaskNotFound(id)) => {
                ProtocolError::new(ProtocolErrorCode::NotFound, format!("no task {id}"))
            }
            Self::Runtime(oath_runtime::RuntimeError::NoCurrentTask(id)) => ProtocolError::new(
                ProtocolErrorCode::Conflict,
                format!("session {id} has no current task"),
            ),
            Self::MethodNotServed { method, arrival } => {
                ProtocolError::not_implemented(method, arrival)
            }
            Self::ProtocolMismatch { client } => ProtocolError::new(
                ProtocolErrorCode::ProtocolMismatch,
                format!(
                    "this server speaks protocol {}.{}, the client speaks {client}",
                    oath_protocol::envelope::ProtocolVersion::CURRENT.major,
                    oath_protocol::envelope::ProtocolVersion::CURRENT.minor,
                ),
            ),
            Self::Unauthorized(why) => {
                ProtocolError::new(ProtocolErrorCode::UnauthorizedClient, why.clone())
            }
            Self::InvalidParams(why) => {
                ProtocolError::new(ProtocolErrorCode::InvalidRequest, why.clone())
            }
            // A person's act that is not theirs, or no longer possible: the
            // runtime's reason is written for them and names no host detail.
            Self::Runtime(oath_runtime::RuntimeError::Refused(why)) => {
                ProtocolError::new(ProtocolErrorCode::Conflict, why.clone())
            }
            Self::Runtime(oath_runtime::RuntimeError::NotFound(what)) => {
                ProtocolError::new(ProtocolErrorCode::NotFound, format!("no {what}"))
            }
            // Why a person's enable did not happen, in words written for
            // them: none names a host path, which only a lock's failure
            // would, and that one stays in the log.
            Self::Runtime(oath_runtime::RuntimeError::Enablement(error)) => {
                use oath_runtime::extensions::EnablementError;
                match error {
                    EnablementError::NotFound(_) => {
                        ProtocolError::new(ProtocolErrorCode::NotFound, error.to_string())
                    }
                    EnablementError::Changed { .. }
                    | EnablementError::NotAPlugin
                    | EnablementError::NotInstalled
                    | EnablementError::NoCard => {
                        ProtocolError::new(ProtocolErrorCode::Conflict, error.to_string())
                    }
                    _ => ProtocolError::new(
                        ProtocolErrorCode::SessionUnavailable,
                        "the host could not complete the request",
                    ),
                }
            }
            // Why a person's acceptance of held-back tools did not happen,
            // in words written for them.
            Self::Runtime(oath_runtime::RuntimeError::ToolAcceptance(error)) => {
                use oath_runtime::extensions::AcceptError;
                match error {
                    AcceptError::NotFound(_) | AcceptError::NoTool { .. } => {
                        ProtocolError::new(ProtocolErrorCode::NotFound, error.to_string())
                    }
                    AcceptError::Changed { .. } => {
                        ProtocolError::new(ProtocolErrorCode::Conflict, error.to_string())
                    }
                    _ => ProtocolError::new(
                        ProtocolErrorCode::SessionUnavailable,
                        "the host could not complete the request",
                    ),
                }
            }
            Self::Store(oath_store::StoreError::NotFound { .. }) => {
                ProtocolError::new(ProtocolErrorCode::NotFound, "not found")
            }
            _ => ProtocolError::new(
                ProtocolErrorCode::SessionUnavailable,
                "the host could not complete the request",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_internal_failure_tells_a_client_nothing_about_the_host() {
        // A message built from a store error can carry a path or a query; a
        // client a code to act on, and the detail belongs in the log.
        let error = DaemonError::Configuration("/home/someone/.secret/keys is unreadable".into());
        let wire = error.to_protocol();
        assert_eq!(wire.code, ProtocolErrorCode::SessionUnavailable);
        assert!(!wire.message.contains("secret"));
        assert!(!wire.message.contains("home"));
    }

    #[test]
    fn a_missing_session_is_not_found_rather_than_unavailable() {
        // The two mean different things to a client: one is "you asked for
        // something that does not exist", the other "try again later".
        let id = SessionId::generate();
        let wire = DaemonError::SessionNotFound(id).to_protocol();
        assert_eq!(wire.code, ProtocolErrorCode::NotFound);
        assert!(wire.message.contains(&id.to_string()));
    }

    #[test]
    fn a_version_that_cannot_be_served_says_so_rather_than_looking_like_a_busy_host() {
        // A client must be able to tell "I am talking to the wrong protocol"
        // from "try again later". Collapsing the first into SESSION_UNAVAILABLE
        // makes a negotiation defect look transient.
        let wire = DaemonError::ProtocolMismatch {
            client: "2.0".into(),
        }
        .to_protocol();
        assert_eq!(wire.code, ProtocolErrorCode::ProtocolMismatch);
        assert!(wire.message.contains("2.0"));
    }

    #[test]
    fn a_request_the_host_cannot_authorize_is_refused_as_such() {
        let wire = DaemonError::Unauthorized("no peer identity".into()).to_protocol();
        assert_eq!(wire.code, ProtocolErrorCode::UnauthorizedClient);
    }

    #[test]
    fn naming_an_unknown_principal_is_refused_and_says_why() {
        let id = oath_core::ids::PrincipalId::generate();
        let wire =
            DaemonError::Runtime(oath_runtime::RuntimeError::PrincipalNotFound(id)).to_protocol();
        assert_eq!(wire.code, ProtocolErrorCode::NotFound);
        assert!(wire.message.contains("cannot create one"));
    }
}
