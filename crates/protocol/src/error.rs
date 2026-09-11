//! Protocol-level errors.
//!
//! The design separates *protocol* errors — the request could not be processed
//! as a request — from domain errors, which are returned as typed results.
//! Mixing them would make a client unable to tell "you asked wrongly" from "the
//! answer is no".

use serde::{Deserialize, Serialize};

/// Why a request could not be processed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum ProtocolErrorCode {
    /// The envelope or its parameters were malformed.
    InvalidRequest,
    /// The method name is not one this server implements.
    UnknownMethod,
    /// The client and server cannot agree on a protocol version.
    ProtocolMismatch,
    /// The referenced object does not exist.
    NotFound,
    /// The request conflicts with the current state.
    Conflict,
    /// The connecting client is not permitted.
    ///
    /// Local sockets rely on OS user permissions and peer identity; this is
    /// what a failure of that check looks like on the wire.
    UnauthorizedClient,
    /// The session exists but cannot currently serve the request.
    SessionUnavailable,
    /// The artifact exists but its bytes cannot be served.
    ArtifactUnavailable,
    /// The method is defined by the protocol but not implemented by this build.
    ///
    /// Ordinary capability information, not a defect: the protocol declares its
    /// whole command vocabulary and a build serves the part of it that exists.
    // Kept out of the generated schema, which clients read: the vocabulary is
    // `crate::command::Method`, fixed at so the wire names are stable, and most
    // of it is answered with this until the milestone that implements each
    // lands.
    NotImplemented,
}

/// A structured protocol error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProtocolError {
    /// What went wrong.
    pub code: ProtocolErrorCode,
    /// A human-readable description. Clients must not parse this.
    pub message: String,
    /// Structured detail, when there is any worth sending.
    pub data: Option<serde_json::Value>,
}

impl ProtocolError {
    /// Build an error.
    #[must_use]
    pub fn new(code: ProtocolErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// A `NOT_IMPLEMENTED` error naming the milestone that will implement it.
    #[must_use]
    pub fn not_implemented(method: &str, milestone: &str) -> Self {
        Self::new(
            ProtocolErrorCode::NotImplemented,
            format!("{method} is part of the protocol but arrives in {milestone}"),
        )
    }
}
