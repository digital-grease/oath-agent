//! Domain-level errors.
//!
//! These describe violations of domain invariants, not storage or transport
//! failures. Storage errors live in `oath-store`; protocol errors live in
//! `oath-protocol`.

use std::fmt;

/// Result alias for domain operations.
pub type DomainResult<T> = Result<T, DomainError>;

/// A violation of a domain invariant defined by the design suite.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DomainError {
    /// A typed identifier could not be parsed from its canonical textual form.
    #[error("malformed identifier: {0}")]
    MalformedId(#[from] IdParseError),

    /// A value that must be non-empty was empty.
    #[error("{field} must not be empty")]
    Empty {
        /// The field that was empty.
        field: &'static str,
    },

    /// A value exceeded a domain-defined bound.
    #[error("{field} exceeds the maximum of {limit} ({actual} given)")]
    TooLarge {
        /// The field that was too large.
        field: &'static str,
        /// The inclusive maximum.
        limit: u64,
        /// The observed value.
        actual: u64,
    },

    /// A stream reference did not match its declared stream kind.
    #[error("stream id {id:?} is not valid for stream kind {kind}")]
    StreamKindMismatch {
        /// The declared stream kind.
        kind: &'static str,
        /// The offending stream id.
        id: String,
    },

    /// A timestamp could not be represented in the canonical UTC form.
    #[error("invalid timestamp: {0}")]
    InvalidTimestamp(String),

    /// A value is present but not of the form the domain requires.
    #[error("{field} is malformed: {reason}")]
    Malformed {
        /// The field that was malformed.
        field: &'static str,
        /// What the domain requires of it.
        reason: &'static str,
    },

    /// An enum value read back from storage or the wire is not known.
    #[error("unknown {kind} value {value:?}")]
    UnknownVariant {
        /// The enum being decoded.
        kind: &'static str,
        /// The unrecognised value.
        value: String,
    },

    /// A wildcard destination on a public suffix, `*.github.io:443`, which
    /// would reach every site anyone may register beneath it.
    ///
    /// The one refusal of a destination that names what was written: the
    /// suffix, a [`crate::egress::HostName`] already read, so nothing but
    /// lowercase letters, digits, hyphens and dots, which a person reading
    /// it needs and nothing can hide in.
    #[error(
        "*.{suffix} would reach any site anyone can register beneath {suffix}, which is a \
         public suffix; name the host, or a wildcard on a domain beneath it"
    )]
    WildcardOnPublicSuffix {
        /// The public suffix the wildcard was on, `github.io`.
        suffix: String,
    },
}

/// Why a canonical identifier string could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdParseError {
    /// The string did not start with the expected `<prefix>_` marker.
    WrongPrefix {
        /// The prefix the target type requires.
        expected: &'static str,
        /// What was supplied.
        got: String,
    },
    /// The portion after the prefix was not a valid UUID.
    MalformedUuid {
        /// The prefix the target type requires.
        expected: &'static str,
        /// What was supplied.
        got: String,
    },
}

impl fmt::Display for IdParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPrefix { expected, got } => {
                write!(f, "expected prefix {expected:?}_ in {got:?}")
            }
            Self::MalformedUuid { expected, got } => {
                write!(
                    f,
                    "expected {expected:?}_<uuid> but the uuid part of {got:?} is invalid"
                )
            }
        }
    }
}

impl std::error::Error for IdParseError {}
