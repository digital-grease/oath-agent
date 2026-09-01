//! The public client protocol.
//!
//! # The rule this crate exists to enforce
//!
//! > Protocol DTOs should not be reused as internal domain types merely for
//! > convenience.
//!
//! The converse matters just as much: the domain model is not the wire format.
//! A [`dto::SessionSummary`] is a *projection* of [`oath_core::session::Session`]
//! shaped for clients, and changing one must be a deliberate decision about the
//! other rather than an accident of a `derive`.
//!
//! What the two share is **identity value types only**. A
//! [`oath_core::ids::SessionId`] travelling over the wire is the same opaque
//! string it is in the database; restating it as a bare `String` here would lose
//! type safety on both sides without decoupling anything real.
//!
//! Vocabularies are not shared. [`dto::SessionState`] and [`dto::TaskState`] are
//! deliberate copies of the domain status enums, converted through exhaustive
//! `From` impls, because a status vocabulary is precisely the semantics the
//! projection exists to insulate — sharing it would put every future
//! domain-internal state onto a versioned public contract the moment it was
//! added.
//!
//! # Baseline
//!
//! * A frontend does not own canonical state. Every type here is a read model or
//!   a request; none of them is authoritative.
//! * Frontends use versioned commands, responses, events, and snapshots.
//! * The initial wire format is JSON with JSON-RPC-like semantics.
//! * Bulk data is referenced by artifact id, never inlined.
//!
//! # Scope
//!
//! This is the schema skeleton for: envelopes, version negotiation, the error
//! taxonomy, the cursor, the command-name vocabulary, and typed shapes for the
//! commands whose semantics the design settles. There is no transport and no
//! server — those arrive. Deterministic schema generation and its CI drift check
//! exist now.

#![forbid(unsafe_code)]

pub mod command;
pub mod cursor;
pub mod dto;
pub mod envelope;
pub mod error;
pub mod schema;

pub use command::{Method, Request, Response};
pub use cursor::EventCursor;
pub use envelope::{
    ClientCapability, CommandEnvelope, EventFrame, Hello, HelloResult, ProtocolVersion,
    ResponseEnvelope, ServerCapability,
};
pub use error::ProtocolErrorCode;
