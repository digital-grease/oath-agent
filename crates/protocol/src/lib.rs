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
//! * A frontend does not own canonical state. Every type here is a read model or a
//!   request; none of them is authoritative.
//! * Frontends use versioned commands, responses, events, and snapshots.
//! * The initial wire format is JSON with JSON-RPC-like semantics.
//! * Bulk data is referenced by artifact id, never inlined.
//!
//! # Scope
//!
//! Built the schema skeleton: envelopes, version negotiation, the error taxonomy,
//! the cursor, the command-name vocabulary, and typed shapes for the commands whose
//! semantics the design settles, with deterministic schema generation and its CI
//! drift check.
//!
//! Added the wire itself: [`transport`] is where the protocol is spoken and how a
//! frame is delimited, [`client`] is the client half, and [`event_name`] and
//! [`mod@event_body`] are what a durable event is called and what it says once it
//! leaves the host. The *server* half is `oath-daemon`, because serving requires the
//! runtime this crate no edge to it. That split is deliberate: a frontend links the
//! client and cannot reach canonical state at all.
//!
//! Added a session's pending sign-ins to its snapshot, with the methods that start
//! and decline one; the instruction files held back, and their acceptance; and
//! [`prompt_command`], how a person writes an MCP prompt's command, read alike by
//! the shell and the editor adapter.
//!
//! Added a pending approval's `arguments`, what the call it stalls sends
//! ([`dto::ApprovalArguments`]), absent joins them; an answer's `cut_off` on its
//! message's frame; and the acceptance of an integration's tools and a change of
//! account withheld. Its fifth made the client socket's directory its user's alone:
//! made `0700`, a link or another user's refused, never chmodded through a link
//! ([`transport`]). Its seventh joined the arguments: one rule,
//! [`dto::ApprovalArguments::joined`], for the snapshot's question and
//! `approval.requested`'s frame ([`event_body::join_arguments`]), which the daemon
//! calls with what it reads from the ledger; added `approval.inspect`, a person's
//! read of one of their questions and everything its call sends, bounded to
//! [`command::ApprovalSends::MAX_BYTES`] with the rest counted; and `invisible`
//! beside an unaccepted instruction file, an accepted one and an extension's entry,
//! the code points of what each holds that no person can see. A question's resource
//! shows those characters as their escapes. Its eighth added
//! `integration.tools.accept`, a person's acceptance of an integration's held-back
//! tools at the digest shown, an act on authority; an integration tool entry's
//! `definition_digest` and `held_back`, what it is now and what was accepted, and an
//! entry's `held_back_digest`; and the snapshot's `held_back_tools`
//! ([`dto::HeldBackTool`]). Its ninth made `instructions.accept`'s `path` and
//! `digest` required, a breaking change to the host's own clients, and added
//! `instructions.show`, a read of an instruction file as the host read it, its
//! hidden characters named and the version last accepted beside it. Declared
//! `daemon.stop`, `policy.rules`, `policy.rule.revoke` and `grant.list` with no
//! shape, answered `NOT_IMPLEMENTED` until the units that serve them;
//! `SessionSummary`'s `objective?` and `unreadable?` and `PendingApproval`'s
//! `reach[]` ([`dto::ApprovalReach`]); `turn.completed`'s `ending` and `usage` on
//! its body and the new `task.continuation.held`, exposed; and four wire
//! vocabularies, [`dto::ProviderErrorClass`], [`dto::Priced`],
//! [`dto::ContinuationHeldReason`] and [`dto::ReachLifetime`]; its tenth's second
//! half (10b) gave `inference.invocation.completed`'s body its `error_class` and its
//! usage's `priced`, and the snapshot's [`dto::UsageSummary`] its `priced?`, so a
//! client tells a retry by its class and sums a session's cost as a turn's is. Its
//! second gave `config.inspect` its shape, [`command::ConfigInspectResult`]: each
//! file looked for with its placed reasons ([`dto::ConfigErrorSummary`]), each value
//! with its layers and the host's directories, and five wire vocabularies,
//! [`dto::ConfigLayer`], [`dto::ConfigErrorKind`], [`dto::ConfigFileKind`],
//! [`dto::ConfigFileState`] and [`dto::ValueSource`]. Its fifth gave `daemon.stop`
//! its shape, [`command::DaemonStopParams`] and [`command::DaemonStopResult`], an
//! act on the host answered with the daemon's pid and the sessions whose running
//! turn it interrupts. Its sixth added a file's `changed` and the directories' `log`
//! to `config.inspect`'s answer, four members of [`dto::ConfigFileKind`] for the
//! profiles, integrations and plugins a start reads, and the transient frame
//! `daemon.configuration_changed`, its body [`dto::ConfigurationChanged`]. Its
//! fourteenth added `SessionSummary`'s `held?`, a [`dto::HeldTask`], the hold a
//! daemon put a session's interrupted task under, which the listing and the
//! snapshot's session carry while nothing has moved the task. Its tenth's first half
//! filled `PendingApproval`'s `reach[]` ([`dto::PendingApproval::with_reach`],
//! [`dto::ApprovalReach::of_each`]) and joined it to `approval.requested`'s frame
//! ([`event_body::join_reach`]), the standing rule's scope given by the caller,
//! which reads it as the approval desk does; and added [`client_commands`], the one
//! table of every command a client offers, which the line shell, the full-screen
//! client and the editor's adapter read. Declared `session.restore_points` and
//! `session.undo` with their shapes, [`dto::RestorePointListing`],
//! [`dto::RestorePlan`] and [`dto::RestoreOutcome`], and the snapshot's
//! `continued_in?`; the seven wire vocabularies a restore carries, each the domain's
//! converted; and the five restore events a client is sent, each body naming
//! identities and counts, with an expiry withheld. The daemon serves the methods,
//! which bounded the listing to one frame ([`dto::MAX_LISTING_BYTES`], its older
//! turns and restores counted), gave an outcome that did not complete its `path?`
//! and `reason?`, a restore point's frame its `not_kept_by`, and
//! `changeset.publish`'s answer `waited`, whether the publish waited behind a scan,
//! a restore or another publish of its folder.
//!
//! Withholds `store.restored` from clients as `recovery.started` is, adds `RESTORED`
//! to [`dto::ContinuationHeldReason`], and gives a hold that reason names,
//! [`dto::HeldTask`] and `task.continuation.held`'s body, the backup's time,
//! `backup_taken_at?`.

#![forbid(unsafe_code)]

pub mod client;
pub mod client_commands;
pub mod command;
pub mod cover_words;
pub mod cursor;
pub mod dto;
pub mod envelope;
pub mod error;
pub mod event_body;
pub mod event_name;
pub mod prompt_command;
pub mod schema;
pub mod transport;

pub use client::{Client, ClientError, EventStream};
pub use client_commands::{CLIENT_COMMANDS, ClientCommand, Offered};
pub use command::{Method, Request, Response};
pub use cursor::EventCursor;
pub use envelope::{
    ClientCapability, CommandEnvelope, EventFrame, Hello, HelloResult, ProtocolVersion,
    ResponseEnvelope, ServerCapability,
};
pub use error::ProtocolErrorCode;
pub use event_body::body as event_body;
pub use event_body::envelope_body as event_envelope_body;
pub use event_body::join_arguments as join_approval_arguments;
pub use event_body::join_reach as join_approval_reach;
pub use event_body::transient_body;
pub use event_name::public_name;
pub use transport::{Endpoint, TransportError};
