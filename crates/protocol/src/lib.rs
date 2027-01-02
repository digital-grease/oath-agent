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
//! The schema: envelopes, version negotiation, the error taxonomy, the cursor,
//! the command-name vocabulary and a typed shape for each command the host
//! serves, with deterministic schema generation and its CI drift check. A
//! command declared without a shape is answered `NOT_IMPLEMENTED`.
//!
//! The wire: [`transport`] is where the protocol is spoken and how a frame is
//! delimited, [`client`] is the client half, and [`event_name`] and
//! [`mod@event_body`] are what a durable event is called and what it says once it
//! leaves the host. The *server* half is `oath-daemon`, because serving requires
//! the runtime, which this crate does not depend on. That split is deliberate: a
//! frontend links the client and cannot reach canonical state at all. The client
//! socket's directory is its user's alone: made `0700`, a link or another user's
//! refused, never chmodded through a link.
//!
//! What a client is shown and may do, beyond a session's own commands:
//!
//! * **Questions.** A pending approval's `arguments`, what the call it stalls
//!   sends ([`dto::ApprovalArguments`]), joined by one rule,
//!   [`dto::ApprovalArguments::joined`], for the snapshot's question and for
//!   `approval.requested`'s frame ([`event_body::join_arguments`]), which the
//!   daemon calls with what it reads from the ledger; its `reach[]`, what each
//!   answer would cover and how long it lasts ([`dto::ApprovalReach`],
//!   [`dto::ReachLifetime`], [`dto::PendingApproval::with_reach`],
//!   [`dto::ApprovalReach::of_each`]), joined to the same frame ([`event_body::join_reach`]), the standing rule's
//!   scope given by the caller, which reads it as the approval desk does; and
//!   `approval.inspect`, a person's read of one of their questions and everything
//!   its call sends, bounded to [`command::ApprovalSends::MAX_BYTES`] with the
//!   rest counted. A question's resource shows the characters no person can see as
//!   their escapes.
//! * **Sign-ins and extensions.** A session's pending sign-ins in its snapshot,
//!   with the methods that start and decline one, a change of account withheld;
//!   `integration.tools.accept`, a person's acceptance of an integration's
//!   held-back tools at the digest shown, an act on authority; an integration tool
//!   entry's `definition_digest` and `held_back`, what it is now and what was
//!   accepted, and an entry's `held_back_digest`; the snapshot's `held_back_tools`
//!   ([`dto::HeldBackTool`]); and [`prompt_command`], how a person writes an MCP
//!   prompt's command, read alike by the shell and the editor adapter.
//! * **Instruction files.** Those held back, `instructions.show`, a read of one as
//!   the host read it, its hidden characters named and the version last accepted
//!   beside it, and `instructions.accept`, whose `path` and `digest` are both
//!   required. `invisible` beside an unaccepted file, an accepted one and an
//!   extension's entry gives the code points of what each holds that no person can
//!   see.
//! * **A turn's end and what it used.** `turn.completed`'s `ending` and `usage`, an
//!   answer's `cut_off` on its message's frame, `inference.invocation.completed`'s
//!   `error_class` and its usage's `priced`, and the snapshot's
//!   [`dto::UsageSummary`] with its `priced?`, so a client tells a retry by its
//!   class and sums a session's cost as a turn's is
//!   ([`dto::ProviderErrorClass`], [`dto::Priced`]).
//! * **The host.** `config.inspect` ([`command::ConfigInspectResult`]): each file
//!   looked for with its placed reasons ([`dto::ConfigErrorSummary`]) and whether
//!   it changed since, each value with its layers, and the host's directories, its
//!   log among them ([`dto::ConfigLayer`], [`dto::ConfigErrorKind`],
//!   [`dto::ConfigFileKind`], [`dto::ConfigFileState`], [`dto::ValueSource`]); the
//!   transient frame `daemon.configuration_changed`
//!   ([`dto::ConfigurationChanged`]); and `daemon.stop`
//!   ([`command::DaemonStopParams`], [`command::DaemonStopResult`]), an act on the
//!   host answered with the daemon's pid and the sessions whose running turn it
//!   interrupts.
//! * **Standing authority.** `policy.rules`, `policy.rule.revoke` and `grant.list`.
//! * **Sessions listed and held.** `SessionSummary`'s `objective?`, `unreadable?`
//!   and `held?`, a [`dto::HeldTask`], the hold a daemon put a session's
//!   interrupted task under, which the listing and the snapshot's session carry
//!   while nothing has moved the task, and `task.continuation.held`
//!   ([`dto::ContinuationHeldReason`]). A hold for a store restored from a backup
//!   gives the backup's time, `backup_taken_at?`; `store.restored` itself is
//!   withheld from clients as `recovery.started` is.
//! * **Titles, options and long lists.** `session.set_title`, `SessionSummary`'s `title?` and
//!   `session.title.set` ([`dto::TitledBy`]); the events of a session's pin, reasoning level and
//!   speed, which a client shows as they are wherever they were set; what `model.list` says each
//!   model takes, and the host's own level; and `session.list`'s `cursor` and `next_cursor`.
//! * **Kept programs.** `process.list`, `process.look`, `process.act` and `process.type`
//!   ([`processes`]): a person sees what the programs their agents keep running print, types to
//!   one, and stops one alone.
//! * **Browsers.** `browser.list`, `browser.look`, `browser.take_over`, `browser.give_back`,
//!   `browser.input` and `browser.end` ([`watching`]): a person sees an agent's browser as it is,
//!   takes it over, and gives it back.
//! * **Undo.** `session.restore_points` and `session.undo`
//!   ([`dto::RestorePointListing`], [`dto::RestorePlan`],
//!   [`dto::RestoreOutcome`]), the listing bounded to one frame
//!   ([`dto::MAX_LISTING_BYTES`]) with its older turns and restores counted; the
//!   snapshot's `continued_in?`; and the restore events a client is sent, each body
//!   naming identities and counts, with an expiry withheld. `changeset.publish`'s
//!   answer says in `waited` whether the publish waited behind a scan, a restore or
//!   another publish of its folder.
//! * **Commands.** [`client_commands`], the one table of every command a client
//!   offers, which the line shell, the full-screen client and the editor's adapter
//!   read.

#![forbid(unsafe_code)]

pub mod change_words;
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
pub mod inference_words;
pub mod processes;
pub mod program_words;
pub mod prompt_command;
pub mod proposal_words;
pub mod schema;
pub mod state_words;
pub mod transport;
pub mod watching;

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
pub use event_body::{join_assignment, join_program, join_progress, join_served};
pub use event_body::{join_window, window_of};
pub use event_name::public_name;
pub use transport::{Endpoint, TransportError};
