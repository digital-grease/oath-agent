//! The host's end of the Agent Client Protocol, version 1, as its client: how
//! it holds a conversation with an agent program it runs as a worker.
//!
//! A boundary adapter, never the internal architecture. What the program says
//! is converted at this edge into this module's shapes, and nothing inward
//! speaks the protocol. An editor's end, where the host is the agent, is a
//! client of the daemon and lives with the applications.
//!
//! The program is the host's own child: it is written to and read from over its
//! standard streams, a line of JSON a message. It may ask as well as answer.
//! What it asks is put to [`Worker`], the host's side of the task: a question
//! for whoever delegated it, and a permission, which grants nothing its sandbox
//! does not already hold. The host offers one that can use them its terminals,
//! whose commands it runs apart from the program, and never its files: the
//! program's own file tools act on the very files those commands do.
//!
//! What a program can do beyond a prompt and an answer differs, and the
//! protocol leaves most of it optional, so [`Abilities`] is read from its own
//! answer to `initialize` and nothing is assumed of it.
//!
//! Written from the protocol's published pages only.

pub mod client;
pub mod introduction;
pub mod question;
mod wire;

pub use client::{
    Abilities, AcpClient, AcpError, Block, ClientOffers, Exited, Opened, PermissionAsked, Setting,
    SignInMethod, Stopped, TerminalAnswer, TerminalAsked, TerminalCommand, ToolServer, Worker,
};
pub use introduction::{Asks, Introduction};
pub use question::{Choice, Field, FieldKind, Question};
pub use wire::{Step, StepUpdate, TurnUsage, Update};
