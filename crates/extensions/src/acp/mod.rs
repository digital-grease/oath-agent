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
//! does not already hold. The host offers it no terminal and no file access of
//! its own, so a request for either is refused as a method it does not have.
//!
//! What a program can do beyond a prompt and an answer differs, and the
//! protocol leaves most of it optional, so [`Abilities`] is read from its own
//! answer to `initialize` and nothing is assumed of it.
//!
//! Written from the protocol's published pages only.

pub mod client;
pub mod question;
mod wire;

pub use client::{
    Abilities, AcpClient, AcpError, Block, Opened, PermissionAsked, Setting, Stopped, ToolServer,
    Worker,
};
pub use question::{Choice, Field, FieldKind, Question};
pub use wire::{Step, StepUpdate, TurnUsage, Update};
