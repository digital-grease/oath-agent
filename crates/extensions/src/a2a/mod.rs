//! The A2A client: a remote agent's card, and the host's end of A2A 1.0
//! over JSON-RPC.
//!
//! A boundary adapter, never the internal architecture: what a remote agent
//! says is converted at this edge into this crate's shapes and the domain's
//! [`oath_core::remote_agent`] records, and nothing inward speaks A2A. Written
//! from the A2A 1.0.0 specification's published pages only.
//!
//! The host works outbound only: it sends, reads and cancels, and follows a
//! task by streaming or by asking, and never listens, so no push
//! notification is ever configured.

pub mod card;
pub mod client;
pub mod record;

pub use card::{Card, CardError};
pub use client::{
    A2aClient, A2aError, ArtifactView, CredentialSupplier, MessageView, Outbound, OutboundFile,
    PartView, Sent, TaskView, Update, Updates,
};
