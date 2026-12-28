//! The MCP gateway.
//!
//! A boundary adapter, never the internal architecture: what a server says is
//! converted at this edge into the domain's own records,
//! [`oath_core::extension::IntegrationTool`] and the rest, and nothing inward
//! speaks MCP. It uses a server's tools, resources and prompts; sampling, roots
//! and elicitation are not answered, and no resource is subscribed.
//!
//! The one thing this host serves by MCP itself is its own tools, to an agent
//! program it runs ([`server`]): the same edge, the other way round.

pub mod auth;
pub mod catalog;
pub mod client;
pub mod http;
pub mod jsonrpc;
pub mod server;
pub mod stdio;
pub mod template;
pub mod transport;

pub use client::{
    CallResult, ContentItem, ListedPrompt, ListedResource, ListedTool, McpClient, Offered,
    PromptAnswer, PromptRole, ResourceItem, ServerInfo,
};
pub use jsonrpc::McpError;
pub use transport::{Exchange, Transport};
