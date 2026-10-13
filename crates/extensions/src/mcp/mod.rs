//! The MCP gateway.
//!
//! A boundary adapter, never the internal architecture: what a server says is
//! converted at this edge into the domain's own records,
//! [`oath_core::extension::IntegrationTool`] and the rest, and nothing inward
//! speaks MCP. Tools only: resources, prompts and sampling are not used.

pub mod catalog;
pub mod client;
pub mod http;
pub mod hyper_client;
pub mod jsonrpc;
pub mod stdio;
pub mod transport;

pub use client::{CallResult, ContentItem, ListedTool, McpClient, ServerInfo};
pub use jsonrpc::McpError;
pub use transport::{Exchange, Transport};
