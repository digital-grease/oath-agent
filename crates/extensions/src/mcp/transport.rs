//! What the client needs of a transport: one request answered, and a
//! notification sent.

use async_trait::async_trait;
use serde_json::Value;

use super::jsonrpc::McpError;

/// A request's answer, and the notifications that arrived while it was
/// awaited.
#[derive(Debug, Clone, PartialEq)]
pub struct Exchange {
    /// The result, or the JSON-RPC error's code and message.
    pub outcome: Result<Value, (i64, String)>,
    /// Notifications, by method and parameters, in order.
    pub notifications: Vec<(String, Value)>,
}

/// A connection to one MCP server.
///
/// A transport answers a server's own requests itself, method not found,
/// while it waits: a server that blocks on its request must not stall the
/// client's.
#[async_trait]
pub trait Transport: Send + Sync + std::fmt::Debug {
    /// Send `request`, whose id is `id`, and wait for its answer.
    ///
    /// # Errors
    ///
    /// Returns [`McpError`] when no answer arrives: the caller bounds the
    /// wait.
    async fn exchange(&self, request: &Value, id: u64) -> Result<Exchange, McpError>;

    /// Send `notification`.
    ///
    /// # Errors
    ///
    /// Returns [`McpError`] when it could not be sent.
    async fn notify(&self, notification: &Value) -> Result<(), McpError>;

    /// Tell the transport which protocol revision was agreed, for a transport
    /// that sends it with every request (HTTP).
    fn agreed(&self, _revision: &str) {}
}

/// A shared transport is a transport, so a client can hold any kind behind
/// one type.
#[async_trait]
impl<T: Transport + ?Sized> Transport for std::sync::Arc<T> {
    async fn exchange(&self, request: &Value, id: u64) -> Result<Exchange, McpError> {
        (**self).exchange(request, id).await
    }

    async fn notify(&self, notification: &Value) -> Result<(), McpError> {
        (**self).notify(notification).await
    }

    fn agreed(&self, revision: &str) {
        (**self).agreed(revision);
    }
}
