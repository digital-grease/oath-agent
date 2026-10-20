//! What the client needs of a transport: one request answered, and a
//! notification sent.

use async_trait::async_trait;
use serde_json::Value;

use super::jsonrpc::McpError;

/// The most distinct notification methods an exchange keeps. **Provisional**:
/// the client acts on one, `notifications/tools/list_changed`; a few dozen
/// leaves room for the rest of the protocol's, and a server streaming
/// notifications while an answer is awaited cannot make the host keep them
/// without end.
pub const MAX_NOTIFICATIONS: usize = 32;

/// Keep `method` among `notifications`, by name only: once, and only while
/// fewer than [`MAX_NOTIFICATIONS`] are kept. A notification's parameters are
/// not kept: nothing reads them.
pub fn keep_notification(notifications: &mut Vec<(String, serde_json::Value)>, method: String) {
    if notifications.len() < MAX_NOTIFICATIONS && !notifications.iter().any(|(m, _)| *m == method) {
        notifications.push((method, serde_json::Value::Null));
    }
}

/// A request's answer, and the notifications that arrived while it was
/// awaited.
#[derive(Debug, Clone, PartialEq)]
pub struct Exchange {
    /// The result, or the JSON-RPC error's code and message.
    pub outcome: Result<Value, (i64, String)>,
    /// The notifications that arrived, by method, each once and without its
    /// parameters, at most [`MAX_NOTIFICATIONS`], in order.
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
