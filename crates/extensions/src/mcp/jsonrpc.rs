//! JSON-RPC 2.0, as MCP frames it.
//!
//! Only what a client of a tools-only server needs: requests it sends,
//! notifications both ways, responses it waits for, and the server's own
//! requests, which it answers "method not found" because it declares no
//! capability a server could ask it to use.

use serde_json::{Value, json};

/// The JSON-RPC error code for an unknown method.
pub const METHOD_NOT_FOUND: i64 = -32601;

/// Why the gateway could not get an answer, or got a refusal.
///
/// Carries nothing a server could use to reach a person unbounded: a remote
/// message is cut, and nothing here quotes a credential.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum McpError {
    /// The connection or the process failed.
    #[error("the server could not be reached: {0}")]
    Transport(String),
    /// No answer in time.
    #[error("the server did not answer in time")]
    Timeout,
    /// A call was sent, and its answer was lost or could not be read: the
    /// server may have done what it was asked.
    #[error("the call was sent and its answer was lost: {0}")]
    Interrupted(String),
    /// The server said something that is not MCP.
    #[error("the server broke the protocol: {0}")]
    Protocol(String),
    /// The server answered with a JSON-RPC error.
    #[error("the server refused: {message} ({code})")]
    Remote {
        /// Its code.
        code: i64,
        /// Its message, cut.
        message: String,
    },
    /// The server agreed to no protocol revision this client speaks.
    #[error("the server speaks protocol revision {0}, which this host does not")]
    Version(String),
    /// More than a bound allows.
    #[error("the server sent more than the bound on {0}")]
    TooLarge(&'static str),
    /// An HTTP session the server no longer knows; the client initializes
    /// again.
    #[error("the server ended the session")]
    SessionExpired,
    /// The credential could not be used.
    #[error("the integration's credential could not be used: {0}")]
    Credential(String),
    /// The server answered `401`: it serves no request without a credential
    /// it accepts, and the one sent, if any, is not one nothing can renew.
    /// Refused before acting.
    #[error("the server refused the request without a credential it accepts (401){}", challenge_note(.0))]
    Unauthorized(super::auth::Challenge),
    /// The server answered `403`, asking more scope than the credential
    /// carries. Refused before acting.
    #[error("the server refused the request: it needs more scope than the credential carries (403){}", challenge_note(.0))]
    Forbidden(super::auth::Challenge),
    /// The server needs its person to sign in, or to consent to more,
    /// before it serves the call: refused before acting, and never sent
    /// again blindly.
    #[error("{0}")]
    SignInNeeded(Box<super::auth::SignInNeeded>),
}

/// What a challenge adds to a refusal's message: the scopes it asks.
fn challenge_note(challenge: &super::auth::Challenge) -> String {
    challenge
        .scope
        .as_deref()
        .map(|scope| format!("; it asks for the scopes {scope}"))
        .unwrap_or_default()
}

impl From<crate::http::HttpError> for McpError {
    fn from(error: crate::http::HttpError) -> Self {
        use crate::http::HttpError;
        match error {
            HttpError::Timeout => Self::Timeout,
            HttpError::TooLarge(what) => Self::TooLarge(what),
            HttpError::HeaderValue => Self::Credential("a header value that is not valid".into()),
            other => Self::Transport(other.to_string()),
        }
    }
}

/// What arrived from a server.
#[derive(Debug, Clone, PartialEq)]
pub enum Incoming {
    /// An answer to one of the client's requests.
    Response {
        /// The request it answers.
        id: Value,
        /// Its result, or its error.
        outcome: Result<Value, (i64, String)>,
    },
    /// A request from the server, which the client answers.
    Request {
        /// Its id, echoed in the answer.
        id: Value,
        /// Its method.
        method: String,
    },
    /// A notification.
    Notification {
        /// Its method.
        method: String,
        /// Its parameters.
        params: Value,
    },
}

/// The longest remote message kept. **Provisional**: an error's message is a
/// sentence; this keeps one from being a page.
const MAX_REMOTE_MESSAGE: usize = 500;

/// A request the client sends.
#[must_use]
pub fn request(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

/// A notification the client sends.
#[must_use]
pub fn notification(method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "method": method, "params": params})
}

/// The answer to a server's request: method not found, always.
#[must_use]
pub fn refusal(id: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": METHOD_NOT_FOUND, "message": "this client offers no methods"}
    })
}

/// Classify one message.
///
/// # Errors
///
/// Returns [`McpError::Protocol`] for a value that is not a JSON-RPC 2.0
/// message.
pub fn classify(message: Value) -> Result<Incoming, McpError> {
    let Value::Object(mut object) = message else {
        return Err(McpError::Protocol("a message that is not an object".into()));
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(McpError::Protocol(
            "a message that is not JSON-RPC 2.0".into(),
        ));
    }
    let id = object.remove("id");
    let method = object
        .get("method")
        .and_then(Value::as_str)
        .map(str::to_owned);
    match (id, method) {
        (Some(id), Some(method)) => Ok(Incoming::Request { id, method }),
        (None, Some(method)) => Ok(Incoming::Notification {
            method,
            params: object.remove("params").unwrap_or(Value::Null),
        }),
        (Some(id), None) => {
            if let Some(result) = object.remove("result") {
                return Ok(Incoming::Response {
                    id,
                    outcome: Ok(result),
                });
            }
            let error = object.remove("error").ok_or_else(|| {
                McpError::Protocol("a response with neither result nor error".into())
            })?;
            let code = error.get("code").and_then(Value::as_i64).unwrap_or(0);
            let message = error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .chars()
                .take(MAX_REMOTE_MESSAGE)
                .collect();
            Ok(Incoming::Response {
                id,
                outcome: Err((code, message)),
            })
        }
        (None, None) => Err(McpError::Protocol(
            "a message with neither id nor method".into(),
        )),
    }
}

/// Whether `id` is the client's request `expected`.
#[must_use]
pub fn is_id(id: &Value, expected: u64) -> bool {
    id.as_u64() == Some(expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_classified() {
        assert!(matches!(
            classify(json!({"jsonrpc":"2.0","id":1,"result":{}})).unwrap(),
            Incoming::Response { outcome: Ok(_), .. }
        ));
        assert_eq!(
            classify(json!({"jsonrpc":"2.0","id":2,"error":{"code":-1,"message":"no"}})).unwrap(),
            Incoming::Response {
                id: json!(2),
                outcome: Err((-1, "no".into()))
            }
        );
        assert!(matches!(
            classify(json!({"jsonrpc":"2.0","id":"s1","method":"sampling/createMessage"})).unwrap(),
            Incoming::Request { .. }
        ));
        assert!(matches!(
            classify(json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"})).unwrap(),
            Incoming::Notification { .. }
        ));
        assert!(classify(json!({"id":1,"result":{}})).is_err());
        assert!(classify(json!([1])).is_err());
    }

    // A remote error's message is cut, so a server cannot put a page of text
    // in front of a person through one.
    #[test]
    fn a_remote_message_is_cut() {
        let long = "x".repeat(10_000);
        let Incoming::Response {
            outcome: Err((_, message)),
            ..
        } = classify(json!({"jsonrpc":"2.0","id":1,"error":{"code":1,"message":long}})).unwrap()
        else {
            panic!();
        };
        assert_eq!(message.len(), 500);
    }

    // A server's own request is answered method-not-found.
    #[test]
    fn a_servers_request_is_refused() {
        let answer = refusal(&json!("s1"));
        assert_eq!(answer["id"], "s1");
        assert_eq!(answer["error"]["code"], METHOD_NOT_FOUND);
    }
}
