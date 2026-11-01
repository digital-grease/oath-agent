//! An MCP client of a tools-only server.
//!
//! Written in-house: `initialize` at the latest of the two revisions this host
//! speaks, accepting either back; `tools/list`, a page at a time within bounds;
//! `tools/call` within a timeout, and `notifications/cancelled` when the
//! timeout passes. The client declares no capabilities, so a server has nothing
//! to ask of it, and resources and prompts are not used. A
//! `notifications/tools/list_changed` is remembered until the gateway asks,
//! which then lists the catalog again.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{Value, json};

use super::jsonrpc::{McpError, notification, request};
use super::transport::Transport;

/// The protocol revisions this client speaks, the latest first.
pub const REVISIONS: [&str; 2] = ["2025-06-18", "2025-03-26"];

/// The most tools one catalog lists. **Provisional**: ten times the
/// hundred-tool catalog, so a real server is never cut short while a runaway
/// one cannot fill the store.
pub const MAX_TOOLS: usize = 1000;

/// The most pages one listing reads. **Provisional**: enough for [`MAX_TOOLS`]
/// at the few dozen tools a server sends on a page, and a stop for a cursor
/// that never ends.
pub const MAX_PAGES: usize = 32;

/// How long a server has to start and initialize. **Provisional**: a local
/// server that starts an interpreter, or a remote one across the internet,
/// answers in a second or two; ten is room for a slow start without leaving a
/// turn waiting on a server that never will.
pub const INITIALIZE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a listing may take. **Provisional**: as an initialization.
pub const LIST_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a tool call may take. **Provisional**: a call that searches or
/// fetches remotely takes seconds; a minute allows a slow one, and past it the
/// call is `UNKNOWN` rather than a turn held indefinitely.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(60);

/// What a server said of itself at initialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInfo {
    /// The revision agreed.
    pub protocol_version: String,
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// What it says it is for: its instructions, else its title. Cut by the
    /// gateway, never shown whole.
    pub description: Option<String>,
}

/// One tool, as its server listed it.
#[derive(Debug, Clone, PartialEq)]
pub struct ListedTool {
    /// Its name.
    pub name: String,
    /// What it says it does.
    pub description: String,
    /// Its input schema.
    pub input_schema: Value,
    /// Its annotations: advisory, never a grant.
    pub annotations: Value,
}

/// One item of a tool's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentItem {
    /// Text.
    Text(String),
    /// An image, base64, with its media type.
    Image {
        /// The data, base64.
        data: String,
        /// The media type.
        mime_type: String,
    },
    /// Audio, base64, with its media type.
    Audio {
        /// The data, base64.
        data: String,
        /// The media type.
        mime_type: String,
    },
    /// An embedded resource: text or base64 bytes, with its URI.
    Resource {
        /// Its URI.
        uri: String,
        /// Its media type, if given.
        mime_type: Option<String>,
        /// Its text, for a text resource.
        text: Option<String>,
        /// Its bytes, base64, for a binary resource.
        blob: Option<String>,
    },
    /// A link to a resource, shown as its URI.
    ResourceLink {
        /// Its URI.
        uri: String,
    },
}

/// A tool call's result.
#[derive(Debug, Clone, PartialEq)]
pub struct CallResult {
    /// Its content, in order.
    pub content: Vec<ContentItem>,
    /// Its structured content, kept as JSON.
    pub structured: Option<Value>,
    /// Whether the tool said it failed: a definite failure.
    pub is_error: bool,
}

/// A client of one server.
#[derive(Debug)]
pub struct McpClient<T> {
    transport: T,
    next: AtomicU64,
    server: ServerInfo,
    list_changed: AtomicBool,
}

impl<T: Transport> McpClient<T> {
    /// Initialize the server over `transport`.
    ///
    /// # Errors
    ///
    /// Returns [`McpError`] when it does not initialize in time, or agrees to
    /// no revision this client speaks.
    pub async fn connect(transport: T) -> Result<Self, McpError> {
        let next = AtomicU64::new(1);
        let server = initialize(&transport, &next).await?;
        Ok(Self {
            transport,
            next,
            server,
            list_changed: AtomicBool::new(false),
        })
    }

    /// What the server said of itself.
    #[must_use]
    pub fn server(&self) -> &ServerInfo {
        &self.server
    }

    /// Whether the server said its tools changed since this was last asked.
    pub fn take_list_changed(&self) -> bool {
        self.list_changed.swap(false, Ordering::SeqCst)
    }

    /// The transport, for the gateway that owns it.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// One request, within `timeout`. An HTTP session the server ended is
    /// initialized again and the request sent once more.
    async fn call(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, McpError> {
        match self.call_once(method, params.clone(), timeout).await {
            Err(McpError::SessionExpired) => {
                initialize(&self.transport, &self.next).await?;
                self.call_once(method, params, timeout).await
            }
            other => other,
        }
    }

    async fn call_once(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, McpError> {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let message = request(id, method, params);
        let answered = tokio::time::timeout(timeout, self.transport.exchange(&message, id)).await;
        let exchange = match answered {
            Ok(result) => result?,
            Err(_) => {
                // The server is told the request was given up on.
                let _ = tokio::time::timeout(
                    Duration::from_secs(1),
                    self.transport.notify(&notification(
                        "notifications/cancelled",
                        json!({"requestId": id, "reason": "timed out"}),
                    )),
                )
                .await;
                return Err(McpError::Timeout);
            }
        };
        for (method, _) in &exchange.notifications {
            if method == "notifications/tools/list_changed" {
                self.list_changed.store(true, Ordering::SeqCst);
            }
        }
        exchange
            .outcome
            .map_err(|(code, message)| McpError::Remote { code, message })
    }

    /// Every tool the server lists, a page at a time, within the bounds.
    ///
    /// # Errors
    ///
    /// Returns [`McpError`] for a listing that fails, breaks the protocol or
    /// exceeds a bound.
    pub async fn list_tools(&self) -> Result<Vec<ListedTool>, McpError> {
        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let params = match &cursor {
                Some(c) => json!({"cursor": c}),
                None => json!({}),
            };
            let page = self.call("tools/list", params, LIST_TIMEOUT).await?;
            let listed = page
                .get("tools")
                .and_then(Value::as_array)
                .ok_or_else(|| McpError::Protocol("a listing without `tools`".into()))?;
            for tool in listed {
                if tools.len() == MAX_TOOLS {
                    return Err(McpError::TooLarge("tools"));
                }
                tools.push(listed_tool(tool)?);
            }
            cursor = page
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if cursor.is_none() {
                return Ok(tools);
            }
        }
        Err(McpError::TooLarge("pages"))
    }

    /// Call the tool the server names `name` with `arguments`.
    ///
    /// # Errors
    ///
    /// Returns [`McpError::Timeout`] when no answer arrives within `timeout`,
    /// after telling the server so; [`McpError::Remote`] for a JSON-RPC error;
    /// [`McpError::Credential`] for a credential that could not be used, so
    /// nothing was sent; and [`McpError::Interrupted`] for anything else that
    /// failed once the request was written, an answer that is not a tool's
    /// result included.
    pub async fn call_tool(
        &self,
        name: &str,
        arguments: Value,
        timeout: Duration,
    ) -> Result<CallResult, McpError> {
        // Once the request is written, only the server's own refusal is a
        // definite failure: any other failure, while the answer was awaited
        // or read, leaves what the server did unknown. A credential that could
        // not be used was never sent, and a `401` or a `403` asking more scope,
        // or the sign-in either needs, is the server's refusal before it acted,
        // definite, so its call is held for the sign-in and not left `UNKNOWN`.
        let ambiguous = |error: McpError| match error {
            McpError::Remote { .. }
            | McpError::Timeout
            | McpError::Credential(_)
            | McpError::Unauthorized(_)
            | McpError::Forbidden(_)
            | McpError::SignInNeeded(_) => error,
            McpError::Interrupted(_) => error,
            other => McpError::Interrupted(other.to_string()),
        };
        let result = self
            .call(
                "tools/call",
                json!({"name": name, "arguments": arguments}),
                timeout,
            )
            .await
            .map_err(ambiguous)?;
        call_result(&result).map_err(ambiguous)
    }
}

/// Initialize the connection, the `initialized` notification included,
/// within [`INITIALIZE_TIMEOUT`] in all: a server that answers the
/// notification and never ends its answer does not hold the host.
async fn initialize<T: Transport>(transport: &T, next: &AtomicU64) -> Result<ServerInfo, McpError> {
    tokio::time::timeout(INITIALIZE_TIMEOUT, initialize_unbounded(transport, next))
        .await
        .map_err(|_| McpError::Timeout)?
}

async fn initialize_unbounded<T: Transport>(
    transport: &T,
    next: &AtomicU64,
) -> Result<ServerInfo, McpError> {
    let id = next.fetch_add(1, Ordering::SeqCst);
    let message = request(
        id,
        "initialize",
        json!({
            "protocolVersion": REVISIONS[0],
            "capabilities": {},
            "clientInfo": {"name": "oath", "version": env!("CARGO_PKG_VERSION")},
        }),
    );
    let exchange = transport.exchange(&message, id).await?;
    let result = exchange
        .outcome
        .map_err(|(code, message)| McpError::Remote { code, message })?;
    let revision = result
        .get("protocolVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| McpError::Protocol("an initialization without a revision".into()))?;
    if !REVISIONS.contains(&revision) {
        return Err(McpError::Version(revision.chars().take(32).collect()));
    }
    if result
        .get("capabilities")
        .and_then(|c| c.get("tools"))
        .is_none()
    {
        return Err(McpError::Protocol("a server that offers no tools".into()));
    }
    let info = result.get("serverInfo").cloned().unwrap_or(Value::Null);
    let text = |v: Option<&Value>| v.and_then(Value::as_str).map(str::to_owned);
    let server = ServerInfo {
        protocol_version: revision.to_owned(),
        name: text(info.get("name")).unwrap_or_default(),
        version: text(info.get("version")).unwrap_or_default(),
        description: text(result.get("instructions"))
            .or_else(|| text(info.get("title")))
            .filter(|d| !d.trim().is_empty()),
    };
    transport.agreed(revision);
    transport
        .notify(&notification("notifications/initialized", json!({})))
        .await?;
    Ok(server)
}

fn listed_tool(tool: &Value) -> Result<ListedTool, McpError> {
    let name = tool
        .get("name")
        .and_then(Value::as_str)
        .filter(|n| !n.is_empty())
        .ok_or_else(|| McpError::Protocol("a tool without a name".into()))?;
    let input_schema = tool
        .get("inputSchema")
        .filter(|s| s.is_object())
        .cloned()
        .ok_or_else(|| McpError::Protocol("a tool without an input schema".into()))?;
    Ok(ListedTool {
        name: name.to_owned(),
        description: tool
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        input_schema,
        annotations: tool
            .get("annotations")
            .filter(|a| a.is_object())
            .cloned()
            .unwrap_or_else(|| json!({})),
    })
}

fn call_result(result: &Value) -> Result<CallResult, McpError> {
    let text = |v: &Value, key: &str| v.get(key).and_then(Value::as_str).map(str::to_owned);
    let mut content = Vec::new();
    for item in result
        .get("content")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
    {
        let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
        let missing = || McpError::Protocol(format!("a `{kind}` item missing a field"));
        content.push(match kind {
            "text" => ContentItem::Text(text(item, "text").ok_or_else(missing)?),
            "image" => ContentItem::Image {
                data: text(item, "data").ok_or_else(missing)?,
                mime_type: text(item, "mimeType").ok_or_else(missing)?,
            },
            "audio" => ContentItem::Audio {
                data: text(item, "data").ok_or_else(missing)?,
                mime_type: text(item, "mimeType").ok_or_else(missing)?,
            },
            "resource" => {
                let resource = item.get("resource").ok_or_else(missing)?;
                ContentItem::Resource {
                    uri: text(resource, "uri").ok_or_else(missing)?,
                    mime_type: text(resource, "mimeType"),
                    text: text(resource, "text"),
                    blob: text(resource, "blob"),
                }
            }
            "resource_link" => ContentItem::ResourceLink {
                uri: text(item, "uri").ok_or_else(missing)?,
            },
            _ => {
                return Err(McpError::Protocol(
                    "a content item of an unknown type".into(),
                ));
            }
        });
    }
    Ok(CallResult {
        content,
        structured: result
            .get("structuredContent")
            .filter(|v| !v.is_null())
            .cloned(),
        is_error: result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}
