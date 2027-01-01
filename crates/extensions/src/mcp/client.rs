//! An MCP client.
//!
//! Written in-house: `initialize` at the latest of the two revisions this host
//! speaks, accepting either back, reading which of tools, resources and prompts
//! the server offers; `tools/list`, `resources/list`,
//! `resources/templates/list` and `prompts/list`, a page at a time within
//! bounds; `tools/call`, `resources/read` and `prompts/get` within a timeout,
//! and `notifications/cancelled` when the timeout passes. The client declares
//! no capabilities, so a server has nothing to ask of it: roots, sampling and
//! elicitation stay unanswered, and no resource is subscribed to and no
//! argument completed. A `list_changed` notification of any of the three is
//! remembered until the gateway asks, which then lists the catalog again.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{Value, json};

use super::jsonrpc::{McpError, notification, request};
use super::transport::Transport;

/// The protocol revisions this client speaks, the latest first.
pub const REVISIONS: [&str; 2] = ["2025-06-18", "2025-03-26"];

/// The most resources, the most resource templates and the most prompts one
/// catalog lists, each. **Provisional**: the tools' bound, [`MAX_TOOLS`], for
/// its reasons, a listing reading at most [`MAX_PAGES`] pages of each.
pub const MAX_LISTED_ITEMS: usize = MAX_TOOLS;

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

/// Which of its features a server said it offers at initialization. What is not
/// offered is never asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Offered {
    /// Tools.
    pub tools: bool,
    /// Resources and resource templates.
    pub resources: bool,
    /// Prompts.
    pub prompts: bool,
}

/// What a server said of itself at initialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInfo {
    /// The revision agreed.
    pub protocol_version: String,
    /// What it offers.
    pub offered: Offered,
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

/// One resource, or resource template, as its server listed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedResource {
    /// Its URI, or its template's RFC 6570 form.
    pub uri: String,
    /// Whether it is a template.
    pub template: bool,
    /// The server's name for it.
    pub name: String,
    /// A title for a person.
    pub title: Option<String>,
    /// What it says it is.
    pub description: Option<String>,
    /// Its media type.
    pub mime_type: Option<String>,
}

/// One prompt, as its server listed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedPrompt {
    /// The server's name for it.
    pub name: String,
    /// A title for a person.
    pub title: Option<String>,
    /// What it says it is.
    pub description: Option<String>,
    /// Its arguments: each name, description and whether it is required.
    pub arguments: Vec<(String, Option<String>, bool)>,
}

/// One item of a resource's contents: text or base64 bytes, with its URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceItem {
    /// Its URI.
    pub uri: String,
    /// Its media type, if given.
    pub mime_type: Option<String>,
    /// Its text, for a text item.
    pub text: Option<String>,
    /// Its bytes, base64, for a binary item.
    pub blob: Option<String>,
}

/// The role a server gave one message of a prompt: the speaker its template
/// means, never a speaker in this host's conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptRole {
    /// `user`.
    User,
    /// `assistant`.
    Assistant,
}

/// What `prompts/get` answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptAnswer {
    /// The server's description of what it answered, if it gave one.
    pub description: Option<String>,
    /// Its messages, in order, each with the role the server gave it.
    pub messages: Vec<(PromptRole, ContentItem)>,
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
        Self::connect_within(transport, INITIALIZE_TIMEOUT).await
    }

    /// The same, given `within` to start: for one that fetches what it runs before it does.
    ///
    /// # Errors
    ///
    /// As [`McpClient::connect`].
    pub async fn connect_within(transport: T, within: Duration) -> Result<Self, McpError> {
        let next = AtomicU64::new(1);
        let server = initialize(&transport, &next, within).await?;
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

    /// Whether the server said its tools, resources or prompts changed since
    /// this was last asked.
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
                initialize(&self.transport, &self.next, INITIALIZE_TIMEOUT).await?;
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
            if matches!(
                method.as_str(),
                "notifications/tools/list_changed"
                    | "notifications/resources/list_changed"
                    | "notifications/prompts/list_changed"
            ) {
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
        if !self.server.offered.tools {
            return Ok(Vec::new());
        }
        self.list_pages("tools/list", "tools", MAX_TOOLS, listed_tool)
            .await
    }

    /// Every resource and every resource template the server lists, a page
    /// at a time, at most [`MAX_LISTED_ITEMS`] of each in [`MAX_PAGES`]
    /// pages; none from a server that offers no resources.
    ///
    /// # Errors
    ///
    /// As [`Self::list_tools`].
    pub async fn list_resources(&self) -> Result<Vec<ListedResource>, McpError> {
        if !self.server.offered.resources {
            return Ok(Vec::new());
        }
        let mut listed = self
            .list_pages("resources/list", "resources", MAX_LISTED_ITEMS, |item| {
                listed_resource(item, false)
            })
            .await?;
        listed.extend(
            self.list_pages(
                "resources/templates/list",
                "resourceTemplates",
                MAX_LISTED_ITEMS,
                |item| listed_resource(item, true),
            )
            .await?,
        );
        Ok(listed)
    }

    /// Every prompt the server lists, a page at a time, at most
    /// [`MAX_LISTED_ITEMS`] in [`MAX_PAGES`] pages; none from a server that
    /// offers no prompts.
    ///
    /// # Errors
    ///
    /// As [`Self::list_tools`].
    pub async fn list_prompts(&self) -> Result<Vec<ListedPrompt>, McpError> {
        if !self.server.offered.prompts {
            return Ok(Vec::new());
        }
        self.list_pages("prompts/list", "prompts", MAX_LISTED_ITEMS, listed_prompt)
            .await
    }

    /// One listing, a page at a time: `key`'s items of each page of
    /// `method`, each read by `read`, at most `most` in [`MAX_PAGES`] pages.
    async fn list_pages<I>(
        &self,
        method: &str,
        key: &'static str,
        most: usize,
        read: impl Fn(&Value) -> Result<I, McpError>,
    ) -> Result<Vec<I>, McpError> {
        let mut items = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let params = match &cursor {
                Some(c) => json!({"cursor": c}),
                None => json!({}),
            };
            let page = self.call(method, params, LIST_TIMEOUT).await?;
            let listed = page
                .get(key)
                .and_then(Value::as_array)
                .ok_or_else(|| McpError::Protocol(format!("a listing without `{key}`")))?;
            for item in listed {
                if items.len() == most {
                    return Err(McpError::TooLarge(key));
                }
                items.push(read(item)?);
            }
            cursor = page
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if cursor.is_none() {
                return Ok(items);
            }
        }
        Err(McpError::TooLarge("pages"))
    }

    /// Read the resource at `uri`: its items, text and decoded bytes together
    /// at most [`oath_core::extension::MAX_RESOURCE_READ_BYTES`]. Whether the
    /// URI may be read is the gateway's to decide before this is called.
    ///
    /// # Errors
    ///
    /// As [`Self::call_tool`], and [`McpError::TooLarge`] for contents past
    /// the bound, [`McpError::Protocol`] for an answer that is not a read's.
    pub async fn read_resource(
        &self,
        uri: &str,
        timeout: Duration,
    ) -> Result<Vec<ResourceItem>, McpError> {
        // Past a bound, whether the transport's on one message or this
        // one's on the contents, the read is refused definitely: a read
        // changes nothing at its server.
        let bounded = |error: McpError| match error {
            McpError::TooLarge(_) => McpError::TooLarge("resource"),
            other => after_sending(other),
        };
        let result = self
            .call("resources/read", json!({"uri": uri}), timeout)
            .await
            .map_err(bounded)?;
        resource_items(&result).map_err(bounded)
    }

    /// Get the prompt the server names `name`, with `arguments`, each a
    /// string. The bound on what it may answer is the caller's, which renders
    /// it.
    ///
    /// # Errors
    ///
    /// As [`Self::call_tool`], and [`McpError::Protocol`] for an answer that
    /// is not a prompt's, a message of a role other than `user` and
    /// `assistant` among it.
    pub async fn get_prompt(
        &self,
        name: &str,
        arguments: &std::collections::BTreeMap<String, String>,
        timeout: Duration,
    ) -> Result<PromptAnswer, McpError> {
        let bounded = |error: McpError| match error {
            McpError::TooLarge(_) => McpError::TooLarge("prompt"),
            other => after_sending(other),
        };
        let result = self
            .call(
                "prompts/get",
                json!({"name": name, "arguments": arguments}),
                timeout,
            )
            .await
            .map_err(bounded)?;
        prompt_answer(&result).map_err(bounded)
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
        let result = self
            .call(
                "tools/call",
                json!({"name": name, "arguments": arguments}),
                timeout,
            )
            .await
            .map_err(after_sending)?;
        call_result(&result).map_err(after_sending)
    }
}

/// A failure once a request was written: only the server's own refusal is
/// a definite failure, and any other failure while the answer was awaited
/// or read leaves what the server did unknown. A credential that could not be
/// used was never sent, and a `401` or a `403` asking more scope, or the
/// sign-in either needs, is the server's refusal before it acted, definite, so
/// its call is held for the sign-in and not left `UNKNOWN`.
fn after_sending(error: McpError) -> McpError {
    match error {
        McpError::Remote { .. }
        | McpError::Timeout
        | McpError::Credential(_)
        | McpError::Unauthorized(_)
        | McpError::Forbidden(_)
        | McpError::SignInNeeded(_)
        | McpError::Interrupted(_) => error,
        other => McpError::Interrupted(other.to_string()),
    }
}

/// Initialize the connection, the `initialized` notification included,
/// `within` so long in all: a server that answers the
/// notification and never ends its answer does not hold the host.
async fn initialize<T: Transport>(
    transport: &T,
    next: &AtomicU64,
    within: Duration,
) -> Result<ServerInfo, McpError> {
    tokio::time::timeout(within, initialize_unbounded(transport, next))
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
    // A server is read for what it offers of tools, resources and prompts, an
    // object each; one offering none of the three has nothing this host uses.
    let capabilities = result.get("capabilities");
    let declares = |name: &str| {
        capabilities
            .and_then(|c| c.get(name))
            .is_some_and(Value::is_object)
    };
    let offered = Offered {
        tools: declares("tools"),
        resources: declares("resources"),
        prompts: declares("prompts"),
    };
    if !offered.tools && !offered.resources && !offered.prompts {
        return Err(McpError::Protocol(
            "a server that offers no tools, resources or prompts".into(),
        ));
    }
    let info = result.get("serverInfo").cloned().unwrap_or(Value::Null);
    let text = |v: Option<&Value>| v.and_then(Value::as_str).map(str::to_owned);
    let server = ServerInfo {
        protocol_version: revision.to_owned(),
        offered,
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

fn text_of(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn listed_resource(item: &Value, template: bool) -> Result<ListedResource, McpError> {
    let key = if template { "uriTemplate" } else { "uri" };
    let uri = text_of(item, key)
        .filter(|u| !u.is_empty())
        .ok_or_else(|| McpError::Protocol(format!("a resource without a `{key}`")))?;
    let name = text_of(item, "name")
        .filter(|n| !n.is_empty())
        .ok_or_else(|| McpError::Protocol("a resource without a name".into()))?;
    Ok(ListedResource {
        uri,
        template,
        name,
        title: text_of(item, "title"),
        description: text_of(item, "description"),
        mime_type: text_of(item, "mimeType"),
    })
}

fn listed_prompt(item: &Value) -> Result<ListedPrompt, McpError> {
    let name = text_of(item, "name")
        .filter(|n| !n.is_empty())
        .ok_or_else(|| McpError::Protocol("a prompt without a name".into()))?;
    let mut arguments = Vec::new();
    for argument in item
        .get("arguments")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
    {
        let argument_name = text_of(argument, "name")
            .filter(|n| !n.is_empty())
            .ok_or_else(|| McpError::Protocol("a prompt's argument without a name".into()))?;
        arguments.push((
            argument_name,
            text_of(argument, "description"),
            argument
                .get("required")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        ));
    }
    Ok(ListedPrompt {
        name,
        title: text_of(item, "title"),
        description: text_of(item, "description"),
        arguments,
    })
}

/// The length `base64` decodes to, at most: what a bound is held against
/// before anything is decoded.
const fn decoded_len(base64: &str) -> usize {
    base64.len() / 4 * 3 + 3
}

fn resource_items(result: &Value) -> Result<Vec<ResourceItem>, McpError> {
    let contents = result
        .get("contents")
        .and_then(Value::as_array)
        .ok_or_else(|| McpError::Protocol("a read without `contents`".into()))?;
    let mut items = Vec::new();
    let mut size = 0_usize;
    for item in contents {
        let uri = text_of(item, "uri")
            .ok_or_else(|| McpError::Protocol("a resource's item without a URI".into()))?;
        let text = text_of(item, "text");
        let blob = text_of(item, "blob");
        size = size.saturating_add(match (&text, &blob) {
            (Some(text), None) => text.len(),
            (None, Some(blob)) => decoded_len(blob),
            _ => {
                return Err(McpError::Protocol(
                    "a resource's item is text or a blob, one of them".into(),
                ));
            }
        });
        if size > oath_core::extension::MAX_RESOURCE_READ_BYTES {
            return Err(McpError::TooLarge("resource"));
        }
        items.push(ResourceItem {
            uri,
            mime_type: text_of(item, "mimeType"),
            text,
            blob,
        });
    }
    Ok(items)
}

fn prompt_answer(result: &Value) -> Result<PromptAnswer, McpError> {
    let messages = result
        .get("messages")
        .and_then(Value::as_array)
        .ok_or_else(|| McpError::Protocol("a prompt without `messages`".into()))?;
    let mut answer = Vec::with_capacity(messages.len());
    let mut size = 0_usize;
    for message in messages {
        let role = match message.get("role").and_then(Value::as_str) {
            Some("user") => PromptRole::User,
            Some("assistant") => PromptRole::Assistant,
            _ => {
                return Err(McpError::Protocol(
                    "a prompt's message whose role is not user or assistant".into(),
                ));
            }
        };
        let content = message
            .get("content")
            .ok_or_else(|| McpError::Protocol("a prompt's message without content".into()))?;
        let item = content_item(content)?;
        size = size.saturating_add(match &item {
            ContentItem::Text(text) => text.len(),
            ContentItem::Image { data, .. } | ContentItem::Audio { data, .. } => decoded_len(data),
            ContentItem::Resource { text, blob, .. } => {
                text.as_ref().map_or(0, String::len) + blob.as_deref().map_or(0, decoded_len)
            }
            ContentItem::ResourceLink { uri } => uri.len(),
        });
        if size > oath_core::extension::MAX_RESOURCE_READ_BYTES {
            return Err(McpError::TooLarge("prompt"));
        }
        answer.push((role, item));
    }
    Ok(PromptAnswer {
        description: text_of(result, "description"),
        messages: answer,
    })
}

/// One content item, as a tool's result and a prompt's message carry it.
fn content_item(item: &Value) -> Result<ContentItem, McpError> {
    let text = text_of;
    let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
    let missing = || McpError::Protocol(format!("a `{kind}` item missing a field"));
    Ok(match kind {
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
    })
}

fn call_result(result: &Value) -> Result<CallResult, McpError> {
    let mut content = Vec::new();
    for item in result
        .get("content")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
    {
        content.push(content_item(item)?);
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
