//! The MCP client's resources and prompts, against servers scripted in-process:
//! what a server offers is read at initialization and nothing else is asked of
//! it; each listing is paged within its bounds; a read is bounded and a
//! prompt's messages keep the role the server gave them.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

use oath_extensions::mcp::stdio::StdioTransport;
use oath_extensions::mcp::{ContentItem, McpClient, McpError, PromptRole};

type Received = Arc<Mutex<Vec<String>>>;
type Handler = Box<dyn FnMut(&Value) -> Vec<Value> + Send>;

/// A server over in-memory pipes: each method the client sends is recorded,
/// and `handler` says what to write back.
fn server(
    mut handler: Handler,
) -> (
    StdioTransport<tokio::io::DuplexStream, tokio::io::DuplexStream>,
    Received,
) {
    let (client_out, server_in) = tokio::io::duplex(1 << 20);
    let (server_out, client_in) = tokio::io::duplex(16 << 20);
    let received: Received = Arc::default();
    let seen = Arc::clone(&received);
    tokio::spawn(async move {
        let mut lines = BufReader::new(server_in).lines();
        let mut out = server_out;
        while let Ok(Some(line)) = lines.next_line().await {
            let message: Value = serde_json::from_str(&line).unwrap();
            seen.lock()
                .unwrap()
                .push(message["method"].as_str().unwrap_or("").to_owned());
            for reply in handler(&message) {
                let mut text = serde_json::to_vec(&reply).unwrap();
                text.push(b'\n');
                if out.write_all(&text).await.is_err() {
                    return;
                }
            }
        }
    });
    (StdioTransport::new(client_in, client_out), received)
}

fn answer(message: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": message["id"], "result": result})
}

/// A server offering `capabilities`, answering each listing with `pages`
/// pages of `per_page` items, and the reads and prompts below.
fn offering(capabilities: Value, pages: usize, per_page: usize) -> Handler {
    Box::new(move |message| {
        let method = message["method"].as_str().unwrap_or("");
        let page = message["params"]["cursor"]
            .as_str()
            .map_or(0, |c| c.parse::<usize>().unwrap());
        let next = |items: Value| {
            let mut result = items;
            if page + 1 < pages {
                result["nextCursor"] = json!((page + 1).to_string());
            }
            result
        };
        let items = |make: &dyn Fn(usize) -> Value| -> Value {
            (0..per_page).map(|i| make(page * per_page + i)).collect()
        };
        match method {
            "initialize" => vec![answer(
                message,
                json!({"protocolVersion": "2025-06-18", "capabilities": capabilities,
                       "serverInfo": {"name": "fake", "version": "1"}}),
            )],
            "tools/list" => vec![answer(message, json!({"tools": []}))],
            "resources/list" => vec![answer(
                message,
                next(
                    json!({"resources": items(&|i| json!({"uri": format!("x://r/{i}"), "name": format!("r{i}")}))}),
                ),
            )],
            "resources/templates/list" => vec![answer(
                message,
                json!({"resourceTemplates": [{"uriTemplate": "x://t/{id}", "name": "t"}]}),
            )],
            "prompts/list" => vec![answer(
                message,
                next(json!({"prompts": items(&|i| json!({"name": format!("p{i}"),
                    "arguments": [{"name": "issue", "required": true}]}))})),
            )],
            "resources/read" => {
                let uri = message["params"]["uri"].as_str().unwrap_or("");
                let contents = match uri {
                    "x://big" => json!([{"uri": uri, "text":
                        "b".repeat(oath_core::extension::MAX_RESOURCE_READ_BYTES + 1)}]),
                    "x://neither" => json!([{"uri": uri}]),
                    _ => json!([
                        {"uri": uri, "mimeType": "text/plain", "text": "hello"},
                        {"uri": format!("{uri}/logo"), "mimeType": "image/png", "blob": "aGk="}
                    ]),
                };
                vec![
                    json!({"jsonrpc": "2.0", "method": "notifications/resources/list_changed"}),
                    answer(message, json!({"contents": contents})),
                ]
            }
            "prompts/get" => {
                let role = if message["params"]["name"] == "odd" {
                    "system"
                } else {
                    "assistant"
                };
                vec![
                    json!({"jsonrpc": "2.0", "method": "notifications/prompts/list_changed"}),
                    answer(
                        message,
                        json!({"description": "d", "messages": [
                            {"role": "user", "content": {"type": "text", "text": "hi"}},
                            {"role": role, "content": {"type": "resource_link", "uri": "x://r/1", "name": "r"}}
                        ]}),
                    ),
                ]
            }
            _ => Vec::new(),
        }
    })
}

const TIMEOUT: Duration = Duration::from_secs(5);

// What a server offers is read at initialization, and nothing it does not offer
// is asked of it; a server offering resources or prompts without tools is
// taken, and one offering none of the three is not.
#[tokio::test]
async fn what_a_server_offers_is_read_and_nothing_else_is_asked() {
    let (transport, seen) = server(offering(json!({"tools": {}}), 1, 2));
    let client = McpClient::connect(transport).await.unwrap();
    assert!(client.server().offered.tools && !client.server().offered.resources);
    assert!(client.list_resources().await.unwrap().is_empty());
    assert!(client.list_prompts().await.unwrap().is_empty());
    assert!(
        !seen
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.starts_with("resources/") || m.starts_with("prompts/")),
        "{:?}",
        seen.lock().unwrap()
    );

    let (transport, seen) = server(offering(json!({"resources": {}, "prompts": {}}), 1, 2));
    let client = McpClient::connect(transport).await.unwrap();
    assert!(client.list_tools().await.unwrap().is_empty());
    assert!(!seen.lock().unwrap().iter().any(|m| m == "tools/list"));
    let resources = client.list_resources().await.unwrap();
    assert_eq!(resources.len(), 3, "two resources and a template");
    assert!(resources[2].template && resources[2].uri == "x://t/{id}");
    let prompts = client.list_prompts().await.unwrap();
    assert_eq!(prompts.len(), 2);
    assert_eq!(prompts[0].arguments, [("issue".to_owned(), None, true)]);

    let (transport, _) = server(offering(json!({"logging": {}}), 1, 2));
    assert!(matches!(
        McpClient::connect(transport).await,
        Err(McpError::Protocol(_))
    ));
}

// (Provisional, 1,000 of each in 32 pages): a listing past either bound is
// refused.
#[tokio::test]
async fn each_listing_is_paged_within_its_bounds() {
    let capabilities = json!({"resources": {}, "prompts": {}});
    let (transport, _) = server(offering(capabilities.clone(), 32, 1));
    let client = McpClient::connect(transport).await.unwrap();
    assert_eq!(client.list_prompts().await.unwrap().len(), 32);

    let (transport, _) = server(offering(capabilities.clone(), 33, 1));
    let client = McpClient::connect(transport).await.unwrap();
    assert_eq!(
        client.list_prompts().await,
        Err(McpError::TooLarge("pages"))
    );
    assert_eq!(
        client.list_resources().await,
        Err(McpError::TooLarge("pages"))
    );

    let (transport, _) = server(offering(capabilities, 2, 501));
    let client = McpClient::connect(transport).await.unwrap();
    assert_eq!(
        client.list_prompts().await,
        Err(McpError::TooLarge("prompts"))
    );
    assert_eq!(
        client.list_resources().await,
        Err(McpError::TooLarge("resources"))
    );
}

// A read keeps its items as the server gave them, text or a blob; one past 4
// MiB, or an item that is neither, is refused, definitely; a changed listing is
// remembered for the gateway to list again.
#[tokio::test]
async fn a_read_is_bounded_and_its_items_kept_as_given() {
    let (transport, _) = server(offering(json!({"resources": {}}), 1, 1));
    let client = McpClient::connect(transport).await.unwrap();
    let items = client.read_resource("x://r/0", TIMEOUT).await.unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].text.as_deref(), Some("hello"));
    assert_eq!(items[1].blob.as_deref(), Some("aGk="));
    assert!(
        client.take_list_changed(),
        "a changed listing is remembered"
    );
    assert!(matches!(
        client.read_resource("x://neither", TIMEOUT).await,
        Err(McpError::Interrupted(_))
    ));
    // Past the bound, whichever bound it meets first, the line's here: the
    // read is refused, definitely, since a read changes nothing.
    assert_eq!(
        client.read_resource("x://big", TIMEOUT).await,
        Err(McpError::TooLarge("resource")),
    );
}

// A prompt's messages keep the role the server gave each, and one of any role
// but user or assistant is not taken.
#[tokio::test]
async fn a_prompts_messages_keep_their_roles_and_no_other_role_is_taken() {
    let (transport, _) = server(offering(json!({"prompts": {}}), 1, 1));
    let client = McpClient::connect(transport).await.unwrap();
    let arguments = [("issue".to_owned(), "42".to_owned())].into();
    let answer = client.get_prompt("p0", &arguments, TIMEOUT).await.unwrap();
    assert_eq!(answer.description.as_deref(), Some("d"));
    assert_eq!(
        answer.messages[0],
        (PromptRole::User, ContentItem::Text("hi".into()))
    );
    assert_eq!(
        answer.messages[1],
        (
            PromptRole::Assistant,
            ContentItem::ResourceLink {
                uri: "x://r/1".into()
            }
        )
    );
    assert!(client.take_list_changed());
    assert!(client.get_prompt("odd", &arguments, TIMEOUT).await.is_err());
}
