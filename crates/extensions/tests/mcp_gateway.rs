//! The MCP client and its transports, against servers scripted in-process.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

use oath_core::secret::Secret;
use oath_extensions::http::{Chunks, HttpClient, HttpError, HttpReply};
use oath_extensions::mcp::auth::KeySupply;
use oath_extensions::mcp::http::HttpTransport;
use oath_extensions::mcp::stdio::StdioTransport;
use oath_extensions::mcp::{ContentItem, McpClient, McpError};

type Received = Arc<Mutex<Vec<Value>>>;
type Handler = Box<dyn FnMut(&Value) -> Vec<Value> + Send>;

/// A server over in-memory pipes: each message the client sends is
/// recorded, and `handler` says what to write back.
fn stdio_server(
    mut handler: Handler,
) -> (
    StdioTransport<tokio::io::DuplexStream, tokio::io::DuplexStream>,
    Received,
) {
    let (client_out, server_in) = tokio::io::duplex(1 << 20);
    let (server_out, client_in) = tokio::io::duplex(8 << 20);
    let received: Received = Arc::default();
    let seen = Arc::clone(&received);
    tokio::spawn(async move {
        let mut lines = BufReader::new(server_in).lines();
        let mut out = server_out;
        while let Ok(Some(line)) = lines.next_line().await {
            let message: Value = serde_json::from_str(&line).unwrap();
            seen.lock().unwrap().push(message.clone());
            for reply in handler(&message) {
                // The server ends, its output closing, with the call in hand.
                if reply == json!({"close": true}) {
                    return;
                }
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

fn initialized(message: &Value, revision: &str) -> Value {
    answer(
        message,
        json!({
            "protocolVersion": revision,
            "capabilities": {"tools": {"listChanged": true}},
            "serverInfo": {"name": "fake", "version": "1.0", "title": "A fake server"},
        }),
    )
}

fn tool(name: &str) -> Value {
    json!({"name": name, "description": format!("{name} does a thing"),
           "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": true}})
}

/// A well-behaved server: two pages of tools, and a call that first asks the
/// client for sampling and announces a changed catalog.
fn good_server(revision: &'static str) -> Handler {
    Box::new(move |message| {
        let method = message["method"].as_str().unwrap_or("");
        match method {
            "initialize" => vec![initialized(message, revision)],
            "tools/list" => {
                if message["params"]["cursor"].is_null() {
                    vec![answer(
                        message,
                        json!({"tools": [tool("a"), tool("b")], "nextCursor": "p2"}),
                    )]
                } else {
                    vec![answer(message, json!({"tools": [tool("c")]}))]
                }
            }
            "tools/call" => vec![
                json!({"jsonrpc": "2.0", "id": "s1", "method": "sampling/createMessage", "params": {}}),
                json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}),
                answer(
                    message,
                    json!({
                        "content": [
                            {"type": "text", "text": "one"},
                            {"type": "image", "data": "aGk=", "mimeType": "image/png"},
                            {"type": "resource_link", "uri": "file:///x", "name": "x"},
                        ],
                        "structuredContent": {"n": 1},
                        "isError": false,
                    }),
                ),
            ],
            _ => Vec::new(),
        }
    })
}

// A session over stdio: initialize at the latest revision, the `initialized`
// notification, a paginated listing, and a call whose result keeps its items,
// its structured content and its error flag; a server's own request is refused
// method-not-found, and a changed catalog is remembered.
#[tokio::test]
async fn a_session_over_stdio_initializes_lists_and_calls() {
    let (transport, received) = stdio_server(good_server("2025-06-18"));
    let client = McpClient::connect(transport).await.unwrap();
    assert_eq!(client.server().protocol_version, "2025-06-18");
    assert_eq!(
        client.server().description.as_deref(),
        Some("A fake server")
    );

    let tools = client.list_tools().await.unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["a", "b", "c"]);

    assert!(!client.take_list_changed());
    let result = client
        .call_tool("a", json!({"q": 1}), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        result.content,
        [
            ContentItem::Text("one".into()),
            ContentItem::Image {
                data: "aGk=".into(),
                mime_type: "image/png".into()
            },
            ContentItem::ResourceLink {
                uri: "file:///x".into()
            },
        ]
    );
    assert_eq!(result.structured, Some(json!({"n": 1})));
    assert!(!result.is_error);
    assert!(client.take_list_changed());
    assert!(!client.take_list_changed(), "taken once");

    // Give the server a moment to read the client's last line.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let sent = received.lock().unwrap().clone();
    assert_eq!(sent[0]["method"], "initialize");
    assert_eq!(sent[0]["params"]["protocolVersion"], "2025-06-18");
    assert_eq!(sent[0]["params"]["capabilities"], json!({}));
    assert_eq!(sent[1]["method"], "notifications/initialized");
    let refusal = sent.iter().find(|m| m["id"] == "s1").unwrap();
    assert_eq!(refusal["error"]["code"], -32601);
}

// The earlier revision is accepted; any other is refused.
#[tokio::test]
async fn only_the_two_revisions_are_spoken() {
    let (transport, _) = stdio_server(good_server("2025-03-26"));
    let client = McpClient::connect(transport).await.unwrap();
    assert_eq!(client.server().protocol_version, "2025-03-26");
    let (transport, _) = stdio_server(good_server("2024-11-05"));
    assert!(matches!(
        McpClient::connect(transport).await,
        Err(McpError::Version(v)) if v == "2024-11-05"
    ));
}

// A call that does not answer in time fails as a timeout, and the server is
// told the request was given up on.
#[tokio::test]
async fn a_call_that_times_out_is_cancelled() {
    let (transport, received) = stdio_server(Box::new(|message| {
        match message["method"].as_str().unwrap_or("") {
            "initialize" => vec![initialized(message, "2025-06-18")],
            _ => Vec::new(),
        }
    }));
    let client = McpClient::connect(transport).await.unwrap();
    let error = client
        .call_tool("slow", json!({}), Duration::from_millis(100))
        .await
        .unwrap_err();
    assert_eq!(error, McpError::Timeout);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let sent = received.lock().unwrap().clone();
    let call = sent.iter().find(|m| m["method"] == "tools/call").unwrap();
    let cancelled = sent
        .iter()
        .find(|m| m["method"] == "notifications/cancelled")
        .unwrap();
    assert_eq!(cancelled["params"]["requestId"], call["id"]);
}

// A listing is bounded in pages and tools, and a line is bounded too.
#[tokio::test]
async fn a_listing_and_a_line_are_bounded() {
    let (transport, _) = stdio_server(Box::new(|message| {
        match message["method"].as_str().unwrap_or("") {
            "initialize" => vec![initialized(message, "2025-06-18")],
            "tools/list" => vec![answer(message, json!({"tools": [], "nextCursor": "again"}))],
            _ => Vec::new(),
        }
    }));
    let client = McpClient::connect(transport).await.unwrap();
    assert_eq!(
        client.list_tools().await.unwrap_err(),
        McpError::TooLarge("pages")
    );

    let (transport, _) = stdio_server(Box::new(|message| {
        match message["method"].as_str().unwrap_or("") {
            "initialize" => vec![initialized(message, "2025-06-18")],
            "tools/list" => {
                let many: Vec<Value> = (0..1001).map(|i| tool(&format!("t{i}"))).collect();
                vec![answer(message, json!({"tools": many}))]
            }
            "tools/call" => vec![answer(
                message,
                json!({"content": [{"type": "text", "text": "x".repeat(5 * 1024 * 1024)}]}),
            )],
            _ => Vec::new(),
        }
    }));
    let client = McpClient::connect(transport).await.unwrap();
    assert_eq!(
        client.list_tools().await.unwrap_err(),
        McpError::TooLarge("tools")
    );
    // A call over the bound was sent: its answer, too large to read, leaves
    // what the server did unknown.
    let interrupted = client
        .call_tool("big", json!({}), Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(
        matches!(&interrupted, McpError::Interrupted(why) if why.contains("a line")),
        "{interrupted:?}"
    );
}

// Once a call is sent, only the server's own refusal is a definite failure. A
// server that ends while the answer is awaited, or answers with what is not a
// tool's result, leaves the call interrupted: what it did is not known.
#[tokio::test]
async fn a_call_cut_off_after_it_was_sent_is_interrupted_not_failed() {
    let (transport, _) = stdio_server(Box::new(|message| {
        match message["method"].as_str().unwrap_or("") {
            "initialize" => vec![initialized(message, "2025-06-18")],
            "tools/call" if message["params"]["name"] == "garbled" => {
                vec![answer(message, json!({"content": [{"type": "hologram"}]}))]
            }
            // The server dies with the call in hand: it writes nothing back
            // and its output closes.
            "tools/call" => vec![json!({"close": true})],
            _ => Vec::new(),
        }
    }));
    let client = McpClient::connect(transport).await.unwrap();
    let garbled = client
        .call_tool("garbled", json!({}), Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(matches!(garbled, McpError::Interrupted(_)), "{garbled:?}");
    let died = client
        .call_tool("write", json!({}), Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(
        matches!(&died, McpError::Interrupted(why) if why.contains("closed")),
        "{died:?}"
    );
}

/// A transport whose server answers `initialize` and never finishes taking
/// the `initialized` notification.
#[derive(Debug)]
struct HangsOnInitialized;

#[async_trait]
impl oath_extensions::mcp::Transport for HangsOnInitialized {
    async fn exchange(
        &self,
        request: &Value,
        _id: u64,
    ) -> Result<oath_extensions::mcp::Exchange, McpError> {
        let message = initialized(request, "2025-06-18");
        Ok(oath_extensions::mcp::Exchange {
            outcome: Ok(message["result"].clone()),
            notifications: Vec::new(),
        })
    }

    async fn notify(&self, _notification: &Value) -> Result<(), McpError> {
        std::future::pending().await
    }
}

// Initialization is bounded as a whole, the `initialized` notification
// included, so a server that never finishes taking it cannot hold the host past
// the bound. The clock is paused, so the time it was given is exact.
#[tokio::test(start_paused = true)]
async fn an_initialization_that_never_finishes_is_given_up_at_its_bound() {
    let started = tokio::time::Instant::now();
    let connected = McpClient::connect(HangsOnInitialized).await;
    assert_eq!(connected.unwrap_err(), McpError::Timeout);
    assert_eq!(
        started.elapsed(),
        oath_extensions::mcp::client::INITIALIZE_TIMEOUT
    );
}

// Notifications that arrive while an answer is awaited are kept by name, each
// once, and only so many, whatever a server streams.
#[test]
fn notifications_kept_during_an_exchange_are_bounded() {
    let mut kept = Vec::new();
    for i in 0..10_000 {
        oath_extensions::mcp::transport::keep_notification(&mut kept, format!("n/{i}"));
        oath_extensions::mcp::transport::keep_notification(
            &mut kept,
            "notifications/tools/list_changed".into(),
        );
    }
    assert_eq!(
        kept.len(),
        oath_extensions::mcp::transport::MAX_NOTIFICATIONS
    );
    assert!(kept.iter().all(|(_, params)| params.is_null()));
    assert!(
        kept.iter()
            .any(|(m, _)| m == "notifications/tools/list_changed")
    );
}

// A JSON-RPC error is the server's refusal, kept as such: a definite
// failure, never retried.
#[tokio::test]
async fn a_remote_error_is_a_refusal() {
    let (transport, _) = stdio_server(Box::new(|message| {
        match message["method"].as_str().unwrap_or("") {
            "initialize" => vec![initialized(message, "2025-06-18")],
            "tools/call" => vec![json!({"jsonrpc": "2.0", "id": message["id"],
                                        "error": {"code": -32602, "message": "bad arguments"}})],
            _ => Vec::new(),
        }
    }));
    let client = McpClient::connect(transport).await.unwrap();
    assert_eq!(
        client
            .call_tool("t", json!({}), Duration::from_secs(5))
            .await
            .unwrap_err(),
        McpError::Remote {
            code: -32602,
            message: "bad arguments".into()
        }
    );
}

// ── HTTP ────────────────────────────────────────────────────────────────────

struct Fixed(VecDeque<Vec<u8>>);

#[async_trait]
impl Chunks for Fixed {
    async fn next(&mut self) -> Option<Result<Vec<u8>, HttpError>> {
        self.0.pop_front().map(Ok)
    }
}

/// A body that never ends after its chunks: a stream the server left open.
struct Open(VecDeque<Vec<u8>>);

#[async_trait]
impl Chunks for Open {
    async fn next(&mut self) -> Option<Result<Vec<u8>, HttpError>> {
        match self.0.pop_front() {
            Some(chunk) => Some(Ok(chunk)),
            None => std::future::pending().await,
        }
    }
}

#[derive(Debug, Clone)]
struct Sent {
    headers: Vec<(String, String)>,
    body: Value,
}

type Script = Box<dyn FnMut(&Value, usize) -> HttpReply + Send>;

struct ScriptedHttp {
    sent: Mutex<Vec<Sent>>,
    script: Mutex<Script>,
}

impl std::fmt::Debug for ScriptedHttp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ScriptedHttp")
    }
}

#[async_trait]
impl HttpClient for ScriptedHttp {
    async fn post(
        &self,
        _url: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<HttpReply, HttpError> {
        let body: Value = serde_json::from_slice(&body).unwrap();
        let n = {
            let mut sent = self.sent.lock().unwrap();
            sent.push(Sent {
                headers,
                body: body.clone(),
            });
            sent.len()
        };
        Ok((self.script.lock().unwrap())(&body, n))
    }

    async fn get(
        &self,
        _url: &str,
        _headers: Vec<(String, String)>,
    ) -> Result<HttpReply, HttpError> {
        Err(HttpError::Connect("MCP never GETs".into()))
    }
}

fn json_reply(value: &Value, headers: &[(&str, &str)]) -> HttpReply {
    let mut all = vec![("content-type".to_owned(), "application/json".to_owned())];
    all.extend(
        headers
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned())),
    );
    HttpReply {
        status: 200,
        headers: all,
        body: Box::new(Fixed(VecDeque::from([serde_json::to_vec(value).unwrap()]))),
    }
}

fn empty(status: u16) -> HttpReply {
    HttpReply {
        status,
        headers: Vec::new(),
        body: Box::new(Fixed(VecDeque::new())),
    }
}

fn header<'s>(sent: &'s Sent, name: &str) -> Option<&'s str> {
    sent.headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

// Over HTTP the session id the server gave and the revision agreed travel with
// every later request, the credential is resolved for each request and sent as
// a bearer token, and an answer on an event stream the server leaves open is
// read up to the answer, with a server's request refused by a POST of its own.
#[tokio::test]
async fn a_session_over_http_carries_its_session_revision_and_credential() {
    let resolved = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let counter = Arc::clone(&resolved);
    let token = format!("{}{}", "tok-", "abc");
    let supplied = token.clone();
    let http = Arc::new(ScriptedHttp {
        sent: Mutex::default(),
        script: Mutex::new(Box::new(|body, _| {
            match body["method"].as_str().unwrap_or("") {
                "initialize" => json_reply(
                    &initialized(body, "2025-06-18"),
                    &[("mcp-session-id", "s-1")],
                ),
                "tools/call" => {
                    let events = format!(
                        "data: {}\n\ndata: {}\n\ndata: {}\n\n",
                        json!({"jsonrpc":"2.0","id":"q","method":"roots/list"}),
                        json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"}),
                        answer(body, json!({"content": [{"type":"text","text":"ok"}]})),
                    );
                    HttpReply {
                        status: 200,
                        headers: vec![("content-type".into(), "text/event-stream".into())],
                        body: Box::new(Open(VecDeque::from([events.into_bytes()]))),
                    }
                }
                _ => empty(202),
            }
        })),
    });
    let transport = HttpTransport::new(
        "https://mcp.example.test/mcp",
        http.clone(),
        Some((
            None,
            Arc::new(KeySupply(move || {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(Secret::new(supplied.clone()))
            })),
        )),
    );
    let client = McpClient::connect(transport).await.unwrap();
    let result = client
        .call_tool("t", json!({}), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(result.content, [ContentItem::Text("ok".into())]);
    assert!(client.take_list_changed());

    let sent = http.sent.lock().unwrap().clone();
    assert_eq!(sent[0].body["method"], "initialize");
    assert_eq!(header(&sent[0], "mcp-session-id"), None);
    assert_eq!(header(&sent[0], "mcp-protocol-version"), None);
    let call = sent
        .iter()
        .find(|s| s.body["method"] == "tools/call")
        .unwrap();
    assert_eq!(header(call, "mcp-session-id"), Some("s-1"));
    assert_eq!(header(call, "mcp-protocol-version"), Some("2025-06-18"));
    assert_eq!(
        header(call, "authorization").map(str::to_owned),
        Some(format!("Bearer {token}"))
    );
    assert!(
        sent.iter()
            .any(|s| s.body["id"] == "q" && s.body["error"]["code"] == -32601)
    );
    assert_eq!(
        resolved.load(std::sync::atomic::Ordering::SeqCst) as usize,
        sent.len(),
        "resolved at every request"
    );
}

// A 404 for a request with a session says the session ended; the client
// initializes again and sends the request once more.
#[tokio::test]
async fn an_ended_http_session_is_initialized_again() {
    let calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let seen = Arc::clone(&calls);
    let http = Arc::new(ScriptedHttp {
        sent: Mutex::default(),
        script: Mutex::new(Box::new(move |body, _| {
            match body["method"].as_str().unwrap_or("") {
                "initialize" => {
                    let session = if seen.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                        "first"
                    } else {
                        "second"
                    };
                    json_reply(
                        &initialized(body, "2025-03-26"),
                        &[("mcp-session-id", session)],
                    )
                }
                "tools/list" => {
                    if seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                        empty(404)
                    } else {
                        json_reply(&answer(body, json!({"tools": [tool("a")]})), &[])
                    }
                }
                _ => empty(202),
            }
        })),
    });
    let client = McpClient::connect(HttpTransport::new(
        "https://mcp.example.test/mcp",
        http.clone(),
        None,
    ))
    .await
    .unwrap();
    assert_eq!(client.list_tools().await.unwrap().len(), 1);
    let sent = http.sent.lock().unwrap().clone();
    let methods: Vec<&str> = sent
        .iter()
        .filter_map(|s| s.body["method"].as_str())
        .collect();
    assert_eq!(
        methods,
        [
            "initialize",
            "notifications/initialized",
            "tools/list",
            "initialize",
            "notifications/initialized",
            "tools/list"
        ]
    );
    assert_eq!(
        header(sent.last().unwrap(), "mcp-session-id"),
        Some("second")
    );
}

// A credential that cannot be resolved sends nothing.
#[tokio::test]
async fn an_unresolvable_credential_sends_nothing() {
    let http = Arc::new(ScriptedHttp {
        sent: Mutex::default(),
        script: Mutex::new(Box::new(|body, _| {
            json_reply(&initialized(body, "2025-06-18"), &[])
        })),
    });
    let error = McpClient::connect(HttpTransport::new(
        "https://mcp.example.test/mcp",
        http.clone(),
        Some((
            Some("x-api-key".into()),
            Arc::new(KeySupply(|| {
                Err(McpError::Credential("no material".into()))
            })),
        )),
    ))
    .await
    .unwrap_err();
    assert!(matches!(error, McpError::Credential(_)));
    assert!(http.sent.lock().unwrap().is_empty());
}

// The real client: HTTPS, or HTTP on this machine only; and against a
// loopback server, a JSON answer is read.
#[tokio::test]
async fn the_real_client_speaks_to_a_loopback_server_and_nowhere_else_in_the_clear() {
    use oath_extensions::http::{HyperClient, check_url};
    assert!(check_url("http://mcp.example.com/mcp").is_err());
    assert!(check_url("https://mcp.example.com/mcp").is_ok());
    assert!(check_url("http://127.0.0.1:1/mcp").is_ok());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = vec![0_u8; 64 * 1024];
                let mut read = 0;
                let request = loop {
                    let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buffer[read..])
                        .await
                        .unwrap();
                    read += n;
                    let text = String::from_utf8_lossy(&buffer[..read]).into_owned();
                    if let Some(split) = text.find("\r\n\r\n") {
                        let length: usize = text
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")
                                    .map(|v| v.trim().parse().unwrap())
                            })
                            .unwrap_or(0);
                        if read >= split + 4 + length {
                            break text[split + 4..split + 4 + length].to_owned();
                        }
                    }
                };
                let message: Value = serde_json::from_str(&request).unwrap();
                let body = match message["method"].as_str().unwrap_or("") {
                    "initialize" => initialized(&message, "2025-06-18").to_string(),
                    "tools/list" => answer(&message, json!({"tools": [tool("a")]})).to_string(),
                    _ => String::new(),
                };
                let status = if body.is_empty() {
                    "202 Accepted"
                } else {
                    "200 OK"
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
            });
        }
    });
    let client = McpClient::connect(HttpTransport::new(
        format!("http://127.0.0.1:{port}/mcp"),
        Arc::new(HyperClient::new().unwrap()),
        None,
    ))
    .await
    .unwrap();
    assert_eq!(client.list_tools().await.unwrap().len(), 1);
}

/// A supply as an OAuth session is: it renews once when told its token was
/// refused, and counts how often it was asked to.
struct Renewing {
    current: Mutex<String>,
    renewals: std::sync::atomic::AtomicU32,
    renewable: bool,
}

#[async_trait]
impl oath_extensions::mcp::auth::CredentialSupply for Renewing {
    async fn credential(&self) -> Result<Secret, McpError> {
        Ok(Secret::new(self.current.lock().unwrap().clone()))
    }

    async fn refused(
        &self,
        sent: &Secret,
        _challenge: &oath_extensions::mcp::auth::Challenge,
    ) -> Result<(), McpError> {
        self.renewals
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(sent.expose_to_send(), *self.current.lock().unwrap());
        if !self.renewable {
            return Err(McpError::Credential("cannot renew".into()));
        }
        *self.current.lock().unwrap() = "renewed".into();
        Ok(())
    }

    fn refused_again(&self, challenge: oath_extensions::mcp::auth::Challenge) -> McpError {
        McpError::Unauthorized(challenge)
    }

    fn more_scope(&self, challenge: oath_extensions::mcp::auth::Challenge) -> McpError {
        McpError::Forbidden(challenge)
    }
}

fn refusal(status: u16, challenge: &str) -> HttpReply {
    HttpReply {
        status,
        headers: vec![("www-authenticate".into(), challenge.into())],
        body: Box::new(Fixed(VecDeque::new())),
    }
}

fn renewing(renewable: bool) -> Arc<Renewing> {
    Arc::new(Renewing {
        current: Mutex::new("first".into()),
        renewals: std::sync::atomic::AtomicU32::new(0),
        renewable,
    })
}

// A 401 is read as the refusal it is, its challenge told to the supply, and the
// request sent once more with the renewed token; the server refused before
// acting, so this is not a blind retry.
#[tokio::test]
async fn a_401_is_renewed_once_and_the_request_sent_once_more() {
    let http = Arc::new(ScriptedHttp {
        sent: Mutex::default(),
        script: Mutex::new(Box::new(|body, n| {
            if n == 1 {
                refusal(
                    401,
                    r#"Bearer error="invalid_token", resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/mcp""#,
                )
            } else {
                json_reply(&initialized(body, "2025-06-18"), &[])
            }
        })),
    });
    let supply = renewing(true);
    let client = McpClient::connect(HttpTransport::new(
        "https://mcp.example.test/mcp",
        http.clone(),
        Some((None, supply.clone())),
    ))
    .await
    .unwrap();
    drop(client);
    let sent = http.sent.lock().unwrap().clone();
    assert_eq!(sent[0].body["method"], "initialize");
    assert_eq!(sent[1].body["method"], "initialize");
    assert_eq!(header(&sent[0], "authorization"), Some("Bearer first"));
    assert_eq!(header(&sent[1], "authorization"), Some("Bearer renewed"));
    assert_eq!(supply.renewals.load(std::sync::atomic::Ordering::SeqCst), 1);
}

// A second 401, after a renewal, is never retried blindly: the request was sent
// twice, and is a definite refusal, never `Interrupted`.
#[tokio::test]
async fn a_second_401_is_never_sent_a_third_time() {
    let http = Arc::new(ScriptedHttp {
        sent: Mutex::default(),
        script: Mutex::new(Box::new(|_, _| {
            refusal(401, r#"Bearer error="invalid_token", scope="issues:read""#)
        })),
    });
    let supply = renewing(true);
    let error = McpClient::connect(HttpTransport::new(
        "https://mcp.example.test/mcp",
        http.clone(),
        Some((None, supply.clone())),
    ))
    .await
    .unwrap_err();
    assert!(
        matches!(&error, McpError::Unauthorized(c) if c.scope.as_deref() == Some("issues:read")),
        "{error:?}"
    );
    assert_eq!(http.sent.lock().unwrap().len(), 2, "sent twice and no more");
    assert_eq!(supply.renewals.load(std::sync::atomic::Ordering::SeqCst), 1);
}

// A renewal that cannot be made ends the request after one send; a key, which
// nothing renews, likewise.
#[tokio::test]
async fn a_401_nothing_can_cure_is_sent_once() {
    for supply in [
        renewing(false) as Arc<dyn oath_extensions::mcp::auth::CredentialSupply>,
        Arc::new(KeySupply(|| Ok(Secret::new("a-key".into())))),
    ] {
        let http = Arc::new(ScriptedHttp {
            sent: Mutex::default(),
            script: Mutex::new(Box::new(|_, _| refusal(401, "Bearer"))),
        });
        let error = McpClient::connect(HttpTransport::new(
            "https://mcp.example.test/mcp",
            http.clone(),
            Some((None, supply)),
        ))
        .await
        .unwrap_err();
        assert!(
            matches!(error, McpError::Credential(_) | McpError::Unauthorized(_)),
            "{error:?}"
        );
        assert_eq!(http.sent.lock().unwrap().len(), 1);
    }
}

// A 403 naming insufficient_scope asks more consent of the person, through the
// supply, and is never sent again by the host.
#[tokio::test]
async fn a_403_asking_more_scope_is_the_supplys_refusal() {
    let http = Arc::new(ScriptedHttp {
        sent: Mutex::default(),
        script: Mutex::new(Box::new(|_, _| {
            refusal(
                403,
                r#"Bearer error="insufficient_scope", scope="issues:write""#,
            )
        })),
    });
    let error = McpClient::connect(HttpTransport::new(
        "https://mcp.example.test/mcp",
        http.clone(),
        Some((None, renewing(true))),
    ))
    .await
    .unwrap_err();
    assert!(
        matches!(&error, McpError::Forbidden(c) if c.scopes() == ["issues:write"]),
        "{error:?}"
    );
    assert_eq!(http.sent.lock().unwrap().len(), 1);
}

// A server that asks for a sign-in of an integration with no credential says
// so, its challenge read, rather than failing as a transport would.
#[tokio::test]
async fn a_401_to_an_integration_without_a_credential_is_typed() {
    let http = Arc::new(ScriptedHttp {
        sent: Mutex::default(),
        script: Mutex::new(Box::new(|_, _| {
            refusal(
                401,
                r#"Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource""#,
            )
        })),
    });
    let error = McpClient::connect(HttpTransport::new(
        "https://mcp.example.test/mcp",
        http.clone(),
        None,
    ))
    .await
    .unwrap_err();
    assert!(
        matches!(&error, McpError::Unauthorized(c) if c.resource_metadata.is_some()),
        "{error:?}"
    );
    assert_eq!(http.sent.lock().unwrap().len(), 1);
}
