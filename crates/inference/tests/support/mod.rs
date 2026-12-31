//! A loopback server that speaks whatever a test's canned reply says, shared
//! by every adapter's tests: each wire format's replies are the test file's,
//! and what is received is recorded so a test can check what was sent.

#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// One canned reply.
#[derive(Clone)]
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(&'static str, String)>,
    pub(crate) body: Value,
    pub(crate) delay: Duration,
    /// A body sent as it is, with its content type, in place of `body`:
    /// a stream of server-sent events.
    pub(crate) raw: Option<(&'static str, String)>,
    /// Whether the connection closes before the body its length promises
    /// is sent, as a response lost mid-answer is.
    pub(crate) cut: bool,
}

impl Reply {
    /// A reply of `status` with `body`, its request named by `request_id`
    /// under the header `id_header`.
    pub(crate) fn new(status: u16, body: Value, id_header: &'static str, request_id: &str) -> Self {
        Self {
            status,
            headers: vec![(id_header, request_id.to_owned())],
            body,
            delay: Duration::ZERO,
            raw: None,
            cut: false,
        }
    }

    /// A `200` streaming `events`, each a server-sent event's JSON data.
    pub(crate) fn events(events: &[Value]) -> Self {
        let stream: String = events
            .iter()
            .map(|e| {
                format!(
                    "event: {}\ndata: {e}\n\n",
                    e["type"].as_str().unwrap_or("message")
                )
            })
            .collect();
        Self {
            status: 200,
            headers: Vec::new(),
            body: Value::Null,
            delay: Duration::ZERO,
            raw: Some(("text/event-stream", stream)),
            cut: false,
        }
    }

    /// This reply with its connection closed before its body ends.
    pub(crate) fn cut_off(mut self) -> Self {
        self.cut = true;
        self
    }

    /// The same events, sent with no content type, as a ChatGPT plan's
    /// route sends them.
    pub(crate) fn events_untyped(events: &[Value]) -> Self {
        let mut reply = Self::events(events);
        reply.raw = reply.raw.map(|(_, stream)| ("", stream));
        reply
    }
}

/// A request the server received.
#[derive(Debug, Clone)]
pub(crate) struct Received {
    pub(crate) headers: HashMap<String, String>,
    pub(crate) body: Value,
}

/// A loopback server that answers every request with `reply`.
pub(crate) struct Server {
    pub(crate) url: String,
    received: Arc<Mutex<Vec<Received>>>,
}

impl Server {
    /// A server answering every request at `path` with `reply`.
    pub(crate) async fn start(reply: Reply, path: &str) -> Self {
        Self::answering(move |_| reply.clone(), path).await
    }

    /// A server answering each request at `path` as `answer` says of its
    /// body.
    pub(crate) async fn answering(
        answer: impl Fn(&Value) -> Reply + Send + Sync + 'static,
        path: &str,
    ) -> Self {
        let answer = Arc::new(answer);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}{path}", listener.local_addr().unwrap());
        let received = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&received);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let answer = Arc::clone(&answer);
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut buffer = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let (head_end, length) = loop {
                        let n = socket.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buffer.extend_from_slice(&chunk[..n]);
                        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buffer[..end]).to_lowercase();
                            let length = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            break (end + 4, length);
                        }
                    };
                    while buffer.len() < head_end + length {
                        let n = socket.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buffer.extend_from_slice(&chunk[..n]);
                    }
                    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
                    let headers = head
                        .lines()
                        .skip(1)
                        .filter_map(|l| l.split_once(':'))
                        .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_owned()))
                        .collect();
                    let body = serde_json::from_slice(&buffer[head_end..]).unwrap_or(Value::Null);
                    let reply = answer(&body);
                    log.lock().unwrap().push(Received { headers, body });

                    tokio::time::sleep(reply.delay).await;
                    let (content_type, payload) = reply
                        .raw
                        .clone()
                        .unwrap_or_else(|| ("application/json", reply.body.to_string()));
                    // An empty content type is none at all.
                    let typed = if content_type.is_empty() {
                        String::new()
                    } else {
                        format!("content-type: {content_type}\r\n")
                    };
                    // A reply cut off promises more than it sends.
                    let mut response = format!(
                        "HTTP/1.1 {} X\r\n{typed}content-length: {}\r\nconnection: close\r\n",
                        reply.status,
                        payload.len() + if reply.cut { 64 } else { 0 }
                    );
                    for (name, value) in &reply.headers {
                        response.push_str(&format!("{name}: {value}\r\n"));
                    }
                    response.push_str("\r\n");
                    response.push_str(&payload);
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        Self { url, received }
    }

    pub(crate) fn requests(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }
}

/// A transport that sends what is meant for a provider's own address to a
/// loopback server instead, so a test can say what an adapter does there alone.
#[derive(Debug)]
pub(crate) struct Instead {
    inner: oath_inference::http::HyperTransport,
    url: String,
}

impl Instead {
    pub(crate) fn at(url: &str) -> Arc<Self> {
        Arc::new(Self {
            inner: oath_inference::http::HyperTransport::new().unwrap(),
            url: url.to_owned(),
        })
    }
}

#[async_trait::async_trait]
impl oath_inference::http::HttpTransport for Instead {
    async fn post(
        &self,
        _: &str,
        headers: Vec<(http::HeaderName, http::HeaderValue)>,
        body: Vec<u8>,
        timeout: Duration,
        reach: oath_inference::http::Reach,
    ) -> Result<oath_inference::http::HttpResponse, oath_inference::http::TransportError> {
        self.inner
            .post(&self.url, headers, body, timeout, reach)
            .await
    }

    async fn post_streaming(
        &self,
        _: &str,
        headers: Vec<(http::HeaderName, http::HeaderValue)>,
        body: Vec<u8>,
        timeout: Duration,
        reach: oath_inference::http::Reach,
    ) -> Result<oath_inference::http::StreamingResponse, oath_inference::http::TransportError> {
        self.inner
            .post_streaming(&self.url, headers, body, timeout, reach)
            .await
    }
}
