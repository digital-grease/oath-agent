//! The stdio transport: newline-delimited JSON-RPC over a local server's
//! standard input and output.
//!
//! The process itself, its sandbox and its lifetime are the gateway's;
//! this reads and writes the two pipes it is given. A line is bounded at
//! [`MAX_LINE_BYTES`], and one exchange holds the pipes at a time, so a
//! response is never read by the wrong caller.

use async_trait::async_trait;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt as _, AsyncRead, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::sync::Mutex;

use super::jsonrpc::{Incoming, McpError, classify, is_id, refusal};
use super::transport::{Exchange, Transport};

/// The longest line read. **Provisional**: a tool's result is bounded well
/// below this by the observation bound; 4 MiB stops a server from making the
/// host buffer without end.
pub const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;

/// A server's standard input and output.
pub struct StdioTransport<R, W> {
    pipes: Mutex<(BufReader<R>, W)>,
}

impl<R, W> std::fmt::Debug for StdioTransport<R, W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StdioTransport").finish_non_exhaustive()
    }
}

impl<R: AsyncRead + Unpin + Send, W: AsyncWrite + Unpin + Send> StdioTransport<R, W> {
    /// The transport over a server's output and input.
    pub fn new(output: R, input: W) -> Self {
        Self {
            pipes: Mutex::new((BufReader::new(output), input)),
        }
    }
}

async fn write_line<W: AsyncWrite + Unpin>(input: &mut W, message: &Value) -> Result<(), McpError> {
    let mut line = serde_json::to_vec(message).map_err(|e| McpError::Protocol(e.to_string()))?;
    line.push(b'\n');
    input
        .write_all(&line)
        .await
        .map_err(|e| McpError::Transport(e.kind().to_string()))?;
    input
        .flush()
        .await
        .map_err(|e| McpError::Transport(e.kind().to_string()))
}

/// One line, at most [`MAX_LINE_BYTES`] before its newline.
pub(super) async fn read_line<R: AsyncRead + Unpin>(
    output: &mut BufReader<R>,
) -> Result<Vec<u8>, McpError> {
    let mut line = Vec::new();
    loop {
        let available = output
            .fill_buf()
            .await
            .map_err(|e| McpError::Transport(e.kind().to_string()))?;
        if available.is_empty() {
            return Err(McpError::Transport("the server closed its output".into()));
        }
        let (taken, done) = match available.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (available.len(), false),
        };
        line.extend_from_slice(&available[..taken]);
        output.consume(taken);
        if line.len() > MAX_LINE_BYTES + 1 {
            return Err(McpError::TooLarge("a line"));
        }
        if done {
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(line);
        }
    }
}

#[async_trait]
impl<R: AsyncRead + Unpin + Send, W: AsyncWrite + Unpin + Send> Transport for StdioTransport<R, W> {
    async fn exchange(&self, request: &Value, id: u64) -> Result<Exchange, McpError> {
        let mut pipes = self.pipes.lock().await;
        let (output, input) = &mut *pipes;
        write_line(input, request).await?;
        let mut notifications = Vec::new();
        loop {
            let line = read_line(output).await?;
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let message: Value = serde_json::from_slice(&line)
                .map_err(|_| McpError::Protocol("a line that is not JSON".into()))?;
            match classify(message)? {
                Incoming::Response {
                    id: answered,
                    outcome,
                } if is_id(&answered, id) => {
                    return Ok(Exchange {
                        outcome,
                        notifications,
                    });
                }
                // An answer to a request given up on, after its cancellation.
                Incoming::Response { .. } => {}
                Incoming::Request { id, .. } => write_line(input, &refusal(&id)).await?,
                Incoming::Notification { method, .. } => {
                    super::transport::keep_notification(&mut notifications, method);
                }
            }
        }
    }

    async fn notify(&self, notification: &Value) -> Result<(), McpError> {
        let mut pipes = self.pipes.lock().await;
        write_line(&mut pipes.1, notification).await
    }
}
