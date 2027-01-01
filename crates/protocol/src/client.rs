//! Speaking the client protocol as a client.
//!
//! Every frontend is a client of the same protocol: the CLI, the TUI, an editor
//! adapter, and a test all reach the host the same way, and none of them owns canonical
//! state. That is why this lives in `oath-protocol` rather than in an app: `tui` no
//! edge to `daemon` or `runtime`, so a client that both the CLI and the TUI can use has
//! exactly one place to be.
//!
//! # What it does not do
//!
//! No reconnection policy, no request timeout, no retry. A dropped connection is
//! reported, and what to do about it is a frontend's decision: the TUI reattaches
//! with its cursor, a script exits. Retrying a *command* is not safe to decide here
//! either, since `session.prompt` is not idempotent.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::sync::{Mutex, mpsc, oneshot};

use crate::command::{Request, Response};
use crate::envelope::{
    CommandEnvelope, EventFrame, Hello, HelloResult, ProtocolVersion, ResponseEnvelope,
};
use crate::error::{ProtocolError, ProtocolErrorCode};
use crate::transport::{Endpoint, FrameWriter, TransportError, connect};

/// Why a client call failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    /// The connection could not be made or was lost.
    #[error(transparent)]
    Transport(#[from] TransportError),

    /// The server answered with an error.
    #[error("{}: {}", .0.code_name(), .0.message)]
    Server(ProtocolError),

    /// The server's answer did not match the method that was asked.
    #[error("the server answered {got} to a {expected} request")]
    Mismatched {
        /// What was asked.
        expected: &'static str,
        /// What came back.
        got: String,
    },

    /// The connection closed before the answer arrived.
    #[error("the connection closed before {method} was answered")]
    Disconnected {
        /// The method left unanswered.
        method: &'static str,
    },
}

impl ClientError {
    /// Whether the host has no such method: one older than this client.
    #[must_use]
    pub fn is_unknown_method(&self) -> bool {
        matches!(self, Self::Server(error) if matches!(
            error.code,
            crate::error::ProtocolErrorCode::UnknownMethod
                | crate::error::ProtocolErrorCode::NotImplemented
        ))
    }
}

impl ProtocolError {
    /// The error code's wire spelling, for messages.
    #[must_use]
    pub fn code_name(&self) -> String {
        serde_json::to_value(self.code)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "ERROR".to_owned())
    }
}

/// How many event frames a client buffers before it starts dropping them.
///
/// **Provisional.** Backpressure rules are about the *server* not being blocked
/// by a slow client; this is the client's own buffer. Large enough that a turn's
/// durable events do not overrun a frontend that is busy drawing, small enough
/// that a frontend which has stopped reading does not grow without bound.
///
/// A full buffer drops the frame rather than parking the reader. Parking it
/// would stop the same task routing *responses*, so a frontend that stopped
/// draining its events would find every command it issued hanging forever, on a
/// connection that is perfectly healthy. A dropped frame is recoverable, because
/// durable events live in the ledger and reattaching with a cursor replays them;
/// a deadlocked client is not.
const EVENT_BUFFER: usize = 256;

type Pending = Arc<Mutex<HashMap<String, oneshot::Sender<ResponseEnvelope>>>>;

/// A connected protocol client.
#[derive(Debug)]
pub struct Client {
    writer: Arc<Mutex<FrameWriter<Box<dyn tokio::io::AsyncWrite + Send + Unpin>>>>,
    pending: Pending,
    next_id: AtomicU64,
    negotiated: HelloResult,
    /// Set when the reader task stops, which is the only way a caller can learn
    /// that no answer is coming.
    closed: Arc<AtomicBool>,
    reader_task: tokio::task::JoinHandle<()>,
}

/// The server-initiated event frames for one connection.
///
/// Separate from [`Client`] so a frontend can own the two independently: read
/// events in one task, issue commands from another.
#[derive(Debug)]
pub struct EventStream {
    frames: mpsc::Receiver<EventFrame>,
    missed: Arc<AtomicU64>,
}

impl EventStream {
    /// The next event frame, or `None` once the connection closes.
    pub async fn next(&mut self) -> Option<EventFrame> {
        self.frames.recv().await
    }

    /// The next event frame if one has already arrived.
    pub fn try_next(&mut self) -> Option<EventFrame> {
        self.frames.try_recv().ok()
    }

    /// A stream over a fixed set of frames, with a fixed dropped count.
    ///
    /// For tests that need the dropped-frame case without racing a socket to
    /// produce it. Overflowing a real 256-slot channel takes a burst and a
    /// blocked consumer, and how many frames are lost depends on scheduling, so
    /// a test built that way asserts on a number it cannot control. What a
    /// frontend must do when frames were dropped is a decision, and a decision
    /// can be tested exactly.
    #[doc(hidden)]
    #[must_use]
    pub fn over(frames: Vec<EventFrame>, missed: u64) -> Self {
        let (tx, rx) = mpsc::channel(frames.len().max(1));
        for frame in frames {
            let _ = tx.try_send(frame);
        }
        drop(tx);
        Self {
            frames: rx,
            missed: Arc::new(AtomicU64::new(missed)),
        }
    }

    /// How many frames were dropped because this stream was not being drained.
    ///
    /// Not zero means the frontend's view has a gap. Every dropped frame was
    /// durable, so the recovery is: reattach with the last cursor and let the
    /// host replay. A frontend that ignores this shows a history with holes in
    /// it and cannot tell.
    #[must_use]
    pub fn missed(&self) -> u64 {
        self.missed.load(Ordering::Relaxed)
    }
}

impl Client {
    /// Connect to `endpoint` and negotiate.
    ///
    /// Every connection negotiates first. The result of that negotiation is
    /// kept, because a server may serve an older minor than the client speaks
    /// and a client is entitled to know which.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Transport`] if the endpoint cannot be reached and
    /// [`ClientError::Server`] with [`ProtocolErrorCode::ProtocolMismatch`] if
    /// the versions cannot be reconciled.
    pub async fn connect(
        endpoint: &Endpoint,
        client_name: &str,
        capabilities: Vec<crate::envelope::ClientCapability>,
    ) -> Result<(Self, EventStream), ClientError> {
        let (mut reader, writer) = connect(endpoint).await?;
        let pending: Pending = Arc::default();
        let (frames_tx, frames_rx) = mpsc::channel(EVENT_BUFFER);
        let missed = Arc::new(AtomicU64::new(0));
        let closed = Arc::new(AtomicBool::new(false));

        let routing = Arc::clone(&pending);
        let dropped = Arc::clone(&missed);
        let ended = Arc::clone(&closed);
        let reader_task = tokio::spawn(async move {
            while let Ok(Some(value)) = reader.read::<serde_json::Value>().await {
                // Define two server frames. They are told apart by shape rather
                // than by an added discriminator, so the wire stays exactly
                // what those sections show.
                if value.get("event").is_some() {
                    if let Ok(frame) = serde_json::from_value::<EventFrame>(value) {
                        match frames_tx.try_send(frame) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                // Recorded, not awaited: see `EVENT_BUFFER`.
                                dropped.fetch_add(1, Ordering::Relaxed);
                            }
                            // Nobody listens for events: the connection is still there for
                            // what is asked over it, and ends with its client.
                            Err(mpsc::error::TrySendError::Closed(_)) => {}
                        }
                    }
                } else if let Ok(envelope) = serde_json::from_value::<ResponseEnvelope>(value)
                    && let Some(waiting) = routing.lock().await.remove(&envelope.id)
                {
                    let _ = waiting.send(envelope);
                }
            }
            // Marked closed *before* the waiting senders are dropped, so a call
            // that registers concurrently sees the flag rather than waiting for
            // an answer from a task that has already stopped.
            ended.store(true, Ordering::SeqCst);
            routing.lock().await.clear();
        });

        let mut client = Self {
            writer: Arc::new(Mutex::new(writer)),
            pending,
            closed,
            next_id: AtomicU64::new(1),
            negotiated: HelloResult {
                protocol: ProtocolVersion::CURRENT,
                server_name: String::new(),
                capabilities: Vec::new(),
            },
            reader_task,
        };

        let hello = Hello {
            protocol: ProtocolVersion::CURRENT,
            client_name: client_name.to_owned(),
            capabilities,
        };
        let negotiated = match client
            .call(Request::ConnectionHello(hello))
            .await
            .map_err(older_host)?
        {
            Response::ConnectionHello(result) => result,
            other => {
                return Err(ClientError::Mismatched {
                    expected: "connection.hello",
                    got: other.method().as_str().to_owned(),
                });
            }
        };

        client.negotiated = negotiated;
        Ok((
            client,
            EventStream {
                frames: frames_rx,
                missed,
            },
        ))
    }

    /// What the connection negotiated.
    #[must_use]
    pub const fn negotiated(&self) -> &HelloResult {
        &self.negotiated
    }

    /// Send one request and await its answer.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Server`] for a protocol error,
    /// [`ClientError::Disconnected`] if the connection closed first, and
    /// [`ClientError::Transport`] if the request could not be written.
    pub async fn call(&self, request: Request) -> Result<Response, ClientError> {
        let method = request.method();
        // A typed request is `{"method": ..., "params": ...}`; the envelope
        // carries the same two beside a protocol version and an id.
        let mut body = serde_json::to_value(&request)?;
        let params = body
            .get_mut("params")
            .map_or_else(|| serde_json::json!({}), serde_json::Value::take);
        self.call_with(method, params).await
    }

    /// Send one request with parameters this client did not build.
    ///
    /// [`Self::call`] takes a typed [`Request`], so it can only send what the
    /// protocol types can express. That is the right default and it is also a
    /// blind spot: a server's handling of a parameter no typed client can
    /// construct — a malformed cursor, a field of the wrong type — is part of
    /// its contract and nothing else can reach it.
    ///
    /// # Errors
    ///
    /// As [`Self::call`].
    #[doc(hidden)]
    pub async fn call_with(
        &self,
        method: crate::command::Method,
        params: serde_json::Value,
    ) -> Result<Response, ClientError> {
        let id = format!("cmd_{}", self.next_id.fetch_add(1, Ordering::Relaxed));

        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(id.clone(), tx);
        // Checked after registering: the reader task sets the flag before it
        // clears the map, so seeing it false here means either the reader is
        // alive or it will clear this entry on its way out. Without this a call
        // registered after the reader stopped would hold the only sender for its
        // own answer and wait for it forever.
        if self.closed.load(Ordering::SeqCst) {
            self.pending.lock().await.remove(&id);
            return Err(ClientError::Disconnected {
                method: method.as_str(),
            });
        }

        let envelope = CommandEnvelope {
            protocol: ProtocolVersion::CURRENT.major,
            id: id.clone(),
            method,
            params,
        };
        if let Err(error) = self.writer.lock().await.write(&envelope).await {
            self.pending.lock().await.remove(&id);
            return Err(error.into());
        }

        let response = rx.await.map_err(|_| ClientError::Disconnected {
            method: method.as_str(),
        })?;

        if let Some(error) = response.error {
            return Err(ClientError::Server(error));
        }
        let result = response.result.unwrap_or(serde_json::Value::Null);
        let typed = serde_json::json!({ "method": method.as_str(), "result": result });
        serde_json::from_value::<Response>(typed).map_err(|_| ClientError::Mismatched {
            expected: method.as_str(),
            got: result.to_string(),
        })
    }

    /// Close the connection.
    ///
    /// Detaching or disconnecting removes a client's subscription and nothing
    /// else. Whatever the session was doing, it continues.
    pub async fn close(self) {
        let _ = self.writer.lock().await.close().await;
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // A frontend that exits without closing must not leave a task reading a
        // socket nobody owns. Aborting here is what makes `close` optional.
        self.reader_task.abort();
    }
}

impl From<serde_json::Error> for ClientError {
    fn from(error: serde_json::Error) -> Self {
        Self::Server(ProtocolError::new(
            ProtocolErrorCode::InvalidRequest,
            error.to_string(),
        ))
    }
}

/// A refusal of this client's version, said with what to do: a server that
/// refuses a client of its own major is older than the client, a daemon
/// still serving from before an upgrade.
fn older_host(error: ClientError) -> ClientError {
    match error {
        ClientError::Server(mut refused)
            if refused.code == crate::error::ProtocolErrorCode::ProtocolMismatch =>
        {
            refused.message = format!(
                "{}; a host older than this client serves it: restart the daemon \
                 (`oath daemon restart`)",
                refused.message
            );
            ClientError::Server(refused)
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::{SessionListParams, SessionListResult};
    use crate::envelope::{CommandEnvelope, ProtocolVersion};
    use crate::transport::{Endpoint, listen};

    /// A server that negotiates, then does whatever `after` says.
    async fn serving(
        socket: std::path::PathBuf,
        after: impl FnOnce(
            crate::transport::FrameWriter<Box<dyn tokio::io::AsyncWrite + Send + Unpin>>,
        ) -> tokio::task::JoinHandle<()>
        + Send
        + 'static,
    ) -> tokio::task::JoinHandle<()> {
        let listener = listen(&Endpoint::unix(socket)).expect("bind");
        tokio::spawn(async move {
            let (mut reader, mut writer) = listener.accept().await.expect("accept");
            let hello: CommandEnvelope = reader
                .read()
                .await
                .expect("read the hello")
                .expect("a hello arrived");
            let answer = serde_json::json!({
                "protocol": ProtocolVersion::CURRENT.major,
                "id": hello.id,
                "result": {
                    "protocol": ProtocolVersion::CURRENT,
                    "server_name": "probe",
                    "capabilities": [],
                },
                "error": null,
            });
            writer.write(&answer).await.expect("answer the hello");
            let task = after(writer);
            // Keep reading so the peer's writes do not fail; the point of these
            // tests is what the *client* does.
            while reader
                .read::<serde_json::Value>()
                .await
                .transpose()
                .is_some()
            {}
            task.abort();
        })
    }

    // A host older than this client refuses its version at `connection.hello`,
    // and the client says to restart the daemon, so a newer command line's
    // intent is never ignored by a host that does not read it.
    #[tokio::test]
    async fn a_host_older_than_the_client_is_named_with_how_to_restart_it() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s");
        let listener = listen(&Endpoint::unix(socket.clone())).expect("bind");
        let server = tokio::spawn(async move {
            let (mut reader, mut writer) = listener.accept().await.expect("accept");
            let hello: CommandEnvelope = reader
                .read()
                .await
                .expect("read the hello")
                .expect("a hello arrived");
            let refused = serde_json::json!({
                "protocol": ProtocolVersion::CURRENT.major,
                "id": hello.id,
                "result": null,
                "error": {
                    "code": "PROTOCOL_MISMATCH",
                    "message": "this server speaks protocol 1.0, the client speaks 1.1",
                    "data": null,
                },
            });
            writer.write(&refused).await.expect("refuse the hello");
            while reader
                .read::<serde_json::Value>()
                .await
                .transpose()
                .is_some()
            {}
        });
        let Err(refused) = Client::connect(&Endpoint::unix(socket), "probe", Vec::new()).await
        else {
            panic!("an older host's refusal was taken for a connection");
        };
        let said = refused.to_string();
        assert!(said.contains("speaks protocol 1.0"), "{said}");
        assert!(
            said.contains("restart the daemon (`oath daemon restart`)"),
            "{said}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_call_made_after_the_connection_died_fails_instead_of_waiting() {
        // The reader task clears the pending map exactly once, on its way out. A
        // call that registered afterwards would own the only sender for its own
        // answer, no timeout, so it would wait forever.
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s");
        let server = serving(socket.clone(), |writer| {
            tokio::spawn(async move {
                // Hang up the write half and stop answering.
                let mut writer = writer;
                let _ = writer.close().await;
            })
        })
        .await;

        let (client, _events) = Client::connect(&Endpoint::unix(&socket), "test", Vec::new())
            .await
            .expect("connect");
        // Let the reader notice the closed half.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let refused = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.call(Request::SessionList(SessionListParams::default())),
        )
        .await
        .expect("the call returns rather than parking");
        assert!(matches!(refused, Err(ClientError::Disconnected { .. })));
        server.abort();
    }

    #[tokio::test]
    async fn an_undrained_event_stream_does_not_block_a_response() {
        // One task routes responses and fills the event channel. Awaiting a full
        // channel would park that task, and every command on a healthy
        // connection would hang behind a frontend that stopped drawing.
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s");
        let server = serving(socket.clone(), |writer| {
            tokio::spawn(async move {
                let mut writer = writer;
                for n in 0..(EVENT_BUFFER * 2) {
                    // The wire form of a cursor, which is a string: a frame
                    // carrying a bare number is not a frame this protocol
                    // defines.
                    let frame = serde_json::json!({
                        "protocol": 1,
                        "cursor": format!("c1_{}", n + 1),
                        "event": "turn.completed",
                        "data": {},
                    });
                    if writer.write(&frame).await.is_err() {
                        return;
                    }
                }
                let answer = serde_json::json!({
                    "protocol": 1,
                    "id": "cmd_2",
                    "result": { "sessions": [] },
                    "error": null,
                });
                let _ = writer.write(&answer).await;
            })
        })
        .await;

        let (client, events) = Client::connect(&Endpoint::unix(&socket), "test", Vec::new())
            .await
            .expect("connect");

        let answered = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.call(Request::SessionList(SessionListParams::default())),
        )
        .await
        .expect("the response arrives behind the flood");
        assert!(matches!(
            answered,
            Ok(Response::SessionList(SessionListResult { .. }))
        ));
        assert!(
            events.missed() > 0,
            "and the frontend can tell that its view has a gap"
        );
        server.abort();
    }

    // A client that asks and does not listen lets go of its events, and is answered all the same: an event that
    // comes to it, as the host's own notices come to every client, ends nothing.
    #[tokio::test]
    async fn a_client_that_listens_for_no_event_is_still_answered() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s");
        let (let_go, gone) = tokio::sync::oneshot::channel::<()>();
        let server = serving(socket.clone(), |mut writer| {
            tokio::spawn(async move {
                let _ = gone.await;
                let notice = serde_json::json!({
                    "protocol": 1, "event": "extension.list_changed", "data": {},
                });
                let answer = serde_json::json!({
                    "protocol": 1, "id": "cmd_2", "result": { "sessions": [] }, "error": null,
                });
                for frame in [notice.clone(), notice, answer] {
                    writer.write(&frame).await.expect("the client still reads");
                }
            })
        })
        .await;
        let (client, events) = Client::connect(&Endpoint::unix(&socket), "test", Vec::new())
            .await
            .expect("connect");
        drop(events);
        let_go.send(()).unwrap();
        let answered = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.call(Request::SessionList(SessionListParams::default())),
        )
        .await
        .expect("it is answered");
        assert!(
            matches!(answered, Ok(Response::SessionList(_))),
            "{answered:?}"
        );
        server.abort();
    }
}
