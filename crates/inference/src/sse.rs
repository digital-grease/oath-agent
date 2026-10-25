//! Reading a provider's streamed answer.
//!
//! The three live providers stream as server-sent events: a field a line,
//! `event:` and `data:`, an event ended by a blank line. [`SseReader`]
//! reads them from chunks however a connection splits them, bounded.
//! `drive` runs one streamed answer: it reads the body within the call's
//! deadline, hands each event to the adapter's `Assembler`, which turns its
//! provider's events into [`StreamEvent`]s and, at its end, the same
//! [`InferenceResult`] the adapter's whole answer reads as, and stops when
//! asked to or when nobody is listening.
//!
//! What streams is transient: text as it arrives. The completed result is
//! the durable record, and is what [`StreamEvent::Completed`] carries.

use std::time::Duration;

use futures_util::StreamExt as _;

use crate::contract::{InferenceResult, InferenceStream, StreamEvent};
use crate::error::{ErrorClass, ProviderError};
use crate::http::{MAX_RESPONSE_BYTES, StreamingResponse};

/// The largest one event may be. **Provisional**: a provider's event is a
/// token or a few, or a completed answer at its end; a mebibyte holds a long
/// answer whole, and stops a stream that never ends an event from growing
/// without bound.
pub const MAX_EVENT_BYTES: usize = 1024 * 1024;

/// How many events wait for their reader. **Provisional**: a few hundred
/// tokens' worth, so a slow reader slows the read rather than the host's
/// memory.
pub const EVENTS_IN_FLIGHT: usize = 256;

/// One server-sent event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    /// Its `event:` field, if it had one.
    pub event: Option<String>,
    /// Its `data:` lines, joined by newlines.
    pub data: String,
}

/// Server-sent events from a body's chunks.
#[derive(Debug, Default)]
pub struct SseReader {
    line: Vec<u8>,
    event: Option<String>,
    data: Vec<String>,
    held: usize,
    after_cr: bool,
}

fn too_large() -> ProviderError {
    ProviderError::new(
        ErrorClass::Unknown,
        "the provider sent a streamed event larger than this host accepts",
    )
}

impl SseReader {
    /// The events `chunk` completes.
    ///
    /// # Errors
    ///
    /// Returns a [`ProviderError`] for an event past [`MAX_EVENT_BYTES`].
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, ProviderError> {
        let mut out = Vec::new();
        for &byte in chunk {
            // A line ends at `\n`, `\r\n` or `\r`.
            if self.after_cr {
                self.after_cr = false;
                if byte == b'\n' {
                    continue;
                }
            }
            match byte {
                b'\n' => self.line_ended(&mut out),
                b'\r' => {
                    self.after_cr = true;
                    self.line_ended(&mut out);
                }
                _ => {
                    self.line.push(byte);
                    self.held += 1;
                    if self.held > MAX_EVENT_BYTES {
                        return Err(too_large());
                    }
                }
            }
        }
        Ok(out)
    }

    /// The event a body that ended without a blank line leaves.
    pub fn finish(&mut self) -> Option<SseEvent> {
        let mut out = Vec::new();
        if !self.line.is_empty() {
            self.line_ended(&mut out);
        }
        self.line_ended(&mut out);
        out.pop()
    }

    fn line_ended(&mut self, out: &mut Vec<SseEvent>) {
        let line = std::mem::take(&mut self.line);
        if line.is_empty() {
            // A blank line dispatches what was gathered; an event with no
            // data is no event.
            let event = self.event.take();
            if !self.data.is_empty() {
                out.push(SseEvent {
                    event,
                    data: std::mem::take(&mut self.data).join("\n"),
                });
            }
            self.held = 0;
            return;
        }
        let line = String::from_utf8_lossy(&line).into_owned();
        if line.starts_with(':') {
            return;
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field.to_owned(), value.strip_prefix(' ').unwrap_or(value)),
            None => (line.clone(), ""),
        };
        match field.as_str() {
            "event" => self.event = Some(value.to_owned()),
            "data" => self.data.push(value.to_owned()),
            // `id` and `retry` say how to resume a stream, which a single
            // answer never is.
            _ => {}
        }
    }
}

/// What turns one provider's events into stream events, and its end into
/// the answer.
pub(crate) trait Assembler: Send + 'static {
    /// The stream events `event` makes, and the answer when it ends the
    /// stream.
    ///
    /// # Errors
    ///
    /// Returns a [`ProviderError`] for an error the provider streamed, or an
    /// event this adapter cannot read.
    fn event(&mut self, event: SseEvent) -> Result<Assembled, ProviderError>;

    /// The answer, when the body ended without an event that ends it. Most
    /// providers always end one, so their streams are cut short here.
    ///
    /// # Errors
    ///
    /// Returns a [`ProviderError`] when the stream was cut short.
    fn ended(self) -> Result<InferenceResult, ProviderError>;
}

/// What one event came to.
#[derive(Debug, Default)]
pub(crate) struct Assembled {
    /// The stream events it makes, in order.
    pub events: Vec<StreamEvent>,
    /// The answer, when it ended the stream.
    pub done: Option<InferenceResult>,
}

/// Whether `response` is a stream of server-sent events, by its media type.
/// A server that ignores a request to stream answers whole, as JSON, and is
/// read as an unstreamed answer is.
pub(crate) fn is_event_stream(response: &StreamingResponse) -> bool {
    response.header("content-type").is_some_and(|kind| {
        kind.trim_start()
            .to_ascii_lowercase()
            .starts_with("text/event-stream")
    })
}

/// An answer read whole, delivered as the events a stream of it would have
/// made: its text, its tool calls, its usage, and the answer last.
pub(crate) fn answered(result: InferenceResult) -> InferenceStream {
    use crate::contract::InferenceOutputItem;
    let mut events: Vec<Result<StreamEvent, ProviderError>> = Vec::new();
    for item in &result.items {
        match item {
            InferenceOutputItem::AssistantText { text } if !text.is_empty() => {
                events.push(Ok(StreamEvent::TextDelta { text: text.clone() }));
            }
            InferenceOutputItem::ToolCall(call) => {
                events.push(Ok(StreamEvent::ToolCallCompleted(call.clone())));
            }
            _ => {}
        }
    }
    events.push(Ok(StreamEvent::UsageUpdate(result.usage)));
    events.push(Ok(StreamEvent::Completed(Box::new(result))));
    Box::pin(futures_util::stream::iter(events))
}

/// A stream cut short: the provider may have spent tokens on an answer that
/// never arrived whole, and the call is retried as a network failure is.
pub(crate) fn cut_short() -> ProviderError {
    ProviderError::new(
        ErrorClass::Network,
        "the provider's stream ended before its answer was complete",
    )
}

/// Run `response`'s body through `assembler` within `deadline`, sending each
/// stream event as it is made and the answer last. The body is read only as
/// fast as the stream is; dropping the stream stops the read, and so does
/// `stop`. `finished` runs once the read has ended, however it ended.
pub(crate) fn drive<A: Assembler>(
    response: StreamingResponse,
    mut assembler: A,
    timeout: Duration,
    mut stop: tokio::sync::oneshot::Receiver<()>,
    finished: Box<dyn FnOnce() + Send>,
    reached: Option<oath_core::inference::PolicyTag>,
) -> InferenceStream {
    let (tx, rx) = tokio::sync::mpsc::channel(EVENTS_IN_FLIGHT);
    let deadline = tokio::time::Instant::now() + timeout;
    tokio::spawn(async move {
        let finished = finished;
        let mut body = response.body;
        let mut reader = SseReader::default();
        let mut read = 0_usize;
        let send = |item: Result<StreamEvent, ProviderError>| {
            let tx = tx.clone();
            async move { tx.send(item).await.is_ok() }
        };
        let failed = |error: ProviderError| error.with_reached(reached);
        let outcome: Result<InferenceResult, ProviderError> = 'read: loop {
            let chunk = tokio::select! {
                chunk = tokio::time::timeout_at(deadline, body.next()) => chunk,
                _ = &mut stop => {
                    break 'read Err(ProviderError::new(ErrorClass::Cancelled, "cancelled by the runtime"));
                }
            };
            let events = match chunk {
                Err(_) => {
                    break 'read Err(ProviderError::new(
                        ErrorClass::Timeout,
                        format!("the provider's stream did not finish within {timeout:?}"),
                    ));
                }
                Ok(None) => {
                    let mut events = Vec::new();
                    events.extend(reader.finish());
                    for event in events {
                        match assembler.event(event) {
                            Ok(Assembled { events, done }) => {
                                for event in events {
                                    if !send(Ok(event)).await {
                                        finished();
                                        return;
                                    }
                                }
                                if let Some(done) = done {
                                    break 'read Ok(done);
                                }
                            }
                            Err(error) => break 'read Err(error),
                        }
                    }
                    break 'read assembler.ended();
                }
                Ok(Some(Err(error))) => break 'read Err(crate::wire::transport_error(error)),
                Ok(Some(Ok(chunk))) => {
                    read += chunk.len();
                    if read > MAX_RESPONSE_BYTES {
                        break 'read Err(too_large());
                    }
                    match reader.push(&chunk) {
                        Ok(events) => events,
                        Err(error) => break 'read Err(error),
                    }
                }
            };
            for event in events {
                match assembler.event(event) {
                    Ok(Assembled { events, done }) => {
                        for event in events {
                            if !send(Ok(event)).await {
                                finished();
                                return;
                            }
                        }
                        if let Some(done) = done {
                            break 'read Ok(done);
                        }
                    }
                    Err(error) => break 'read Err(error),
                }
            }
        };
        finished();
        let last = match outcome {
            Ok(mut result) => {
                result.reached = reached;
                Ok(StreamEvent::Completed(Box::new(result)))
            }
            Err(error) => Err(failed(error)),
        };
        let _ = tx.send(last).await;
    });
    Box::pin(futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(chunks: &[&str]) -> Vec<SseEvent> {
        let mut reader = SseReader::default();
        let mut out = Vec::new();
        for chunk in chunks {
            out.extend(reader.push(chunk.as_bytes()).unwrap());
        }
        out.extend(reader.finish());
        out
    }

    // An event split anywhere by the connection reads the same.
    #[test]
    fn an_event_reads_the_same_however_it_is_split() {
        let whole = "event: message_start\ndata: {\"a\":1}\n\nevent: ping\ndata: {}\n\n";
        let expected = vec![
            SseEvent {
                event: Some("message_start".into()),
                data: "{\"a\":1}".into(),
            },
            SseEvent {
                event: Some("ping".into()),
                data: "{}".into(),
            },
        ];
        assert_eq!(events(&[whole]), expected);
        for split in 1..whole.len() {
            assert_eq!(
                events(&[&whole[..split], &whole[split..]]),
                expected,
                "{split}"
            );
        }
    }

    #[test]
    fn lines_end_three_ways_and_data_lines_join() {
        assert_eq!(
            events(&["data: one\r\ndata: two\r\rdata:three\n\n"]),
            vec![
                SseEvent {
                    event: None,
                    data: "one\ntwo".into()
                },
                SseEvent {
                    event: None,
                    data: "three".into()
                },
            ]
        );
        assert_eq!(
            events(&[": a comment\nid: 7\nretry: 10\n\n"]),
            Vec::<SseEvent>::new()
        );
        assert_eq!(
            events(&["data: [DONE]"]),
            vec![SseEvent {
                event: None,
                data: "[DONE]".into()
            }],
            "a body that ends without a blank line still ends its event"
        );
    }

    /// An assembler that streams each event's data as text and ends at
    /// `end`.
    struct Echo;

    impl Assembler for Echo {
        fn event(&mut self, event: SseEvent) -> Result<Assembled, ProviderError> {
            let mut out = Assembled::default();
            if event.data == "end" {
                out.done = Some(InferenceResult {
                    invocation_id: oath_core::ids::InvocationId::generate(),
                    items: Vec::new(),
                    finish_reason: oath_core::inference::FinishReason::Stop,
                    usage: oath_core::inference::Usage::default(),
                    provider_request_id: None,
                    provider_response_id: None,
                    provider_state: None,
                    reached: None,
                });
            } else {
                out.events.push(StreamEvent::TextDelta { text: event.data });
            }
            Ok(out)
        }

        fn ended(self) -> Result<InferenceResult, ProviderError> {
            Err(cut_short())
        }
    }

    fn response(body: crate::http::BodyChunks) -> StreamingResponse {
        StreamingResponse {
            status: 200,
            headers: Vec::new(),
            peer: None,
            body,
        }
    }

    fn flag() -> (
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        Box<dyn FnOnce() + Send>,
    ) {
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let set = std::sync::Arc::clone(&flag);
        (
            flag,
            Box::new(move || set.store(true, std::sync::atomic::Ordering::SeqCst)),
        )
    }

    // The text arrives as it is read, and the answer last.
    #[tokio::test]
    async fn a_driven_stream_sends_each_event_then_its_answer() {
        let (_stop, stopped) = tokio::sync::oneshot::channel();
        let (finished, on_finish) = flag();
        let body = futures_util::stream::iter([
            Ok(b"data: one\n\nda".to_vec()),
            Ok(b"ta: two\n\ndata: end\n\n".to_vec()),
        ]);
        let events: Vec<_> = drive(
            response(Box::pin(body)),
            Echo,
            Duration::from_secs(5),
            stopped,
            on_finish,
            None,
        )
        .collect()
        .await;
        assert_eq!(events.len(), 3);
        assert!(matches!(&events[0], Ok(StreamEvent::TextDelta { text }) if text == "one"));
        assert!(matches!(&events[1], Ok(StreamEvent::TextDelta { text }) if text == "two"));
        assert!(matches!(&events[2], Ok(StreamEvent::Completed(_))));
        assert!(finished.load(std::sync::atomic::Ordering::SeqCst));
    }

    // A cancel ends the read, the stream with it, as cancelled; a body that
    // never ends is cut at the call's deadline.
    #[tokio::test]
    async fn a_stream_stops_when_cancelled_or_past_its_deadline() {
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let (finished, on_finish) = flag();
        let mut stream = drive(
            response(Box::pin(futures_util::stream::pending())),
            Echo,
            Duration::from_secs(60),
            stopped,
            on_finish,
            None,
        );
        stop.send(()).unwrap();
        let ended = stream.next().await.unwrap().unwrap_err();
        assert_eq!(ended.class, ErrorClass::Cancelled);
        assert!(stream.next().await.is_none());
        assert!(finished.load(std::sync::atomic::Ordering::SeqCst));

        let (_stop, stopped) = tokio::sync::oneshot::channel();
        let (_, on_finish) = flag();
        let mut stream = drive(
            response(Box::pin(futures_util::stream::pending())),
            Echo,
            Duration::from_millis(50),
            stopped,
            on_finish,
            None,
        );
        assert_eq!(
            stream.next().await.unwrap().unwrap_err().class,
            ErrorClass::Timeout
        );
    }

    // A body that ends before the answer is a stream cut short.
    #[tokio::test]
    async fn a_body_that_ends_before_its_answer_is_cut_short() {
        let (_stop, stopped) = tokio::sync::oneshot::channel();
        let (_, on_finish) = flag();
        let events: Vec<_> = drive(
            response(Box::pin(futures_util::stream::iter([Ok(
                b"data: one\n\n".to_vec()
            )]))),
            Echo,
            Duration::from_secs(5),
            stopped,
            on_finish,
            None,
        )
        .collect()
        .await;
        assert!(matches!(&events[0], Ok(StreamEvent::TextDelta { .. })));
        assert_eq!(events[1].as_ref().unwrap_err().class, ErrorClass::Network);
    }

    // Nobody listening stops the read: dropping the stream ends it.
    #[tokio::test]
    async fn dropping_the_stream_ends_the_read() {
        let (_stop, stopped) = tokio::sync::oneshot::channel();
        let (finished, on_finish) = flag();
        let body = futures_util::stream::unfold(0_u64, |n| async move {
            tokio::time::sleep(Duration::from_millis(1)).await;
            Some((Ok(format!("data: {n}\n\n").into_bytes()), n + 1))
        });
        let mut stream = drive(
            response(Box::pin(body)),
            Echo,
            Duration::from_secs(60),
            stopped,
            on_finish,
            None,
        );
        assert!(stream.next().await.is_some());
        drop(stream);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !finished.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(tokio::time::Instant::now() < deadline, "the read went on");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[test]
    fn an_event_that_never_ends_is_refused() {
        let mut reader = SseReader::default();
        let line = "x".repeat(MAX_EVENT_BYTES + 1);
        assert!(reader.push(format!("data: {line}").as_bytes()).is_err());
    }
}
