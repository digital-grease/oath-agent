//! Reading a provider's streamed answer.
//!
//! The three live providers stream as server-sent events: a field a line,
//! `event:` and `data:`, an event ended by a blank line. [`SseReader`]
//! reads them from chunks however a connection splits them, bounded.
//! `drive` runs one streamed answer: it reads the body within its bounds,
//! hands each event to the adapter's `Assembler`, which turns its
//! provider's events into [`StreamEvent`]s and, at its end, the same
//! [`InferenceResult`] the adapter's whole answer reads as, and stops when
//! asked to or when nobody is listening.
//!
//! What streams is transient: text as it arrives. The completed result is
//! the durable record, and is what [`StreamEvent::Completed`] carries.
//!
//! # A stream that goes quiet
//!
//! A stream still giving its answer is not ended by a clock: a long answer at a
//! high effort takes longer than any bound that would catch a hung one, and one
//! ended part way is paid for and begun again. What ends a stream is its going
//! quiet, by two bounds, [`StreamBounds`]: the first
//! event, of any kind, a comment or a `ping` included, must arrive within
//! [`FIRST_EVENT`] of the response's head; and the events that carry the
//! answer, text, reasoning, a call's arguments, a usage or the event that ends
//! it, everything but a comment and a `ping`, must come within [`STALL`] of
//! each other, counted from the head until the first. Past either the call
//! fails `TIMEOUT`, saying which bound and after how long, marked with the
//! bound it passed, [`crate::error::StreamBound`], so the attempt chain retries
//! it once.

use std::time::Duration;

use futures_util::StreamExt as _;

use oath_core::inference::ReasoningIntensity;

use crate::contract::{InferenceResult, InferenceStream, StreamEvent};
use crate::error::{ErrorClass, ProviderError, StreamBound};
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

/// How long a stream waits for its first event, of any kind, from its
/// response's head.
///
/// **Provisional**: a provider that answers and then says nothing for a
/// minute is not answering.
pub const FIRST_EVENT: Duration = Duration::from_secs(60);

/// How long a stream waits between the events that carry its answer, a
/// comment or a `ping` not counting.
///
/// **Provisional**: long enough for a reasoning model that streams its
/// reasoning, or an event for it. One that says nothing while it reasons is
/// given longer ([`StreamBounds::silent_at`]).
pub const STALL: Duration = Duration::from_secs(300);

/// How long a stream may go on in all, answering or not.
///
/// The providers' own: Anthropic works on one request for sixty minutes, and
/// what is still open after that is no answer. A server of one's own may be
/// slower than any provider and has none.
pub const LONGEST: Duration = Duration::from_secs(3_600);

/// What ends a stream: a deployment's `first_event_seconds`, `stall_seconds`
/// and `timeout_seconds`, or [`FIRST_EVENT`], [`STALL`] and [`LONGEST`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamBounds {
    /// From the response's head to its first event of any kind.
    pub first_event: Duration,
    /// Between events that carry the answer.
    pub stall: Duration,
    /// Whether its person set [`Self::stall`], which nothing then widens.
    pub stall_set: bool,
    /// From the response's head to its end, however much it is answering;
    /// nothing where only its going quiet ends it.
    pub longest: Option<Duration>,
}

impl Default for StreamBounds {
    fn default() -> Self {
        Self {
            first_event: FIRST_EVENT,
            stall: STALL,
            stall_set: false,
            longest: Some(LONGEST),
        }
    }
}

impl StreamBounds {
    /// These bounds for a model that reasons at `level` and gives no sign of
    /// it: it may say nothing for as long as it thinks, which grows with what
    /// was asked, so quiet is no sign that it hangs. A connection that is gone
    /// is found by the transport, which asks the other end.
    ///
    /// **Provisional**, the lengths: twice as long for each level, to the
    /// longest a provider works at all.
    #[must_use]
    pub const fn silent_at(mut self, level: ReasoningIntensity) -> Self {
        if self.stall_set {
            return self;
        }
        let times = match level {
            ReasoningIntensity::Off | ReasoningIntensity::Minimal | ReasoningIntensity::Low => 1,
            ReasoningIntensity::Medium => 2,
            ReasoningIntensity::High => 4,
            ReasoningIntensity::Xhigh => 8,
            _ => 12,
        };
        self.stall = Duration::from_secs(self.stall.as_secs() * times);
        self
    }
}

/// Whether `event` is a keep-alive, which carries nothing of the answer: a
/// `ping`, named by its `event:` field, as Anthropic's are, or by its
/// data's `type`. A comment never reaches here, the reader counting it
/// apart ([`SseReader::comments`]).
#[must_use]
pub fn is_keep_alive(event: &SseEvent) -> bool {
    if event.event.as_deref() == Some("ping") {
        return true;
    }
    event.data.contains("ping")
        && serde_json::from_str::<serde_json::Value>(&event.data)
            .is_ok_and(|data| data["type"] == "ping")
}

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
    /// The largest an event may be, [`MAX_EVENT_BYTES`] where nothing else is
    /// said.
    most: Option<usize>,
    line: Vec<u8>,
    event: Option<String>,
    data: Vec<String>,
    held: usize,
    after_cr: bool,
    comments: u64,
}

fn too_large() -> ProviderError {
    ProviderError::new(
        ErrorClass::Unknown,
        "the provider sent a streamed event larger than this host accepts",
    )
}

impl SseReader {
    /// A reader of events of at most `most` bytes.
    #[must_use]
    pub fn holding(most: usize) -> Self {
        Self {
            most: Some(most),
            ..Self::default()
        }
    }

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
                    if self.held > self.most.unwrap_or(MAX_EVENT_BYTES) {
                        return Err(too_large());
                    }
                }
            }
        }
        Ok(out)
    }

    /// How many comment lines it has read: a keep-alive, which counts as
    /// the stream's first event and never as one that carries the answer.
    #[must_use]
    pub const fn comments(&self) -> u64 {
        self.comments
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
            self.comments += 1;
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
    /// The largest one of its provider's events may be.
    const MOST: usize = MAX_EVENT_BYTES;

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

    /// What the provider has reported of the call's usage so far, which a
    /// stream lost before its end keeps: the provider may have billed it,
    /// and more. Nothing where this adapter does not track it.
    fn usage_so_far(&self) -> Option<oath_core::inference::Usage> {
        None
    }

    /// What has arrived of the answer so far, which a stream lost before its
    /// end keeps: what was paid for need not be written again.
    fn so_far(&self) -> Option<crate::contract::Arrived> {
        None
    }

    /// The answer as far as a point its provider goes on from, where the stream
    /// passed one before it was lost: one cut off, with what it leaves to go on
    /// with.
    fn goes_on(&mut self) -> Option<InferenceResult> {
        None
    }
}

/// How a stream that failed with `error` before its end ends: an answer to go on
/// with, where its provider lost it and `assembler` has one, and otherwise the
/// error.
fn lost<A: Assembler>(
    assembler: &mut A,
    error: ProviderError,
) -> Result<InferenceResult, ProviderError> {
    if matches!(
        error.class,
        ErrorClass::Network
            | ErrorClass::Timeout
            | ErrorClass::Overloaded
            | ErrorClass::ProviderInternal
    ) && let Some(left) = assembler.goes_on()
    {
        return Ok(left);
    }
    Err(failed_with(assembler, error))
}

/// `error`, a stream's failure before its end, carrying what `assembler` has
/// of the call's usage where it carries none of its own, and of its answer.
fn failed_with<A: Assembler>(assembler: &A, error: ProviderError) -> ProviderError {
    let error = if error.arrived().is_none() {
        error.with_arrived(assembler.so_far())
    } else {
        error
    };
    match (&error.usage, assembler.usage_so_far()) {
        (None, Some(usage)) => error.with_usage(usage),
        _ => error,
    }
}

/// What one event came to.
#[derive(Debug, Default)]
pub(crate) struct Assembled {
    /// The stream events it makes, in order.
    pub events: Vec<StreamEvent>,
    /// The answer, when it ended the stream.
    pub done: Option<InferenceResult>,
}

/// Whether `response` is a stream of server-sent events: by its media type
/// where it names one, and where it names none, by how its body begins, read
/// and put back in front of the rest unchanged. A ChatGPT plan's route
/// answers its stream with no content type at all (found at the first live
/// sign-in, 2026-11-12). A server that ignores a request to stream answers
/// whole, as JSON, and is read as an unstreamed answer is.
pub(crate) async fn is_event_stream(response: &mut StreamingResponse) -> bool {
    match response.header("content-type") {
        Some(kind) => kind
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("text/event-stream"),
        None => begins_as_events(response).await,
    }
}

/// The most of an untyped body read to tell how it begins.
///
/// **Provisional**: a stream's first field is on its first line, well inside
/// this; a body whose first line is longer is not taken for one.
const SNIFF_BYTES: usize = 512;

/// Whether an untyped body's first line is a server-sent event's field
/// (`event:`, `data:`, `id:`, `retry:`) or a comment (`:`). What is read to
/// tell, at most [`SNIFF_BYTES`] and a failure among it, goes back in front of
/// the body, so a reader after this sees every byte the server sent.
async fn begins_as_events(response: &mut StreamingResponse) -> bool {
    use futures_util::StreamExt as _;
    let mut read: Vec<Result<Vec<u8>, crate::http::TransportError>> = Vec::new();
    let mut seen: Vec<u8> = Vec::new();
    while seen.len() < SNIFF_BYTES && !seen.contains(&b'\n') {
        match response.body.next().await {
            Some(Ok(chunk)) => {
                seen.extend_from_slice(&chunk);
                read.push(Ok(chunk));
            }
            Some(Err(error)) => {
                read.push(Err(error));
                break;
            }
            None => break,
        }
    }
    let rest = std::mem::replace(&mut response.body, Box::pin(futures_util::stream::empty()));
    response.body = Box::pin(futures_util::stream::iter(read).chain(rest));
    let text = String::from_utf8_lossy(&seen);
    let first = text.trim_start_matches('\u{feff}').trim_start();
    let line = first.lines().next().unwrap_or_default();
    ["event:", "data:", "id:", "retry:", ":"]
        .iter()
        .any(|field| line.starts_with(field))
}

/// An answer read whole, delivered as the events a stream of it would have
/// made: what is left of its provider's limits, its text, its tool calls, its
/// usage, and the answer last.
pub(crate) fn answered(mut result: InferenceResult) -> InferenceStream {
    use crate::contract::InferenceOutputItem;
    let mut events: Vec<Result<StreamEvent, ProviderError>> = Vec::new();
    let allowances = std::mem::take(&mut result.allowances);
    if !allowances.is_empty() {
        events.push(Ok(StreamEvent::Opened { allowances }));
    }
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

/// Run `response`'s body through `assembler` within `bounds`, sending what is
/// left of its provider's limits first, each stream event as it is made and the
/// answer last.
/// The body is read only as fast as the stream is; dropping the stream
/// stops the read, and so does `stop`. `finished` runs once the read has
/// ended, however it ended.
pub(crate) fn drive<A: Assembler>(
    response: StreamingResponse,
    mut assembler: A,
    bounds: StreamBounds,
    mut stop: tokio::sync::oneshot::Receiver<()>,
    finished: Box<dyn FnOnce() + Send>,
    reached: Option<oath_core::inference::PolicyTag>,
) -> InferenceStream {
    let (tx, rx) = tokio::sync::mpsc::channel(EVENTS_IN_FLIGHT);
    // The head has arrived: every bound counts from here.
    let head = tokio::time::Instant::now();
    let deadline = bounds.longest.map(|longest| head + longest);
    let allowances = crate::allowance::read(|name| response.header(name));
    tokio::spawn(async move {
        let finished = finished;
        let mut body = response.body;
        let mut reader = SseReader::holding(A::MOST);
        let mut read = 0_usize;
        // Whether any event, a keep-alive included, has arrived, and when
        // the last that carries the answer did (the head, before one).
        let mut heard = false;
        let mut answering = head;
        let send = |item: Result<StreamEvent, ProviderError>| {
            let tx = tx.clone();
            async move { tx.send(item).await.is_ok() }
        };
        let failed = |error: ProviderError| error.with_reached(reached);
        // Said as the call is taken: what is left when it ends is another's.
        if !allowances.is_empty() {
            send(Ok(StreamEvent::Opened { allowances })).await;
        }
        let outcome: Result<InferenceResult, ProviderError> = 'read: loop {
            // The nearer of the deadline and the bound now in force.
            let (bound, since, limit) = if heard {
                (StreamBound::Stall, answering, bounds.stall)
            } else {
                (StreamBound::FirstEvent, head, bounds.first_event)
            };
            let quiet_until = since + limit;
            let chunk = tokio::select! {
                chunk = tokio::time::timeout_at(
                    deadline.map_or(quiet_until, |deadline| deadline.min(quiet_until)),
                    body.next(),
                ) => chunk,
                _ = &mut stop => {
                    break 'read lost(
                        &mut assembler,
                        ProviderError::new(ErrorClass::Cancelled, "cancelled by the runtime"),
                    );
                }
            };
            let comments = reader.comments();
            let events = match chunk {
                Err(_) if deadline.is_none_or(|deadline| quiet_until < deadline) => {
                    let said = match bound {
                        StreamBound::FirstEvent => format!(
                            "the provider's stream sent nothing for {limit:?} after its response \
                             began, the bound on its first event"
                        ),
                        StreamBound::Stall => format!(
                            "the provider's stream sent nothing of its answer for {limit:?}, the \
                             bound between its answer's events; a comment or a ping does not count"
                        ),
                    };
                    break 'read lost(
                        &mut assembler,
                        ProviderError::new(ErrorClass::Timeout, said).with_stall(bound),
                    );
                }
                Err(_) => {
                    break 'read lost(
                        &mut assembler,
                        ProviderError::new(
                            ErrorClass::Timeout,
                            format!(
                                "the provider's stream was still going after {:?}, the longest \
                                 one may take",
                                bounds.longest.unwrap_or_default()
                            ),
                        ),
                    );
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
                            Err(error) => break 'read lost(&mut assembler, error),
                        }
                    }
                    if let Some(left) = assembler.goes_on() {
                        break 'read Ok(left);
                    }
                    break 'read assembler.ended();
                }
                Ok(Some(Err(error))) => {
                    break 'read lost(&mut assembler, crate::wire::transport_error(error));
                }
                Ok(Some(Ok(chunk))) => {
                    read += chunk.len();
                    if read > MAX_RESPONSE_BYTES {
                        break 'read lost(&mut assembler, too_large());
                    }
                    match reader.push(&chunk) {
                        Ok(events) => events,
                        Err(error) => break 'read lost(&mut assembler, error),
                    }
                }
            };
            heard |= !events.is_empty() || reader.comments() > comments;
            if events.iter().any(|event| !is_keep_alive(event)) {
                answering = tokio::time::Instant::now();
            }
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
                    Err(error) => break 'read lost(&mut assembler, error),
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

    fn untyped(chunks: &[&str], content_type: Option<&str>) -> StreamingResponse {
        let chunks: Vec<Result<Vec<u8>, crate::http::TransportError>> =
            chunks.iter().map(|c| Ok(c.as_bytes().to_vec())).collect();
        StreamingResponse {
            status: 200,
            headers: content_type
                .map(|kind| vec![("content-type".to_owned(), kind.to_owned())])
                .unwrap_or_default(),
            peer: None,
            body: Box::pin(futures_util::stream::iter(chunks)),
        }
    }

    async fn rest(response: StreamingResponse) -> String {
        use futures_util::StreamExt as _;
        let chunks: Vec<_> = response.body.collect().await;
        chunks
            .into_iter()
            .map(|c| String::from_utf8(c.unwrap()).unwrap())
            .collect()
    }

    // A ChatGPT plan's route streams with no content type (the first live
    // sign-in, 2026-11-12): a body that begins as events is read as a
    // stream, however its first line is split, and every byte is still read.
    #[tokio::test]
    async fn a_stream_with_no_content_type_is_read_as_events_and_loses_no_byte() {
        let body = [
            "ev",
            "ent: response.created\ndata: {}\n\n",
            "event: done\ndata: {}\n\n",
        ];
        let mut response = untyped(&body, None);
        assert!(is_event_stream(&mut response).await);
        assert_eq!(rest(response).await, body.concat());
        for start in [
            "data: {}\n",
            ": keep-alive\n",
            "id: 1\n",
            "retry: 10\n",
            "\u{feff}event: x\n",
        ] {
            let mut response = untyped(&[start], None);
            assert!(is_event_stream(&mut response).await, "{start:?}");
        }
    }

    #[tokio::test]
    async fn a_body_with_no_content_type_that_is_not_events_is_read_whole() {
        let body = ["{\"output\":", " []}"];
        let mut response = untyped(&body, None);
        assert!(!is_event_stream(&mut response).await);
        assert_eq!(rest(response).await, body.concat());
        let mut empty = untyped(&[], None);
        assert!(!is_event_stream(&mut empty).await);
    }

    #[tokio::test]
    async fn a_named_media_type_decides_without_reading_the_body() {
        let mut streamed = untyped(&["{}"], Some("text/event-stream; charset=utf-8"));
        assert!(is_event_stream(&mut streamed).await);
        let mut whole = untyped(&["event: x\n"], Some("application/json"));
        assert!(!is_event_stream(&mut whole).await);
        assert_eq!(rest(whole).await, "event: x\n");
    }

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
                    reasoning_state: None,
                    reasoning_carried: None,
                    reasoning_unkept: None,
                    learned: None,
                    unfinished: None,
                    allowances: Vec::new(),
                    reached: None,
                    found: None,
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

    /// The default bounds, but a stream's longest.
    fn within(longest: Duration) -> StreamBounds {
        StreamBounds {
            longest: Some(longest),
            ..StreamBounds::default()
        }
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
            within(Duration::from_secs(5)),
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
            within(Duration::from_secs(60)),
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
            within(Duration::from_millis(50)),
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
            within(Duration::from_secs(5)),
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
            within(Duration::from_secs(60)),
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

    /// A body that sends `chunks`, each after its wait, then never ends.
    fn paced(chunks: Vec<(Duration, &'static str)>) -> crate::http::BodyChunks {
        Box::pin(
            futures_util::stream::unfold(chunks.into_iter(), |mut chunks| async move {
                let (wait, chunk) = chunks.next()?;
                tokio::time::sleep(wait).await;
                Some((Ok(chunk.as_bytes().to_vec()), chunks))
            })
            .chain(futures_util::stream::pending()),
        )
    }

    async fn ended(
        body: crate::http::BodyChunks,
        bounds: StreamBounds,
    ) -> (Vec<String>, ProviderError) {
        let (_stop, stopped) = tokio::sync::oneshot::channel();
        let (_, on_finish) = flag();
        let mut stream = drive(response(body), Echo, bounds, stopped, on_finish, None);
        let mut texts = Vec::new();
        while let Some(event) = stream.next().await {
            match event {
                Ok(StreamEvent::TextDelta { text }) => texts.push(text),
                Ok(_) => {}
                Err(error) => return (texts, error),
            }
        }
        panic!("the stream ended without failing");
    }

    // A head and then nothing ends at the first-event bound, `TIMEOUT`, saying
    // which bound and after how long, long before the call's deadline. Time is
    // paused, so the test waits out no real minute.
    #[tokio::test(start_paused = true)]
    async fn a_head_then_nothing_ends_at_the_first_event_bound() {
        let began = tokio::time::Instant::now();
        let (texts, error) = ended(
            Box::pin(futures_util::stream::pending()),
            StreamBounds::default(),
        )
        .await;
        assert!(texts.is_empty());
        assert_eq!(error.class, ErrorClass::Timeout);
        assert_eq!(error.stalled, Some(StreamBound::FirstEvent));
        assert!(error.message.contains("60s"), "{}", error.message);
        assert_eq!(began.elapsed(), FIRST_EVENT);
        assert!(error.message.contains("first event"), "{}", error.message);
    }

    // A comment is the stream's first event, and neither a comment nor a `ping`
    // resets the bound between events of the answer: a stream of keep-alives
    // alone ends at the stall bound, counted from the head.
    #[tokio::test(start_paused = true)]
    async fn keep_alives_alone_end_at_the_stall_bound() {
        let began = tokio::time::Instant::now();
        let every = Duration::from_secs(30);
        let mut beats = Vec::new();
        for i in 0..40 {
            beats.push((
                every,
                if i % 2 == 0 {
                    ": keep-alive\n\n"
                } else {
                    "event: ping\ndata: {\"type\":\"ping\"}\n\n"
                },
            ));
        }
        let (texts, error) = ended(paced(beats), StreamBounds::default()).await;
        // The assembler is handed every ping, as an adapter is, which says
        // nothing of it; the comments never reach it.
        assert!(texts.iter().all(|text| text.contains("ping")), "{texts:?}");
        assert_eq!(error.stalled, Some(StreamBound::Stall));
        assert!(error.message.contains("300s"), "{}", error.message);
        assert_eq!(began.elapsed(), STALL);
    }

    // Text resets the stall bound, and a stall after it ends the stream there:
    // the text already sent was the stream's, never the answer, which never
    // came.
    #[tokio::test(start_paused = true)]
    async fn a_stall_after_text_ends_the_stream_and_its_text_is_no_answer() {
        let began = tokio::time::Instant::now();
        let bounds = StreamBounds {
            first_event: Duration::from_secs(5),
            stall: Duration::from_secs(20),
            ..StreamBounds::default()
        };
        let (texts, error) = ended(
            paced(vec![
                (Duration::from_secs(4), "data: one\n\n"),
                (Duration::from_secs(15), "data: two\n\n"),
                (Duration::from_secs(19), ": still here\n\n"),
            ]),
            bounds,
        )
        .await;
        assert_eq!(texts, ["one", "two"]);
        assert_eq!(error.class, ErrorClass::Timeout);
        assert_eq!(error.stalled, Some(StreamBound::Stall));
        assert!(error.message.contains("20s"), "{}", error.message);
        // The last of the answer at 19 seconds, then 20 seconds of nothing
        // but a comment.
        assert_eq!(began.elapsed(), Duration::from_secs(39));
    }

    // A stream that keeps answering is held to its deadline alone, which is no
    // stall and is retried as any timeout is.
    #[tokio::test(start_paused = true)]
    async fn a_stream_that_keeps_answering_meets_only_its_deadline() {
        let (_stop, stopped) = tokio::sync::oneshot::channel();
        let (_, on_finish) = flag();
        let body = futures_util::stream::unfold(0_u64, |n| async move {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Some((Ok(format!("data: {n}\n\n").into_bytes()), n + 1))
        });
        let began = tokio::time::Instant::now();
        let mut stream = drive(
            response(Box::pin(body)),
            Echo,
            within(Duration::from_secs(120)),
            stopped,
            on_finish,
            None,
        );
        let error = loop {
            match stream.next().await {
                Some(Err(error)) => break error,
                Some(Ok(_)) => {}
                None => panic!("the stream ended without failing"),
            }
        };
        assert_eq!(error.class, ErrorClass::Timeout);
        assert_eq!(error.stalled, None, "a deadline is not a stall");
        assert_eq!(began.elapsed(), Duration::from_secs(120));
    }

    // An answer that keeps coming is not ended for how long it takes: past ten
    // minutes, and on a server of one's own past any time at all.
    #[tokio::test(start_paused = true)]
    async fn an_answer_still_coming_is_not_ended_by_a_clock() {
        for (minutes, longest) in [(50, Some(LONGEST)), (300, None)] {
            let beats = (0..minutes)
                .map(|_| (Duration::from_secs(60), "data: more\n\n"))
                .chain([(Duration::from_secs(60), "data: end\n\n")])
                .collect();
            let (_stop, stopped) = tokio::sync::oneshot::channel();
            let (_, on_finish) = flag();
            let events: Vec<_> = drive(
                response(paced(beats)),
                Echo,
                StreamBounds {
                    longest,
                    ..StreamBounds::default()
                },
                stopped,
                on_finish,
                None,
            )
            .collect()
            .await;
            assert_eq!(events.len(), minutes + 1);
            assert!(matches!(events.last(), Some(Ok(StreamEvent::Completed(_)))));
        }
    }

    // A model that says nothing while it reasons is given longer the harder it
    // was asked to, unless its person said how long quiet may last.
    #[test]
    fn quiet_is_borne_longer_the_harder_a_silent_model_was_asked_to_think() {
        let at = |level| StreamBounds::default().silent_at(level).stall;
        assert_eq!(at(ReasoningIntensity::Off), STALL);
        assert_eq!(at(ReasoningIntensity::Medium), 2 * STALL);
        assert_eq!(at(ReasoningIntensity::High), 4 * STALL);
        assert_eq!(at(ReasoningIntensity::Max), LONGEST);
        let set = StreamBounds {
            stall: Duration::from_secs(90),
            stall_set: true,
            ..StreamBounds::default()
        };
        assert_eq!(set.silent_at(ReasoningIntensity::Max), set);
    }

    #[test]
    fn a_ping_is_a_keep_alive_by_its_name_or_its_type_and_nothing_else_is() {
        let event = |name: Option<&str>, data: &str| SseEvent {
            event: name.map(str::to_owned),
            data: data.to_owned(),
        };
        assert!(is_keep_alive(&event(Some("ping"), "{}")));
        assert!(is_keep_alive(&event(None, "{\"type\":\"ping\"}")));
        assert!(!is_keep_alive(&event(
            None,
            "{\"type\":\"text\",\"text\":\"ping\"}"
        )));
        assert!(!is_keep_alive(&event(Some("message_delta"), "{}")));
        assert!(!is_keep_alive(&event(None, "ping")));
    }

    #[test]
    fn an_event_that_never_ends_is_refused() {
        let mut reader = SseReader::default();
        let line = "x".repeat(MAX_EVENT_BYTES + 1);
        assert!(reader.push(format!("data: {line}").as_bytes()).is_err());
    }
}
