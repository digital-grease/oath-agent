//! OpenAI's connection: the Responses API over one connection kept for a turn.
//!
//! A turn's calls each begin with all that the one before them said. Over a request each says it
//! all again; over a connection, whose server remembers the last answer it gave there, each says
//! what is new and names that answer. Nothing it remembers is ever needed: what a call would have
//! said whole is always at hand, and is said whole wherever the server may not hold exactly what
//! precedes it.
//!
//! It is a transport (`OverConnection`): a call is posted as any is, the events that come back
//! are given as a stream's, and a refusal as a response's status, so an adapter reads both alike.
//! Where no connection can be had, the call goes as a request, as every call does for a while
//! after (`Rests`).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use http::header::{HeaderName, HeaderValue};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::time::Instant;

use crate::http::{HttpResponse, HttpTransport, Reach, StreamingResponse, TransportError};
use crate::socket::{Answered, Socket};

/// How long after a connection was lost, or could not be had, its deployment's calls go as
/// requests. **Provisional**: long enough that a network that breaks connections costs a turn one
/// call and not one in two, and short enough that a turn after it is spared them again.
const REST: Duration = Duration::from_secs(600);

/// How long a connection is kept, five minutes less than the hour its server keeps one, so that
/// none is ended by it part way through an answer. **Provisional.**
const KEPT_FOR: Duration = Duration::from_secs(55 * 60);

/// How long a connection may take to be made before the call goes as a request. **Provisional**:
/// one that is to come comes in a few hundred milliseconds.
const MADE_WITHIN: Duration = Duration::from_secs(10);

/// What a turn's calls to one provider share while it goes on: the connection they are made over
/// and what was last said on it. Held by the turn and by nothing else, so it ends with it.
#[derive(Clone, Default)]
pub struct Conversation(Arc<Mutex<Held>>);

#[derive(Default)]
struct Held {
    /// Each deployment's connection, by its name for it.
    lines: HashMap<String, Line>,
    /// What an answer of each deployment's said its server did with the pictures it was shown,
    /// which a request made after it says again, so that what the server kept of them is met.
    compression: HashMap<String, String>,
}

impl Conversation {
    fn held(&self) -> MutexGuard<'_, Held> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl fmt::Debug for Conversation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a conversation")
    }
}

impl PartialEq for Conversation {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// One connection, and what was last said on it.
struct Line {
    socket: Box<dyn Socket>,
    made: Instant,
    /// Whom it was made as: a hash of the headers that asked for it.
    asked_as: [u8; 32],
    /// Where it was let go to, and where it went.
    reach: Reach,
    peer: Option<std::net::SocketAddr>,
    last: Option<Last>,
}

/// The last answer given on a connection, which its server holds with all that preceded it.
struct Last {
    id: String,
    /// All that the call said, as if it had said it whole.
    input: Vec<Value>,
    /// What it was answered, as its server gave it.
    answer: Vec<Value>,
}

/// Whether a deployment's calls go as requests for now.
#[derive(Debug, Clone, Default)]
pub(crate) struct Rests(Arc<Mutex<Option<Instant>>>);

impl Rests {
    fn begin(&self) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now() + REST);
    }

    fn now(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some_and(|until| Instant::now() < until)
    }
}

/// The transport of one call that is made over its turn's connection.
#[derive(Debug)]
pub(crate) struct OverConnection<'a> {
    pub(crate) inner: &'a dyn HttpTransport,
    pub(crate) conversation: &'a Conversation,
    /// What the deployment's connection is kept by.
    pub(crate) name: String,
    pub(crate) rests: &'a Rests,
    /// How long the first event of an answer may take, once the call was sent.
    pub(crate) first_event: Duration,
}

/// How a call sent over a connection began to be answered.
enum Began {
    /// By an answer's first event, `text`.
    Answering { line: Line, text: String },
    /// By an error, before anything of an answer.
    Refused(StreamingResponse),
    /// By nothing this connection can do, before the server took the call: it goes as a request.
    Elsewhere,
}

#[async_trait::async_trait]
impl HttpTransport for OverConnection<'_> {
    async fn post(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        body: Vec<u8>,
        timeout: Duration,
        reach: Reach,
    ) -> Result<HttpResponse, TransportError> {
        self.inner.post(url, headers, body, timeout, reach).await
    }

    async fn post_streaming(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        body: Vec<u8>,
        timeout: Duration,
        reach: Reach,
    ) -> Result<StreamingResponse, TransportError> {
        let said = (!self.rests.now())
            .then(|| serde_json::from_slice::<Value>(&body).ok())
            .flatten()
            .and_then(|mut body| {
                let input = body["input"].take();
                let input = serde_json::from_value::<Vec<Value>>(input).ok()?;
                Some((body, input))
            });
        let Some((head, input)) = said else {
            return self.request(url, headers, body, timeout, reach).await;
        };
        let line = match self.line(url, &headers, timeout, reach).await {
            Some(line) => line,
            None => return self.request(url, headers, body, timeout, reach).await,
        };
        match self.begin(line, &head, &input, timeout).await? {
            Began::Answering { line, text } => Ok(StreamingResponse {
                status: 200,
                headers: vec![(
                    http::header::CONTENT_TYPE.to_string(),
                    "text/event-stream".to_owned(),
                )],
                peer: line.peer,
                body: Box::pin(futures_util::stream::unfold(
                    Some(Reading {
                        line,
                        first: Some(text),
                        input,
                        answer: BTreeMap::new(),
                        conversation: self.conversation.clone(),
                        name: self.name.clone(),
                        rests: self.rests.clone(),
                    }),
                    |reading| async move { reading?.next().await },
                )),
            }),
            Began::Refused(response) => Ok(response),
            Began::Elsewhere => self.request(url, headers, body, timeout, reach).await,
        }
    }
}

impl OverConnection<'_> {
    /// The call as a request, saying again what an earlier answer said of its pictures.
    async fn request(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        body: Vec<u8>,
        timeout: Duration,
        reach: Reach,
    ) -> Result<StreamingResponse, TransportError> {
        let compression = self
            .conversation
            .held()
            .compression
            .get(&self.name)
            .cloned();
        let body = match compression {
            Some(did) => match serde_json::from_slice::<Value>(&body) {
                Ok(mut said) => {
                    said["image"]["context_compression"] = Value::String(did);
                    serde_json::to_vec(&said).unwrap_or(body)
                }
                Err(_) => body,
            },
            None => body,
        };
        self.inner
            .post_streaming(url, headers, body, timeout, reach)
            .await
    }

    /// The turn's connection, as it stands or made now; none where none can be had, which lets
    /// the deployment's calls go as requests for a while.
    async fn line(
        &self,
        url: &str,
        headers: &[(HeaderName, HeaderValue)],
        timeout: Duration,
        reach: Reach,
    ) -> Option<Line> {
        let mut asked_as = Sha256::new();
        for (name, value) in headers {
            asked_as.update(name.as_str());
            asked_as.update([0]);
            asked_as.update(value.as_bytes());
            asked_as.update([0]);
        }
        let asked_as: [u8; 32] = asked_as.finalize().into();
        let kept = self.conversation.held().lines.remove(&self.name);
        if let Some(mut line) = kept
            && line.asked_as == asked_as
            // One let go further than this call may is made again, held to less.
            && line.reach == reach
            && line.made.elapsed() < KEPT_FOR
            && is_open(line.socket.as_mut()).await
        {
            return Some(line);
        }
        let headers = headers
            .iter()
            .filter(|(name, _)| *name != http::header::CONTENT_TYPE)
            .cloned()
            .collect();
        let made = self
            .inner
            .connect(url, headers, timeout.min(MADE_WITHIN), reach)
            .await;
        match made {
            Ok(Answered::Connected { socket, peer }) => Some(Line {
                socket,
                reach,
                peer,
                made: Instant::now(),
                asked_as,
                last: None,
            }),
            // Nothing was sent on it. What refuses it may take the request, which says why where
            // it does not.
            Ok(Answered::Refused(_)) | Err(_) => {
                self.rests.begin();
                None
            }
        }
    }

    /// Send the call on `line`, what is new of it alone where its server holds the rest, and
    /// wait for the first thing it is answered.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] where the connection is lost once the call was sent: it may
    /// have been taken, and billed.
    async fn begin(
        &self,
        mut line: Line,
        head: &Value,
        input: &[Value],
        timeout: Duration,
    ) -> Result<Began, TransportError> {
        loop {
            let last = line.last.take();
            let new = last
                .as_ref()
                .and_then(|last| Some((last.id.as_str(), since(last, input)?)));
            let continues = new.is_some();
            let mut said = head.clone();
            if let Some(said) = said.as_object_mut() {
                said.remove("stream");
                said.remove("background");
            }
            said["type"] = json!("response.create");
            said["input"] = match new {
                Some((id, new)) => {
                    said["previous_response_id"] = json!(id);
                    Value::Array(new)
                }
                None => Value::Array(input.to_vec()),
            };
            let lost = |why: String| {
                self.rests.begin();
                Err(TransportError::Interrupted(why))
            };
            match tokio::time::timeout(timeout, line.socket.send(said.to_string())).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => return lost(error.to_string()),
                Err(_) => {
                    self.rests.begin();
                    return Err(TransportError::Timeout(timeout));
                }
            }
            let begun = async {
                loop {
                    let text = line.socket.next().await?;
                    let event = match &text {
                        Ok(text) => serde_json::from_str::<Value>(text).unwrap_or_default(),
                        Err(_) => Value::Null,
                    };
                    // What a server says of itself first is neither an answer nor a refusal, as
                    // a ChatGPT plan's `codex.response.metadata`, which comes before either.
                    if text.is_err() || is_of_an_answer(&event) {
                        return Some((text, event));
                    }
                }
            };
            let (text, event) = match tokio::time::timeout(self.first_event, begun).await {
                Ok(Some((Ok(text), event))) => (text, event),
                Ok(Some((Err(error), _))) => return lost(error.to_string()),
                Ok(None) => {
                    return lost("the server ended the connection before it answered".to_owned());
                }
                Err(_) => {
                    self.rests.begin();
                    return Err(TransportError::Silent(self.first_event));
                }
            };
            if event["type"] != "error" {
                return Ok(Began::Answering { line, text });
            }
            // Not one of these took the call.
            match event["error"]["code"].as_str().unwrap_or_default() {
                // It no longer holds what it was to go on from: told whole, once.
                "previous_response_not_found" if continues => {}
                code if code.starts_with("websocket_") => return Ok(Began::Elsewhere),
                _ => {
                    // It goes on being spoken over, from nothing.
                    self.conversation
                        .held()
                        .lines
                        .insert(self.name.clone(), line);
                    return Ok(Began::Refused(refusal(&event)));
                }
            }
        }
    }
}

/// Whether `event` is an answer's, or an error in place of one.
fn is_of_an_answer(event: &Value) -> bool {
    let kind = event["type"].as_str().unwrap_or_default();
    kind == "error" || kind.starts_with("response.")
}

/// Whether nothing has ended `socket` since it was last read, what its server said meanwhile let
/// go.
async fn is_open(socket: &mut dyn Socket) -> bool {
    loop {
        match tokio::time::timeout(Duration::ZERO, socket.next()).await {
            Err(_) => return true,
            Ok(Some(Ok(_))) => {}
            Ok(None | Some(Err(_))) => return false,
        }
    }
}

/// `event`, an error in place of an answer, as a request would have been refused.
fn refusal(event: &Value) -> StreamingResponse {
    let status = event["status"]
        .as_u64()
        .and_then(|status| u16::try_from(status).ok())
        .filter(|status| (400..600).contains(status))
        .unwrap_or(400);
    let mut headers = vec![(
        http::header::CONTENT_TYPE.to_string(),
        "application/json".to_owned(),
    )];
    // Any it gives beside its error, as a request's refusal has its own.
    headers.extend(
        event["headers"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(name, value)| Some((name.to_lowercase(), value.as_str()?.to_owned()))),
    );
    HttpResponse {
        status,
        headers,
        body: json!({ "error": event["error"] }).to_string().into_bytes(),
        peer: None,
    }
    .into()
}

/// What `input` says after all that `last`'s server holds, each output named as that server
/// named the call it answers; none where the server may hold anything else.
fn since(last: &Last, input: &[Value]) -> Option<Vec<Value>> {
    let mut rest = input.strip_prefix(last.input.as_slice())?.iter();
    let mut calls: HashMap<&str, &str> = HashMap::new();
    for answered in &last.answer {
        let said = rest.next()?;
        if !same(answered, said) {
            return None;
        }
        if answered["type"] == "function_call" {
            calls.insert(said["call_id"].as_str()?, answered["call_id"].as_str()?);
        }
    }
    let new: Vec<Value> = rest
        .map(|item| {
            let mut item = item.clone();
            if item["type"] == "function_call_output" {
                let theirs = *calls.get(item["call_id"].as_str()?)?;
                item["call_id"] = json!(theirs);
            }
            Some(item)
        })
        .collect::<Option<_>>()?;
    (!new.is_empty()).then_some(new)
}

/// Whether `said`, an item of an answer as oath writes it back, is the one its server gave as
/// `answered`.
fn same(answered: &Value, said: &Value) -> bool {
    if answered["type"] != said["type"] {
        return false;
    }
    match answered["type"].as_str() {
        Some("reasoning") => {
            answered["id"] == said["id"]
                && answered["encrypted_content"] == said["encrypted_content"]
        }
        Some("message") => said["role"] == "assistant" && words(answered) == words(said),
        Some("function_call") => {
            let arguments = |item: &Value| {
                let text = item["arguments"].as_str().unwrap_or_default();
                serde_json::from_str::<Value>(text).unwrap_or_else(|_| json!(text))
            };
            answered["name"] == said["name"] && arguments(answered) == arguments(said)
        }
        _ => false,
    }
}

/// The words of a message.
fn words(message: &Value) -> Option<String> {
    message["content"]
        .as_array()?
        .iter()
        .map(|part| part["text"].as_str())
        .collect()
}

/// An answer as it comes over a connection.
struct Reading {
    line: Line,
    /// What was read before it was known to be an answer.
    first: Option<String>,
    /// All that the call said.
    input: Vec<Value>,
    /// Each item it was given whole, by its place.
    answer: BTreeMap<u64, Value>,
    conversation: Conversation,
    name: String,
    rests: Rests,
}

impl Reading {
    /// Its next event, as a stream has it; nothing after its last, or once the connection is
    /// lost. Given up part way, it ends the connection, and its server with it.
    async fn next(mut self) -> Option<(Result<Vec<u8>, TransportError>, Option<Self>)> {
        let text = match self.first.take() {
            Some(text) => text,
            None => match self.line.socket.next().await {
                Some(Ok(text)) => text,
                Some(Err(error)) => {
                    self.rests.begin();
                    return Some((Err(error), None));
                }
                None => {
                    self.rests.begin();
                    let why = "the server ended the connection part way through its answer";
                    return Some((Err(TransportError::Read(why.to_owned())), None));
                }
            },
        };
        // One event is one message; a line of it is a line of the event's.
        let mut chunk = String::with_capacity(text.len() + 16);
        for line in text.lines() {
            chunk.push_str("data: ");
            chunk.push_str(line);
            chunk.push('\n');
        }
        chunk.push('\n');
        let chunk = Ok(chunk.into_bytes());
        let mut event: Value = serde_json::from_str(&text).unwrap_or_default();
        match event["type"].as_str() {
            Some("response.output_item.done") => {
                let at = event["output_index"]
                    .as_u64()
                    .unwrap_or_else(|| self.answer.keys().next_back().map_or(0, |last| last + 1));
                self.answer.insert(at, event["item"].take());
            }
            Some(kind @ ("response.completed" | "response.incomplete" | "response.failed")) => {
                let whole = kind == "response.completed";
                self.over(event["response"].take(), whole);
                return Some((chunk, None));
            }
            // The connection may be past use.
            Some("error") => return Some((chunk, None)),
            _ => {}
        }
        Some((chunk, Some(self)))
    }

    /// The answer is over, `response` its last word: the connection is kept for the turn's next
    /// call, which goes on from it where it came `whole`.
    fn over(self, mut response: Value, whole: bool) {
        let Self {
            mut line,
            input,
            answer,
            conversation,
            name,
            ..
        } = self;
        let answer: Vec<Value> = if answer.is_empty() {
            serde_json::from_value(response["output"].take()).unwrap_or_default()
        } else {
            answer.into_values().collect()
        };
        line.last = response["id"].as_str().filter(|_| whole).map(|id| Last {
            id: id.to_owned(),
            input,
            answer,
        });
        let mut held = conversation.held();
        if let Some(did) = response["image"]["context_compression"].as_str() {
            held.compression.insert(name.clone(), did.to_owned());
        }
        held.lines.insert(name, line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(call_id: &str) -> Value {
        json!({ "type": "function_call_output", "call_id": call_id, "output": "done" })
    }

    fn call(call_id: &str, arguments: &str) -> Value {
        json!({ "type": "function_call", "call_id": call_id, "name": "exec",
                "arguments": arguments })
    }

    // What is new is what follows all the server holds, and only where it holds exactly what
    // precedes it: an opening that changed, a call written back otherwise, and a result of a call
    // it never made are each said whole.
    #[test]
    fn only_what_follows_exactly_what_the_server_holds_is_new() {
        let opening = json!({ "type": "message", "role": "user", "content": "build it" });
        let thought = json!({ "type": "reasoning", "id": "rs", "encrypted_content": "sealed" });
        let words = |text: &str| {
            json!({ "type": "message", "role": "assistant",
                    "content": [{ "type": "output_text", "text": text }] })
        };
        let last = Last {
            id: "resp".to_owned(),
            input: vec![opening.clone()],
            answer: vec![
                thought.clone(),
                words("on it"),
                call("theirs", "{\"argv\": [\"make\"]}"),
            ],
        };
        let mut said = vec![
            opening,
            thought,
            words("on it"),
            call("ours", "{\"argv\":[\"make\"]}"),
            output("ours"),
        ];
        assert_eq!(since(&last, &said), Some(vec![output("theirs")]));
        assert_eq!(since(&last, &said[..4]), None, "there is nothing new");
        for (at, other) in [
            (
                0,
                json!({ "type": "message", "role": "user", "content": "build that" }),
            ),
            (
                1,
                json!({ "type": "reasoning", "id": "rs", "encrypted_content": "another" }),
            ),
            (2, words("on it now")),
            (3, call("ours", "{\"argv\":[\"make\",\"-j\"]}")),
            (4, output("neither")),
        ] {
            let held = std::mem::replace(&mut said[at], other);
            assert_eq!(since(&last, &said), None, "{at}");
            said[at] = held;
        }
        // One left out, as what its model thought is for room, is not what the server holds.
        said.remove(1);
        assert_eq!(since(&last, &said), None);
    }

    /// A connection that is never spoken over, and says nothing.
    #[derive(Debug)]
    struct Quiet;

    #[async_trait::async_trait]
    impl Socket for Quiet {
        async fn send(&mut self, _: String) -> Result<(), TransportError> {
            Ok(())
        }

        async fn next(&mut self) -> Option<Result<String, TransportError>> {
            std::future::pending().await
        }
    }

    /// A transport that makes such connections, counting them by where each may go.
    #[derive(Debug, Default)]
    struct Makes(Mutex<Vec<Reach>>);

    #[async_trait::async_trait]
    impl HttpTransport for Makes {
        async fn post(
            &self,
            _: &str,
            _: Vec<(HeaderName, HeaderValue)>,
            _: Vec<u8>,
            _: Duration,
            _: Reach,
        ) -> Result<HttpResponse, TransportError> {
            Err(TransportError::Refused("no request".to_owned()))
        }

        async fn connect(
            &self,
            _: &str,
            _: Vec<(HeaderName, HeaderValue)>,
            _: Duration,
            reach: Reach,
        ) -> Result<Answered, TransportError> {
            self.0.lock().unwrap().push(reach);
            Ok(Answered::Connected {
                socket: Box::new(Quiet),
                peer: None,
            })
        }
    }

    // A connection that says nothing is given up on once an answer's first event is due, as a
    // stream is, and its deployment then rests from them; and one made to go anywhere is not
    // spoken over by a call that may not.
    #[tokio::test(start_paused = true)]
    async fn a_connection_is_held_to_what_a_request_is() {
        let (makes, conversation) = (Makes::default(), Conversation::default());
        let rests = Rests::default();
        let over = OverConnection {
            inner: &makes,
            conversation: &conversation,
            name: "one".to_owned(),
            rests: &rests,
            first_event: Duration::from_secs(60),
        };
        let long = Duration::from_secs(600);
        let line = over.line("url", &[], long, Reach::Anywhere).await.unwrap();
        conversation.held().lines.insert("one".to_owned(), line);
        let near = Reach::ThisNetwork { plain_http: false };
        for reach in [Reach::Anywhere, near] {
            let line = over.line("url", &[], long, reach).await.unwrap();
            conversation.held().lines.insert("one".to_owned(), line);
        }
        assert_eq!(*makes.0.lock().unwrap(), [Reach::Anywhere, near]);
        let began = Instant::now();
        let body = br#"{"input":[]}"#.to_vec();
        let given_up = over
            .post_streaming("url", Vec::new(), body, long, near)
            .await
            .unwrap_err();
        assert_eq!(given_up, TransportError::Silent(Duration::from_secs(60)));
        assert_eq!(began.elapsed().as_secs(), 60);
        assert!(rests.now());
    }
}
