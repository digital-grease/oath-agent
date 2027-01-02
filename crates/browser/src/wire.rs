//! A browser's own protocol, over the pipe it was started with.
//!
//! Chromium's DevTools protocol: each message is one JSON object ended by a zero
//! byte, a call with a number that its answer bears, and events that come as they
//! happen. Over a pipe no port is opened, so nothing but the host that started the
//! browser can speak to it.
//!
//! What it says is never trusted. A page shapes much of it, its titles, its logs and
//! its addresses, and a page that got the better of its browser could shape all of it.
//! So a message past [`MOST_BYTES`] is passed over, whoever waits for it told so, one
//! that is no message is dropped, and what listens is called where the reading is done
//! and must neither wait nor keep without bound.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{mpsc, oneshot};

/// The longest message taken. **Provisional**: a picture of a whole long page is the
/// longest there is, in base64.
pub const MOST_BYTES: usize = 128 << 20;

/// How long one answer is waited for where its caller names no time.
/// **Provisional**: a browser on a loaded machine answers in tens of milliseconds, and
/// one that takes this long is not answering.
pub const ANSWERED: Duration = Duration::from_secs(30);

/// Something that happened in the browser.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// The page, frame or worker it happened in, by its session; none where it is the
    /// browser's own.
    pub session: Option<String>,
    /// What happened, as the protocol names it: `Page.loadEventFired`.
    pub method: String,
    /// What is said of it.
    pub params: Value,
}

/// Why a call has no answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// The browser is gone, or what it said could not be followed.
    #[error("the browser has ended")]
    Ended,
    /// It has not answered.
    #[error("the browser did not answer {0} in time")]
    Slow(String),
    /// It answered that it would not.
    #[error("the browser refused {method}: {said}")]
    Refused {
        /// The call.
        method: String,
        /// Its number for why.
        code: i64,
        /// Its words for why.
        said: String,
    },
}

type Answer = Result<Value, (i64, String)>;

#[derive(Debug, Default)]
struct Waiting {
    /// Each call not yet answered; none once the browser is gone.
    calls: Option<HashMap<u64, oneshot::Sender<Answer>>>,
}

/// The conversation with one browser. Cloned, it is the same.
#[derive(Debug, Clone)]
pub struct Wire {
    next: Arc<AtomicU64>,
    waiting: Arc<Mutex<Waiting>>,
    saying: mpsc::UnboundedSender<Vec<u8>>,
}

impl Wire {
    /// Speak over `to` and listen on `from`, `heard` called with each event in the
    /// order they come, and the conversation itself, to answer one by. Must be called
    /// within a Tokio runtime.
    pub fn open(
        from: impl AsyncRead + Send + Unpin + 'static,
        to: impl AsyncWrite + Send + Unpin + 'static,
        heard: impl Fn(&Self, Event) + Send + 'static,
    ) -> Self {
        let (saying, said) = mpsc::unbounded_channel();
        let wire = Self {
            next: Arc::new(AtomicU64::new(1)),
            waiting: Arc::new(Mutex::new(Waiting {
                calls: Some(HashMap::new()),
            })),
            saying,
        };
        tokio::spawn(say(to, said));
        // The reader holds the conversation weakly, so that it ends with the last of
        // those who speak.
        let reading = wire.weak();
        tokio::spawn(async move {
            listen(from, &reading, heard).await;
            // Whoever waits is told, and whoever asks from here on.
            let calls = lock(&reading.waiting).calls.take();
            drop(calls);
        });
        wire
    }

    /// The same, held by one who does not keep it going.
    pub(crate) fn weak(&self) -> Listening {
        Listening {
            next: Arc::clone(&self.next),
            waiting: Arc::clone(&self.waiting),
            saying: self.saying.downgrade(),
        }
    }

    /// Whether the browser is gone.
    #[must_use]
    pub fn ended(&self) -> bool {
        lock(&self.waiting).calls.is_none()
    }

    /// Call `method` in `session`, waiting [`ANSWERED`] for its answer.
    ///
    /// # Errors
    ///
    /// Why there is none.
    pub async fn call(
        &self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, Fault> {
        self.call_within(session, method, params, ANSWERED).await
    }

    /// The same, waiting `within`.
    ///
    /// # Errors
    ///
    /// Why there is none.
    pub async fn call_within(
        &self,
        session: Option<&str>,
        method: &str,
        params: Value,
        within: Duration,
    ) -> Result<Value, Fault> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (answer, answered) = oneshot::channel();
        match lock(&self.waiting).calls.as_mut() {
            Some(calls) => calls.insert(id, answer),
            None => return Err(Fault::Ended),
        };
        // Its place is given up however this ends, a caller that went away included.
        let _place = Place {
            waiting: &self.waiting,
            id,
        };
        self.say(id, session, method, params)?;
        match tokio::time::timeout(within, answered).await {
            Err(_) => Err(Fault::Slow(method.to_owned())),
            Ok(Err(_)) => Err(Fault::Ended),
            Ok(Ok(Ok(result))) => Ok(result),
            Ok(Ok(Err((code, said)))) => Err(Fault::Refused {
                method: method.to_owned(),
                code,
                said,
            }),
        }
    }

    /// Call `method` in `session` and wait for nothing: what an event is answered
    /// with where it is heard. A browser that is gone hears nothing.
    pub fn tell(&self, session: Option<&str>, method: &str, params: Value) {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let _ = self.say(id, session, method, params);
    }

    fn say(
        &self,
        id: u64,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<(), Fault> {
        let mut message = json!({ "id": id, "method": method, "params": params });
        if let Some(session) = session {
            message["sessionId"] = session.into();
        }
        let mut bytes = message.to_string().into_bytes();
        bytes.push(0);
        self.saying.send(bytes).map_err(|_| Fault::Ended)
    }
}

/// The conversation as its reader holds it.
pub(crate) struct Listening {
    next: Arc<AtomicU64>,
    waiting: Arc<Mutex<Waiting>>,
    saying: mpsc::WeakUnboundedSender<Vec<u8>>,
}

impl Listening {
    pub(crate) fn wire(&self) -> Option<Wire> {
        Some(Wire {
            next: Arc::clone(&self.next),
            waiting: Arc::clone(&self.waiting),
            saying: self.saying.upgrade()?,
        })
    }
}

/// One call's place among those that wait.
struct Place<'a> {
    waiting: &'a Mutex<Waiting>,
    id: u64,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        if let Some(calls) = lock(self.waiting).calls.as_mut() {
            calls.remove(&self.id);
        }
    }
}

fn lock(waiting: &Mutex<Waiting>) -> std::sync::MutexGuard<'_, Waiting> {
    waiting.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn say(mut to: impl AsyncWrite + Unpin, mut said: mpsc::UnboundedReceiver<Vec<u8>>) {
    while let Some(message) = said.recv().await {
        if to.write_all(&message).await.is_err() || to.flush().await.is_err() {
            return;
        }
    }
    // Nobody speaks any more: its end of the pipe closed, the browser ends itself.
    let _ = to.shutdown().await;
}

async fn listen(mut from: impl AsyncRead + Unpin, to: &Listening, heard: impl Fn(&Wire, Event)) {
    let mut held: Vec<u8> = Vec::new();
    // Whether what comes now is the rest of something too large to be read, which is passed over.
    let mut passing = false;
    let mut chunk = vec![0u8; 64 << 10];
    loop {
        let read = match from.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(read) => read,
        };
        let mut new = &chunk[..read];
        while let Some(end) = new.iter().position(|byte| *byte == 0) {
            let rest = &new[..end];
            new = &new[end + 1..];
            if std::mem::take(&mut passing) {
                continue;
            }
            held.extend_from_slice(rest);
            let message = std::mem::take(&mut held);
            let Some(wire) = to.wire() else { return };
            take(&message, &wire, &heard);
        }
        if passing {
            continue;
        }
        if held.len() + new.len() > MOST_BYTES {
            passing = true;
            let Some(wire) = to.wire() else { return };
            too_much(&std::mem::take(&mut held), &wire);
            continue;
        }
        held.extend_from_slice(new);
    }
}

/// Tell whoever waits for the answer that `began` so that it is too large to be read, the
/// conversation going on without it.
fn too_much(began: &[u8], wire: &Wire) {
    let digits: String = (began.strip_prefix(b"{\"id\":").unwrap_or_default().iter())
        .map_while(|byte| byte.is_ascii_digit().then(|| char::from(*byte)))
        .collect();
    tracing::warn!("a browser said more at once than is read");
    let waits = digits.parse::<u64>().ok().and_then(|id| {
        let mut waiting = lock(&wire.waiting);
        waiting.calls.as_mut().and_then(|calls| calls.remove(&id))
    });
    if let Some(answer) = waits {
        let _ = answer.send(Err((
            0,
            "the page holds more than can be read at once".to_owned(),
        )));
    }
}

/// Take one message in: an answer to whoever waits for it, an event to who listens.
fn take(message: &[u8], wire: &Wire, heard: &impl Fn(&Wire, Event)) {
    let Ok(Value::Object(mut message)) = serde_json::from_slice(message) else {
        tracing::debug!(bytes = message.len(), "a browser said what is no message");
        return;
    };
    if let Some(id) = message.get("id").and_then(Value::as_u64) {
        let answer = lock(&wire.waiting)
            .calls
            .as_mut()
            .and_then(|calls| calls.remove(&id));
        let Some(answer) = answer else { return };
        let _ = answer.send(match message.remove("error") {
            Some(error) => Err((
                error["code"].as_i64().unwrap_or_default(),
                error["message"].as_str().unwrap_or_default().to_owned(),
            )),
            None => Ok(message.remove("result").unwrap_or_default()),
        });
    } else if let Some(Value::String(method)) = message.remove("method") {
        heard(
            wire,
            Event {
                session: message
                    .remove("sessionId")
                    .and_then(|session| session.as_str().map(ToOwned::to_owned)),
                method,
                params: message.remove("params").unwrap_or_default(),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A browser of the test's own: what it was told, and its end of the pipe to
    /// answer on.
    struct Browser {
        told: tokio::io::BufReader<tokio::io::DuplexStream>,
        says: tokio::io::DuplexStream,
    }

    fn browser(heard: impl Fn(&Wire, Event) + Send + 'static) -> (Wire, Browser) {
        let (hosts, browsers) = tokio::io::duplex(1 << 20);
        let (says, listened) = tokio::io::duplex(1 << 20);
        let wire = Wire::open(listened, hosts, heard);
        let told = tokio::io::BufReader::new(browsers);
        (wire, Browser { told, says })
    }

    impl Browser {
        async fn told(&mut self) -> Value {
            let mut bytes = Vec::new();
            tokio::io::AsyncBufReadExt::read_until(&mut self.told, 0, &mut bytes)
                .await
                .unwrap();
            bytes.pop();
            serde_json::from_slice(&bytes).unwrap()
        }

        async fn say(&mut self, text: &str) {
            self.says.write_all(text.as_bytes()).await.unwrap();
            self.says.write_all(b"\0").await.unwrap();
        }
    }

    // Two calls at once are each given their own answer, whatever order these come in,
    // and what the browser refuses is said in its words.
    #[tokio::test]
    async fn each_call_is_given_its_own_answer() {
        let (wire, mut browser) = browser(|_, _| {});
        let first = wire.call(None, "Browser.getVersion", json!({}));
        let second = wire.call(Some("page"), "Page.navigate", json!({ "url": "x" }));
        let answers = async {
            let (one, two) = (browser.told().await, browser.told().await);
            assert_eq!(one["method"], "Browser.getVersion");
            assert_eq!(one.get("sessionId"), None);
            assert_eq!(two["sessionId"], "page");
            let refused = json!({ "id": two["id"], "error": { "code": -32000, "message": "no" } });
            browser.say(&refused.to_string()).await;
            browser.say("what is this").await;
            browser
                .say(&json!({ "id": one["id"], "result": { "product": "a" } }).to_string())
                .await;
        };
        let (first, second, ()) = tokio::join!(first, second, answers);
        assert_eq!(first.unwrap()["product"], "a");
        assert_eq!(
            second.unwrap_err(),
            Fault::Refused {
                method: "Page.navigate".into(),
                code: -32000,
                said: "no".into()
            }
        );
    }

    // An answer larger than is read is said to be so to whoever waits for it, and what comes after
    // is heard: a page of a great many rows is not the end of its browser.
    #[tokio::test]
    async fn an_answer_too_large_to_be_read_ends_nothing() {
        let (wire, mut browser) = browser(|_, _| {});
        let asks = async {
            let large = wire.call(None, "Accessibility.getFullAXTree", json!({}));
            let large = large.await.unwrap_err();
            let next = wire.call(None, "Browser.getVersion", json!({})).await;
            (large, next)
        };
        let answers = async {
            let id = browser.told().await["id"].clone();
            let began = format!("{{\"id\":{id},\"result\":{{\"nodes\":\"");
            browser.says.write_all(began.as_bytes()).await.unwrap();
            let part = vec![b'x'; 1 << 20];
            for _ in 0..=MOST_BYTES >> 20 {
                browser.says.write_all(&part).await.unwrap();
            }
            browser.say("\"}}").await;
            let id = browser.told().await["id"].clone();
            browser
                .say(&json!({ "id": id, "result": { "product": "a" } }).to_string())
                .await;
        };
        let ((large, next), ()) = tokio::join!(asks, answers);
        assert!(
            matches!(&large, Fault::Refused { said, .. } if said.contains("more than can be read")),
            "{large:?}"
        );
        assert_eq!(next.unwrap()["product"], "a");
    }

    // What happens is heard in its order, and can be answered where it is heard.
    #[tokio::test]
    async fn what_happens_is_heard_in_order_and_answered_there() {
        let (events, mut heard) = mpsc::unbounded_channel();
        let (_wire, mut browser) = browser(move |wire, event| {
            if event.method == "Fetch.requestPaused" {
                wire.tell(
                    event.session.as_deref(),
                    "Fetch.failRequest",
                    json!({ "requestId": event.params["requestId"] }),
                );
            }
            events.send(event).unwrap();
        });
        browser.say(r#"{"method":"Page.one","params":{}}"#).await;
        browser
            .say(r#"{"method":"Fetch.requestPaused","sessionId":"s","params":{"requestId":"r"}}"#)
            .await;
        assert_eq!(heard.recv().await.unwrap().method, "Page.one");
        assert_eq!(heard.recv().await.unwrap().session.as_deref(), Some("s"));
        let told = browser.told().await;
        assert_eq!(told["method"], "Fetch.failRequest");
        assert_eq!(told["params"]["requestId"], "r");
    }

    // One that does not answer is given up on, and one that is gone is said to be, to
    // who waits and to who asks after.
    #[tokio::test(start_paused = true)]
    async fn a_browser_that_is_gone_answers_nobody_and_keeps_nobody_waiting() {
        let (wire, browser) = browser(|_, _| {});
        let slow = wire
            .call_within(None, "Page.enable", json!({}), Duration::from_secs(1))
            .await;
        assert_eq!(slow, Err(Fault::Slow("Page.enable".into())));
        assert_eq!(lock(&wire.waiting).calls.as_ref().unwrap().len(), 0);
        let waiting = wire.call(None, "Page.enable", json!({}));
        let (gone, ()) = tokio::join!(waiting, async {
            tokio::task::yield_now().await;
            drop(browser);
        });
        assert_eq!(gone, Err(Fault::Ended));
        assert!(wire.ended());
        assert_eq!(
            wire.call(None, "Page.enable", json!({})).await,
            Err(Fault::Ended)
        );
    }

    // Once nobody speaks to it any more, its pipe is closed, which ends it.
    #[tokio::test]
    async fn letting_go_of_the_conversation_ends_the_browser() {
        let (wire, mut browser) = browser(|_, _| {});
        drop(wire);
        let mut rest = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut browser.told, &mut rest)
            .await
            .unwrap();
        assert!(rest.is_empty());
    }
}
