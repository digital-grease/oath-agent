//! This host as a server of tools, to an agent program it runs.
//!
//! The other way round from the rest of this module, and as much a boundary:
//! what a program asks for by name is handed to [`Tools`], which is this
//! host's own, and what that answers is put in the protocol's words. Tools
//! alone are offered, no resources, no prompts, nothing the server could ask of
//! the program; one connection is one program's, and what may be done over it
//! is decided by who made it, never by anything said on it.
//!
//! # A call that takes long
//!
//! A command runs as long as it runs, and a question waits as long as its
//! person takes. So calls are answered as each ends, many at once, and a
//! program that asked to be told of progress is told every so often that its
//! call is still being worked on, which is what the protocol gives a client to
//! put off giving up by.
//!
//! # Ending
//!
//! The protocol's cancellation stops that call. The connection ending, which is
//! how a program that is done with a server says so and how one that died says
//! it too, stops them all: what was run for it has nobody to be told.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::sync::watch;

use super::jsonrpc::{METHOD_NOT_FOUND, McpError};

/// The protocol revisions spoken, the latest first. What is used of the
/// protocol here is the same in each.
pub const REVISIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// The most answers written for a program and not yet taken by it.
/// **Provisional**: one that reads takes each as it comes.
const MAX_UNTAKEN: usize = 256;

/// The most calls one connection has open. **Provisional**: a program and its
/// helpers ask for a few at once; past it one is told to wait its turn.
pub const MAX_OPEN_CALLS: usize = 32;

/// How often a call still being worked on says so. **Provisional**: well inside
/// the minute the protocol's own clients wait by default.
const STILL_WORKING: Duration = Duration::from_secs(15);

/// JSON-RPC's code for what is not JSON.
const PARSE_ERROR: i64 = -32700;
/// Its code for what is not a request.
const INVALID_REQUEST: i64 = -32600;
/// Its code for parameters that will not do, a tool nobody offers among them.
const INVALID_PARAMS: i64 = -32602;

/// One tool as a program is told of it.
#[derive(Debug, Clone, PartialEq)]
pub struct OfferedTool {
    /// Its name, of letters, digits, `_` and `-`.
    pub name: String,
    /// What it does, for the program's model to choose it by.
    pub description: String,
    /// The schema of its arguments.
    pub input_schema: Value,
    /// Whether it changes nothing.
    pub read_only: bool,
}

/// What a call came to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answered {
    /// What the program's model reads.
    pub text: String,
    /// Images that go with it, each with its media type.
    pub images: Vec<(String, Arc<[u8]>)>,
    /// Whether it failed or was refused, as `text` says.
    pub failed: bool,
}

impl Answered {
    /// A call that failed, and why.
    #[must_use]
    pub fn failed(why: impl Into<String>) -> Self {
        Self {
            text: why.into(),
            failed: true,
            ..Self::default()
        }
    }
}

/// The tools one program is given.
#[async_trait]
pub trait Tools: Send + Sync + 'static {
    /// Those it is offered.
    fn offered(&self) -> Vec<OfferedTool>;

    /// Carry out one call of a tool it is offered, stopping early once `stop`
    /// is true.
    async fn call(&self, name: &str, arguments: Value, stop: watch::Receiver<bool>) -> Answered;
}

/// The calls open on one connection, each by its request's identity as sent.
type Open = Arc<Mutex<HashMap<String, watch::Sender<bool>>>>;

/// Serve `tools` to the program at the other end of `from` and `to` until it
/// says no more, and return once every call it had open has ended.
///
/// # Errors
///
/// Returns why the connection could not go on: a line past the bound, or one
/// that could not be read. Its calls are stopped all the same.
pub async fn serve<R, W>(from: R, to: W, tools: Arc<dyn Tools>) -> Result<(), McpError>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut from = BufReader::new(from);
    // One writer for every call's answer, so none is written into another. What
    // waits to be written is bounded: a program that takes no answer is not
    // heard either.
    let (say, mut said) = tokio::sync::mpsc::channel::<Value>(MAX_UNTAKEN);
    let writing = tokio::spawn(async move {
        let mut to = to;
        while let Some(message) = said.recv().await {
            let mut line = message.to_string().into_bytes();
            line.push(b'\n');
            if to.write_all(&line).await.is_err() || to.flush().await.is_err() {
                break;
            }
        }
        let _ = to.shutdown().await;
    });
    let connection = Connection {
        tools,
        say,
        open: Open::default(),
    };
    let mut calls = tokio::task::JoinSet::new();
    let ended = loop {
        let line = match super::stdio::read_line(&mut from).await {
            Ok(line) => line,
            // The program is done, or gone.
            Err(McpError::Transport(_)) => break Ok(()),
            Err(error) => break Err(error),
        };
        while calls.try_join_next().is_some() {}
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match serde_json::from_slice::<Value>(&line) {
            // Several at once, which one revision allowed.
            Ok(Value::Array(messages)) => {
                for message in messages {
                    connection.take(message, &mut calls).await;
                }
            }
            Ok(message) => connection.take(message, &mut calls).await,
            Err(_) => {
                connection
                    .refuse(&Value::Null, PARSE_ERROR, "not JSON")
                    .await
            }
        }
    };
    for stop in lock(&connection.open).values() {
        let _ = stop.send(true);
    }
    while calls.join_next().await.is_some() {}
    drop(connection);
    let _ = writing.await;
    ended
}

struct Connection {
    tools: Arc<dyn Tools>,
    say: tokio::sync::mpsc::Sender<Value>,
    open: Open,
}

impl Connection {
    async fn answer(&self, id: &Value, result: &Value) {
        let _ = self
            .say
            .send(json!({"jsonrpc": "2.0", "id": id, "result": result}))
            .await;
    }

    async fn refuse(&self, id: &Value, code: i64, message: &str) {
        let refused = json!({
            "jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}
        });
        let _ = self.say.send(refused).await;
    }

    /// Take one message: answer it, begin its call, or pass over it.
    async fn take(&self, message: Value, calls: &mut tokio::task::JoinSet<()>) {
        let id = message.get("id").cloned();
        let method = message.get("method").and_then(Value::as_str);
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        let (id, method) = match (id, method) {
            (Some(id), Some(method)) if id.is_string() || id.is_number() => (id, method),
            // Told of something: only a call given up on matters here.
            (None, Some("notifications/cancelled")) => {
                if let Some(call) = params.get("requestId")
                    && let Some(stop) = lock(&self.open).get(&call.to_string())
                {
                    let _ = stop.send(true);
                }
                return;
            }
            // Any other notice, and an answer to a question never asked.
            (None, Some(_)) => return,
            (Some(_), None) if message.get("result").or(message.get("error")).is_some() => return,
            (id, _) => {
                self.refuse(&id.unwrap_or(Value::Null), INVALID_REQUEST, "not a request")
                    .await;
                return;
            }
        };
        match method {
            "initialize" => self.answer(&id, &initialized(&params)).await,
            "ping" => self.answer(&id, &json!({})).await,
            "tools/list" => {
                let tools: Vec<Value> = self.tools.offered().iter().map(described).collect();
                self.answer(&id, &json!({ "tools": tools })).await;
            }
            "tools/call" => self.call(id, &params, calls).await,
            _ => {
                self.refuse(&id, METHOD_NOT_FOUND, "this server has no such method")
                    .await
            }
        }
    }

    async fn call(&self, id: Value, params: &Value, calls: &mut tokio::task::JoinSet<()>) {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if !self.tools.offered().iter().any(|tool| tool.name == name) {
            self.refuse(&id, INVALID_PARAMS, "this server offers no such tool")
                .await;
            return;
        }
        let key = id.to_string();
        let (stop, stopped) = watch::channel(false);
        let refused = {
            let mut open = lock(&self.open);
            if open.contains_key(&key) {
                Some(None)
            } else if open.len() >= MAX_OPEN_CALLS {
                Some(Some(format!(
                    "{MAX_OPEN_CALLS} calls are already being worked on; ask again once one of \
                     them has ended"
                )))
            } else {
                open.insert(key.clone(), stop);
                None
            }
        };
        match refused {
            None => {}
            Some(None) => {
                let why = "a call of that id is still open";
                return self.refuse(&id, INVALID_REQUEST, why).await;
            }
            Some(Some(why)) => return self.answer(&id, &result(&Answered::failed(why))).await,
        }
        let arguments = params
            .get("arguments")
            .filter(|arguments| !arguments.is_null())
            .cloned()
            .unwrap_or_else(|| json!({}));
        let progress = params
            .get("_meta")
            .and_then(|meta| meta.get("progressToken"))
            .cloned();
        let (tools, say, open) = (
            Arc::clone(&self.tools),
            self.say.clone(),
            Arc::clone(&self.open),
        );
        calls.spawn(async move {
            let given_up = stopped.clone();
            let working = tools.call(&name, arguments, stopped);
            tokio::pin!(working);
            let mut told = 0u64;
            let answered = loop {
                tokio::select! {
                    answered = &mut working => break answered,
                    () = tokio::time::sleep(STILL_WORKING) => {
                        let Some(token) = &progress else { continue };
                        told += 1;
                        let _ = say.send(json!({
                            "jsonrpc": "2.0", "method": "notifications/progress",
                            "params": {"progressToken": token, "progress": told},
                        })).await;
                    }
                }
            };
            lock(&open).remove(&key);
            // One it gave up on is not answered.
            if !*given_up.borrow() {
                let _ = say
                    .send(json!({
                        "jsonrpc": "2.0", "id": id, "result": result(&answered),
                    }))
                    .await;
            }
        });
    }
}

/// The answer to a program that introduces itself: the revision it asked for,
/// where it is one spoken here, and otherwise the latest that is.
fn initialized(params: &Value) -> Value {
    let asked = params.get("protocolVersion").and_then(Value::as_str);
    let revision = REVISIONS
        .into_iter()
        .find(|revision| asked == Some(revision))
        .unwrap_or(REVISIONS[0]);
    json!({
        "protocolVersion": revision,
        "capabilities": {"tools": {"listChanged": false}},
        "serverInfo": {"name": "oath", "version": env!("CARGO_PKG_VERSION")},
    })
}

fn described(tool: &OfferedTool) -> Value {
    json!({
        "name": tool.name,
        "description": tool.description,
        "inputSchema": tool.input_schema,
        "annotations": {"readOnlyHint": tool.read_only},
    })
}

fn result(answered: &Answered) -> Value {
    let mut content = vec![json!({"type": "text", "text": answered.text})];
    content.extend(answered.images.iter().map(|(media_type, bytes)| {
        json!({
            "type": "image",
            "mimeType": media_type,
            "data": crate::encoding::encode_base64(bytes),
        })
    }));
    json!({"content": content, "isError": answered.failed})
}

fn lock<T>(held: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt as _, DuplexStream};

    /// Two tools: one that says what it was given, and one that works until it
    /// is stopped, counting how often it was.
    #[derive(Default)]
    struct Two {
        stopped: Mutex<usize>,
    }

    #[async_trait]
    impl Tools for Two {
        fn offered(&self) -> Vec<OfferedTool> {
            ["say", "work"]
                .map(|name| OfferedTool {
                    name: name.into(),
                    description: format!("{name}s"),
                    input_schema: json!({"type": "object"}),
                    read_only: name == "say",
                })
                .to_vec()
        }

        async fn call(
            &self,
            name: &str,
            arguments: Value,
            mut stop: watch::Receiver<bool>,
        ) -> Answered {
            if name == "say" {
                return Answered {
                    text: arguments.to_string(),
                    images: vec![("image/png".into(), Arc::from(&b"\x89PNG"[..]))],
                    failed: false,
                };
            }
            let _ = stop.wait_for(|stop| *stop).await;
            *lock(&self.stopped) += 1;
            Answered::failed("stopped")
        }
    }

    struct Talk {
        to: tokio::io::WriteHalf<DuplexStream>,
        from: BufReader<tokio::io::ReadHalf<DuplexStream>>,
        tools: Arc<Two>,
        serving: tokio::task::JoinHandle<Result<(), McpError>>,
    }

    impl Talk {
        fn new() -> Self {
            let (ours, theirs) = tokio::io::duplex(1 << 16);
            let tools = Arc::new(Two::default());
            let (from, to) = tokio::io::split(theirs);
            let serving = tokio::spawn(serve(from, to, Arc::clone(&tools) as Arc<dyn Tools>));
            let (from, to) = tokio::io::split(ours);
            Self {
                to,
                from: BufReader::new(from),
                tools,
                serving,
            }
        }

        async fn send(&mut self, line: &str) {
            self.to
                .write_all(format!("{line}\n").as_bytes())
                .await
                .unwrap();
        }

        async fn hear(&mut self) -> Value {
            let mut line = String::new();
            self.from.read_line(&mut line).await.unwrap();
            serde_json::from_str(&line).unwrap()
        }

        async fn ask(&mut self, id: u64, method: &str, params: Value) -> Value {
            self.send(
                &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
                    .to_string(),
            )
            .await;
            let answer = self.hear().await;
            assert_eq!(answer["id"], id, "{answer}");
            answer
        }
    }

    // As a program's client opens a server, in the order seen of one: a
    // question it falls back from, its introduction, a notice, its list.
    #[tokio::test]
    async fn a_program_opens_it_lists_its_tools_and_calls_one() {
        let mut talk = Talk::new();
        let unknown = talk.ask(1, "server/discover", json!({})).await;
        assert_eq!(unknown["error"]["code"], METHOD_NOT_FOUND);
        for (asked, answered) in [
            ("2025-11-25", "2025-11-25"),
            ("2024-11-05", "2024-11-05"),
            ("2031-01-01", REVISIONS[0]),
        ] {
            let opened = talk
                .ask(2, "initialize", json!({"protocolVersion": asked}))
                .await;
            assert_eq!(opened["result"]["protocolVersion"], answered);
            assert_eq!(
                opened["result"]["capabilities"],
                json!({"tools": {"listChanged": false}})
            );
        }
        talk.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await;
        let listed = talk.ask(3, "tools/list", json!({})).await;
        let tools = listed["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0]["name"], "say");
        assert_eq!(tools[0]["annotations"]["readOnlyHint"], true);
        assert_eq!(tools[1]["annotations"]["readOnlyHint"], false);

        let called = talk
            .ask(
                4,
                "tools/call",
                json!({"name": "say", "arguments": {"a": 1}}),
            )
            .await;
        assert_eq!(
            called["result"],
            json!({"isError": false, "content": [
                {"type": "text", "text": "{\"a\":1}"},
                {"type": "image", "mimeType": "image/png", "data": "iVBORw=="},
            ]})
        );
        assert_eq!(
            talk.ask(5, "tools/call", json!({"name": "rm"})).await["error"]["code"],
            INVALID_PARAMS
        );
    }

    // A call that takes long holds up nothing else, and one given up on is
    // stopped and not answered.
    #[tokio::test]
    async fn a_long_call_holds_up_no_other_and_stops_when_given_up_on() {
        let mut talk = Talk::new();
        let work = |id: Value| {
            json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "work"}})
                .to_string()
        };
        talk.send(&work(json!(1))).await;
        // An id that is a word is another than the number it looks like.
        talk.send(&work(json!("1"))).await;
        talk.send(&work(json!(1))).await;
        let twice = talk.hear().await;
        assert_eq!(twice["error"]["code"], INVALID_REQUEST, "{twice}");
        assert_eq!(talk.ask(2, "ping", json!({})).await["result"], json!({}));
        talk.send(
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#,
        )
        .await;
        while *lock(&talk.tools.stopped) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(talk.ask(3, "ping", json!({})).await["result"], json!({}));
        assert_eq!(*lock(&talk.tools.stopped), 1, "the other goes on");

        // The program gone, the other is stopped too, before serving ends.
        drop(talk.to);
        drop(talk.from);
        talk.serving.await.unwrap().unwrap();
        assert_eq!(*lock(&talk.tools.stopped), 2);
    }

    // A call still being worked on says so to a program that asked to be told,
    // so that it does not give up on it.
    #[tokio::test(start_paused = true)]
    async fn a_program_that_asks_is_told_its_call_is_still_worked_on() {
        let mut talk = Talk::new();
        talk.send(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"work","_meta":{"progressToken":"p"}}}"#,
        )
        .await;
        for told in 1..=3 {
            let heard = talk.hear().await;
            assert_eq!(heard["method"], "notifications/progress");
            assert_eq!(
                heard["params"],
                json!({"progressToken": "p", "progress": told})
            );
        }
    }

    // What is not the protocol is answered as such and ends nothing, but for a
    // line without end, which ends the connection.
    #[tokio::test]
    async fn nonsense_is_refused_and_a_line_without_end_ends_it() {
        let mut talk = Talk::new();
        talk.send("{").await;
        assert_eq!(talk.hear().await["error"]["code"], PARSE_ERROR);
        talk.send(r#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#)
            .await;
        assert_eq!(talk.hear().await["error"]["code"], INVALID_REQUEST);
        talk.send(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"ping"}]"#)
            .await;
        assert_eq!(talk.hear().await["id"], 1);
        assert_eq!(talk.hear().await["id"], 2);
        for id in 0..=MAX_OPEN_CALLS {
            talk.send(
                &json!({"jsonrpc": "2.0", "id": format!("w{id}"), "method": "tools/call",
                        "params": {"name": "work"}})
                .to_string(),
            )
            .await;
        }
        let refused = talk.hear().await;
        assert_eq!(refused["id"], format!("w{MAX_OPEN_CALLS}"));
        assert_eq!(refused["result"]["isError"], true);

        let endless = vec![b'a'; super::super::stdio::MAX_LINE_BYTES + 2];
        let _ = talk.to.write_all(&endless).await;
        assert_eq!(
            talk.serving.await.unwrap().unwrap_err(),
            McpError::TooLarge("a line")
        );
        assert_eq!(*lock(&talk.tools.stopped), MAX_OPEN_CALLS);
    }

    // One that asks without end and takes no answer is not heard past a bound.
    #[tokio::test]
    async fn a_program_that_takes_no_answer_is_not_heard_without_end() {
        const ASKED: usize = 20_000;
        let Talk {
            mut to, mut from, ..
        } = Talk::new();
        let said = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&said);
        let asking = tokio::spawn(async move {
            for id in 0..ASKED {
                let ask = json!({"jsonrpc": "2.0", "id": id, "method": "ping"});
                to.write_all(format!("{ask}\n").as_bytes()).await.unwrap();
                count.store(id + 1, std::sync::atomic::Ordering::SeqCst);
            }
            to
        });
        let heard = || said.load(std::sync::atomic::Ordering::SeqCst);
        let mut before = usize::MAX;
        while heard() != before {
            before = heard();
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(before < ASKED, "all {before} were taken");
        let mut line = String::new();
        for id in 0..ASKED {
            line.clear();
            from.read_line(&mut line).await.unwrap();
            let answer: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(answer["id"], id);
        }
        asking.await.unwrap();
    }
}
