//! A live Chat Completions deployment's answers the loop cannot take as
//! they came, end to end through the configured adapter: a prompt the server
//! cut short without saying so, a stream that stalls on every attempt, and an
//! answer cut off whose text and note a model is shown.
//!
//! Each deployment is a server on a loopback port that writes its answer
//! as the test says; no network, no credential, and no bound waited out
//! past a second, the stream's bounds declared at their least in
//! `models.toml`.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oath_core::event::{DomainEvent, EventEnvelope, TransientEvent};
use oath_core::ids::{InvocationId, SessionId};
use oath_core::inference::{InvocationStatus, RetryReason};
use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// How a server answers one request.
pub(crate) enum Reply {
    /// A whole answer, as JSON.
    Whole(Value),
    /// A stream's head, these events, then nothing more, the connection
    /// held open: a server that went quiet.
    Stall(Vec<Value>),
}

/// A server, and every body it was sent.
pub(crate) struct Server {
    pub(crate) url: String,
    bodies: Arc<Mutex<Vec<Value>>>,
}

impl Server {
    pub(crate) fn bodies(&self) -> Vec<Value> {
        self.bodies.lock().unwrap().clone()
    }
}

/// A Chat Completions server answering its `n`th request, counting from
/// zero, as `reply` says of it and its body.
pub(crate) async fn serve(
    reply: impl Fn(usize, &Value) -> Reply + Send + Sync + 'static,
) -> Server {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().unwrap()
    );
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&bodies);
    let reply = Arc::new(reply);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            let reply = Arc::clone(&reply);
            tokio::spawn(async move {
                let Some(body) = read_body(&mut socket).await else {
                    return;
                };
                let sent: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                let index = {
                    let mut log = log.lock().unwrap();
                    log.push(sent.clone());
                    log.len() - 1
                };
                match reply(index, &sent) {
                    Reply::Whole(answer) => {
                        let answer = answer.to_string();
                        let response = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                             content-length: {}\r\nconnection: close\r\n\r\n{answer}",
                            answer.len()
                        );
                        let _ = socket.write_all(response.as_bytes()).await;
                        let _ = socket.shutdown().await;
                    }
                    Reply::Stall(events) => {
                        let mut out = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                                       connection: close\r\n\r\n"
                            .to_owned();
                        for event in events {
                            out.push_str(&format!("data: {event}\n\n"));
                        }
                        let _ = socket.write_all(out.as_bytes()).await;
                        let _ = socket.flush().await;
                        let mut sink = [0u8; 256];
                        while socket.read(&mut sink).await.is_ok_and(|n| n > 0) {}
                    }
                }
            });
        }
    });
    Server { url, bodies }
}

async fn read_body(socket: &mut tokio::net::TcpStream) -> Option<String> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 16384];
    loop {
        let n = socket.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&chunk[..n]);
        let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&raw[..end]).to_lowercase();
        let length = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:").map(str::trim))
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        if raw.len() >= end + 4 + length {
            return Some(String::from_utf8_lossy(&raw[end + 4..end + 4 + length]).into_owned());
        }
    }
}

/// A whole Chat Completions answer of `message`, finishing for `finish`,
/// reporting `prompt_tokens` where it says.
pub(crate) fn whole(message: Value, finish: &str, prompt_tokens: Option<u64>) -> Value {
    let mut answer = json!({
        "id": "chatcmpl-answers",
        "object": "chat.completion",
        "choices": [{ "index": 0, "message": message, "finish_reason": finish }],
    });
    if let Some(prompt) = prompt_tokens {
        answer["usage"] = json!({ "prompt_tokens": prompt, "completion_tokens": 5 });
    }
    answer
}

pub(crate) fn said(text: &str) -> Value {
    whole(
        json!({ "role": "assistant", "content": text }),
        "stop",
        None,
    )
}

/// A lab: a workspace, a store, and the person's `models.toml`.
struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace/src")).unwrap();
        std::fs::write(dir.path().join("workspace/src/lib.rs"), "pub fn one() {}\n").unwrap();
        std::fs::create_dir_all(dir.path().join("config")).unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    /// Declare `deployments`, each a name, its server, its model's quality
    /// and lines of its own, in the person's `models.toml`: the higher
    /// quality preferred.
    fn declare(&self, deployments: &[(&str, &Server, u32, &str)]) {
        let mut text = "schema_version = 1\n".to_owned();
        for (name, server, quality, extra) in deployments {
            text.push_str(&format!(
                "[models.{name}]\nfamily = \"{name}\"\nversion = \"1\"\n\
                 context_limit = 128000\noutput_limit = 4096\ntools = true\n\
                 quality = {{ AGENT_FOREGROUND = {quality} }}\n\
                 [deployments.{name}]\nmodel = \"{name}\"\nprovider = \"openai_compatible\"\n\
                 provider_model = \"{name}\"\nendpoint = \"{}\"\nlocal_network = true\n{extra}\n",
                server.url
            ));
        }
        std::fs::write(self.dir.path().join("config/models.toml"), text).unwrap();
    }

    fn runtime(&self) -> InProcessSessionRuntime {
        self.runtime_within(oath_runtime::TurnLimits::default())
    }

    /// The runtime, its turns held to `limits`.
    fn runtime_within(&self, limits: oath_runtime::TurnLimits) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(self.dir.path().join("workspace"), ModelSource::Configured)
            .with_limits(limits)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_extension_directories(ExtensionDirectories {
                system: None,
                user: Some(self.dir.path().join("config")),
                project: false,
            })
            // A retry waits nothing here; what is measured is the bounds.
            .with_retry_timing(oath_runtime::live::RetryTiming {
                backoff: [Duration::ZERO; 2],
                longest_wait: Duration::from_secs(30),
                // A test waits for no limit to pass.
                patience: Some(std::time::Duration::ZERO),
            });
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn events(&self, session: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
    }

    fn invocations(&self, session: SessionId) -> Vec<oath_core::inference::InferenceInvocation> {
        let reader = self.db.reader().unwrap();
        self.events(session)
            .iter()
            .filter_map(|event| match &event.payload {
                DomainEvent::InferenceInvocationStarted(started) => Some(started.invocation_id),
                _ => None,
            })
            .map(|id| {
                oath_store::repository::inference::get_invocation(&reader, id)
                    .unwrap()
                    .unwrap()
            })
            .collect()
    }
}

fn requested_tools(events: &[EventEnvelope]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match &event.payload {
            DomainEvent::ToolCallRequested(requested) => Some(requested.tool_name.clone()),
            _ => None,
        })
        .collect()
}

/// The text of every message a request's body carries, in order.
fn texts(body: &Value) -> String {
    body["messages"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(|message| message["content"].as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

// A Chat Completions server that kept only the end of a long prompt, reporting
// the small count it kept, overflowed without saying so: its answer, a call, is
// not acted on; the attempt fails `CONTEXT_OVERFLOW`; the window it served
// narrows its routing; and the chain moves to a larger route, which answers.
#[tokio::test]
async fn a_prompt_cut_short_without_saying_so_is_an_overflow_and_never_acted_on() {
    let lab = Lab::new();
    let narrow = serve(|_, _| {
        Reply::Whole(whole(
            json!({ "role": "assistant", "content": null, "tool_calls": [{
                "id": "c", "type": "function",
                "function": { "name": "inspect_file", "arguments": "{\"path\":\"src/lib.rs\"}" } }] }),
            "tool_calls",
            Some(500),
        ))
    })
    .await;
    let wide = serve(|_, _| Reply::Whole(said("answered whole"))).await;
    lab.declare(&[("narrow", &narrow, 90, ""), ("wide", &wide, 50, "")]);
    let rt = lab.runtime();
    let session = rt.create_session("read it").await.unwrap();
    let long = "Keep this in mind as you read. ".repeat(400);
    let outcome = rt
        .prompt(
            session,
            &format!("{long}What does src/lib.rs hold?"),
            Cancellation::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(outcome.assistant_message.as_deref(), Some("answered whole"));
    assert_eq!(narrow.bodies().len(), 1, "never routed to again");
    assert_eq!(wide.bodies().len(), 1);

    let events = lab.events(session);
    assert!(requested_tools(&events).is_empty(), "the call never ran");
    let invocations = lab.invocations(session);
    assert_eq!(invocations.len(), 2);
    assert_eq!(invocations[0].status, InvocationStatus::Failed);
    assert_eq!(
        invocations[0].error_class,
        Some(RetryReason::ContextOverflow)
    );
    assert_eq!(invocations[1].status, InvocationStatus::Completed);
    assert_eq!(
        invocations[1].retry_of_invocation_id,
        Some(invocations[0].id)
    );
}

// A prompt cut short without saying so came back whole, its usage what the
// server billed: it is charged that, never the most it was admitted, so a turn
// whose limit the call's admission took whole still moves to a larger route
// and is answered, rather than stopping on that limit.
#[tokio::test]
async fn a_prompt_cut_short_without_saying_so_is_charged_what_was_reported() {
    let lab = Lab::new();
    let narrow = serve(|_, _| {
        Reply::Whole(whole(
            json!({ "role": "assistant", "content": "an answer to half a prompt" }),
            "stop",
            Some(500),
        ))
    })
    .await;
    let wide = serve(|_, _| Reply::Whole(said("answered whole"))).await;
    lab.declare(&[("narrow", &narrow, 90, ""), ("wide", &wide, 50, "")]);
    // Every output token the declared model may give, so the first call is
    // admitted all of it.
    let rt = lab.runtime_within(oath_runtime::TurnLimits {
        resources: oath_core::budget::ResourceLimits {
            max_output_tokens: Some(4_096),
            ..oath_core::budget::ResourceLimits::default()
        },
        ..oath_runtime::TurnLimits::default()
    });
    let session = rt.create_session("read it").await.unwrap();
    let long = "Keep this in mind as you read. ".repeat(400);
    let outcome = rt
        .prompt(
            session,
            &format!("{long}What does src/lib.rs hold?"),
            Cancellation::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let invocations = lab.invocations(session);
    assert_eq!(
        invocations[0].error_class,
        Some(RetryReason::ContextOverflow)
    );
    assert_eq!(
        invocations[0].billing,
        Some(oath_core::inference::Billing::Reported)
    );
}

/// Until `done` holds, asking every ten milliseconds, for five seconds at
/// most.
async fn until(mut done: impl FnMut() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < Duration::from_secs(5), "waited too long");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// A call cancelled while it waited for its deployment's one slot was never
// made, and billed nothing; one cancelled once made, its request sent and its
// answer not yet come, may have been billed up to what it was admitted.
#[tokio::test]
async fn a_cancelled_call_is_billed_by_whether_it_was_made() {
    let lab = Lab::new();
    let quiet = serve(|_, _| Reply::Stall(Vec::new())).await;
    lab.declare(&[("quiet", &quiet, 90, "slots = 1\n")]);
    let rt = lab.runtime();
    let holding = rt.create_session("hold the slot").await.unwrap();
    let waiting = rt.create_session("wait for it").await.unwrap();
    let (hold, wait) = (Cancellation::new(), Cancellation::new());
    let started = |session| {
        lab.events(session)
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::InferenceInvocationStarted(_)))
    };
    let ended = |session| {
        lab.events(session)
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::TurnCompleted(_)))
    };
    let (held, waited, ()) = tokio::join!(
        rt.prompt(holding, "go", hold.clone()),
        async {
            until(|| quiet.bodies().len() == 1).await;
            rt.prompt(waiting, "go", wait.clone()).await
        },
        async {
            until(|| quiet.bodies().len() == 1 && started(waiting)).await;
            // Long enough to be waiting on the slot, which the first call holds.
            tokio::time::sleep(Duration::from_millis(100)).await;
            wait.cancel();
            until(|| ended(waiting)).await;
            hold.cancel();
        },
    );
    assert_eq!(held.unwrap().outcome, LoopOutcome::Cancelled);
    assert_eq!(waited.unwrap().outcome, LoopOutcome::Cancelled);
    assert_eq!(quiet.bodies().len(), 1, "the waiting call was never made");
    let billing = |session| {
        lab.invocations(session)
            .iter()
            .map(|i| (i.status, i.billing))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        billing(holding),
        [(
            InvocationStatus::Cancelled,
            Some(oath_core::inference::Billing::AtMost)
        )]
    );
    assert_eq!(
        billing(waiting),
        [(
            InvocationStatus::Cancelled,
            Some(oath_core::inference::Billing::NotSent)
        )]
    );
}

// (**Provisional**, half the estimate): a server whose count is within the
// estimate's tolerance, here three quarters of it, as a tokenizer of English
// counts four bytes a token where the host counts three, is taken at its word,
// its answer acted on.
#[tokio::test]
async fn a_count_within_the_estimates_tolerance_is_taken_at_its_word() {
    let lab = Lab::new();
    let model = serve(|index, sent| {
        Reply::Whole(if index == 0 {
            whole(
                json!({ "role": "assistant", "content": null, "tool_calls": [{
                    "id": "c", "type": "function",
                    "function": { "name": "inspect_file", "arguments": "{\"path\":\"src/lib.rs\"}" } }] }),
                "tool_calls",
                Some((sent.to_string().len() as u64) / 4),
            )
        } else {
            said("it holds one function")
        })
    })
    .await;
    lab.declare(&[("model", &model, 90, "")]);
    let rt = lab.runtime();
    let session = rt.create_session("read it").await.unwrap();
    let long = "Keep this in mind as you read. ".repeat(400);
    let outcome = rt
        .prompt(
            session,
            &format!("{long}What does src/lib.rs hold?"),
            Cancellation::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(requested_tools(&lab.events(session)), ["inspect.file"]);
}

// A second silent overflow in a turn, its context compacted already, gives the
// route up for one larger than the window it served, never than the one it
// declares: a third deployment declaring no more answers.
#[tokio::test]
async fn a_second_silent_overflow_goes_to_a_route_larger_than_the_window_served() {
    let lab = Lab::new();
    let cut = |_: usize, _: &Value| {
        Reply::Whole(whole(
            json!({ "role": "assistant", "content": "an answer to half a prompt" }),
            "stop",
            Some(500),
        ))
    };
    let narrow = serve(cut).await;
    let middle = serve(cut).await;
    let wide = serve(|_, _| Reply::Whole(said("answered whole"))).await;
    lab.declare(&[
        ("narrow", &narrow, 90, ""),
        ("middle", &middle, 70, ""),
        ("wide", &wide, 50, ""),
    ]);
    let rt = lab.runtime();
    let session = rt.create_session("read it").await.unwrap();
    let long = "Keep this in mind as you read. ".repeat(400);
    let outcome = rt
        .prompt(
            session,
            &format!("{long}What does src/lib.rs hold?"),
            Cancellation::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(outcome.assistant_message.as_deref(), Some("answered whole"));
    assert_eq!(narrow.bodies().len(), 1);
    assert_eq!(middle.bodies().len(), 1);
    assert_eq!(wide.bodies().len(), 1);
}

// (**Provisional**, one retry): a route whose stream stalls on every attempt is
// retried once, then the chain falls back: the turn is held at most two bounds
// before another route answers. The text each stalled attempt streamed belongs
// to its own invocation and never to the answer.
#[tokio::test]
async fn a_route_that_stalls_every_time_costs_two_bounds_before_fallback() {
    let lab = Lab::new();
    // The first attempt sends nothing after its head, held to the first
    // event's bound; the retry begins to answer, then stalls.
    let stalling = serve(|index, _| {
        Reply::Stall(if index == 0 {
            Vec::new()
        } else {
            vec![json!({ "id": "chatcmpl-s", "choices": [{ "index": 0,
                "delta": { "content": format!("thinking {index}") }, "finish_reason": null }] })]
        })
    })
    .await;
    let steady = serve(|_, _| Reply::Whole(said("answered elsewhere"))).await;
    lab.declare(&[
        (
            "stalling",
            &stalling,
            90,
            "first_event_seconds = 1\nstall_seconds = 1\n",
        ),
        ("steady", &steady, 50, ""),
    ]);
    let rt = lab.runtime();
    let mut transient = lab.writer.subscribe_transient();
    let session = rt.create_session("answer").await.unwrap();
    let began = Instant::now();
    let outcome = rt.prompt(session, "go", Cancellation::new()).await.unwrap();
    let took = began.elapsed();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("answered elsewhere")
    );
    assert_eq!(stalling.bodies().len(), 2, "tried, then retried once");
    assert!(took >= Duration::from_secs(2), "two bounds: {took:?}");
    assert!(took < Duration::from_secs(10), "and no more: {took:?}");

    let invocations = lab.invocations(session);
    assert_eq!(invocations.len(), 3);
    for stalled in &invocations[..2] {
        assert_eq!(stalled.status, InvocationStatus::Failed);
        assert_eq!(stalled.error_class, Some(RetryReason::Timeout));
    }
    assert_eq!(invocations[1].retry_reason, Some(RetryReason::Timeout));

    let mut by_call: Vec<(InvocationId, String)> = Vec::new();
    while let Ok(event) = transient.try_recv() {
        let TransientEvent::ModelTextDelta(delta) = &*event else {
            continue;
        };
        match by_call
            .iter_mut()
            .find(|(id, _)| *id == delta.invocation_id)
        {
            Some((_, text)) => text.push_str(&delta.text),
            None => by_call.push((delta.invocation_id, delta.text.clone())),
        }
    }
    assert_eq!(
        by_call,
        [
            (invocations[1].id, "thinking 1".to_owned()),
            (invocations[2].id, "answered elsewhere".to_owned()),
        ],
        "each attempt's text, apart"
    );
    let messages: Vec<bool> = lab
        .events(session)
        .iter()
        .filter_map(|event| match &event.payload {
            DomainEvent::AssistantMessageCompleted(message) => Some(message.cut_off),
            _ => None,
        })
        .collect();
    assert_eq!(messages, [false], "the stalled text was never a message");
}

// An answer cut off at the output limit is shown to the model again as its own
// recorded words, the transcript marking it cut off, and the host's note
// follows it, after everything else the call gathered but the person's words,
// so the prefix cached from the call before is kept.
#[tokio::test]
async fn a_cut_off_answers_note_follows_its_text_at_the_end_of_the_next_call() {
    let lab = Lab::new();
    let model = serve(|index, _| {
        Reply::Whole(if index == 0 {
            whole(
                json!({ "role": "assistant", "content": "The first part of a long answer" }),
                "length",
                None,
            )
        } else {
            said("and the rest of it")
        })
    })
    .await;
    lab.declare(&[("model", &model, 90, "")]);
    let rt = lab.runtime();
    let session = rt.create_session("answer at length").await.unwrap();
    let outcome = rt
        .prompt(session, "tell me everything", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let bodies = model.bodies();
    assert_eq!(bodies.len(), 2);
    let first = texts(&bodies[0]);
    let second = texts(&bodies[1]);
    assert!(!first.contains(oath_runtime::turn::CUT_OFF_OBSERVATION));
    let note = second
        .find(oath_runtime::turn::CUT_OFF_OBSERVATION)
        .expect("the note is in the next call");
    let text = second
        .find("The first part of a long answer")
        .expect("the cut-off text is in the next call");
    assert!(text < note, "the note follows the text it is about");
    let marked = second
        .find("[this answer was cut off at the output limit")
        .expect("the transcript marks the answer cut off");
    assert!(text < marked && marked < note, "marked where it is");
    let ask = second.rfind("tell me everything").unwrap();
    assert!(note < ask, "and only the person's words follow it");
}

// A deployment seen to serve a smaller window than it declares is compiled for
// the window it serves on its next call, for as long as the host runs and the
// declaration stands, and answers there.
#[tokio::test]
async fn a_deployment_seen_to_serve_a_smaller_window_is_compiled_for_it_next() {
    let lab = Lab::new();
    let model = serve(|index, _| {
        Reply::Whole(if index == 0 {
            whole(
                json!({ "role": "assistant", "content": "an answer to half a prompt" }),
                "stop",
                Some(12_000),
            )
        } else {
            said("answered within the window")
        })
    })
    .await;
    lab.declare(&[("model", &model, 90, "")]);
    let rt = lab.runtime();
    let session = rt.create_session("read it").await.unwrap();
    let long = "A long passage the person pasted into their message. ".repeat(1_200);
    let cut = rt
        .prompt(
            session,
            &format!("{long}Summarise it."),
            Cancellation::new(),
        )
        .await
        .unwrap();
    assert_ne!(
        cut.assistant_message.as_deref(),
        Some("an answer to half a prompt"),
        "the answer to half a prompt was never taken"
    );
    let next = rt
        .prompt(session, "and now?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        next.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        next.failure
    );
    assert_eq!(
        next.assistant_message.as_deref(),
        Some("answered within the window")
    );
    let manifests = oath_store::repository::inference::list_manifests_for_turn(
        &lab.db.reader().unwrap(),
        next.turn_id,
    )
    .unwrap();
    assert_eq!(manifests.len(), 1);
    assert_eq!(
        manifests[0].context_limit, 12_000,
        "compiled for the window it serves"
    );
}
