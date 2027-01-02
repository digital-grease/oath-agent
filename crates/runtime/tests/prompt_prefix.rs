//! A rendered prompt's prefix, stable through its last stable fragment.
//!
//! Through real sessions against loopback stubs speaking each live wire
//! format, a trusted folder's instruction file the stable fragment of the
//! user input: two consecutive calls in one turn, the second after a tool's
//! result, and the first call of the next turn, render bodies that agree
//! through the last stable fragment, the system content and the tools
//! included. It fails when anything volatile, a checkpoint, an observation,
//! task state or a time, renders before them. Where a provider is told
//! that what it keeps ends is on what agrees.

use std::sync::{Arc, Mutex};

use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_inference::credential::{CredentialError, CredentialResolver, CredentialSource, Secret};
use oath_runtime::extensions::ExtensionDirectories;
use oath_runtime::host_commands::HostAuthority;
use oath_runtime::instructions::InstructionNames;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventWriter};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug)]
struct Key;

impl CredentialResolver for Key {
    fn resolve(&self, _: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        Ok(Secret::new("sk-prefix-test".to_owned()))
    }
}

/// The three live wire formats, each with what its stub answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wire {
    Messages,
    Responses,
    ChatCompletions,
}

impl Wire {
    pub(crate) const ALL: [Self; 3] = [Self::Messages, Self::Responses, Self::ChatCompletions];

    pub(crate) fn path(self) -> &'static str {
        match self {
            Self::Messages => "/v1/messages",
            Self::Responses => "/v1/responses",
            Self::ChatCompletions => "/v1/chat/completions",
        }
    }

    /// The deployment's lines of `models.toml` at `endpoint`.
    pub(crate) fn deployment(self, endpoint: &str) -> String {
        let (provider, extra) = match self {
            Self::Messages => ("anthropic", "credential = \"key\"\n"),
            Self::Responses => ("openai", "credential = \"key\"\n"),
            Self::ChatCompletions => ("openai_compatible", "local_network = true\n"),
        };
        format!(
            "[deployments.live]\nmodel = \"live\"\nprovider = \"{provider}\"\n\
             provider_model = \"live-model\"\nendpoint = \"{endpoint}\"\n{extra}"
        )
    }

    /// An answer calling `inspect.file` on `notes.txt`.
    pub(crate) fn tool_call(self) -> Value {
        self.calling("inspect_file", &json!({ "path": "notes.txt" }))
    }

    /// An answer calling the tool its wire names `name` with `arguments`.
    pub(crate) fn calling(self, name: &str, arguments: &Value) -> Value {
        match self {
            Self::Messages => json!({
                "id": "msg_1", "type": "message", "role": "assistant",
                "content": [{
                    "type": "tool_use", "id": "toolu_1", "name": name,
                    "input": arguments
                }],
                "stop_reason": "tool_use",
                "usage": { "input_tokens": 10, "output_tokens": 1 }
            }),
            Self::Responses => json!({
                "id": "resp_1", "object": "response", "status": "completed",
                "output": [{
                    "type": "function_call", "id": "fc_1", "call_id": "call_1",
                    "name": name, "arguments": arguments.to_string(),
                    "status": "completed"
                }],
                "usage": {
                    "input_tokens": 10,
                    "input_tokens_details": { "cached_tokens": 0 },
                    "output_tokens": 1
                }
            }),
            Self::ChatCompletions => json!({
                "id": "chatcmpl-1", "object": "chat.completion",
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant", "content": null,
                        "tool_calls": [{
                            "id": "call_1", "type": "function",
                            "function": { "name": name, "arguments": arguments.to_string() }
                        }]
                    },
                    "finish_reason": "tool_calls"
                }]
            }),
        }
    }

    /// An answer of `text`.
    pub(crate) fn text(self, text: &str) -> Value {
        match self {
            Self::Messages => json!({
                "id": "msg_2", "type": "message", "role": "assistant",
                "content": [{ "type": "text", "text": text }],
                "stop_reason": "end_turn",
                "usage": { "input_tokens": 10, "output_tokens": 1 }
            }),
            Self::Responses => json!({
                "id": "resp_2", "object": "response", "status": "completed",
                "output": [{
                    "type": "message", "role": "assistant",
                    "content": [{ "type": "output_text", "text": text }]
                }],
                "usage": {
                    "input_tokens": 10,
                    "input_tokens_details": { "cached_tokens": 0 },
                    "output_tokens": 1
                }
            }),
            // No usage: a Chat Completions server reporting far fewer tokens
            // than were sent is judged to have cut the prompt short.
            Self::ChatCompletions => json!({
                "id": "chatcmpl-2", "object": "chat.completion",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": text },
                    "finish_reason": "stop"
                }]
            }),
        }
    }

    /// What, of a body, is the prefix a provider's cache keeps: the system
    /// content and the tools whole, and the user input through the end of
    /// its last stable fragment.
    pub(crate) fn prefix(self, body: &Value) -> (Value, Value, String) {
        let through = |text: &str| {
            let at = text
                .rfind(STABLE_END)
                .unwrap_or_else(|| panic!("no stable fragment in {text}"));
            let end = at + text[at..].find('>').expect("the element's end") + 1;
            text[..end].to_owned()
        };
        match self {
            Self::Messages => (
                body["system"].clone(),
                body["tools"].clone(),
                body["messages"][0]["content"][0].to_string(),
            ),
            Self::Responses => (
                body["input"][0].clone(),
                body["tools"].clone(),
                body["input"][1]["content"][0].to_string(),
            ),
            Self::ChatCompletions => (
                body["messages"][0].clone(),
                body["tools"].clone(),
                through(body["messages"][1]["content"].as_str().unwrap()),
            ),
        }
    }

    /// The user input whole, as its text.
    pub(crate) fn user_input(self, body: &Value) -> String {
        match self {
            Self::Messages => body["messages"][0]["content"].to_string(),
            Self::Responses => body["input"][1]["content"].to_string(),
            Self::ChatCompletions => body["messages"][1]["content"].as_str().unwrap().to_owned(),
        }
    }
}

/// How the instruction file's fragment ends, as every renderer wraps it.
const STABLE_END: &str = "</project_instruction";

/// What a reply names the command that still runs by, before it is known.
pub(crate) const RUNNING: &str = "the command that still runs";

/// What a reply names the process its turn started by, before it is known.
pub(crate) const STARTED: &str = "the process it started";

/// A field that holds the events a reply streams before it says nothing more.
pub(crate) const STALLS: &str = "a reply that never ends";

/// A field that has a reply take its time.
pub(crate) const LATE: &str = "a reply that takes its time";

/// A loopback server answering each request with the next of `replies`,
/// keeping each body it was sent.
async fn stub(path: &str, replies: Vec<Value>) -> (String, Arc<Mutex<Vec<Value>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}{path}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let replies = Arc::new(Mutex::new(std::collections::VecDeque::from(replies)));
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            let reply = replies.lock().unwrap().pop_front().unwrap_or(Value::Null);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 8192];
                let start = loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&raw);
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text[..end]
                            .lines()
                            .find_map(|l| {
                                l.to_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(str::to_owned)
                            })
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if raw.len() >= end + 4 + length {
                            break end + 4;
                        }
                    }
                };
                log.lock()
                    .unwrap()
                    .push(serde_json::from_slice(&raw[start..]).unwrap_or(Value::Null));
                // A reply may name a command by what its request says it runs as.
                let asked = String::from_utf8_lossy(&raw[start..]);
                let running = asked
                    .split("still running after ")
                    .nth(1)
                    .and_then(|said| said.split(" as ").nth(1))
                    .map_or("", |said| &said[..37]);
                let started = asked
                    .split("process_")
                    .map(|after| after.chars().take(36).collect::<String>())
                    .find(|id| {
                        id.len() == 36 && id.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
                    })
                    .map_or(String::new(), |id| format!("process_{id}"));
                let body = reply
                    .to_string()
                    .replace(RUNNING, running)
                    .replace(STARTED, &started);
                if let Some(events) = reply.get(STALLS).and_then(Value::as_array) {
                    let mut out = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                                   connection: close\r\n\r\n"
                        .to_owned();
                    for event in events {
                        out.push_str(&format!("data: {event}\n\n"));
                    }
                    let _ = socket.write_all(out.as_bytes()).await;
                    while socket.read(&mut chunk).await.is_ok_and(|n| n > 0) {}
                    return;
                }
                if reply.get(LATE).is_some() {
                    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (url, seen)
}

/// Two turns of one session in a trusted folder against `wire`'s stub: the
/// first calling a tool, then answering; the second answering. Every body
/// sent, in order.
async fn two_turns(wire: Wire) -> Vec<Value> {
    session(
        wire,
        vec![
            wire.tool_call(),
            wire.text("read it"),
            wire.text("still here"),
        ],
        &["read the notes", "and now?"],
    )
    .await
}

/// A session in a trusted folder against `wire`'s stub answering with
/// `replies` in turn, a turn for each of `prompts`, each completing. Every
/// body sent, in order.
async fn session(wire: Wire, replies: Vec<Value>, prompts: &[&str]) -> Vec<Value> {
    let live = Live::start(wire, replies, false).await;
    let session = live.rt.create_session(prompts[0]).await.unwrap();
    for prompt in prompts {
        let outcome = live
            .rt
            .prompt(session, prompt, Cancellation::new())
            .await
            .unwrap();
        assert_eq!(
            outcome.outcome,
            LoopOutcome::TurnComplete,
            "{wire:?}: {:?}",
            outcome.failure
        );
    }
    live.bodies()
}

/// A runtime in a trusted folder against a stub of a live wire format.
pub(crate) struct Live {
    pub(crate) rt: InProcessSessionRuntime,
    pub(crate) seen: Arc<Mutex<Vec<Value>>>,
    pub(crate) db: Arc<Database>,
    pub(crate) writer: Arc<EventWriter>,
    pub(crate) clock: Arc<FixedClock>,
    pub(crate) _dir: crate::scratch::Scratch,
}

impl Live {
    /// A runtime against `wire`'s stub answering with `replies` in turn;
    /// with `approve_reads`, a person's rule that every read waits for
    /// their answer.
    pub(crate) async fn start(wire: Wire, replies: Vec<Value>, approve_reads: bool) -> Self {
        let (url, seen) = stub(wire.path(), replies).await;
        Self::against(&wire.deployment(&url), seen, approve_reads)
    }

    /// A runtime whose one deployment is `deployment`, as `models.toml` declares it.
    pub(crate) fn against(
        deployment: &str,
        seen: Arc<Mutex<Vec<Value>>>,
        approve_reads: bool,
    ) -> Self {
        Self::shaped(deployment, "", seen, approve_reads, |config| config)
    }

    /// As [`Self::against`], with `credentials` declared beside its own and its
    /// configuration as `shape` makes it.
    pub(crate) fn shaped(
        deployment: &str,
        credentials: &str,
        seen: Arc<Mutex<Vec<Value>>>,
        approve_reads: bool,
        shape: impl FnOnce(RuntimeConfig) -> RuntimeConfig,
    ) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let folder = dir.path().join("work");
        let config = dir.path().join("config");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(folder.join("AGENTS.md"), "Answer in one line.\n").unwrap();
        std::fs::write(folder.join("notes.txt"), "the build uses make\n").unwrap();
        std::fs::write(
            config.join("models.toml"),
            format!(
                "schema_version = 1\n[models.live]\nfamily = \"live\"\nversion = \"1\"\n\
                 context_limit = 200000\noutput_limit = 4096\ntools = true\n{}",
                deployment
            ),
        )
        .unwrap();
        std::fs::write(
            config.join("credentials.toml"),
            format!(
                "schema_version = 1\n[credentials.key]\ndeployment = \"live\"\n\
                 keyring = {{ service = \"oath\", account = \"live\" }}\n{credentials}"
            ),
        )
        .unwrap();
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
        HostAuthority::new(Arc::clone(&db), Arc::clone(&writer), clock.clone())
            .trust_workspace(LOCAL_USER, &folder)
            .unwrap();
        if approve_reads {
            approve_every_read(&writer, &clock);
        }
        let config = RuntimeConfig::new(folder, ModelSource::Configured)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_instruction_names(InstructionNames::agents_only())
            .with_extension_directories(ExtensionDirectories {
                system: None,
                user: Some(config),
                project: false,
            });
        let config = shape(config);
        let rt = InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&db),
            Arc::clone(&writer),
            artifacts,
            clock.clone(),
            config,
            Arc::new(Key),
        )
        .unwrap();
        Self {
            rt,
            seen,
            db,
            writer,
            clock,
            _dir: dir,
        }
    }

    /// Another host over the same store, which holds nothing this one started.
    pub(crate) fn another_host(&self) -> InProcessSessionRuntime {
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                self._dir.path().join("artifacts"),
                Arc::clone(&self.db),
                self.clock.clone(),
            )
            .unwrap(),
        );
        let config = RuntimeConfig::new(self.folder(), ModelSource::Configured)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .with_extension_directories(ExtensionDirectories {
                system: None,
                user: Some(self._dir.path().join("config")),
                project: false,
            });
        InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            artifacts,
            self.clock.clone(),
            config,
            Arc::new(Key),
        )
        .unwrap()
    }

    /// The folder its sessions work in.
    pub(crate) fn folder(&self) -> std::path::PathBuf {
        self._dir.path().join("work")
    }

    /// Every body sent, in order.
    pub(crate) fn bodies(&self) -> Vec<Value> {
        self.seen.lock().unwrap().clone()
    }

    /// Answer each question the session's task holds open with `allowed once`.
    pub(crate) fn allow_every_question(&self, session_id: oath_core::ids::SessionId) {
        use oath_core::capability::{ApprovalResolution, ApprovalStatus};
        let reader = self.db.reader().unwrap();
        let task = oath_store::repository::session::get(&reader, session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap();
        let desk = oath_execution::ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn oath_core::time::Clock>,
        );
        for question in oath_store::repository::approval::list_for_task(&reader, task).unwrap() {
            if question.status == ApprovalStatus::Pending {
                desk.resolve(question.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
                    .unwrap();
            }
        }
    }
}

/// A person's rule that every read of a file waits for their answer.
fn approve_every_read(writer: &EventWriter, clock: &FixedClock) {
    use oath_core::capability::{
        GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
        ResourceMatch,
    };
    use oath_core::event::{DomainEvent, NewEvent, PolicyRuleCreated, StreamRef};
    use oath_core::time::Clock as _;
    let rule = PolicyRule {
        id: writer.ids().next(),
        scope: PolicyScope::Global,
        effect: PolicyEffect::RequireApproval,
        matcher: PolicyMatcher::Capability {
            capability: "filesystem.read".parse().unwrap(),
            resource: ResourceMatch::Any,
        },
        constraints: GrantConstraints::default(),
        source: PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: None,
        created_at: clock.now(),
        revoked_at: None,
    };
    writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                clock.now(),
                DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&rule)),
            )
            .build(),
            vec![oath_store::StateMutation::InsertPolicyRule(Box::new(rule))],
        )
        .unwrap();
}

// For each adapter, two consecutive calls in one turn and the first of the next
// render bodies whose bytes agree through the last stable fragment, while what
// follows it differs: the tool's result, then the next turn's words.
#[tokio::test]
async fn the_rendered_prefix_is_stable_through_the_last_stable_fragment() {
    for wire in Wire::ALL {
        let bodies = two_turns(wire).await;
        assert_eq!(bodies.len(), 3, "{wire:?}");
        let prefixes: Vec<_> = bodies.iter().map(|body| wire.prefix(body)).collect();
        assert_eq!(prefixes[0], prefixes[1], "{wire:?}: within a turn");
        assert_eq!(prefixes[0], prefixes[2], "{wire:?}: into the next turn");
        assert!(
            prefixes[0].2.contains("Answer in one line."),
            "{wire:?}: the stable fragment is the folder's file: {}",
            prefixes[0].2
        );
        // The second call carries the tool's result, after the user input
        // as its call's pair; the first carries none.
        let inputs: Vec<String> = bodies.iter().map(|body| wire.user_input(body)).collect();
        assert!(
            bodies[1].to_string().contains("the build uses make"),
            "{wire:?}"
        );
        assert!(
            !bodies[0].to_string().contains("the build uses make"),
            "{wire:?}"
        );
        assert!(inputs[2].contains("and now?"), "{wire:?}");
        // Where what is kept ends is marked on what agrees, kept for an hour on
        // the Messages API while a person watches; and, there, on the newest
        // message, which the next call reads up to.
        for body in &bodies {
            let kept = match wire {
                Wire::Messages => {
                    let newest = body["messages"].as_array().unwrap().last().unwrap();
                    let last = newest["content"].as_array().unwrap().last().unwrap();
                    assert_eq!(last["cache_control"], json!({ "type": "ephemeral" }));
                    [
                        &body["system"][0]["cache_control"],
                        &body["messages"][0]["content"][0]["cache_control"],
                    ]
                }
                Wire::Responses => {
                    assert_eq!(
                        body["prompt_cache_key"], bodies[0]["prompt_cache_key"],
                        "requests that begin alike are named alike"
                    );
                    [
                        &body["input"][0]["content"][0]["prompt_cache_breakpoint"],
                        &body["input"][1]["content"][0]["prompt_cache_breakpoint"],
                    ]
                }
                Wire::ChatCompletions => continue,
            };
            let expected = match wire {
                Wire::Messages => json!({ "type": "ephemeral", "ttl": "1h" }),
                _ => json!({ "mode": "explicit" }),
            };
            assert_eq!(kept, [&expected, &expected], "{wire:?}");
        }
    }
}

/// Each call a body sends as its wire's own pair with what it returned, in
/// order: its identity, its tool's name, its arguments and its result.
pub(crate) fn pairs(wire: Wire, body: &Value) -> Vec<(String, String, Value, String)> {
    fn answer(pairs: &mut [(String, String, Value, String)], id: &str, output: &str) {
        if let Some(pair) = pairs.iter_mut().find(|pair| pair.0 == id) {
            output.clone_into(&mut pair.3);
        }
    }
    let mut pairs: Vec<(String, String, Value, String)> = Vec::new();
    let mut calls: Vec<(String, String, Value, String)> = Vec::new();
    let arguments = |text: &str| serde_json::from_str::<Value>(text).unwrap_or(Value::Null);
    match wire {
        Wire::Responses => {
            for item in body["input"].as_array().unwrap() {
                match item["type"].as_str() {
                    Some("function_call") => calls.push((
                        item["call_id"].as_str().unwrap().to_owned(),
                        item["name"].as_str().unwrap().to_owned(),
                        arguments(item["arguments"].as_str().unwrap()),
                        String::new(),
                    )),
                    Some("function_call_output") => {
                        pairs.append(&mut calls);
                        answer(
                            &mut pairs,
                            item["call_id"].as_str().unwrap(),
                            item["output"].as_str().unwrap(),
                        );
                    }
                    _ => {}
                }
            }
        }
        Wire::Messages => {
            for message in body["messages"].as_array().unwrap() {
                for block in message["content"].as_array().into_iter().flatten() {
                    match block["type"].as_str() {
                        Some("tool_use") => calls.push((
                            block["id"].as_str().unwrap().to_owned(),
                            block["name"].as_str().unwrap().to_owned(),
                            block["input"].clone(),
                            String::new(),
                        )),
                        Some("tool_result") => {
                            pairs.append(&mut calls);
                            answer(
                                &mut pairs,
                                block["tool_use_id"].as_str().unwrap(),
                                block["content"][0]["text"].as_str().unwrap(),
                            );
                        }
                        _ => {}
                    }
                }
            }
        }
        Wire::ChatCompletions => {
            for message in body["messages"].as_array().unwrap() {
                for call in message["tool_calls"].as_array().into_iter().flatten() {
                    calls.push((
                        call["id"].as_str().unwrap().to_owned(),
                        call["function"]["name"].as_str().unwrap().to_owned(),
                        arguments(call["function"]["arguments"].as_str().unwrap()),
                        String::new(),
                    ));
                }
                if message["role"] == "tool" {
                    pairs.append(&mut calls);
                    answer(
                        &mut pairs,
                        message["tool_call_id"].as_str().unwrap(),
                        message["content"].as_str().unwrap(),
                    );
                }
            }
        }
    }
    pairs
}

// Through a real session on each wire format, the model's calls reach it as its
// provider's own pairs, each under its operation's identity with the arguments
// it sent and what it returned, never in the user input; and a call that
// returned what one before it did says so. The Messages API sends them with
// thinking on as off, its calls with whatever thinking the turn kept before
// them, none here.
#[tokio::test]
async fn a_turns_calls_reach_the_model_as_its_own_pairs_and_a_repeat_is_unchanged() {
    for wire in Wire::ALL {
        let bodies = session(
            wire,
            vec![wire.tool_call(), wire.tool_call(), wire.text("done")],
            &["read the notes"],
        )
        .await;
        assert_eq!(bodies.len(), 3, "{wire:?}");
        for body in &bodies[1..] {
            assert!(
                !wire.user_input(body).contains("the build uses make"),
                "{wire:?}: a result in the user input"
            );
        }
        let first = pairs(wire, &bodies[1]);
        assert_eq!(first.len(), 1, "{wire:?}: {}", bodies[1]);
        let (id, name, arguments, output) = &first[0];
        assert!(id.starts_with("call_"), "{wire:?}: {id}");
        assert_eq!(name, "inspect_file");
        assert_eq!(arguments, &json!({ "path": "notes.txt" }));
        assert!(output.contains("the build uses make"), "{wire:?}: {output}");

        let both = pairs(wire, &bodies[2]);
        assert_eq!(both.len(), 2, "{wire:?}: {}", bodies[2]);
        assert_eq!(
            both[0], first[0],
            "{wire:?}: the first call is sent again as it was"
        );
        assert_ne!(both[1].0, *id);
        assert_eq!(
            both[1].3,
            format!("Unchanged: the same result as call {id} returned."),
            "{wire:?}"
        );
    }
}

// A turn resumed after a wait sends the calls it made before it as their pairs,
// rebuilt from the ledger: one answer's two reads together, each under its
// operation's identity, the second the same as the first.
#[tokio::test]
async fn a_resumed_turn_sends_the_calls_it_made_before_its_wait_as_their_pairs() {
    let wire = Wire::Responses;
    let call = |id: &str| {
        json!({
            "type": "function_call", "id": format!("fc_{id}"), "call_id": id,
            "name": "inspect_file", "arguments": json!({ "path": "notes.txt" }).to_string(),
            "status": "completed"
        })
    };
    let two_reads = json!({
        "id": "resp_1", "object": "response", "status": "completed",
        "output": [call("call_1"), call("call_2")],
        "usage": {
            "input_tokens": 10,
            "input_tokens_details": { "cached_tokens": 0 },
            "output_tokens": 1
        }
    });
    let live = Live::start(wire, vec![two_reads, wire.text("done")], true).await;
    let session = live.rt.create_session("read the notes").await.unwrap();
    let waited = live
        .rt
        .prompt(session, "read the notes", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);
    live.allow_every_question(session);
    let resumed = live.rt.resume(session, Cancellation::new()).await.unwrap();
    assert_eq!(
        resumed.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        resumed.failure
    );

    let bodies = live.bodies();
    assert_eq!(bodies.len(), 2);
    let input = bodies[1]["input"].as_array().unwrap();
    assert_eq!(input[0]["role"], "developer");
    assert_eq!(input[1]["role"], "user");
    let kinds: Vec<&str> = input[2..]
        .iter()
        .map(|item| item["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "function_call",
            "function_call",
            "function_call_output",
            "function_call_output"
        ],
        "one answer's calls, then what each returned"
    );
    let sent = pairs(wire, &bodies[1]);
    assert!(sent.iter().all(|pair| pair.0.starts_with("call_")));
    assert!(sent[0].3.contains("the build uses make"), "{}", sent[0].3);
    assert_eq!(
        sent[1].3,
        format!("Unchanged: the same result as call {} returned.", sent[0].0)
    );
}

// Reads that ran beside each other before a wait are the model's calls after it as before: each
// of them goes back as its pair, in the order the model made them, one the loop answers itself
// and one that waited for its person among them.
#[tokio::test]
async fn reads_that_ran_together_before_a_wait_are_still_the_models_after_it() {
    let wire = Wire::Responses;
    let call = |id: &str, name: &str, arguments: Value| {
        json!({ "type": "function_call", "id": format!("fc_{id}"), "call_id": id, "name": name,
                "arguments": arguments.to_string(), "status": "completed" })
    };
    let search = |query: &str| json!({ "query": query });
    let asks = json!({
        "id": "resp_1", "object": "response", "status": "completed",
        "output": [
            call("call_1", "inspect_file", json!({ "path": "notes.txt" })),
            call("call_2", "person_ask", json!({ "question": "Which target?" })),
            call("call_3", "inspect_search", search("make")),
            call("call_4", "inspect_search", search("no such words")),
        ],
        "usage": { "input_tokens": 10, "input_tokens_details": { "cached_tokens": 0 },
                   "output_tokens": 1 }
    });
    let live = Live::start(wire, vec![asks, wire.text("done")], false).await;
    let session = live.rt.create_session("read the notes").await.unwrap();
    let ask = async |words: &str| {
        live.rt
            .prompt(session, words, Cancellation::new())
            .await
            .unwrap()
            .outcome
    };
    assert_eq!(ask("read the notes").await, LoopOutcome::Waiting);
    assert_eq!(ask("all of them").await, LoopOutcome::TurnComplete);
    let bodies = live.bodies();
    let sent = pairs(wire, &bodies[1]);
    let what = |name: &str| -> Vec<&str> {
        sent.iter()
            .filter(|pair| pair.1 == name)
            .map(|pair| pair.3.as_str())
            .collect()
    };
    let made: Vec<&str> = sent.iter().map(|pair| pair.1.as_str()).collect();
    assert_eq!(
        made,
        [
            "inspect_file",
            "person_ask",
            "inspect_search",
            "inspect_search"
        ],
        "{}",
        bodies[1]
    );
    assert!(what("inspect_file")[0].contains("the build uses make"));
    assert_eq!(what("inspect_search").len(), 2);
    assert!(what("person_ask")[0].contains("all of them"));
}

// A call the loop carries out itself, a `task.update`, reaches the model as its
// pair as the broker's do, found when four `task.update` results went back with
// no call, the last a repeat that changed nothing; and a turn's calls go in the
// order they were made in, though the loop gathers its own results before the
// broker's. The proposal names no task the session has, so it is
// refused, its pair a failure.
#[tokio::test]
async fn the_loops_own_calls_reach_the_model_as_pairs_in_the_order_their_answers_made_them() {
    let update = json!({ "task_id": "task_none", "expected_task_state_version": 1 });
    for wire in Wire::ALL {
        let bodies = session(
            wire,
            vec![
                wire.tool_call(),
                wire.calling("task_update", &update),
                wire.text("done"),
            ],
            &["read the notes"],
        )
        .await;
        assert_eq!(bodies.len(), 3, "{wire:?}");
        let sent = pairs(wire, &bodies[2]);
        assert_eq!(sent.len(), 2, "{wire:?}: {}", bodies[2]);
        assert_eq!(
            sent[0].1, "inspect_file",
            "{wire:?}: the earlier answer first"
        );
        assert!(sent[0].3.contains("the build uses make"), "{wire:?}");
        let (id, name, arguments, output) = &sent[1];
        assert!(id.starts_with("call_") && id.len() == 37, "{wire:?}: {id}");
        assert_eq!(name, "task_update");
        assert_eq!(arguments, &update);
        assert!(
            output.starts_with("the task-state proposal was rejected"),
            "{wire:?}: {output}"
        );
        assert_ne!(*id, sent[0].0);
        assert!(
            !wire
                .user_input(&bodies[2])
                .contains("proposal was rejected"),
            "{wire:?}: a result in the user input"
        );
        if wire == Wire::Messages {
            let failed = bodies[2]["messages"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|m| m["content"].as_array().into_iter().flatten())
                .find(|block| block["tool_use_id"] == json!(id))
                .unwrap();
            assert_eq!(failed["is_error"], true, "a refused proposal is a failure");
        }
        // The call before it was sent the first answer's pair alone.
        assert_eq!(pairs(wire, &bodies[1]).len(), 1, "{wire:?}");
    }
}

// The person's answer to a question the model asked is the call's result, so a
// turn resumed with it sends it as the `person.ask` call's pair, named by the
// question, its arguments the question and choices the host recorded.
#[tokio::test]
async fn a_persons_answer_reaches_the_resumed_model_as_the_pair_of_the_call_that_asked() {
    let wire = Wire::Responses;
    let asked = json!({ "question": "Which branch?", "choices": ["main", "dev"] });
    let live = Live::start(
        wire,
        vec![
            wire.calling("person_ask", &asked),
            wire.text("basing it on dev"),
        ],
        false,
    )
    .await;
    let session = live
        .rt
        .create_session("open the pull request")
        .await
        .unwrap();
    let waited = live
        .rt
        .prompt(session, "open the pull request", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{:?}", waited.failure);
    let question = waited
        .waiting_on_question
        .expect("it waits on its question");
    let person = oath_store::repository::session::get(&live.db.reader().unwrap(), session)
        .unwrap()
        .unwrap()
        .principal_id;
    live.rt.answer_question(person, question, "dev").unwrap();
    let resumed = live.rt.resume(session, Cancellation::new()).await.unwrap();
    assert_eq!(
        resumed.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        resumed.failure
    );

    let bodies = live.bodies();
    assert_eq!(bodies.len(), 2);
    let sent = pairs(wire, &bodies[1]);
    assert_eq!(sent.len(), 1, "{}", bodies[1]);
    let (id, name, arguments, output) = &sent[0];
    assert_eq!(*id, format!("call_{}", question.as_uuid().simple()));
    assert_eq!(name, "person_ask");
    assert_eq!(arguments, &asked);
    assert!(
        output.contains(&format!("answered your question {question}: dev")),
        "{output}"
    );
    assert!(
        !wire
            .user_input(&bodies[1])
            .contains("answered your question")
    );
}
