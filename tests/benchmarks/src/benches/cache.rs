//! `PROMPT_CACHE`: the share of each call's rendered bytes shared with the call
//! before, over a scripted long session.
//!
//! A provider's prompt cache keeps a request's prefix: what a call renders
//! the same as the call before it, from its start, is what the provider
//! need not read again. The scripted adapter renders no request, so the
//! session runs against a stub of each live wire on the loopback, the
//! Messages API, the Responses API and Chat Completions, which answers
//! each request from a script and keeps the body it was sent: the bytes
//! are the host's own adapters' rendering, no request leaves the machine,
//! and the key the adapters are given is no key at all.
//!
//! The session is a folder the person trusts, its `AGENTS.md` the stable
//! fragment of every call, and each turn two calls: one that reads `notes.txt`
//! with `inspect.file`, and one that answers. Over its turns the transcript's
//! tail moves and checkpoints are written, as in any long session.
//!
//! **What a call shares.** A body is read in the order a provider's cache
//! reads a request, the tools, then the system content, then the
//! conversation (the order Anthropic documents), each part as its
//! JSON is sent; a call shares with the call before it the longest run of
//! bytes from the start that the two agree on. Where a body says a cache may end
//! is left out: the mark is on the newest message, so it moves at every call,
//! and a provider reads what is marked without it. **Provisional**: OpenAI
//! documents no order for its tools, and the same order is used for its two
//! wires, which puts the tools, the part that changes least, first. The
//! closed `BenchmarkUnit` has no ratio, so each wire's share is reported as
//! two dimensions in bytes, the bytes each call renders and the bytes it
//! does not share with the call before, both lower the better; the share is
//! one less their ratio.

use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use oath_core::eval::{BenchmarkSize, BenchmarkUnit};
use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock, SystemClock};
use oath_inference::credential::{CredentialError, CredentialResolver, CredentialSource, Secret};
use oath_runtime::extensions::ExtensionDirectories;
use oath_runtime::host_commands::HostAuthority;
use oath_runtime::instructions::InstructionNames;
use oath_runtime::restore_points::UndoSettings;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime as _,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventWriter};

use super::{Measured, directory, runtime, sized};
use crate::measure::Dimension;
use crate::{BenchError, BenchResult};

/// The fixture's version.
const FIXTURE: u32 = 1;

/// What the folder's `AGENTS.md` says: the stable fragment.
const INSTRUCTIONS: &str = "Answer in one line, and read the notes before answering.\n";

/// The turns of the session.
const fn turns(size: BenchmarkSize) -> usize {
    sized(size, 3, 30)
}

/// The three live wires, each with what its stub answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wire {
    /// Anthropic's Messages API.
    Messages,
    /// OpenAI's Responses API.
    Responses,
    /// Chat Completions, through the compatible adapter.
    ChatCompletions,
}

impl Wire {
    /// Every wire, in the order a run measures them.
    pub const ALL: [Self; 3] = [Self::Messages, Self::Responses, Self::ChatCompletions];

    /// How a dimension names it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Messages => "the Messages API",
            Self::Responses => "the Responses API",
            Self::ChatCompletions => "Chat Completions",
        }
    }

    const fn path(self) -> &'static str {
        match self {
            Self::Messages => "/v1/messages",
            Self::Responses => "/v1/responses",
            Self::ChatCompletions => "/v1/chat/completions",
        }
    }

    /// The deployment's lines of `models.toml` at `endpoint`.
    fn deployment(self, endpoint: &str) -> String {
        let (provider, extra) = match self {
            Self::Messages => ("anthropic", "credential = \"key\"\n"),
            Self::Responses => ("openai", "credential = \"key\"\n"),
            Self::ChatCompletions => ("openai_compatible", "local_network = true\n"),
        };
        format!(
            "[deployments.stub]\nmodel = \"stub\"\nprovider = \"{provider}\"\n\
             provider_model = \"stub-model\"\nendpoint = \"{endpoint}\"\n{extra}"
        )
    }

    /// The `n`th answer calling `inspect.file` on `notes.txt`.
    fn tool_call(self, n: usize) -> Value {
        let arguments = json!({ "path": "notes.txt" });
        match self {
            Self::Messages => json!({
                "id": format!("msg_call_{n}"), "type": "message", "role": "assistant",
                "content": [{
                    "type": "tool_use", "id": format!("toolu_{n}"), "name": "inspect_file",
                    "input": arguments
                }],
                "stop_reason": "tool_use",
                "usage": { "input_tokens": 10, "output_tokens": 1 }
            }),
            Self::Responses => json!({
                "id": format!("resp_call_{n}"), "object": "response", "status": "completed",
                "output": [{
                    "type": "function_call", "id": format!("fc_{n}"),
                    "call_id": format!("call_{n}"), "name": "inspect_file",
                    "arguments": arguments.to_string(), "status": "completed"
                }],
                "usage": {
                    "input_tokens": 10,
                    "input_tokens_details": { "cached_tokens": 0 },
                    "output_tokens": 1
                }
            }),
            Self::ChatCompletions => json!({
                "id": format!("chatcmpl-call-{n}"), "object": "chat.completion",
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant", "content": null,
                        "tool_calls": [{
                            "id": format!("call_{n}"), "type": "function",
                            "function": { "name": "inspect_file", "arguments": arguments.to_string() }
                        }]
                    },
                    "finish_reason": "tool_calls"
                }]
            }),
        }
    }

    /// The `n`th answer in words.
    fn text(self, n: usize) -> Value {
        let text = format!("the build uses make, answer {n}");
        match self {
            Self::Messages => json!({
                "id": format!("msg_text_{n}"), "type": "message", "role": "assistant",
                "content": [{ "type": "text", "text": text }],
                "stop_reason": "end_turn",
                "usage": { "input_tokens": 10, "output_tokens": 1 }
            }),
            Self::Responses => json!({
                "id": format!("resp_text_{n}"), "object": "response", "status": "completed",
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
                "id": format!("chatcmpl-text-{n}"), "object": "chat.completion",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": text },
                    "finish_reason": "stop"
                }]
            }),
        }
    }

    /// A body's parts, in the order a provider's cache reads them (module
    /// documentation).
    const fn parts(self) -> &'static [&'static str] {
        match self {
            Self::Messages => &["tools", "system", "messages"],
            Self::Responses => &["tools", "instructions", "input"],
            Self::ChatCompletions => &["tools", "messages"],
        }
    }

    /// `body` as its cache reads it: each part's JSON, in the order the
    /// module's documentation gives, an absent part rendering nothing.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError`] for a body that is no JSON object, or one
    /// without its conversation, the part every call carries.
    pub fn rendered(self, body: &[u8]) -> BenchResult<Vec<u8>> {
        let mut value: Value = serde_json::from_slice(body)
            .map_err(|e| BenchError::from_cause("a request's body", e))?;
        unmark(&mut value);
        let parts = self.parts();
        if !value.is_object() || value.get(parts[parts.len() - 1]).is_none() {
            return Err(BenchError(format!(
                "a request to {} without its conversation",
                self.name()
            )));
        }
        let mut out = Vec::new();
        for part in parts {
            if let Some(part) = value.get(part) {
                out.extend(
                    serde_json::to_vec(part)
                        .map_err(|e| BenchError::from_cause("a request's part", e))?,
                );
            }
        }
        Ok(out)
    }
}

/// `value` without its marks of where a provider's cache may end.
fn unmark(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            fields.remove("cache_control");
            fields.remove("prompt_cache_breakpoint");
            fields.values_mut().for_each(unmark);
        }
        Value::Array(items) => items.iter_mut().for_each(unmark),
        _ => {}
    }
}

/// How many bytes, from the start, `a` and `b` agree on.
#[must_use]
pub fn shared_prefix(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

/// The bytes each call rendered, and the bytes of each after the first it
/// does not share with the call before: two samples per call but the
/// first.
///
/// # Errors
///
/// Returns [`BenchError`] for fewer than two calls, which share nothing to
/// measure.
pub fn unshared(rendered: &[Vec<u8>]) -> BenchResult<(Vec<u64>, Vec<u64>)> {
    if rendered.len() < 2 {
        return Err(BenchError(format!(
            "{} calls: a share needs two",
            rendered.len()
        )));
    }
    let mut sizes = Vec::with_capacity(rendered.len() - 1);
    let mut fresh = Vec::with_capacity(rendered.len() - 1);
    for pair in rendered.windows(2) {
        let shared = shared_prefix(&pair[0], &pair[1]);
        sizes.push(pair[1].len() as u64);
        fresh.push((pair[1].len() - shared) as u64);
    }
    Ok((sizes, fresh))
}

/// The dimension of the bytes each call to `wire` renders.
#[must_use]
pub fn rendered_dimension(wire: Wire) -> String {
    format!("bytes each call renders, {}", wire.name())
}

/// The dimension of the bytes each call to `wire` does not share with the
/// call before.
#[must_use]
pub fn unshared_dimension(wire: Wire) -> String {
    format!(
        "bytes each call does not share with the call before, {}",
        wire.name()
    )
}

pub(super) fn run(size: BenchmarkSize, dir: &Path) -> BenchResult<Measured> {
    let rt = runtime()?;
    let mut dimensions = Vec::new();
    for wire in Wire::ALL {
        let bodies = rt.block_on(session(wire, &dir.join(format!("{wire:?}")), turns(size)))?;
        let rendered = bodies
            .iter()
            .map(|body| wire.rendered(body))
            .collect::<BenchResult<Vec<_>>>()?;
        let (sizes, fresh) = unshared(&rendered)?;
        dimensions.push(Dimension::of(
            &rendered_dimension(wire),
            BenchmarkUnit::Bytes,
            sizes,
        ));
        dimensions.push(Dimension::of(
            &unshared_dimension(wire),
            BenchmarkUnit::Bytes,
            fresh,
        ));
    }
    Ok(Measured::of(FIXTURE, dimensions))
}

/// A key that is no key: the stubs read none.
#[derive(Debug)]
struct NoKey;

impl CredentialResolver for NoKey {
    fn resolve(&self, _: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        Ok(Secret::new("not-a-key".to_owned()))
    }
}

/// The session's `turns` turns against `wire`'s stub in `dir`: every body
/// it was sent, in order, two to a turn.
async fn session(wire: Wire, dir: &Path, turns: usize) -> BenchResult<Vec<Vec<u8>>> {
    let dir = directory(dir)?;
    let folder = directory(&dir.join("work"))?;
    let config = directory(&dir.join("config"))?;
    let write = |path: &Path, text: &str| {
        std::fs::write(path, text)
            .map_err(|e| BenchError::from_cause(&path.display().to_string(), e))
    };
    write(&folder.join("AGENTS.md"), INSTRUCTIONS)?;
    write(&folder.join("notes.txt"), "the build uses make\n")?;
    let replies = (0..turns)
        .flat_map(|n| [wire.tool_call(n), wire.text(n)])
        .collect();
    let (url, seen) = stub(wire.path(), replies).await?;
    write(
        &config.join("models.toml"),
        &format!(
            "schema_version = 1\n[models.stub]\nfamily = \"stub\"\nversion = \"1\"\n\
             context_limit = 200000\noutput_limit = 4096\ntools = true\n{}",
            wire.deployment(&url)
        ),
    )?;
    write(
        &config.join("credentials.toml"),
        "schema_version = 1\n[credentials.key]\ndeployment = \"stub\"\n\
         keyring = { service = \"oath\", account = \"stub\" }\n",
    )?;
    let fail =
        |what: &'static str| move |e: oath_store::StoreError| BenchError::from_cause(what, e);
    let runtime_fail =
        |what: &'static str| move |e: oath_runtime::RuntimeError| BenchError::from_cause(what, e);
    let db = Arc::new(
        Database::open(DatabaseConfig::new(dir.join("state.db"))).map_err(fail("a store"))?,
    );
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let writer = Arc::new(EventWriter::new(Arc::clone(&db), Arc::clone(&clock), 64));
    let artifacts: Arc<dyn ArtifactStore> = Arc::new(
        LocalCasArtifactStore::open(dir.join("artifacts"), Arc::clone(&db), Arc::clone(&clock))
            .map_err(fail("an artifact store"))?,
    );
    HostAuthority::new(Arc::clone(&db), Arc::clone(&writer), Arc::clone(&clock))
        .trust_workspace(LOCAL_USER, &folder)
        .map_err(runtime_fail("trusting the folder"))?;
    let settings = UndoSettings {
        enabled: false,
        ..UndoSettings::host()
    };
    let config = RuntimeConfig::new(&folder, ModelSource::Configured)
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .with_state_dir(dir.join("state"))
        .with_undo(settings)
        .granting(tool_capabilities())
        .map_err(runtime_fail("the tools' grants"))?
        .with_instruction_names(InstructionNames::agents_only())
        .with_extension_directories(ExtensionDirectories {
            system: None,
            user: Some(config),
            project: false,
        });
    let host = InProcessSessionRuntime::with_credential_resolver(
        db,
        writer,
        artifacts,
        clock,
        config,
        Arc::new(NoKey),
    )
    .map_err(runtime_fail("a runtime"))?;
    let session = host
        .create_session("read the notes")
        .await
        .map_err(runtime_fail("a session"))?;
    for n in 0..turns {
        let outcome = host
            .prompt(
                session,
                &format!("read the notes, {n}"),
                Cancellation::new(),
            )
            .await
            .map_err(runtime_fail("a turn"))?;
        if outcome.outcome != LoopOutcome::TurnComplete || outcome.model_calls != 2 {
            return Err(BenchError(format!(
                "a turn against {} ended {:?} after {} calls: {:?}",
                wire.name(),
                outcome.outcome,
                outcome.model_calls,
                outcome.failure
            )));
        }
    }
    drop(host);
    let bodies = seen
        .lock()
        .map_err(|_| BenchError("the stub's record was poisoned".to_owned()))?
        .clone();
    if bodies.len() != 2 * turns {
        return Err(BenchError(format!(
            "{} was sent {} requests in {turns} turns, not two each",
            wire.name(),
            bodies.len()
        )));
    }
    Ok(bodies)
}

/// A loopback server at `path` answering each request with the next of
/// `replies`, keeping each body it was sent.
async fn stub(path: &str, replies: Vec<Value>) -> BenchResult<(String, Arc<Mutex<Vec<Vec<u8>>>>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| BenchError::from_cause("the stub's socket", e))?;
    let address = listener
        .local_addr()
        .map_err(|e| BenchError::from_cause("the stub's socket", e))?;
    let url = format!("http://{address}{path}");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let replies = Arc::new(Mutex::new(std::collections::VecDeque::from(replies)));
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            let reply = replies
                .lock()
                .ok()
                .and_then(|mut replies| replies.pop_front())
                .unwrap_or(Value::Null);
            tokio::spawn(async move {
                let Some(body) = read_body(&mut socket).await else {
                    return;
                };
                if let Ok(mut log) = log.lock() {
                    log.push(body);
                }
                let body = reply.to_string();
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
    Ok((url, seen))
}

/// A request's body, read whole by its `content-length`.
async fn read_body(socket: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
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
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if raw.len() >= end + 4 + length {
            return Some(raw[end + 4..end + 4 + length].to_vec());
        }
    }
}
