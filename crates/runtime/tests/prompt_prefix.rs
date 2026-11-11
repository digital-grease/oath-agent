//! A rendered prompt's prefix, stable through its last stable fragment.
//!
//! Through real sessions against loopback stubs speaking each live wire
//! format, a trusted folder's instruction file the stable fragment of the
//! user input: two consecutive calls in one turn, the second after a tool's
//! result, and the first call of the next turn, render bodies that agree
//! through the last stable fragment, the system content and the tools
//! included. It fails when anything volatile, a checkpoint, an observation,
//! task state or a time, renders before them. The Messages API's two cache
//! breakpoints are on what agrees.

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
enum Wire {
    Messages,
    Responses,
    ChatCompletions,
}

impl Wire {
    const ALL: [Self; 3] = [Self::Messages, Self::Responses, Self::ChatCompletions];

    fn path(self) -> &'static str {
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
            "[deployments.live]\nmodel = \"live\"\nprovider = \"{provider}\"\n\
             provider_model = \"live-model\"\nendpoint = \"{endpoint}\"\n{extra}"
        )
    }

    /// An answer calling `inspect.file` on `notes.txt`.
    fn tool_call(self) -> Value {
        let arguments = json!({ "path": "notes.txt" });
        match self {
            Self::Messages => json!({
                "id": "msg_1", "type": "message", "role": "assistant",
                "content": [{
                    "type": "tool_use", "id": "toolu_1", "name": "inspect_file",
                    "input": arguments
                }],
                "stop_reason": "tool_use",
                "usage": { "input_tokens": 10, "output_tokens": 1 }
            }),
            Self::Responses => json!({
                "id": "resp_1", "object": "response", "status": "completed",
                "output": [{
                    "type": "function_call", "id": "fc_1", "call_id": "call_1",
                    "name": "inspect_file", "arguments": arguments.to_string(),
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
                            "function": { "name": "inspect_file", "arguments": arguments.to_string() }
                        }]
                    },
                    "finish_reason": "tool_calls"
                }]
            }),
        }
    }

    /// An answer of `text`.
    fn text(self, text: &str) -> Value {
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
    fn prefix(self, body: &Value) -> (Value, Value, String) {
        let through = |text: &str| {
            let end = text
                .rfind(STABLE_END)
                .unwrap_or_else(|| panic!("no stable fragment in {text}"))
                + STABLE_END.len();
            text[..end].to_owned()
        };
        match self {
            Self::Messages => (
                body["system"].clone(),
                body["tools"].clone(),
                body["messages"][0]["content"][0].to_string(),
            ),
            Self::Responses => (
                body["instructions"].clone(),
                body["tools"].clone(),
                through(body["input"][0]["content"][0]["text"].as_str().unwrap()),
            ),
            Self::ChatCompletions => (
                body["messages"][0].clone(),
                body["tools"].clone(),
                through(body["messages"][1]["content"].as_str().unwrap()),
            ),
        }
    }

    /// The user input whole, as its text.
    fn user_input(self, body: &Value) -> String {
        match self {
            Self::Messages => body["messages"][0]["content"].to_string(),
            Self::Responses => body["input"][0]["content"][0]["text"]
                .as_str()
                .unwrap()
                .to_owned(),
            Self::ChatCompletions => body["messages"][1]["content"].as_str().unwrap().to_owned(),
        }
    }
}

/// How the instruction file's fragment ends, as every renderer wraps it.
const STABLE_END: &str = "</project_instruction>";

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
    (url, seen)
}

/// Two turns of one session in a trusted folder against `wire`'s stub: the
/// first calling a tool, then answering; the second answering. Every body
/// sent, in order.
async fn two_turns(wire: Wire) -> Vec<Value> {
    let dir = crate::scratch::tempdir().unwrap();
    let folder = dir.path().join("work");
    let config = dir.path().join("config");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(folder.join("AGENTS.md"), "Answer in one line.\n").unwrap();
    std::fs::write(folder.join("notes.txt"), "the build uses make\n").unwrap();
    let (url, seen) = stub(
        wire.path(),
        vec![
            wire.tool_call(),
            wire.text("read it"),
            wire.text("still here"),
        ],
    )
    .await;
    std::fs::write(
        config.join("models.toml"),
        format!(
            "schema_version = 1\n[models.live]\nfamily = \"live\"\nversion = \"1\"\n\
             context_limit = 200000\noutput_limit = 4096\ntools = true\n{}",
            wire.deployment(&url)
        ),
    )
    .unwrap();
    std::fs::write(
        config.join("credentials.toml"),
        "schema_version = 1\n[credentials.key]\ndeployment = \"live\"\n\
         keyring = { service = \"oath\", account = \"live\" }\n",
    )
    .unwrap();
    let db = Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
    let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
    let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
    let artifacts: Arc<dyn ArtifactStore> = Arc::new(
        LocalCasArtifactStore::open(dir.path().join("artifacts"), Arc::clone(&db), clock.clone())
            .unwrap(),
    );
    HostAuthority::new(Arc::clone(&db), Arc::clone(&writer), clock.clone())
        .trust_workspace(LOCAL_USER, &folder)
        .unwrap();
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
    let rt = InProcessSessionRuntime::with_credential_resolver(
        db,
        writer,
        artifacts,
        clock,
        config,
        Arc::new(Key),
    )
    .unwrap();
    let session = rt.create_session("read the notes").await.unwrap();
    for prompt in ["read the notes", "and now?"] {
        let outcome = rt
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
    let bodies = seen.lock().unwrap().clone();
    drop(rt);
    bodies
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
        let inputs: Vec<String> = bodies.iter().map(|body| wire.user_input(body)).collect();
        assert!(inputs[1].contains("the build uses make"), "{wire:?}");
        assert!(!inputs[0].contains("the build uses make"), "{wire:?}");
        assert!(inputs[2].contains("and now?"), "{wire:?}");
        if wire == Wire::Messages {
            // The two breakpoints are on what agrees.
            for body in &bodies {
                assert_eq!(
                    body["system"][0]["cache_control"],
                    json!({ "type": "ephemeral" })
                );
                assert_eq!(
                    body["messages"][0]["content"][0]["cache_control"],
                    json!({ "type": "ephemeral" })
                );
                assert!(body["messages"][0]["content"][1]["cache_control"].is_null());
            }
        }
    }
}
