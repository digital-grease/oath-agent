//! MCP tools called end to end, against a remote server scripted on this
//! machine: a search connects and lists the catalog, a selected tool is offered
//! and called, every call is asked about first, the credential reaches the
//! server only through the gateway, and the result is external evidence with
//! its media kept as an artifact.

use std::sync::{Arc, Mutex};

use oath_core::authority::EvidenceAuthority;
use oath_core::capability::{ApprovalResolution, GrantSubject};
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::SessionId;
use oath_core::inference::CredentialSource;
use oath_core::operation::RecoveryStrategy;
use oath_core::principal::LOCAL_USER;
use oath_core::secret::{CredentialError, CredentialResolver, Secret};
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{approval, operation, session};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// The material the scripted resolver hands out: the binding's name, so a
/// test sees which binding reached the server.
#[derive(Debug)]
struct Named;

impl CredentialResolver for Named {
    fn resolve(&self, name: &str, sources: &[CredentialSource]) -> Result<Secret, CredentialError> {
        assert!(!sources.is_empty(), "a stored binding names its sources");
        Ok(Secret::new(format!("{}{name}", "tok-")))
    }
}

/// What the server was sent: each request's method and its authorization.
type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

/// A remote MCP server on a loopback port: `get_issue` reads, `close_issue`
/// writes; a call answers with text and an image.
async fn server() -> (u16, Seen) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let record = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let record = Arc::clone(&record);
            tokio::spawn(async move {
                let mut buffer = vec![0_u8; 256 * 1024];
                let mut read = 0;
                let (head, body) = loop {
                    let Ok(n) = stream.read(&mut buffer[read..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    read += n;
                    let text = String::from_utf8_lossy(&buffer[..read]).into_owned();
                    if let Some(split) = text.find("\r\n\r\n") {
                        let length: usize = text[..split]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")
                                    .map(|v| v.trim().parse().unwrap())
                            })
                            .unwrap_or(0);
                        if read >= split + 4 + length {
                            break (
                                text[..split].to_owned(),
                                text[split + 4..split + 4 + length].to_owned(),
                            );
                        }
                    }
                };
                let authorization = head.lines().find_map(|l| {
                    l.to_ascii_lowercase()
                        .starts_with("authorization:")
                        .then(|| l["authorization:".len()..].trim().to_owned())
                });
                let message: Value = serde_json::from_str(&body).unwrap();
                let method = message["method"].as_str().unwrap_or("").to_owned();
                record.lock().unwrap().push((method.clone(), authorization));
                let answer = |result: Value| json!({"jsonrpc": "2.0", "id": message["id"], "result": result});
                let reply = match method.as_str() {
                    "initialize" => Some(answer(json!({
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "tracker", "version": "1", "title": "Issue tracker"},
                    }))),
                    "tools/list" => Some(answer(json!({"tools": [
                        {"name": "get_issue", "description": "Read an issue by id.",
                         "inputSchema": {"type": "object", "required": ["id"],
                                         "properties": {"id": {"type": "integer"}}}},
                        {"name": "close_issue", "description": "Close an issue by id.",
                         "inputSchema": {"type": "object", "required": ["id"],
                                         "properties": {"id": {"type": "integer"}}}},
                    ]}))),
                    "tools/call" => {
                        let id = &message["params"]["arguments"]["id"];
                        Some(answer(json!({"content": [
                            {"type": "text", "text": format!("issue {id} is open")},
                            {"type": "image", "data": "aGk=", "mimeType": "image/png"},
                        ]})))
                    }
                    _ => None,
                };
                let (status, body) = match reply {
                    Some(reply) => ("200 OK", reply.to_string()),
                    None => ("202 Accepted", String::new()),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\nmcp-session-id: s-1\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new(port: u16) -> Self {
        Self::with_ids(port, None)
    }

    /// A lab whose writer mints `ids`' identifiers, when given.
    fn with_ids(port: u16, ids: Option<Arc<dyn oath_core::ids::IdSource>>) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace")).unwrap();
        let config = dir.path().join("config");
        std::fs::create_dir_all(config.join("integrations")).unwrap();
        std::fs::write(
            config.join("integrations/tracker.toml"),
            format!(
                "schema_version = 1\ntransport = \"http\"\nurl = \"http://127.0.0.1:{port}/mcp\"\n\
                 credential = \"tracker\"\nread = [\"get_issue\"]\n"
            ),
        )
        .unwrap();
        std::fs::write(
            config.join("credentials.toml"),
            "schema_version = 1\n[credentials.tracker]\nintegration = \"tracker\"\nenvironment = \"TRACKER_TOKEN\"\n",
        )
        .unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = EventWriter::new(Arc::clone(&db), clock.clone(), 64);
        let writer = Arc::new(match ids {
            Some(ids) => writer.with_ids(ids),
            None => writer,
        });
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

    fn runtime(&self, turns: &[Value], grants: Vec<&str>) -> InProcessSessionRuntime {
        self.runtime_with(turns, grants, None)
    }

    /// As [`Self::runtime`], running Python from `python` when given.
    fn runtime_with(
        &self,
        turns: &[Value],
        grants: Vec<&str>,
        python: Option<std::path::PathBuf>,
    ) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(grants)
        .unwrap()
        .with_extension_directories(ExtensionDirectories {
            system: None,
            user: Some(self.dir.path().join("config")),
            project: false,
        });
        let config = match python {
            Some(data) => config.with_python(data),
            None => config,
        };
        InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
            Arc::new(Named),
        )
        .unwrap()
    }

    fn events(&self, session: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
    }

    fn all_events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::after(oath_core::event::GlobalSeq::new(0)))
            .unwrap()
    }

    /// What every call of `tool` returned, or why it failed, in order.
    fn observed(&self, session: SessionId, tool: &str) -> Vec<(bool, String)> {
        let events = self.events(session);
        events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .filter_map(|operation| {
                events.iter().find_map(|e| match &e.payload {
                    DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                        Some((true, inline(&c.observation)))
                    }
                    // Failed, cancelled or unknown.
                    payload => payload
                        .operation_ending()
                        .filter(|(id, _, _)| *id == operation)
                        .map(|(_, _, error)| (false, error.to_owned())),
                })
            })
            .collect()
    }

    fn answer(&self, session_id: SessionId, resolution: ApprovalResolution) {
        let reader = self.db.reader().unwrap();
        let task = session::get(&reader, session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap();
        let pending = approval::list_for_task(&reader, task)
            .unwrap()
            .into_iter()
            .find(|a| a.status == oath_core::capability::ApprovalStatus::Pending)
            .expect("an approval was raised");
        ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn Clock>,
        )
        .resolve(pending.id, resolution, LOCAL_USER)
        .unwrap();
    }
}

fn inline(content: &ContentRef) -> String {
    match content {
        ContentRef::Inline { text, .. } => text.clone(),
        ContentRef::Artifact { digest_text, .. } => digest_text.clone(),
    }
}

fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn call(name: &str, arguments: Value) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{
            "kind": "TOOL_CALL",
            "call_id": "1",
            "name": name,
            "arguments": arguments.to_string()
        }]
    })
}

// A search connects to the server and lists its catalog; a selected tool is
// called once a person answers the question every call is asked; the credential
// reaches the server as the gateway's, under the session's `secrets.use`; the
// result is external evidence and its image an artifact; a read tool is retried
// safely.
#[tokio::test(flavor = "multi_thread")]
async fn a_selected_tool_is_called_once_a_person_answers() {
    let (port, seen) = server().await;
    let lab = Lab::new(port);
    let rt = lab.runtime(
        &[
            call("integrations.search_tools", json!({"query": "issue"})),
            call("integrations.use", json!({"tool": "mcp.tracker.get_issue"})),
            call("mcp.tracker.get_issue", json!({"id": 7})),
            text("done"),
        ],
        vec!["integration.catalog.read"],
    );
    assert!(
        rt.extension_notices().is_empty(),
        "{:?}",
        rt.extension_notices()
    );
    let session_id = rt.create_session("issues").await.unwrap();
    let waited = rt
        .prompt(session_id, "check issue 7", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        waited.outcome,
        LoopOutcome::Waiting,
        "the call is asked about"
    );

    let (ok, found) = lab
        .observed(session_id, "integrations.search_tools")
        .pop()
        .unwrap();
    assert!(ok && found.contains("mcp.tracker.get_issue"), "{found}");
    let (ok, used) = lab.observed(session_id, "integrations.use").pop().unwrap();
    assert!(ok, "{used}");

    // The question names the integration whose tool it is.
    {
        let reader = lab.db.reader().unwrap();
        let task = session::get(&reader, session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap();
        let asked = approval::list_for_task(&reader, task).unwrap();
        let tracker = oath_store::repository::extension::find_integration(&reader, "tracker")
            .unwrap()
            .unwrap()
            .extension_id;
        assert_eq!(asked[0].extension_id, Some(tracker), "{asked:?}");
    }
    lab.answer(session_id, ApprovalResolution::AllowedOnce);
    let resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    let (ok, result) = lab
        .observed(session_id, "mcp.tracker.get_issue")
        .pop()
        .unwrap();
    assert!(ok, "{result}");
    assert!(result.contains("issue 7 is open"), "{result}");
    assert!(result.contains("stored as artifact"), "{result}");
    // The operation records which integration answered, by its identity and the
    // digest of the configuration it was called at.
    let record = oath_store::repository::extension::get(
        &lab.db.reader().unwrap(),
        oath_store::repository::extension::find_integration(&lab.db.reader().unwrap(), "tracker")
            .unwrap()
            .unwrap()
            .extension_id,
    )
    .unwrap()
    .unwrap();
    assert!(
        result.starts_with(&format!(
            "integration {} {}, mcp.tracker.get_issue, returned: ",
            record.identity.qualified(),
            record.identity.digest
        )),
        "{result}"
    );

    // The credential: the gateway's, the binding's, on every request to the
    // server, and held by the integration session, never an agent.
    let seen = seen.lock().unwrap().clone();
    assert!(seen.iter().any(|(m, _)| m == "tools/call"));
    assert!(
        seen.iter()
            .all(|(_, auth)| auth.as_deref() == Some("Bearer tok-tracker")),
        "{seen:?}"
    );
    let secrets: Vec<_> = lab
        .all_events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::CapabilityGrantIssued(issued)
                if issued.capability.to_string() == "secrets.use" =>
            {
                Some(issued.subject)
            }
            _ => None,
        })
        .collect();
    assert_eq!(secrets.len(), 1);
    assert!(
        matches!(secrets[0], GrantSubject::IntegrationSession { session_id: s, .. } if s == session_id)
    );

    // External evidence, from an external source; a read is safely retried.
    let events = lab.events(session_id);
    let called = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "mcp.tracker.get_issue" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .unwrap();
    let record = operation::get(&lab.db.reader().unwrap(), called)
        .unwrap()
        .unwrap();
    assert_eq!(record.recovery_strategy, RecoveryStrategy::SafeRetry);
    assert_eq!(
        record.dispatched_at, None,
        "a read is never marked"
    );
    let reader = lab.db.reader().unwrap();
    let last = oath_store::repository::inference::latest_manifest_for_session(&reader, session_id)
        .unwrap()
        .unwrap();
    assert!(
        last.selected_fragments
            .iter()
            .any(|f| f.source_ref.contains(&called.to_string())
                && f.evidence_authority == Some(EvidenceAuthority::ExternalSource)),
        "{:?}",
        last.selected_fragments
            .iter()
            .map(|f| (&f.source_ref, f.evidence_authority))
            .collect::<Vec<_>>()
    );
}

// A tool is called only once selected, and only with arguments its schema
// accepts, checked before anything is sent; a write tool is recorded as
// ambiguous, never retried blindly.
#[tokio::test(flavor = "multi_thread")]
async fn a_tool_is_called_only_selected_and_with_arguments_its_schema_accepts() {
    let (port, seen) = server().await;
    let lab = Lab::new(port);
    let rt = lab.runtime(
        &[
            call("mcp.tracker.close_issue", json!({"id": 7})),
            call("integrations.search_tools", json!({"query": "close"})),
            call(
                "integrations.use",
                json!({"tool": "mcp.tracker.close_issue"}),
            ),
            call("mcp.tracker.close_issue", json!({"id": "seven"})),
            call("mcp.tracker.close_issue", json!({"id": 7})),
            text("done"),
        ],
        vec!["integration.catalog.read"],
    );
    let session_id = rt.create_session("issues").await.unwrap();
    let waited = rt
        .prompt(session_id, "close 7", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);
    let observed = lab.observed(session_id, "mcp.tracker.close_issue");
    assert_eq!(observed.len(), 2, "{observed:?}");
    assert!(
        !observed[0].0 && observed[0].1.contains("select the tool"),
        "{observed:?}"
    );
    assert!(
        !observed[1].0 && observed[1].1.contains("schema"),
        "{observed:?}"
    );
    assert!(
        !seen.lock().unwrap().iter().any(|(m, _)| m == "tools/call"),
        "nothing was sent"
    );
    let held = lab
        .events(session_id)
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "mcp.tracker.close_issue" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .next_back()
        .unwrap();
    let record = operation::get(&lab.db.reader().unwrap(), held)
        .unwrap()
        .unwrap();
    assert_eq!(
        record.recovery_strategy,
        RecoveryStrategy::NonIdempotentAmbiguous
    );
    assert_eq!(record.dispatched_at, None, "held, never sent");

    // Answered, it is sent once, marked dispatched before its request left.
    lab.answer(session_id, ApprovalResolution::AllowedOnce);
    let resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(
        seen.lock()
            .unwrap()
            .iter()
            .filter(|(m, _)| m == "tools/call")
            .count(),
        1
    );
    let on_its_stream: Vec<String> = lab
        .all_events()
        .into_iter()
        .filter(|e| e.stream == oath_core::event::StreamRef::operation(held))
        .map(|e| e.event_type.as_str().to_owned())
        .collect();
    assert_eq!(
        on_its_stream,
        [
            "operation.authorized",
            "operation.started",
            "operation.dispatched",
            "operation.completed"
        ]
    );
    // Selecting a tool is recorded in this host's store with its outcome,
    // so it is safe to do again and, as a read, is not marked: one its host
    // stopped is settled `CANCELLED` either way.
    let used = lab
        .events(session_id)
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "integrations.use" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .unwrap();
    assert!(
        operation::get(&lab.db.reader().unwrap(), used)
            .unwrap()
            .unwrap()
            .dispatched_at
            .is_none()
    );
}

// A person's refusal is final for the call: nothing is sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_call_sends_nothing() {
    let (port, seen) = server().await;
    let lab = Lab::new(port);
    let rt = lab.runtime(
        &[
            call("integrations.search_tools", json!({"query": "issue"})),
            call("integrations.use", json!({"tool": "mcp.tracker.get_issue"})),
            call("mcp.tracker.get_issue", json!({"id": 7})),
            text("done"),
        ],
        vec!["integration.catalog.read"],
    );
    let session_id = rt.create_session("issues").await.unwrap();
    rt.prompt(session_id, "check issue 7", Cancellation::new())
        .await
        .unwrap();
    lab.answer(session_id, ApprovalResolution::Denied);
    rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert!(!lab.observed(session_id, "mcp.tracker.get_issue")[0].0);
    assert!(!seen.lock().unwrap().iter().any(|(m, _)| m == "tools/call"));
}

// Invariant 10: Python is not a way to raise a third party's words into a
// direct observation. An execution that called a selected MCP tool, under the
// session's own answer, gets the tool's content items and its media as
// artifacts, and its own result carries the tool's `EXTERNAL_SOURCE` authority:
// recorded on its completion, said in its observation, and in every fragment it
// becomes, in its turn and later.
#[tokio::test(flavor = "multi_thread")]
async fn an_execution_that_read_an_mcp_result_is_never_a_direct_observation() {
    let (port, _seen) = server().await;
    let lab = Lab::with_ids(port, Some(Arc::new(oath_core::ids::SeededIds::new(18))));
    let python = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&python)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    let code = "import json\nfrom oath import _channel\n\
                r = await _channel.call('integrations', 'call', \
                {'tool': 'mcp.tracker.get_issue', 'arguments': {'id': 8}})\n\
                print('kinds=' + json.dumps([c['kind'] for c in r['content']]))\n\
                print('text=' + json.dumps(r['content'][0]['text']))\n\
                'issue 8 read'";
    let rt = lab.runtime_with(
        &[
            call("integrations.search_tools", json!({"query": "issue"})),
            call("integrations.use", json!({"tool": "mcp.tracker.get_issue"})),
            call("mcp.tracker.get_issue", json!({"id": 7})),
            call("python.execute", json!({"code": code})),
            text("done"),
            text("still done"),
        ],
        vec!["integration.catalog.read", "process.exec"],
        Some(python),
    );
    let session_id = rt.create_session("issues").await.unwrap();
    let waited = rt
        .prompt(session_id, "check issues 7 and 8", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);
    // For the session: the code's call of the same tool asks no one again.
    lab.answer(session_id, ApprovalResolution::AllowedSession);
    let resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);

    let events = lab.events(session_id);
    let execution = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "python.execute" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .expect("the code ran");
    let completed = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::OperationCompleted(c) if c.operation_id == execution => Some(c.clone()),
            _ => None,
        })
        .expect("the execution completed");
    let observation = inline(&completed.observation);
    assert_eq!(
        completed.evidence_authority,
        Some(EvidenceAuthority::ExternalSource),
        "{observation}"
    );
    assert!(
        observation.contains("evidence: EXTERNAL_SOURCE")
            && observation.contains("mcp.tracker.get_issue"),
        "{observation}"
    );
    assert!(
        observation.contains(r#"kinds=["TEXT", "ARTIFACT"]"#),
        "{observation}"
    );
    assert!(
        observation.contains(r#"text="issue 8 is open""#),
        "{observation}"
    );
    // The code's call was the tool's call, from the execution, and ran.
    let calls: Vec<bool> = lab
        .observed(session_id, "mcp.tracker.get_issue")
        .into_iter()
        .map(|(ok, _)| ok)
        .collect();
    assert_eq!(calls, vec![true, true], "the model's and the code's");

    let fragments = |label: &str| {
        let reader = lab.db.reader().unwrap();
        let last =
            oath_store::repository::inference::latest_manifest_for_session(&reader, session_id)
                .unwrap()
                .unwrap();
        let of_execution: Vec<_> = last
            .selected_fragments
            .iter()
            .filter(|f| f.source_ref.contains(&execution.to_string()))
            .map(|f| f.evidence_authority)
            .collect();
        assert!(
            !of_execution.is_empty(),
            "{label}: the result is in context"
        );
        assert!(
            of_execution
                .iter()
                .all(|a| *a == Some(EvidenceAuthority::ExternalSource)),
            "{label}: {of_execution:?}"
        );
    };
    fragments("its own turn");
    // A later turn carries it as an earlier result, no stronger.
    let again = rt
        .prompt(session_id, "and now?", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(again.outcome, LoopOutcome::TurnComplete);
    fragments("a later turn");
    rt.shutdown().await;
}

// Code is no way around the secret gate. A call `oath.integrations` makes, of a
// tool and of a resource, whose arguments hold a credential is refused as the
// model's is, before it is recorded or sent, the code told why by the kind it
// can catch; and no part of the value reaches the ledger, which holds the code
// that built it reversed. (The code drops its own variable before it ends: what
// an execution's namespace holds is listed in its observation, the code's own
// state on the host, which the gate does not judge.)
#[tokio::test(flavor = "multi_thread")]
async fn a_call_from_code_holding_a_credential_is_refused_before_it_is_recorded_or_sent() {
    let (port, seen) = server().await;
    let lab = Lab::new(port);
    let python = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&python)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    const BODY: &str = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9";
    let reversed: String = BODY.chars().rev().collect();
    let code = format!(
        "from oath import integrations\n\
         from oath.errors import InvalidArguments\n\
         t = 'ghp' + '_' + ''.join(reversed('{reversed}'))\n\
         for name, send in [\n\
         \x20   ('call', lambda: integrations.call('mcp.tracker.get_issue', id=8, token=t)),\n\
         \x20   ('read', lambda: integrations.read_resource('tracker', 'tracker://x?t=' + t)),\n\
         ]:\n\
         \x20   try:\n\
         \x20       await send()\n\
         \x20       print('sent=' + name)\n\
         \x20   except InvalidArguments as refused:\n\
         \x20       print('refused=' + name + ': ' + str(refused))\n\
         del t, send\n\
         'checked'"
    );
    let rt = lab.runtime_with(
        &[
            call("integrations.search_tools", json!({"query": "issue"})),
            call("integrations.use", json!({"tool": "mcp.tracker.get_issue"})),
            call("python.execute", json!({"code": code})),
            text("done"),
        ],
        vec!["integration.catalog.read", "process.exec"],
        Some(python),
    );
    let session_id = rt.create_session("issues").await.unwrap();
    let done = rt
        .prompt(session_id, "check issue 8", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(done.outcome, LoopOutcome::TurnComplete, "nothing was asked");
    let (ok, observation) = lab
        .observed(session_id, "python.execute")
        .pop()
        .expect("the code ran");
    assert!(ok, "{observation}");
    for name in ["call", "read"] {
        assert!(
            observation.contains(&format!("refused={name}: ")),
            "{observation}"
        );
        assert!(
            !observation.contains(&format!("sent={name}")),
            "{observation}"
        );
    }
    assert!(observation.contains("a GitHub token"), "{observation}");
    // The code's calls, recorded withheld, and refused.
    for tool in ["mcp.tracker.get_issue", "integrations.read_resource"] {
        let calls = lab.observed(session_id, tool);
        assert_eq!(calls.len(), 1, "{tool}");
        assert!(!calls[0].0, "{tool}: {:?}", calls[0]);
    }
    assert!(
        !seen
            .lock()
            .unwrap()
            .iter()
            .any(|(m, _)| m == "tools/call" || m == "resources/read")
    );
    let ledger: String = lab
        .all_events()
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .collect();
    assert!(!ledger.contains(BODY), "the value reached the ledger");
    rt.shutdown().await;
}
