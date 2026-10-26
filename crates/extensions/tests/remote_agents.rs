//! Remote agents: configured by the system or the person and never a
//! project, their cards read, kept and enabled at a digest, and the A2A
//! client against a loopback agent.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use oath_core::event::{DisableCause, DomainEvent, StreamRef};
use oath_core::extension::{ExtensionSource, ExtensionStatus};
use oath_core::ids::ExtensionId;
use oath_core::remote_agent::RemoteTaskState;
use oath_core::secret::Secret;
use oath_core::time::{FixedClock, Timestamp};
use oath_extensions::a2a::{A2aClient, A2aError, Outbound, OutboundFile, PartView, Sent, Update};
use oath_extensions::enablement::{self, EnablementError};
use oath_extensions::http::{HttpClient, HyperClient};
use oath_extensions::{Discovery, ExtensionDirectories, FoundKind, ProjectRoot, discover, sync};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::extension;
use oath_store::{
    Database, DatabaseConfig, EventQuery, EventStore as _, EventWriter, SqliteEventStore,
};

// ── A loopback agent ────────────────────────────────────────────────────────

/// One request the agent received.
#[derive(Debug, Clone)]
struct Received {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Value,
}

impl Received {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// What the agent answers: a status line, a content type and a body, or
/// nothing at all, the connection closed unanswered.
enum Answer {
    Reply(&'static str, &'static str, String),
    Hang,
}

type Script = Box<dyn FnMut(&Received) -> Answer + Send>;

struct Agent {
    port: u16,
    received: Arc<Mutex<Vec<Received>>>,
    script: Arc<Mutex<Script>>,
}

impl Agent {
    async fn start(script: Script) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::new()));
        let script = Arc::new(Mutex::new(script));
        let (seen, answer) = (Arc::clone(&received), Arc::clone(&script));
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let (seen, answer) = (Arc::clone(&seen), Arc::clone(&answer));
                tokio::spawn(async move {
                    let Some(request) = read_request(&mut stream).await else {
                        return;
                    };
                    seen.lock().unwrap().push(request.clone());
                    let reply = (answer.lock().unwrap())(&request);
                    match reply {
                        Answer::Hang => drop(stream),
                        Answer::Reply(status, content_type, body) => {
                            let head = format!(
                                "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\n\
                                 content-length: {}\r\nconnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(body.as_bytes()).await;
                        }
                    }
                });
            }
        });
        Self {
            port,
            received,
            script,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }

    fn answer(&self, script: Script) {
        *self.script.lock().unwrap() = script;
    }
}

async fn read_request(stream: &mut tokio::net::TcpStream) -> Option<Received> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&buffer).into_owned();
        let Some(split) = text.find("\r\n\r\n") else {
            continue;
        };
        let mut lines = text[..split].lines();
        let mut first = lines.next()?.split(' ');
        let method = first.next()?.to_owned();
        let path = first.next()?.to_owned();
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let length: usize = headers
            .iter()
            .find(|(n, _)| n == "content-length")
            .map_or(0, |(_, v)| v.parse().unwrap());
        if buffer.len() < split + 4 + length {
            continue;
        }
        let body = &buffer[split + 4..split + 4 + length];
        return Some(Received {
            method,
            path,
            headers,
            body: serde_json::from_slice(body).unwrap_or(Value::Null),
        });
    }
}

fn card(endpoint: &str) -> Value {
    json!({
        "name": "Reviewer",
        "description": "Reviews a change",
        "version": "2.1.0",
        "supportedInterfaces": [
            {"url": endpoint, "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}
        ],
        "capabilities": {"streaming": true},
        "securitySchemes": {"bearer": {"httpAuthSecurityScheme": {"scheme": "Bearer"}}},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [{"id": "review", "name": "Review", "description": "Reviews a diff",
                    "tags": ["code"]}]
    })
}

fn rpc(request: &Received, result: Value) -> Answer {
    Answer::Reply(
        "200 OK",
        "application/json",
        json!({"jsonrpc": "2.0", "id": request.body["id"], "result": result}).to_string(),
    )
}

fn task(state: &str) -> Value {
    json!({"id": "task-1", "contextId": "ctx-1", "status": {"state": state}})
}

// ── A host's records ────────────────────────────────────────────────────────

struct Lab {
    _dir: tempfile::TempDir,
    user: std::path::PathBuf,
    project: std::path::PathBuf,
    db: Arc<Database>,
    writer: EventWriter,
    clock: Arc<FixedClock>,
    artifacts: Arc<dyn ArtifactStore>,
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn a2a_config(card_url: &str) -> String {
    format!("schema_version = 1\nprotocol = \"a2a\"\ncard = \"{card_url}\"\n")
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("config");
        let project = dir.path().join("project");
        std::fs::create_dir_all(&user).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = EventWriter::new(Arc::clone(&db), clock.clone(), 64);
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        Self {
            _dir: dir,
            user,
            project,
            db,
            writer,
            clock,
            artifacts,
        }
    }

    fn discover(&self, project: Option<&ProjectRoot>) -> Discovery {
        discover(
            &ExtensionDirectories {
                system: None,
                user: Some(self.user.clone()),
                project: true,
            },
            project,
            &BTreeSet::new(),
        )
    }

    fn sync(&self, discovery: &Discovery) {
        sync(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            discovery,
            oath_core::principal::LOCAL_USER,
        )
        .unwrap();
    }

    fn configure(&self, card_url: &str) -> ExtensionId {
        write(
            &self.user.join("integrations/reviewer.toml"),
            &a2a_config(card_url),
        );
        self.sync(&self.discover(None));
        extension::list(&self.db.reader().unwrap())
            .unwrap()
            .into_iter()
            .find(|e| e.identity.name == "reviewer")
            .unwrap()
            .id
    }

    async fn fetch(&self, id: ExtensionId) -> oath_extensions::a2a::record::Recorded {
        let agent = extension::get_remote_agent(&self.db.reader().unwrap(), id)
            .unwrap()
            .unwrap();
        let http: Arc<dyn HttpClient> = Arc::new(HyperClient::new().unwrap());
        let card = oath_extensions::a2a::card::fetch(&http, &agent.config.card_url)
            .await
            .unwrap();
        oath_extensions::a2a::record::record(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            self.artifacts.as_ref(),
            id,
            &agent.config,
            &card,
        )
        .unwrap()
    }

    fn enable(
        &self,
        id: ExtensionId,
        digest: Option<&oath_core::artifact::ContentDigest>,
    ) -> Result<oath_core::extension::Extension, EnablementError> {
        enablement::enable(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            id,
            oath_core::principal::LOCAL_USER,
            digest,
            None,
        )
    }

    fn takes_part(&self, id: ExtensionId) -> bool {
        let reader = self.db.reader().unwrap();
        let record = extension::get(&reader, id).unwrap().unwrap();
        extension::get_remote_agent(&reader, id)
            .unwrap()
            .unwrap()
            .takes_part(&record)
    }

    fn events(&self, id: ExtensionId) -> Vec<DomainEvent> {
        SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_stream(StreamRef::extension(id)))
            .unwrap()
            .into_iter()
            .map(|e| e.payload)
            .collect()
    }
}

// A remote agent is found in the person's configuration and recorded as an
// integration whose protocol is A2A, with no card and taking no part; a project
// that names one is refused, however trusted.
#[tokio::test]
async fn a_remote_agent_is_the_persons_to_configure_and_never_a_projects() {
    let lab = Lab::new();
    write(
        &lab.project.join(".oath/integrations/elsewhere.toml"),
        &a2a_config("https://agent.example/.well-known/agent-card.json"),
    );
    let root = ProjectRoot {
        workspace_id: oath_core::ids::WorkspaceId::generate(),
        host_path: std::fs::canonicalize(&lab.project).unwrap(),
        trusted: true,
    };
    let discovery = lab.discover(Some(&root));
    assert!(discovery.found.is_empty(), "{:?}", discovery.found);
    assert!(
        discovery.refused[0]
            .refusal
            .to_string()
            .contains("does not name a remote agent"),
        "{:?}",
        discovery.refused
    );

    let id = lab.configure("https://agent.example/.well-known/agent-card.json");
    let found = lab.discover(None);
    assert!(matches!(found.found[0].kind, FoundKind::RemoteAgent { .. }));
    let reader = lab.db.reader().unwrap();
    let record = extension::get(&reader, id).unwrap().unwrap();
    assert_eq!(record.source, ExtensionSource::User);
    assert_eq!(record.status, ExtensionStatus::Available);
    let agent = extension::get_remote_agent(&reader, id).unwrap().unwrap();
    assert_eq!(agent.card, None);
    assert_eq!(
        extension::get_integration(&reader, id).unwrap(),
        None,
        "never read as an MCP server"
    );
    drop(reader);
    assert!(!lab.takes_part(id), "available, and its card never read");
    assert!(matches!(lab.enable(id, None), Err(EnablementError::NoCard)));
}

// The card is read and kept, a person enables the remote agent at the card's
// digest they were shown, and a card that changes is kept and undoes the enable
// in the same commit; a card read again unchanged records nothing.
#[tokio::test]
async fn a_remote_agent_takes_part_only_at_the_card_a_person_enabled() {
    let lab = Lab::new();
    let endpoint = Arc::new(Mutex::new(String::from("http://127.0.0.1:1/a2a")));
    let served = Arc::clone(&endpoint);
    let agent = Agent::start(Box::new(move |request| {
        if request.method == "GET" && request.path == "/.well-known/agent-card.json" {
            Answer::Reply(
                "200 OK",
                "application/json",
                card(&served.lock().unwrap()).to_string(),
            )
        } else {
            Answer::Reply("404 Not Found", "text/plain", String::new())
        }
    }))
    .await;
    let id = lab.configure(&agent.url("/.well-known/agent-card.json"));

    let first = lab.fetch(id).await;
    assert!(first.changed && !first.disabled);
    let card = first.agent.card.clone().unwrap();
    assert_eq!(card.endpoint, "http://127.0.0.1:1/a2a");
    assert_eq!(card.name, "Reviewer");
    assert!(card.streaming);
    assert_eq!(first.agent.card_version, 1);
    let stored = lab.artifacts.get(card.artifact_id).unwrap();
    let kept: Value = serde_json::from_slice(&stored).unwrap();
    assert_eq!(kept["name"], "Reviewer");
    assert!(
        agent.received()[0].header("authorization").is_none(),
        "a card is read without the agent's credential"
    );

    let wrong = oath_core::artifact::ContentDigest::new(
        oath_core::artifact::DigestAlgorithm::Blake3,
        vec![7; 32],
    )
    .unwrap();
    assert!(matches!(
        lab.enable(id, Some(&wrong)),
        Err(EnablementError::Changed { .. })
    ));
    let enabled = lab.enable(id, Some(&card.digest)).unwrap();
    assert_eq!(enabled.enabled_digest.as_ref(), Some(&card.digest));
    assert!(lab.takes_part(id));

    let again = lab.fetch(id).await;
    assert!(!again.changed && !again.disabled);
    assert_eq!(again.agent.card_version, 1);

    *endpoint.lock().unwrap() = "http://127.0.0.1:2/elsewhere".into();
    let changed = lab.fetch(id).await;
    assert!(changed.changed && changed.disabled);
    assert_eq!(changed.extension.status, ExtensionStatus::Disabled);
    assert_eq!(changed.agent.card_version, 2);
    assert!(
        !lab.takes_part(id),
        "a changed card is not what was enabled"
    );
    let events = lab.events(id);
    let recorded = events
        .iter()
        .filter(|e| matches!(e, DomainEvent::IntegrationCardRecorded(_)))
        .count();
    assert_eq!(recorded, 2, "the first card and the changed one");
    assert!(matches!(
        events.last(),
        Some(DomainEvent::ExtensionDisabled(d)) if d.cause == DisableCause::DigestChanged
    ));
}

// A configuration that changes drops the card read under it and disables a
// remote agent a person had enabled.
#[tokio::test]
async fn a_changed_configuration_drops_its_card_and_disables_it() {
    let lab = Lab::new();
    let agent = Agent::start(Box::new(|_| {
        Answer::Reply(
            "200 OK",
            "application/json",
            card("https://agent.example/a2a").to_string(),
        )
    }))
    .await;
    let id = lab.configure(&agent.url("/.well-known/agent-card.json"));
    let card = lab.fetch(id).await.agent.card.unwrap();
    lab.enable(id, Some(&card.digest)).unwrap();
    assert!(lab.takes_part(id));

    write(
        &lab.user.join("integrations/reviewer.toml"),
        &format!(
            "{}credential = \"reviewer\"\n",
            a2a_config(&agent.url("/.well-known/agent-card.json"))
        ),
    );
    lab.sync(&lab.discover(None));
    let reader = lab.db.reader().unwrap();
    let record = extension::get(&reader, id).unwrap().unwrap();
    assert_eq!(record.status, ExtensionStatus::Disabled);
    let remote = extension::get_remote_agent(&reader, id).unwrap().unwrap();
    assert_eq!(remote.card, None);
    assert_eq!(remote.config.credential.as_deref(), Some("reviewer"));
    drop(reader);
    assert!(!lab.takes_part(id));
    assert!(matches!(
        lab.events(id).last(),
        Some(DomainEvent::ExtensionDisabled(d)) if d.cause == DisableCause::DigestChanged
    ));
}

// A2A 1.0: a card that cannot be fetched, or is larger than the bound, is not
// recorded.
#[tokio::test]
async fn a_card_not_served_or_too_large_is_refused() {
    let agent = Agent::start(Box::new(|request| {
        if request.path == "/big" {
            Answer::Reply(
                "200 OK",
                "application/json",
                format!("{{\"name\": \"{}\"}}", "x".repeat(300 * 1024)),
            )
        } else {
            Answer::Reply("404 Not Found", "text/plain", "no".into())
        }
    }))
    .await;
    let http: Arc<dyn HttpClient> = Arc::new(HyperClient::new().unwrap());
    let missing = oath_extensions::a2a::card::fetch(&http, &agent.url("/missing")).await;
    assert_eq!(
        missing.unwrap_err(),
        oath_extensions::a2a::CardError::Status(404)
    );
    let big = oath_extensions::a2a::card::fetch(&http, &agent.url("/big")).await;
    assert!(big.unwrap_err().to_string().contains("bound"));
}

// ── The client ──────────────────────────────────────────────────────────────

fn client(agent: &Agent, tenant: Option<&str>) -> A2aClient {
    A2aClient::new(
        Arc::new(HyperClient::new().unwrap()),
        agent.url("/a2a"),
        tenant.map(str::to_owned),
        Some((
            None,
            Arc::new(|| Ok(Secret::new("token-1".to_owned()))) as _,
        )),
    )
}

// A2A 1.0: a send carries the protocol's version and the credential in their
// headers, the interface's tenant, a message of the host's own identity with
// its words and files, and asks to return at once; the task it creates is read
// and cancelled by its identity.
#[tokio::test]
async fn a_message_is_sent_and_its_task_read_and_cancelled() {
    let agent = Agent::start(Box::new(|request| match request.body["method"].as_str() {
        Some("SendMessage") => rpc(request, json!({"task": task("TASK_STATE_SUBMITTED")})),
        Some("GetTask") => rpc(
            request,
            json!({"id": "task-1", "contextId": "ctx-1",
                   "status": {"state": "TASK_STATE_INPUT_REQUIRED",
                              "message": {"messageId": "m-2", "role": "ROLE_AGENT",
                                          "parts": [{"text": "Which branch?"}]}},
                   "artifacts": [{"artifactId": "a-1", "name": "notes",
                                  "parts": [{"data": {"ok": true}}]}]}),
        ),
        Some("CancelTask") => rpc(request, task("TASK_STATE_CANCELED")),
        _ => Answer::Reply("400 Bad Request", "text/plain", String::new()),
    }))
    .await;
    let client = client(&agent, Some("acme"));
    let sent = client
        .send(&Outbound {
            message_id: "01HOSTMESSAGE".into(),
            task_id: None,
            context_id: None,
            text: "Review this change.".into(),
            files: vec![OutboundFile {
                name: "change.diff".into(),
                media_type: "text/x-diff".into(),
                bytes: b"+hello\n".to_vec(),
            }],
        })
        .await
        .unwrap();
    let Sent::Task(created) = sent else {
        panic!("a task")
    };
    assert_eq!(created.id, "task-1");
    assert_eq!(created.context_id.as_deref(), Some("ctx-1"));
    assert_eq!(created.state, RemoteTaskState::Submitted);

    let request = &agent.received()[0];
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/a2a");
    assert_eq!(request.header("a2a-version"), Some("1.0"));
    assert_eq!(request.header("authorization"), Some("Bearer token-1"));
    let params = &request.body["params"];
    assert_eq!(params["tenant"], "acme");
    assert_eq!(params["configuration"]["returnImmediately"], true);
    let message = &params["message"];
    assert_eq!(message["messageId"], "01HOSTMESSAGE");
    assert_eq!(message["role"], "ROLE_USER");
    assert_eq!(message["parts"][0]["text"], "Review this change.");
    assert_eq!(message["parts"][1]["raw"], "K2hlbGxvCg==");
    assert_eq!(message["parts"][1]["filename"], "change.diff");
    assert!(message.get("taskId").is_none());

    let read = client.get("task-1").await.unwrap();
    assert_eq!(read.state, RemoteTaskState::InputRequired);
    assert_eq!(
        read.status_message.unwrap().parts,
        [PartView::Text {
            text: "Which branch?".into(),
            media_type: None
        }]
    );
    assert_eq!(read.artifacts[0].name.as_deref(), Some("notes"));
    assert_eq!(agent.received()[1].body["params"]["id"], "task-1");

    let cancelled = client.cancel("task-1").await.unwrap();
    assert_eq!(cancelled.state, RemoteTaskState::Canceled);
    assert_eq!(agent.received()[2].body["method"], "CancelTask");
}

// A2A 1.0: a subscription's first update is the task as it is, then each change
// in order, until it ends.
#[tokio::test]
async fn a_tasks_updates_stream_in_order_until_it_ends() {
    let agent = Agent::start(Box::new(|request| {
        let id = request.body["id"].clone();
        let event = |result: Value| {
            format!(
                "data: {}\n\n",
                json!({"jsonrpc": "2.0", "id": id, "result": result})
            )
        };
        let body = [
            event(json!({"task": task("TASK_STATE_WORKING")})),
            event(
                json!({"artifactUpdate": {"taskId": "task-1", "contextId": "ctx-1",
                         "artifact": {"artifactId": "a-1",
                                      "parts": [{"text": "Looks fine."}]},
                         "lastChunk": true}}),
            ),
            event(
                json!({"statusUpdate": {"taskId": "task-1", "contextId": "ctx-1",
                         "status": {"state": "TASK_STATE_COMPLETED"}}}),
            ),
        ]
        .concat();
        Answer::Reply("200 OK", "text/event-stream", body)
    }))
    .await;
    let client = client(&agent, None);
    let mut updates = client.subscribe("task-1").await.unwrap();
    let mut seen = Vec::new();
    while let Some(update) = updates.next().await {
        seen.push(update.unwrap());
    }
    assert!(matches!(&seen[0], Update::Task(t) if t.state == RemoteTaskState::Working));
    assert!(matches!(
        &seen[1],
        Update::Artifact {
            last_chunk: true,
            ..
        }
    ));
    assert!(matches!(
        &seen[2],
        Update::Status {
            state: RemoteTaskState::Completed,
            ..
        }
    ));
    assert_eq!(seen.len(), 3);
    let request = &agent.received()[0];
    assert_eq!(request.body["method"], "SubscribeToTask");
    assert_eq!(request.header("accept"), Some("text/event-stream"));
    assert!(request.body["params"].get("tenant").is_none());
}

// A send whose answer is lost, cut off or not A2A may have created a task, and
// says so; one never sent, refused by the agent, or refused by its server for
// the request's own fault did not.
#[tokio::test]
async fn a_send_says_whether_it_may_have_reached_the_agent() {
    let agent = Agent::start(Box::new(|_| Answer::Hang)).await;
    let client = client(&agent, None);
    let message = Outbound {
        message_id: "m".into(),
        task_id: None,
        context_id: None,
        text: "x".into(),
        files: Vec::new(),
    };
    let lost = client.send(&message).await.unwrap_err();
    assert!(matches!(lost, A2aError::Lost(_)), "{lost:?}");
    assert!(lost.sent_maybe());

    for (answer, ambiguous) in [
        (
            Answer::Reply("503 Service Unavailable", "text/plain", String::new()),
            true,
        ),
        (
            Answer::Reply("401 Unauthorized", "text/plain", String::new()),
            false,
        ),
        (
            Answer::Reply("200 OK", "application/json", "not json".into()),
            true,
        ),
    ] {
        let reply = Mutex::new(Some(answer));
        agent.answer(Box::new(move |_| {
            reply.lock().unwrap().take().unwrap_or(Answer::Hang)
        }));
        let error = client.send(&message).await.unwrap_err();
        assert_eq!(error.sent_maybe(), ambiguous, "{error:?}");
    }
    agent.answer(Box::new(|request| {
        Answer::Reply(
            "200 OK",
            "application/json",
            json!({"jsonrpc": "2.0", "id": request.body["id"],
                   "error": {"code": -32005, "message": "Content type not supported"}})
            .to_string(),
        )
    }));
    let refused = client.send(&message).await.unwrap_err();
    assert!(matches!(refused, A2aError::Refused { code: -32005, .. }));
    assert!(!refused.sent_maybe());
    agent.answer(Box::new(|request| {
        rpc(request, json!({"task": task("TASK_STATE_UNSPECIFIED")}))
    }));
    let unknown = client.send(&message).await.unwrap_err();
    assert!(matches!(unknown, A2aError::Malformed(_)) && unknown.sent_maybe());

    // Nothing listens on this port: nothing was sent.
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let nowhere = A2aClient::new(
        Arc::new(HyperClient::new().unwrap()),
        format!("http://127.0.0.1:{closed}/a2a"),
        None,
        None,
    );
    let never = nowhere.send(&message).await.unwrap_err();
    assert!(matches!(never, A2aError::NotSent(_)), "{never:?}");
    assert!(!never.sent_maybe());

    // A credential that cannot be had sends nothing.
    let unbound = A2aClient::new(
        Arc::new(HyperClient::new().unwrap()),
        agent.url("/a2a"),
        None,
        Some((None, Arc::new(|| Err("no such binding".to_owned())) as _)),
    );
    let before = agent.received().len();
    let error = unbound.send(&message).await.unwrap_err();
    assert!(matches!(error, A2aError::Credential(_)) && !error.sent_maybe());
    assert_eq!(agent.received().len(), before);
}
