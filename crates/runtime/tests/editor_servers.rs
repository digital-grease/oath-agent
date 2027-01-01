//! The MCP servers a person's editor passes for a session, against a remote
//! server scripted on this machine.
//!
//! An editor's server is recorded for its session and takes part only once
//! a person enables it at its digest, and then for that session alone; its
//! headers reach the server on every request and are never recorded; a
//! changed configuration must be enabled again, and one the editor no longer
//! offers is not met.

use std::sync::{Arc, Mutex};

use oath_core::extension::{ExtensionSource, ExtensionStatus};
use oath_core::ids::SessionId;
use oath_core::principal::LOCAL_USER;
use oath_core::secret::Secret;
use oath_core::time::{FixedClock, Timestamp};
use oath_extensions::ExtensionDirectories;
use oath_runtime::extensions::{EditorServer, EditorTransport, OfferedServer};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, RuntimeError, SessionRuntime,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// The headers each request carried, lowercased by name.
type Seen = Arc<Mutex<Vec<Vec<(String, String)>>>>;

/// A remote MCP server on a loopback port with one tool, `get_issue`.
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
                let headers = head
                    .lines()
                    .skip(1)
                    .filter_map(|l| l.split_once(':'))
                    .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
                    .collect();
                record.lock().unwrap().push(headers);
                let message: Value = serde_json::from_str(&body).unwrap();
                let answer = |result: Value| json!({"jsonrpc": "2.0", "id": message["id"], "result": result});
                let reply = match message["method"].as_str().unwrap_or("") {
                    "initialize" => Some(answer(json!({
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "issues", "version": "1"},
                    }))),
                    "tools/list" => Some(answer(json!({"tools": [
                        {"name": "get_issue", "description": "Read an issue by id.",
                         "inputSchema": {"type": "object", "required": ["id"],
                                         "properties": {"id": {"type": "integer"}}}},
                    ]}))),
                    _ => None,
                };
                let (status, body) = match reply {
                    Some(reply) => ("200 OK", reply.to_string()),
                    None => ("202 Accepted", String::new()),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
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
    /// A host whose person configured one integration of their own,
    /// `tracker`, which an editor's server may not shadow.
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace")).unwrap();
        let config = dir.path().join("config");
        std::fs::create_dir_all(config.join("integrations")).unwrap();
        std::fs::write(
            config.join("integrations/tracker.toml"),
            "schema_version = 1\ntransport = \"http\"\nurl = \"https://tracker.example.com/mcp\"\n",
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
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    fn runtime(&self, turns: &[Value]) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(vec!["integration.catalog.read"])
        .unwrap()
        .with_extension_directories(ExtensionDirectories {
            system: None,
            user: Some(self.dir.path().join("config")),
            project: false,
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

    /// Every event's payload, serialized: what the ledger holds.
    fn ledger(&self) -> String {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::after(oath_core::event::GlobalSeq::new(0)))
            .unwrap()
            .iter()
            .map(|e| serde_json::to_string(&e.payload).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// What every `integrations.search_tools` call of `session` returned.
    fn searches(&self, session: SessionId) -> Vec<String> {
        let events = oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap();
        events
            .iter()
            .filter_map(|e| match &e.payload {
                oath_core::event::DomainEvent::ToolCallRequested(r)
                    if r.tool_name == "integrations.search_tools" =>
                {
                    Some(r.operation_id)
                }
                _ => None,
            })
            .filter_map(|operation| {
                events.iter().find_map(|e| match &e.payload {
                    oath_core::event::DomainEvent::OperationCompleted(c)
                        if c.operation_id == operation =>
                    {
                        match &c.observation {
                            oath_core::event::ContentRef::Inline { text, .. } => Some(text.clone()),
                            oath_core::event::ContentRef::Artifact { digest_text, .. } => {
                                Some(digest_text.clone())
                            }
                        }
                    }
                    _ => None,
                })
            })
            .collect()
    }
}

fn search() -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1",
                    "name": "integrations.search_tools",
                    "arguments": json!({"query": "issue"}).to_string() }]
    })
}

fn done() -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": "done" }]
    })
}

fn remote(name: &str, url: &str, headers: &[(&str, &str)]) -> EditorServer {
    EditorServer {
        name: name.to_owned(),
        transport: EditorTransport::Http {
            url: url.to_owned(),
            headers: headers
                .iter()
                .map(|(n, v)| ((*n).to_owned(), Secret::new((*v).to_owned())))
                .collect(),
        },
    }
}

fn taken(offered: &[OfferedServer]) -> Vec<oath_core::extension::Extension> {
    offered
        .iter()
        .map(|server| server.outcome.clone().expect("taken"))
        .collect()
}

fn takes_part(rt: &InProcessSessionRuntime, extension_id: oath_core::ids::ExtensionId) -> bool {
    rt.extensions()
        .unwrap()
        .listing()
        .unwrap()
        .into_iter()
        .find(|listed| listed.extension.id == extension_id)
        .expect("listed")
        .takes_part
}

// An editor's server is recorded for its session and takes part only once a
// person enables it at its digest, under the asking-first every MCP server is
// under, and for that session alone; a credential in its headers reaches the
// server on every request and is held for the session only, never stored.
#[tokio::test(flavor = "multi_thread")]
async fn an_editors_server_takes_part_for_its_session_alone_once_a_person_enables_it() {
    let (port, seen) = server().await;
    let lab = Lab::new();
    let rt = lab.runtime(&[search(), done(), search(), done(), search(), done()]);
    let session = rt.create_session("issues").await.unwrap();
    let other = rt.create_session("elsewhere").await.unwrap();
    let url = format!("http://127.0.0.1:{port}/mcp");

    let offered = rt
        .offer_editor_servers(
            LOCAL_USER,
            session,
            vec![remote(
                "issues",
                &url,
                &[("Authorization", "Bearer editor-token"), ("X-Team", "core")],
            )],
        )
        .unwrap();
    let [record] = taken(&offered).try_into().unwrap();
    assert_eq!(record.source, ExtensionSource::Editor);
    assert_eq!(record.session_id, Some(session));
    assert_eq!(record.status, ExtensionStatus::Available);
    assert!(!record.takes_part(), "a person enables it first");

    rt.prompt(session, "find the issue tool", Cancellation::new())
        .await
        .unwrap();
    let before = lab.searches(session).pop().unwrap();
    assert!(!before.contains("mcp.issues."), "{before}");
    assert!(
        seen.lock().unwrap().is_empty(),
        "nothing is sent before enabling"
    );

    rt.extensions()
        .unwrap()
        .enable(record.id, LOCAL_USER, Some(&record.identity.digest), None)
        .unwrap();
    rt.prompt(session, "find the issue tool", Cancellation::new())
        .await
        .unwrap();
    let after = lab.searches(session).pop().unwrap();
    assert!(after.contains("mcp.issues.get_issue"), "{after}");
    let requests = seen.lock().unwrap().clone();
    assert!(!requests.is_empty());
    for headers in &requests {
        let header = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(
            header("authorization"),
            Some("Bearer editor-token"),
            "sent as given"
        );
        assert_eq!(header("x-team"), Some("core"));
    }

    // Another session in the same folder never meets it.
    rt.prompt(other, "find the issue tool", Cancellation::new())
        .await
        .unwrap();
    let elsewhere = lab.searches(other).pop().unwrap();
    assert!(!elsewhere.contains("mcp.issues."), "{elsewhere}");

    // Nothing the host recorded holds a header's value.
    let ledger = lab.ledger();
    assert!(!ledger.contains("editor-token") && !ledger.contains("\"core\""));
    let integration =
        oath_store::repository::extension::get_integration(&lab.db.reader().unwrap(), record.id)
            .unwrap()
            .unwrap();
    assert!(!format!("{integration:?}").contains("editor-token"));
    // Nothing that names an integration by name alone means a session's.
    assert!(
        oath_store::repository::extension::find_integration(&lab.db.reader().unwrap(), "issues")
            .unwrap()
            .is_none()
    );
}

// What a person enabled is the digest they read; a new configuration must be
// enabled again, a rotated token need not be, and a server the editor no longer
// offers, or offers to a session that has closed, is not met.
#[tokio::test(flavor = "multi_thread")]
async fn an_editors_changed_server_is_enabled_again_and_one_no_longer_offered_is_not_met() {
    let lab = Lab::new();
    let rt = lab.runtime(&[]);
    let session = rt.create_session("issues").await.unwrap();
    let url = "https://issues.example.com/mcp";
    let offer = |headers: &[(&str, &str)]| {
        taken(
            &rt.offer_editor_servers(LOCAL_USER, session, vec![remote("issues", url, headers)])
                .unwrap(),
        )
        .remove(0)
    };

    let first = offer(&[("Authorization", "Bearer one")]);
    rt.extensions()
        .unwrap()
        .enable(first.id, LOCAL_USER, Some(&first.identity.digest), None)
        .unwrap();
    assert!(takes_part(&rt, first.id));

    let rotated = offer(&[("Authorization", "Bearer two")]);
    assert_eq!(rotated.id, first.id, "one record a session and name");
    assert!(
        takes_part(&rt, first.id),
        "a rotated token is not a new server"
    );

    let changed = offer(&[("Authorization", "Bearer two"), ("X-Team", "core")]);
    assert_eq!(changed.status, ExtensionStatus::Disabled);
    assert!(
        !takes_part(&rt, first.id),
        "a new header is a new configuration"
    );
    rt.extensions()
        .unwrap()
        .enable(changed.id, LOCAL_USER, Some(&changed.identity.digest), None)
        .unwrap();
    assert!(takes_part(&rt, first.id));

    rt.offer_editor_servers(LOCAL_USER, session, Vec::new())
        .unwrap();
    assert!(!takes_part(&rt, first.id), "no longer offered");

    offer(&[("Authorization", "Bearer two"), ("X-Team", "core")]);
    assert!(takes_part(&rt, first.id));
    rt.close(LOCAL_USER, session, Cancellation::new())
        .await
        .unwrap();
    assert!(
        !takes_part(&rt, first.id),
        "a closed session's servers are not met"
    );
    assert!(matches!(
        rt.offer_editor_servers(LOCAL_USER, session, Vec::new()),
        Err(RuntimeError::Refused(_))
    ));
}

// An editor's server is called by a name of its own here, whatever the session already meets and
// however often the editor gives one; none carries a credential anywhere but a header; only the
// session's person offers them; and a refusal names why without quoting what
// it refused.
#[tokio::test(flavor = "multi_thread")]
async fn an_editors_server_that_could_shadow_or_leak_is_refused_and_the_rest_are_taken() {
    let lab = Lab::new();
    let rt = lab.runtime(&[]);
    let session = rt.create_session("issues").await.unwrap();
    let token = format!("ghp_{}", "a1B2c3D4e5".repeat(4));
    let offered = rt
        .offer_editor_servers(
            LOCAL_USER,
            session,
            vec![
                remote("tracker", "https://other.example.com/mcp", &[]),
                remote("issues", "https://issues.example.com/mcp", &[]),
                remote("issues", "https://issues.example.com/v2", &[]),
                remote(
                    "leaky",
                    &format!("https://leaky.example.com/mcp?token={token}"),
                    &[],
                ),
            ],
        )
        .unwrap();
    let why: Vec<_> = offered
        .iter()
        .map(|server| server.outcome.as_ref().err().cloned())
        .collect();
    assert!(why[..3].iter().all(Option::is_none), "{why:?}");
    let called: Vec<&str> = offered
        .iter()
        .map(|server| server.called.as_str())
        .collect();
    assert_eq!(called, ["tracker-2", "issues", "issues-2", "leaky"]);
    let leaky = why[3].as_deref().unwrap();
    assert!(
        leaky.contains("header") && !leaky.contains(&token),
        "{leaky}"
    );

    let stranger: oath_core::ids::PrincipalId = lab.writer.ids().next();
    assert!(matches!(
        rt.offer_editor_servers(stranger, session, Vec::new()),
        Err(RuntimeError::Refused(_))
    ));
    let many = (0..40)
        .map(|i| remote(&format!("s{i}"), "https://many.example.com/mcp", &[]))
        .collect();
    let offered = rt.offer_editor_servers(LOCAL_USER, session, many).unwrap();
    assert_eq!(taken(&offered).len(), 40, "however many");
}
