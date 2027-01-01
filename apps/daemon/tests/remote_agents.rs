//! `extension.fetch_card`, and a remote agent in `extension.list` and
//! `extension.enable`, as the daemon answers them.
//!
//! A remote agent is listed with where its card is and, once read, what the
//! card declared: where a delegation would be sent. Reading the card is a
//! person's act, and so is enabling it, at the digest of the card shown.

use std::path::Path;
use std::sync::Arc;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use oath_core::principal::LOCAL_USER;
use oath_core::time::{FixedClock, Timestamp};
use oath_protocol::command::{
    ExtensionEnableParams, ExtensionEntry, ExtensionFetchCardParams, ExtensionListParams, Request,
    Response,
};
use oath_protocol::error::ProtocolErrorCode;
use oath_runtime::extensions::{ExtensionDirectories, ExtensionHost};
use oath_store::artifact::LocalCasArtifactStore;
use oath_store::{Database, DatabaseConfig, EventWriter};

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

/// A loopback server answering every request with `card`.
async fn serve_card(card: String) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let card = card.clone();
            tokio::spawn(async move {
                let mut buffer = vec![0_u8; 8192];
                let mut read = 0;
                while !String::from_utf8_lossy(&buffer[..read]).contains("\r\n\r\n") {
                    let n = stream.read(&mut buffer[read..]).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    read += n;
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{card}",
                    card.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

struct Lab {
    _dir: crate::common::Scratch,
    host: ExtensionHost,
}

impl Lab {
    /// A person's own remote agent, whose card a loopback server serves,
    /// and a person's own declarative skill.
    async fn new() -> Self {
        let card = serde_json::json!({
            "name": "Reviewer",
            "description": "Reviews a change",
            "version": "2.1.0",
            "supportedInterfaces": [{"url": "https://agent.example/a2a",
                                     "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
            "capabilities": {"streaming": false},
            "securitySchemes": {"key": {"apiKeySecurityScheme": {"location": "header",
                                                                 "name": "X-Api-Key"}}},
            "defaultInputModes": ["text/plain"],
            "defaultOutputModes": ["text/plain"],
            "skills": [{"id": "review", "name": "Review", "description": "Reviews a diff",
                        "tags": []}]
        });
        let port = serve_card(card.to_string()).await;
        let dir = crate::common::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        write(
            &root.join("config/integrations/reviewer.toml"),
            &format!(
                "schema_version = 1\nprotocol = \"a2a\"\n\
                 card = \"http://127.0.0.1:{port}/.well-known/agent-card.json\"\n"
            ),
        );
        write(
            &root.join("config/skills/notes/SKILL.md"),
            "---\nname: notes\ndescription: Notes.\n---\nWrite notes.\n",
        );
        let db = Arc::new(Database::open(DatabaseConfig::new(root.join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts = Arc::new(
            LocalCasArtifactStore::open(root.join("artifacts"), Arc::clone(&db), clock.clone())
                .unwrap(),
        );
        let (host, notices) = ExtensionHost::load(
            db,
            writer,
            clock,
            ExtensionDirectories {
                system: None,
                user: Some(root.join("config")),
                project: false,
            },
            None,
        )
        .unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        let host = host.with_remote_agents(
            artifacts,
            Arc::new(oath_extensions::http::HyperClient::new().unwrap()),
        );
        Self { _dir: dir, host }
    }

    fn reviewer(&self) -> ExtensionEntry {
        match oath_daemon::answer_extension_request(
            &self.host,
            None,
            Request::ExtensionList(ExtensionListParams {}),
        )
        .unwrap()
        {
            Response::ExtensionList(listed) => listed
                .extensions
                .into_iter()
                .find(|e| e.name == "reviewer")
                .unwrap(),
            other => panic!("{other:?}"),
        }
    }

    fn enable(&self, digest: Option<String>) -> Result<Response, oath_daemon::DaemonError> {
        oath_daemon::answer_extension_request(
            &self.host,
            Some(LOCAL_USER),
            Request::ExtensionEnable(ExtensionEnableParams {
                reach: None,
                extension_id: self.reviewer().extension_id,
                digest,
                visibility: None,
            }),
        )
    }
}

// A remote agent is listed with where its card is, takes no part before its
// card is read and a person enables it, and refuses an enable until then,
// saying why.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_remote_agent_is_listed_and_waits_for_its_card() {
    let lab = Lab::new().await;
    let reviewer = lab.reviewer();
    let agent = reviewer.remote_agent.clone().expect("a remote agent");
    assert!(agent.card_url.ends_with("/.well-known/agent-card.json"));
    assert_eq!(agent.card, None);
    assert!(!reviewer.takes_part);
    assert_eq!(reviewer.transport, None, "no MCP transport");
    assert!(reviewer.tools.is_empty());
    let refused = lab.enable(None).unwrap_err().to_protocol();
    assert_eq!(refused.code, ProtocolErrorCode::Conflict);
    assert!(
        refused.message.contains("oath extension fetch"),
        "{refused:?}"
    );
}

// Reading the card is a person's act; it shows where a delegation would be sent
// and the credential it expects, and the remote agent takes part once enabled
// at that card's digest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_reads_a_card_and_enables_the_remote_agent_at_its_digest() {
    let lab = Lab::new().await;
    let extension_id = lab.reviewer().extension_id;
    let fetch = |principal| {
        oath_daemon::answer_extension_fetch(
            &lab.host,
            principal,
            ExtensionFetchCardParams { extension_id },
        )
    };
    assert!(fetch(None).await.is_err(), "no identified principal");
    let Response::ExtensionFetchCard(fetched) = fetch(Some(LOCAL_USER)).await.unwrap() else {
        panic!("not a card")
    };
    assert!(fetched.changed && !fetched.disabled);
    assert_eq!(fetched.skills[0].name, "Review");
    assert_eq!(fetched.skill_count, 1);
    assert_eq!(
        fetched.security,
        [("key".to_owned(), "apiKeySecurityScheme".to_owned())]
    );
    let card = fetched.extension.remote_agent.unwrap().card.unwrap();
    assert_eq!(card.endpoint, "https://agent.example/a2a");
    assert_eq!(card.name, "Reviewer");
    assert_eq!(card.protocol_version, "1.0");
    assert!(!fetched.extension.takes_part);

    lab.enable(Some(card.digest.clone())).unwrap();
    let reviewer = lab.reviewer();
    assert!(reviewer.takes_part);
    assert_eq!(
        reviewer.enabled_digest.as_deref(),
        Some(card.digest.as_str())
    );

    let Response::ExtensionFetchCard(again) = fetch(Some(LOCAL_USER)).await.unwrap() else {
        panic!("not a card")
    };
    assert!(!again.changed && !again.disabled);
    assert!(again.extension.takes_part);

    // Anything else has no card to read.
    let notes = match oath_daemon::answer_extension_request(
        &lab.host,
        None,
        Request::ExtensionList(ExtensionListParams {}),
    )
    .unwrap()
    {
        Response::ExtensionList(listed) => listed
            .extensions
            .into_iter()
            .find(|e| e.name == "notes")
            .unwrap(),
        other => panic!("{other:?}"),
    };
    let not_an_agent = oath_daemon::answer_extension_fetch(
        &lab.host,
        Some(LOCAL_USER),
        ExtensionFetchCardParams {
            extension_id: notes.extension_id,
        },
    )
    .await
    .unwrap_err()
    .to_protocol();
    assert_eq!(not_an_agent.code, ProtocolErrorCode::NotFound);
}
