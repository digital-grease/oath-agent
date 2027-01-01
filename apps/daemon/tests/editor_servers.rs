//! An editor's MCP servers offered over the real socket.
//!
//! The session's person offers them, each is recorded for the session and
//! listed for a person to read before enabling it, never with a header's
//! value, and a connection the host cannot name offers none.

use crate::common;

use common::Harness;
use oath_core::ids::SessionId;
use oath_protocol::client::{Client, ClientError};
use oath_protocol::command::{
    EditorServer, ExtensionEnableParams, ExtensionListParams, NamedValue, Request, Response,
    SessionCreateParams, SessionOfferServersParams,
};
use oath_protocol::dto::ExtensionOrigin;
use oath_protocol::error::ProtocolErrorCode;

async fn session(client: &Client) -> SessionId {
    let Response::SessionCreate(created) = client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "work in the editor".into(),
            workspace: None,
        }))
        .await
        .unwrap()
    else {
        panic!("not a session")
    };
    created.session.session_id
}

fn issues() -> EditorServer {
    EditorServer::Http {
        name: "issues".into(),
        url: "https://issues.example.com/mcp".into(),
        headers: vec![NamedValue {
            name: "Authorization".into(),
            value: "Bearer editor-token".into(),
        }],
    }
}

async fn offer(
    client: &Client,
    session_id: SessionId,
    servers: Vec<EditorServer>,
) -> Result<Response, ClientError> {
    client
        .call(Request::SessionOfferServers(SessionOfferServersParams {
            session_id,
            servers,
        }))
        .await
}

// What an editor offers is recorded for its session, shown to the person who
// enables it with where it is and never what its headers hold, and takes part
// once they enable it at the digest they read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_editors_server_is_offered_listed_and_enabled_over_the_socket() {
    let harness = Harness::start_reading_projects(common::ANSWERS).await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;

    let Response::SessionOfferServers(offered) = offer(
        &client,
        session_id,
        vec![
            issues(),
            EditorServer::Stdio {
                name: "local".into(),
                command: "/usr/bin/env".into(),
                args: Vec::new(),
                env: vec![NamedValue {
                    name: "TOKEN".into(),
                    value: "its-persons-to-it".into(),
                }],
            },
        ],
    )
    .await
    .unwrap() else {
        panic!("not an offer")
    };
    let [issues, local] = offered.servers.as_slice() else {
        panic!("{offered:?}")
    };
    let extension_id = issues.extension_id.expect("taken");
    assert!(!issues.takes_part);
    assert_eq!(local.refused, None);
    assert_eq!(local.program.as_deref(), Some("/usr/bin/env"));
    assert_eq!(local.variables[0].name, "TOKEN");
    assert!(!format!("{offered:?}").contains("its-persons-to-it"));

    let listed = || {
        let client = &client;
        async move {
            let Response::ExtensionList(listed) = client
                .call(Request::ExtensionList(ExtensionListParams {}))
                .await
                .unwrap()
            else {
                panic!("not a listing")
            };
            listed
                .extensions
                .into_iter()
                .find(|entry| entry.extension_id == extension_id)
                .expect("the editor's server is listed")
        }
    };
    let entry = listed().await;
    assert_eq!(entry.source, ExtensionOrigin::Editor);
    assert_eq!(entry.session_id, Some(session_id));
    assert_eq!(entry.url.as_deref(), Some("https://issues.example.com/mcp"));
    assert!(!entry.takes_part);
    assert!(!format!("{entry:?}").contains("editor-token"));

    client
        .call(Request::ExtensionEnable(ExtensionEnableParams {
            reach: None,
            extension_id,
            digest: issues.digest.clone(),
            visibility: None,
        }))
        .await
        .unwrap();
    assert!(listed().await.takes_part);
    harness.stop().await;
}

// Offering servers is the session's person's act, which a connection with no
// peer identity cannot take; and one that was never offered is none to let run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_the_host_cannot_name_offers_no_server() {
    use oath_protocol::transport::{FrameReader, FrameWriter, Listener};
    let harness = Harness::start_reading_projects(common::ANSWERS).await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;

    let (client_side, host_side) = tokio::io::duplex(64 * 1024);
    let (host_read, host_write) = tokio::io::split(host_side);
    let listener = Listener::Stdio(std::sync::Mutex::new(Some((
        FrameReader::new(Box::new(host_read) as Box<dyn tokio::io::AsyncRead + Send + Unpin>),
        FrameWriter::new(Box::new(host_write) as Box<dyn tokio::io::AsyncWrite + Send + Unpin>),
    ))));
    let daemon = std::sync::Arc::clone(&harness.daemon);
    let stop = oath_daemon::Shutdown::new();
    let stopping = stop.clone();
    let served = tokio::spawn(async move { daemon.serve_on(listener, stopping).await });
    let (client_read, client_write) = tokio::io::split(client_side);
    let mut reader = FrameReader::new(client_read);
    let mut writer = FrameWriter::new(client_write);
    let mut answers = std::collections::HashMap::new();
    for (id, method, params) in [
        (
            "hello",
            "connection.hello",
            serde_json::json!({
                "protocol": oath_protocol::envelope::ProtocolVersion::CURRENT,
                "client_name": "stdio", "capabilities": [],
            }),
        ),
        (
            "offer",
            "session.offer_servers",
            serde_json::json!({ "session_id": session_id, "servers": [] }),
        ),
    ] {
        writer
            .write(&serde_json::json!({
                "protocol": oath_protocol::envelope::ProtocolVersion::CURRENT.major,
                "id": id, "method": method, "params": params,
            }))
            .await
            .unwrap();
        let answer = loop {
            let value: serde_json::Value = reader.read().await.unwrap().unwrap();
            if value.get("id").and_then(|v| v.as_str()) == Some(id) {
                break value;
            }
        };
        answers.insert(id, answer);
    }
    assert_eq!(
        answers["offer"]["error"]["code"], "UNAUTHORIZED_CLIENT",
        "{:?}",
        answers["offer"]
    );
    stop.trigger();
    let _ = served.await;

    let other = client
        .call(Request::ExtensionEnable(ExtensionEnableParams {
            reach: Some(oath_protocol::dto::EditorServerReach::default()),
            extension_id: oath_core::ids::ExtensionId::generate(),
            digest: None,
            visibility: None,
        }))
        .await;
    let refused = other.unwrap_err();
    let ClientError::Server(error) = refused else {
        panic!("{refused:?}")
    };
    assert_eq!(error.code, ProtocolErrorCode::NotFound);
    harness.stop().await;
}
