//! A host for the tests of the session loop both shells drive: it listens
//! on a socket of its own folder, negotiates as the daemon does, and
//! answers each call the loop makes as a test says, so what a command
//! shows is held against what the protocol answered, with no daemon, no
//! store and no model behind it.

use std::sync::Arc;

use oath_protocol::command::{Method, Response, SessionAttachResult};
use oath_protocol::dto::SessionSnapshot;
use oath_protocol::envelope::{CommandEnvelope, HelloResult, ProtocolVersion, ResponseEnvelope};
use oath_protocol::error::ProtocolError;
use oath_protocol::transport::{Endpoint, listen};
use oath_protocol::{Client, EventStream, ProtocolErrorCode};

/// The session every answer is about.
pub(crate) const SESSION: &str = "session_018f2c1e-0000-7000-8000-00004f2a1c9b";

/// The session's snapshot as an attach gives it: active, in a folder,
/// with nothing running, waiting or pinned.
pub(crate) fn snapshot() -> SessionSnapshot {
    let now = oath_core::time::Timestamp::UNIX_EPOCH;
    SessionSnapshot {
        session: oath_protocol::dto::SessionSummary {
            title: None,
            session_id: SESSION.parse().unwrap(),
            principal_id: oath_core::principal::LOCAL_USER,
            status: oath_protocol::dto::SessionState::Active,
            forked_from: None,
            forked_at: None,
            created_at: now,
            updated_at: now,
            workspace: Some("/home/pat/project".to_owned()),
            objective: None,
            unreadable: None,
            held: None,
        },
        root_task: None,
        progress: None,
        active_tasks: Vec::new(),
        agents: Vec::new(),
        current_turn_id: None,
        turn_waits: None,
        turn_allocation: None,
        usage: oath_protocol::dto::UsageSummary::default(),
        pending_approvals: Vec::new(),
        pending_memory_questions: Vec::new(),
        unread_results: Vec::new(),
        program_tasks: Vec::new(),
        changesets: Vec::new(),
        route: None,
        route_pin: None,
        reasoning: None,
        unknown_operations: Vec::new(),
        processes: Vec::new(),
        pending_questions: Vec::new(),
        pending_sign_ins: Vec::new(),
        unaccepted_instructions: Vec::new(),
        untrusted_instructions: Vec::new(),
        editor_servers: Vec::new(),
        usage_before: None,
        context: None,
        held_back_tools: Vec::new(),
        continued_in: None,
        cursor: oath_protocol::cursor::EventCursor::BEGINNING,
        speed: None,
    }
}

/// An answer to one call: a typed response, or the host's refusal.
pub(crate) type Answer = Result<Response, ProtocolError>;

/// The host's answer to an attach: `snapshot`, its replay satisfied.
pub(crate) fn attached(snapshot: SessionSnapshot) -> Answer {
    Ok(Response::SessionAttach(Box::new(SessionAttachResult {
        snapshot,
        replay_available: true,
    })))
}

/// A host serving one connection until it is dropped.
pub(crate) struct Host {
    /// The folder its socket is in, removed with it.
    _folder: tempfile::TempDir,
    serving: tokio::task::JoinHandle<()>,
}

impl Drop for Host {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

/// A host answering each call by `answer`, a detach with nothing and a
/// method `answer` has no answer for refused, and a client connected to
/// it, with its frames.
pub(crate) async fn serve(
    answer: impl Fn(Method) -> Option<Answer> + Send + 'static,
) -> (Host, Arc<Client>, EventStream) {
    serve_reading(move |method, _| answer(method)).await
}

/// [`serve`], `answer` told what each call was given.
pub(crate) async fn serve_reading(
    answer: impl Fn(Method, &serde_json::Value) -> Option<Answer> + Send + 'static,
) -> (Host, Arc<Client>, EventStream) {
    let folder = tempfile::tempdir().unwrap();
    let endpoint = Endpoint::unix(folder.path().join("host.sock"));
    let listener = listen(&endpoint).expect("bind the host's socket");
    let serving = tokio::spawn(async move {
        let Ok((mut reader, mut writer)) = listener.accept().await else {
            return;
        };
        while let Ok(Some(command)) = reader.read::<CommandEnvelope>().await {
            let answered = match command.method {
                Method::ConnectionHello => Some(Ok(Response::ConnectionHello(HelloResult {
                    protocol: ProtocolVersion::CURRENT,
                    server_name: "test host".to_owned(),
                    capabilities: Vec::new(),
                }))),
                Method::SessionDetach => Some(Ok(Response::SessionDetach)),
                method => answer(method, &command.params),
            }
            .unwrap_or_else(|| {
                Err(ProtocolError::new(
                    ProtocolErrorCode::InvalidRequest,
                    format!("the test host does not answer {}", command.method.as_str()),
                ))
            });
            let (result, error) = match answered {
                Ok(response) => {
                    let mut typed = serde_json::to_value(&response).unwrap();
                    (Some(typed["result"].take()), None::<ProtocolError>)
                }
                Err(error) => (None, Some(error)),
            };
            let envelope = ResponseEnvelope {
                protocol: ProtocolVersion::CURRENT.major,
                id: command.id,
                result,
                error,
            };
            if writer.write(&envelope).await.is_err() {
                return;
            }
        }
    });
    let (client, events) = Client::connect(&endpoint, "test", Vec::new())
        .await
        .expect("connect to the test host");
    (
        Host {
            _folder: folder,
            serving,
        },
        Arc::new(client),
        events,
    )
}
