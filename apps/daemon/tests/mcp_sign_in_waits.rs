//! A call that needs a sign-in, over the real socket.
//!
//! The call is held and its session's snapshot lists the pending sign-in;
//! a client starts the sign-in with `integration.sign_in`, which runs in
//! the daemon and listens on `127.0.0.1`, and is given the address to open;
//! once the browser comes back the daemon resumes the turn and the call is
//! sent once. A sign-in another process commits, a person's at their
//! terminal, is found within the daemon's poll. A decline through the
//! daemon fails the call and the turn goes on. The server and its
//! authorization server are the fake the runtime's tests use; the sessions
//! are kept in a temporary state directory and a keyring held in memory.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::sync::{Arc, Mutex};

use crate::common;

use common::Harness;
use oath_core::ids::{ExtensionId, SessionId};
use oath_core::principal::LOCAL_USER;
use oath_core::secret::Secret;
use oath_execution::account::{AccountKeyring, StateDirectory, TokenPlace};
use oath_execution::credential::Keyring;
use oath_protocol::client::{Client, ClientError, EventStream};
use oath_protocol::command::{
    ApprovalResolveParams, IntegrationSignInDeclineParams, IntegrationSignInParams, Request,
    Response, SessionAttachParams, SessionCreateParams, SessionDetachParams, SessionPromptParams,
};
use oath_protocol::dto::{ApprovalAnswer, SessionSnapshot};
use oath_protocol::error::ProtocolErrorCode;
use oath_runtime::mcp_sign_in::testing::FakeMcpAuth;
use oath_runtime::mcp_sign_in::{McpSessions, SignInRequest};

pub(crate) const TOOL: &str = "mcp.tracker.get_issue";

/// A keyring held in memory: the person's is never touched.
#[derive(Debug, Default)]
pub(crate) struct MemoryKeyring(Mutex<BTreeMap<(String, String), String>>);

impl Keyring for MemoryKeyring {
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret>, String> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(&(service.to_owned(), account.to_owned()))
            .cloned()
            .map(Secret::new))
    }
}

impl AccountKeyring for MemoryKeyring {
    fn set(&self, service: &str, account: &str, material: &Secret) -> Result<(), String> {
        self.0.lock().unwrap().insert(
            (service.to_owned(), account.to_owned()),
            material.expose_to_send().to_owned(),
        );
        Ok(())
    }

    fn delete(&self, service: &str, account: &str) -> Result<(), String> {
        self.0
            .lock()
            .unwrap()
            .remove(&(service.to_owned(), account.to_owned()));
        Ok(())
    }
}

pub(crate) fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

pub(crate) fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

/// A daemon over the tracker's fake, with its configuration, its sessions
/// and a temporary directory of its own.
pub(crate) struct Lab {
    _dir: crate::common::Scratch,
    pub(crate) config: std::path::PathBuf,
    pub(crate) fake: Arc<FakeMcpAuth>,
    pub(crate) sessions: McpSessions,
    pub(crate) harness: Harness,
}

impl Lab {
    /// A daemon whose first prompt searches, selects and calls the
    /// tracker's tool, its person allowing it for the session, and whose
    /// next prompts each call it once more.
    pub(crate) async fn new() -> Self {
        let script = serde_json::json!({ "turns": [
            call("integrations.search_tools", serde_json::json!({"query": "issue"})),
            call("integrations.use", serde_json::json!({"tool": TOOL})),
            call(TOOL, serde_json::json!({"id": 7})),
            text("first"),
            call(TOOL, serde_json::json!({"id": 7})),
            text("second"),
            call(TOOL, serde_json::json!({"id": 7})),
            text("third"),
        ]})
        .to_string();
        Self::scripted(&script, false).await
    }

    /// A daemon running Python whose first prompt searches, selects and
    /// calls the tracker's tool, and whose second runs code that calls it.
    pub(crate) async fn running_python() -> Self {
        let script = serde_json::json!({ "turns": [
            call("integrations.search_tools", serde_json::json!({"query": "issue"})),
            call("integrations.use", serde_json::json!({"tool": TOOL})),
            call(TOOL, serde_json::json!({"id": 7})),
            text("first"),
            call("python.execute", serde_json::json!({"code": CALLS_FROM_CODE})),
            text("the code went on"),
        ]})
        .to_string();
        Self::scripted(&script, true).await
    }

    async fn scripted(script: &str, python: bool) -> Self {
        let dir = crate::common::tempdir().unwrap();
        let fake = Arc::new(FakeMcpAuth::default());
        fake.serve().await;
        let config = dir.path().join("config");
        std::fs::create_dir_all(config.join("integrations")).unwrap();
        std::fs::write(
            config.join("integrations/tracker.toml"),
            format!(
                "schema_version = 1\ntransport = \"http\"\nurl = \"{}\"\n\
                 credential = \"tracker-oauth\"\nread = [\"get_issue\"]\n",
                fake.resource()
            ),
        )
        .unwrap();
        std::fs::write(
            config.join("credentials.toml"),
            "schema_version = 1\n[credentials.tracker-oauth]\nintegration = \"tracker\"\n\
             type = \"OAUTH\"\n",
        )
        .unwrap();
        let sessions = McpSessions::over_https(
            StateDirectory::at(dir.path().join("state/oath")),
            Arc::new(MemoryKeyring::default()),
            Arc::new(oath_core::time::SystemClock),
        )
        .unwrap();
        let harness = if python {
            Harness::start_with_integrations_and_python(script, config.clone(), sessions.clone())
                .await
        } else {
            Harness::start_with_integrations(script, config.clone(), sessions.clone()).await
        };
        Self {
            _dir: dir,
            config,
            fake,
            sessions,
            harness,
        }
    }

    pub(crate) fn host(&self) -> &oath_runtime::extensions::ExtensionHost {
        self.harness
            .daemon
            .runtime()
            .extensions()
            .expect("the daemon reads integrations")
    }

    pub(crate) fn integration_id(&self) -> ExtensionId {
        self.host().oauth_target("tracker").unwrap().0.id
    }

    /// Sign in as at the terminal, the test playing the browser.
    pub(crate) async fn sign_in_at_the_terminal(&self) {
        let fake = Arc::clone(&self.fake);
        let open = move |url: &Secret| {
            let url = url.expose_to_send().to_owned();
            let fake = Arc::clone(&fake);
            std::thread::spawn(move || browse(&fake, &url));
        };
        self.host()
            .sign_in_integration(
                "tracker",
                LOCAL_USER,
                &SignInRequest::at(TokenPlace::File),
                &|_| {},
                &open,
            )
            .await
            .unwrap();
    }

    pub(crate) fn tool_calls(&self) -> usize {
        self.fake
            .seen()
            .iter()
            .filter(|s| s.target == "/mcp" && s.body.contains("\"tools/call\""))
            .count()
    }
}

/// The person's browser: the authorization server sends it back to the
/// host's loopback listener, which it then asks.
pub(crate) fn browse(fake: &FakeMcpAuth, url: &str) {
    let target = fake.authorize(url);
    let port = FakeMcpAuth::callback_port(url);
    let mut browser = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(browser, "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
    let mut page = String::new();
    let _ = browser.read_to_string(&mut page);
}

pub(crate) async fn session(client: &Client) -> SessionId {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "issues".into(),
            workspace: None,
        }))
        .await
        .expect("create")
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    }
}

pub(crate) async fn prompt(client: &Client, session_id: SessionId, text: &str) {
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: text.into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .expect("prompt");
}

pub(crate) async fn snapshot(client: &Client, session_id: SessionId) -> SessionSnapshot {
    let attached = client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
    client
        .call(Request::SessionDetach(SessionDetachParams { session_id }))
        .await
        .expect("detach");
    match attached {
        Response::SessionAttach(result) => result.snapshot,
        other => panic!("{other:?}"),
    }
}

/// Answer every approval the session waits on, for the session.
pub(crate) async fn allow(client: &Client, reader: &Client, session_id: SessionId) {
    for approval in snapshot(reader, session_id).await.pending_approvals {
        client
            .call(Request::ApprovalResolve(ApprovalResolveParams {
                approval_id: approval.approval_id,
                answer: ApprovalAnswer::AllowedSession,
            }))
            .await
            .expect("allowed");
    }
}

/// The frame of the session's turn ending `outcome`.
pub(crate) async fn ended(events: &mut EventStream, session_id: SessionId, outcome: &str) {
    common::wait_for(events, |frame| {
        frame.session_id == Some(session_id)
            && frame.event.as_str() == "turn.completed"
            && frame.data["outcome"] == outcome
    })
    .await;
}

/// A session whose first prompt called the tracker while signed in, then
/// signed out, and whose second prompt's call is held for the sign-in.
async fn held(lab: &Lab) -> (Client, EventStream, (Client, EventStream), SessionId) {
    lab.sign_in_at_the_terminal().await;
    let (client, mut events) = lab.harness.client().await;
    let (reader, reader_events) = lab.harness.client().await;
    let session_id = session(&client).await;
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
    prompt(&client, session_id, "check issue 7").await;
    common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id) && frame.event.as_str() == "approval.requested"
    })
    .await;
    allow(&client, &reader, session_id).await;
    ended(&mut events, session_id, "TURN_COMPLETE").await;
    lab.host()
        .sign_out_integration("tracker", LOCAL_USER)
        .await
        .unwrap();
    prompt(&client, session_id, "check it again").await;
    let waiting = common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id)
            && frame.event.as_str() == "turn.waiting"
            && !frame.data["integration_id"].is_null()
    })
    .await;
    assert_eq!(
        waiting.data["integration_id"],
        lab.integration_id().to_string()
    );
    (client, events, (reader, reader_events), session_id)
}

// The snapshot lists the pending sign-in beside the session's questions, naming
// the integration, its server and the waiting call, never a token; a client's
// `integration.sign_in` is answered with the consent and the address, the host
// opening nothing; when the browser comes back the daemon resumes the turn and
// the call is sent once, and the pending sign-in leaves the snapshot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clients_integration_sign_in_wakes_the_held_call_through_the_daemon() {
    let lab = Lab::new().await;
    let (client, mut events, (reader, _reader_events), session_id) = held(&lab).await;
    let before = lab.tool_calls();
    let waiting = snapshot(&reader, session_id).await;
    assert_eq!(waiting.pending_sign_ins.len(), 1, "{waiting:?}");
    let pending = &waiting.pending_sign_ins[0];
    assert_eq!(pending.integration_id, lab.integration_id());
    assert_eq!(pending.integration, "tracker");
    assert_eq!(pending.tool, TOOL);
    assert_eq!(pending.issuer.as_deref(), Some(lab.fake.issuer().as_str()));
    let issued = lab.fake.issued();
    let shown = serde_json::to_string(&waiting).unwrap();
    assert!(issued.iter().all(|token| !shown.contains(token.as_str())));

    let Response::IntegrationSignIn(started) = client
        .call(Request::IntegrationSignIn(IntegrationSignInParams {
            integration_id: lab.integration_id(),
        }))
        .await
        .expect("a sign-in starts")
    else {
        panic!("not a sign-in's result");
    };
    assert_eq!(started.integration, "tracker");
    assert_eq!(started.issuer, lab.fake.issuer());
    assert!(
        started
            .consent
            .iter()
            .any(|line| line.contains("acts as you"))
    );
    assert!(!started.already_started);
    // One at a time: the same address again.
    let Response::IntegrationSignIn(again) = client
        .call(Request::IntegrationSignIn(IntegrationSignInParams {
            integration_id: lab.integration_id(),
        }))
        .await
        .expect("joined")
    else {
        panic!("not a sign-in's result");
    };
    assert!(again.already_started);
    assert_eq!(again.address, started.address);

    let fake = Arc::clone(&lab.fake);
    let address = started.address.clone();
    tokio::task::spawn_blocking(move || browse(&fake, &address))
        .await
        .unwrap();
    ended(&mut events, session_id, "TURN_COMPLETE").await;
    assert_eq!(lab.tool_calls(), before + 1, "sent once");
    assert!(
        snapshot(&reader, session_id)
            .await
            .pending_sign_ins
            .is_empty()
    );
}

// A person's sign-in at their terminal, committed by another process over the
// same store, is found within the daemon's poll and the held call goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_terminal_sign_in_another_process_commits_wakes_the_held_call() {
    let lab = Lab::new().await;
    let (_client, mut events, (reader, _reader_events), session_id) = held(&lab).await;
    let before = lab.tool_calls();
    // Another process: its own store connection, writer and extension host.
    let db = Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(
            lab.harness.data_dir().join("state.db"),
        ))
        .unwrap(),
    );
    let clock: Arc<dyn oath_core::time::Clock> = Arc::new(oath_core::time::SystemClock);
    let writer = Arc::new(oath_store::EventWriter::new(
        Arc::clone(&db),
        Arc::clone(&clock),
        16,
    ));
    let config = lab.config.clone();
    let (terminal, _) = oath_runtime::extensions::ExtensionHost::load(
        db,
        writer,
        clock,
        oath_runtime::extensions::ExtensionDirectories {
            system: None,
            user: Some(config),
            project: false,
        },
        None,
    )
    .unwrap();
    let terminal =
        terminal.with_mcp_sessions(oath_runtime::mcp_sign_in::slot(Some(lab.sessions.clone())));
    let fake = Arc::clone(&lab.fake);
    let open = move |url: &Secret| {
        let url = url.expose_to_send().to_owned();
        let fake = Arc::clone(&fake);
        std::thread::spawn(move || browse(&fake, &url));
    };
    terminal
        .sign_in_integration(
            "tracker",
            LOCAL_USER,
            &SignInRequest::at(TokenPlace::File),
            &|_| {},
            &open,
        )
        .await
        .unwrap();
    ended(&mut events, session_id, "TURN_COMPLETE").await;
    assert_eq!(lab.tool_calls(), before + 1, "sent once");
    assert!(
        snapshot(&reader, session_id)
            .await
            .pending_sign_ins
            .is_empty()
    );
}

// Declining through the daemon is the identified person's act: the held call
// fails, its turn goes on, nothing is sent; a second decline finds nothing to
// decline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declining_through_the_daemon_fails_the_held_call_and_its_turn_goes_on() {
    let lab = Lab::new().await;
    let (client, mut events, (reader, _reader_events), session_id) = held(&lab).await;
    let before = lab.tool_calls();
    let Response::IntegrationSignInDecline(declined) = client
        .call(Request::IntegrationSignInDecline(
            IntegrationSignInDeclineParams {
                integration_id: lab.integration_id(),
                session_id: Some(session_id),
            },
        ))
        .await
        .expect("declined")
    else {
        panic!("not a decline's result");
    };
    assert_eq!(declined.sessions, [session_id]);
    assert_eq!(declined.operations.len(), 1);
    common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id)
            && frame.event.as_str() == "operation.failed"
            && frame.data["error"]
                .as_str()
                .is_some_and(|e| e.contains("declined to sign in"))
    })
    .await;
    ended(&mut events, session_id, "TURN_COMPLETE").await;
    assert_eq!(lab.tool_calls(), before, "nothing sent");
    assert!(
        snapshot(&reader, session_id)
            .await
            .pending_sign_ins
            .is_empty()
    );
    match client
        .call(Request::IntegrationSignInDecline(
            IntegrationSignInDeclineParams {
                integration_id: lab.integration_id(),
                session_id: None,
            },
        ))
        .await
    {
        Err(ClientError::Server(error)) => {
            assert_eq!(error.code, ProtocolErrorCode::Conflict, "{error:?}");
        }
        other => panic!("a second decline was not refused: {other:?}"),
    }
}

// Both methods are the person's acts, refused on a connection with no peer
// identity, as every act on authority is.
#[test]
fn signing_in_and_declining_are_acts_a_person_takes() {
    let id = ExtensionId::generate();
    assert!(
        Request::IntegrationSignIn(IntegrationSignInParams { integration_id: id })
            .acts_on_authority()
    );
    assert!(
        Request::IntegrationSignInDecline(IntegrationSignInDeclineParams {
            integration_id: id,
            session_id: None,
        })
        .acts_on_authority()
    );
}

/// Code that calls the tracker's tool, saying how it went.
const CALLS_FROM_CODE: &str = "import oath\n\
    try:\n    \
        r = await oath.integrations.call('mcp.tracker.get_issue', id=7)\n    \
        print('got=' + r.text)\n\
    except oath.OathError as e:\n    \
        print('raised=' + type(e).__name__)\n";

// Over the socket, a call from Python whose person signed out is held inside
// its execution, its hold reaching the session's clients as
// `integration.sign_in.requested` naming it `from_code`, and the snapshot
// listing it `from_code`, its turn running and never waiting; a client's
// `integration.sign_in` wakes it once the browser comes back, the daemon
// hearing its own sign-in, and it is sent once, in the same execution, the
// pending sign-in then gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clients_sign_in_wakes_a_call_from_code_waiting_in_its_execution() {
    let lab = Lab::running_python().await;
    lab.sign_in_at_the_terminal().await;
    let (client, mut events) = lab.harness.client().await;
    let (reader, _reader_events) = lab.harness.client().await;
    let session_id = session(&client).await;
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
    prompt(&client, session_id, "check issue 7").await;
    common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id) && frame.event.as_str() == "approval.requested"
    })
    .await;
    allow(&client, &reader, session_id).await;
    ended(&mut events, session_id, "TURN_COMPLETE").await;
    lab.host()
        .sign_out_integration("tracker", LOCAL_USER)
        .await
        .unwrap();
    let before = lab.tool_calls();

    // The prompt is answered once its turn ends, which runs while the code
    // waits: sent from a client of its own, as an editor's would be.
    let (prompter, _prompter_events) = lab.harness.client().await;
    let prompting = tokio::spawn(async move {
        prompt(&prompter, session_id, "check it from code").await;
    });
    let held = common::wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id)
            && frame.event.as_str() == "integration.sign_in.requested"
    })
    .await;
    assert_eq!(held.data["from_code"], true);
    assert_eq!(held.data["tool"], TOOL);
    assert_eq!(
        held.data["integration_id"],
        lab.integration_id().to_string()
    );
    let waiting = snapshot(&reader, session_id).await;
    let [pending] = &waiting.pending_sign_ins[..] else {
        panic!("one pending sign-in: {waiting:?}");
    };
    assert!(pending.from_code);
    assert_eq!(pending.tool, TOOL);
    assert_eq!(pending.operation_id.to_string(), held.data["operation_id"]);
    assert_eq!(pending.turn_id.to_string(), held.data["turn_id"]);
    assert_eq!(lab.tool_calls(), before, "nothing of the call was sent");

    let Response::IntegrationSignIn(started) = client
        .call(Request::IntegrationSignIn(IntegrationSignInParams {
            integration_id: lab.integration_id(),
        }))
        .await
        .expect("a sign-in starts")
    else {
        panic!("not a sign-in's result");
    };
    let fake = Arc::clone(&lab.fake);
    let address = started.address.clone();
    tokio::task::spawn_blocking(move || browse(&fake, &address))
        .await
        .unwrap();
    ended(&mut events, session_id, "TURN_COMPLETE").await;
    prompting.await.unwrap();
    assert_eq!(lab.tool_calls(), before + 1, "sent once");
    assert!(
        snapshot(&reader, session_id)
            .await
            .pending_sign_ins
            .is_empty()
    );
    let store = oath_store::SqliteEventStore::new(
        Arc::new(
            oath_store::Database::open(oath_store::DatabaseConfig::new(
                lab.harness.data_dir().join("state.db"),
            ))
            .unwrap(),
        ),
        Arc::new(oath_core::event::UpcasterRegistry::builtin()),
    );
    let recorded =
        oath_store::EventStore::read(&store, &oath_store::EventQuery::for_session(session_id))
            .unwrap();
    assert!(
        recorded.iter().any(|e| matches!(&e.payload,
            oath_core::event::DomainEvent::OperationCompleted(c)
                if format!("{:?}", c.observation).contains("got=issue 7 is open"))),
        "the code was given the value"
    );
    assert!(
        !recorded.iter().any(|e| matches!(&e.payload,
            oath_core::event::DomainEvent::TurnWaiting(w) if w.integration_id.is_some())),
        "no turn waited for the sign-in"
    );
}
