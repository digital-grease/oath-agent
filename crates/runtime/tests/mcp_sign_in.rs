//! A remote MCP server's sign-in, end to end over loopback servers and the
//! host's real HTTPS client: the server and its authorization server are a fake
//! that answers as the specification's revision 2025-06-18 has them answer; the
//! person's browser is played by the test; the sessions are kept in a temporary
//! state directory and a keyring held in memory, never the person's.
//!
//! Each adversarial test names what a hostile or broken server tries and
//! what the host refuses: another resource's or issuer's metadata, no
//! `S256`, metadata naming a private address, a redirect, an oversized
//! document; a token sent anywhere but its own integration's URL, or kept
//! anywhere it could be read; two processes renewing one session; a second
//! `401` sent again; a session for another URL or issuer used.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oath_core::event::{DomainEvent, EventEnvelope, StreamRef};
use oath_core::ids::{ExtensionId, SessionId};
use oath_core::principal::LOCAL_USER;
use oath_core::secret::Secret;
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::account::{AccountKeyring, StateDirectory, TokenPlace};
use oath_execution::credential::Keyring;
use oath_extensions::ExtensionDirectories;
use oath_inference::oauth::testing::{Canned, FakeMcpAuth, Role};
use oath_runtime::extensions::ExtensionHost;
use oath_runtime::mcp_sign_in::{
    self, AccessError, McpSession, McpSessions, McpSignedOut, McpTarget, SignInRequest,
};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{approval, session};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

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

/// What every log line said, at every level: read back to show no token is
/// among it. Installed for the whole test process, as each test runs in a
/// process of its own.
#[derive(Clone, Default)]
pub(crate) struct Logged(pub(crate) Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logged {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Logged {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

pub(crate) fn capture_logs() -> Logged {
    let logged = Logged::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(logged.clone())
        .finish();
    // Another test of this process may have installed one already.
    let _ = tracing::subscriber::set_global_default(subscriber);
    logged
}

pub(crate) struct Lab {
    pub(crate) dir: crate::scratch::Scratch,
    pub(crate) db: Arc<Database>,
    pub(crate) writer: Arc<EventWriter>,
    pub(crate) artifacts: Arc<dyn ArtifactStore>,
    pub(crate) clock: Arc<FixedClock>,
    pub(crate) keyring: Arc<MemoryKeyring>,
    pub(crate) fakes: Vec<(String, Arc<FakeMcpAuth>)>,
}

impl Lab {
    /// A lab whose integrations are `names`, each a fake of its own whose
    /// tokens begin with its name, each bound by an `OAUTH` binding.
    pub(crate) async fn new(names: &[&str]) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace")).unwrap();
        let config = dir.path().join("config");
        std::fs::create_dir_all(config.join("integrations")).unwrap();
        let mut credentials = String::from("schema_version = 1\n");
        let mut fakes = Vec::new();
        for name in names {
            let fake = Arc::new(FakeMcpAuth::default());
            fake.set(|k| k.token_prefix = format!("{name}-"));
            fake.serve().await;
            std::fs::write(
                config.join(format!("integrations/{name}.toml")),
                format!(
                    "schema_version = 1\ntransport = \"http\"\nurl = \"{}\"\n\
                     credential = \"{name}-oauth\"\nread = [\"get_issue\"]\n",
                    fake.resource()
                ),
            )
            .unwrap();
            credentials.push_str(&format!(
                "[credentials.{name}-oauth]\nintegration = \"{name}\"\ntype = \"OAUTH\"\n"
            ));
            fakes.push(((*name).to_owned(), fake));
        }
        std::fs::write(config.join("credentials.toml"), credentials).unwrap();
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
            keyring: Arc::default(),
            fakes,
        }
    }

    pub(crate) fn fake(&self, name: &str) -> &Arc<FakeMcpAuth> {
        &self.fakes.iter().find(|(n, _)| n == name).unwrap().1
    }

    pub(crate) fn state_root(&self) -> std::path::PathBuf {
        self.dir.path().join("state/oath")
    }

    /// The sessions, as one process of the host has them.
    pub(crate) fn sessions(&self) -> McpSessions {
        McpSessions::new(
            StateDirectory::at(self.state_root()),
            self.keyring.clone(),
            Arc::new(oath_inference::http::HyperTransport::new().unwrap()),
            self.clock.clone(),
        )
    }

    pub(crate) fn directories(&self) -> ExtensionDirectories {
        ExtensionDirectories {
            system: None,
            user: Some(self.dir.path().join("config")),
            project: false,
        }
    }

    pub(crate) fn host(&self) -> ExtensionHost {
        let (host, notices) = ExtensionHost::load(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone(),
            self.directories(),
            None,
        )
        .unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        host.with_mcp_sessions(mcp_sign_in::slot(Some(self.sessions())))
    }

    pub(crate) fn target(&self, name: &str) -> McpTarget {
        let host = self.host();
        host.oauth_target(name).unwrap().1
    }

    /// Sign `name` in, playing the browser; what the person was shown.
    pub(crate) async fn sign_in(&self, name: &str) -> Vec<String> {
        self.try_sign_in(name, TokenPlace::File).await.unwrap()
    }

    pub(crate) async fn try_sign_in(
        &self,
        name: &str,
        place: TokenPlace,
    ) -> Result<Vec<String>, oath_runtime::RuntimeError> {
        let fake = Arc::clone(self.fake(name));
        let shown = Arc::new(Mutex::new(Vec::new()));
        let present = {
            let shown = Arc::clone(&shown);
            move |consent: &mcp_sign_in::Consent| shown.lock().unwrap().extend(consent.lines())
        };
        let open = move |url: &Secret| {
            let url = url.expose_to_send().to_owned();
            let fake = Arc::clone(&fake);
            std::thread::spawn(move || browse(&fake, &url));
        };
        self.host()
            .sign_in_integration(name, LOCAL_USER, &SignInRequest::at(place), &present, &open)
            .await?;
        Ok(shown.lock().unwrap().clone())
    }

    pub(crate) fn runtime(&self, turns: &[Value]) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(vec!["integration.catalog.read"])
        .unwrap()
        .with_extension_directories(self.directories())
        .with_mcp_sessions(self.sessions());
        self.runtime_with(config)
    }

    /// A runtime that runs Python, in the managed runtime every test
    /// shares, driven by `turns`, granted the direct tools' capabilities
    /// and reading the catalog; with no person to ask, as a lab's host,
    /// when `person` is false (a call from code that needs a sign-in).
    pub(crate) fn runtime_with_python(
        &self,
        turns: &[Value],
        person: bool,
    ) -> InProcessSessionRuntime {
        self.runtime_with_python_granting(turns, person, &[])
    }

    /// As [`Self::runtime_with_python`], granted `extra` too.
    pub(crate) fn runtime_with_python_granting(
        &self,
        turns: &[Value],
        person: bool,
        extra: &[&'static str],
    ) -> InProcessSessionRuntime {
        let mut config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(
            oath_runtime::tool_capabilities()
                .into_iter()
                .chain(["integration.catalog.read"])
                .chain(extra.iter().copied())
                .collect::<Vec<_>>(),
        )
        .unwrap()
        .with_extension_directories(self.directories())
        .with_mcp_sessions(self.sessions())
        .with_python(crate::sdk_host::python_data());
        if !person {
            config = config.without_a_person();
        }
        self.runtime_with(config)
    }

    fn runtime_with(&self, config: RuntimeConfig) -> InProcessSessionRuntime {
        InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
            Arc::new(oath_execution::credential::HostCredentialResolver::new(
                Arc::new(MemoryKeyring::default()),
                Arc::new(NoEnvironment),
            )),
        )
        .unwrap()
    }

    /// Call `name`'s `get_issue` through an agent's turn, its catalog
    /// searched and the tool selected first, answering the question it is
    /// asked: whether it succeeded, and what it returned or why the first
    /// step that failed failed.
    pub(crate) async fn call(&self, name: &str) -> (bool, String) {
        let tool = format!("mcp.{name}.get_issue");
        let rt = self.runtime(&[
            call("integrations.search_tools", json!({"query": "issue"})),
            call("integrations.use", json!({"tool": tool})),
            call(&tool, json!({"id": 7})),
            text("done"),
        ]);
        let session_id = rt.create_session("issues").await.unwrap();
        let mut outcome = rt
            .prompt(session_id, "check issue 7", Cancellation::new())
            .await
            .unwrap()
            .outcome;
        while outcome == LoopOutcome::Waiting && self.pending(session_id) {
            self.answer(session_id);
            outcome = rt
                .resume(session_id, Cancellation::new())
                .await
                .unwrap()
                .outcome;
        }
        rt.shutdown().await;
        for step in ["integrations.search_tools", "integrations.use"] {
            if let Some((false, why)) = self.observed(session_id, step).pop() {
                return (false, why);
            }
        }
        self.observed(session_id, &tool)
            .pop()
            .unwrap_or((false, "the tool was never called".to_owned()))
    }

    pub(crate) fn pending(&self, session_id: SessionId) -> bool {
        let reader = self.db.reader().unwrap();
        let Some(task) = session::get(&reader, session_id)
            .unwrap()
            .unwrap()
            .current_task_id
        else {
            return false;
        };
        approval::list_for_task(&reader, task)
            .unwrap()
            .iter()
            .any(|a| a.status == oath_core::capability::ApprovalStatus::Pending)
    }

    pub(crate) fn answer(&self, session_id: SessionId) {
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
            .unwrap();
        oath_execution::ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn Clock>,
        )
        .resolve(
            pending.id,
            oath_core::capability::ApprovalResolution::AllowedOnce,
            LOCAL_USER,
        )
        .unwrap();
    }

    pub(crate) fn events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::after(oath_core::event::GlobalSeq::new(0)))
            .unwrap()
    }

    pub(crate) fn observed(&self, session_id: SessionId, tool: &str) -> Vec<(bool, String)> {
        let events = oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session_id))
            .unwrap();
        events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .filter_map(|operation| {
                events.iter().find_map(|e| match &e.payload {
                    DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                        Some((true, format!("{:?}", c.observation)))
                    }
                    payload => payload
                        .operation_ending()
                        .filter(|(id, _, _)| *id == operation)
                        .map(|(_, status, error)| (false, format!("{status:?}: {error}"))),
                })
            })
            .collect()
    }

    pub(crate) fn extension_id(&self, name: &str) -> ExtensionId {
        oath_store::repository::extension::find_integration(&self.db.reader().unwrap(), name)
            .unwrap()
            .unwrap()
            .extension_id
    }

    /// Every file under the lab's directory, as text where it is.
    pub(crate) fn every_file(&self) -> Vec<(std::path::PathBuf, String)> {
        fn walk(dir: &std::path::Path, out: &mut Vec<(std::path::PathBuf, String)>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else if let Ok(bytes) = std::fs::read(&path) {
                    out.push((path, String::from_utf8_lossy(&bytes).into_owned()));
                }
            }
        }
        let mut out = Vec::new();
        walk(self.dir.path(), &mut out);
        out
    }
}

#[derive(Debug)]
pub(crate) struct NoEnvironment;

impl oath_execution::credential::Environment for NoEnvironment {
    fn get(&self, _variable: &str) -> Option<Secret> {
        None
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

pub(crate) fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

pub(crate) fn call(name: &str, arguments: Value) -> Value {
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

/// Whether any of `tokens` is in `text`.
pub(crate) fn holds_any(text: &str, tokens: &[String]) -> Option<String> {
    tokens.iter().find(|t| text.contains(t.as_str())).cloned()
}

// A person signs in, shown the integration, its URL, the issuer and the scopes
// first; the host discovers the authorization server, registers itself, asks
// with PKCE and the resource indicator, and keeps the session where only the
// person can read it, `integration.signed_in` on the extension's stream; an
// agent's call then reaches the server with the session's access token, sent to
// its URL alone and to no metadata document or authorization endpoint.
#[tokio::test(flavor = "multi_thread")]
async fn a_person_signs_in_and_a_call_carries_the_session_to_its_url_alone() {
    let logged = capture_logs();
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    let shown = lab.sign_in("tracker").await.join("\n");
    for part in [
        "tracker",
        fake.resource().as_str(),
        fake.issuer().as_str(),
        "issues:read",
        "acts as you",
    ] {
        assert!(shown.contains(part), "{shown}");
    }

    let (ok, result) = lab.call("tracker").await;
    assert!(ok, "{result}");
    assert!(result.contains("issue 7 is open"), "{result}");

    let seen = fake.seen();
    let issued = fake.issued();
    let access = &issued[0];
    // The resource indicator, in the request and the token request.
    let token_request = seen
        .iter()
        .find(|s| s.role == Role::Issuer && s.target == "/token")
        .unwrap();
    assert!(
        token_request.body.contains(&format!(
            "resource={}",
            oath_inference::oauth::percent_encode(&fake.resource())
        )),
        "{}",
        token_request.body
    );
    // The access token: to the MCP endpoint as a bearer, never in a query,
    // never to the authorization server or a metadata document.
    for request in &seen {
        let carries = request.target.contains(access.as_str())
            || request.body.contains(access.as_str())
            || request
                .headers
                .iter()
                .any(|(_, v)| v.contains(access.as_str()));
        let mcp = request.role == Role::Resource && request.target == "/mcp";
        if carries {
            assert!(mcp, "the access token reached {request:?}");
            assert_eq!(
                request.header("authorization"),
                Some(format!("Bearer {access}").as_str())
            );
            assert!(!request.target.contains(access.as_str()));
        }
    }
    assert!(
        seen.iter()
            .filter(|s| s.role == Role::Resource && s.target == "/mcp" && s.method == "POST")
            .skip_while(|s| s.header("authorization").is_none())
            .all(|s| s.header("authorization") == Some(format!("Bearer {access}").as_str()))
    );

    // Kept for the person alone: `oauth/<extension id>.json`, `0600` in a
    // `0700` directory, holding no token; the tokens beside it, `0600`.
    let id = lab.extension_id("tracker");
    let record = lab.state_root().join(format!("oauth/{id}.json"));
    let tokens = lab.state_root().join(format!("oauth/{id}.tokens.json"));
    use std::os::unix::fs::MetadataExt as _;
    assert_eq!(std::fs::metadata(&record).unwrap().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(&tokens).unwrap().mode() & 0o777, 0o600);
    assert_eq!(
        std::fs::metadata(lab.state_root().join("oauth"))
            .unwrap()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        holds_any(&std::fs::read_to_string(&record).unwrap(), &issued),
        None
    );

    // Recorded, on the extension's stream, naming no token.
    let events = lab.events();
    let signed: Vec<_> = events
        .iter()
        .filter(|e| matches!(e.payload, DomainEvent::IntegrationSignedIn(_)))
        .collect();
    assert_eq!(signed.len(), 1);
    assert_eq!(signed[0].stream, StreamRef::extension(id));
    let DomainEvent::IntegrationSignedIn(event) = &signed[0].payload else {
        unreachable!()
    };
    assert_eq!(event.issuer, fake.issuer());
    // `openid` beside them, which the server lists.
    assert_eq!(event.scopes, ["openid", "issues:read"]);
    assert_eq!(event.signed_in_by, LOCAL_USER);

    // No token in any event, the store's files bar the tokens' own, the
    // listing, a Debug form, or a log line.
    for envelope in &events {
        let text = serde_json::to_string(&envelope.payload).unwrap();
        assert_eq!(holds_any(&text, &issued), None, "{text}");
    }
    for (path, text) in lab.every_file() {
        if path != tokens {
            assert_eq!(holds_any(&text, &issued), None, "{}", path.display());
        }
    }
    let listed = lab.host().listing().unwrap();
    let state = listed
        .iter()
        .find(|l| l.extension.id == id)
        .and_then(|l| l.sign_in.clone())
        .unwrap();
    assert!(state.signed_in && state.current, "{state:?}");
    assert_eq!(holds_any(&format!("{listed:?}"), &issued), None);
    let session = McpSession::new(lab.sessions(), lab.target("tracker"));
    assert_eq!(holds_any(&format!("{session:?}"), &issued), None);
    let logs = String::from_utf8_lossy(&logged.0.lock().unwrap()).into_owned();
    assert_eq!(holds_any(&logs, &issued), None, "{logs}");
}

// A call to a server whose session is gone is held for its person's sign-in,
// never sent, and no credential goes with anything (the third failed it
// definitively). What wakes it is `mcp_sign_in_waits`'s.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_signed_out_is_held_and_sends_no_credential() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    lab.sign_in("tracker").await;
    assert!(lab.call("tracker").await.0, "the catalog is listed");
    lab.host()
        .sign_out_integration("tracker", LOCAL_USER)
        .await
        .unwrap();
    let before = fake.seen().len();
    let (ok, why) = lab.call("tracker").await;
    assert!(!ok);
    assert_eq!(why, "the tool was never called", "held, not ended");
    assert!(
        fake.seen()[before..]
            .iter()
            .all(|s| s.header("authorization").is_none()),
        "no credential was sent"
    );
    assert!(
        fake.seen()[before..]
            .iter()
            .all(|s| !s.body.contains("\"tools/call\"")),
        "nothing of the call was sent"
    );
}

/// The posts to the MCP endpoint since `from`.
pub(crate) fn posts_since(
    fake: &FakeMcpAuth,
    from: usize,
) -> Vec<oath_inference::oauth::testing::Seen> {
    fake.seen()[from..]
        .iter()
        .filter(|s| s.target == "/mcp" && s.method == "POST")
        .cloned()
        .collect()
}

// Access due for renewal is renewed under the session's lock with the resource
// indicator, the rotated refresh token kept; the call goes on with the new
// access token.
#[tokio::test(flavor = "multi_thread")]
async fn access_is_renewed_before_it_expires_with_the_resource() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    fake.set(|k| k.expires_in = Some(60));
    lab.sign_in("tracker").await;
    fake.set(|k| k.expires_in = Some(3600));
    let (ok, result) = lab.call("tracker").await;
    assert!(ok, "{result}");
    assert_eq!(fake.renewals(), 1, "due once, renewed once");
    let renewal = fake
        .seen()
        .into_iter()
        .find(|s| s.target == "/token" && s.body.contains("grant_type=refresh_token"))
        .unwrap();
    assert!(renewal.body.contains("resource="), "{}", renewal.body);
    assert!(renewal.body.contains("tracker-refresh-1"));
    // The call went with the renewed token.
    assert!(fake.seen().iter().any(
        |s| s.target == "/mcp" && s.header("authorization") == Some("Bearer tracker-access-2")
    ));
}

// Two processes never renew one session at once; the second finds the first's
// renewal under the lock rather than spending the rotated refresh token, which
// the server would refuse.
#[tokio::test(flavor = "multi_thread")]
async fn two_processes_never_renew_one_session_at_once() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    fake.set(|k| k.expires_in = Some(60));
    lab.sign_in("tracker").await;
    fake.set(|k| k.expires_in = Some(3600));
    // Two hosts' sessions over the one state directory, each its own
    // transport and its own lock file descriptor.
    let first = McpSession::new(lab.sessions(), lab.target("tracker"));
    let second = McpSession::new(lab.sessions(), lab.target("tracker"));
    let (a, b) = tokio::join!(first.access(), second.access());
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.expose_to_send(), b.expose_to_send());
    assert_eq!(fake.renewals(), 1, "one renewal for both");
    assert!(
        !fake
            .seen()
            .iter()
            .any(|s| s.target == "/token" && s.body.contains("error")),
        "no spent refresh token was sent"
    );
}

/// A transport whose answers are slow to arrive, given once `inner` has made
/// them: what the issuer did is done while its caller still waits.
#[derive(Debug)]
struct Slow(Arc<dyn oath_inference::http::HttpTransport>, Duration);

#[async_trait::async_trait]
impl oath_inference::http::HttpTransport for Slow {
    async fn post(
        &self,
        url: &str,
        headers: Vec<(http::HeaderName, http::HeaderValue)>,
        body: Vec<u8>,
        timeout: Duration,
        reach: oath_inference::http::Reach,
    ) -> Result<oath_inference::http::HttpResponse, oath_inference::http::TransportError> {
        let answer = self.0.post(url, headers, body, timeout, reach).await;
        tokio::time::sleep(self.1).await;
        answer
    }
}

// A call dropped while its session is renewed, as a cancelled turn's is, loses
// nothing: the server has rotated the refresh token by then, so the renewal is
// kept, and the next call uses it rather than spend a token already spent.
#[tokio::test(flavor = "multi_thread")]
async fn a_renewal_whose_call_is_dropped_is_kept() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    fake.set(|k| k.expires_in = Some(60));
    lab.sign_in("tracker").await;
    fake.set(|k| k.expires_in = Some(3600));
    let slow = McpSessions::new(
        StateDirectory::at(lab.state_root()),
        lab.keyring.clone(),
        Arc::new(Slow(
            Arc::new(oath_inference::http::HyperTransport::new().unwrap()),
            Duration::from_millis(300),
        )),
        lab.clock.clone(),
    );
    let session = McpSession::new(slow, lab.target("tracker"));
    let waited = tokio::time::timeout(Duration::from_millis(150), session.access()).await;
    assert!(
        waited.is_err(),
        "dropped while the server's answer was on its way"
    );
    let kept = McpSession::new(lab.sessions(), lab.target("tracker"));
    assert_eq!(
        kept.access().await.unwrap().expose_to_send(),
        "tracker-access-2"
    );
    assert_eq!(fake.renewals(), 1, "the renewal it left was kept");
}

// A 401 is told to the session, which renews once, and the request is sent once
// more; a second 401 is never sent again, and holds the call for its person's
// sign-in, never sent (the third failed it definitively).
#[tokio::test(flavor = "multi_thread")]
async fn a_second_401_is_never_retried_blindly() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    lab.sign_in("tracker").await;
    assert!(lab.call("tracker").await.0, "the catalog is listed");
    fake.set(|k| k.always_unauthorized = true);
    let (from, renewed) = (fake.seen().len(), fake.renewals());
    let (ok, why) = lab.call("tracker").await;
    assert!(!ok);
    assert_eq!(why, "the tool was never called", "held, never UNKNOWN");
    // Each request refused: sent, renewed once, sent once more with the
    // renewed token, and no more.
    let posts = posts_since(&fake, from);
    let renewals = fake.renewals() - renewed;
    assert!(renewals >= 1);
    assert_eq!(posts.len(), 2 * renewals, "{posts:#?}");
    for pair in posts.chunks(2) {
        assert_eq!(pair[0].body, pair[1].body, "the same request, once more");
        assert_ne!(
            pair[0].header("authorization"),
            pair[1].header("authorization")
        );
    }
}

// A renewal the server refuses forgets the session here, so its spent refresh
// token is never sent again, and the person is told to sign in.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_renewal_forgets_the_session_and_asks_a_sign_in() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    fake.set(|k| k.expires_in = Some(60));
    lab.sign_in("tracker").await;
    fake.set(|k| k.refuse_renewal = true);
    let session = McpSession::new(lab.sessions(), lab.target("tracker"));
    let error = session.access().await.unwrap_err();
    assert!(
        matches!(&error, AccessError::NeedsSignIn { reason, detail }
            if *reason == oath_extensions::mcp::auth::SignInReason::RenewalFailed
                && detail.contains("oath extension login tracker")),
        "{error:?}"
    );
    let again = session.access().await.unwrap_err();
    assert!(matches!(again, AccessError::NeedsSignIn { .. }));
    assert_eq!(
        fake.renewals(),
        1,
        "the refused refresh token is not sent again"
    );
    let state = mcp_sign_in::state(&lab.sessions(), &lab.target("tracker")).unwrap();
    assert!(!state.signed_in);
}

// A 403 asking for more scope needs more consent, for the scopes granted and
// those asked, kept for the next sign-in; the call is held for it and never
// sent again.
#[tokio::test(flavor = "multi_thread")]
async fn a_403_asking_more_scope_needs_more_consent() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    lab.sign_in("tracker").await;
    assert!(lab.call("tracker").await.0, "the catalog is listed");
    fake.set(|k| k.insufficient_scope = Some("issues:write".into()));
    let (from, renewed) = (fake.seen().len(), fake.renewals());
    let (ok, why) = lab.call("tracker").await;
    assert!(!ok);
    assert_eq!(why, "the tool was never called", "held");
    let record: oath_execution::oauth_session::McpSessionRecord = lab
        .sessions()
        .store()
        .read(&lab.extension_id("tracker").to_string())
        .unwrap()
        .unwrap();
    assert_eq!(
        record.asked_scopes,
        ["openid", "issues:read", "issues:write"],
        "the scopes granted and those asked, for the next sign-in"
    );
    // Never renewed and never sent again: the search's connection and the
    // call's each sent its `initialize` once.
    assert_eq!(fake.renewals(), renewed);
    let posts = posts_since(&fake, from);
    assert_eq!(posts.len(), 2, "{posts:#?}");
}

// A session kept for another URL or issuer than the integration's configuration
// names is not used: nothing is sent with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_for_another_url_or_issuer_is_not_used() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    lab.sign_in("tracker").await;
    let target = lab.target("tracker");
    for stale in [
        McpTarget {
            url: format!("{}/elsewhere", fake.resource()),
            ..target.clone()
        },
        McpTarget {
            issuer: Some("http://127.0.0.1:1".into()),
            ..target.clone()
        },
        McpTarget {
            client_id: Some("a-client-the-person-configured".into()),
            ..target.clone()
        },
    ] {
        let error = McpSession::new(lab.sessions(), stale.clone())
            .access()
            .await
            .unwrap_err();
        assert!(
            matches!(&error, AccessError::NeedsSignIn { reason, .. }
                if *reason == oath_extensions::mcp::auth::SignInReason::Stale),
            "{error:?}"
        );
        assert!(!mcp_sign_in::state(&lab.sessions(), &stale).unwrap().current);
    }
    assert!(
        McpSession::new(lab.sessions(), target)
            .access()
            .await
            .is_ok()
    );
}

// One integration's token never reaches another's server; each is signed in
// apart, keyed by its extension.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_is_never_sent_to_another_integration() {
    let lab = Lab::new(&["tracker", "wiki"]).await;
    lab.sign_in("tracker").await;
    lab.sign_in("wiki").await;
    assert!(lab.call("tracker").await.0);
    assert!(lab.call("wiki").await.0);
    for (name, other) in [("tracker", "wiki"), ("wiki", "tracker")] {
        let theirs = lab.fake(other).issued();
        for request in lab.fake(name).seen() {
            let text = format!("{request:?}");
            assert_eq!(
                holds_any(&text, &theirs),
                None,
                "{name} saw {other}'s: {text}"
            );
        }
    }
    assert_ne!(lab.extension_id("tracker"), lab.extension_id("wiki"));
}

// Signing out revokes the refresh token where the server offers revocation,
// never sending the access token there, forgets the session here, and is
// recorded; where it offers none, the session is forgotten and nothing is sent.
#[tokio::test(flavor = "multi_thread")]
async fn signing_out_revokes_where_offered_and_forgets_the_session() {
    let lab = Lab::new(&["tracker", "wiki"]).await;
    lab.fake("wiki").set(|k| k.revocation = false);
    lab.sign_in("tracker").await;
    lab.sign_in("wiki").await;
    let host = lab.host();

    let out = host
        .sign_out_integration("tracker", LOCAL_USER)
        .await
        .unwrap();
    assert_eq!(out, McpSignedOut::Revoked);
    let revoke = lab
        .fake("tracker")
        .seen()
        .into_iter()
        .find(|s| s.target == "/revoke")
        .unwrap();
    assert!(revoke.body.contains("tracker-refresh-1"), "{}", revoke.body);
    assert!(!revoke.body.contains("tracker-access-1"), "{}", revoke.body);

    let out = host.sign_out_integration("wiki", LOCAL_USER).await.unwrap();
    assert_eq!(out, McpSignedOut::ForgottenOnly);
    assert!(
        !lab.fake("wiki")
            .seen()
            .iter()
            .any(|s| s.target == "/revoke")
    );

    for name in ["tracker", "wiki"] {
        let id = lab.extension_id(name);
        assert!(
            !lab.state_root()
                .join(format!("oauth/{id}.tokens.json"))
                .exists()
        );
        assert!(
            !mcp_sign_in::state(&lab.sessions(), &lab.target(name))
                .unwrap()
                .signed_in
        );
    }
    let outs: Vec<_> = lab
        .events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::IntegrationSignedOut(out) => Some((out.extension_id, out.revoked)),
            _ => None,
        })
        .collect();
    assert_eq!(
        outs,
        [
            (lab.extension_id("tracker"), true),
            (lab.extension_id("wiki"), false)
        ]
    );
    // Signed out already: nothing is recorded again.
    assert_eq!(
        host.sign_out_integration("tracker", LOCAL_USER)
            .await
            .unwrap(),
        McpSignedOut::AlreadySignedOut
    );
    assert_eq!(
        lab.events()
            .iter()
            .filter(|e| matches!(e.payload, DomainEvent::IntegrationSignedOut(_)))
            .count(),
        2
    );
}

// A second sign-in reuses the client the host registered and its port,
// registering again only when the port is taken.
#[tokio::test(flavor = "multi_thread")]
async fn a_registration_and_its_port_are_reused() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    lab.sign_in("tracker").await;
    let id = lab.extension_id("tracker");
    let read = || -> Value {
        serde_json::from_str(
            &std::fs::read_to_string(lab.state_root().join(format!("oauth/{id}.json"))).unwrap(),
        )
        .unwrap()
    };
    let first = read();
    lab.sign_in("tracker").await;
    let second = read();
    assert_eq!(first["client_id"], second["client_id"]);
    assert_eq!(first["redirect_port"], second["redirect_port"]);
    let registrations = || {
        fake.seen()
            .iter()
            .filter(|s| s.target == "/register")
            .count()
    };
    assert_eq!(registrations(), 1);
    // The session it replaced was revoked.
    assert!(fake.seen().iter().any(|s| s.target == "/revoke"));

    let port = u16::try_from(second["redirect_port"].as_u64().unwrap()).unwrap();
    let _taken = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    lab.sign_in("tracker").await;
    assert_eq!(registrations(), 2);
    assert_ne!(read()["redirect_port"], second["redirect_port"]);
}

/// The session record kept for `name`.
fn kept(lab: &Lab, name: &str) -> oath_execution::oauth_session::McpSessionRecord {
    lab.sessions()
        .store()
        .read(&lab.extension_id(name).to_string())
        .unwrap()
        .unwrap()
}

/// How many clients `fake` was asked to register.
fn registrations(fake: &FakeMcpAuth) -> usize {
    fake.seen()
        .iter()
        .filter(|s| s.target == "/register")
        .count()
}

// RFC 7591: a renewal the authorization server refuses as `invalid_client`
// takes the client the host registered with the session, so the next sign-in
// registers a client again rather than offering one the server no longer knows,
// which would never sign in again.
#[tokio::test(flavor = "multi_thread")]
async fn a_registered_client_refused_at_renewal_is_registered_again_at_the_next_sign_in() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    fake.set(|k| k.expires_in = Some(60));
    lab.sign_in("tracker").await;
    fake.set(|k| k.expires_in = Some(3600));
    assert_eq!(kept(&lab, "tracker").client_id, "client-1");
    fake.forget_clients();
    let error = McpSession::new(lab.sessions(), lab.target("tracker"))
        .access()
        .await
        .unwrap_err();
    assert!(
        matches!(&error, AccessError::NeedsSignIn { reason, .. }
            if *reason == oath_extensions::mcp::auth::SignInReason::RenewalFailed),
        "{error:?}"
    );
    assert!(!kept(&lab, "tracker").client_registered);

    lab.try_sign_in("tracker", TokenPlace::File)
        .await
        .expect("a new registration signs in");
    assert_eq!(registrations(&fake), 2);
    let record = kept(&lab, "tracker");
    assert_eq!(record.client_id, "client-2");
    assert!(record.client_registered);
    assert!(
        McpSession::new(lab.sessions(), lab.target("tracker"))
            .access()
            .await
            .is_ok()
    );
}

// RFC 7591: a kept registration the token endpoint refuses as `invalid_client`
// at a sign-in's exchange is not offered again: that sign-in fails, and the
// next registers a client and signs in.
#[tokio::test(flavor = "multi_thread")]
async fn a_kept_registration_refused_at_the_exchange_is_not_offered_again() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    lab.sign_in("tracker").await;
    lab.host()
        .sign_out_integration("tracker", LOCAL_USER)
        .await
        .unwrap();
    fake.forget_clients();
    let refused = lab
        .try_sign_in("tracker", TokenPlace::File)
        .await
        .unwrap_err()
        .to_string();
    assert!(refused.contains("invalid_client"), "{refused}");
    assert_eq!(registrations(&fake), 1, "the kept registration was offered");

    lab.try_sign_in("tracker", TokenPlace::File)
        .await
        .expect("a new registration signs in");
    assert_eq!(registrations(&fake), 2);
    assert_eq!(kept(&lab, "tracker").client_id, "client-2");
}

// The scopes a server asked for are kept with the sign-in they are about, and a
// record kept for another URL or issuer is not used: a sign-in asks the server
// for its own scopes, never another's, and a waiting call's pending sign-in
// shows none of them.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_records_asked_scopes_are_not_asked_of_another_url_or_issuer() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    lab.sign_in("tracker").await;
    let current = kept(&lab, "tracker");
    for stale in [
        oath_execution::oauth_session::McpSessionRecord {
            resource: format!("{}/elsewhere", fake.resource()),
            asked_scopes: vec!["old:admin".into()],
            ..current.clone()
        },
        oath_execution::oauth_session::McpSessionRecord {
            issuer: "http://127.0.0.1:1".into(),
            asked_scopes: vec!["old:admin".into()],
            ..current.clone()
        },
    ] {
        lab.sessions().store().write_record(&stale).unwrap();
        let shown = lab.sign_in("tracker").await.join("\n");
        assert!(!shown.contains("old:admin"), "{shown}");
        assert!(shown.contains("issues:read"), "{shown}");
        // What the server was asked, and so granted: its own scopes.
        assert_eq!(kept(&lab, "tracker").scopes, ["openid", "issues:read"]);
    }

    // Nor are they what a waiting call's pending sign-in shows, for a
    // binding naming another issuer than the record's.
    let stale = oath_execution::oauth_session::McpSessionRecord {
        asked_scopes: vec!["old:admin".into()],
        ..kept(&lab, "tracker")
    };
    lab.sessions().store().write_record(&stale).unwrap();
    let elsewhere = McpTarget {
        issuer: Some("http://127.0.0.1:1".into()),
        ..lab.target("tracker")
    };
    assert!(
        mcp_sign_in::wanted(&lab.sessions(), &elsewhere)
            .scopes
            .is_empty()
    );
    assert_eq!(
        mcp_sign_in::wanted(&lab.sessions(), &lab.target("tracker")).scopes,
        ["old:admin"],
        "the record's own server's are still shown"
    );
}

/// A sign-in that is refused before anything is kept: nothing is kept,
/// and nothing of the authorization server's, but what `asked` allows, was
/// asked.
async fn refused(lab: &Lab, why: &str) {
    let error = lab
        .try_sign_in("tracker", TokenPlace::File)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains(why), "{error}");
    let id = lab.extension_id("tracker");
    assert!(!lab.state_root().join(format!("oauth/{id}.json")).exists());
    assert!(
        !lab.events()
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::IntegrationSignedIn(_)))
    );
}

fn issuer_asked(fake: &FakeMcpAuth) -> usize {
    fake.seen()
        .iter()
        .filter(|s| s.role == Role::Issuer)
        .count()
}

// RFC 9728: a resource's metadata naming another resource is not used, and
// nothing of its authorization server is asked.
#[tokio::test(flavor = "multi_thread")]
async fn a_resource_mismatch_is_refused() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    let issuer = fake.issuer();
    fake.set(|k| {
        k.protected_resource = Some(Canned {
            status: 200,
            headers: Vec::new(),
            body: json!({"resource": "http://127.0.0.1:1/mcp", "authorization_servers": [issuer]})
                .to_string()
                .into_bytes(),
        });
    });
    refused(&lab, "not used").await;
    assert_eq!(issuer_asked(&fake), 0);
}

// RFC 8414: an authorization server's metadata naming another issuer is not
// used, and no client is registered with it.
#[tokio::test(flavor = "multi_thread")]
async fn an_issuer_mismatch_is_refused() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    let issuer = fake.issuer();
    fake.set(|k| {
        k.server_metadata = Some(Canned {
            status: 200,
            headers: Vec::new(),
            body: json!({
                "issuer": "http://127.0.0.1:1",
                "authorization_endpoint": format!("{issuer}/authorize"),
                "token_endpoint": format!("{issuer}/token"),
                "registration_endpoint": format!("{issuer}/register"),
                "code_challenge_methods_supported": ["S256"],
            })
            .to_string()
            .into_bytes(),
        });
    });
    refused(&lab, "not used").await;
    assert!(!fake.seen().iter().any(|s| s.target == "/register"));
}

// Provisional, fail closed: no `S256`, no sign-in.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_s256_is_refused() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    let issuer = fake.issuer();
    fake.set(|k| {
        k.server_metadata = Some(Canned {
            status: 200,
            headers: Vec::new(),
            body: json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/authorize"),
                "token_endpoint": format!("{issuer}/token"),
                "code_challenge_methods_supported": ["plain"],
            })
            .to_string()
            .into_bytes(),
        });
    });
    refused(&lab, "S256").await;
}

// A resource that names an authorization server at a private,
// loopback-elsewhere or link-local address the integration is not at is refused
// before it is fetched. The integration here is on loopback, so a private or
// link-local one is refused.
#[tokio::test(flavor = "multi_thread")]
async fn metadata_pointing_at_a_private_address_is_refused() {
    for elsewhere in [
        "http://10.0.0.7",
        "https://192.168.1.23",
        "https://169.254.169.254",
        "https://[fd00:ec2::254]",
    ] {
        let lab = Lab::new(&["tracker"]).await;
        let fake = Arc::clone(lab.fake("tracker"));
        let resource = fake.resource();
        fake.set(|k| {
            k.protected_resource = Some(Canned {
                status: 200,
                headers: Vec::new(),
                body: json!({"resource": resource, "authorization_servers": [elsewhere]})
                    .to_string()
                    .into_bytes(),
            });
        });
        refused(&lab, "refused").await;
    }
}

// No redirect is followed; the address it names is never asked.
#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_is_never_followed() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    let issuer = fake.issuer();
    fake.set(|k| {
        k.protected_resource = Some(Canned {
            status: 302,
            headers: vec![(
                "location".into(),
                format!("{issuer}/.well-known/oauth-authorization-server"),
            )],
            body: Vec::new(),
        });
    });
    refused(&lab, "redirect").await;
    assert_eq!(
        issuer_asked(&fake),
        0,
        "the redirect's target was never asked"
    );
}

// Provisional: a document past 64 KiB is not read.
#[tokio::test(flavor = "multi_thread")]
async fn an_oversized_document_is_refused() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    let mut body = json!({
        "resource": fake.resource(),
        "authorization_servers": [fake.issuer()],
    });
    body["padding"] = Value::String("x".repeat(100 * 1024));
    fake.set(|k| {
        k.protected_resource = Some(Canned {
            status: 200,
            headers: Vec::new(),
            body: body.to_string().into_bytes(),
        });
    });
    refused(&lab, "larger than").await;
    assert_eq!(issuer_asked(&fake), 0);
}

// The session's token is read only while the integration's session holds
// `secrets.use`; once it is revoked, nothing is sent with a token, and the call
// fails definitively.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_without_secrets_use_sends_no_token() {
    use oath_core::event::NewEvent;
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    lab.sign_in("tracker").await;
    assert!(lab.call("tracker").await.0, "the catalog is listed");
    let tool = "mcp.tracker.get_issue";
    let rt = lab.runtime(&[
        call("integrations.search_tools", json!({"query": "issue"})),
        call("integrations.use", json!({"tool": tool})),
        call(tool, json!({"id": 7})),
        text("done"),
    ]);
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
    // The search connected, minting the session's `secrets.use`; take it
    // back before the call is answered.
    let grant = oath_store::repository::grant::list_active(&lab.db.reader().unwrap())
    .unwrap()
    .into_iter()
    .find(|g| {
        g.capability.to_string() == "secrets.use"
            && g.status == oath_core::capability::GrantStatus::Active
            && matches!(g.subject, oath_core::capability::GrantSubject::IntegrationSession { session_id: s, .. } if s == session_id)
    })
    .expect("the session holds secrets.use");
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(grant.id),
                lab.clock.now(),
                DomainEvent::CapabilityGrantRevoked(oath_core::event::CapabilityGrantRevoked {
                    grant_id: grant.id,
                    reason: "a test takes it back".into(),
                }),
            )
            .build(),
            vec![oath_store::StateMutation::RevokeCapabilityGrant { grant_id: grant.id }],
        )
        .unwrap();
    let before = fake.seen().len();
    lab.answer(session_id);
    rt.resume(session_id, Cancellation::new()).await.unwrap();
    rt.shutdown().await;
    let (ok, why) = lab.observed(session_id, tool).pop().unwrap();
    assert!(!ok && why.contains("no longer holds secrets.use"), "{why}");
    assert!(
        fake.seen()[before..]
            .iter()
            .all(|s| s.header("authorization").is_none()),
        "nothing was sent with a token"
    );
}

// An `OAUTH` binding's token is sent in `Authorization` as a bearer token
// alone; a configuration naming another header is refused, and nothing is sent.
#[tokio::test(flavor = "multi_thread")]
async fn an_oauth_token_is_sent_in_authorization_alone() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    lab.sign_in("tracker").await;
    assert!(lab.call("tracker").await.0, "the catalog is listed");
    std::fs::write(
        lab.dir.path().join("config/integrations/tracker.toml"),
        format!(
            "schema_version = 1\ntransport = \"http\"\nurl = \"{}\"\n\
             credential = \"tracker-oauth\"\nheader = \"X-Api-Key\"\nread = [\"get_issue\"]\n",
            fake.resource()
        ),
    )
    .unwrap();
    let before = fake.seen().len();
    let (ok, why) = lab.call("tracker").await;
    assert!(!ok && why.contains("`Authorization` alone"), "{why}");
    assert_eq!(fake.seen().len(), before, "nothing was sent");
}

/// A canned answer of `value` as JSON, `200`.
pub(crate) fn canned_json(value: Value) -> Canned {
    Canned {
        status: 200,
        headers: Vec::new(),
        body: value.to_string().into_bytes(),
    }
}

/// The code exchanges the fake's token endpoint answered.
fn exchanges(fake: &FakeMcpAuth) -> usize {
    fake.seen()
        .iter()
        .filter(|s| s.target == "/token" && s.body.contains("grant_type=authorization_code"))
        .count()
}

// RFC 9207: a callback naming another authorization server is refused before
// its code is exchanged, nothing kept; one naming none is refused from a server
// whose metadata says it names itself in every callback, and accepted from one
// that does not; one naming its own server is accepted either way.
#[tokio::test(flavor = "multi_thread")]
async fn a_callbacks_issuer_is_checked_before_its_code_is_exchanged() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    fake.set(|k| k.callback_iss = Some("http://127.0.0.1:1".to_owned()));
    refused(&lab, "another authorization server").await;
    assert_eq!(exchanges(&fake), 0, "no code was exchanged");

    fake.set(|k| {
        k.callback_iss = None;
        k.iss_advertised = true;
    });
    refused(&lab, "named nobody").await;
    assert_eq!(exchanges(&fake), 0, "no code was exchanged");

    let own = fake.issuer();
    fake.set(|k| k.callback_iss = Some(own));
    lab.sign_in("tracker").await;
    assert_eq!(exchanges(&fake), 1);

    // A server that does not say it names itself is signed in to without.
    let lab = Lab::new(&["tracker"]).await;
    lab.sign_in("tracker").await;
    assert_eq!(exchanges(lab.fake("tracker")), 1);
}

// The consent names, beside the issuer, the host the browser opens and the host
// the code is exchanged at, and says plainly which is not the issuer's own
// address.
#[tokio::test(flavor = "multi_thread")]
async fn the_consent_names_the_hosts_the_browser_and_the_exchange_reach() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    let issuer_host = fake.issuer().trim_start_matches("http://").to_owned();
    let shown = lab.sign_in("tracker").await.join("\n");
    assert!(
        shown.contains(&format!(
            "Your browser opens {issuer_host}. The code is exchanged at {issuer_host}."
        )),
        "{shown}"
    );

    fake.set(|k| k.token_elsewhere = true);
    let resource_host = fake
        .resource()
        .trim_start_matches("http://")
        .trim_end_matches("/mcp")
        .to_owned();
    let shown = lab.sign_in("tracker").await.join("\n");
    assert!(
        shown.contains(&format!(
            "Your browser opens {issuer_host}. The code is exchanged at {resource_host}, which \
             is not the issuer's address."
        )),
        "{shown}"
    );
    // And it was exchanged there.
    assert!(fake.seen().iter().any(|s| s.role == Role::Resource
        && s.target == "/token"
        && s.body.contains("grant_type=authorization_code")));
}

// A `resource_metadata` on another origin than the integration's is never
// fetched; the well-known location at the integration's own origin is read
// instead, and the sign-in goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_cross_origin_resource_metadata_is_never_fetched() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    let elsewhere = format!("{}/planted-metadata", fake.issuer());
    let open = {
        let fake = Arc::clone(&fake);
        move |url: &Secret| {
            let url = url.expose_to_send().to_owned();
            let fake = Arc::clone(&fake);
            std::thread::spawn(move || browse(&fake, &url));
        }
    };
    let request = SignInRequest {
        place: TokenPlace::File,
        resource_metadata: Some(elsewhere.clone()),
        challenge_scopes: Vec::new(),
    };
    lab.host()
        .sign_in_integration("tracker", LOCAL_USER, &request, &|_| {}, &open)
        .await
        .unwrap();
    assert!(
        !fake.seen().iter().any(|s| s.target == "/planted-metadata"),
        "the cross-origin document was fetched"
    );
    assert!(fake.seen().iter().any(
        |s| s.role == Role::Resource && s.target == "/.well-known/oauth-protected-resource/mcp"
    ));
}
