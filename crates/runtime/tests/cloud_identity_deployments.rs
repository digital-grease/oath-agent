//! Deployments with no key, declared and routed: an identity token exchanged
//! for access, or a program that prints it.
//!
//! The token endpoint and the Messages API are one loopback server, which, as
//! Anthropic's does, exchanges an identity token once and answers only the
//! access it last gave; nothing reaches Anthropic, and access is kept in a
//! test's own state directory with its keyring in memory.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use oath_core::event::DomainEvent;
use oath_core::inference::{Billing, InferenceInvocation};
use oath_core::secret::Secret;
use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_execution::account::{AccountKeyring, StateDirectory};
use oath_execution::credential::Keyring;
use oath_inference::credential::{CredentialError, CredentialResolver, CredentialSource};
use oath_runtime::cloud_identity::{CloudIdentities, Endpoints};
use oath_runtime::extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, RuntimeError,
    SessionRuntime, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::inference;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Default)]
struct MemoryKeyring(Mutex<HashMap<String, String>>);

impl Keyring for MemoryKeyring {
    fn get(&self, _service: &str, account: &str) -> Result<Option<Secret>, String> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(account)
            .cloned()
            .map(Secret::new))
    }
}

impl AccountKeyring for MemoryKeyring {
    fn set(&self, _service: &str, account: &str, material: &Secret) -> Result<(), String> {
        self.0
            .lock()
            .unwrap()
            .insert(account.to_owned(), material.expose_to_send().to_owned());
        Ok(())
    }

    fn delete(&self, _service: &str, account: &str) -> Result<(), String> {
        self.0.lock().unwrap().remove(account);
        Ok(())
    }
}

/// A resolver a deployment with no key never asks.
#[derive(Debug)]
struct NoKey;

impl CredentialResolver for NoKey {
    fn resolve(&self, name: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        panic!("{name} is no key, and none is read for it")
    }
}

/// What the server keeps.
#[derive(Debug, Default)]
struct Served {
    /// The identity tokens exchanged, each once.
    spent: BTreeSet<String>,
    /// The access that is answered: the last given, or a test's.
    good: String,
    /// Each request's path and headers, lowercase, in order.
    asked: Vec<(String, String)>,
}

/// Anthropic, as far as a deployment with no key can tell.
async fn anthropic() -> (String, Arc<Mutex<Served>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let served = Arc::new(Mutex::new(Served::default()));
    let keeping = Arc::clone(&served);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let served = Arc::clone(&keeping);
            tokio::spawn(async move {
                let (head, body) = request(&mut socket).await;
                let path = head.split(' ').nth(1).unwrap_or("").to_owned();
                let (status, answer) = answer(&mut served.lock().unwrap(), &path, &head, &body);
                let answer = answer.to_string();
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{answer}",
                    answer.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (base, served)
}

async fn request(socket: &mut tokio::net::TcpStream) -> (String, serde_json::Value) {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = socket.read(&mut chunk).await.unwrap_or(0);
        raw.extend_from_slice(&chunk[..read]);
        let text = String::from_utf8_lossy(&raw).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .to_lowercase()
                .lines()
                .find_map(|line| line.strip_prefix("content-length:").map(str::to_owned))
                .and_then(|length| length.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if read == 0 || body.len() >= length {
                let body = serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
                return (head.to_owned(), body);
            }
        } else if read == 0 {
            return (text, serde_json::Value::Null);
        }
    }
}

fn answer(
    served: &mut Served,
    path: &str,
    head: &str,
    body: &serde_json::Value,
) -> (u16, serde_json::Value) {
    let head = head.to_lowercase();
    served.asked.push((path.to_owned(), head.clone()));
    let refused = json!({
        "type": "error",
        "error": { "type": "authentication_error", "message": "Authentication failed" },
    });
    if path == "/v1/oauth/token" {
        let token = body["assertion"].as_str().unwrap_or("").to_owned();
        if !served.spent.insert(token) {
            return (401, refused);
        }
        served.good = format!("sk-ant-oat01-access-{}", served.spent.len());
        return (
            200,
            json!({ "access_token": served.good, "token_type": "Bearer", "expires_in": 3600 }),
        );
    }
    if !head.contains(&format!("authorization: bearer {}\r\n", served.good)) {
        return (401, refused);
    }
    (
        200,
        json!({
            "id": "msg_1", "type": "message", "role": "assistant", "model": "m",
            "content": [{ "type": "text", "text": "ready" }],
            "stop_reason": "end_turn", "stop_sequence": null,
            "usage": { "input_tokens": 10, "output_tokens": 1 },
        }),
    )
}

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
    keyring: Arc<MemoryKeyring>,
    base: String,
    served: Arc<Mutex<Served>>,
}

impl Lab {
    async fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["work", "config", "identity"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(
            Timestamp::from_unix_nanos(1_800_000_000_000_000_000).unwrap(),
            1_000_000,
        ));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        let (base, served) = anthropic().await;
        let lab = Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
            keyring: Arc::default(),
            base,
            served,
        };
        lab.rotate("one");
        lab
    }

    /// The file the platform keeps this workload's identity token in.
    fn token(&self) -> PathBuf {
        self.dir.path().join("identity/token")
    }

    fn rotate(&self, name: &str) {
        std::fs::write(self.token(), format!("eyJhbGciOiJSUzI1NiJ9.{name}.c2ln\n")).unwrap();
    }

    fn federated(&self, name: &str) -> String {
        format!(
            "[credentials.{name}]\ndeployment = \"{name}\"\ntype = \"CLOUD_IDENTITY\"\n\
             organization = \"01234567-89ab-cdef-0123-456789abcdef\"\nrule = \"fdrl_01\"\n\
             workspace = \"wrkspc_01\"\nidentity_token_file = \"{}\"\n",
            self.token().display()
        )
    }

    fn deployment(name: &str, endpoint: &str) -> String {
        format!(
            "[deployments.{name}]\nmodel = \"claude\"\nprovider = \"anthropic\"\n\
             provider_model = \"claude-test\"\nendpoint = \"{endpoint}\"\ncredential = \"{name}\"\n\
             pricing = {{ input = 2.0, output = 10.0 }}\n"
        )
    }

    fn messages(&self) -> String {
        format!("{}/v1/messages", self.base)
    }

    fn files(&self, deployments: &str, credentials: &str) {
        let config = self.dir.path().join("config");
        std::fs::write(
            config.join("models.toml"),
            format!(
                "schema_version = 1\n[models.claude]\nfamily = \"claude\"\nversion = \"1\"\n\
                 context_limit = 200000\noutput_limit = 4096\ntools = true\n{deployments}"
            ),
        )
        .unwrap();
        std::fs::write(
            config.join("credentials.toml"),
            format!("schema_version = 1\n{credentials}"),
        )
        .unwrap();
    }

    fn identities(&self) -> CloudIdentities {
        CloudIdentities::new(
            StateDirectory::at(self.dir.path().join("state")),
            Arc::clone(&self.keyring) as Arc<dyn AccountKeyring>,
            Arc::new(oath_inference::http::HyperTransport::new().unwrap()),
            self.clock.clone(),
            Endpoints::under(&self.base),
        )
    }

    fn try_runtime(&self) -> Result<InProcessSessionRuntime, RuntimeError> {
        let config = RuntimeConfig::new(self.dir.path().join("work"), ModelSource::Configured)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_extension_directories(ExtensionDirectories {
                system: None,
                user: Some(self.dir.path().join("config")),
                project: false,
            })
            .with_cloud_identities(self.identities());
        InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
            Arc::new(NoKey),
        )
    }

    async fn turn(&self, rt: &InProcessSessionRuntime) -> oath_runtime::TurnOutcome {
        let session = rt.create_session("work").await.unwrap();
        rt.prompt(session, "are you ready?", Cancellation::new())
            .await
            .unwrap()
    }

    fn invocations(&self) -> Vec<InferenceInvocation> {
        let found: Vec<_> = oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
            .iter()
            .filter_map(|event| match &event.payload {
                DomainEvent::InferenceInvocationStarted(started) => Some(started.invocation_id),
                _ => None,
            })
            .map(|id| {
                inference::get_invocation(&self.db.reader().unwrap(), id)
                    .unwrap()
                    .unwrap()
            })
            .collect();
        assert!(!found.is_empty());
        found
    }

    fn exchanges(&self) -> usize {
        self.served
            .lock()
            .unwrap()
            .asked
            .iter()
            .filter(|(path, _)| path == "/v1/oauth/token")
            .count()
    }

    /// Whether anything recorded, an event or the store itself, holds any of
    /// `hidden`.
    fn recorded(&self, hidden: &[&str]) -> bool {
        let ledger: String = oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
            .iter()
            .map(|event| serde_json::to_string(&event.payload).unwrap())
            .collect();
        hidden.iter().any(|secret| {
            ledger.contains(secret)
                || holds(&self.dir.path().join("state.db"), secret)
                || holds(&self.dir.path().join("state.db-wal"), secret)
        })
    }
}

fn holds(file: &Path, needle: &str) -> bool {
    std::fs::read(file).is_ok_and(|bytes| {
        bytes
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
    })
}

// A deployment with no key answers a turn with access its identity token was
// exchanged for, as a bearer and no key beside it, and is priced as any other;
// a second deployment on the same identity uses that access rather than spend
// the token again; and neither token is in anything recorded.
#[tokio::test]
async fn a_deployment_with_no_key_answers_with_the_access_it_was_exchanged() {
    let lab = Lab::new().await;
    lab.files(
        &format!(
            "{}{}",
            Lab::deployment("sonnet", &lab.messages()),
            Lab::deployment("haiku", &lab.messages())
        ),
        &format!("{}{}", lab.federated("sonnet"), lab.federated("haiku")),
    );
    let rt = lab.try_runtime().unwrap();
    for _ in 0..3 {
        let outcome = lab.turn(&rt).await;
        assert_eq!(
            outcome.outcome,
            LoopOutcome::TurnComplete,
            "{:?}",
            outcome.failure
        );
    }
    for invocation in lab.invocations() {
        assert_eq!(invocation.usage.cost_micros, Some(30), "priced as declared");
    }
    drop(rt);
    // A host started again, its file still holding the token already spent.
    let outcome = lab.turn(&lab.try_runtime().unwrap()).await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(lab.exchanges(), 1);
    for (path, head) in &lab.served.lock().unwrap().asked {
        assert!(!head.contains("x-api-key"), "{path}: {head}");
        assert_eq!(
            head.contains("authorization:"),
            path == "/v1/messages",
            "{path}: {head}"
        );
    }
    assert!(!lab.recorded(&["sk-ant-oat01-access", "eyJhbGciOiJSUzI1NiJ9"]));
}

// Access revoked before its time is replaced within the call that found it so:
// the turn completes. Where its identity has nothing to exchange the turn
// fails, and the deployment is tried again in moments with no restart, by when
// its file holds another token.
#[tokio::test]
async fn revoked_access_is_replaced_and_its_deployment_is_not_lost() {
    let lab = Lab::new().await;
    lab.files(
        &Lab::deployment("sonnet", &lab.messages()),
        &lab.federated("sonnet"),
    );
    let rt = lab.try_runtime().unwrap();
    assert_eq!(lab.turn(&rt).await.outcome, LoopOutcome::TurnComplete);
    let revoke = || lab.served.lock().unwrap().good = "another".into();
    revoke();
    lab.rotate("two");
    let outcome = lab.turn(&rt).await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(lab.exchanges(), 2);

    revoke();
    let failed = lab.turn(&rt).await;
    assert_ne!(failed.outcome, LoopOutcome::TurnComplete);
    assert!(
        format!("{:?}", failed.failure).contains("already exchanged"),
        "{:?}",
        failed.failure
    );
    // Asked again at once, it is held, and the person is told by what.
    let held = lab.turn(&rt).await;
    assert!(
        format!("{:?}", held.failure).contains("its credential was refused"),
        "{:?}",
        held.failure
    );
    lab.rotate("three");
    lab.clock.advance(std::time::Duration::from_secs(31));
    let outcome = lab.turn(&rt).await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
}

// An identity token that is refused stops the turn with nothing sent to the
// model, and the person is told which credential, and where its reason is.
#[tokio::test]
async fn a_refused_identity_token_says_which_credential_and_where_its_reason_is() {
    let lab = Lab::new().await;
    lab.files(
        &Lab::deployment("sonnet", &lab.messages()),
        &lab.federated("sonnet"),
    );
    lab.served
        .lock()
        .unwrap()
        .spent
        .insert("eyJhbGciOiJSUzI1NiJ9.one.c2ln".into());
    let outcome = lab.turn(&lab.try_runtime().unwrap()).await;
    assert_ne!(outcome.outcome, LoopOutcome::TurnComplete);
    let failure = format!("{:?}", outcome.failure);
    assert!(
        failure.contains("credential binding sonnet")
            && failure.contains("https://platform.claude.com/keys/workload-identity?tab=history"),
        "{failure}"
    );
    assert!(!failure.contains("eyJhbGciOiJSUzI1NiJ9"), "{failure}");
    assert!(
        lab.served
            .lock()
            .unwrap()
            .asked
            .iter()
            .all(|(path, _)| path == "/v1/oauth/token")
    );
    for invocation in lab.invocations() {
        assert_eq!(invocation.billing, Some(Billing::NotSent));
    }
}

// Access a program prints is what is sent, and nothing is exchanged for it.
#[tokio::test]
async fn a_program_that_prints_access_serves_a_deployment() {
    let lab = Lab::new().await;
    lab.files(
        &Lab::deployment("console", &lab.messages()),
        "[credentials.console]\ndeployment = \"console\"\ntype = \"CLOUD_IDENTITY\"\n\
         access_token_command = [\"echo\", \"sk-ant-oat01-printed\"]\n",
    );
    lab.served.lock().unwrap().good = "sk-ant-oat01-printed".into();
    let outcome = lab.turn(&lab.try_runtime().unwrap()).await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert_eq!(lab.exchanges(), 0);
}

// What an exchange or a cloud gives goes to whose it is and nowhere else: a deployment of
// another provider, at a proxy, or at an address that only ends as a cloud's does refuses the
// host, naming why, before anything is recorded of it or sent.
#[tokio::test]
async fn access_that_was_given_for_one_place_is_sent_to_no_other() {
    let lab = Lab::new().await;
    let binding = |rest: &str| {
        format!(
            "[credentials.sonnet]\ndeployment = \"sonnet\"\ntype = \"CLOUD_IDENTITY\"\n{rest}\n"
        )
    };
    let anthropic = lab.federated("sonnet");
    let openai = binding(
        "identity_provider = \"idp_1\"\nservice_account = \"sa_1\"\n\
         identity_token_file = \"/var/run/token\"",
    );
    let google = binding("google_credentials = \"machine\"");
    let amazon = binding("aws_credentials_command = [\"aws\", \"configure\"]");
    let proxy = "http://127.0.0.1:1/v1/messages";
    let of_openai =
        |endpoint: &str| Lab::deployment("sonnet", endpoint).replace("\"anthropic\"", "\"openai\"");
    for (deployment, credentials, why) in [
        (Lab::deployment("sonnet", proxy), &anthropic, "alone, never"),
        (
            of_openai(&lab.messages()),
            &anthropic,
            "federation with anthropic",
        ),
        (
            of_openai("https://gateway.example/v1/responses"),
            &openai,
            "alone, never",
        ),
        (
            Lab::deployment("sonnet", proxy),
            &openai,
            "federation with openai",
        ),
        (
            Lab::deployment(
                "sonnet",
                "https://aiplatform.googleapis.com.evil.example/v1/messages",
            ),
            &google,
            "Google's own addresses",
        ),
        (
            Lab::deployment(
                "sonnet",
                "https://1.execute-api.us-east-1.amazonaws.com/v1/messages",
            ),
            &amazon,
            "Amazon's own addresses",
        ),
    ] {
        lab.files(&deployment, credentials);
        let error = lab.try_runtime().err().unwrap().to_string();
        assert!(error.contains(why), "{error}");
    }
    // Nor over a network where whoever shares it would read it.
    let printed = binding("access_token_command = [\"echo\", \"token\"]");
    let server = |endpoint: &str| {
        Lab::deployment("sonnet", endpoint).replace("\"anthropic\"", "\"openai_compatible\"")
            + "local_network = true\n"
    };
    lab.files(
        &server("http://192.168.1.20:8000/v1/chat/completions"),
        &printed,
    );
    let error = lab.try_runtime().err().unwrap().to_string();
    assert!(error.contains("plain HTTP"), "{error}");
    lab.files(
        &server("http://127.0.0.1:8000/v1/chat/completions"),
        &printed,
    );
    assert!(lab.try_runtime().is_ok());
    assert!(lab.served.lock().unwrap().asked.is_empty());
    // At a cloud's own address each serves, as a program's own access does where its person
    // wrote.
    let bedrock = "https://bedrock-mantle.us-east-1.api.aws/anthropic/v1/messages";
    let vertex = "https://aiplatform.googleapis.com/v1/projects/p/locations/global/publishers/\
                  anthropic/models";
    for (endpoint, credentials) in [
        (bedrock, &amazon),
        (vertex, &google),
        (
            "https://mine.services.ai.azure.com/anthropic/v1/messages",
            &printed,
        ),
        (proxy, &printed),
    ] {
        lab.files(&Lab::deployment("sonnet", endpoint), credentials);
        assert!(lab.try_runtime().is_ok(), "{endpoint}");
    }
}

// No session works in a folder that holds the file an identity token is read
// from, a program the host runs for one, a script or a folder it is given by
// its path, there yet or not, or a link on the way to any: its agent could read
// the one, and write what the host then runs outside every sandbox. Nor in the
// directory access is kept in. A path that is everything reserves nothing.
#[tokio::test]
async fn no_session_works_in_a_folder_that_holds_where_access_comes_from() {
    let lab = Lab::new().await;
    let at = |name: &str| {
        let dir = lab.dir.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    };
    let (program, script, link) = (at("program"), at("script"), at("link"));
    let (absent, package, flagged) = (at("absent"), at("package"), at("flagged"));
    std::fs::create_dir(package.join("tool")).unwrap();
    std::fs::write(program.join("token"), "#!/bin/sh\n").unwrap();
    std::fs::write(script.join("token.sh"), "echo x\n").unwrap();
    std::os::unix::fs::symlink(program.join("token"), link.join("token")).unwrap();
    let printed = |name: &str, command: &str| {
        format!(
            "[credentials.{name}]\ndeployment = \"{name}\"\ntype = \"CLOUD_IDENTITY\"\n\
             access_token_command = [{command}]\n"
        )
    };
    lab.files(
        &Lab::deployment("sonnet", &lab.messages()),
        &format!(
            "{}{}{}",
            lab.federated("sonnet"),
            printed("a", &format!("\"{}\"", link.join("token").display())),
            [
                printed(
                    "b",
                    &format!("\"sh\", \"{}\"", script.join("token.sh").display())
                ),
                printed(
                    "c",
                    &format!("\"sh\", \"{}\"", absent.join("later/token.sh").display())
                ),
                printed(
                    "d",
                    &format!("\"python3\", \"{}\"", package.join("tool").display())
                ),
                printed(
                    "e",
                    &format!("\"env\", \"--file={}\"", flagged.join("run").display())
                ),
                printed("f", "\"ls\", \"/\""),
            ]
            .concat(),
        ),
    );
    let rt = lab.try_runtime().unwrap();
    let open = |folder: PathBuf| {
        rt.create_session_in(
            None,
            oath_runtime::InitialTask::new("work"),
            Some(folder.clone()),
        )
    };
    for (folder, what) in [
        (at("identity"), "the identity token of credential `sonnet`"),
        (link, "what the host runs for credential `a`"),
        (program, "what the host runs for credential `a`"),
        (script, "what the host runs for credential `b`"),
        (absent, "what the host runs for credential `c`"),
        (package, "what the host runs for credential `d`"),
        (flagged, "what the host runs for credential `e`"),
        (at("state"), "the host's state directory"),
    ] {
        let refused = open(folder.clone()).await.unwrap_err().to_string();
        assert!(refused.contains(what), "{}: {refused}", folder.display());
    }
    open(at("work")).await.unwrap();
}
