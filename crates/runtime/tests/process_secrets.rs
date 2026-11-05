//! A root agent's process names a secret reference, end to end.
//!
//! A person declares a binding for processes in `credentials.toml`; the
//! model's `exec` names it in `env_refs`; the person is asked, once, for
//! that process; the process alone holds the value, and the session's
//! kernel, which never asks, never sees it; and no record of the session
//! holds it. From Python, `oath.proc.run` takes the same `env_refs` and
//! `grants` and reaches the same decision.

use std::sync::Arc;

use oath_core::capability::{ApprovalResolution, GrantStatus, GrantSubject};
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope, GlobalSeq};
use oath_core::ids::SessionId;
use oath_core::inference::CredentialSource;
use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_execution::credential::{CredentialError, CredentialResolver, Secret};
use oath_extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{approval, grant as grant_repo, session};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

/// The value the binding holds, read from the test's own source, never the
/// keyring.
const VALUE: &str = "oath-runtime-credential-Zq81mVx4Tw0bLc";

#[derive(Debug)]
struct Fixed;

impl CredentialResolver for Fixed {
    fn resolve(&self, name: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        if name == "deploy-token" {
            Ok(Secret::new(VALUE.to_owned()))
        } else {
            Err(CredentialError::NotFound {
                binding: name.to_owned(),
                sources: 1,
            })
        }
    }
}

fn python_data() -> std::path::PathBuf {
    let data = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&data)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    data
}

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace")).unwrap();
        let config = dir.path().join("config");
        std::fs::create_dir_all(&config).unwrap();
        // Only system or user configuration declares a binding.
        std::fs::write(
            config.join("credentials.toml"),
            "schema_version = 1\n[credentials.deploy-token]\nprocess = true\nreveal = true\n\
             environment = \"NOT_READ_BY_THE_TEST_SOURCE\"\n",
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
        .granting(tool_capabilities())
        .unwrap()
        .with_extension_directories(ExtensionDirectories {
            system: None,
            user: Some(self.dir.path().join("config")),
            project: false,
        })
        .with_python(python_data())
        .with_state_dir(self.dir.path().join("state"));
        InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
            Arc::new(Fixed),
        )
        .unwrap()
    }

    fn events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::after(GlobalSeq::new(0)))
            .unwrap()
    }

    /// What each call of `tool` observed, completed or not, in order.
    fn observed(&self, tool: &str) -> Vec<String> {
        let events = self.events();
        events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .filter_map(|operation| {
                events.iter().find_map(|e| match &e.payload {
                    DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                        Some(inline(&c.observation))
                    }
                    payload => payload
                        .operation_ending()
                        .filter(|(id, _, _)| *id == operation)
                        .map(|(_, _, error)| error.to_owned()),
                })
            })
            .collect()
    }

    fn answer(&self, session_id: SessionId, resolution: ApprovalResolution) -> String {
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
        format!("{}: {}", pending.capability, pending.reason)
    }
}

fn inline(content: &ContentRef) -> String {
    match content {
        ContentRef::Inline { text, .. } => text.clone(),
        ContentRef::Artifact { digest_text, .. } => digest_text.clone(),
    }
}

fn call(id: &str, name: &str, arguments: Value) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{
            "kind": "TOOL_CALL",
            "call_id": id,
            "name": name,
            "arguments": arguments.to_string()
        }]
    })
}

fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn reversed(value: &str) -> String {
    value.chars().rev().collect()
}

/// `value` in standard base64, padded, as `base64(1)` prints it.
fn base64(value: &str) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in value.as_bytes().chunks(3) {
        let bytes = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(bytes[0]) << 16 | u32::from(bytes[1]) << 8 | u32::from(bytes[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

// The model's `exec` names a binding a person declared for revealing; the
// person is asked, once, about that process's `secrets.reveal`,
// `secret.reveal.requested` recorded first; the process alone holds the value,
// its grant its own and ended with it; the session's kernel, which never asks,
// does not see it; and no event of the session holds it, raw or base64, though
// the process printed both.
#[test]
fn a_root_agents_exec_names_a_reference_and_its_process_alone_holds_the_value() {
    let lab = Lab::new();
    let rt = lab.runtime(&[
        call(
            "1",
            "exec",
            json!({
                "argv": ["sh", "-c",
                    "printf '%s|' \"$API_TOKEN\" | rev; printf '%s' \"$API_TOKEN\"; echo; \
                     printf '%s' \"$API_TOKEN\" | base64"],
                "env_refs": {"API_TOKEN": "deploy-token"}
            }),
        ),
        // The kernel looks for the variable and, by its reverse, for the
        // value under any name: the code names no value a record could
        // hold.
        call(
            "2",
            "python.execute",
            json!({"code": format!(
                "import os\nprint('seen=' + str('API_TOKEN' in os.environ or any(v[::-1] == {:?} \
                 for v in os.environ.values())))",
                reversed(VALUE)
            )}),
        ),
        text("done"),
    ]);
    let session_id = tokio_block(rt.create_session("deploy")).unwrap();
    let waited =
        tokio_block(rt.prompt(session_id, "run the deploy check", Cancellation::new())).unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "the person is asked");
    let events = lab.events();
    let requested = events
        .iter()
        .position(|e| matches!(e.payload, DomainEvent::SecretRevealRequested(_)))
        .expect("secret.reveal.requested");
    let asked = events
        .iter()
        .position(|e| matches!(e.payload, DomainEvent::ApprovalRequested(_)))
        .expect("approval.requested");
    assert!(requested < asked, "recorded before the decision");
    // The question names the binding, by the name the person gave it, and
    // the one process it is for.
    let question = lab.answer(session_id, ApprovalResolution::AllowedOnce);
    assert!(question.starts_with("secrets.reveal: "), "{question}");
    assert!(
        question.contains("credential binding deploy-token"),
        "{question}"
    );
    assert!(question.contains("this process alone"), "{question}");
    let resumed = tokio_block(rt.resume(session_id, Cancellation::new())).unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);

    let ran = lab.observed("exec").pop().unwrap();
    assert!(ran.contains(&reversed(&format!("{VALUE}|"))), "{ran}");
    let kernel = lab.observed("python.execute").pop().unwrap();
    assert!(kernel.contains("seen=False"), "{kernel}");

    for event in lab.events() {
        let json = serde_json::to_string(&event.payload).unwrap();
        for form in [VALUE.to_owned(), base64(VALUE)] {
            assert!(!json.contains(&form), "{}: {json}", event.event_type);
        }
    }
    let grants = grant_repo::list_active(&lab.db.reader().unwrap()).unwrap();
    assert!(
        !grants
            .iter()
            .any(|g| matches!(g.subject, GrantSubject::Process(_))),
        "the process's grant ended with it"
    );
    let held: Vec<_> = lab
        .events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::CapabilityGrantIssued(issued) => Some(issued.grant_id),
            _ => None,
        })
        .filter_map(|id| grant_repo::get(&lab.db.reader().unwrap(), id).unwrap())
        .filter(|g| matches!(g.subject, GrantSubject::Process(_)))
        .collect();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].capability.to_string(), "secrets.reveal");
    assert_eq!(held[0].status, GrantStatus::Invalid);
}

// `oath.proc.run` takes `exec`'s `grants` and `env_refs`, and reaches the same
// decisions: a reference asked of the person, the code waiting inside its
// execution for the answer, and run once allowed, as the direct call's is; one
// naming no binding refused; and `network.connect`, asked of the person as the
// direct call's is, since the egress gateway enforces it, and refused when they
// deny it. The kernel itself holds neither.
#[test]
fn oath_proc_run_takes_grants_and_env_refs_as_exec_does() {
    let lab = Lab::new();
    let code = "import oath\n\
        out = []\n\
        for kw in [dict(env_refs={'API_TOKEN': 'deploy-token'}),\n\
                   dict(env_refs={'API_TOKEN': 'nobody'}),\n\
                   dict(grants=[{'capability': 'network.connect', 'destinations': ['crates.io:443']}])]:\n\
        \x20   try:\n\
        \x20       await oath.proc.run(['true'], **kw)\n\
        \x20       out.append('ran')\n\
        \x20   except oath.OathError as e:\n\
        \x20       out.append(type(e).__name__ + ':' + str(e)[:80])\n\
        print('got=' + '|'.join(out))\n";
    // The person, beside the turn: the value allowed once, the network
    // denied, each as it is asked.
    let answering = {
        let db = Arc::clone(&lab.db);
        let writer = Arc::clone(&lab.writer);
        let clock: Arc<dyn Clock> = lab.clock.clone();
        std::thread::spawn(move || {
            let desk = ApprovalDesk::new(Arc::clone(&db), writer, clock);
            let mut asked = Vec::new();
            for answer in [ApprovalResolution::AllowedOnce, ApprovalResolution::Denied] {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
                let question = loop {
                    if let Some(question) =
                        approval::list_pending(&db.reader().unwrap()).unwrap().pop()
                    {
                        break question;
                    }
                    assert!(
                        std::time::Instant::now() < deadline,
                        "no question was asked"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(20));
                };
                asked.push(question.capability.to_string());
                desk.resolve(question.id, answer, LOCAL_USER).unwrap();
            }
            asked
        })
    };
    let rt = lab.runtime(&[
        call("1", "python.execute", json!({ "code": code })),
        text("done"),
    ]);
    let session_id = tokio_block(rt.create_session("deploy")).unwrap();
    let ran = tokio_block(rt.prompt(session_id, "check", Cancellation::new())).unwrap();
    assert_eq!(ran.outcome, LoopOutcome::TurnComplete);
    let asked = answering.join().unwrap();
    assert_eq!(
        asked,
        ["secrets.reveal", "network.connect"],
        "asked, as the direct calls are"
    );
    let observed = lab.observed("python.execute").pop().unwrap();
    let got = observed
        .split("got=")
        .nth(1)
        .unwrap_or_else(|| panic!("{observed}"));
    let parts: Vec<&str> = got.lines().next().unwrap().split('|').collect();
    assert_eq!(parts[0], "ran", "run once allowed: {observed}");
    assert!(parts[1].starts_with("InvalidArguments"), "{observed}");
    assert!(
        parts[2].starts_with("CapabilityDenied"),
        "denied by the person: {observed}"
    );
    assert!(
        lab.events()
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::SecretRevealRequested(_))),
        "asked for as the direct call asks"
    );
}

fn tokio_block<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}
