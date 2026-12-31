//! An agent program as a worker, end to end: given a task by a session's agent,
//! at work in a sandbox of its own beside that agent's turn, asking and told,
//! its report and its changes handed back.
//!
//! The program is a stand-in ([`AGENT`]) that speaks the real one's protocol and
//! does as its task says, line by line. The model that delegates answers by what
//! it is shown. Everything between them is the host's own: the sandboxes, the
//! separate keyring, the program's tools, the ledger. They need bubblewrap,
//! `dbus-daemon`, `gnome-keyring-daemon`, `secret-tool` and `/usr/bin/python3`,
//! and reach no network.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use oath_core::agent::{AgentMessage, AgentResult, AgentResultStatus, MessageType};
use oath_core::capability::{ApprovalRequest, ApprovalResolution};
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::SessionId;
use oath_core::principal::LOCAL_USER;
use oath_core::program_agent::{
    ProgramAgentConfig, ProgramPauseReason, ProgramTask, ProgramTaskEnding,
};
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_core::workspace::{ChangeSetStatus, WorkspaceChangeSet};
use oath_execution::account::{SignInStore, StateDirectory, TokenPlace};
use oath_execution::credential::Secret;
use oath_execution::egress::EgressHost;
use oath_execution::program_agent::sign_in::{InLines, PROGRAM_SIGN_INS, Person};
use oath_execution::program_agent::tools_link::ToolsLink;
use oath_execution::sandbox::landlock::{Landlock, probe};
use oath_execution::{ApprovalDesk, BubblewrapBackend};
use oath_extensions::ExtensionDirectories;
use oath_runtime::config::ProgramAgentsConfig;
use oath_runtime::program_access::ProgramAccess;
use oath_runtime::program_worker::ProgramTiming;
use oath_runtime::session::GoingOn;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime, TurnOutcome,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{agent, agent_message, approval, changeset, extension, program_task};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

use crate::extension_network::test_forwarder;
use crate::model_answers::{Reply, Server, said, serve, whole};
use crate::plan_deployments::MemoryKeyring;

/// The stand-in program, its plan's windows to be put in.
const AGENT: &str = include_str!("fixtures/stand_in_agent.py");

/// What the stand-in starts in its sandbox to reach this host's tools, as the
/// installed binary's hidden subcommand does.
const LINK: &str = r#"#!/usr/bin/python3
import os, socket, sys, threading
host = socket.socket(socket.AF_UNIX)
host.connect("/run/oath/tools.sock")
def out():
    while True:
        read = host.recv(65536)
        if not read: os._exit(0)
        os.write(1, read)
threading.Thread(target=out, daemon=True).start()
while True:
    read = os.read(0, 65536)
    if not read: break
    host.sendall(read)
host.shutdown(socket.SHUT_WR)
threading.Event().wait()
"#;

pub(crate) const CONFIGURED: &str = "schema_version = 1\nprotocol = \"program\"\nprogram = \"antigravity\"\n\
                          commands = true\nwall_time_minutes = 5\n";

/// A window of the stand-in's plan, with `left` of it.
pub(crate) fn window(models: &str, left: f64, until: Option<&str>) -> Value {
    json!({"name": models, "description": format!("Models within this group: {models}"),
           "buckets": [{"id": format!("{models}-week"), "window": "7d",
                        "remaining_fraction": left, "reset_time": until}]})
}

pub(crate) struct Lab {
    pub(crate) dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
    keyring: Arc<MemoryKeyring>,
    pub(crate) timing: ProgramTiming,
    /// Whether its hosts run Python.
    python: bool,
}

/// A person who types the one code asked for.
struct Typing;

#[async_trait]
impl Person for Typing {
    async fn show(&mut self, _said: &str) {}
    async fn line(&mut self) -> Option<Secret> {
        Some(Secret::new("right".to_owned()))
    }
}

impl Lab {
    /// A host's folders, with the stand-in configured and its person signed in
    /// to it.
    pub(crate) async fn new() -> Self {
        Self::configured(CONFIGURED).await
    }

    /// A host's folders, and no program configured.
    pub(crate) fn with_nothing() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let at = |path: &str| dir.path().join(path);
        for folder in [
            "workspace/src",
            "config/integrations",
            "bin",
            "run",
            "person",
        ] {
            std::fs::create_dir_all(at(folder)).unwrap();
        }
        std::fs::write(at("workspace/src/lib.rs"), "pub fn add() {}\n").unwrap();
        let db = Arc::new(Database::open(DatabaseConfig::new(at("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 1024));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(at("artifacts"), Arc::clone(&db), clock.clone()).unwrap(),
        );
        let lab = Self {
            db,
            writer,
            artifacts,
            clock,
            keyring: Arc::default(),
            python: false,
            timing: ProgramTiming {
                wrap_up: Duration::from_secs(3),
                grace: Duration::from_secs(3),
                patience: Duration::from_secs(600),
                looks: Duration::from_secs(600),
                counted: 1,
            },
            dir,
        };
        lab.executable("bin/oath-tools", LINK);
        lab
    }

    pub(crate) async fn configured(configuration: &str) -> Self {
        let lab = Self::with_nothing();
        std::fs::write(
            lab.at("config/integrations/antigravity.toml"),
            format!(
                "{configuration}executable = \"{}\"\n",
                lab.at("bin/agy").display()
            ),
        )
        .unwrap();
        lab.plan(&[window("Gemini Neon", 0.9, None)]);
        lab.sign_in().await;
        lab
    }

    pub(crate) fn at(&self, path: &str) -> PathBuf {
        self.dir.path().join(path)
    }

    pub(crate) fn executable(&self, path: &str, content: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        let new = self.at(&format!("{path}.new"));
        std::fs::write(&new, content).unwrap();
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&new, self.at(path)).unwrap();
    }

    /// Have the stand-in say its plan is `groups` from its next start on.
    pub(crate) fn plan(&self, groups: &[Value]) {
        self.executable(
            "bin/agy",
            &AGENT.replace("@@PLAN@@", &json!(groups).to_string()),
        );
    }

    pub(crate) fn sign_ins(&self) -> SignInStore {
        SignInStore::new(
            StateDirectory::at(self.at("state")),
            self.keyring.clone(),
            PROGRAM_SIGN_INS,
        )
    }

    /// What a host here runs programs with.
    pub(crate) fn programs(&self) -> ProgramAgentsConfig {
        ProgramAgentsConfig {
            sign_ins: self.sign_ins(),
            tools: ToolsLink::new(self.at("bin/oath-tools"), Vec::new(), Vec::new()),
            home: Some(self.at("person")),
            runtime: self.at("run"),
            timing: self.timing,
        }
    }

    /// The person's own dealings with the programs here.
    pub(crate) fn access(&self) -> ProgramAccess {
        ProgramAccess::over(
            self.programs(),
            Arc::new(BubblewrapBackend::locate()),
            Landlock::new(probe(), None),
            EgressHost::new(self.at("egress-of-sign-in"), test_forwarder()),
            Arc::new(oath_core::time::SystemClock),
        )
    }

    /// The one program configured, by its name.
    pub(crate) fn configuration(&self) -> (String, ProgramAgentConfig) {
        let file = std::fs::read_dir(self.at("config/integrations"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .next()
            .unwrap();
        let read = oath_extensions::integration::read(&std::fs::read_to_string(&file).unwrap());
        let oath_extensions::integration::Configured::Program(config) = read.unwrap().config else {
            panic!("no program's");
        };
        (
            file.file_stem().unwrap().to_str().unwrap().to_owned(),
            config,
        )
    }

    /// Sign the person in through the program itself, as `oath agents sign-in`
    /// does.
    pub(crate) async fn sign_in(&self) {
        let (name, config) = self.configuration();
        let mut typing = Typing;
        let signed_in = self
            .access()
            .sign_in(
                &name,
                &config,
                TokenPlace::File,
                None,
                &mut InLines::of(&mut typing),
            )
            .await
            .unwrap();
        assert_eq!(signed_in.record.tokens, Some(TokenPlace::File));
    }

    /// A host whose agent's model is `model`, with the program enabled.
    pub(crate) fn host(&self, model: &Server) -> InProcessSessionRuntime {
        std::fs::write(
            self.at("config/models.toml"),
            format!(
                "schema_version = 1\n[models.main]\nfamily = \"main\"\nversion = \"1\"\n\
                 context_limit = 128000\noutput_limit = 4096\ntools = true\n\
                 quality = {{ AGENT_FOREGROUND = 5 }}\n\
                 [deployments.main]\nmodel = \"main\"\nprovider = \"openai_compatible\"\n\
                 provider_model = \"main\"\nendpoint = \"{}\"\nlocal_network = true\n",
                model.url
            ),
        )
        .unwrap();
        let config = RuntimeConfig::new(self.at("workspace"), ModelSource::Configured)
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap()
            .with_state_dir(self.at("state"))
            .with_extension_directories(ExtensionDirectories {
                system: None,
                user: Some(self.at("config")),
                project: false,
            })
            .with_egress_forwarder(test_forwarder())
            .with_egress_root(self.at("egress"))
            .with_egress_authority(self.at("state"))
            .with_program_agents(self.programs());
        let config = if self.python {
            config.with_python(crate::sdk_host::python_data())
        } else {
            config
        };
        let host = InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
            Arc::new(crate::extension_network::Fixed),
        )
        .unwrap();
        assert!(
            host.extension_notices().is_empty(),
            "{:?}",
            host.extension_notices()
        );
        let program = extension::program_agents(&self.db.reader().unwrap())
            .unwrap()
            .remove(0);
        host.extensions()
            .unwrap()
            .enable(program.extension_id, LOCAL_USER, None, None)
            .unwrap();
        host
    }

    pub(crate) fn events(&self, session: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
    }

    pub(crate) fn tasks(&self, session: SessionId) -> Vec<ProgramTask> {
        program_task::for_session(&self.db.reader().unwrap(), session).unwrap()
    }

    pub(crate) fn result(&self, task: &ProgramTask) -> AgentResult {
        agent::result_for_program_task(&self.db.reader().unwrap(), task.id)
            .unwrap()
            .expect("its result")
    }

    pub(crate) fn thread(&self, task: &ProgramTask) -> Vec<AgentMessage> {
        agent_message::with_program_task(&self.db.reader().unwrap(), task.id).unwrap()
    }

    pub(crate) fn changes(&self, task: &ProgramTask) -> Vec<WorkspaceChangeSet> {
        changeset::list_for_source(&self.db.reader().unwrap(), task.workspace_id.unwrap()).unwrap()
    }

    /// What every call of `tool` returned, or why it failed, in order.
    pub(crate) fn observed(&self, session: SessionId, tool: &str) -> Vec<(bool, String)> {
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
                        Some((true, self.words(&c.observation)))
                    }
                    payload => payload
                        .operation_ending()
                        .filter(|(id, _, _)| *id == operation)
                        .map(|(_, _, error)| (false, error.to_owned())),
                })
            })
            .collect()
    }

    pub(crate) fn words(&self, content: &ContentRef) -> String {
        match content {
            ContentRef::Inline { text, .. } => text.clone(),
            ContentRef::Artifact { artifact_id, .. } => {
                String::from_utf8(self.artifacts.get(*artifact_id).unwrap()).unwrap()
            }
        }
    }

    /// Everything the program said as it worked.
    pub(crate) fn said(&self, session: SessionId) -> Vec<String> {
        self.events(session)
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ProgramSaid(said) => Some(self.words(&said.content)),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn has(&self, session: SessionId, found: impl Fn(&DomainEvent) -> bool) -> bool {
        self.events(session).iter().any(|e| found(&e.payload))
    }

    /// Wait, on a thread that may, until any session's ledger has what `found`
    /// finds.
    pub(crate) fn wait_for(&self, what: &str, found: impl Fn(&DomainEvent) -> bool) {
        tokio::task::block_in_place(|| self.blocked_for(what, found));
    }

    pub(crate) fn blocked_for(&self, what: &str, found: impl Fn(&DomainEvent) -> bool) {
        let began = std::time::Instant::now();
        let events = oath_store::SqliteEventStore::from_writer(&self.writer);
        while !events
            .read(&EventQuery::default())
            .unwrap()
            .iter()
            .any(|e| found(&e.payload))
        {
            assert!(
                began.elapsed() < PATIENCE / 2,
                "never: {what}, after {:?}",
                events
                    .read(&EventQuery::default())
                    .unwrap()
                    .iter()
                    .map(|e| e.payload.type_name())
                    .collect::<Vec<_>>()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub(crate) fn pending(&self) -> Vec<ApprovalRequest> {
        approval::list_pending(&self.db.reader().unwrap()).unwrap()
    }

    pub(crate) fn answer(&self, request: &ApprovalRequest, resolution: ApprovalResolution) {
        ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn Clock>,
        )
        .resolve(request.id, resolution, LOCAL_USER)
        .unwrap();
    }

    /// Say `words` to the session, its person letting the program be given
    /// tasks, until its turn ends.
    pub(crate) async fn say(
        &self,
        host: &InProcessSessionRuntime,
        session: SessionId,
        words: &str,
    ) -> TurnOutcome {
        let mut outcome =
            tokio::time::timeout(PATIENCE, host.prompt(session, words, Cancellation::new()))
                .await
                .expect("the turn did not end")
                .unwrap();
        while outcome.outcome == LoopOutcome::Waiting && !outcome.waiting_on.is_empty() {
            for request in self.pending() {
                assert_eq!(
                    request.capability.to_string(),
                    "integration.program.delegate"
                );
                self.answer(&request, ApprovalResolution::AllowedSession);
            }
            outcome = tokio::time::timeout(PATIENCE, host.resume(session, Cancellation::new()))
                .await
                .expect("the turn did not end")
                .unwrap();
        }
        outcome
    }

    /// Everything in the files below the folder `path`.
    pub(crate) fn left(&self, path: &str) -> String {
        let mut left = vec![self.at(path)];
        let mut out = String::new();
        while let Some(at) = left.pop() {
            for entry in std::fs::read_dir(at).into_iter().flatten() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    left.push(path);
                } else {
                    out.push_str(&String::from_utf8_lossy(&std::fs::read(path).unwrap()));
                }
            }
        }
        out
    }

    /// What the conversation of the task `first` holds, as the stand-in keeps
    /// it.
    pub(crate) fn conversation(&self, first: &ProgramTask) -> Value {
        let folder = self.at(&format!("state/program-tasks/{}/talk", first.id));
        let mut left = vec![folder];
        while let Some(at) = left.pop() {
            for entry in std::fs::read_dir(at).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    left.push(path);
                } else if path.extension().is_some_and(|e| e == "db") {
                    return serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
                }
            }
        }
        panic!("no conversation is kept");
    }
}

/// Longer than anything here takes on a loaded host.
pub(crate) const PATIENCE: Duration = Duration::from_secs(120);

/// A model's answer that calls `tool`.
pub(crate) fn call(tool: &str, arguments: Value) -> Value {
    whole(
        json!({"role": "assistant", "content": null, "tool_calls": [
            {"id": "c1", "type": "function",
             "function": {"name": tool.replace('.', "_"), "arguments": arguments.to_string()}}]}),
        "tool_calls",
        None,
    )
}

pub(crate) fn delegate(role: &str, objective: &[&str]) -> Value {
    call(
        "agents.delegate_program",
        json!({"program": "antigravity", "role": role, "objective": objective.join("\n")}),
    )
}

/// The last identity of a program's task a request shows the model.
pub(crate) fn task_in(body: &Value) -> String {
    const PREFIX: &str = "program_task_";
    let said = body["messages"].to_string();
    said.rmatch_indices(PREFIX)
        .filter_map(|(at, _)| said.get(at..at + PREFIX.len() + 36))
        .find(|id| id.parse::<oath_core::ids::ProgramTaskId>().is_ok())
        .expect("a task is named")
        .to_owned()
}

/// A model that answers its calls in turn by what each is shown.
pub(crate) type Script = Vec<Box<dyn Fn(&Value) -> Value + Send + Sync>>;

pub(crate) async fn model(script: Script) -> Server {
    let missing = Arc::new(Mutex::new(0));
    serve(move |n, body| {
        Reply::Whole(script.get(n).map_or_else(
            || {
                *missing.lock().unwrap() += 1;
                said("nothing more is scripted")
            },
            |answer| answer(body),
        ))
    })
    .await
}

pub(crate) fn fixed(answer: Value) -> Box<dyn Fn(&Value) -> Value + Send + Sync> {
    Box::new(move |_| answer.clone())
}

/// Wait until `done`, however long a loaded host takes.
pub(crate) async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let began = std::time::Instant::now();
    while !done() {
        assert!(began.elapsed() < PATIENCE, "never: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// A program given a task works on it in a view of its own beside the agent that
// gave it, and hands back its report, what this host read it changed, and what
// it made for its person; and it touches nothing of the folder itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_does_a_task_in_a_view_of_its_own_and_hands_back_its_changes() {
    let lab = Lab::new().await;
    let model = model(vec![
        fixed(delegate(
            "implementer",
            &[
                "Add a parser.",
                "DO plan read it|write it",
                "DO write src/parser.rs pub fn parse() {}",
                "DO step wrote src/parser.rs",
                "DO run test -f src/parser.rs && echo it is there",
                "DO make plan.md # The plan",
                "DO use 1200 40",
                "DO report The parser is written.",
            ],
        )),
        fixed(call("agents.join", json!({}))),
        fixed(said("done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a parser").await.unwrap();
    let outcome = lab.say(&host, session, "have it written").await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");

    let tasks = lab.tasks(session);
    let [task] = tasks.as_slice() else {
        panic!("{tasks:?}");
    };
    assert_eq!(
        task.ending,
        Some(ProgramTaskEnding::Finished),
        "{:?}",
        lab.result(task)
    );
    assert_eq!(task.program_version.as_deref(), Some("9.9.9"));
    assert_eq!(task.model.as_deref(), Some("gemini-4-neon"));
    let result = lab.result(task);
    assert_eq!(result.status, AgentResultStatus::Completed);
    assert!(
        result.summary.contains("The parser is written."),
        "{result:?}"
    );
    // Its command ran in the same files, apart from it.
    let said = lab.said(session).join("\n");
    assert!(said.contains("it is there"), "{said}");
    // What it changed is the host's own reading, and is a change set.
    let changes = lab.changes(task);
    let [change] = changes.as_slice() else {
        panic!("{changes:?}");
    };
    assert_eq!(change.status, ChangeSetStatus::Created);
    assert_eq!(change.file_changes.len(), 1);
    assert_eq!(change.file_changes[0].path, "src/parser.rs");
    assert!(!lab.at("workspace/src/parser.rs").exists());
    // And the file it made for its person is kept beside them.
    let joined = &lab.observed(session, "agents.join")[0].1;
    assert!(joined.contains("plan.md"), "{joined}");
    assert!(joined.contains(&change.id.to_string()), "{joined}");
    let used = task.report.clone().unwrap();
    assert_eq!(
        (used.input_tokens, used.output_tokens),
        (Some(1_200), Some(40))
    );

    // Its steps are there to be shown as they came, under its own task.
    let kinds: Vec<&str> = lab
        .events(session)
        .iter()
        .filter(|e| e.task_id == Some(task.task_id))
        .map(|e| e.payload.type_name())
        .collect();
    for expected in [
        "program_task.created",
        "program_task.started",
        "program_task.conversation.opened",
        "program_task.planned",
        "program_task.step.ended",
        "program_task.reported",
        "program_task.ended",
    ] {
        assert!(kinds.contains(&expected), "{expected}: {kinds:?}");
    }
    host.shutdown().await;
}

// A program's question reaches the agent that gave it its task, as a message
// that ends its wait; the answer goes back into the program's own form, and the
// same turn goes on to its result.
#[tokio::test(flavor = "multi_thread")]
async fn a_programs_question_is_answered_by_the_agent_that_gave_it_its_task() {
    let lab = Lab::new().await;
    let model = model(vec![
        fixed(delegate(
            "implementer",
            &["DO ask Which colour?|red|green|blue", "DO report I chose."],
        )),
        fixed(call("agents.join", json!({}))),
        Box::new(|body| {
            call(
                "agents.message",
                json!({"to_program_task": task_in(body), "type": "ANSWER", "body": "green"}),
            )
        }),
        fixed(call("agents.join", json!({}))),
        fixed(said("done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a colour").await.unwrap();
    let outcome = lab.say(&host, session, "choose one").await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    let task = &lab.tasks(session)[0];
    let joins = lab.observed(session, "agents.join");
    assert!(joins[0].1.contains("Which colour?"), "{joins:?}");
    assert!(joins[0].1.contains("green"), "its choices: {joins:?}");
    assert_eq!(lab.conversation(task)["answered"], "green");
    let thread = lab.thread(task);
    // One that ended before it was waited for again says so as well.
    assert_eq!(
        thread[..2].iter().map(|m| m.r#type).collect::<Vec<_>>(),
        [MessageType::Question, MessageType::Answer]
    );
    assert_eq!(thread[1].in_reply_to, Some(thread[0].id));
    assert!(thread.iter().all(|m| m.read_at.is_some()), "{thread:?}");
    assert_eq!(task.runs, 1, "it was not stopped for it");
    host.shutdown().await;
}

// The agent goes on with its own work while the program does: it steers it part
// way, and its turn does not end before the program's work is handed back,
// though it never waited for it itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_works_beside_its_delegators_turn_which_steers_it_and_reads_its_result() {
    let lab = Arc::new(Lab::new().await);
    let looking = Arc::clone(&lab);
    let model = model(vec![
        fixed(delegate("implementer", &["DO step started", "DO wait"])),
        fixed(call("inspect.file", json!({"path": "src/lib.rs"}))),
        Box::new(move |body| {
            looking.wait_for("started", |event| {
                matches!(event, DomainEvent::ProgramStepEnded(_))
            });
            call(
                "agents.message",
                json!({"to_program_task": task_in(body), "type": "COORDINATION",
                       "body": "Leave the parser.\nDO write src/lexer.rs pub fn lex() {}\n\
                                DO report The lexer."}),
            )
        }),
        fixed(said("I am done for my part")),
        fixed(said("and the lexer is there")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a lexer").await.unwrap();
    let outcome = lab.say(&host, session, "go on").await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("and the lexer is there")
    );
    let task = &lab.tasks(session)[0];
    assert_eq!(task.ending, Some(ProgramTaskEnding::Finished));
    assert_eq!(lab.changes(task)[0].file_changes[0].path, "src/lexer.rs");
    let heard = lab.conversation(task)["heard"].to_string();
    assert!(heard.contains("Leave the parser."), "{heard}");
    // The host's own wait at the turn's end showed it the result.
    let joins = lab.observed(session, "agents.join");
    assert!(joins.last().unwrap().1.contains("The lexer."), "{joins:?}");
    host.shutdown().await;
}

// Its result is never missed, however the program and the turn cross: one that
// ended while its delegator worked on is told of, and shown before the turn
// ends.
#[tokio::test(flavor = "multi_thread")]
async fn a_result_that_came_while_its_delegator_worked_is_read_before_the_turn_ends() {
    let lab = Arc::new(Lab::new().await);
    let looking = Arc::clone(&lab);
    let model = model(vec![
        fixed(delegate("explorer", &["DO report Nothing calls it."])),
        // Answered only once the program is done.
        Box::new(move |_| {
            looking.wait_for("its end", |event| {
                matches!(event, DomainEvent::ProgramTaskEnded(_))
            });
            said("I am done")
        }),
        fixed(said("nothing calls it")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("who calls it").await.unwrap();
    let outcome = lab.say(&host, session, "find out").await;
    assert_eq!(
        outcome.assistant_message.as_deref(),
        Some("nothing calls it")
    );
    let task = &lab.tasks(session)[0];
    assert!(lab.changes(task).is_empty(), "an explorer changes nothing");
    let told = lab.thread(task);
    assert!(
        told[0].body.contains("has ended, COMPLETED"),
        "{told:?} {:?}",
        lab.result(task)
    );
    let joins = lab.observed(session, "agents.join");
    assert_eq!(joins.len(), 1, "{joins:?}");
    assert!(joins[0].1.contains("Nothing calls it."), "{joins:?}");
    host.shutdown().await;
}

// An ended task is put right in the conversation and the files it was done in:
// by another task of its own, whose change set is the whole of the work.
#[tokio::test(flavor = "multi_thread")]
async fn an_ended_task_is_put_right_in_its_own_conversation_and_files() {
    let lab = Lab::new().await;
    let model = model(vec![
        fixed(delegate(
            "implementer",
            &["DO write src/a.rs one", "DO report Written."],
        )),
        fixed(call("agents.join", json!({}))),
        Box::new(|body| {
            call(
                "agents.delegate_program",
                json!({"continues": task_in(body),
                       "objective": "It must say two.\nDO read src/a.rs\n\
                                     DO write src/b.rs two\nDO report Put right."}),
            )
        }),
        fixed(call("agents.join", json!({}))),
        fixed(said("done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    lab.say(&host, session, "write it").await;
    let tasks = lab.tasks(session);
    let [first, second] = tasks.as_slice() else {
        panic!("{:?}", lab.observed(session, "agents.delegate_program"));
    };
    assert_eq!(second.continues, Some(first.id));
    assert_eq!(second.conversation_id, first.conversation_id);
    assert_eq!(second.workspace_id, first.workspace_id);
    assert_eq!(lab.conversation(first)["runs"], 2);
    let mut paths: Vec<String> = lab
        .changes(second)
        .into_iter()
        .max_by_key(|c| c.created_at)
        .unwrap()
        .file_changes
        .into_iter()
        .map(|c| c.path)
        .collect();
    paths.sort();
    assert_eq!(paths, ["src/a.rs", "src/b.rs"]);
    // And takes the place of the one it put right.
    let in_play = oath_runtime::inspect::session_changesets(&lab.db, session).unwrap();
    let [(change, by, false)] = in_play.as_slice() else {
        panic!("{in_play:?}");
    };
    assert_eq!(by.program_task_id, Some(second.id));
    assert_eq!(change.file_changes.len(), 2);
    host.shutdown().await;
}

/// The last change set a request shows the model.
fn changeset_in(body: &Value) -> String {
    const PREFIX: &str = "changeset_";
    let said = body["messages"].to_string();
    said.rmatch_indices(PREFIX)
        .filter_map(|(at, _)| said.get(at..at + PREFIX.len() + 36))
        .find(|id| id.parse::<oath_core::ids::ChangeSetId>().is_ok())
        .expect("a change set is named")
        .to_owned()
}

// A program checks another's change set in a copy of the folder with it
// applied, with a model of another family than the one that made it; its
// verdict rests on the command this host ran for it, and lets the change set be
// published.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_verifies_a_change_set_by_what_this_host_ran_for_it() {
    let lab = Lab::new().await;
    let model = model(vec![
        fixed(delegate(
            "implementer",
            &["DO write src/a.rs one", "DO report Written."],
        )),
        fixed(call("agents.join", json!({}))),
        Box::new(|body| {
            call(
                "agents.delegate_program",
                json!({"program": "antigravity", "role": "verifier",
                       "inputs": [{"kind": "CHANGESET", "id": changeset_in(body)}],
                       "objective": "It says one.\nDO run grep -q one src/a.rs\n\
                                     DO give {\"summary\": \"It does.\", \"details\": \
                                     {\"verdict\": \"PASS\", \"checks\": [{\"subject\": \
                                     \"grep -q one src/a.rs\", \"outcome\": \"PASSED\", \
                                     \"detail\": \"found\"}]}}"}),
            )
        }),
        fixed(call("agents.join", json!({}))),
        fixed(said("done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    lab.say(&host, session, "write it and check it").await;
    let tasks = lab.tasks(session);
    let [made, checked] = tasks.as_slice() else {
        panic!("{:?}", lab.observed(session, "agents.delegate_program"));
    };
    assert_eq!(
        checked.ending,
        Some(ProgramTaskEnding::Finished),
        "{:?} {:?}",
        lab.result(checked),
        lab.said(session)
    );
    assert_eq!(checked.model.as_deref(), Some("claude-opus-9"));
    assert_ne!(checked.conversation_id, made.conversation_id);
    let change = &lab.changes(made)[0];
    let verdicts = changeset::verifications(&lab.db.reader().unwrap(), change.id).unwrap();
    let [verdict] = verdicts.as_slice() else {
        panic!("{verdicts:?}");
    };
    assert_eq!(verdict.program_task_id, Some(checked.id));
    assert_eq!(verdict.verdict, oath_core::workspace::Verdict::Pass);
    assert!(!verdict.evidence.is_empty(), "this host's own run of it");
    host.publish_changeset(LOCAL_USER, session, change.id)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(lab.at("workspace/src/a.rs")).unwrap(),
        "one\n"
    );
    host.shutdown().await;
}

// A task its delegator ends part way keeps what it had changed, as a change
// set, and its program is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_ended_part_way_keeps_what_it_had_changed() {
    let lab = Arc::new(Lab::new().await);
    let looking = Arc::clone(&lab);
    let model = model(vec![
        fixed(delegate(
            "implementer",
            &[
                "DO write src/half.rs half",
                "DO say half way",
                "DO step half",
                "DO wait",
            ],
        )),
        Box::new(move |body| {
            looking.wait_for("half way", |event| {
                matches!(event, DomainEvent::ProgramStepEnded(_))
            });
            call("agents.cancel", json!({"program_task_id": task_in(body)}))
        }),
        fixed(said("stopped it")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("half").await.unwrap();
    let outcome = lab.say(&host, session, "begin").await;
    assert_eq!(outcome.assistant_message.as_deref(), Some("stopped it"));
    let task = &lab.tasks(session)[0];
    assert_eq!(task.ending, Some(ProgramTaskEnding::Cancelled));
    assert_eq!(lab.changes(task)[0].file_changes[0].path, "src/half.rs");
    assert_eq!(lab.result(task).status, AgentResultStatus::Cancelled);
    host.shutdown().await;
}

// A turn its person cancels takes the program at work for it along, and what it
// had changed is kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_turn_takes_its_program_with_it() {
    let lab = Arc::new(Lab::new().await);
    let model = model(vec![
        fixed(delegate(
            "implementer",
            &["DO write src/half.rs half", "DO step half", "DO wait"],
        )),
        fixed(call("agents.join", json!({}))),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("half").await.unwrap();
    let waiting = host
        .prompt(session, "begin", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waiting.outcome, LoopOutcome::Waiting);
    lab.answer(&lab.pending()[0], ApprovalResolution::AllowedSession);
    let cancellation = Cancellation::new();
    let (going, stop) = (host.clone(), cancellation.clone());
    let turn = tokio::spawn(async move { going.resume(session, stop).await });
    until("half way", || {
        lab.has(session, |e| matches!(e, DomainEvent::ProgramStepEnded(_)))
    })
    .await;
    cancellation.cancel();
    let outcome = tokio::time::timeout(PATIENCE, turn)
        .await
        .expect("it ends")
        .unwrap()
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Cancelled, "{outcome:?}");
    let task = &lab.tasks(session)[0];
    assert_eq!(task.ending, Some(ProgramTaskEnding::Cancelled));
    assert_eq!(lab.changes(task)[0].file_changes[0].path, "src/half.rs");
    host.shutdown().await;
}

// Out of time it is told to finish first and then paused, its work kept: the
// one who waits is told what can be done, and with more time it goes on where it
// was.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_out_of_time_is_paused_and_goes_on_with_more() {
    let mut lab = Lab::new().await;
    // A minute of its time in two seconds, the last fifteen to finish in.
    lab.timing.counted = 30;
    lab.timing.wrap_up = Duration::from_secs(15);
    let lab = lab;
    let model = model(vec![
        fixed(call(
            "agents.delegate_program",
            json!({"program": "antigravity", "role": "implementer",
                   "objective": "DO write src/a.rs one\nDO sleep 600",
                   "budget": {"max_wall_time_ms": 60_000}}),
        )),
        fixed(call("agents.join", json!({}))),
        Box::new(|body| {
            call(
                "agents.restart",
                json!({"program_task_id": task_in(body), "more_time_ms": 300_000,
                       "say": "DO write src/b.rs two\nDO report Both."}),
            )
        }),
        fixed(call("agents.join", json!({}))),
        fixed(said("done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    let outcome = lab.say(&host, session, "write both").await;
    assert_eq!(outcome.assistant_message.as_deref(), Some("done"));
    let joins = lab.observed(session, "agents.join");
    assert!(joins[0].1.contains("its time ran out"), "{joins:?}");
    assert!(joins[1].1.contains("Both."), "{joins:?}");
    let task = &lab.tasks(session)[0];
    assert_eq!(task.ending, Some(ProgramTaskEnding::Finished), "{task:?}");
    assert_eq!((task.runs, task.limits.wall_time_ms), (2, 360_000));
    assert!(task.worked_ms >= 45_000, "{task:?}");
    let heard = lab.conversation(task)["heard"].to_string();
    assert!(
        heard.contains("Your time on this task is nearly over"),
        "{heard}"
    );
    let changed = lab.changes(task);
    assert_eq!(changed.len(), 1, "one change set, of the whole of it");
    assert_eq!(changed[0].file_changes.len(), 2);
    host.shutdown().await;
}

/// The host a program is at work in, stopped as a host stops: what it leaves is
/// what the next finds.
pub(crate) async fn begun(
    lab: &Arc<Lab>,
    objective: &[&str],
) -> (InProcessSessionRuntime, SessionId) {
    let model = model(vec![
        fixed(delegate("implementer", objective)),
        fixed(call("agents.join", json!({}))),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("begun").await.unwrap();
    let waiting = host
        .prompt(session, "begin", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(waiting.outcome, LoopOutcome::Waiting);
    lab.answer(&lab.pending()[0], ApprovalResolution::AllowedSession);
    (host, session)
}

/// Run the session's waiting turn in the background.
pub(crate) fn going(
    host: &InProcessSessionRuntime,
    session: SessionId,
) -> (
    Cancellation,
    tokio::task::JoinHandle<oath_runtime::RuntimeResult<TurnOutcome>>,
) {
    let cancellation = Cancellation::new();
    let (host, stop) = (host.clone(), cancellation.clone());
    (
        cancellation,
        tokio::spawn(async move { host.resume(session, stop).await }),
    )
}

// A host that stops while a program works pauses it where it is, and the next
// host goes on with it, in its own conversation and files, as it goes on with
// the turn that waits for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_its_host_stopped_goes_on_in_the_next_host() {
    let lab = Arc::new(Lab::new().await);
    let (host, session) = begun(
        &lab,
        &[
            "DO write src/a.rs one",
            "DO step one",
            "DO wait",
            "DO write src/b.rs two",
            "DO report Both.",
        ],
    )
    .await;
    let (stop, turn) = going(&host, session);
    until("one", || {
        lab.has(session, |e| matches!(e, DomainEvent::ProgramStepEnded(_)))
    })
    .await;
    stop.interrupt();
    let left = tokio::time::timeout(PATIENCE, turn)
        .await
        .expect("a stopping host's turn ends")
        .unwrap();
    assert!(
        left.is_err() || left.is_ok_and(|outcome| outcome.outcome == LoopOutcome::Waiting),
        "the turn still waits"
    );
    host.shutdown().await;
    drop(host);
    let task = &lab.tasks(session)[0];
    assert_eq!(
        task.pause.map(|p| p.reason),
        Some(ProgramPauseReason::HostStopped),
        "{task:?}"
    );

    let next = lab.host(&model(vec![fixed(said("both are there"))]).await);
    assert_eq!(next.resumable_sessions().unwrap(), [session]);
    let outcome = tokio::time::timeout(PATIENCE, next.resume(session, Cancellation::new()))
        .await
        .expect("it goes on")
        .unwrap();
    assert_eq!(outcome.assistant_message.as_deref(), Some("both are there"));
    let task = &lab.tasks(session)[0];
    assert_eq!(
        (task.ending, task.runs),
        (Some(ProgramTaskEnding::Finished), 2)
    );
    assert_eq!(lab.changes(task)[0].file_changes.len(), 2);
    let heard = lab.conversation(task)["heard"].to_string();
    assert!(heard.contains("You were stopped part way"), "{heard}");
    next.shutdown().await;
}

// A host that dies loses nothing its program had done: its recovery pauses the
// task as of when it last lived, and settles what it had open.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_whose_host_died_is_paused_where_it_was() {
    let lab = Arc::new(Lab::new().await);
    let (host, session) = begun(
        &lab,
        &[
            "DO write src/a.rs one",
            "DO use 900 200",
            "DO step one",
            "DO wait",
            "DO report One.",
        ],
    )
    .await;
    let (_stop, turn) = going(&host, session);
    until("one", || {
        lab.has(session, |e| matches!(e, DomainEvent::ProgramStepEnded(_)))
    })
    .await;
    // Dropped as it is: nothing of it is recorded any more.
    turn.abort();
    let _ = turn.await;
    drop(host);
    until("its worker is gone", || Arc::strong_count(&lab.writer) == 1).await;
    assert!(lab.tasks(session)[0].is_running(), "as it was left");

    let next = lab.host(&model(vec![fixed(said("one is there"))]).await);
    let recovery = oath_runtime::recovery::HostRecovery::begin(
        oath_runtime::recovery::HostKind::Daemon,
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
    )
    .unwrap();
    let recovered = recovery.finish(&next).unwrap();
    assert_eq!(recovered.counts.program_tasks_stopped, 1);
    let task = &lab.tasks(session)[0];
    assert!(task.worked_ms > 0, "what it worked counts: {task:?}");
    let used = task.report.as_ref().expect("and what it used");
    assert_eq!(
        (used.input_tokens, used.output_tokens),
        (Some(900), Some(200))
    );
    assert_eq!(
        task.pause.map(|p| p.reason),
        Some(ProgramPauseReason::HostStopped)
    );
    let outcome = tokio::time::timeout(PATIENCE, next.resume(session, Cancellation::new()))
        .await
        .expect("it goes on")
        .unwrap();
    assert_eq!(outcome.assistant_message.as_deref(), Some("one is there"));
    assert_eq!(
        lab.tasks(session)[0].ending,
        Some(ProgramTaskEnding::Finished)
    );
    next.shutdown().await;
}

// A host down for long does not set a program to work again by itself: what it was
// doing may no longer be wanted, so its session waits for its person, who has it go
// on where it was. No more does one whose hosts keep stopping under it.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_stopped_for_long_or_again_and_again_waits_for_its_person() {
    for (stops, away) in [(1, Duration::from_secs(2 * 60 * 60)), (3, Duration::ZERO)] {
        let lab = Arc::new(Lab::new().await);
        let mut lines = ["DO step one", "DO wait"].repeat(stops);
        lines.push("DO report One.");
        let (mut host, session) = begun(&lab, &lines).await;
        for stop in 1..=stops {
            let (interrupt, turn) = going(&host, session);
            until("it is at work", || {
                let events = lab.events(session);
                let steps = events
                    .iter()
                    .filter(|e| matches!(e.payload, DomainEvent::ProgramStepEnded(_)));
                steps.count() == stop
            })
            .await;
            interrupt.interrupt();
            let _ = tokio::time::timeout(PATIENCE, turn)
                .await
                .expect("a stopping turn ends");
            host.shutdown().await;
            drop(host);
            if stop == stops {
                lab.clock.advance(away);
            }
            host = lab.host(&model(vec![fixed(said("one is there"))]).await);
            assert_eq!(
                host.resumable_sessions().unwrap().is_empty(),
                stop == stops,
                "stopped {stop} of {stops} times, away {away:?}"
            );
        }
        assert!(
            lab.has(session, |e| matches!(
                e,
                DomainEvent::TaskContinuationHeld(_)
            )),
            "its person is told it waits for them"
        );
        let outcome = tokio::time::timeout(PATIENCE, host.resume(session, Cancellation::new()))
            .await
            .expect("it goes on at their word")
            .unwrap();
        assert_eq!(outcome.assistant_message.as_deref(), Some("one is there"));
        host.shutdown().await;
    }
}

// A question nobody answers soon does not keep a program running: it is paused,
// and the answer, whenever it comes, takes it up again.
#[tokio::test(flavor = "multi_thread")]
async fn a_question_not_answered_soon_pauses_the_program_until_it_is() {
    let mut lab = Lab::new().await;
    lab.timing.patience = Duration::from_secs(1);
    let lab = Arc::new(lab);
    let looking = Arc::clone(&lab);
    let model = model(vec![
        fixed(delegate(
            "implementer",
            &["DO ask Which colour?|red|green", "DO report I chose."],
        )),
        fixed(call("agents.join", json!({}))),
        Box::new(move |body| {
            looking.wait_for("its pause", |event| {
                matches!(event, DomainEvent::ProgramTaskPaused(_))
            });
            call(
                "agents.message",
                json!({"to_program_task": task_in(body), "type": "ANSWER", "body": "green"}),
            )
        }),
        fixed(call("agents.join", json!({}))),
        fixed(said("done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a colour").await.unwrap();
    let outcome = lab.say(&host, session, "choose one").await;
    assert_eq!(outcome.assistant_message.as_deref(), Some("done"));
    let task = &lab.tasks(session)[0];
    assert_eq!(
        (task.ending, task.runs),
        (Some(ProgramTaskEnding::Finished), 2)
    );
    let heard = lab.conversation(task)["heard"].to_string();
    assert!(heard.contains("You asked:"), "{heard}");
    assert!(heard.contains("The answer: green"), "{heard}");
    host.shutdown().await;
}

// The person speaks to a program themselves, whoever it works for: it hears
// them at once, and the agent it works for is told that they did.
#[tokio::test(flavor = "multi_thread")]
async fn a_person_speaks_to_a_program_at_work_and_its_delegator_is_told() {
    let lab = Arc::new(Lab::new().await);
    let (host, session) = begun(&lab, &["DO step one", "DO wait"]).await;
    let (stop, turn) = going(&host, session);
    until("one", || {
        lab.has(session, |e| matches!(e, DomainEvent::ProgramStepEnded(_)))
    })
    .await;
    let task = lab.tasks(session)[0].clone();
    let reached = host
        .tell_program_as(LOCAL_USER, task.id, "DO write src/mine.rs mine")
        .await
        .unwrap();
    assert_eq!(reached, oath_runtime::session::Reached::Now);
    until("their words are done", || {
        lab.conversation(&task)["heard"]
            .to_string()
            .contains("The person this work is for tells you")
    })
    .await;
    let told = lab.thread(&task);
    assert_eq!(told[0].r#type, MessageType::Status);
    assert!(told[0].body.contains("src/mine.rs"), "{told:?}");
    // Another's session is not theirs to speak in.
    let other = oath_core::ids::PrincipalId::generate();
    assert!(host.tell_program_as(other, task.id, "stop").await.is_err());
    // And they may end it, whatever its delegator does.
    let status = host.end_program_as(LOCAL_USER, task.id).await.unwrap();
    assert_eq!(status, AgentResultStatus::Cancelled);
    stop.cancel();
    let _ = tokio::time::timeout(PATIENCE, turn).await.expect("it ends");
    host.shutdown().await;
}

/// Hold up a model's answer until the task it gave has stopped.
fn paused(event: &DomainEvent) -> bool {
    matches!(event, DomainEvent::ProgramTaskPaused(_))
}

// A task may stop just before it is waited for, with nothing else running: a join that names
// none says where it stands, not that there is nothing to wait for.
#[tokio::test(flavor = "multi_thread")]
async fn a_join_after_a_task_paused_says_where_it_stands() {
    let lab = Arc::new(Lab::new().await);
    let (emptying, script) = (Arc::clone(&lab), Arc::clone(&lab));
    let model = model(vec![
        fixed(delegate("implementer", &["DO step one", "DO wait"])),
        Box::new(move |body| {
            emptying.wait_for("one", |e| matches!(e, DomainEvent::ProgramStepEnded(_)));
            emptying.plan(&[window("Gemini Neon", 0.0, Some("2036-01-01T00:00:00Z"))]);
            call(
                "agents.message",
                json!({"to_program_task": task_in(body), "type": "COORDINATION",
                       "body": "Go on."}),
            )
        }),
        Box::new(move |_| {
            script.wait_for("paused", paused);
            call("agents.join", json!({}))
        }),
        fixed(said("later, then")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    lab.say(&host, session, "write it").await;
    let joins = lab.observed(session, "agents.join");
    assert!(
        joins[0].1.contains("nothing left until 2036-01-01"),
        "{joins:?}"
    );
    host.shutdown().await;
}

// A plan with nothing left begins no task, and says when it returns; one that
// runs out part way pauses the task with its work kept, and another model whose
// limit is left goes on with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_plan_that_runs_out_pauses_a_task_and_another_model_goes_on_with_it() {
    let lab = Arc::new(Lab::new().await);
    let returns = "2036-01-01T00:00:00Z";
    let (emptying, script) = (Arc::clone(&lab), Arc::clone(&lab));
    let model = model(vec![
        fixed(delegate(
            "implementer",
            &["DO write src/a.rs one", "DO step one", "DO wait"],
        )),
        Box::new(move |body| {
            script.wait_for("one", |e| matches!(e, DomainEvent::ProgramStepEnded(_)));
            emptying.plan(&[
                window("Gemini Neon", 0.0, Some(returns)),
                window("Claude Opus", 0.5, None),
            ]);
            // A turn that comes to nothing is the plan's end.
            call(
                "agents.message",
                json!({"to_program_task": task_in(body), "type": "COORDINATION",
                       "body": "Go on."}),
            )
        }),
        fixed(call("agents.join", json!({}))),
        Box::new(|body| {
            call(
                "agents.restart",
                json!({"program_task_id": task_in(body), "model": "claude-opus-9",
                       "say": "DO write src/b.rs two\nDO report Both."}),
            )
        }),
        fixed(call("agents.join", json!({}))),
        fixed(said("done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    let outcome = lab.say(&host, session, "write both").await;
    assert_eq!(outcome.assistant_message.as_deref(), Some("done"));
    let joins = lab.observed(session, "agents.join");
    assert!(
        joins[0].1.contains("nothing left until 2036-01-01"),
        "{joins:?}"
    );
    let task = &lab.tasks(session)[0];
    assert_eq!(
        (task.ending, task.model.as_deref()),
        (Some(ProgramTaskEnding::Finished), Some("claude-opus-9")),
        "{task:?} {joins:?} {:?}",
        lab.observed(session, "agents.restart")
    );
    assert_eq!(lab.changes(task)[0].file_changes.len(), 2);
    host.shutdown().await;

    // With no model of the plan's left, nothing is begun.
    let model = self::model(vec![
        fixed(delegate("explorer", &["DO report Never."])),
        fixed(said("not now")),
        fixed(said("not now")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("b").await.unwrap();
    lab.say(&host, session, "look").await;
    let task = &lab.tasks(session)[0];
    assert_eq!(task.ending, Some(ProgramTaskEnding::NotStarted));
    let why = lab.result(task).summary;
    assert!(
        why.contains("nothing left for this model until 2036"),
        "{why}"
    );
    assert_eq!(task.runs, 0);
    host.shutdown().await;
}

// Where its person lets it pay past its plan, a task goes on with nothing left of
// it, for as many tokens as they said and no more; only they let it use more.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_let_go_past_its_plan_is_stopped_at_the_tokens_it_was_given() {
    let mut lab = Lab::configured(&format!(
        "{CONFIGURED}pay_past_plan = true\npast_plan_tokens = 1000\n"
    ))
    .await;
    lab.timing.looks = Duration::from_millis(200);
    lab.plan(&[window("Gemini Neon", 0.0, Some("2036-01-01T00:00:00Z"))]);
    let model = model(vec![
        fixed(delegate(
            "implementer",
            &[
                "DO use 400 100",
                "DO write src/a.rs one",
                "DO step one",
                "DO use 900 200",
                "DO wait",
            ],
        )),
        fixed(call("agents.join", json!({}))),
        Box::new(|body| {
            call(
                "agents.restart",
                json!({"program_task_id": task_in(body),
                       "more": {"past_plan_tokens": 5_000}}),
            )
        }),
        fixed(said("it used what it was given")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    lab.say(&host, session, "write it").await;
    let task = lab.tasks(session)[0].clone();
    assert_eq!(
        task.pause.map(|p| p.reason),
        Some(ProgramPauseReason::BudgetSpent),
        "{:?}",
        lab.observed(session, "agents.join")
    );
    assert_eq!(
        task.report.unwrap().past_plan_tokens,
        Some(1_100),
        "all of it was past the plan"
    );
    let refused = &lab.observed(session, "agents.restart")[0];
    assert!(
        !refused.0 && refused.1.contains("only they can let it use more"),
        "{refused:?}"
    );
    host.go_on_with_program_as(
        LOCAL_USER,
        task.id,
        &GoingOn {
            more_past_plan_tokens: Some(5_000),
            say: Some("DO report One.".into()),
            ..GoingOn::default()
        },
    )
    .await
    .unwrap();
    host.program_settled(task.id).await;
    assert_eq!(
        lab.tasks(session)[0].ending,
        Some(ProgramTaskEnding::Finished)
    );
    host.shutdown().await;
}

// One told to go on by itself when its plan returns does, in whichever host is
// there then, and nobody waits for it meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_goes_on_by_itself_when_its_plan_returns() {
    let lab = Arc::new(Lab::new().await);
    // The host's clock moves a millisecond each time it is read: this is a
    // moment it passes while the test runs, and not before it is waited for.
    let returns = Timestamp::UNIX_EPOCH.saturating_add(Duration::from_secs(3_600));
    let (emptying, script) = (Arc::clone(&lab), Arc::clone(&lab));
    let model = model(vec![
        fixed(delegate("implementer", &["DO step one", "DO wait"])),
        Box::new(move |body| {
            script.wait_for("one", |e| matches!(e, DomainEvent::ProgramStepEnded(_)));
            emptying.plan(&[window("Gemini Neon", 0.0, Some(&returns.to_rfc3339()))]);
            call(
                "agents.message",
                json!({"to_program_task": task_in(body), "type": "COORDINATION",
                       "body": "Go on."}),
            )
        }),
        fixed(call("agents.join", json!({}))),
        Box::new(|body| {
            call(
                "agents.restart",
                json!({"program_task_id": task_in(body), "when_plan_returns": true,
                       "say": "DO write src/a.rs one\nDO report Late, and done."}),
            )
        }),
        fixed(said("it goes on later")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    let outcome = lab.say(&host, session, "write it").await;
    assert_eq!(
        (outcome.outcome, outcome.assistant_message.as_deref()),
        (LoopOutcome::TurnComplete, Some("it goes on later")),
        "the turn does not wait for the plan"
    );
    host.shutdown().await;
    drop(host);

    let task = lab.tasks(session)[0].clone();
    let pause = task.pause.expect("paused still");
    assert_eq!(pause.reason, ProgramPauseReason::PlanSpent);
    lab.plan(&[window("Gemini Neon", 0.9, None)]);
    let next = lab.host(&self::model(Vec::new()).await);
    next.await_program_plans().await.unwrap();
    assert!(
        lab.tasks(session)[0].pause.is_some(),
        "not before it returns"
    );
    lab.clock.advance(Duration::from_secs(3_600));
    // Looked for by the clock on the wall every minute: told to look now.
    next.go_on_with_program_as(LOCAL_USER, task.id, &GoingOn::default())
        .await
        .unwrap();
    until("its end", || lab.tasks(session)[0].ended_at.is_some()).await;
    let task = &lab.tasks(session)[0];
    assert_eq!(task.ending, Some(ProgramTaskEnding::Finished));
    // Its delegator hears of it when it next works.
    let told = lab.thread(task);
    assert!(
        told.last().unwrap().body.contains("has ended, COMPLETED"),
        "{told:?}"
    );
    next.shutdown().await;
}

// What its delegation limits is a limit: told to finish at it, and then paused.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_that_used_what_it_may_is_paused_and_its_person_is_not_surprised() {
    let lab = Arc::new(Lab::new().await);
    let model = model(vec![
        fixed(call(
            "agents.delegate_program",
            json!({"program": "antigravity", "role": "explorer",
                   "objective": "DO use 900 200\nDO sleep 600",
                   "budget": {"max_tokens": 1_000}}),
        )),
        fixed(call("agents.join", json!({}))),
        Box::new(|body| {
            call(
                "agents.restart",
                json!({"program_task_id": task_in(body), "more_time_ms": 1}),
            )
        }),
        Box::new(|body| call("agents.cancel", json!({"program_task_id": task_in(body)}))),
        fixed(said("enough")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    lab.say(&host, session, "look").await;
    let joins = lab.observed(session, "agents.join");
    assert!(
        joins[0].1.contains("used what its task may use"),
        "{joins:?}"
    );
    assert_eq!(
        lab.tasks(session)[0].runs,
        1,
        "it was told, and not stopped"
    );
    let restarts = lab.observed(session, "agents.restart");
    assert!(
        !restarts[0].0,
        "more time is not what it lacks: {restarts:?}"
    );
    let heard = lab.conversation(&lab.tasks(session)[0])["heard"].to_string();
    assert!(
        heard.contains("You have used what this task may use"),
        "{heard}"
    );
    assert_eq!(
        lab.tasks(session)[0].ending,
        Some(ProgramTaskEnding::Cancelled)
    );
    host.shutdown().await;
}

// Searching the web is its person's to allow: asked for as it works, and once
// allowed it goes on in the same conversation with a search of its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_let_search_goes_on_with_a_search_of_its_own() {
    let lab = Arc::new(Lab::new().await);
    let (host, session) = begun(
        &lab,
        &[
            "DO agent",
            "DO step before",
            "DO search what is new",
            "DO agent",
            "DO step after",
            "DO report Found.",
        ],
    )
    .await;
    let (_stop, turn) = going(&host, session);
    until("it asks", || !lab.pending().is_empty()).await;
    let asked = lab.pending();
    assert_eq!(asked.len(), 1);
    lab.answer(&asked[0], ApprovalResolution::AllowedTask);
    let _ = tokio::time::timeout(PATIENCE, turn).await.expect("it ends");
    let task = &lab.tasks(session)[0];
    assert_eq!(
        (task.ending, task.runs),
        (Some(ProgramTaskEnding::Finished), 2),
        "{:?}",
        lab.said(session)
    );
    let agents: Vec<String> = lab
        .said(session)
        .into_iter()
        .filter(|said| said.contains("agent: "))
        .collect();
    assert!(!agents[0].contains("search_web"), "{agents:?}");
    assert!(agents[1].contains("search_web"), "{agents:?}");
    host.shutdown().await;
}

// More tasks than may run at once wait their turn, and each is done.
#[tokio::test(flavor = "multi_thread")]
async fn tasks_past_what_may_run_at_once_wait_their_turn() {
    let lab = Arc::new(Lab::configured(&format!("{CONFIGURED}max_running = 1\n")).await);
    let model = model(vec![
        fixed(delegate(
            "implementer",
            &["DO write src/a.rs a", "DO report A."],
        )),
        fixed(delegate(
            "implementer",
            &["DO write src/b.rs b", "DO report B."],
        )),
        fixed(call("agents.join", json!({}))),
        fixed(said("both")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    let outcome = lab.say(&host, session, "both").await;
    assert_eq!(outcome.assistant_message.as_deref(), Some("both"));
    let tasks = lab.tasks(session);
    assert!(
        tasks
            .iter()
            .all(|task| task.ending == Some(ProgramTaskEnding::Finished)),
        "{tasks:?}"
    );
    assert!(tasks[1].started_at > tasks[0].ended_at, "one at a time");
    host.shutdown().await;
}

// A paused session spends nothing: its program stops where it is, and goes on
// when the session does.
#[tokio::test(flavor = "multi_thread")]
async fn a_paused_sessions_program_stops_and_goes_on_with_it() {
    let lab = Arc::new(Lab::new().await);
    let (host, session) = begun(&lab, &["DO step one", "DO wait", "DO report One."]).await;
    let (_stop, turn) = going(&host, session);
    until("one", || {
        lab.has(session, |e| matches!(e, DomainEvent::ProgramStepEnded(_)))
    })
    .await;
    host.pause_session(LOCAL_USER, session).unwrap();
    until("its pause", || lab.has(session, paused)).await;
    let _ = tokio::time::timeout(PATIENCE, turn)
        .await
        .expect("the session's work stops");
    let task = lab.tasks(session)[0].clone();
    assert_eq!(
        task.pause.map(|p| p.reason),
        Some(ProgramPauseReason::SessionPaused)
    );
    assert!(
        host.tell_program_as(LOCAL_USER, task.id, "go on")
            .await
            .is_err(),
        "nothing of a paused session is set to work"
    );
    let resumed = tokio::time::timeout(
        PATIENCE,
        host.resume_as(LOCAL_USER, session, Cancellation::new()),
    )
    .await
    .expect("it goes on");
    drop(resumed);
    assert_eq!(
        lab.tasks(session)[0].ending,
        Some(ProgramTaskEnding::Finished)
    );
    host.shutdown().await;
}

// An ended session keeps nothing to go on from: its programs' tasks end, what
// they changed kept, and their conversations and views are gone.
#[tokio::test(flavor = "multi_thread")]
async fn an_archived_session_keeps_its_programs_changes_and_not_their_conversations() {
    let lab = Arc::new(Lab::new().await);
    let model = model(vec![
        fixed(delegate(
            "implementer",
            &["DO write src/a.rs a", "DO report A."],
        )),
        fixed(call("agents.join", json!({}))),
        fixed(said("done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    lab.say(&host, session, "write it").await;
    let task = lab.tasks(session)[0].clone();
    let kept = lab.at(&format!("state/program-tasks/{}", task.id));
    assert!(kept.exists());
    host.archive_session(LOCAL_USER, session, &Cancellation::new())
        .await
        .unwrap();
    assert!(!kept.exists());
    assert_eq!(lab.changes(&task).len(), 1);
    let view = oath_store::repository::workspace::get(
        &lab.db.reader().unwrap(),
        task.workspace_id.unwrap(),
    )
    .unwrap()
    .unwrap();
    assert!(view.status.is_terminal(), "{view:?}");
    host.shutdown().await;
}

// One that ended by itself part way is taken up again once, and what it said
// before is not taken for its result where it says nothing after.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_fell_and_said_no_more_gave_no_result() {
    let lab = Lab::new().await;
    let model = model(vec![
        fixed(delegate(
            "implementer",
            &["DO write src/a.rs a", "DO say all but done", "DO die"],
        )),
        fixed(call("agents.join", json!({}))),
        fixed(said("it gave nothing")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    lab.say(&host, session, "write it").await;
    let task = &lab.tasks(session)[0];
    assert_eq!(
        (task.ending, task.runs),
        (Some(ProgramTaskEnding::Failed), 2)
    );
    let result = lab.result(task);
    assert!(result.summary.contains("gave no result"), "{result:?}");
    assert_eq!(lab.changes(task).len(), 1, "what it changed is kept");
    host.shutdown().await;
}

// Code gives a program a task by the tool's own path, and reads its result as
// that tool's caller does.
#[tokio::test(flavor = "multi_thread")]
async fn code_gives_a_program_a_task_and_joins_it() {
    let mut lab = Lab::new().await;
    lab.python = true;
    let code = "from oath import agents\n\
                task = await agents.delegate_program(\
                'DO read src/lib.rs\\nDO report It adds.', 'antigravity', 'explorer')\n\
                print('r=' + (await task.join())[0].summary)";
    let model = model(vec![
        fixed(call("python.execute", json!({ "code": code }))),
        fixed(said("done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    // A call from code waits where it is for its person's answer.
    let answered = async {
        until("its question", || !lab.pending().is_empty()).await;
        lab.answer(&lab.pending()[0], ApprovalResolution::AllowedSession);
    };
    let (outcome, ()) = tokio::join!(lab.say(&host, session, "ask it"), answered);
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    let ran = lab.observed(session, "python.execute");
    // What reached the code is said to the model as whose it is.
    let named = format!(
        "agent program's task {} ended COMPLETED",
        lab.tasks(session)[0].id
    );
    assert!(
        ran.iter()
            .any(|(_, said)| said.contains("r=It adds.") && said.contains(&named)),
        "{ran:?}"
    );
    assert_eq!(
        lab.tasks(session)[0].ending,
        Some(ProgramTaskEnding::Finished)
    );
    host.shutdown().await;
}

// A paused task whose files here are gone, as after a restore onto another
// machine, is ended where it is taken up, saying so, and never begun afresh in
// an empty folder.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_whose_files_are_gone_ends_saying_so() {
    let lab = Arc::new(Lab::new().await);
    let (host, session) = begun(&lab, &["DO write src/a.rs one", "DO step one", "DO wait"]).await;
    let (stop, turn) = going(&host, session);
    until("one", || {
        lab.has(session, |e| matches!(e, DomainEvent::ProgramStepEnded(_)))
    })
    .await;
    stop.interrupt();
    let _ = tokio::time::timeout(PATIENCE, turn).await.unwrap();
    host.shutdown().await;
    drop(host);
    std::fs::remove_dir_all(lab.at("state/program-tasks")).unwrap();
    std::fs::remove_dir_all(lab.at("state/workspaces")).unwrap();

    let next = lab.host(&model(vec![fixed(said("it is gone"))]).await);
    let outcome = tokio::time::timeout(PATIENCE, next.resume(session, Cancellation::new()))
        .await
        .expect("it ends")
        .unwrap();
    assert_eq!(outcome.assistant_message.as_deref(), Some("it is gone"));
    let task = &lab.tasks(session)[0];
    assert!(
        task.ended_at.is_some() && task.ending != Some(ProgramTaskEnding::Finished),
        "{task:?}"
    );
    assert!(
        lab.result(task).summary.contains("no longer"),
        "{:?}",
        lab.result(task)
    );
    next.shutdown().await;
}

// Deleting a session ends the program its person had set to work again in it,
// and leaves nothing of its conversation.
#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_session_ends_its_program_first() {
    let mut lab = Lab::new().await;
    lab.timing.counted = 60;
    let model = model(vec![
        fixed(call(
            "agents.delegate_program",
            json!({"program": "antigravity", "role": "implementer", "objective": "DO sleep 600",
                   "budget": {"max_wall_time_ms": 60_000}}),
        )),
        fixed(call("agents.join", json!({}))),
        fixed(said("it ran out of time")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    lab.say(&host, session, "ask it").await;
    let task = lab.tasks(session)[0].clone();
    assert_eq!(
        task.pause.map(|p| p.reason),
        Some(ProgramPauseReason::OutOfTime)
    );
    host.go_on_with_program_as(
        LOCAL_USER,
        task.id,
        &GoingOn {
            more_time_ms: Some(1_200_000),
            say: Some("DO run sleep 600".into()),
            ..GoingOn::default()
        },
    )
    .await
    .unwrap();
    until("its command runs", || {
        lab.has(session, |e| {
            matches!(e, DomainEvent::ProcessStarted(p) if p.command.args.contains(&"600".into()))
        })
    })
    .await;
    let kept = lab.at(&format!("state/program-tasks/{}", task.id));
    assert!(kept.exists());
    host.delete_session(LOCAL_USER, session, true, &Cancellation::new())
        .await
        .unwrap();
    assert!(!kept.exists());
    assert!(lab.tasks(session).is_empty());
    host.shutdown().await;
}

// An ended task is gone on with only for as long as its program's file says:
// its conversation and its files go then, and what it changed does not.
#[tokio::test(flavor = "multi_thread")]
async fn an_ended_task_is_kept_for_as_long_as_its_programs_file_says() {
    let lab = Lab::configured(&format!("{CONFIGURED}keep_days = 2\n")).await;
    let model = model(vec![
        fixed(delegate(
            "implementer",
            &["DO write src/a.rs a", "DO report A."],
        )),
        fixed(call("agents.join", json!({}))),
        fixed(said("done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    lab.say(&host, session, "write it").await;
    host.shutdown().await;
    drop(host);
    let task = lab.tasks(session)[0].clone();
    let kept = lab.at(&format!("state/program-tasks/{}", task.id));
    for (days, still) in [(1, true), (1, false)] {
        lab.clock.advance(Duration::from_secs(days * 24 * 60 * 60));
        let next = lab.host(&crate::program_delegation::model(Vec::new()).await);
        oath_runtime::recovery::HostRecovery::begin(
            oath_runtime::recovery::HostKind::Daemon,
            Arc::clone(&lab.db),
            Arc::clone(&lab.writer),
            Arc::clone(&lab.artifacts),
            lab.clock.clone(),
        )
        .unwrap()
        .finish(&next)
        .unwrap();
        assert_eq!(kept.exists(), still);
        next.shutdown().await;
    }
    assert_eq!(lab.changes(&task).len(), 1);
}
