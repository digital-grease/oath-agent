//! What an agent program at work has this host do for it.
//!
//! A program given a task reads and edits its view with tools of its own, in a
//! sandbox that holds its sign-in and runs nothing. Everything else it needs is
//! done here, asked for over the protocol its vendor's program already speaks
//! ([`oath_extensions::mcp::server`]): commands run in sandboxes apart from
//! that sign-in, what this host remembers read, a tool it was handed called,
//! its result given.
//!
//! # A call like any other
//!
//! Each goes the way every call goes (`crate::calls`): asked for on the
//! ledger, authorized by the broker, asked about where it needs a person,
//! started, sent, ended. It is made in the name of the agent that delegated the
//! task, for the program's own task, and answered by what that task holds
//! alone. No turn holds it: the program waits for its answer as it waits for a
//! long command, and the time it waits for a person is counted apart
//! ([`ProgramCalls::waits`]).
//!
//! # What it reads goes to its vendor
//!
//! So what is classed to stay on this host is not read to it. And where the
//! session came to hold private data the program was not given its task with,
//! its history and artifacts are not read to it until its person says so, by
//! the question they would be asked before giving it the task now. What it may
//! then read taints its task as any such read taints the reader's.
//!
//! # What it says of its own accord
//!
//! Its report is checked against its task's contract before it is taken, and
//! refused with why, so that it puts right what does not fit while it still
//! knows what it did. The files it names are read from its view as a stranger's
//! are: plain files alone, through no link, none that looks like a secret.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::watch;

use oath_core::agent::EpistemicRole;
use oath_core::ids::{ArtifactId, EventId, OperationId, TaskId, TurnId};
use oath_core::operation::OperationStatus;
use oath_core::program_agent::ProgramTask;
use oath_core::sensitivity::Sensitivity;
use oath_core::task::TaintKind;
use oath_core::time::Clock;
use oath_execution::capability::integration::IntegrationCapability;
use oath_execution::python::kernel::{HostCallHandler, PersonClock, PersonWaits};
use oath_execution::python::protocol::HostCallError;
use oath_execution::{ApprovalDesk, CapabilityContext, CapabilityError, OperationBinding};
use oath_extensions::mcp::server::{Answered, OfferedTool, Tools};
use oath_inference::contract::{ToolCall, ToolDescriptor};
use oath_inference::validation::{JsonSchemaValidator, SchemaValidator as _};
use oath_store::artifact::{ArtifactCatalog as _, ArtifactStore, PutRequest};
use oath_store::repository::taint as taint_repo;
use oath_store::{Database, EventWriter};

use crate::calls::{Asker, CallLedger, CallOf};
use crate::error::{RuntimeError, RuntimeResult};
use crate::tools::{PROGRAM_SEARCH, ToolCatalog, ToolOutcome, ViewRoute};

/// The most files one report names. **Provisional**: a report names the few
/// things worth keeping apart from the change itself.
pub const MAX_REPORTED_FILES: usize = 16;

/// The most bytes of one such file. **Provisional**: a picture, a log or a
/// plan, not a build.
pub const MAX_REPORTED_BYTES: u64 = 16 * 1024 * 1024;

/// The most characters of a report's own words, field by field.
/// **Provisional**: a page or two; what is longer is a file.
const MAX_REPORT_CHARS: usize = 16 * 1024;

/// The most lines in each of a report's lists. **Provisional**.
const MAX_REPORT_ITEMS: usize = 64;

/// What a program's task was reported to have come to, checked.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Reported {
    /// What it did.
    pub summary: String,
    /// What it checked, and how each went.
    pub checked: Vec<String>,
    /// What is left, or it could not do.
    pub left: Vec<String>,
    /// What it thinks worth remembering, for the delegating agent to propose:
    /// an outside program's word is never proposed to memory by itself.
    pub remember: Vec<String>,
    /// Its result in the shape the delegation asked for, where it asked.
    pub details: Option<Value>,
    /// The files it named, as kept: each path in its view and its artifact.
    pub files: Vec<(String, ArtifactId)>,
}

/// Who a program's calls are heard by besides the ledger: whoever runs it.
pub trait Heard: Send + Sync + 'static {
    /// It gave a report that fits its contract. The last one given stands.
    ///
    /// # Errors
    ///
    /// Returns why it could not be recorded; the program is told that it was
    /// not taken.
    fn reported(&self, report: Reported) -> RuntimeResult<()>;

    /// Its person let it search the web: it is to be given its search.
    fn may_search(&self);

    /// It tells whoever gave it its task something, and goes on.
    ///
    /// # Errors
    ///
    /// Returns why it was not passed on, for the program.
    fn tells(&self, telling: Telling) -> Result<(), String>;
}

/// What a program tells whoever gave it its task, while it works.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Telling {
    /// What it is.
    pub kind: TellingKind,
    /// Its words.
    pub words: String,
    /// The question it answers, where it answers one.
    #[serde(default)]
    pub in_reply_to: Option<oath_core::ids::AgentMessageId>,
}

/// What kind of thing a program tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TellingKind {
    /// How far it is, or something it found that whoever waits would want now.
    Progress,
    /// The answer to what it was asked.
    Answer,
    /// It cannot go on without something, and says what.
    Blocked,
}

/// What the calls of one program's task are made with.
pub(crate) struct Parts {
    pub(crate) db: Arc<Database>,
    pub(crate) writer: Arc<EventWriter>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) artifacts: Arc<dyn ArtifactStore>,
    pub(crate) approvals: ApprovalDesk,
    pub(crate) waits: Arc<crate::waits::ExecutionWaits>,
    /// Its catalogue: over its view, its processes sharing what a worker's do.
    pub(crate) catalog: ToolCatalog,
    /// The authority of giving it a task, asked again for what the session came
    /// to hold.
    pub(crate) integrations: Arc<dyn IntegrationCapability>,
    pub(crate) principal_id: oath_core::ids::PrincipalId,
    /// The session's folder, which what is the session's is asked over.
    pub(crate) workspace_id: oath_core::ids::WorkspaceId,
    pub(crate) task: ProgramTask,
    /// The delegating agent's own task.
    pub(crate) delegated_by: TaskId,
    /// The turn it was delegated in.
    pub(crate) delegated_in: TurnId,
    /// What its calls are caused by: its last start.
    pub(crate) started: Mutex<EventId>,
    /// Its configured name.
    pub(crate) name: String,
    /// Whether its person's configuration says it keeps what it is told.
    pub(crate) keeps_private: bool,
    /// Whether it may have commands run.
    pub(crate) commands: bool,
    /// Whether this host's memory is there to read.
    pub(crate) memory: bool,
    /// Whether its vendor has a search it could be given, so that this host's
    /// is not offered beside it.
    pub(crate) searches_itself: bool,
    /// Whether it could be given a search of its own and has not been.
    pub(crate) could_search: AtomicBool,
    /// Its view, on the host.
    pub(crate) view: std::path::PathBuf,
    /// The shape its result is to have, where its delegation gave one.
    pub(crate) details: Option<Value>,
    pub(crate) heard: Arc<dyn Heard>,
    /// What is left, in micro-units, of what the turn it was delegated in may
    /// cost, where that is bounded.
    pub(crate) left: TurnLeft,
}

/// Says what is left of what a turn may cost.
pub(crate) type TurnLeft = Box<dyn Fn() -> Left + Send + Sync>;

/// How much is left of a turn's bounds; none of one it has none of.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Left {
    /// Of what it may cost, in micro-units.
    pub(crate) cost_micros: Option<u64>,
    /// Of what it may have models write, in tokens.
    pub(crate) output_tokens: Option<u64>,
}

/// The calls of one program's task, for as long as it works.
#[derive(Clone)]
pub struct ProgramCalls(Arc<Inner>);

struct Inner {
    parts: Parts,
    waiting: Waiting,
    /// Held by the one call its person is being asked to let read what is
    /// private, so that two at once do not ask them twice.
    asking: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for ProgramCalls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProgramCalls")
            .field("task", &self.0.parts.task.id)
            .finish_non_exhaustive()
    }
}

/// How long a program's calls waited for its person, counted once however many
/// wait at the same time.
#[derive(Default)]
struct Waiting {
    open: Mutex<usize>,
    clock: PersonClock,
}

/// One wait under way, over when it is dropped.
struct OneWait<'a>(&'a Waiting);

/// A program's own wait for an answer, counted with its calls' waits and over
/// when it is dropped.
pub(crate) struct AWait(Arc<Inner>);

impl Drop for AWait {
    fn drop(&mut self) {
        self.0.waiting.leave();
    }
}

impl Waiting {
    fn begin(&self) -> OneWait<'_> {
        self.enter();
        OneWait(self)
    }

    fn enter(&self) {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        *open += 1;
        if *open == 1 {
            self.clock.begin();
        }
    }

    fn leave(&self) {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        *open -= 1;
        if *open == 0 {
            self.clock.end();
        }
    }
}

impl Drop for OneWait<'_> {
    fn drop(&mut self) {
        self.0.leave();
    }
}

/// What a program is offered besides what this host's own agents are, by the
/// names it knows them by.
const RUN: &str = "run";
const START: &str = "start";
const READ_OUTPUT: &str = "read_output";
const WRITE_INPUT: &str = "write_input";
const SIGNAL: &str = "signal";
pub(crate) const STOP: &str = "stop";
const REPORT: &str = "report";
const ASK_TO_SEARCH: &str = "ask_to_search";
const TELL: &str = "tell";

/// Those of this host's own tools a program may call as they are.
fn as_they_are(name: &str) -> bool {
    matches!(
        name,
        "artifact.read"
            | "artifact.search"
            | "artifact.view"
            | "history.search"
            | "history.read"
            | "history.event"
            | "memory.search"
            | "memory.get"
            | "memory.related"
            | "memory.history"
            | "memory.as_of"
            | "memory.why"
            | crate::searching::TOOL
    )
}

/// A tool's name as a program is told it: its protocol's, and every model's,
/// take letters, digits, `_` and `-`.
fn told(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// A command as a program asks for it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    argv: Option<Vec<String>>,
    #[serde(default)]
    folder: Option<String>,
    #[serde(default)]
    seconds: Option<u64>,
    #[serde(default)]
    sites: Vec<String>,
    /// Machines of its person's own network it is to reach.
    #[serde(default)]
    local_sites: Vec<String>,
    #[serde(default)]
    credentials: BTreeMap<String, String>,
}

/// Its report, as it writes it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    summary: String,
    #[serde(default)]
    checked: Vec<String>,
    #[serde(default)]
    left: Vec<String>,
    #[serde(default)]
    remember: Vec<String>,
    #[serde(default)]
    files: Vec<String>,
    #[serde(default)]
    details: Option<Value>,
}

/// `line` as the words it is, where a shell would make nothing else of it, so
/// that it is run, shown and recorded as the command itself.
fn plain_words(line: &str) -> Option<Vec<String>> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./- ".contains(c);
    let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
    // A word with `=` before the program would set a variable, and a lone word
    // may be the shell's own.
    let first = words.first()?;
    let shells_own = [
        "alias", "bg", "break", "cd", "command", "continue", "eval", "exec", "exit", "export",
        "fg", "hash", "jobs", "read", "return", "set", "shift", "source", "times", "trap", "type",
        "ulimit", "umask", "unalias", "unset", "wait", ".", ":", "if", "for", "while", "until",
        "case", "function", "select", "time", "coproc", "declare", "local", "let", "builtin",
        "pushd", "popd", "shopt",
    ];
    (line.chars().all(plain) && !first.contains('=') && !shells_own.contains(&first.as_str()))
        .then_some(words)
}

/// A site as a person or a program writes one, as a grant names it: a web
/// address is its host at its port, and a bare host is its web server's.
fn site(written: &str) -> String {
    let written = written.trim();
    let (rest, port) = match written.split_once("://") {
        Some((scheme, rest)) => {
            let port = if scheme.eq_ignore_ascii_case("http") {
                80
            } else {
                443
            };
            (rest.split(['/', '?', '#']).next().unwrap_or(rest), port)
        }
        None => (written, 443),
    };
    let has_port = rest
        .rsplit_once(':')
        .is_some_and(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()));
    if has_port {
        rest.to_owned()
    } else {
        format!("{rest}:{port}")
    }
}

/// A folder of the view as a program names it, which knows the view as
/// `/workspace`.
fn folder(written: Option<String>) -> Option<String> {
    let written = written?;
    let below = match written.strip_prefix(oath_execution::sandbox::WORKSPACE_TARGET) {
        Some("") => "",
        Some(rest) if rest.starts_with('/') => rest.trim_start_matches('/'),
        _ => written.as_str(),
    };
    let below = below.trim_end_matches('/');
    (!below.is_empty() && below != ".").then(|| below.to_owned())
}

impl Command {
    /// Its words: a line as it is where it is nothing but words, and otherwise
    /// the shell's to read.
    fn words(&mut self) -> Result<Vec<String>, String> {
        match (self.command.take(), self.argv.take()) {
            (Some(line), None) if !line.trim().is_empty() => {
                Ok(plain_words(&line)
                    .unwrap_or_else(|| vec!["/bin/bash".into(), "-c".into(), line]))
            }
            (None, Some(argv)) if !argv.is_empty() => Ok(argv),
            _ => Err(
                "give the command as `command`, one shell line, or as `argv`, a list of \
                      words, and not both"
                    .to_owned(),
            ),
        }
    }

    /// The call of this host's own tool that runs it.
    fn call(mut self, tool: &str) -> Result<ToolCall, String> {
        let argv = self.words()?;
        let mut arguments = json!({ "argv": argv });
        if let Some(folder) = folder(self.folder) {
            arguments["cwd"] = folder.into();
        }
        match self.seconds {
            Some(_) if tool != "exec" => {
                return Err(
                    "`seconds` is for `run`: what `start` starts runs until it ends or \
                            is stopped"
                        .to_owned(),
                );
            }
            Some(seconds) => arguments["timeout_ms"] = seconds.saturating_mul(1_000).into(),
            None => {}
        }
        let grants: Vec<Value> = [
            ("network.connect", &self.sites),
            ("network.lan", &self.local_sites),
        ]
        .into_iter()
        .filter(|(_, sites)| !sites.is_empty())
        .map(|(capability, sites)| {
            let sites: Vec<String> = sites.iter().map(|written| site(written)).collect();
            json!({ "capability": capability, "destinations": sites })
        })
        .collect();
        if !grants.is_empty() {
            arguments["grants"] = grants.into();
        }
        if !self.credentials.is_empty() {
            arguments["env_refs"] = json!(self.credentials);
        }
        Ok(called(tool, &arguments))
    }
}

fn called(tool: &str, arguments: &Value) -> ToolCall {
    ToolCall {
        call_id: "program".to_owned(),
        name: tool.to_owned(),
        arguments: arguments.to_string(),
    }
}

/// How a call ended without this host's tool deciding it, or what it needs.
enum Cut {
    /// It ended, recorded.
    Ended(Box<ToolOutcome>),
    /// Ask again: what it waited for came.
    Again,
}

impl ProgramCalls {
    pub(crate) fn new(parts: Parts) -> Self {
        Self(Arc::new(Inner {
            parts,
            waiting: Waiting::default(),
            asking: tokio::sync::Mutex::default(),
        }))
    }

    /// How long its calls have waited for its person, as it changes: time its
    /// wall time is not held to.
    #[must_use]
    pub fn waits(&self) -> watch::Receiver<PersonWaits> {
        self.0.waiting.clock.watch()
    }

    /// A question of its own waits for its answer until this is dropped: time
    /// its wall time is not held to either.
    pub(crate) fn asks(&self) -> AWait {
        self.0.waiting.enter();
        AWait(Arc::clone(&self.0))
    }

    /// It was started, or taken up again: what its calls are caused by from
    /// here on.
    pub(crate) fn began(&self, started: EventId) {
        *self
            .0
            .parts
            .started
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = started;
    }

    /// It has its own search now, and asks for it no more.
    pub(crate) fn searches(&self) {
        self.0.parts.could_search.store(false, Ordering::Relaxed);
    }

    /// Whose the processes its calls started are, for whoever ends them with its
    /// work.
    #[must_use]
    pub fn starter(&self) -> oath_execution::background::Starter {
        self.0.parts.starter()
    }

    /// End the browser its calls worked, where they did.
    pub(crate) async fn end_browser(&self, context: &CapabilityContext) {
        self.0.parts.catalog.end_browser(context).await;
    }
}

impl Parts {
    fn starter(&self) -> oath_execution::background::Starter {
        oath_execution::background::Starter {
            agent_id: self.task.requested_by_agent_id,
            workspace_id: self.task.workspace_id.unwrap_or(self.workspace_id),
        }
    }

    /// Whether its role has commands run, and its person lets it.
    fn runs(&self) -> bool {
        self.commands
            && matches!(
                self.task.role,
                EpistemicRole::Implementer | EpistemicRole::Verifier
            )
    }

    fn ledger(&self) -> CallLedger<'_> {
        CallLedger {
            writer: &self.writer,
            clock: self.clock.as_ref(),
            artifacts: &self.artifacts,
            catalog: &self.catalog,
            of: CallOf {
                principal_id: self.principal_id,
                session_id: self.task.session_id,
                turn_id: None,
                task_id: self.task.task_id,
                agent_id: self.task.requested_by_agent_id,
                workspace_id: self.workspace_id,
            },
        }
    }

    /// Who asks, for `task_id`, for the call `operation_id`.
    fn context(
        &self,
        task_id: TaskId,
        operation_id: OperationId,
        requested_by: EventId,
    ) -> CapabilityContext {
        CapabilityContext {
            principal_id: self.principal_id,
            agent_id: self.task.requested_by_agent_id,
            task_id,
            session_id: self.task.session_id,
            workspace_id: self.workspace_id,
            operation: None,
        }
        .for_operation(OperationBinding {
            operation_id,
            requested_by,
        })
    }

    /// This host's own tools it is offered as they are, and those its
    /// delegation handed it.
    fn passed_on(&self) -> Vec<ToolDescriptor> {
        let mut out: Vec<ToolDescriptor> = ToolCatalog::descriptors()
            .into_iter()
            .chain([ToolCatalog::view_descriptor(self.catalog.files().is_some())])
            .chain(
                self.catalog
                    .offers_history()
                    .then(crate::history_tools::descriptors)
                    .into_iter()
                    .flatten(),
            )
            .chain(
                self.memory
                    .then(ToolCatalog::memory_descriptors)
                    .into_iter()
                    .flatten(),
            )
            .chain(
                self.catalog
                    .web_descriptor()
                    .filter(|_| !self.searches_itself),
            )
            .filter(|tool| as_they_are(&tool.name))
            .chain(self.catalog.browser_descriptor_for(self.runs()))
            .collect();
        if let Some(extensions) = self.catalog.extensions() {
            // One that cannot be read costs the program what it was handed,
            // never its work.
            match extensions
                .selected_descriptors(self.task.requested_by_agent_id, self.task.task_id)
            {
                Ok(handed) => out.extend(handed),
                Err(error) => tracing::warn!(%error, "a program's handed tools could not be read"),
            }
        }
        out
    }

    /// The tools a program is offered, and which of this host's each of those
    /// passed on is.
    fn offered(&self) -> (Vec<OfferedTool>, BTreeMap<String, String>) {
        let mut out = Vec::new();
        if self.runs() {
            out.extend(commands());
        }
        let mut names = BTreeMap::new();
        for tool in self.passed_on() {
            let name = told(&tool.name);
            // Two that would be told alike: the first, so that a name never
            // reaches another tool than the one it was described as.
            if names.contains_key(&name) || out.iter().any(|t: &OfferedTool| t.name == name) {
                tracing::warn!(tool = %tool.name, "left out: a program would know it as another");
                continue;
            }
            out.push(OfferedTool {
                name: name.clone(),
                description: tool.description,
                input_schema: tool.input_schema,
                read_only: as_they_are(&tool.name),
            });
            names.insert(name, tool.name);
        }
        if self.could_search.load(Ordering::Relaxed) {
            out.push(asks_to_search());
        }
        out.push(tells());
        out.push(self.reports());
        (out, names)
    }

    fn reports(&self) -> OfferedTool {
        OfferedTool {
            name: REPORT.to_owned(),
            description: "Give the result of your task: once, at its end, and again if you were \
                          told to put something right. Whoever gave you the task reads it, with \
                          your changes read from the files themselves. It is checked, and refused \
                          with why where it does not fit."
                .to_owned(),
            input_schema: self.report_schema(),
            read_only: false,
        }
    }

    fn report_schema(&self) -> Value {
        let lines = |about: &str| {
            json!({
                "type": "array", "items": {"type": "string"},
                "maxItems": MAX_REPORT_ITEMS, "description": about,
            })
        };
        let mut schema = json!({
            "type": "object",
            "required": ["summary"],
            "additionalProperties": false,
            "properties": {
                "summary": {
                    "type": "string",
                    "description": "What you did and what came of it, in a few sentences.",
                },
                "checked": lines("Each thing you checked, and how it went."),
                "left": lines("What is left to do, or you could not do, and why."),
                "remember": lines(
                    "What you learned that would help the next one to work here, if anything."
                ),
                "files": {
                    "type": "array", "items": {"type": "string"},
                    "maxItems": MAX_REPORTED_FILES,
                    "description": "Files in /workspace worth keeping by themselves, such as a \
                                    screenshot, a log or a plan; not the changes you made.",
                },
            },
        });
        if let Some(details) = &self.details {
            schema["properties"]["details"] = details.clone();
            schema["required"] = json!(["summary", "details"]);
        }
        schema
    }
}

/// The tools commands are run with.
fn commands() -> Vec<OfferedTool> {
    let process = json!({"type": "string", "description": "What `start` returned."});
    let command = |more: Value| {
        let mut properties = json!({
            "command": {"type": "string", "description": "One shell line."},
            "argv": {
                "type": "array", "minItems": 1, "items": {"type": "string"},
                "description": "The program and its arguments, in place of `command`.",
            },
            "folder": {
                "type": "string",
                "description": "Where in /workspace to run it; /workspace itself if left out.",
            },
            "sites": {
                "type": "array", "items": {"type": "string"},
                "description": "Each site it needs to reach, such as registry.npmjs.org.",
            },
            "local_sites": {
                "type": "array", "items": {"type": "string"},
                "description": "Each machine of the person's own network it needs to reach, such \
                                as nas.local:5000 or 192.168.1.13:443.",
            },
            "credentials": {
                "type": "object", "additionalProperties": {"type": "string"},
                "description": "An environment variable, and the name of the credential of the \
                                person's to use there. The command is given a stand-in that works \
                                at that credential's own sites alone.",
            },
        });
        if let (Some(all), Value::Object(more)) = (properties.as_object_mut(), more) {
            all.extend(more);
        }
        json!({"type": "object", "additionalProperties": false, "properties": properties})
    };
    let tool = |name: &str, description: &str, input_schema: Value, read_only: bool| OfferedTool {
        name: name.to_owned(),
        description: description.to_owned(),
        input_schema,
        read_only,
    };
    let on_process = |more: Value| {
        let mut properties = json!({ "process_id": process });
        if let (Some(all), Value::Object(more)) = (properties.as_object_mut(), more) {
            all.extend(more);
        }
        json!({
            "type": "object", "required": ["process_id"], "additionalProperties": false,
            "properties": properties,
        })
    };
    vec![
        tool(
            RUN,
            "Run a command in /workspace and wait until it ends. Each runs in a sandbox of its \
             own that sees your files as they are; they share /tmp and localhost, so one reaches a \
             server you started with `start`. It has no network but the sites it names, and the \
             person may be asked about one, which can take long. A file that looks like it holds a \
             secret reads as empty. A long output is kept whole: where the result names \
             artifact.read, that is your tool artifact_read.",
            command(json!({"seconds": {
                "type": "integer", "minimum": 1,
                "maximum": oath_execution::capability::process::MAX_TIMEOUT_MS / 1_000,
                "description": "How long it may take; two minutes if left out. For one that takes \
                                longer than you may give it, use `start`.",
            }})),
            false,
        ),
        tool(
            START,
            "Start a command that stays running, such as a server or a watcher, and go on. Your \
             later commands reach it on localhost. Returns its process id, for `read_output`, \
             `write_input`, `signal` and `stop`. It is ended when your task is.",
            command(json!({})),
            false,
        ),
        tool(
            READ_OUTPUT,
            "Read what a started command has printed since you last read it, and whether it still \
             runs. Pass back the cursors it returns.",
            on_process(json!({
                "stdout_from": {"type": "integer", "minimum": 0},
                "stderr_from": {"type": "integer", "minimum": 0},
                "max_bytes": {"type": "integer", "minimum": 1},
            })),
            true,
        ),
        tool(
            WRITE_INPUT,
            "Write to a started command's standard input.",
            {
                let mut schema = on_process(json!({
                    "data": {"type": "string"},
                    "close": {"type": "boolean", "description": "Close it after."},
                }));
                schema["required"] = json!(["process_id", "data"]);
                schema
            },
            false,
        ),
        tool(
            SIGNAL,
            "Send a started command a signal.",
            {
                let mut schema = on_process(json!({
                    "signal": {
                        "type": "string", "enum": ["INTERRUPT", "TERMINATE", "HANGUP", "KILL"],
                    },
                }));
                schema["required"] = json!(["process_id", "signal"]);
                schema
            },
            false,
        ),
        tool(
            STOP,
            "Ask a started command to end, and end it after a moment if it has not.",
            on_process(json!({"grace_ms": {"type": "integer", "minimum": 0}})),
            false,
        ),
    ]
}

fn tells() -> OfferedTool {
    OfferedTool {
        name: TELL.to_owned(),
        description: "Tell whoever gave you this task something while you work, and go on: how \
                      far you are when it takes long, something you found that they would want to \
                      know now, the answer to a question they asked you, or that you are blocked \
                      and by what. Your result is given with `report`, not here."
            .to_owned(),
        input_schema: json!({
            "type": "object", "required": ["kind", "words"], "additionalProperties": false,
            "properties": {
                "kind": {"type": "string", "enum": ["progress", "answer", "blocked"]},
                "words": {
                    "type": "string", "minLength": 1,
                    "maxLength": oath_core::agent::AgentMessage::MAX_BODY_BYTES,
                },
                "in_reply_to": {
                    "type": "string",
                    "description": "For an answer: the id you were given with the question.",
                },
            },
        }),
        read_only: false,
    }
}

fn asks_to_search() -> OfferedTool {
    OfferedTool {
        name: ASK_TO_SEARCH.to_owned(),
        description: "Ask the person to let you search the web, which you cannot do until they \
                      say yes. Ask once, when the task needs what you do not know and no file \
                      here says. To read one page, use `run` and name its site instead."
            .to_owned(),
        input_schema: json!({
            "type": "object", "required": ["why"], "additionalProperties": false,
            "properties": {
                "why": {"type": "string", "description": "What you want to find out."},
            },
        }),
        read_only: false,
    }
}

#[async_trait]
impl Tools for ProgramCalls {
    fn offered(&self) -> Vec<OfferedTool> {
        self.0.parts.offered().0
    }

    async fn call(&self, name: &str, arguments: Value, stop: watch::Receiver<bool>) -> Answered {
        let done = match self.called(name, arguments) {
            Ok(Asked::Tool(call)) => self.0.carry_out(&call, stop, None).await,
            Ok(Asked::Report(written)) => {
                // Files are read and kept: off the threads calls are answered on.
                let inner = Arc::clone(&self.0);
                let taken = tokio::task::spawn_blocking(move || inner.parts.take(written))
                    .await
                    .unwrap_or_else(|_| Err("this host could not read it".to_owned()));
                return match taken {
                    Ok(0) => said("taken; if you are told no more, you are done"),
                    Ok(kept) => said(&format!(
                        "taken, with {kept} file(s) kept; if you are told no more, you are done"
                    )),
                    Err(why) => Answered::failed(format!("not taken: {why}")),
                };
            }
            Ok(Asked::Telling(telling)) => {
                return match self.0.parts.heard.tells(telling) {
                    Ok(()) => said("told; go on"),
                    Err(why) => Answered::failed(format!("not told: {why}")),
                };
            }
            Err(why) => return Answered::failed(why),
        };
        match done {
            Ok(outcome) => {
                if name == ASK_TO_SEARCH && outcome.status == OperationStatus::Completed {
                    self.0.parts.heard.may_search();
                }
                answered(outcome)
            }
            // Nothing of the program's fault, and nothing it can do about it.
            Err(error) => {
                tracing::warn!(%error, tool = name, "a program's call could not be carried out");
                Answered::failed("this host could not carry it out: its record could not be kept")
            }
        }
    }
}

fn said(text: &str) -> Answered {
    Answered {
        text: text.to_owned(),
        ..Answered::default()
    }
}

fn answered(outcome: ToolOutcome) -> Answered {
    let failed = outcome.status != OperationStatus::Completed;
    Answered {
        text: outcome.observation,
        images: outcome
            .viewed
            .into_iter()
            .filter(|_| !failed)
            .map(|viewed| (viewed.essence().to_owned(), Arc::clone(&viewed.bytes)))
            .collect(),
        failed,
    }
}

/// What a program's call is of.
enum Asked {
    Tool(ToolCall),
    Report(Written),
    Telling(Telling),
}

impl ProgramCalls {
    /// Whether it may have commands run.
    pub(crate) fn runs(&self) -> bool {
        self.0.parts.runs()
    }

    /// Make the call `name` for the program, with nobody waiting to give it up,
    /// and return its result as a value.
    pub(crate) async fn made(&self, name: &str, arguments: Value) -> Result<Value, String> {
        let Asked::Tool(call) = self.called(name, arguments)? else {
            return Err(format!("`{name}` is no command's"));
        };
        let (_going, stop) = watch::channel(false);
        let outcome = self.0.carry_out(&call, stop, None).await.map_err(|error| {
            tracing::warn!(%error, tool = name, "a program's call could not be carried out");
            "this host could not carry it out: its record could not be kept".to_owned()
        })?;
        if outcome.status == OperationStatus::Completed {
            Ok(outcome.value.unwrap_or_default())
        } else {
            Err(outcome.error.unwrap_or(outcome.observation))
        }
    }

    /// Start `command`, asked for as a terminal's, and return its process: one
    /// of the program's commands as `start` starts one.
    pub(crate) async fn starts(
        &self,
        command: oath_extensions::acp::TerminalCommand,
    ) -> Result<oath_core::ids::ProcessId, String> {
        let mut arguments = if command.args.is_empty() && command.env.is_empty() {
            // One that gives its command whole may mean a shell's line.
            json!({ "command": command.program })
        } else {
            let mut argv = Vec::new();
            if !command.env.is_empty() {
                argv.push("/usr/bin/env".to_owned());
                argv.extend(
                    command
                        .env
                        .iter()
                        .map(|(name, value)| format!("{name}={value}")),
                );
            }
            if command.args.is_empty() {
                argv.extend(
                    plain_words(&command.program)
                        .unwrap_or_else(|| vec!["/bin/bash".into(), "-c".into(), command.program]),
                );
            } else {
                argv.push(command.program);
                argv.extend(command.args);
            }
            json!({ "argv": argv })
        };
        if let Some(folder) = command.folder {
            arguments["folder"] = folder.into();
        }
        self.made(START, arguments)
            .await?
            .get("process_id")
            .and_then(Value::as_str)
            .and_then(|id| id.parse().ok())
            .ok_or_else(|| "this host did not say what it started".to_owned())
    }

    /// Whether its person lets it look on the web, for one with a search of its
    /// own that asks before it uses it: asked where they have not answered for
    /// this task, as one this host knows asks by a tool.
    pub(crate) async fn may_look(&self, why: &str) -> bool {
        self.made(ASK_TO_SEARCH, json!({ "why": why }))
            .await
            .is_ok()
    }

    /// The call of this host's own that the program's call `name` is.
    fn called(&self, name: &str, arguments: Value) -> Result<Asked, String> {
        fn parsed<T: serde::de::DeserializeOwned>(arguments: Value) -> Result<T, String> {
            serde_json::from_value(arguments).map_err(|error| format!("{error}"))
        }
        let parts = &self.0.parts;
        let control = |tool: &str, arguments: &Value| Ok(Asked::Tool(called(tool, arguments)));
        match name {
            REPORT => {
                // Told what does not fit by the shape it was given, which says
                // more than a parser would.
                let schema = parts.report_schema();
                JsonSchemaValidator::new()
                    .validate(&schema, &arguments)
                    .map_err(|error| format!("not taken: {error}"))?;
                parsed(arguments).map(Asked::Report)
            }
            TELL => parsed(arguments).map(Asked::Telling),
            ASK_TO_SEARCH => control(PROGRAM_SEARCH, &arguments),
            RUN if parts.runs() => parsed::<Command>(arguments)?.call("exec").map(Asked::Tool),
            START if parts.runs() => parsed::<Command>(arguments)?
                .call("process.start")
                .map(Asked::Tool),
            READ_OUTPUT if parts.runs() => control("process.read", &arguments),
            WRITE_INPUT if parts.runs() => control("process.stdin", &arguments),
            SIGNAL if parts.runs() => control("process.signal", &arguments),
            STOP if parts.runs() => control("process.stop", &arguments),
            _ => match parts.offered().1.get(name) {
                Some(tool) => control(tool, &arguments),
                None => Err(format!("`{name}` is not offered to you")),
            },
        }
    }
}

impl Inner {
    /// Carry out one call from its request to its end, all of it recorded.
    ///
    /// `within` for one a skill of the program's makes as it runs: caused by
    /// that skill's start, and asking nobody, as no skill's call does.
    async fn carry_out(
        &self,
        call: &ToolCall,
        mut stop: watch::Receiver<bool>,
        within: Option<Within>,
    ) -> RuntimeResult<ToolOutcome> {
        let parts = &self.parts;
        let asks = within.is_none_or(|within| within.asks) && parts.waits.asks_a_person();
        let ledger = parts.ledger();
        let started = *parts.started.lock().unwrap_or_else(PoisonError::into_inner);
        let (operation_id, requested) = ledger.requested(
            call,
            &call.arguments,
            None,
            within.map_or(started, |it| it.caused_by),
        )?;
        let mut last = requested;
        let context = parts.context(parts.task.task_id, operation_id, requested);
        // What may not leave this host is refused before anything is asked.
        if let Err(error) = parts.stays_here(call) {
            let refused = ToolCatalog::failed(operation_id, call, &error);
            ledger.ended(&refused, last)?;
            return Ok(refused);
        }
        // What the session came to hold since the program was given its task.
        let mut reading = Vec::new();
        let _asking = match parts.not_yet_given(call)? {
            Some(_) => tokio::select! {
                asking = self.asking.lock() => Some(asking),
                // Given up on meanwhile, which its question then finds.
                _ = given_up(stop.clone()) => None,
            },
            None => None,
        };
        while let Some(private) = parts.not_yet_given(call)? {
            match parts.may_be_told(&private, operation_id, requested) {
                Ok(()) => {
                    reading = private.taints;
                    break;
                }
                Err(error) => {
                    let refused = ToolCatalog::failed(operation_id, call, &error);
                    match self
                        .refused(
                            operation_id,
                            call,
                            refused,
                            asks.then_some(private.of),
                            last,
                            &mut stop,
                        )
                        .await?
                    {
                        Cut::Again => {}
                        Cut::Ended(ended) => return Ok(*ended),
                    }
                }
            }
        }
        let mut prepared = loop {
            let prepared = match parts.catalog.prepare(operation_id, &context, call) {
                Ok(prepared) => prepared.held_to_what_was_asked(&parts.db)?,
                Err(refused) if !refused.to_find.is_empty() => {
                    parts.catalog.find(&refused.to_find).await;
                    continue;
                }
                Err(refused) => {
                    match self
                        .refused(
                            operation_id,
                            call,
                            *refused,
                            asks.then_some(parts.task.task_id),
                            last,
                            &mut stop,
                        )
                        .await?
                    {
                        Cut::Again => continue,
                        Cut::Ended(ended) => return Ok(*ended),
                    }
                }
            };
            let Some(need) = parts.catalog.sign_in_need(&prepared).await else {
                break prepared;
            };
            match self
                .signed_in(operation_id, call, need, asks, &mut last, &mut stop)
                .await?
            {
                Cut::Again => {}
                Cut::Ended(ended) => return Ok(*ended),
            }
        };
        let left = (parts.left)();
        prepared.on_route(ViewRoute {
            takes_images: true,
            image_side: None,
            // Pictures and words are what such a program's protocol carries.
            files: oath_inference::files::FilesTaken::default(),
            // Its model is its vendor's.
            on_host: false,
            room: None,
            page_tokens: (0, 0),
            may_spend_micros: left.cost_micros,
            may_write: left.output_tokens,
        });
        // As a turn does: no process of a tainted task goes on with network
        // its taint did not answer while a call runs.
        let mut ended = parts.end_networks(false).await;
        last = ledger.began(operation_id, call, &prepared, last)?;
        let mut mark = Mark {
            ledger,
            operation_id,
            strategy: parts.catalog.recovery_of(&call.name, &call.arguments),
            last,
            marked: false,
            failure: None,
            printed: crate::printing::Printed::default(),
        };
        let mut outcome = if prepared.works_a_browser() {
            let mut calls = InnerCalls {
                within: Within {
                    caused_by: mark.last,
                    asks: true,
                },
                of_a_browser: true,
                inner: self,
                mark: &mut mark,
            };
            Box::pin(parts.catalog.execute_browser(prepared, &mut calls, stop)).await
        } else if prepared.skill().is_some() {
            let mut calls = InnerCalls {
                within: Within {
                    caused_by: mark.last,
                    asks: false,
                },
                of_a_browser: false,
                inner: self,
                mark: &mut mark,
            };
            let printed = calls.mark.printed.clone();
            // Boxed: what the skill calls comes back through here.
            let running = (parts.catalog).execute_skill(prepared, &mut calls, Some(stop));
            Box::pin(parts.ledger().printing(operation_id, &printed, running)).await
        } else {
            let printed = mark.printed.clone();
            let running = (parts.catalog).execute_until(prepared, Some(stop), &mut mark);
            parts
                .ledger()
                .printing(operation_id, &printed, running)
                .await
        };
        last = mark.last;
        if let Some(error) = mark.failure {
            return Err(error);
        }
        if outcome.status == OperationStatus::Completed {
            outcome.taints.extend(reading);
        }
        if !outcome.taints.is_empty() {
            ended.extend(parts.end_networks(true).await);
        }
        if !ended.is_empty() {
            outcome
                .observation
                .push_str(&crate::turn::ended_for_taint(&ended));
        }
        ledger.ended(&outcome, last)?;
        Ok(outcome)
    }

    /// A call that authority did not let through as it stands: asked about, for
    /// the task `asked_for`, where a person may be, and otherwise ended.
    async fn refused(
        &self,
        operation_id: OperationId,
        call: &ToolCall,
        refused: ToolOutcome,
        asked_for: Option<TaskId>,
        last: EventId,
        stop: &mut watch::Receiver<bool>,
    ) -> RuntimeResult<Cut> {
        use crate::waits::Answer;
        let parts = &self.parts;
        let ledger = parts.ledger();
        let end = |outcome: ToolOutcome, last: EventId| {
            ledger.ended(&outcome, last)?;
            RuntimeResult::Ok(Cut::Ended(Box::new(outcome)))
        };
        let Some((asked, task_id)) = refused.approval_required.as_ref().zip(asked_for) else {
            return end(refused, last);
        };
        let raised = CallLedger {
            of: CallOf {
                task_id,
                ..ledger.of
            },
            ..ledger
        }
        .asked(
            &parts.approvals,
            operation_id,
            call,
            asked,
            Asker::Program(&parts.name),
        )?;
        parts.waits.tell(crate::waits::WaitingQuestion {
            session_id: parts.task.session_id,
            approval_id: raised.id,
            operation_id,
            tool: call.name.clone(),
            capability: raised.capability.to_string(),
            reason: raised.reason.clone(),
            taint: raised.taint,
        });
        let answered = {
            let _waiting = self.waiting.begin();
            crate::waits::answer(
                &parts.writer,
                &parts.approvals,
                parts.clock.as_ref(),
                raised.id,
                stop,
            )
            .await?
        };
        let (why, status) = match answered {
            Answer::Granted => return Ok(Cut::Again),
            Answer::Denied => ("the person asked said no", OperationStatus::Failed),
            Answer::Lapsed => (
                "nobody answered the question it needs answered",
                OperationStatus::Failed,
            ),
            Answer::Withdrawn => (
                "its question was withdrawn before it was answered",
                OperationStatus::Failed,
            ),
            Answer::Stopped => {
                match parts.approvals.cancel(raised.id) {
                    Ok(()) | Err(oath_execution::ApprovalError::NotPending { .. }) => {}
                    Err(oath_execution::ApprovalError::Store(error)) => return Err(error.into()),
                    Err(other) => return Err(RuntimeError::Refused(other.to_string())),
                }
                (
                    "it was given up on before its question was answered, and the question was \
                     withdrawn",
                    OperationStatus::Cancelled,
                )
            }
        };
        end(
            crate::turn::not_run(&parts.catalog, operation_id, call, why, status),
            last,
        )
    }

    /// A call to a server its person has to sign in to first.
    async fn signed_in(
        &self,
        operation_id: OperationId,
        call: &ToolCall,
        need: crate::extensions::SignInNeed,
        asks: bool,
        last: &mut EventId,
        stop: &mut watch::Receiver<bool>,
    ) -> RuntimeResult<Cut> {
        use crate::waits::SignInSettled;
        let parts = &self.parts;
        let ledger = parts.ledger();
        let needed = |detail: String, scopes: Vec<String>| CapabilityError::SignInNeeded {
            integration: need.integration.clone(),
            scopes,
            detail,
        };
        let ended = if asks {
            let held = ledger.held_for_sign_in(
                parts.delegated_in,
                operation_id,
                call,
                need.integration_id,
                true,
                *last,
            )?;
            *last = held.id;
            parts.waits.tell_sign_in(crate::waits::WaitingSignIn {
                session_id: parts.task.session_id,
                operation_id,
                tool: call.name.clone(),
                integration_id: need.integration_id,
                integration: need.integration.clone(),
            });
            let settled = {
                let _waiting = self.waiting.begin();
                ledger
                    .sign_in(&held, operation_id, need.integration_id, stop)
                    .await?
            };
            match settled {
                SignInSettled::SignedIn => return Ok(Cut::Again),
                SignInSettled::Declined => ToolCatalog::failed(
                    operation_id,
                    call,
                    &CapabilityError::SignInDeclined {
                        integration: need.integration.clone(),
                    },
                ),
                SignInSettled::Lapsed => ToolCatalog::failed(
                    operation_id,
                    call,
                    &needed(
                        format!(
                            "no sign-in to integration {} came within a day, so the call was not \
                             sent",
                            need.integration
                        ),
                        Vec::new(),
                    ),
                ),
                SignInSettled::Stopped => crate::turn::not_run(
                    &parts.catalog,
                    operation_id,
                    call,
                    "it was given up on before its person signed in, and nothing of it was sent",
                    OperationStatus::Cancelled,
                ),
            }
        } else {
            ToolCatalog::failed(
                operation_id,
                call,
                &needed(need.detail.clone(), need.scopes.clone()),
            )
        };
        ledger.ended(&ended, *last)?;
        Ok(Cut::Ended(Box::new(ended)))
    }
}

/// Return once `stop` says a call was given up on.
async fn given_up(mut stop: watch::Receiver<bool>) {
    if stop.wait_for(|stop| *stop).await.is_err() {
        // Nobody can give it up any more.
        std::future::pending::<()>().await;
    }
}

/// Private data a call would tell a program that its task was not given with.
struct Private {
    /// The task whose send it would be, which its person is asked for.
    of: TaskId,
    /// What the program's task then holds too.
    taints: Vec<crate::taint::Tainting>,
}

impl Parts {
    /// Refuse a read of an artifact classed to stay on this host.
    fn stays_here(&self, call: &ToolCall) -> Result<(), CapabilityError> {
        let Some(artifact_id) = artifact_of(call) else {
            return Ok(());
        };
        let record = oath_store::artifact::SqliteArtifactCatalog::new(Arc::clone(&self.db))
            .get(artifact_id)?;
        if self.keeps_private || record.is_none_or(|r| r.sensitivity <= Sensitivity::Normal) {
            return Ok(());
        }
        Err(CapabilityError::UnsupportedOperation {
            detail: format!(
                "artifact {artifact_id} is classed to stay on this host, and what you read goes \
                 to your vendor"
            ),
        })
    }

    /// The private data the session holds that this call could tell the
    /// program and its task was not given with, if there is any.
    fn not_yet_given(&self, call: &ToolCall) -> RuntimeResult<Option<Private>> {
        let of_the_session =
            call.name.starts_with("history.") || call.name.starts_with("artifact.");
        if !of_the_session || self.keeps_private {
            return Ok(None);
        }
        let reader = self.db.reader()?;
        // Its own output is its own.
        if let Some(artifact_id) = artifact_of(call)
            && oath_store::artifact::referenced_in_task(&reader, artifact_id, self.task.task_id)?
        {
            return Ok(None);
        }
        // What passed to it from its delegator its person let it have: with its
        // task, or by an answer here since. What it read itself says nothing of
        // what the session holds from elsewhere.
        let passed: Vec<_> = taint_repo::for_task(&reader, self.task.task_id)?
            .into_iter()
            .filter(|taint| taint.from_task_id == Some(self.delegated_by))
            .map(|taint| taint.source)
            .collect();
        let held = taint_repo::in_session(&reader, self.task.session_id)?;
        let private = |taint: &&oath_core::task::TaskTaint| {
            taint.kind == TaintKind::PrivateData
                && taint.task_id != self.task.task_id
                && taint.from_task_id != Some(self.task.task_id)
                && !passed.contains(&taint.source)
        };
        // Each source it is of, by the delegator's own reading of it where that is one.
        let mut taints: Vec<crate::taint::Tainting> = Vec::new();
        let (own, others): (Vec<_>, Vec<_>) = held
            .iter()
            .filter(private)
            .partition(|taint| taint.task_id == self.delegated_by);
        for taint in own.into_iter().chain(others) {
            if !taints.iter().any(|known| known.source == taint.source) {
                taints.push(crate::taint::Tainting::passed(taint));
            }
        }
        if taints.is_empty() {
            return Ok(None);
        }
        Ok(Some(Private {
            of: self.delegated_by,
            taints,
        }))
    }

    /// Whether the program may be told it: what its person would be asked were
    /// it given its task now.
    fn may_be_told(
        &self,
        private: &Private,
        operation_id: OperationId,
        requested: EventId,
    ) -> Result<(), CapabilityError> {
        self.integrations
            .authorize_program_delegation(
                &self.context(private.of, operation_id, requested),
                self.task.integration_id,
            )
            .map(|_| ())
    }

    /// End its processes that hold network a taint did not answer, when its
    /// task is tainted or `tainting`, a result about to taint it.
    async fn end_networks(&self, tainting: bool) -> Vec<oath_core::ids::ProcessId> {
        let tainted = tainting
            || self
                .db
                .reader()
                .and_then(|reader| {
                    taint_repo::get(&reader, self.task.task_id, TaintKind::PrivateData)
                })
                .map_or(true, |taint| taint.is_some());
        if !tainted {
            return Vec::new();
        }
        self.catalog
            .end_networks_before_taint(self.task.task_id, self.starter())
            .await
    }

    /// Take its report: its words within bounds and holding no secret, and the
    /// files it names kept. Returns how many were.
    fn take(&self, written: Written) -> Result<usize, String> {
        let words = std::iter::once(&written.summary)
            .chain(&written.checked)
            .chain(&written.left)
            .chain(&written.remember);
        for said in words.clone() {
            if let Some(reason) = crate::working_memory::screen(said) {
                return Err(format!(
                    "it holds {reason}. Say it without the secret itself"
                ));
            }
        }
        if written.summary.trim().is_empty() {
            return Err("its summary says nothing".to_owned());
        }
        // A verdict its own checks do not bear out is no verdict.
        if self.task.role == EpistemicRole::Verifier {
            let rests = written
                .details
                .clone()
                .and_then(|details| {
                    serde_json::from_value::<oath_core::workspace::VerifierDetails>(details).ok()
                })
                .is_some_and(|details| details.rests_on_its_checks());
            if !rests {
                return Err(
                    "a PASS rests on at least one check that PASSED and none that FAILED; run \
                     what you need to, or give a FAIL and say what failed"
                        .to_owned(),
                );
            }
        }
        if words.map(|said| said.chars().count()).sum::<usize>() > MAX_REPORT_CHARS {
            return Err(format!(
                "its words are more than {MAX_REPORT_CHARS} characters in all; put what is \
                 longer in a file and name it in `files`"
            ));
        }
        // Every one read before any is kept.
        let read = written
            .files
            .iter()
            .map(|path| self.read(path).map_err(|why| format!("`{path}` {why}")))
            .collect::<Result<Vec<_>, _>>()?;
        let sensitivity =
            match self.db.reader().and_then(|reader| {
                taint_repo::get(&reader, self.task.task_id, TaintKind::PrivateData)
            }) {
                Ok(None) => Sensitivity::Normal,
                Ok(Some(_)) | Err(_) => Sensitivity::Sensitive,
            };
        let mut files = Vec::new();
        for (path, bytes) in read {
            let media_type =
                oath_core::image::sniff(&bytes).unwrap_or(if std::str::from_utf8(&bytes).is_ok() {
                    "text/plain"
                } else {
                    "application/octet-stream"
                });
            let kept = self
                .artifacts
                .put(
                    &bytes,
                    PutRequest {
                        sensitivity,
                        ..PutRequest::new(oath_core::artifact::ArtifactKind::Report, media_type)
                    },
                )
                .map_err(|error| {
                    tracing::warn!(%error, "a program's file could not be kept");
                    format!("`{path}` could not be kept by this host")
                })?;
            files.push((path, kept.id));
        }
        let kept = files.len();
        self.heard
            .reported(Reported {
                summary: written.summary,
                checked: written.checked,
                left: written.left,
                remember: written.remember,
                details: written.details,
                files,
            })
            .map_err(|error| {
                tracing::warn!(%error, "a program's report could not be recorded");
                "this host could not record it; give it again".to_owned()
            })?;
        Ok(kept)
    }

    /// A file of its view that its report names: a plain one, reached through
    /// no link, within the bound, and none that looks like it holds a secret.
    fn read(&self, written: &str) -> Result<(String, Vec<u8>), String> {
        use oath_execution::isolation::Bounded;
        let path = folder(Some(written.to_owned())).ok_or("is not a file")?;
        if self.catalog.secret_rules().is_secret(&path) {
            return Err("looks like it holds a secret, which is kept nowhere".to_owned());
        }
        match oath_execution::isolation::read_project_file(&self.view, &path, MAX_REPORTED_BYTES) {
            Ok(Bounded::File {
                content: Some(bytes),
                ..
            }) => Ok((path, bytes)),
            Ok(Bounded::Absent) => Err("is not there".to_owned()),
            Ok(Bounded::File { content: None, .. }) => Err(format!(
                "is above the {} MiB a kept file may be",
                MAX_REPORTED_BYTES / (1024 * 1024)
            )),
            Ok(Bounded::Other) => Err("is not a plain file".to_owned()),
            Err(error) => Err(format!("could not be read: {}", error.kind())),
        }
    }
}

/// The artifact a call reads, if it reads one.
fn artifact_of(call: &ToolCall) -> Option<ArtifactId> {
    #[derive(Deserialize)]
    struct Names {
        artifact_id: ArtifactId,
    }
    call.name
        .starts_with("artifact.")
        .then(|| serde_json::from_str::<Names>(&call.arguments).ok())
        .flatten()
        .map(|names| names.artifact_id)
}

/// What marks a program's call dispatched, handed to the capability that
/// performs its effect.
struct Mark<'a> {
    ledger: CallLedger<'a>,
    operation_id: OperationId,
    strategy: oath_core::operation::RecoveryStrategy,
    last: EventId,
    marked: bool,
    /// Why the ledger would not take the mark, if it would not.
    failure: Option<RuntimeError>,
    /// What it prints, where it is a command.
    printed: crate::printing::Printed,
}

impl oath_execution::DispatchMark for Mark<'_> {
    fn printing(&mut self, printing: oath_execution::capability::dispatch::Printing) {
        self.printed.is(printing);
    }

    fn dispatched(
        &mut self,
        files: Vec<oath_core::event::DispatchedFile>,
    ) -> oath_execution::CapabilityResult<()> {
        if self.marked || !self.strategy.is_dispatch_marked() {
            return Ok(());
        }
        let unrecorded = || CapabilityError::UnsupportedOperation {
            detail: "the host could not record that the call was dispatched, so it was not sent"
                .to_owned(),
        };
        if self.failure.is_some() {
            return Err(unrecorded());
        }
        match self.ledger.dispatched(self.operation_id, files, self.last) {
            Ok(event) => {
                self.last = event;
                self.marked = true;
                Ok(())
            }
            Err(error) => {
                self.failure = Some(error);
                Err(unrecorded())
            }
        }
    }
}

/// What a skill the program was handed asks of this host as it runs: the calls
/// its program could make, carried out as they are, and the reading and editing
/// of files that program does by itself. Nothing an agent of this host's does
/// for itself, its notes and its children among it.
///
/// And what a list of a browser's steps asks of it as it is done, which its person is asked about
/// as they are of the program's own calls.
struct InnerCalls<'a, 'm> {
    inner: &'a Inner,
    within: Within,
    of_a_browser: bool,
    mark: &'m mut Mark<'a>,
}

/// What a call is made inside of.
#[derive(Debug, Clone, Copy)]
struct Within {
    /// Its start, which the call is caused by.
    caused_by: EventId,
    /// Whether the program's person may be asked about the call.
    asks: bool,
}

impl Parts {
    /// Whether a skill of the program's may call this host's own `tool`.
    fn may_a_skill_call(&self, tool: &str) -> bool {
        match tool {
            "inspect.file" | "inspect.search" => true,
            "patch" => self.task.role == EpistemicRole::Implementer,
            "exec" => self.runs(),
            tool if tool.starts_with("process.") => self.runs() && tool != "process.wait",
            tool if tool.starts_with("mcp.") => true,
            tool => as_they_are(tool),
        }
    }
}

impl oath_execution::DispatchMark for InnerCalls<'_, '_> {
    fn dispatched(
        &mut self,
        files: Vec<oath_core::event::DispatchedFile>,
    ) -> oath_execution::CapabilityResult<()> {
        self.mark.dispatched(files)
    }
}

#[async_trait]
impl HostCallHandler for InnerCalls<'_, '_> {
    fn prints(&mut self, printing: oath_execution::capability::dispatch::Printing) {
        self.mark.printed.is(printing);
    }

    async fn call(
        &mut self,
        service: &str,
        method: &str,
        arguments: Value,
        stop: watch::Receiver<bool>,
    ) -> Result<Value, HostCallError> {
        let failed = |kind: &str, message: String| HostCallError {
            kind: kind.to_owned(),
            message,
        };
        let named = if self.of_a_browser {
            Some((
                crate::browsers::inner(service, method)?.to_owned(),
                arguments,
            ))
        } else {
            let row = crate::sdk::method(service, method).ok_or_else(|| {
                failed(
                    "unsupported",
                    format!("the host offers no `{service}.{method}`"),
                )
            })?;
            crate::sdk::tool_call(row, arguments)?
                .filter(|(tool, _)| self.inner.parts.may_a_skill_call(tool))
        };
        let Some((tool, arguments)) = named else {
            return Err(failed(
                "unsupported",
                format!("`{service}.{method}` is not for a skill an agent program uses"),
            ));
        };
        if self.mark.failure.is_some() {
            return Err(failed(
                "failed",
                "the host can no longer record calls".to_owned(),
            ));
        }
        match self
            .inner
            .carry_out(&called(&tool, &arguments), stop, Some(self.within))
            .await
        {
            Ok(outcome) if outcome.status == OperationStatus::Completed => Ok(
                crate::sdk::naming_operation(outcome.value, outcome.operation_id),
            ),
            Ok(outcome) => Err(failed(
                outcome.error_kind.unwrap_or("failed"),
                outcome.error.unwrap_or(outcome.observation),
            )),
            Err(error) => {
                self.mark.failure = Some(error);
                Err(failed(
                    "failed",
                    "the host could not record the call".to_owned(),
                ))
            }
        }
    }
}
