//! The direct tool catalogue, and dispatch into the capability SDK.
//!
//! The design puts this layer above the capability SDK and below the model:
//!
//! ```text
//!                   Model
//!              /               \
//!       Direct Tools       Persistent Python
//!             \                 /
//!               Capability SDK
//! ```
//!
//! "The direct tool layer is an adapter." That is all it is. It parses the model's
//! arguments into a typed capability request, calls the capability, and turns the
//! answer into a bounded observation. It does **not** authorize: authorization
//! happens inside the capability so that the Python SDK reaching the same method
//! later cannot miss it (–).
//!
//! # The catalogue
//!
//! The design names four tools the same first batch. `task.update` is offered
//! alongside them because makes it the only way a model can propose a task-state
//! change, and a model that cannot see the tool cannot use it. The design adds the
//! long-running process tools and the artifact tools.
//!
//! `python.execute` is offered by a host that runs Python
//! ([`ToolCatalog::python_descriptor`]); the loop runs it against the session's
//! kernel rather than through [`ToolCatalog::execute_until`], because a kernel is the
//! runtime's and its host calls are journaled as operations of their own. Its
//! authority is decided here like any other call's.
//!
//! The design adds the memory tools and `memory.propose`
//! ([`ToolCatalog::memory_descriptors`]), offered by a host that keeps memory and
//! authorized by `memory.read` and `memory.propose`; their work is the memory host's
//! ([`crate::memory_tools`]).
//!
//! `agents.delegate` is deliberately **not** offered. Its subsystem does not
//! exist, and advertising a tool whose call cannot be honoured would teach a
//! model to make requests that always fail. The loop still interprets it if a
//! model calls it anyway ([`crate::action`]), which is the difference between
//! "not offered" and "not understood".

use std::sync::Arc;

use oath_core::event::ContentRef;
use oath_core::ids::{ArtifactId, OperationId};
use oath_core::operation::{OperationStatus, RecoveryStrategy};
use oath_execution::capability::artifact::{
    ArtifactCapability, ArtifactLine, ArtifactReadRequest, ArtifactSearchRequest, Viewed,
};
use oath_execution::capability::filesystem::{
    FilesystemCapability, PatchRequest, ReadRequest, SearchRequest,
};
use oath_execution::capability::process::{
    ControlOutcome, DEFAULT_TIMEOUT_MS, ExecRequest, MAX_TIMEOUT_MS, MAX_UNWAITED_TIMEOUT_MS,
    ProcessCapability, ProcessControl, ProcessElevation, StartRequest,
};
use oath_execution::{
    Authorization, CapabilityContext, CapabilityError, DispatchMark, ResultPayload,
};
use oath_inference::contract::{ToolCall, ToolDescriptor};

use crate::files::ViewRequest;

/// How much of a tool result reaches the model as an observation.
///
/// **Provisional.** The design fixes the shape — raw result to artifact store
/// to bounded observation to model context — and not the bound. 2 KiB is enough
/// for a compiler's first errors, and small enough that several observations in
/// one turn do not crowd out the task contract. A file read has a bound of its
/// own, [`MAX_FILE_OBSERVATION_BYTES`].
pub const MAX_OBSERVATION_BYTES: usize = 2 * 1024;

/// How much of a file an `inspect.file` observation shows, in whole lines.
///
/// **Provisional**, as [`MAX_OBSERVATION_BYTES`] is, and larger for a
/// reason real use gave: read a file of 68 short lines in two reads, the first cut
/// part way through its line 61, so at 2 KiB an ordinary source file cost a model
/// call for every sixty lines, which [`DEFAULT_LINE_LIMIT`]'s four hundred never
/// reached. An observation is recorded inline in its operation's event, so a read's
/// is as large as an event's inline content may be
/// ([`oath_core::event::MAX_INLINE_CONTENT_BYTES`]) less the 1 KiB kept free for what
/// the loop may add after a tool returns (`APPENDED_RESERVE_BYTES`): about 150 lines
/// of ordinary code, this repository's Rust averaging 39 bytes a line and its Python
/// 46. A longer file is read on from where a read says it stopped. The compiler
/// reduces a result under budget pressure rather than dropping it, so a larger read
/// costs a cheaper rendering, never the task contract.
///
/// [`DEFAULT_LINE_LIMIT`]: oath_execution::capability::filesystem::DEFAULT_LINE_LIMIT
pub const MAX_FILE_OBSERVATION_BYTES: usize =
    oath_core::event::MAX_INLINE_CONTENT_BYTES - APPENDED_RESERVE_BYTES;

/// What the loop may add to an observation after its tool returned it, kept
/// free under the inline bound so the largest observation a tool records,
/// a file read's, is still recorded inline: the line naming the processes a
/// tainted task's call stopped first, at most
/// [`oath_execution::background::MAX_RUNNING`] of them, which
/// comes to under 600 bytes.
const APPENDED_RESERVE_BYTES: usize = 1024;

const _: () = assert!(MAX_OBSERVATION_BYTES <= MAX_FILE_OBSERVATION_BYTES);
const _: () = assert!(
    MAX_FILE_OBSERVATION_BYTES + APPENDED_RESERVE_BYTES
        <= oath_core::event::MAX_INLINE_CONTENT_BYTES
);

/// What one dispatched tool call produced.
#[derive(Debug, Clone)]
pub struct ToolOutcome {
    /// The operation this call became.
    pub operation_id: OperationId,
    /// What kind of effect it was, for [`oath_core::operation::Operation::kind`].
    pub kind: String,
    /// How an interruption may be recovered.
    pub recovery_strategy: RecoveryStrategy,
    /// How the operation was left.
    pub status: OperationStatus,
    /// A bounded description of what happened, for the next context compilation.
    pub observation: String,
    /// A bounded description of what went wrong, when something did.
    pub error: Option<String>,
    /// Artifacts the result lives.
    pub artifacts: Vec<ArtifactId>,
    /// Whether authority refused the call.
    ///
    /// Distinct from an ordinary failure: a refusal is a
    /// [`oath_core::session::LoopOutcome::PolicyBlocked`] condition and a
    /// failure is not.
    pub denied: bool,
    /// The capability a principal must approve before the call can proceed,
    /// when that is why it did not.
    ///
    /// Not a refusal: "ask" apart from "no". A runtime that can wait holds the
    /// call and raises an approval for it rather than recording this outcome.
    pub approval_required: Option<(
        oath_core::capability::Capability,
        oath_core::ids::WorkspaceId,
        oath_core::capability::ResourceScope,
    )>,
    /// The names of machines on its person's own network it was asked to reach,
    /// whose addresses have to be found before the question can give them. Nothing
    /// was decided: a caller finds them ([`ToolCatalog::find`]) and prepares the
    /// call again.
    pub to_find: Vec<oath_core::egress::NetworkDestination>,
    /// The result as a structured value, for a Python host call: what the SDK
    /// returns to the code that called it. Never sent to the model.
    pub value: Option<serde_json::Value>,
    /// What kind of failure this was, as a Python host call reports it, when it
    /// failed.
    pub error_kind: Option<&'static str>,
    /// The files the result was sourced from, with the hash each read
    /// observed, so the fragment it becomes can be found stale.
    pub sources: Vec<oath_core::context::SourceFile>,
    /// The messages the call showed whole, read once it completes: a join's
    /// that ended it early.
    pub read_messages: Vec<oath_core::ids::AgentMessageId>,
    /// What the call changed in current state, committed with its
    /// `operation.completed` and only if it completed: a selection of a tool
    /// has no event of its own, and is the operation's record.
    pub state: Vec<oath_store::StateMutation>,
    /// The evidence authority its result carries when it is weaker than
    /// its tool's: a Python execution's, the weakest of what its calls
    /// returned, recorded on its `operation.completed`. `None` for every other
    /// call.
    pub evidence_authority: Option<oath_core::authority::EvidenceAuthority>,
    /// The images an `artifact.view` showed, to go with its result into the
    /// model's context. Held in memory alone: their bytes are the artifacts',
    /// never the record's.
    pub viewed: Vec<Arc<Viewed>>,
    /// What other models the call asked were paid: its turn's, as its own model's calls are.
    pub spent: Vec<oath_core::inference::Usage>,
    /// The taints its result carries into the calling task, committed with
    /// its `operation.completed` and only if it completed: a read from a
    /// private source, or a joined child's or remote task's result, or a
    /// published change set, of a tainted task.
    pub taints: Vec<crate::taint::Tainting>,
    /// Whether the call failed because its remote MCP server needs its
    /// person to sign in, or to consent to more: refused before it acted
    /// or never sent, so definite, and a model's call is then asked again
    /// once the person signs.
    pub needs_sign_in: bool,
}

impl ToolOutcome {
    /// The observation as an event payload's content reference.
    ///
    /// # Errors
    ///
    /// Returns [`oath_core::DomainError::TooLarge`] only if an observation's
    /// bound, [`MAX_OBSERVATION_BYTES`] or a file read's
    /// [`MAX_FILE_OBSERVATION_BYTES`], with what the loop may add after it,
    /// were ever raised above the event payload's own inline bound, which the
    /// constants are checked against when this crate is built; the observation
    /// is truncated to fit before this is called.
    pub fn content(&self) -> oath_core::DomainResult<ContentRef> {
        // Always inline. The observation is already bounded by its tool's
        // bound, so it fits; and a `ContentRef::Artifact`
        // would assert that the named artifact *holds* this content, which is
        // false when a tool produced several — an `exec` observation summarises
        // stdout and stderr, and neither artifact contains it. The artifacts are
        // declared on the event instead, where a reference to each can be
        // recorded rather than a claim about one.
        ContentRef::inline(&self.observation)
    }
}

/// The tools offered to the model, and the capabilities behind them.
#[derive(Debug)]
pub struct ToolCatalog {
    filesystem: Arc<dyn FilesystemCapability>,
    process: Arc<dyn ProcessCapability>,
    artifacts: Arc<dyn ArtifactCapability>,
    /// Where a process's full output is read back from, host side, so its
    /// observation is extracted from the whole and not its head.
    output: Option<Arc<dyn oath_store::artifact::ArtifactStore>>,
    /// History's authority and the ledger it reads. `history.mine` over what
    /// mining found, for the host's eval agent alone.
    mining: Option<(
        Arc<dyn oath_execution::capability::history::HistoryCapability>,
        Arc<crate::eval::mining::MiningSource>,
    )>,
    history: Option<(
        Arc<dyn oath_execution::capability::history::HistoryCapability>,
        crate::history_tools::History,
    )>,
    /// What oath is and how it is set up here, for a session's own agent.
    about: Option<(
        Arc<dyn oath_execution::capability::settings::SettingsCapability>,
        crate::about_oath::AboutOath,
    )>,
    /// Memory's authority and its host, when the host keeps memory.
    memory: Option<(
        Arc<dyn oath_execution::capability::memory::MemoryCapability>,
        crate::memory::MemoryHost,
    )>,
    /// The child this catalogue is for, if it is a child's: its view's mode
    /// decides what it is offered. A child is never offered `process.*`, and is
    /// offered `patch` only in an `OVERLAY_RW` view and `exec` only in that or
    /// an `EPHEMERAL` one. The broker refuses what its grants do not cover
    /// whatever is offered; offering more would only invite a refusal.
    child: Option<oath_core::workspace::WorkspaceMode>,
    /// What reads a file from outside for this host, where it has a sandbox to read
    /// one in.
    files: Option<Arc<crate::files::Files>>,
    /// The overlay an implementer works in and the service that makes its
    /// change set, when this is an implementer's catalogue: its task's
    /// completion finalizes the overlay.
    overlay: Option<(
        Arc<oath_execution::isolation::WorkspaceService>,
        oath_core::ids::WorkspaceId,
    )>,
    /// Working memory's authority and its host.
    notes: Option<(
        Arc<dyn oath_execution::capability::memory::MemoryCapability>,
        crate::working_memory::WorkingMemory,
    )>,
    /// Delegation's authority and the host that admits children, when this
    /// agent may have them.
    agents: Option<(
        Arc<dyn oath_execution::capability::agents::AgentsCapability>,
        crate::agents::AgentHost,
    )>,
    /// The catalog's and skills' authority, and the host's extensions: the
    /// root agent's whole catalog, or of a child's, what its delegation handed
    /// it.
    extensions: Option<(
        Arc<dyn oath_execution::capability::integration::IntegrationCapability>,
        crate::extensions::ExtensionHost,
    )>,
    /// Messaging's authority and its host, when this agent has a parent or
    /// may have children.
    messages: Option<(
        Arc<dyn oath_execution::capability::agents::AgentsCapability>,
        crate::messages::Messages,
    )>,
    /// The agent program this catalogue's calls are made for, if they are
    /// one's ([`crate::program_calls`]), and what may let it search.
    program: Option<(
        Arc<dyn oath_execution::capability::integration::IntegrationCapability>,
        oath_core::ids::ExtensionId,
    )>,
    /// The authority of searching the web, and who searches it for this host.
    web: Option<(
        Arc<dyn oath_execution::capability::web::WebCapability>,
        crate::searching::Searcher,
    )>,
    /// The authority of working a browser, and this agent's.
    browser: Option<(
        Arc<dyn oath_execution::capability::browser::BrowserCapability>,
        crate::browsers::AgentsBrowser,
    )>,
    /// The authority of giving a task to an agent program, and the host that
    /// runs them, when this agent may.
    programs: Option<(
        Arc<dyn oath_execution::capability::integration::IntegrationCapability>,
        crate::session::InProcessSessionRuntime,
    )>,
}

/// Which workers other than its own children an agent has: what its tools say
/// of them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OtherWorkers {
    /// Remote agents, which other hosts run.
    pub remote: bool,
    /// Agent programs, which this host runs.
    pub programs: bool,
}

/// Ends a command its model was told is still running: carried out by the loop, which holds it.
pub(crate) const EXEC_END: &str = "exec.end";

/// The tool that waits for a command that runs on, which the loop carries out too.
pub(crate) const EXEC_WAIT: &str = "exec.wait";

/// An agent program's request to search the web itself while it works: no
/// model's tool, and refused in any catalogue but a program's.
pub(crate) const PROGRAM_SEARCH: &str = "program.search";

impl ToolOutcome {
    /// What the call of a command that runs on stands for in its answer: something done, whose
    /// outcome is recorded when it comes.
    pub(crate) fn goes_on(
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
    ) -> Self {
        Self {
            operation_id,
            kind: call.name.clone(),
            recovery_strategy: RecoveryStrategy::NonIdempotentAmbiguous,
            status: OperationStatus::Completed,
            observation: operation_id.to_string(),
            error: None,
            artifacts: Vec::new(),
            denied: false,
            approval_required: None,
            value: None,
            error_kind: None,
            sources: Vec::new(),
            read_messages: Vec::new(),
            state: Vec::new(),
            evidence_authority: None,
            viewed: Vec::new(),
            spent: Vec::new(),
            taints: Vec::new(),
            needs_sign_in: false,
            to_find: Vec::new(),
        }
    }

    /// A call the host did not begin, for `why`, which is all it came to.
    pub(crate) fn not_begun(
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        why: String,
    ) -> Self {
        Self {
            status: OperationStatus::Failed,
            error: Some(truncate(&why)),
            observation: truncate(&why),
            error_kind: Some("failed"),
            ..Self::goes_on(operation_id, call)
        }
    }
}

impl ToolCatalog {
    /// A catalogue over `filesystem`, `process` and `artifacts`.
    #[must_use]
    pub fn new(
        filesystem: Arc<dyn FilesystemCapability>,
        process: Arc<dyn ProcessCapability>,
        artifacts: Arc<dyn ArtifactCapability>,
    ) -> Self {
        Self {
            filesystem,
            process,
            artifacts,
            output: None,
            history: None,
            about: None,
            mining: None,
            memory: None,
            notes: None,
            agents: None,
            messages: None,
            extensions: None,
            child: None,
            files: None,
            overlay: None,
            program: None,
            web: None,
            browser: None,
            programs: None,
        }
    }

    /// The same catalogue, with `agents.delegate_program`, authorized by
    /// `capability` and given to `host` to run.
    #[must_use]
    pub(crate) fn with_programs(
        mut self,
        capability: Arc<dyn oath_execution::capability::integration::IntegrationCapability>,
        host: crate::session::InProcessSessionRuntime,
    ) -> Self {
        self.programs = Some((capability, host));
        self
    }

    /// The same catalogue, for what the agent program `integration_id` has
    /// this host do for it, its searching authorized by `capability`.
    #[must_use]
    pub(crate) fn for_program(
        mut self,
        capability: Arc<dyn oath_execution::capability::integration::IntegrationCapability>,
        integration_id: oath_core::ids::ExtensionId,
    ) -> Self {
        self.program = Some((capability, integration_id));
        self
    }

    /// The same catalogue, for an implementer whose task's completion makes
    /// its overlay `view` into a change set with `workspaces`.
    #[must_use]
    pub fn with_overlay(
        mut self,
        workspaces: Arc<oath_execution::isolation::WorkspaceService>,
        view: oath_core::ids::WorkspaceId,
    ) -> Self {
        self.overlay = Some((workspaces, view));
        self
    }

    /// The overlay this catalogue's agent works in, if it is an
    /// implementer's.
    #[must_use]
    pub fn overlay(
        &self,
    ) -> Option<&(
        Arc<oath_execution::isolation::WorkspaceService>,
        oath_core::ids::WorkspaceId,
    )> {
        self.overlay.as_ref()
    }

    /// The same catalogue, for a child working in a view of `mode`.
    #[must_use]
    pub const fn for_child(mut self, mode: oath_core::workspace::WorkspaceMode) -> Self {
        self.child = Some(mode);
        self
    }

    /// The direct tools this catalogue offers: every one, or for a child what
    /// its view's mode allows.
    #[must_use]
    pub fn offered_descriptors(&self) -> Vec<ToolDescriptor> {
        let all = Self::descriptors();
        let Some(mode) = self.child else {
            return all;
        };
        all.into_iter()
            .filter(|tool| child_offered(mode, &tool.name))
            .collect()
    }

    /// The same catalogue, with `memory.note`, authorized by `capability` and
    /// kept by `notes`.
    #[must_use]
    pub fn with_notes(
        mut self,
        capability: Arc<dyn oath_execution::capability::memory::MemoryCapability>,
        notes: crate::working_memory::WorkingMemory,
    ) -> Self {
        self.notes = Some((capability, notes));
        self
    }

    /// Read a file a child's contract offers it, through the child's own
    /// authority and its own view: what it may not read is not read for it.
    ///
    /// # Errors
    ///
    /// As [`FilesystemCapability::read`].
    pub async fn read_offered(
        &self,
        context: &CapabilityContext,
        path: &str,
    ) -> Result<oath_execution::capability::filesystem::FileContent, CapabilityError> {
        self.filesystem
            .read(
                context,
                &oath_execution::capability::filesystem::ReadRequest {
                    path: path.to_owned(),
                    first_line: None,
                    last_line: None,
                },
            )
            .await
    }

    /// Whether this catalogue offers `memory.note`.
    #[must_use]
    pub const fn offers_notes(&self) -> bool {
        self.notes.is_some()
    }

    /// `memory.note`'s descriptor.
    #[must_use]
    pub fn note_descriptor() -> ToolDescriptor {
        ToolDescriptor {
            name: "memory.note".into(),
            description: "Keep a tentative, private note in your own working memory: a \
                          hypothesis, a cue, a file or symbol to keep in mind, a to-do, a \
                          possible blocker. You see your notes in every later context while your \
                          task lasts; no one else does, nothing treats them as true, and they \
                          end with your task. Pass `expire` with a note's id to drop it. What \
                          others must rely on belongs in task.update or memory.propose."
                .into(),
            input_schema: serde_json::json!({
                "type": "object", "additionalProperties": false,
                "properties": {
                    "kind": { "type": "string", "enum": [
                        "TENTATIVE_HYPOTHESIS", "PRIVATE_NOTE", "RECALL_CUE", "ATTENTION_FILE",
                        "ATTENTION_SYMBOL", "PRIVATE_TODO", "TENTATIVE_BLOCKER", "TASK_STATE_REF"
                    ] },
                    "content": { "type": "string", "maxLength": oath_core::memory::MAX_NOTE_BYTES },
                    "priority": { "type": "number", "minimum": 0, "maximum": 1 },
                    "source_ref": { "type": "string" },
                    "expire": { "type": "string", "description": "A note of yours to drop." }
                }
            }),
        }
    }

    /// The same catalogue, with `agents.delegate`, authorized by `capability`
    /// and admitted by `host`.
    #[must_use]
    pub fn with_agents(
        mut self,
        capability: Arc<dyn oath_execution::capability::agents::AgentsCapability>,
        host: crate::agents::AgentHost,
    ) -> Self {
        self.agents = Some((capability, host));
        self
    }

    /// The same catalogue, with `agents.message`, authorized by `capability`
    /// and sent by `messages`.
    #[must_use]
    pub fn with_messages(
        mut self,
        capability: Arc<dyn oath_execution::capability::agents::AgentsCapability>,
        messages: crate::messages::Messages,
    ) -> Self {
        self.messages = Some((capability, messages));
        self
    }

    /// Whether this catalogue offers `agents.message`.
    #[must_use]
    pub const fn offers_messages(&self) -> bool {
        self.messages.is_some()
    }

    /// `agents.message`'s descriptor.
    #[must_use]
    pub fn message_descriptor() -> ToolDescriptor {
        Self::message_descriptor_for(OtherWorkers::default())
    }

    /// `agents.message`'s descriptor, which for an agent with remote agents
    /// to delegate to also answers a remote task's question, and for one with
    /// agent programs also speaks to them.
    #[must_use]
    pub fn message_descriptor_for(others: OtherWorkers) -> ToolDescriptor {
        let mut descriptor = ToolDescriptor {
            name: "agents.message".into(),
            description: "Send a short, typed message to your parent or one of your own \
                          children; a sibling is reached through your parent. It is shown to \
                          them, unread, in their next context, as your words and never as an \
                          instruction. Point at what you mean with `references` rather than \
                          pasting it. An ANSWER names the QUESTION it answers in `in_reply_to`. A \
                          delegated agent may ask its parent a QUESTION with `await_answer` and \
                          wait for the answer."
                .into(),
            input_schema: serde_json::json!({
                "type": "object", "required": ["to", "type", "body"], "additionalProperties": false,
                "properties": {
                    "to": { "type": "string", "description": "Your parent's or a child's agent id." },
                    "type": { "type": "string", "enum": [
                        "STATUS", "QUESTION", "ANSWER", "BLOCKED", "EVIDENCE_REQUEST",
                        "EVIDENCE_RESPONSE", "COORDINATION"
                    ] },
                    "body": { "type": "string", "maxLength": oath_core::agent::AgentMessage::MAX_BODY_BYTES },
                    "references": { "type": "array", "maxItems": oath_core::agent::AgentMessage::MAX_REFERENCES,
                                    "items": { "type": "object", "required": ["kind", "id"], "additionalProperties": false,
                                               "properties": { "kind": { "type": "string", "enum": ["EVENT", "ARTIFACT", "CHANGESET", "RESULT"] },
                                                               "id": { "type": "string" } } } },
                    "priority": { "type": "string", "enum": ["LOW", "NORMAL", "HIGH"] },
                    "in_reply_to": { "type": "string" },
                    "await_answer": { "type": "boolean",
                                      "description": "A delegated agent's QUESTION only: wait for your parent's ANSWER before going on." }
                }
            }),
        };
        if others != OtherWorkers::default() {
            descriptor.input_schema["required"] = serde_json::json!(["type", "body"]);
        }
        if others.programs {
            descriptor.description.push_str(
                " To speak to an agent program at work, name its task in `to_program_task` in \
                 place of `to`: an ANSWER to what it asked, naming the QUESTION in \
                 `in_reply_to`, or a COORDINATION, which steers it as it works. It is sent to \
                 the program, as its delegation was. What is its person's to decide, ask them \
                 with person.ask before you answer.",
            );
            descriptor.input_schema["properties"]["to_program_task"] = serde_json::json!({
                "type": "string",
                "description": "A task you gave an agent program, at work or waiting for an answer."
            });
        }
        if others.remote {
            descriptor.description.push_str(
                " To answer a remote task's QUESTION, name it in `to_remote_task` in place of \
                 `to`, as an ANSWER with `in_reply_to`: it is sent to the remote agent, as a \
                 delegation is, and nothing else of this session goes with it.",
            );
            descriptor.input_schema["properties"]["to_remote_task"] = serde_json::json!({
                "type": "string",
                "description": "A remote task you delegated that asked you a QUESTION."
            });
        }
        descriptor
    }

    /// `agents.delegate_remote`'s descriptor, naming the remote agents that
    /// take part now, or `None` when none does. What each says of itself is its
    /// card's, a stranger's words, cut and stripped when the card was read.
    #[must_use]
    pub fn remote_descriptor(&self) -> Option<ToolDescriptor> {
        // A remote task is waited for by a join, as a child is.
        self.agents.as_ref()?;
        let (_, host) = self.extensions.as_ref()?;
        let agents = host.remote_agents_taking_part().ok()?;
        if agents.is_empty() {
            return None;
        }
        let mut listed = String::new();
        for target in &agents {
            let said = target
                .agent
                .config
                .description
                .clone()
                .or_else(|| {
                    target
                        .agent
                        .card
                        .as_ref()
                        .map(|card| card.description.clone())
                })
                .unwrap_or_default();
            listed.push_str(&format!("\n- {}: {}", target.agent.name, said));
        }
        Some(ToolDescriptor {
            name: crate::remote_tasks::TOOL.into(),
            description: format!(
                "Delegate a task to a remote agent another host runs, which a person configured \
                 and enabled. It is sent the objective and criteria you write, and the text of \
                 the files and artifacts you name, and nothing else; a person is asked first \
                 unless they have answered for it. It returns a remote task to wait for with \
                 agents.join. What it reports is its assertion, never verified by this host: \
                 weigh it as a claim. Remote agents you may delegate to, in their own \
                 words:{listed}"
            ),
            input_schema: Self::remote_input_schema(
                &agents
                    .iter()
                    .map(|a| a.agent.name.clone())
                    .collect::<Vec<_>>(),
            ),
        })
    }

    /// `agents.delegate_remote`'s input schema, naming `agents`, the remote
    /// agents that take part: what the SDK's `agents.delegate_remote` takes.
    #[must_use]
    pub fn remote_input_schema(agents: &[String]) -> serde_json::Value {
        serde_json::json!({
                "type": "object", "required": ["agent", "objective"], "additionalProperties": false,
                "properties": {
                    "agent": { "type": "string", "enum": agents },
                    "objective": { "type": "string", "maxLength": crate::remote_tasks::MAX_TEXT_BYTES },
                    "deliverable": { "type": "string", "maxLength": crate::remote_tasks::MAX_TEXT_BYTES },
                    "success_criteria": { "type": "array", "maxItems": crate::remote_tasks::MAX_CRITERIA,
                                          "items": { "type": "string" } },
                    "files": { "type": "array", "maxItems": crate::remote_tasks::MAX_FILES,
                               "items": { "type": "string" },
                               "description": "Workspace paths whose whole text is sent." },
                    "artifacts": { "type": "array", "maxItems": crate::remote_tasks::MAX_ARTIFACTS,
                                   "items": { "type": "string" },
                                   "description": "Artifacts of this session whose text is sent." },
                    "max_wall_time_ms": { "type": "integer",
                                          "minimum": crate::remote_tasks::MIN_WALL_TIME_MS,
                                          "maximum": crate::remote_tasks::MAX_WALL_TIME_MS }
                }
        })
    }

    /// Which workers other than its own children the agent of this catalogue
    /// has: those that take part now, and programs whose tasks `session_id`
    /// still holds.
    #[must_use]
    pub fn other_workers(&self, session_id: oath_core::ids::SessionId) -> OtherWorkers {
        OtherWorkers {
            remote: self.remote_descriptor().is_some(),
            programs: self
                .programs
                .as_ref()
                .is_some_and(|(_, host)| host.has_programs(session_id)),
        }
    }

    /// `agents.delegate_program`'s descriptor, naming the agent programs that
    /// take part now and what each was last seen to offer, or `None` when none
    /// does.
    #[must_use]
    pub fn program_descriptor(&self) -> Option<ToolDescriptor> {
        // One is waited for by a join, as a child is.
        self.agents.as_ref()?;
        let (_, host) = self.programs.as_ref()?;
        let programs = host.programs_taking_part().ok()?;
        if programs.is_empty() {
            return None;
        }
        let mut listed = String::new();
        for (target, offers) in &programs {
            let config = &target.agent.config;
            listed.push_str(&format!("\n- {}", target.agent.name));
            if let Some(said) = &config.description {
                listed.push_str(&format!(": {said}"));
            }
            listed.push_str(if config.commands {
                ". It runs commands, but as an explorer"
            } else {
                ". It runs no commands, so it is no verifier"
            });
            listed.push_str(&format!(
                ", and works at most {} minutes on a task.",
                config.wall_time_minutes
            ));
            if let Some(model) = &config.model {
                listed.push_str(&format!(" Its model is {model}."));
            } else if !offers.models.is_empty() {
                listed.push_str(&format!(" Models: {}.", offers.models.join(", ")));
            }
            if !offers.efforts.is_empty() {
                listed.push_str(&format!(" Efforts: {}.", offers.efforts.join(", ")));
            }
        }
        Some(ToolDescriptor {
            name: crate::program_tasks::TOOL.into(),
            description: format!(
                "Give a task to an agent program that runs on this machine beside you, on its \
                 person's own plan with its vendor, which a person configured and enabled. It is \
                 a worker as your children are, with its own model: an explorer reads, an \
                 implementer changes files in a view of its own and hands back a change set, a \
                 verifier checks one change set you hand it in `inputs`. It starts at once and \
                 works while you go on; it may ask you things, and you may steer it, with \
                 agents.message. Its report is its assertion, which this host has not verified; \
                 what it changed, this host reads itself. To have an ended task put right, \
                 delegate again with `continues`: it goes on in the same conversation and files. \
                 What it is told and reads goes to its vendor; a person is asked first unless \
                 they have answered for it. Programs you may give a task to:{listed}"
            ),
            input_schema: Self::program_input_schema(
                &programs
                    .iter()
                    .map(|(target, _)| target.agent.name.clone())
                    .collect::<Vec<_>>(),
            ),
        })
    }

    /// `agents.delegate_program`'s input schema, naming `programs`, the agent
    /// programs that take part: what the SDK's `agents.delegate_program` takes.
    #[must_use]
    pub fn program_input_schema(programs: &[String]) -> serde_json::Value {
        use crate::program_tasks as tasks;
        let text = serde_json::json!({ "type": "string", "maxLength": tasks::MAX_TEXT_BYTES });
        serde_json::json!({
            "type": "object", "required": ["objective"], "additionalProperties": false,
            "properties": {
                "program": { "type": "string", "enum": programs },
                "role": { "type": "string", "enum": ["explorer", "implementer", "verifier"] },
                "objective": text,
                "deliverable": text,
                "success_criteria": { "type": "array", "maxItems": tasks::MAX_CRITERIA,
                                      "items": { "type": "string" } },
                "constraints": { "type": "array", "items": { "type": "string" },
                                 "description": "Ids of this task's active constraints to bind it by." },
                "files": { "type": "array", "maxItems": tasks::MAX_NAMED,
                           "items": { "type": "string" },
                           "description": "Workspace paths to start it from; a picture or a PDF is shown to it." },
                "artifacts": { "type": "array", "maxItems": tasks::MAX_NAMED,
                               "items": { "type": "string" },
                               "description": "Artifacts of this session to show it." },
                "inputs": { "type": "array",
                            "description": "What it is handed of your ended workers': a RESULT, told, or a CHANGESET, laid in its files. A verifier is handed exactly one change set.",
                            "items": { "type": "object", "required": ["kind", "id"], "additionalProperties": false,
                                       "properties": { "kind": { "type": "string", "enum": ["RESULT", "CHANGESET"] },
                                                       "id": { "type": "string" } } } },
                "result_schema": { "type": "object",
                                   "description": "JSON Schema for task-specific fields it returns under `details`. Not for a verifier." },
                "skills": { "type": "array", "items": { "type": "string" },
                            "maxItems": oath_core::task::MAX_HANDED_SKILLS,
                            "description": "Declarative skills from your catalog to hand it, by name." },
                "tools": { "type": "array", "items": { "type": "string" },
                           "description": "MCP tools and executable skill exports to hand it, by local name; its calls are asked about as yours are." },
                "model": { "type": "string", "description": "One of its models; its own choice if left out." },
                "effort": { "type": "string", "description": "One of its efforts; its own choice if left out." },
                "budget": {
                    "type": "object", "additionalProperties": false,
                    "description": "Limits, only where you want them: at one it finishes and is paused, its work kept.",
                    "properties": {
                        "max_wall_time_ms": { "type": "integer", "minimum": tasks::MIN_WALL_TIME_MS },
                        "max_tokens": { "type": "integer", "minimum": 1 },
                        "max_plan_percent": { "type": "integer", "minimum": 1, "maximum": 100,
                                              "description": "The share of a quota window of its plan's." },
                        "max_past_plan_tokens": { "type": "integer", "minimum": 1 },
                        "max_cost": { "type": "string",
                                      "description": "For one that says what it costs: an amount and its currency, `1.00 USD`." }
                    }
                },
                "continues": { "type": "string",
                               "description": "An ended task of yours to go on from, in place of `program` and `role`: say in `objective` what to put right." }
            }
        })
    }

    /// Of `targets`, the children whose result is not yet recorded.
    ///
    /// # Errors
    ///
    /// Returns the store's error, or [`CapabilityError::UnsupportedOperation`]
    /// where the catalogue offers no delegation.
    pub fn pending_children(
        &self,
        targets: &crate::agents::JoinTargets,
    ) -> Result<crate::agents::JoinTargets, CapabilityError> {
        match &self.agents {
            Some((_, host)) => host.pending(targets),
            None => Err(CapabilityError::UnsupportedOperation {
                detail: "this agent has no children to join".to_owned(),
            }),
        }
    }

    /// Whether a prepared `process.wait` must wait: every process it names
    /// is the caller's and none has ended. False for any other call, and for a
    /// wait that cannot be answered, which then runs and says why: another
    /// agent's process is not found.
    #[must_use]
    pub fn waits_for_processes(&self, prepared: &PreparedCall) -> bool {
        prepared.waited_processes().is_some_and(|process_ids| {
            self.process
                .any_ended(&prepared.authorization, process_ids)
                .is_ok_and(|ended| !ended)
        })
    }

    /// End each process `owner` started that still runs holding network
    /// `task_id`'s private-data taint did not answer, its own grants revoked
    /// first, and return those ended. The turn calls it once the task is tainted,
    /// before a call runs, and before a result that taints it is read.
    ///
    /// A process's destinations are fixed at its launch, so a network
    /// granted before the taint would carry out whatever reached the
    /// process after it, through `process.stdin` or the workspace it reads, though a
    /// launch now would be asked on the taint's account. It is ended, as a local
    /// server whose grant no longer answers is, and starting it again asks; asking
    /// at each `process.stdin` instead would leave the workspace's way in open.
    pub async fn end_networks_before_taint(
        &self,
        task_id: oath_core::ids::TaskId,
        owner: oath_execution::background::Starter,
    ) -> Vec<oath_core::ids::ProcessId> {
        self.process.end_networks_before_taint(task_id, owner).await
    }

    /// Whether a prepared call to a remote MCP server needs its person to
    /// sign in, or to consent to more, before anything of it is sent: the turn
    /// then holds it `REQUESTED`. `None` for any other call.
    pub async fn sign_in_need(
        &self,
        prepared: &PreparedCall,
    ) -> Option<crate::extensions::SignInNeed> {
        let PreparedRequest::Mcp(call) = &prepared.request else {
            return None;
        };
        let (_, host) = self.extensions.as_ref()?;
        host.sign_in_need(prepared.authorization.context(), call)
            .await
    }

    /// Whether this catalogue is a child's, which is never offered
    /// `person.ask`: a child asks its parent.
    #[must_use]
    pub const fn is_childs(&self) -> bool {
        self.child.is_some()
    }

    /// The host that admits and ends this agent's children, if it may have
    /// any.
    #[must_use]
    pub fn agent_host(&self) -> Option<&crate::agents::AgentHost> {
        self.agents.as_ref().map(|(_, host)| host)
    }

    /// Whether this catalogue offers delegation.
    #[must_use]
    pub const fn offers_agents(&self) -> bool {
        self.agents.is_some()
    }

    /// `agents.delegate`'s descriptor.
    #[must_use]
    pub fn agent_descriptors() -> Vec<ToolDescriptor> {
        vec![
            ToolDescriptor {
                name: "agents.delegate".into(),
                description: "Hand a typed task to a child agent with its own context and budget, \
                          which reports a structured result. `explorer` reads a snapshot of the \
                          workspace; `implementer` changes files in its own overlay, builds and \
                          tests there, and hands back a change set; nothing it does reaches the \
                          workspace until the change set is verified and published. `verifier` \
                          checks one change set, handed to it in `inputs`, in a copy of the \
                          workspace with the change set applied, and gives a PASS or FAIL \
                          verdict; a pass is what lets a change set be published. Returns the \
                          child's id at once; wait for its result with agents.join."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object", "required": ["profile", "objective"], "additionalProperties": false,
                    "properties": {
                        "profile": { "type": "string",
                                     "enum": [crate::agents::EXPLORER, crate::agents::IMPLEMENTER,
                                              crate::agents::VERIFIER] },
                        "objective": { "type": "string" },
                        "deliverable": { "type": "string" },
                        "success_criteria": { "type": "array", "items": { "type": "string" } },
                        "constraints": { "type": "array", "items": { "type": "string" },
                                         "description": "Ids of this task's active constraints to bind the child by." },
                        "files": { "type": "array", "items": { "type": "string" },
                                   "description": "Workspace paths to offer the child: text is given to it, and a picture, a document or a recording is looked at for it." },
                        "artifacts": { "type": "array", "items": { "type": "string" },
                                       "description": "Artifacts to offer the child, a picture or a document among them looked at for it." },
                        "unseen": { "type": "boolean",
                                    "description": "Hand it a picture or a recording that no model it could run on sees or hears, for work on the file that needs neither." },
                        "capabilities": { "type": "array", "items": { "type": "string" },
                                          "description": "Defaults to the profile's ceiling." },
                        "budget": {
                            "type": "object", "additionalProperties": false,
                            "properties": {
                                "max_calls": { "type": "integer", "minimum": 1 },
                                "max_tool_calls": { "type": "integer", "minimum": 0 },
                                "max_input_tokens": { "type": "integer", "minimum": 0 },
                                "max_output_tokens": { "type": "integer", "minimum": 0 },
                                "max_wall_time_ms": { "type": "integer", "minimum": 1 }
                            }
                        },
                        "result_schema": { "type": "object",
                                           "description": "JSON Schema for task-specific fields the child returns under `details`. Not for a verifier, whose verdict and checks are its details." },
                        "inputs": { "type": "array",
                                    "description": "What this child is handed from your ended children: their results and the change sets they made. A verifier is handed exactly one change set to verify.",
                                    "items": { "type": "object", "required": ["kind", "id"], "additionalProperties": false,
                                               "properties": { "kind": { "type": "string", "enum": ["RESULT", "CHANGESET"] },
                                                               "id": { "type": "string" } } } },
                        "sibling_reasoning": { "type": "string", "enum": ["HIDDEN", "SUMMARY", "FULL"],
                                               "description": "How much of a handed-on result's reasoning the child sees: HIDDEN shows only what its commands printed and the change sets it made, SUMMARY adds its summary, FULL its whole result. The default is SUMMARY; a verifier sees only HIDDEN." },
                        "skills": { "type": "array", "items": { "type": "string" },
                                    "maxItems": oath_core::task::MAX_HANDED_SKILLS,
                                    "description": "Declarative skills from your catalog to hand the child, by name: each is active in it from its first call. It has no catalog of its own." },
                        "tools": { "type": "array", "items": { "type": "string" },
                                   "description": "MCP tools and executable skill exports to hand the child, by local name (mcp.<integration>.<tool>, skill.<skill>.<export>): each is offered to it as if selected, and its calls are asked about as yours are. An explorer or a verifier is handed read tools alone; a local server that mounts your workspace is never handed." }
                    }
                }),
            },
            ToolDescriptor {
                name: "changeset.publish".into(),
                description: "Publish a change set one of your children made into your workspace. \
                          Only a change set a verifier has passed, for the workspace as it is now, \
                          publishes; the person is asked first unless they have said always. A \
                          change set the workspace has moved under ends CONFLICTED, naming the \
                          paths."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object", "required": ["changeset_id"], "additionalProperties": false,
                    "properties": { "changeset_id": { "type": "string" } }
                }),
            },
            ToolDescriptor {
                name: "agents.cancel".into(),
                description: "Cancel one of your children that has not run yet. It ends with a \
                          CANCELLED result, which agents.join returns."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object", "required": ["agent_id"], "additionalProperties": false,
                    "properties": { "agent_id": { "type": "string" } }
                }),
            },
            ToolDescriptor {
                name: "agents.restart".into(),
                description: "Restart one of your children that ended LOST, its host having \
                          stopped while it worked, as a new child with the lost one's task \
                          copied whole: the same profile, objective, constraints, files, \
                          capabilities and result schema, a fresh view of your workspace as it \
                          is now, and the lost child's budget if you have that much left. \
                          Nothing the lost child noted carries over. A chain of losses is \
                          restarted at most twice. Wait for the new child with agents.join."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object", "required": ["agent_id"], "additionalProperties": false,
                    "properties": { "agent_id": { "type": "string",
                                                  "description": "The LOST child to restart." } }
                }),
            },
            ToolDescriptor {
                name: "agents.join".into(),
                description: "Wait for children to end and read their results: the named ones, or \
                          every child still running when none are named. The turn waits, \
                          holding nothing, until they end, or until one of them asks you a \
                          QUESTION or says it is BLOCKED: then it returns at once with their \
                          messages, the results so far and which are still running, and they \
                          pause until you join again. Answer with agents.message."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object", "additionalProperties": false,
                    "properties": {
                        "agent_ids": { "type": "array", "items": { "type": "string" } }
                    }
                }),
            },
        ]
    }

    /// The agent tools' descriptors, whose join for an agent with remote
    /// agents to delegate to also waits for remote tasks, and which for one with
    /// agent programs also wait for, end and take up their tasks.
    #[must_use]
    pub fn agent_descriptors_for(others: OtherWorkers) -> Vec<ToolDescriptor> {
        let mut descriptors = Self::agent_descriptors();
        for descriptor in &mut descriptors {
            if others.programs {
                descriptor_for_programs(descriptor);
            }
            if others.remote && descriptor.name == "agents.join" {
                {
                    descriptor.description.push_str(
                        " It waits for the remote tasks you delegated as for children: name \
                         them in `remote_task_ids`, or name nothing to wait for every one still \
                         followed. A remote task's QUESTION ends it early as a child's does.",
                    );
                    descriptor.input_schema["properties"]["remote_task_ids"] =
                        serde_json::json!({ "type": "array", "items": { "type": "string" } });
                }
            }
        }
        descriptors
    }

    /// The same catalogue, with the `history.*` tools, authorized by
    /// `capability` and reading `history`.
    #[must_use]
    pub fn with_history(
        mut self,
        capability: Arc<dyn oath_execution::capability::history::HistoryCapability>,
        history: crate::history_tools::History,
    ) -> Self {
        self.history = Some((capability, history));
        self
    }

    /// The same catalogue, with `oath`, authorized by `capability` and reading
    /// `about`.
    #[must_use]
    pub fn with_about(
        mut self,
        capability: Arc<dyn oath_execution::capability::settings::SettingsCapability>,
        about: crate::about_oath::AboutOath,
    ) -> Self {
        self.about = Some((capability, about));
        self
    }

    /// Whether this catalogue offers `oath`.
    #[must_use]
    pub const fn offers_about(&self) -> bool {
        self.about.is_some()
    }

    /// The same catalogue, with `integrations.search_tools` and
    /// `skills.activate`, authorized by `capability` over `host`'s
    /// extensions.
    #[must_use]
    pub fn with_extensions(
        mut self,
        capability: Arc<dyn oath_execution::capability::integration::IntegrationCapability>,
        host: crate::extensions::ExtensionHost,
    ) -> Self {
        self.extensions = Some((capability, host));
        self
    }

    /// How an interruption to a call of `tool` with `arguments` may be
    /// recovered: `recovery_for_call`'s answer, except for an MCP tool,
    /// whose classification decides.
    #[must_use]
    pub fn recovery_of(&self, tool: &str, arguments: &str) -> RecoveryStrategy {
        match &self.extensions {
            Some((_, host)) if tool.starts_with("mcp.") => host.recovery_of(tool),
            Some((_, host)) if tool.starts_with("skill.") => host.skill_recovery_of(tool),
            _ => recovery_for_call(tool, arguments),
        }
    }

    /// The host's extensions, when this catalogue offers them.
    #[must_use]
    pub fn extensions(&self) -> Option<&crate::extensions::ExtensionHost> {
        self.extensions.as_ref().map(|(_, host)| host)
    }

    /// Whether this catalogue offers the `history.*` tools.
    #[must_use]
    pub const fn offers_history(&self) -> bool {
        self.history.is_some()
    }

    /// The same catalogue, with `history.mine` over `source`, authorized by
    /// `capability`: the host's eval agent's, and no one else's.
    #[must_use]
    pub(crate) fn with_mining(
        mut self,
        capability: Arc<dyn oath_execution::capability::history::HistoryCapability>,
        source: Arc<crate::eval::mining::MiningSource>,
    ) -> Self {
        self.mining = Some((capability, source));
        self
    }

    /// What looks like it holds a secret in this catalogue's workspace.
    pub(crate) fn secret_rules(&self) -> Arc<oath_execution::secret_paths::SecretRules> {
        self.filesystem.secret_rules()
    }

    /// The same catalogue, with `web.search`, authorized by `capability` and answered by
    /// whoever `searcher` finds.
    pub(crate) fn with_web(
        mut self,
        capability: Arc<dyn oath_execution::capability::web::WebCapability>,
        searcher: crate::searching::Searcher,
    ) -> Self {
        self.web = Some((capability, searcher));
        self
    }

    /// The same catalogue, with `browser`, authorized by `capability` and worked by `browser`.
    pub(crate) fn with_browser(
        mut self,
        capability: Arc<dyn oath_execution::capability::browser::BrowserCapability>,
        browsers: crate::browsers::Browsers,
        loopback: crate::browsers::Loopback,
        root: std::path::PathBuf,
        runs_commands: bool,
    ) -> Self {
        let filesystem = Arc::clone(&self.filesystem);
        self.browser = Some((
            capability,
            crate::browsers::AgentsBrowser {
                browsers,
                root,
                loopback,
                filesystem,
                runs_commands,
            },
        ));
        self
    }

    /// `browser` as a model is told of it, where there is one to run: to open pages and read
    /// them alone, for one that changes nothing.
    pub(crate) fn browser_descriptor(&self) -> Option<ToolDescriptor> {
        use oath_core::workspace::WorkspaceMode as Mode;
        self.browser_descriptor_for(self.child != Some(Mode::SnapshotRo))
    }

    /// As [`Self::browser_descriptor`], for one that works pages where it `acts`.
    pub(crate) fn browser_descriptor_for(&self, acts: bool) -> Option<ToolDescriptor> {
        self.browser
            .as_ref()
            .filter(|(_, browser)| browser.is_there())
            .map(|(_, browser)| {
                use crate::browsers::{Caller, Loopback};
                let caller = match (&browser.loopback, &self.child) {
                    (Loopback::Program(_), _) => Caller::Program,
                    (_, Some(_)) => Caller::Child,
                    (_, None) => Caller::Main,
                };
                crate::browsers::descriptor(acts, &browser.browsers.signed_in_to(), caller)
            })
    }

    /// The other sites the browser `arguments` ask for may be sent on to, signed in as its person.
    pub(crate) fn signed_in_through(&self, arguments: &str) -> Vec<String> {
        let site = crate::browsers::as_them_at(arguments);
        (site.as_deref())
            .zip(self.browser.as_ref())
            .map(|(site, (_, browser))| browser.browsers.signed_in_through(site))
            .unwrap_or_default()
    }

    /// End this agent's browser, its work over.
    pub(crate) async fn end_browser(&self, context: &CapabilityContext) {
        if let Some((_, browser)) = &self.browser {
            browser.end(context).await;
        }
    }

    fn browser(
        &self,
    ) -> Result<
        &(
            Arc<dyn oath_execution::capability::browser::BrowserCapability>,
            crate::browsers::AgentsBrowser,
        ),
        CapabilityError,
    > {
        self.browser
            .as_ref()
            .ok_or_else(|| CapabilityError::UnsupportedOperation {
                detail: "this host runs no browser".to_owned(),
            })
    }

    /// `web.search`, as it is offered where anybody here could answer one.
    #[must_use]
    pub fn search_descriptor() -> ToolDescriptor {
        crate::searching::descriptor()
    }

    /// `browser`, every step of it, as it is offered where there is one to run.
    #[must_use]
    pub fn whole_browser_descriptor() -> ToolDescriptor {
        crate::browsers::descriptor(
            true,
            &["example.com".to_owned()],
            crate::browsers::Caller::Main,
        )
    }

    /// `web.search` as a model is told of it, where anybody could answer one.
    pub(crate) fn web_descriptor(&self) -> Option<ToolDescriptor> {
        self.web
            .as_ref()
            .filter(|(_, searcher)| searcher.offers())
            .map(|_| crate::searching::descriptor())
    }

    /// What a person asked about `call`, a search of the web, is asked: `None` for any other,
    /// and for one nobody can answer now, which its own dispatch has refused.
    pub(crate) fn search_question(
        &self,
        context: &CapabilityContext,
        call: &ToolCall,
    ) -> Option<String> {
        if call.name != crate::searching::TOOL {
            return None;
        }
        let (_, searcher) = self.web.as_ref()?;
        let request = crate::searching::Request::read(&call.arguments).ok()?;
        Some(searcher.settle(context, request).ok()?.question())
    }

    /// The same catalogue, looking at files of every kind through `files`.
    pub(crate) fn with_files(mut self, files: Option<Arc<crate::files::Files>>) -> Self {
        self.files = files;
        self
    }

    pub(crate) fn files(&self) -> Option<&crate::files::Files> {
        self.files.as_deref()
    }

    pub(crate) fn output_store(&self) -> Option<&Arc<dyn oath_store::artifact::ArtifactStore>> {
        self.output.as_ref()
    }

    pub(crate) fn filesystem(&self) -> &dyn FilesystemCapability {
        self.filesystem.as_ref()
    }

    pub(crate) fn artifact_capability(&self) -> &dyn ArtifactCapability {
        self.artifacts.as_ref()
    }

    /// Whether this catalogue offers `history.mine`.
    #[must_use]
    pub const fn offers_mining(&self) -> bool {
        self.mining.is_some()
    }

    /// The same catalogue, reading a process's full output back from `store`
    /// to extract its observation from the whole.
    #[must_use]
    pub fn with_output_store(
        mut self,
        store: Arc<dyn oath_store::artifact::ArtifactStore>,
    ) -> Self {
        self.output = Some(store);
        self
    }

    /// The current content hash of `path` in this catalogue's workspace, or
    /// `None` when it no longer exists or cannot be read. A host-side check
    /// that a fragment is fresh: it reads to hash, and returns nothing of the
    /// content.
    #[must_use]
    pub fn current_hash(&self, path: &str) -> Option<String> {
        self.filesystem.current_hash(path)
    }

    /// The same catalogue, with the memory tools, authorized by `capability`
    /// and carried out by `host`.
    #[must_use]
    pub fn with_memory(
        mut self,
        capability: Arc<dyn oath_execution::capability::memory::MemoryCapability>,
        host: crate::memory::MemoryHost,
    ) -> Self {
        self.memory = Some((capability, host));
        self
    }

    /// The memory tools and `memory.propose`, offered by a host that keeps
    /// memory.
    #[must_use]
    pub fn memory_descriptors() -> Vec<ToolDescriptor> {
        let memory_id =
            serde_json::json!({ "type": "string", "description": "A memory id, `memory_...`." });
        vec![
            ToolDescriptor {
                name: "memory.search".into(),
                description: "Search what was remembered in this session's scope: decisions, \
                              constraints, preferences, facts and past episodes. Ranked; \
                              shadow items are unverified inferences and say so."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["query"],
                    "additionalProperties": false,
                    "properties": {
                        "query": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 20 },
                        "include_history": { "type": "boolean", "description": "Also find what was superseded, retracted or expired, ranked lower." }
                    }
                }),
            },
            ToolDescriptor {
                name: "memory.get".into(),
                description: "Read one memory with its type, scope, veracity, currency, authority \
                              and confidence."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["memory_id"],
                    "additionalProperties": false,
                    "properties": {
                        "memory_id": memory_id,
                        "fidelity": { "enum": ["gist", "full"] }
                    }
                }),
            },
            ToolDescriptor {
                name: "memory.related".into(),
                description: "The memories one relation away from a memory: what supports, \
                              contradicts or supersedes it."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object", "required": ["memory_id"], "additionalProperties": false,
                    "properties": { "memory_id": memory_id }
                }),
            },
            ToolDescriptor {
                name: "memory.history".into(),
                description: "A memory's supersession chain, oldest first, with when each applied."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object", "required": ["memory_id"], "additionalProperties": false,
                    "properties": { "memory_id": memory_id }
                }),
            },
            ToolDescriptor {
                name: "memory.as_of".into(),
                description: "What was remembered as current at a moment, for a query.".into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["query", "at"],
                    "additionalProperties": false,
                    "properties": {
                        "query": { "type": "string" },
                        "at": { "type": "string", "description": "RFC 3339." }
                    }
                }),
            },
            ToolDescriptor {
                name: "memory.why".into(),
                description: "Why a memory is believed: its evidence, their authority and \
                              families, and how it was curated."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object", "required": ["memory_id"], "additionalProperties": false,
                    "properties": { "memory_id": memory_id }
                }),
            },
            ToolDescriptor {
                name: "memory.propose".into(),
                description: "Propose something worth remembering beyond this session. It is your \
                              inference, cited to the person's latest message and to the \
                              operations you name, and it stays an unverified shadow item until \
                              it is established. Never propose credentials."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["content", "type"],
                    "additionalProperties": false,
                    "properties": {
                        "content": { "type": "string", "maxLength": 4096 },
                        "type": { "enum": ["FACT", "DECISION", "CONSTRAINT", "PREFERENCE", "OBSERVATION", "HYPOTHESIS", "KNOWN_FAILURE", "PROCEDURE", "OPEN_QUESTION"] },
                        "entities": { "type": "array", "items": { "type": "string" } },
                        "rationale": { "type": "string" },
                        "scope": { "enum": ["project", "task", "session"] },
                        "cites": { "type": "array", "items": { "type": "string" }, "description": "Operation ids whose results it rests on." }
                    }
                }),
            },
        ]
    }

    /// What the model is told it may call.
    ///
    /// The model-facing projection: name, description, and input schema.
    /// `required_capabilities` and `risk_metadata` stay host-side, because puts
    /// the capability check before execution rather than on the provider path —
    /// a model does not need to be told what authority a tool would require,
    /// and sending it would put security metadata into a prompt.
    #[must_use]
    pub fn descriptors() -> Vec<ToolDescriptor> {
        vec![
            ToolDescriptor {
                name: "inspect.file".into(),
                description: "Read a workspace file. Returns numbered lines and a content hash \
                              that `patch` accepts as a precondition. A read shows whole lines, \
                              about 150 of ordinary code at most; one that stops before the \
                              lines asked for ends by saying which it showed and the \
                              `first_line` to read on from. A file that looks like a secret \
                              (an .env, a private key, a credentials file) is read only once \
                              the person allows it: name it here and the person is asked."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["path"],
                    "additionalProperties": false,
                    "properties": {
                        "path": { "type": "string", "description": "Workspace-relative path." },
                        "first_line": { "type": "integer", "minimum": 1 },
                        "last_line": { "type": "integer", "minimum": 1 }
                    }
                }),
            },
            ToolDescriptor {
                name: "inspect.search".into(),
                description: "Find workspace lines containing a literal substring.".into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["query"],
                    "additionalProperties": false,
                    "properties": {
                        "query": { "type": "string" },
                        "root": { "type": "string", "description": "Workspace-relative directory." },
                        "glob": { "type": "string", "description": "e.g. `**/*.rs`." },
                        "limit": { "type": "integer", "minimum": 1 }
                    }
                }),
            },
            ToolDescriptor {
                name: "patch".into(),
                description: "Change one workspace file. Supply `expected_hash` from \
                              `inspect.file` to refuse a write against content you have not seen. \
                              Every line number names a line of the file as you read it, \
                              whatever the operations before it change; operations whose lines \
                              overlap are refused. CREATE_FILE gives a new file its whole content."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["path", "operations"],
                    "additionalProperties": false,
                    "properties": {
                        "path": { "type": "string" },
                        "expected_hash": { "type": "string" },
                        "operations": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "type": "object",
                                "required": ["op"],
                                "properties": {
                                    "op": {
                                        "type": "string",
                                        "enum": [
                                            "CREATE_FILE", "REPLACE_RANGE", "INSERT",
                                            "DELETE", "DELETE_FILE", "RENAME"
                                        ]
                                    },
                                    "content": { "type": "string" },
                                    "first_line": { "type": "integer", "minimum": 1 },
                                    "last_line": { "type": "integer", "minimum": 1 },
                                    "before_line": { "type": "integer", "minimum": 1 },
                                    "to": { "type": "string" }
                                }
                            }
                        }
                    }
                }),
            },
            ToolDescriptor {
                name: "exec".into(),
                description: "Run one command to completion in the workspace. Argument vector \
                              form; there is no shell. Your commands, what process.start keeps \
                              running and your Python share localhost and /tmp with one another \
                              and with nobody else, so a command reaches a server you started \
                              before it. A command has no network but what it asks for: \
                              network.connect for a site, as crates.io:443, and network.lan for a \
                              machine of the person's own network, by its name or address, as \
                              nas.local:5000. A command that needs a credential names \
                              it in env_refs, an environment variable and the credential \
                              binding a person declared for processes. A binding declared for \
                              revealing puts its value there, asked of the person for this \
                              command alone; one declared with destinations puts a stand-in \
                              there, which the host swaps for the credential in requests to \
                              those destinations alone, and the command may reach them. A \
                              secret-looking file, a .env or a key, reads as empty unless the \
                              command asks to read it, naming it with workspace.secret_path_read, \
                              which the person is asked about. reads_only says it changes \
                              nothing: the workspace is then read-only to it and it has no \
                              network, and commands that say so run beside each other. For one \
                              that may be long, a build or a test run, give wait_seconds: if it \
                              has not ended by then you are told so and may go on, and what it \
                              comes to is given to you when it ends."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["argv"],
                    "additionalProperties": false,
                    "properties": {
                        "argv": {
                            "type": "array",
                            "minItems": 1,
                            "items": { "type": "string" }
                        },
                        "cwd": { "type": "string" },
                        "timeout_ms": {
                            "type": "integer", "minimum": 1, "maximum": MAX_UNWAITED_TIMEOUT_MS,
                            "description": exec_timeout_words()
                        },
                        "reads_only": { "type": "boolean" },
                        "wait_seconds": { "type": "integer", "minimum": 0 },
                        "grants": process_grants_schema(),
                        "env_refs": env_refs_schema()
                    }
                }),
            },
            ToolDescriptor {
                name: EXEC_END.into(),
                description: "End a command of yours that you were told is still running, by \
                              the call it runs as."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["call"],
                    "additionalProperties": false,
                    "properties": { "call": { "type": "string" } }
                }),
            },
            ToolDescriptor {
                name: EXEC_WAIT.into(),
                description: "Wait for a command of yours that you were told is still running: \
                              until it ends, or for seconds, whichever is first. Name the call \
                              it runs as, or none to wait for whichever ends first. What it \
                              came to is given with the answer. One call waits as long as you \
                              need: never sleep, or look again and again, for one."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "call": { "type": "string" },
                        "seconds": { "type": "integer", "minimum": 1 }
                    }
                }),
            },
            ToolDescriptor {
                name: "process.start".into(),
                description: "Start a long-running command, such as a server or a watcher, and \
                              keep it running. Returns its process id, for the other process \
                              tools. Argument vector form; there is no shell. Takes \
                              exec's arguments but timeout_ms."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["argv"],
                    "additionalProperties": false,
                    "properties": {
                        "argv": { "type": "array", "minItems": 1, "items": { "type": "string" } },
                        "cwd": { "type": "string" },
                        "grants": process_grants_schema(),
                        "env_refs": env_refs_schema()
                    }
                }),
            },
            ToolDescriptor {
                name: "process.read".into(),
                description: "Read a started process's output from where you last read it. \
                              Pass back the cursors it returns."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["process_id"],
                    "additionalProperties": false,
                    "properties": {
                        "process_id": { "type": "string" },
                        "stdout_from": { "type": "integer", "minimum": 0 },
                        "stderr_from": { "type": "integer", "minimum": 0 },
                        "max_bytes": { "type": "integer", "minimum": 1 }
                    }
                }),
            },
            ToolDescriptor {
                name: "process.stdin".into(),
                description: "Write to a started process's standard input.".into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["process_id", "data"],
                    "additionalProperties": false,
                    "properties": {
                        "process_id": { "type": "string" },
                        "data": { "type": "string" },
                        "close": { "type": "boolean" }
                    }
                }),
            },
            ToolDescriptor {
                name: "process.signal".into(),
                description: "Send a started process a signal.".into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["process_id", "signal"],
                    "additionalProperties": false,
                    "properties": {
                        "process_id": { "type": "string" },
                        "signal": {
                            "type": "string",
                            "enum": ["INTERRUPT", "TERMINATE", "HANGUP", "KILL"]
                        }
                    }
                }),
            },
            ToolDescriptor {
                name: "process.stop".into(),
                description: "Ask a started process to end, and end it after a grace period if \
                              it has not."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["process_id"],
                    "additionalProperties": false,
                    "properties": {
                        "process_id": { "type": "string" },
                        "grace_ms": { "type": "integer", "minimum": 0 }
                    }
                }),
            },
            ToolDescriptor {
                name: "process.status".into(),
                description: "Whether a started process is running, and how it ended if not."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["process_id"],
                    "additionalProperties": false,
                    "properties": { "process_id": { "type": "string" } }
                }),
            },
            ToolDescriptor {
                name: "process.wait".into(),
                description: "Wait for any of your started processes to end, and say how each \
                              ended or that it still runs. If one has ended it answers at once; \
                              otherwise your turn pauses, holding nothing, until one does."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["process_ids"],
                    "additionalProperties": false,
                    "properties": {
                        "process_ids": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": oath_execution::capability::process::MAX_WAITED,
                            "items": { "type": "string" }
                        }
                    }
                }),
            },
            ToolDescriptor {
                name: "artifact.read".into(),
                description: "Read lines of an artifact a result named, such as a command's full \
                              output."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["artifact_id"],
                    "additionalProperties": false,
                    "properties": {
                        "artifact_id": { "type": "string" },
                        "first_line": { "type": "integer", "minimum": 1 },
                        "last_line": { "type": "integer", "minimum": 1 }
                    }
                }),
            },
            ToolDescriptor {
                name: "artifact.search".into(),
                description: "Find lines of an artifact containing a literal substring.".into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["artifact_id", "query"],
                    "additionalProperties": false,
                    "properties": {
                        "artifact_id": { "type": "string" },
                        "query": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1 }
                    }
                }),
            },
            ToolDescriptor {
                name: "task.update".into(),
                description: "Propose a change to task execution state. Cannot change the \
                              objective, the deliverable, or the success criteria: those are the \
                              task contract and changing one is a separate, authorized amendment."
                    .into(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["task_id", "expected_task_state_version"],
                    "additionalProperties": false,
                    "properties": {
                        "task_id": { "type": "string" },
                        "expected_task_state_version": { "type": "integer", "minimum": 1 },
                        "status": {
                            "type": "string",
                            "enum": [
                                "QUEUED", "ASSIGNED", "RUNNING", "WAITING",
                                "BLOCKED", "COMPLETED", "FAILED", "CANCELLED"
                            ]
                        },
                        "completed": { "type": "array", "items": { "type": "string" } },
                        "current": { "type": "array", "items": { "type": "string" } },
                        "blocked": { "type": "array", "items": { "type": "string" } },
                        "active_files": { "type": "array", "items": { "type": "string" } },
                        "active_symbols": { "type": "array", "items": { "type": "string" } },
                        "unresolved": { "type": "array", "items": { "type": "string" } }
                    }
                }),
            },
        ]
    }

    /// `artifact.view`, offered by a host one of whose deployments takes an
    /// image: a host whose routes take none never offers a tool that could only
    /// be refused.
    #[must_use]
    pub fn view_descriptor(reads: bool) -> ToolDescriptor {
        let part = |what: &str| serde_json::json!({ "type": "string", "description": what });
        let seconds =
            |what: &str| serde_json::json!({ "type": "number", "minimum": 0, "description": what });
        let mut properties = serde_json::json!({
            "path": part("A file of the workspace."),
            "artifact_id": part("In place of `path`."),
            "region": {
                "type": "array",
                "items": { "type": "integer", "minimum": 0, "maximum": 1000 },
                "minItems": 4,
                "maxItems": 4,
                "description": "The part of the picture, or of each page, to show: [left, top, \
                                width, height], in thousandths of its sides."
            },
            "closely": {
                "type": "boolean",
                "description": "Show it at the finest detail there is, at a greater cost."
            }
        });
        let mut description =
            "Look at a file of the workspace by its `path`, or at an artifact of \
             this session by its `artifact_id`: a picture, such as a screenshot or a plot your \
             Python code displayed"
                .to_owned();
        if reads {
            description.push_str(
                "; or a PDF, a Word document, slides, a spreadsheet, a video or a recording. Its \
                 words become an artifact you can search and read, and what you ask for of it is \
                 shown: `pages` of a document or slides, `cells` of a `sheet`, a time of a video \
                 or a recording. A document shows its first pages where you name none",
            );
            let more = serde_json::json!({
                "pages": part("Which pages or slides: `5`, `3-7` or `3-`."),
                "sheet": part("Which sheet of a spreadsheet, by its name."),
                "cells": part("Which of its cells: `B2:F40`, `B:F` or `2:40`."),
                "from_seconds": seconds("From when in a recording."),
                "to_seconds": seconds("Until when."),
                "frames_per_second": seconds("How often to show a frame of a video.")
            });
            if let (Some(all), serde_json::Value::Object(more)) = (properties.as_object_mut(), more)
            {
                all.extend(more);
            }
        }
        description.push_str(
            ". What is shown stays with this call's result while the turn has room for it. A \
             large picture is shown as a smaller copy: to read small print or a detail, ask for a \
             `region` of it, which is shown at its own size, or look `closely`. Anything else is \
             refused, saying why.",
        );
        ToolDescriptor {
            name: "artifact.view".into(),
            description,
            input_schema: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "properties": properties
            }),
        }
    }

    /// `python.execute`, offered by a host that runs Python.
    #[must_use]
    pub fn python_descriptor() -> ToolDescriptor {
        ToolDescriptor {
            name: "python.execute".into(),
            description: "Run Python in this session's persistent kernel. Variables persist \
                          between runs, and durable ones survive a restart, host handles \
                          among them. The `oath` package reaches the host under the same \
                          authority as the direct tools, each method the tool it names: \
                          `oath.fs` (inspect.file, inspect.search, patch), `oath.proc` (exec, \
                          process.*), `oath.artifacts`, `oath.memory` (memory.*), \
                          `oath.history` (history.*), `oath.web` (web.search), `oath.agents` (agents.*, with \
                          `agents.group()`), `oath.integrations` (integrations.*, \
                          skills.activate, and a selected MCP tool as \
                          `integrations.mcp.<server>.<tool>(...)`), `oath.workspace.publish` \
                          (changeset.publish), `oath.task` (`current()`, task.update) and \
                          `oath.skills`. For example `await oath.fs.read(path)`, \
                          `await oath.memory.search(query)`. A call that needs a person's \
                          approval asks them and waits inside the run, raising \
                          `oath.CapabilityDenied` if refused (`oath.ApprovalRequired` only \
                          where no one can be asked). Top-level `await` works. Each result ends with a catalog of the \
                          namespace."
                .into(),
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["code"],
                "additionalProperties": false,
                "properties": {
                    "code": { "type": "string" },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_PYTHON_TIMEOUT_MS
                    }
                }
            }),
        }
    }

    /// Whether `name` is a tool this catalogue offers.
    #[must_use]
    pub fn offers(name: &str) -> bool {
        Self::descriptors().iter().any(|tool| tool.name == name)
    }

    /// Find `names` on the person's own network, as a call prepared before said
    /// it needs ([`ToolOutcome::to_find`]).
    pub async fn find(&self, names: &[oath_core::egress::NetworkDestination]) {
        self.process.find(names).await;
    }

    /// Parse a call and decide its authority, without exercising it.
    ///
    /// Authorization comes before the operation starts, so the runtime can
    /// journal `operation.authorized` between the two. The decision is still
    /// the capability SDK's, made once; the returned [`PreparedCall`] carries
    /// the proof into [`Self::execute_until`].
    ///
    /// # Errors
    ///
    /// Returns the call's [`ToolOutcome`] when it cannot proceed: arguments
    /// that do not parse, a tool this build does not offer, or authority that
    /// refused. A refusal of a call bound to an operation is recorded by the
    /// broker, naming that operation. Boxed because an outcome is large beside
    /// the prepared call.
    pub fn prepare(
        &self,
        operation_id: OperationId,
        context: &CapabilityContext,
        call: &ToolCall,
    ) -> Result<PreparedCall, Box<ToolOutcome>> {
        self.prepare_as(operation_id, context, call, false)
    }

    /// As [`Self::prepare`], for a call the host itself makes when
    /// `host_join`: its own join of a turn's running children at the turn's
    /// end, which never returns early. That mark is the host's, set here on
    /// the call it makes and never read from arguments, which a provider and
    /// a model write.
    ///
    /// # Errors
    ///
    /// As [`Self::prepare`].
    pub(crate) fn prepare_as(
        &self,
        operation_id: OperationId,
        context: &CapabilityContext,
        call: &ToolCall,
        host_join: bool,
    ) -> Result<PreparedCall, Box<ToolOutcome>> {
        // A call runs with one complete JSON object for its arguments or not at
        // all, whatever it calls, and is refused as a call of no tool is, the
        // model told.
        if !crate::action::arguments_complete(&call.arguments) {
            return Err(Box::new(failure(
                operation_id,
                call,
                &CapabilityError::InvalidArguments {
                    detail: format!(
                        "the call of `{}` is malformed: its arguments are not one complete JSON \
                         object, so it was not run",
                        call.name
                    ),
                },
            )));
        }
        let decided: Result<(Authorization, PreparedRequest), CapabilityError> = match call
            .name
            .as_str()
        {
            // A secret path's read asked first.
            "inspect.file" => parse::<ReadRequest>(&call.arguments).and_then(|request| {
                Ok((
                    self.filesystem
                        .authorize_read_file(context, &request.path)?,
                    PreparedRequest::Read(request),
                ))
            }),
            "inspect.search" => parse(&call.arguments).and_then(|request| {
                Ok((
                    self.filesystem.authorize_read(context)?,
                    PreparedRequest::Search(request),
                ))
            }),
            "patch" => parse::<PatchRequest>(&call.arguments).and_then(|request| {
                Ok((
                    self.filesystem.authorize_patch(context, &request)?,
                    PreparedRequest::Patch(request),
                ))
            }),
            // With what the process asks for itself, each decided now.
            "exec" => parse::<ExecRequest>(&call.arguments).and_then(|request| {
                request.checked()?;
                Ok((
                    self.process.authorize_exec(context, &request.elevation)?,
                    PreparedRequest::Exec(request),
                ))
            }),
            "process.start" => parse::<StartRequest>(&call.arguments).and_then(|request| {
                Ok((
                    self.process.authorize_start(context, &request.elevation)?,
                    PreparedRequest::Start(request),
                ))
            }),
            // Under the same grant as `process.status`, for the processes the
            // caller started.
            "process.wait" => parse::<WaitRequest>(&call.arguments).and_then(|request| {
                let control = ProcessControl::Wait {
                    process_ids: request.process_ids,
                };
                Ok((
                    self.process.authorize_control(context, &control)?,
                    PreparedRequest::Control(control),
                ))
            }),
            "process.read" | "process.stdin" | "process.signal" | "process.stop"
            | "process.status" => control(&call.name, &call.arguments).and_then(|control| {
                Ok((
                    self.process.authorize_control(context, &control)?,
                    PreparedRequest::Control(control),
                ))
            }),
            "artifact.read" => parse(&call.arguments).and_then(|request| {
                Ok((
                    self.artifacts.authorize_read(context)?,
                    PreparedRequest::ArtifactRead(request),
                ))
            }),
            "artifact.search" => parse(&call.arguments).and_then(|request| {
                Ok((
                    self.artifacts.authorize_read(context)?,
                    PreparedRequest::ArtifactSearch(request),
                ))
            }),
            // Under `artifact.read`, as `artifact.read` is, through the same
            // broker. Whether the route takes an image, and
            // reaches its model on this host's network, is the loop's to say,
            // before it runs ([`PreparedCall::on_route`]); until it says,
            // neither.
            // A file of the workspace is read as `inspect.file` reads one, a
            // secret one asked about first.
            "artifact.view" => parse::<ViewRequest>(&call.arguments)
                .and_then(|request| request.checked(call.call_id == HOSTS))
                .and_then(|request| {
                    let authorization = match request.path() {
                        Some(path) => self.filesystem.authorize_read_file(context, path)?,
                        None => self.artifacts.authorize_read(context)?,
                    };
                    Ok((
                        authorization,
                        PreparedRequest::ArtifactView {
                            request: Box::new(request),
                            route: Box::default(),
                        },
                    ))
                }),
            // Running Python is running a process.
            "python.execute" => parse::<PythonRequest>(&call.arguments)
                .and_then(PythonRequest::checked)
                .and_then(|request| {
                    // A kernel never asks for anything of its own.
                    Ok((
                        self.process
                            .authorize_exec(context, &ProcessElevation::default())?,
                        PreparedRequest::Python(request),
                    ))
                }),
            "agents.delegate" => match &self.agents {
                Some((capability, _)) => parse::<crate::agents::DelegateRequest>(&call.arguments)
                    .and_then(|request| {
                        Ok((
                            capability.authorize_spawn(context)?,
                            PreparedRequest::Delegate(Box::new(request)),
                        ))
                    }),
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this agent cannot delegate".to_owned(),
                }),
            },
            // Its targets are resolved once, when it is authorized: the named
            // children, or the caller's running ones.
            "agents.join" => match &self.agents {
                Some((capability, host)) => parse::<crate::agents::JoinRequest>(&call.arguments)
                    .and_then(|mut request| {
                        // Only the host joins at a turn's end, marked by the
                        // host on the call it makes, never by its identity or
                        // its arguments.
                        request.at_turn_end = host_join;
                        let authorization = capability.authorize_spawn(context)?;
                        let mut targets = host.join_targets(
                            context.agent_id,
                            &request.agent_ids,
                            &request.remote_task_ids,
                            &request.program_task_ids,
                        )?;
                        if targets.is_empty() && !host_join {
                            targets = host.paused_programs(context.agent_id)?;
                        }
                        // What ends it early: its workers' unread questions
                        // and blocks, of which the host's own join shows a
                        // program's alone.
                        let wake = crate::messages::waking(
                            host.database(),
                            context.agent_id,
                            &targets,
                            request.at_turn_end,
                        )?;
                        Ok((authorization, PreparedRequest::Join { targets, wake }))
                    }),
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this agent has no children to join".to_owned(),
                }),
            },
            "changeset.publish" => match &self.agents {
                Some((capability, host)) => {
                    parse::<PublishRequest>(&call.arguments).and_then(|request| {
                        // The change set is checked first, so a request for
                        // one the caller may not publish asks no one.
                        let target = host.publish_target(context, request.changeset_id)?;
                        let authorization = capability.authorize_publish(context, target)?;
                        Ok((authorization, PreparedRequest::Publish(target)))
                    })
                }
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "only an agent that delegates publishes its children's change sets"
                        .to_owned(),
                }),
            },
            // Authorized as a delegation is: the same capability, and the
            // same admission's checks when it runs.
            "agents.restart" => match &self.agents {
                Some((capability, _)) => parse::<crate::agents::RestartRequest>(&call.arguments)
                    .and_then(|request| match request.checked()? {
                        crate::agents::Restarted::Child(agent_id) => Ok((
                            capability.authorize_spawn(context)?,
                            PreparedRequest::Restart(agent_id),
                        )),
                        crate::agents::Restarted::Program(id, with) => {
                            let (integrations, host) = self.program_host()?;
                            let given = host.callers_program_task(context, id)?;
                            let extended = host.check_going_on(&given, &with, false)?;
                            // More of its work is more of what it was given to
                            // do, asked about as that was.
                            Ok((
                                integrations
                                    .authorize_program_delegation(context, given.integration_id)?,
                                PreparedRequest::RestartProgram(Box::new((given, with, extended))),
                            ))
                        }
                    }),
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this agent has no children to restart".to_owned(),
                }),
            },
            crate::searching::TOOL => match &self.web {
                Some((capability, searcher)) => crate::searching::Request::read(&call.arguments)
                    .and_then(|request| {
                        let settled = searcher.settle(context, request)?;
                        Ok((
                            capability.authorize_search(context, &settled.by())?,
                            PreparedRequest::WebSearch(Box::new(settled)),
                        ))
                    }),
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this host searches no web".to_owned(),
                }),
            },
            crate::browsers::TOOL => crate::browsers::steps(&call.arguments).and_then(|steps| {
                let (capability, browser) = self.browser()?;
                let as_them_at = crate::browsers::as_them_at(&call.arguments);
                let needs = browser.needs(context, &steps, as_them_at.as_deref())?;
                let authorization = match &needs.as_them_at {
                    // What its person gave over there by their own hand is asked about only where
                    // what was read since is to go nowhere unasked.
                    Some(site) if !needs.was_given => {
                        capability.authorize_signed_in(context, needs.process, site, needs.acts)?
                    }
                    Some(site) => {
                        capability.authorize_given(context, needs.process, site, needs.acts)?
                    }
                    _ => capability.authorize(context, &needs.sites, needs.acts)?,
                };
                // The files of the project it opens or gives a page, each read as any is: a
                // worker's of its own view, which its browser is not asked over.
                let mut files: Option<Authorization> = None;
                let mut reads = Vec::new();
                for path in &needs.files {
                    reads.push(self.filesystem.authorize_read_file(context, path)?);
                }
                if needs.folders && reads.is_empty() {
                    reads.push(self.filesystem.authorize_read(context)?);
                }
                for read in reads {
                    files = Some(match files {
                        Some(files) => files.joined(read)?,
                        None => read,
                    });
                }
                // What the task has read since may not go where its own pages were let send.
                let asks_again = match browser.reached(context) {
                    Some((own, site)) if steps.iter().any(|(step, _)| step.tells()) => {
                        capability.is_asked_again(context, own, &site)?
                    }
                    _ => false,
                };
                Ok((
                    authorization,
                    PreparedRequest::Browser(Box::new(crate::browsers::Ready {
                        steps,
                        sites: needs.sites.into_iter().map(|(site, ..)| site).collect(),
                        as_them_at: needs.as_them_at,
                        files,
                        takes_images: false,
                        image_side: None,
                        asks_again,
                    })),
                ))
            }),
            crate::browsers::GO => crate::browsers::going(&call.arguments).and_then(|site| {
                let (capability, browser) = self.browser()?;
                let needs = browser.needs_to_go(context, &site);
                Ok((
                    capability.authorize(context, &needs.sites, needs.acts)?,
                    PreparedRequest::BrowserGo(Box::new(site)),
                ))
            }),
            crate::browsers::DO => crate::browsers::doing(&call.arguments).and_then(|step| {
                let (capability, browser) = self.browser()?;
                let needs = browser.needs_to_do(context)?;
                Ok((
                    capability.authorize(context, &needs.sites, needs.acts)?,
                    PreparedRequest::BrowserDo(Box::new(step)),
                ))
            }),
            crate::browsers::SEND => {
                crate::browsers::sending(&call.arguments).and_then(|(sites, guarded)| {
                    let (capability, browser) = self.browser()?;
                    let process = browser.sends(context)?;
                    let (authorization, stands) =
                        capability.authorize_send(context, process, &sites, guarded)?;
                    Ok((authorization, PreparedRequest::BrowserSend { stands }))
                })
            }
            crate::browsers::REACH => {
                crate::browsers::reaching(&call.arguments).and_then(|sites| {
                    let (capability, browser) = self.browser()?;
                    let process = browser.reaches(context)?;
                    let to: Vec<_> = (sites.iter())
                        .map(|site| (site.clone(), false, process))
                        .collect();
                    Ok((
                        capability.authorize(context, &to, false)?,
                        PreparedRequest::BrowserReach(sites),
                    ))
                })
            }
            crate::browsers::TRUST => {
                crate::browsers::trusting(&call.arguments).and_then(|(site, compared)| {
                    let (capability, browser) = self.browser()?;
                    let process = browser.sends(context)?;
                    Ok((
                        capability.authorize_trust(context, process, &site)?,
                        PreparedRequest::BrowserTrust(compared),
                    ))
                })
            }
            PROGRAM_SEARCH => match &self.program {
                Some((capability, program)) => capability
                    .authorize_program_search(context, *program)
                    .map(|authorization| (authorization, PreparedRequest::ProgramSearch)),
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "an agent program alone asks to search by itself".to_owned(),
                }),
            },
            "agents.cancel" => match &self.agents {
                Some((capability, host)) => parse::<crate::agents::CancelRequest>(&call.arguments)
                    .and_then(|request| {
                        let authorization = capability.authorize_cancel(context)?;
                        let request = match (request.agent_id, request.program_task_id) {
                            (Some(agent_id), None) => PreparedRequest::CancelChild(
                                host.cancel_target(context.agent_id, agent_id)?,
                            ),
                            (None, Some(id)) => PreparedRequest::CancelProgram(Box::new(
                                self.program_host()?.1.callers_program_task(context, id)?,
                            )),
                            _ => {
                                return Err(CapabilityError::InvalidArguments {
                                    detail: "agents.cancel names one child in `agent_id`, or one \
                                             program's task in `program_task_id`"
                                        .to_owned(),
                                });
                            }
                        };
                        Ok((authorization, request))
                    }),
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this agent has no children to cancel".to_owned(),
                }),
            },
            // An answer to a remote task's question is a send to its remote
            // agent, authorized as a delegation to it is.
            "agents.message" if crate::messages::addresses_remote_task(&call.arguments) => {
                match (&self.messages, &self.extensions) {
                    (Some((_, messages)), Some((capability, host))) => {
                        serde_json::from_str::<crate::messages::MessageRequest>(&call.arguments)
                            .map_err(|_| CapabilityError::InvalidArguments {
                                detail: "agents.message to a remote task takes to_remote_task, \
                                         type ANSWER, body and in_reply_to"
                                    .to_owned(),
                            })
                            .and_then(|request| {
                                let answer = messages.check_remote(
                                    context.agent_id,
                                    context.session_id,
                                    &request,
                                )?;
                                // Answering is sending to the remote agent,
                                // which only one taking part now is sent.
                                let taking_part = host
                                    .remote_agents_taking_part()
                                    .map_err(|e| CapabilityError::ProcessFailed {
                                        detail: e.to_string(),
                                    })?
                                    .iter()
                                    .any(|t| t.extension.id == answer.remote.integration_id);
                                if !taking_part {
                                    return Err(CapabilityError::InvalidArguments {
                                        detail: format!(
                                            "remote task {}'s agent no longer takes part, so \
                                             nothing is sent to it",
                                            answer.remote.id
                                        ),
                                    });
                                }
                                Ok((
                                    capability.authorize_remote_delegation(
                                        context,
                                        answer.remote.integration_id,
                                    )?,
                                    PreparedRequest::RemoteAnswer(Box::new(answer)),
                                ))
                            })
                    }
                    _ => Err(CapabilityError::UnsupportedOperation {
                        detail: "this agent delegated nothing to a remote agent".to_owned(),
                    }),
                }
            }
            // What a program is told goes to its vendor, authorized as giving it
            // its task is.
            "agents.message" if crate::messages::addresses_program_task(&call.arguments) => {
                serde_json::from_str::<crate::messages::MessageRequest>(&call.arguments)
                    .map_err(|error| CapabilityError::InvalidArguments {
                        detail: format!(
                            "agents.message to a program's task takes to_program_task, type and \
                             body, with in_reply_to for an ANSWER: {error}"
                        ),
                    })
                    .and_then(|request| {
                        let (capability, host) = self.program_host()?;
                        let words = host.check_tell(context, &request)?;
                        Ok((
                            capability.authorize_program_delegation(
                                context,
                                words.given.integration_id,
                            )?,
                            PreparedRequest::TellProgram(Box::new(words)),
                        ))
                    })
            }
            // Its words are screened before anything records them; the
            // recipient, the question an answer answers and each reference
            // are checked before it is authorized.
            "agents.message" => match &self.messages {
                Some((capability, messages)) => {
                    serde_json::from_str::<crate::messages::MessageRequest>(&call.arguments)
                        .map_err(|_| CapabilityError::InvalidArguments {
                            detail: "agents.message takes to, type and body, with references, \
                                     priority and in_reply_to if wanted"
                                .to_owned(),
                        })
                        .and_then(|request| {
                            messages.check(context.agent_id, context.session_id, &request)?;
                            Ok((
                                capability.authorize_message(context)?,
                                PreparedRequest::Message(Box::new(request)),
                            ))
                        })
                }
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this agent has no parent or children to message".to_owned(),
                }),
            },
            "memory.note" => match &self.notes {
                // A parser's message can quote the value it choked on, and a
                // note's words are kept out of the record: the refusal names
                // only what the tool takes.
                Some((capability, _)) => {
                    serde_json::from_str::<crate::working_memory::NoteRequest>(&call.arguments)
                        .map_err(|_| CapabilityError::InvalidArguments {
                            detail: "memory.note takes a kind and content, with priority and \
                                     source_ref if wanted, or expire alone"
                                .to_owned(),
                        })
                        .and_then(|request| {
                            Ok((
                                capability.authorize_note(context)?,
                                PreparedRequest::Note(request),
                            ))
                        })
                }
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this host keeps no working memory".to_owned(),
                }),
            },
            "history.mine" => match &self.mining {
                Some((capability, _)) => capability.authorize_mine(context).map(|authorization| {
                    (authorization, PreparedRequest::Mine(call.arguments.clone()))
                }),
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "`history.mine` is not a tool this host offers".to_owned(),
                }),
            },
            crate::about_oath::TOOL => match &self.about {
                Some((capability, _)) => crate::about_oath::Request::parse(&call.arguments)
                    .and_then(|request| {
                        Ok((
                            capability.authorize_read(context)?,
                            PreparedRequest::About(request),
                        ))
                    }),
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "`oath` is a session's own agent's to ask, on a host that reads its \
                             person's configuration"
                        .to_owned(),
                }),
            },
            name if name.starts_with("history.") => {
                match (
                    &self.history,
                    crate::history_tools::HistoryToolRequest::parse(name, &call.arguments),
                ) {
                    (Some((capability, _)), Some(parsed)) => parsed.and_then(|request| {
                        Ok((
                            capability.authorize_read(context)?,
                            PreparedRequest::History(request),
                        ))
                    }),
                    _ => Err(CapabilityError::UnsupportedOperation {
                        detail: format!("`{name}` is not a tool this host offers"),
                    }),
                }
            }
            // A child has no catalog and no discovery tool: what its
            // delegation handed it is all it uses.
            "integrations.search_tools" | "integrations.use" | crate::resources::TOOL
                if self.child.is_some() =>
            {
                Err(CapabilityError::UnsupportedOperation {
                    detail: format!(
                        "`{}` is not offered to a child agent: it uses the skills and tools its \
                         delegation handed it, and asks its parent for anything else",
                        call.name
                    ),
                })
            }
            "integrations.search_tools" | "integrations.use" | "skills.activate" => {
                match (
                    &self.extensions,
                    crate::extensions::ExtensionToolRequest::parse(&call.name, &call.arguments),
                ) {
                    (Some((capability, host)), Some(parsed)) => parsed.and_then(|request| {
                        let authorization = match &request {
                            crate::extensions::ExtensionToolRequest::Search { .. }
                            | crate::extensions::ExtensionToolRequest::Use { .. } => {
                                capability.authorize_catalog_read(context)?
                            }
                            // A child's, over the skill its delegation
                            // handed it alone.
                            crate::extensions::ExtensionToolRequest::Activate { skill, .. }
                                if self.child.is_some() =>
                            {
                                let skill_id = host.declarative_skill(skill).ok_or_else(|| {
                                    CapabilityError::NotFound {
                                        detail: format!("no skill named {skill} was handed to you"),
                                    }
                                })?;
                                capability.authorize_skill_read_item(context, skill_id)?
                            }
                            crate::extensions::ExtensionToolRequest::Activate { .. } => {
                                capability.authorize_skill_read(context)?
                            }
                        };
                        Ok((authorization, PreparedRequest::Extension(request)))
                    }),
                    _ => Err(CapabilityError::UnsupportedOperation {
                        detail: format!("`{}` is not a tool this host offers", call.name),
                    }),
                }
            }
            // A delegation to a remote agent, the root's alone, asked about
            // first; the files and artifacts it names are read under the
            // caller's own grants.
            crate::remote_tasks::TOOL => match (&self.extensions, &self.agents) {
                (Some((capability, host)), Some(_)) => {
                    parse::<crate::remote_tasks::DelegateRemoteRequest>(&call.arguments)
                        .and_then(crate::remote_tasks::DelegateRemoteRequest::checked)
                        .and_then(|request| {
                            let target = host.remote_agent_named(&request.agent)?;
                            let mut authorization = capability
                                .authorize_remote_delegation(context, target.extension.id)?;
                            // Never a secret path unasked.
                            if !request.files.is_empty() {
                                authorization = authorization.joined(
                                    self.filesystem.authorize_send(context, &request.files)?,
                                )?;
                            }
                            if !request.artifacts.is_empty() {
                                authorization = authorization
                                    .joined(self.artifacts.authorize_read(context)?)?;
                            }
                            Ok((
                                authorization,
                                PreparedRequest::DelegateRemote(Box::new((target, request))),
                            ))
                        })
                }
                _ => Err(CapabilityError::UnsupportedOperation {
                    detail: "this agent delegates to no remote agent".to_owned(),
                }),
            },
            // A delegation to an agent program, the root's alone, asked about
            // first; what it could not do is said before anyone is asked. The
            // artifacts it names are read under the caller's own grants, and its
            // files are its view's.
            crate::program_tasks::TOOL => {
                parse::<crate::program_tasks::DelegateProgramRequest>(&call.arguments)
                    .and_then(crate::program_tasks::DelegateProgramRequest::checked)
                    .and_then(|request| {
                        let (capability, host) = self.program_host()?;
                        let asked = host.resolve_program(context, request)?;
                        let mut authorization = capability
                            .authorize_program_delegation(context, asked.target.extension.id)?;
                        if !asked.request.artifacts.is_empty() {
                            authorization =
                                authorization.joined(self.artifacts.authorize_read(context)?)?;
                        }
                        Ok((
                            authorization,
                            PreparedRequest::DelegateProgram(Box::new(asked)),
                        ))
                    })
            }
            // A resource of an MCP integration, by its URI, its reach
            // decided before anything is asked.
            crate::resources::TOOL => match &self.extensions {
                Some((capability, host)) => host
                    .prepare_resource(capability.as_ref(), context, &call.arguments)
                    .map(|(authorization, mcp)| {
                        (authorization, PreparedRequest::Mcp(Box::new(mcp)))
                    }),
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: format!("`{}` is not a tool this host offers", call.name),
                }),
            },
            // A selected MCP tool, by its local name.
            name if name.starts_with("mcp.") => match &self.extensions {
                Some((capability, host)) => host
                    .prepare_mcp(
                        capability.as_ref(),
                        context,
                        name,
                        &call.arguments,
                        self.child.is_some(),
                    )
                    .map(|(authorization, mcp)| {
                        (authorization, PreparedRequest::Mcp(Box::new(mcp)))
                    }),
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: format!("`{name}` is not a tool this host offers"),
                }),
            },
            // A selected export of an installed executable skill.
            name if name.starts_with("skill.") => match &self.extensions {
                Some((capability, host)) => host
                    .prepare_skill(
                        capability.as_ref(),
                        context,
                        name,
                        &call.arguments,
                        self.child.is_some(),
                    )
                    .map(|(authorization, skill)| {
                        (authorization, PreparedRequest::Skill(Box::new(skill)))
                    }),
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: format!("`{name}` is not a tool this host offers"),
                }),
            },
            name if name.starts_with("memory.") => {
                match (
                    &self.memory,
                    crate::memory_tools::MemoryToolRequest::parse(name, &call.arguments),
                ) {
                    (Some((capability, _)), Some(parsed)) => parsed.and_then(|request| {
                        let authorization = if request.proposes() {
                            capability.authorize_propose(context)?
                        } else {
                            capability.authorize_read(context)?
                        };
                        Ok((authorization, PreparedRequest::Memory(request)))
                    }),
                    _ => Err(CapabilityError::UnsupportedOperation {
                        detail: format!("`{name}` is not a tool this host offers"),
                    }),
                }
            }
            other => Err(CapabilityError::UnsupportedOperation {
                detail: format!("`{other}` is not a tool this build offers"),
            }),
        };
        match decided {
            Ok((authorization, request)) => Ok(PreparedCall {
                operation_id,
                call: call.clone(),
                authorization,
                request,
            }),
            Err(error) => Err(Box::new(self.failed_call(operation_id, call, &error))),
        }
    }

    /// The authority of giving an agent program a task, and who runs them.
    fn program_host(
        &self,
    ) -> Result<
        (
            &Arc<dyn oath_execution::capability::integration::IntegrationCapability>,
            &crate::session::InProcessSessionRuntime,
        ),
        CapabilityError,
    > {
        self.programs
            .as_ref()
            .filter(|_| self.agents.is_some())
            .map(|(capability, host)| (capability, host))
            .ok_or_else(|| CapabilityError::UnsupportedOperation {
                detail: "this agent gives no task to agent programs".to_owned(),
            })
    }

    fn succeeded(
        &self,
        operation_id: OperationId,
        call: &ToolCall,
        success: Success,
    ) -> ToolOutcome {
        ToolOutcome {
            operation_id,
            kind: call.name.clone(),
            recovery_strategy: self.recovery_of(&call.name, &call.arguments),
            status: OperationStatus::Completed,
            observation: truncate_to(&success.observation, success.bound),
            error: None,
            artifacts: success.artifacts,
            denied: false,
            approval_required: None,
            value: success.value,
            error_kind: None,
            sources: success.sources,
            read_messages: success.read_messages,
            state: success.state,
            evidence_authority: success.worth,
            viewed: success.viewed,
            spent: success.spent,
            needs_sign_in: false,
            taints: success.taints,
            to_find: Vec::new(),
        }
    }

    /// Exercise a call whose authority [`Self::prepare`] decided, ending a
    /// running process early if `cancel` becomes `true`, and marking it
    /// dispatched through `mark` immediately before its effect leaves the host.
    ///
    /// Never fails: a tool that failed produces a [`ToolOutcome`] carrying the
    /// failure, because makes a tool result into events and observations rather
    /// than into a control-flow exception, and the model needs to see what went
    /// wrong to do anything about it.
    pub async fn execute_until(
        &self,
        prepared: PreparedCall,
        cancel: Option<tokio::sync::watch::Receiver<bool>>,
        mark: &mut dyn DispatchMark,
    ) -> ToolOutcome {
        let PreparedCall {
            operation_id,
            call,
            authorization,
            request,
        } = prepared;
        let mut carried = Carried::default();
        match self
            .run(authorization, request, cancel, mark, &mut carried)
            .await
        {
            Ok(success) => self.succeeded(operation_id, &call, success),
            Err(error) => {
                // What a failure's answer still carried in, a private MCP
                // server's error result, stays with its outcome.
                let mut outcome = self.failed_call(operation_id, &call, &error);
                outcome.taints = carried.taints;
                outcome.artifacts = carried.artifacts;
                outcome.spent = carried.spent;
                // A command stopped part way: its failure's observation
                // carries what it printed, and its reason, which is what
                // an outcome left unknown keeps, the summary's tail.
                if let Some((rendered, summary)) = carried.stopped {
                    outcome.observation = truncate(&format!("{}\n{rendered}", outcome.observation));
                    outcome.error = Some(truncate(&format!("{error}\n{summary}")));
                }
                outcome
            }
        }
    }

    /// Do a prepared list of steps in this agent's browser, what it asks as it goes and what it
    /// does on pages of the web carried out by `calls`, ending it early if `cancel` becomes
    /// `true`.
    pub(crate) async fn execute_browser(
        &self,
        prepared: PreparedCall,
        calls: &mut dyn crate::skills::SkillCalls,
        cancel: tokio::sync::watch::Receiver<bool>,
    ) -> ToolOutcome {
        let PreparedCall {
            operation_id,
            call,
            authorization,
            request,
        } = prepared;
        let came = async {
            let PreparedRequest::Browser(asked) = request else {
                return Err((
                    CapabilityError::UnsupportedOperation {
                        detail: format!("`{}` is no list of a browser's steps", call.name),
                    },
                    String::new(),
                ));
            };
            let whole = |error| (error, String::new());
            oath_execution::capability::browser::require(&authorization, false).map_err(whole)?;
            let (_, browser) = self.browser().map_err(whole)?;
            browser
                .run(authorization.context(), *asked, calls, cancel)
                .await
        }
        .await;
        match came {
            Ok(success) => self.succeeded(operation_id, &call, success),
            Err((error, told)) => {
                let mut outcome = self.failed_call(operation_id, &call, &error);
                if !told.is_empty() {
                    outcome.observation = truncate_to(
                        &format!("{}\n{told}", outcome.observation),
                        MAX_FILE_OBSERVATION_BYTES,
                    );
                }
                outcome
            }
        }
    }

    /// Run a prepared invocation of an executable skill's export, its host
    /// calls answered by `calls` within its intersection, ending it early if
    /// `cancel` becomes `true`.
    pub async fn execute_skill(
        &self,
        prepared: PreparedCall,
        calls: &mut dyn crate::skills::SkillCalls,
        cancel: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> ToolOutcome {
        let PreparedCall {
            operation_id,
            call,
            authorization,
            request,
        } = prepared;
        let recovery_strategy = self.recovery_of(&call.name, &call.arguments);
        // What the invocation stored and its failure names, its traceback:
        // declared on the failed operation's outcome, never in its words
        // alone.
        let mut stored = Vec::new();
        let ran = match (request, &self.extensions) {
            (PreparedRequest::Skill(skill), Some((_, host))) => {
                host.invoke_skill(&authorization, *skill, calls, cancel, &mut stored)
                    .await
            }
            _ => Err(CapabilityError::UnsupportedOperation {
                detail: format!("`{}` is not an executable skill's export", call.name),
            }),
        };
        let mut outcome = match ran {
            Ok(result) => {
                let success = Success::from_extension(result);
                ToolOutcome {
                    operation_id,
                    kind: call.name.clone(),
                    recovery_strategy,
                    status: OperationStatus::Completed,
                    observation: truncate_to(&success.observation, success.bound),
                    error: None,
                    artifacts: success.artifacts,
                    denied: false,
                    approval_required: None,
                    value: success.value,
                    error_kind: None,
                    sources: success.sources,
                    read_messages: success.read_messages,
                    state: success.state,
                    evidence_authority: None,
                    viewed: Vec::new(),
                    spent: Vec::new(),
                    needs_sign_in: false,
                    taints: success.taints,
                    to_find: Vec::new(),
                }
            }
            Err(error) => {
                let mut outcome = self.failed_call(operation_id, &call, &error);
                outcome.artifacts = stored;
                outcome
            }
        };
        outcome.recovery_strategy = recovery_strategy;
        outcome
    }

    /// The workspace access the session's kernel runs with, under a prepared
    /// `python.execute`'s authorization.
    ///
    /// # Errors
    ///
    /// Returns the capability's error when the authorization does not cover
    /// running a process, or the call is not `python.execute`.
    pub fn python_access(
        &self,
        prepared: &PreparedCall,
    ) -> Result<oath_execution::WorkspaceAccess, CapabilityError> {
        if prepared.python().is_none() {
            return Err(CapabilityError::UnsupportedOperation {
                detail: format!("`{}` is not a Python execution", prepared.call.name),
            });
        }
        self.process.python_access(&prepared.authorization)
    }

    /// A refused or failed call's outcome, for a call the loop runs itself.
    #[must_use]
    pub fn failed(
        operation_id: OperationId,
        call: &ToolCall,
        error: &CapabilityError,
    ) -> ToolOutcome {
        failure(operation_id, call, error)
    }

    /// A call's outcome that could not complete, a refusal naming a
    /// secret-looking path saying how one is read ([`secret_path_note`]), by
    /// the secret-path rules the file tools hold now.
    fn failed_call(
        &self,
        operation_id: OperationId,
        call: &ToolCall,
        error: &CapabilityError,
    ) -> ToolOutcome {
        let mut outcome = failure(operation_id, call, error);
        if let Some(note) = secret_path_note(call, error, &self.filesystem.secret_rules()) {
            outcome.observation = truncate(&format!("{}\n{note}", render_error(&call.name, error)));
        }
        outcome
    }

    /// What a process's run shows the model.
    ///
    /// Built within the observation's bound rather than cut to it: the
    /// summary, then the artifacts holding the full output, so they are never
    /// what a bound removes, then each stream in an equal share of what is
    /// left. A small stream is quoted, its end kept if it must be shortened; a
    /// stored one is what the one generic extractor finds in the *whole*
    /// output, read back from its artifact: its tail, and as many
    /// failure-looking lines as still fit.
    fn render_exec(&self, outcome: &oath_execution::capability::process::ExecOutcome) -> String {
        use oath_cognition::context::gist;
        let streams = [("stdout", &outcome.stdout), ("stderr", &outcome.stderr)];
        let pointers: Vec<String> = streams
            .iter()
            .filter_map(|(stream, payload)| match payload {
                ResultPayload::Inline { .. } => None,
                ResultPayload::Summarized {
                    artifact_id,
                    total_bytes,
                    ..
                }
                | ResultPayload::Artifact {
                    artifact_id,
                    total_bytes,
                } => Some(format!("{stream} in {artifact_id} ({total_bytes} bytes)")),
            })
            .collect();
        let mut rendered = clip_end(&outcome.summary, MAX_OBSERVATION_BYTES / 3);
        if !pointers.is_empty() {
            rendered.push_str(&format!(
                "\nfull output: {}; read it with artifact.read",
                pointers.join(", ")
            ));
        }
        let present: Vec<_> = streams
            .iter()
            .filter(|(_, payload)| match payload {
                ResultPayload::Inline { text } => !text.trim().is_empty(),
                _ => true,
            })
            .collect();
        if present.is_empty() {
            return rendered;
        }
        // Headroom below the bound for the section headers and newlines.
        let share = MAX_OBSERVATION_BYTES.saturating_sub(rendered.len() + 64) / present.len();
        for (stream, payload) in present {
            match payload {
                ResultPayload::Inline { text } => {
                    rendered.push_str(&format!("\n--- {stream} ---\n{}", keep_end(text, share)));
                }
                ResultPayload::Summarized { artifact_id, .. }
                | ResultPayload::Artifact { artifact_id, .. } => {
                    let whole = self.output.as_ref().and_then(|store| {
                        store
                            .get(*artifact_id)
                            .ok()
                            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                    });
                    match whole {
                        Some(text) => {
                            let extract = gist::extract(&text);
                            let heading =
                                format!("\n--- {stream}: {} lines ---\n", extract.line_count);
                            let body = extract.relevant_within(share.saturating_sub(heading.len()));
                            rendered.push_str(&heading);
                            rendered.push_str(&body);
                        }
                        None => {
                            let preview = payload.preview();
                            if !preview.trim().is_empty() {
                                rendered.push_str(&format!(
                                    "\n--- {stream} (start) ---\n{}",
                                    clip_end(preview, share)
                                ));
                            }
                        }
                    }
                }
            }
        }
        rendered
    }

    /// Each effect is marked dispatched where it leaves: the capabilities
    /// mark a patch, a process and a control inside, at the last moment
    /// before it acts; an MCP call is marked once its connection is made;
    /// what this host's own store records, a memory, a note, a message, a
    /// child's admission or cancellation, a publish and a selection, is
    /// marked here, before the call that records it. `mark` leaves a read
    /// unmarked by its strategy. What a delegation sends besides its words:
    /// each file and artifact it names, read whole under the caller's own
    /// grants, a protected path refused, each past the secret gate, together
    /// within [`crate::remote_tasks::MAX_SENT_BYTES`].
    fn files_to_send(
        &self,
        authorization: &Authorization,
        request: &crate::remote_tasks::DelegateRemoteRequest,
    ) -> Result<Vec<oath_extensions::a2a::OutboundFile>, CapabilityError> {
        let mut left = crate::remote_tasks::MAX_SENT_BYTES;
        let mut files = Vec::new();
        let gate = |name: &str, text: &str| match oath_cognition::memory::secret::screen(text) {
            Ok(()) => Ok(()),
            Err(refused) => Err(CapabilityError::InvalidArguments {
                detail: format!("{name} holds {}, so nothing was sent", refused.reason),
            }),
        };
        for path in &request.files {
            let file = self.filesystem.read_to_send(authorization, path, left)?;
            gate(path, &file.text)?;
            left = left.saturating_sub(file.text.len() as u64);
            files.push(oath_extensions::a2a::OutboundFile {
                name: file.path,
                media_type: "text/plain".to_owned(),
                bytes: file.text.into_bytes(),
            });
        }
        for id in &request.artifacts {
            let artifact = self.artifacts.read_to_send(authorization, *id, left)?;
            gate(&format!("artifact {id}"), &artifact.text)?;
            left = left.saturating_sub(artifact.text.len() as u64);
            files.push(oath_extensions::a2a::OutboundFile {
                name: id.to_string(),
                media_type: artifact.media_type,
                bytes: artifact.text.into_bytes(),
            });
        }
        Ok(files)
    }

    async fn run(
        &self,
        authorization: Authorization,
        request: PreparedRequest,
        cancel: Option<tokio::sync::watch::Receiver<bool>>,
        mark: &mut dyn DispatchMark,
        carried: &mut Carried,
    ) -> Result<Success, CapabilityError> {
        match request {
            PreparedRequest::Read(request) => {
                let content = self
                    .filesystem
                    .read_authorized(authorization, &request)
                    .await?;
                let source = oath_core::context::SourceFile {
                    path: content.path.clone(),
                    content_hash: content.content_hash.clone(),
                };
                Ok(Success::text(read_observation(&content, &request))
                    .bounded_at(MAX_FILE_OBSERVATION_BYTES)
                    .with_value(&content)
                    .with_sources(vec![source]))
            }
            PreparedRequest::Search(request) => {
                let results = self
                    .filesystem
                    .search_authorized(authorization, &request)
                    .await?;
                let sources = results.files.clone();
                Ok(Success::text(search_observation(&results))
                    .with_value(&results)
                    .with_sources(sources))
            }
            PreparedRequest::Patch(request) => {
                let outcome = self
                    .filesystem
                    .patch_authorized(authorization, &request, mark)
                    .await?;
                let mut rendered = match &outcome.new_hash {
                    Some(hash) => format!(
                        "patched {} ({} changed range(s)); new hash {hash}",
                        outcome.path,
                        outcome.changed_ranges.len()
                    ),
                    None => format!("deleted {}", outcome.path),
                };
                if let Some(revision) = &outcome.workspace_revision {
                    rendered.push_str(&format!("; workspace revision {revision}"));
                } else if let Some(why) = &outcome.revision_not_computed {
                    // A scan past its bounds is partial, and says so rather
                    // than give a revision of part of the folder.
                    rendered.push_str(&format!("; workspace revision not computed: {why}"));
                }
                Ok(Success {
                    observation: rendered,
                    artifacts: outcome.diff_artifact_id.into_iter().collect(),
                    value: None,
                    sources: Vec::new(),
                    read_messages: Vec::new(),
                    state: Vec::new(),
                    viewed: Vec::new(),
                    spent: Vec::new(),
                    taints: Vec::new(),
                    worth: None,
                    bound: MAX_OBSERVATION_BYTES,
                }
                .with_value(&outcome))
            }
            PreparedRequest::Exec(request) => {
                let outcome = match self
                    .process
                    .exec_authorized(authorization, &request, cancel, mark)
                    .await
                {
                    Ok(outcome) => outcome,
                    Err(error) => {
                        // Stopped at its timeout or by a cancellation: what
                        // it printed until then goes with its failure, its
                        // output's artifacts declared, so the model sees
                        // where it stopped.
                        if let Some(stopped) = error.stopped_outcome() {
                            carried.artifacts.extend(
                                [&stopped.stdout, &stopped.stderr]
                                    .into_iter()
                                    .filter_map(ResultPayload::artifact_id),
                            );
                            carried.stopped =
                                Some((self.render_exec(stopped), stopped.summary.clone()));
                        }
                        return Err(error);
                    }
                };
                let artifacts = [&outcome.stdout, &outcome.stderr]
                    .into_iter()
                    .filter_map(ResultPayload::artifact_id)
                    .collect();
                let rendered = self.render_exec(&outcome);
                Ok(Success {
                    observation: rendered,
                    artifacts,
                    value: None,
                    sources: Vec::new(),
                    read_messages: Vec::new(),
                    state: Vec::new(),
                    viewed: Vec::new(),
                    spent: Vec::new(),
                    taints: Vec::new(),
                    worth: None,
                    bound: MAX_OBSERVATION_BYTES,
                }
                .with_value(&outcome))
            }
            PreparedRequest::Start(request) => {
                let started = self
                    .process
                    .start_authorized(authorization, &request, mark)
                    .await?;
                let mut said = format!(
                    "started {} as {}; read its output with process.read",
                    started.program, started.process_id
                );
                // A declared toolchain folder its sandbox left out, and why.
                if let Some(notice) =
                    oath_execution::sandbox::toolchain::left_out_notice(&started.toolchain_left_out)
                {
                    said.push('\n');
                    said.push_str(&notice);
                }
                Ok(Success::text(said).with_value(&started))
            }
            PreparedRequest::Control(control) => {
                let outcome = self
                    .process
                    .control_authorized(authorization, &control, mark)
                    .await?;
                Ok(render_control(outcome))
            }
            PreparedRequest::Memory(request) => match &self.memory {
                Some((_, host)) => {
                    mark.dispatched(Vec::new())?;
                    host.run_tool(&authorization, &request)
                        .map(|(observation, value)| Success::text(observation).with_value(&value))
                }
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this host keeps no memory".to_owned(),
                }),
            },
            PreparedRequest::Delegate(request) => match &self.agents {
                Some((_, host)) => {
                    mark.dispatched(Vec::new())?;
                    let admitted = host.delegate(&authorization, &request)?;
                    Ok(Success::text(format!(
                        "admitted child agent {} ({}) for task {}; it reports a structured \
                         result. Wait for it with agents.join.",
                        admitted.agent_id, request.profile, admitted.task_id
                    ))
                    .with_value(&serde_json::json!({
                        "agent_id": admitted.agent_id,
                        "task_id": admitted.task_id,
                        "profile": request.profile,
                    })))
                }
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this agent cannot delegate".to_owned(),
                }),
            },
            PreparedRequest::Join { targets, wake, .. } => match &self.agents {
                Some((_, host)) => {
                    oath_execution::capability::agents::require_spawn(&authorization)?;
                    let (text, value, shown) = host.render_join(&targets, &wake)?;
                    // A tainted child's or remote task's result taints the
                    // joining task, with the join's outcome; and so does a
                    // message the join shows, whose read a join from code
                    // records only with its execution's outcome, after the code
                    // has seen it.
                    let mut taints = host.received_taints(&targets)?;
                    for message in wake.iter().filter(|m| shown.contains(&m.id)) {
                        taints.extend(
                            crate::taint::passed_from(host.database(), message.task_id)
                                .map_err(crate::agents::as_capability_error)?,
                        );
                    }
                    Ok(Success::text(text)
                        .with_value(&value)
                        .reading(shown)
                        .tainted(taints))
                }
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this agent has no children to join".to_owned(),
                }),
            },
            PreparedRequest::Note(request) => match &self.notes {
                Some((_, notes)) => {
                    mark.dispatched(Vec::new())?;
                    let (text, value) = notes.note(&authorization, &request)?;
                    Ok(Success::text(text).with_value(&value))
                }
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this host keeps no working memory".to_owned(),
                }),
            },
            PreparedRequest::Message(request) => match &self.messages {
                Some((_, messages)) => {
                    mark.dispatched(Vec::new())?;
                    let (text, value) = messages.send(&authorization, &request)?;
                    Ok(Success::text(text).with_value(&value))
                }
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this agent has no parent or children to message".to_owned(),
                }),
            },
            PreparedRequest::Publish(changeset_id) => match &self.agents {
                Some((_, host)) => {
                    mark.dispatched(Vec::new())?;
                    let (text, value) = host.publish(authorization, changeset_id)?;
                    // A tainted child's change set, once published into the
                    // publishing task's workspace, taints that task with
                    // the publish's outcome; one that conflicted brought
                    // nothing in.
                    let taints = if value["status"] == "PUBLISHED" {
                        host.changeset_taints(changeset_id)
                            .map_err(crate::agents::as_capability_error)?
                    } else {
                        Vec::new()
                    };
                    Ok(Success::text(text).with_value(&value).tainted(taints))
                }
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "only an agent that delegates publishes its children's change sets"
                        .to_owned(),
                }),
            },
            PreparedRequest::Restart(lost) => match &self.agents {
                Some((_, host)) => {
                    mark.dispatched(Vec::new())?;
                    let admitted = host.restart(&authorization, lost)?;
                    Ok(Success::text(format!(
                        "restarted lost child agent {lost} as {} for task {}, which continues \
                         its task. Wait for it with agents.join.",
                        admitted.agent_id, admitted.task_id
                    ))
                    .with_value(&serde_json::json!({
                        "agent_id": admitted.agent_id,
                        "task_id": admitted.task_id,
                        "restart_of": lost,
                    })))
                }
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this agent has no children to restart".to_owned(),
                }),
            },
            PreparedRequest::CancelChild(child) => match &self.agents {
                Some((_, host)) => {
                    oath_execution::capability::agents::require_cancel(&authorization)?;
                    mark.dispatched(Vec::new())?;
                    let (text, value) = host.cancel_child(child)?;
                    Ok(Success::text(text).with_value(&value))
                }
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this agent has no children to cancel".to_owned(),
                }),
            },
            PreparedRequest::DelegateProgram(asked) => {
                let (_, host) = self.program_host()?;
                host.delegate_program(&authorization, &asked, self.extensions(), mark)
                    .await
                    .map(Success::from_extension)
            }
            PreparedRequest::TellProgram(words) => {
                let (_, host) = self.program_host()?;
                host.tell_program(&authorization, &words, mark)
                    .await
                    .map(Success::from_extension)
            }
            PreparedRequest::CancelProgram(given) => {
                oath_execution::capability::agents::require_cancel(&authorization)?;
                let (_, host) = self.program_host()?;
                host.cancel_program(&given, mark)
                    .await
                    .map(Success::from_extension)
            }
            PreparedRequest::RestartProgram(restart) => {
                let (given, with, extended) = *restart;
                let (_, host) = self.program_host()?;
                host.restart_program(&authorization, &given, &with, extended, mark)
                    .await
                    .map(Success::from_extension)
            }
            PreparedRequest::Extension(request) => match &self.extensions {
                Some((_, host)) => {
                    mark.dispatched(Vec::new())?;
                    host.run_tool(&authorization, &request)
                        .await
                        .map(Success::from_extension)
                }
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this host offers no extensions".to_owned(),
                }),
            },
            PreparedRequest::DelegateRemote(delegation) => match &self.extensions {
                Some((_, host)) => {
                    let (target, request) = *delegation;
                    let files = self.files_to_send(&authorization, &request)?;
                    host.delegate_remote(&authorization, &target, &request, files, mark)
                        .await
                        .map(Success::from_extension)
                }
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this agent delegates to no remote agent".to_owned(),
                }),
            },
            PreparedRequest::RemoteAnswer(answer) => match &self.extensions {
                Some((_, host)) => host
                    .answer_remote(&authorization, &answer, mark)
                    .await
                    .map(Success::from_extension),
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this agent delegated nothing to a remote agent".to_owned(),
                }),
            },
            PreparedRequest::Mcp(call) => match &self.extensions {
                Some((_, host)) => match host.call_mcp(&authorization, *call, mark).await {
                    Ok(result) => Ok(Success::from_extension(result)),
                    Err(failed) => {
                        let failed = *failed;
                        carried.taints = failed.taints;
                        carried.artifacts = failed.artifacts;
                        Err(failed.error)
                    }
                },
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this host offers no extensions".to_owned(),
                }),
            },
            PreparedRequest::Mine(arguments) => match &self.mining {
                Some((_, source)) => source
                    .run_tool(&authorization, &arguments)
                    .map(|(observation, value)| Success::text(observation).with_value(&value)),
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this host offers no mining".to_owned(),
                }),
            },
            PreparedRequest::About(request) => {
                match &self.about {
                    Some((_, about)) => about.run_tool(&authorization, &request).await.map(
                        |(observation, value)| {
                            Success::text(observation)
                                .with_value(&value)
                                .bounded_at(MAX_FILE_OBSERVATION_BYTES)
                        },
                    ),
                    None => Err(CapabilityError::UnsupportedOperation {
                        detail: "this host has nothing to say of itself".to_owned(),
                    }),
                }
            }
            PreparedRequest::History(request) => match &self.history {
                Some((_, history)) => history
                    .run_tool(&authorization, &request)
                    .map(|(observation, value)| Success::text(observation).with_value(&value)),
                None => Err(CapabilityError::UnsupportedOperation {
                    detail: "this host offers no history tools".to_owned(),
                }),
            },
            PreparedRequest::Python(_) => Err(CapabilityError::UnsupportedOperation {
                detail: "`python.execute` runs in the session's kernel, which the loop holds"
                    .to_owned(),
            }),
            PreparedRequest::Skill(_) => Err(CapabilityError::UnsupportedOperation {
                detail: "a skill's export runs with the host calls the loop answers".to_owned(),
            }),
            // What a person answered is the whole of it: whoever runs the
            // program gives it its search.
            PreparedRequest::ProgramSearch => Ok(Success::text(
                "you may search the web. You are given your search tool in a moment: end your \
                 turn now and you are told to go on"
                    .to_owned(),
            )),
            PreparedRequest::ArtifactRead(request) => {
                let lines = self.artifacts.read_authorized(authorization, &request)?;
                Ok(Success::text(render_lines(request.artifact_id, &lines))
                    .with_value(&lines_value(request.artifact_id, &lines)))
            }
            PreparedRequest::ArtifactSearch(request) => {
                let lines = self.artifacts.search_authorized(authorization, &request)?;
                Ok(Success::text(render_lines(request.artifact_id, &lines))
                    .with_value(&lines_value(request.artifact_id, &lines)))
            }
            // Refused, saying why, where the session's route takes no image,
            // before anything is read; then whatever is not an image of this
            // session a model is shown, and one classed to stay on the host
            // where the route does not reach its model on this host's network.
            PreparedRequest::ArtifactView { request, route } => {
                self.look(&authorization, &request, *route, cancel, &mut carried.spent)
                    .await
            }
            PreparedRequest::Browser(_) => Err(CapabilityError::UnsupportedOperation {
                detail: "a list of steps is done where what it asks can be".to_owned(),
            }),
            PreparedRequest::BrowserGo(site) => {
                oath_execution::capability::browser::require(&authorization, false)?;
                self.browser()?
                    .1
                    .let_go_to(authorization.context(), *site)
                    .await
            }
            PreparedRequest::BrowserDo(step) => {
                oath_execution::capability::browser::require(&authorization, true)?;
                self.browser()?
                    .1
                    .do_one(authorization.context(), &step, mark, cancel)
                    .await
            }
            PreparedRequest::BrowserReach(sites) => {
                oath_execution::capability::browser::require(&authorization, false)?;
                self.browser()?
                    .1
                    .let_reach(authorization.context(), sites)
                    .await
            }
            PreparedRequest::BrowserTrust(compared) => {
                oath_execution::capability::browser::require_trust(&authorization)?;
                self.browser()?
                    .1
                    .let_trust(authorization.context(), &compared)
                    .await
            }
            PreparedRequest::BrowserSend { stands } => {
                oath_execution::capability::browser::require_send(&authorization)?;
                self.browser()?
                    .1
                    .send(authorization.context(), stands, mark, cancel)
                    .await
            }
            PreparedRequest::WebSearch(settled) => {
                oath_execution::capability::web::require_search(&authorization)?;
                let Some((_, searcher)) = &self.web else {
                    return Err(CapabilityError::UnsupportedOperation {
                        detail: "this host searches no web".to_owned(),
                    });
                };
                searcher
                    .search(*settled, cancel)
                    .await
                    .map_err(|(error, spent)| {
                        carried.spent = spent;
                        error
                    })
            }
        }
    }
}

/// What one of the agent tools also does with agent programs' tasks.
fn descriptor_for_programs(descriptor: &mut ToolDescriptor) {
    let task = |about: &str| serde_json::json!({ "type": "string", "description": about });
    let either = |schema: &mut serde_json::Value| {
        if let Some(schema) = schema.as_object_mut() {
            schema.remove("required");
        }
    };
    match descriptor.name.as_str() {
        "agents.join" => {
            descriptor.description.push_str(
                " It waits for the tasks you gave agent programs as for children: name them in \
                 `program_task_ids`, or name nothing to wait for every one at work and to read \
                 each that ended meanwhile. A program's \
                 QUESTION ends it early as a child's does, and so does one that is paused \
                 because its plan, its time or its budget ran out: the join says what can be \
                 done about it.",
            );
            descriptor.input_schema["properties"]["program_task_ids"] =
                serde_json::json!({ "type": "array", "items": { "type": "string" } });
        }
        "agents.cancel" => {
            descriptor.description.push_str(
                " Or end a task you gave an agent program, named in `program_task_id`, at work \
                 or not: what it changed so far is kept as a change set.",
            );
            either(&mut descriptor.input_schema);
            descriptor.input_schema["properties"]["program_task_id"] =
                task("A task you gave an agent program, in place of `agent_id`.");
        }
        "agents.restart" => {
            descriptor.description.push_str(
                " Or take up a paused task you gave an agent program, named in \
                 `program_task_id`, where it was, with whatever it needs to go on: more time, \
                 more of its budget, or another model. One at work is given more with it too.",
            );
            either(&mut descriptor.input_schema);
            let properties = &mut descriptor.input_schema["properties"];
            properties["program_task_id"] =
                task("A task you gave an agent program, in place of `agent_id`.");
            properties["more_time_ms"] = serde_json::json!({ "type": "integer", "minimum": 1 });
            properties["more"] = serde_json::json!({
                "type": "object", "additionalProperties": false,
                "description": "How much more it may use of what its delegation limited.",
                "properties": {
                    "tokens": { "type": "integer", "minimum": 1 },
                    "plan_percent": { "type": "integer", "minimum": 1, "maximum": 100 },
                    "past_plan_tokens": { "type": "integer", "minimum": 1 },
                    "cost": { "type": "string" }
                }
            });
            properties["model"] = task("Another of its models to go on with.");
            properties["effort"] = task("Another effort to go on with.");
            properties["when_plan_returns"] = serde_json::json!({
                "type": "boolean",
                "description": "For one whose plan ran out: have it go on by itself when the plan returns. Nobody waits for it until then."
            });
            properties["say"] = task("What to tell it as it goes on.");
        }
        _ => {}
    }
}

/// How the host names a call it makes itself: no provider's name for one is this.
pub(crate) const HOSTS: &str = "host";

/// What the route whose answer called an `artifact.view` is to it, as the
/// loop says before the view runs ([`PreparedCall::on_route`]). Neither,
/// until it says, so a view never told is refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ViewRoute {
    /// Whether its model takes an image.
    pub takes_images: bool,
    /// The most pixels a side of one its model sees, where it says.
    pub image_side: Option<u32>,
    /// Whether it reaches its model on this host's network, at a loopback
    /// or a private address, or is the scripted model in the host's own
    /// process: what an image classed `SENSITIVE` or `SECRET_ADJACENT` is
    /// shown only.
    pub on_host: bool,
    /// What files its model's provider reads itself, and the most of each.
    pub files: oath_inference::files::FilesTaken,
    /// How much of its model's input one look may take, in tokens, where that is known.
    pub room: Option<u64>,
    /// What a page drawn is taken to cost of it, and one drawn to be looked at closely.
    pub page_tokens: (u64, u64),
    /// The most another model may be paid to write down what a recording says, in
    /// micro-units, where its turn's cost is bounded.
    pub may_spend_micros: Option<u64>,
    /// The most tokens it may have other models write, where the turn is held to so many.
    pub may_write: Option<u64>,
}

/// Parse a process control call: its arguments, under its tool's name.
fn control(tool: &str, arguments: &str) -> Result<ProcessControl, CapabilityError> {
    let op = match tool {
        "process.read" => "READ",
        "process.stdin" => "STDIN",
        "process.signal" => "SIGNAL",
        "process.stop" => "STOP",
        _ => "STATUS",
    };
    let mut value: serde_json::Value = parse(arguments)?;
    let Some(object) = value.as_object_mut() else {
        return Err(CapabilityError::InvalidArguments {
            detail: "the arguments are an object".to_owned(),
        });
    };
    object.insert("op".to_owned(), serde_json::Value::String(op.to_owned()));
    serde_json::from_value(value).map_err(|e| CapabilityError::InvalidArguments {
        detail: e.to_string(),
    })
}

/// A process control's outcome, for the model.
fn render_control(outcome: ControlOutcome) -> Success {
    let describe = |report: &oath_execution::background::Report| {
        let status = match report.exit_code {
            Some(code) => format!("{:?} with exit code {code}", report.status),
            None => format!("{:?}", report.status),
        };
        let mut described = format!(
            "{} ({}) is {status}; {} bytes stdout and {} bytes stderr so far",
            report.process_id, report.program, report.stdout_total, report.stderr_total
        );
        // A bound its sandbox reached, as `exec`'s summary says it.
        if let Some(limit) = report.limit_reached {
            described.push('\n');
            described.push_str(oath_execution::capability::process::limit_notice(limit));
        }
        if report.by_person {
            described.push('\n');
            described.push_str(oath_execution::capability::process::STOPPED_BY_PERSON);
        }
        if let Some(why) = &report.uncovered {
            described.push('\n');
            described.push_str(&oath_execution::capability::process::uncovered_notice(why));
        }
        // What it created that the host set aside, told where its end is.
        if let Some(notice) = oath_execution::protected::notice(&report.protected_paths) {
            described.push('\n');
            described.push_str(&notice);
        }
        described
    };
    match outcome {
        ControlOutcome::Read {
            stdout,
            stderr,
            report,
        } => {
            let mut rendered = describe(&report);
            for (name, stream) in [("stdout", &stdout), ("stderr", &stderr)] {
                rendered.push_str(&format!(
                    "\n--- {name} from {} to {} (next: {}_from={}) ---",
                    stream.from, stream.to, name, stream.to
                ));
                if stream.skipped > 0 {
                    rendered.push_str(&format!(
                        "\n({} earlier bytes are no longer kept)",
                        stream.skipped
                    ));
                }
                if !stream.text.is_empty() {
                    rendered.push('\n');
                    rendered.push_str(&stream.text);
                }
            }
            let value = serde_json::json!({
                "stdout": stdout,
                "stderr": stderr,
                "status": report_value(&report),
            });
            Success {
                observation: rendered,
                artifacts: report.artifacts,
                value: Some(value),
                sources: Vec::new(),
                read_messages: Vec::new(),
                state: Vec::new(),
                viewed: Vec::new(),
                spent: Vec::new(),
                taints: Vec::new(),
                worth: None,
                bound: MAX_OBSERVATION_BYTES,
            }
        }
        ControlOutcome::Written => Success::text("written"),
        ControlOutcome::Signalled => Success::text("signalled"),
        ControlOutcome::Report(report) => Success {
            observation: describe(&report),
            value: Some(report_value(&report)),
            artifacts: report.artifacts,
            sources: Vec::new(),
            read_messages: Vec::new(),
            state: Vec::new(),
            viewed: Vec::new(),
            spent: Vec::new(),
            taints: Vec::new(),
            worth: None,
            bound: MAX_OBSERVATION_BYTES,
        },
        // A wait's answer names each process and how it ended, or that it
        // still runs.
        ControlOutcome::Reports(reports) => {
            let ended = reports.iter().filter(|r| r.status.is_terminal()).count();
            let mut observation = format!(
                "{ended} of the {} process(es) waited for ended",
                reports.len()
            );
            for report in &reports {
                observation.push('\n');
                observation.push_str(&describe(report));
            }
            Success {
                observation,
                value: Some(serde_json::json!({
                    "processes": reports.iter().map(report_value).collect::<Vec<_>>(),
                })),
                artifacts: reports
                    .iter()
                    .flat_map(|report| report.artifacts.iter().copied())
                    .collect(),
                sources: Vec::new(),
                read_messages: Vec::new(),
                state: Vec::new(),
                viewed: Vec::new(),
                spent: Vec::new(),
                taints: Vec::new(),
                worth: None,
                bound: MAX_OBSERVATION_BYTES,
            }
        }
    }
}

/// A held process's report, as a host call returns it: `limit_reached`
/// beside its status once it ended at a bound, left out otherwise, as
/// `exec`'s is.
fn report_value(report: &oath_execution::background::Report) -> serde_json::Value {
    let mut value = serde_json::json!({
        "process_id": report.process_id,
        "program": report.program,
        "status": report.status,
        "exit_code": report.exit_code,
        "stdout_total": report.stdout_total,
        "stderr_total": report.stderr_total,
        "artifacts": report.artifacts,
    });
    if let (Some(limit), Some(object)) = (report.limit_reached, value.as_object_mut()) {
        object.insert("limit_reached".to_owned(), serde_json::json!(limit));
    }
    if let (true, Some(object)) = (report.by_person, value.as_object_mut()) {
        object.insert("by_person".to_owned(), serde_json::json!(true));
    }
    value
}

/// Artifact lines, as a host call returns them.
fn lines_value(artifact_id: ArtifactId, lines: &[ArtifactLine]) -> serde_json::Value {
    serde_json::json!({ "artifact_id": artifact_id, "lines": lines })
}

/// Artifact lines, numbered, for the model.
fn render_lines(artifact_id: ArtifactId, lines: &[ArtifactLine]) -> String {
    let mut rendered = format!("{artifact_id}: {} line(s)\n", lines.len());
    for line in lines {
        rendered.push_str(&format!("{:>5}  {}\n", line.number, line.text));
    }
    rendered
}

/// A tool call whose authority is decided and not yet exercised.
///
/// Holds the capability SDK's [`Authorization`], which only the SDK can mint,
/// so an effect cannot be reached through this type without a decision.
#[derive(Debug)]
pub struct PreparedCall {
    operation_id: OperationId,
    call: ToolCall,
    authorization: Authorization,
    request: PreparedRequest,
}

impl PreparedCall {
    /// This call, held to what its person was shown as they were last asked about it, as `db` has the
    /// questions: a file that is another by now is not the one they said yes of. What they were shown before
    /// that they have since seen anew. Every call is made so before it runs.
    ///
    /// # Errors
    ///
    /// The store's: a call whose questions cannot be read does not run.
    pub(crate) fn held_to_what_was_asked(
        mut self,
        db: &oath_store::Database,
    ) -> oath_store::StoreResult<Self> {
        if matches!(self.request, PreparedRequest::Patch(_)) {
            let asked = oath_store::repository::approval::list_for_operation(
                &db.reader()?,
                self.operation_id,
            )?;
            let last = (asked.into_iter())
                .filter(|one| one.change.is_some())
                .max_by_key(|one| (one.created_at, one.id))
                .and_then(|one| one.change);
            self.authorization = self.authorization.as_asked(last);
        }
        Ok(self)
    }

    /// The capabilities decided for the call and the grants that allowed them, in the same order:
    /// what its record names.
    #[must_use]
    pub fn granted(
        &self,
    ) -> (
        Vec<oath_core::capability::Capability>,
        Vec<oath_core::ids::GrantId>,
    ) {
        let mut capabilities = self.authorization.capabilities();
        let mut grants = self.authorization.grant_ids();
        // Those of the files a browser is given, asked over what its agent's own tools read.
        if let PreparedRequest::Browser(asked) = &self.request
            && let Some(files) = &asked.files
        {
            capabilities.extend(files.capabilities());
            grants.extend(files.grant_ids());
        }
        (capabilities, grants)
    }

    /// The children a join waits for, when the call is `agents.join`.
    #[must_use]
    pub fn join_targets(&self) -> Option<&crate::agents::JoinTargets> {
        match &self.request {
            PreparedRequest::Join { targets, .. } => Some(targets),
            _ => None,
        }
    }

    /// Whether the call is one the turn's external-call budget counts: a send
    /// to a remote agent, a delegation or an answer to a remote task's question,
    /// or a task given to an agent program.
    #[must_use]
    pub const fn sends_to_another_agent(&self) -> bool {
        matches!(
            self.request,
            PreparedRequest::DelegateRemote(_)
                | PreparedRequest::RemoteAnswer(_)
                | PreparedRequest::DelegateProgram(_)
        )
    }

    /// The messages that end a join early, when the call is a model's
    /// `agents.join` and its children have any: it returns at once with them,
    /// and they are read.
    #[must_use]
    pub fn join_wake(&self) -> &[oath_core::agent::AgentMessage] {
        match &self.request {
            PreparedRequest::Join { wake, .. } => wake,
            _ => &[],
        }
    }

    /// Keep a join to `targets`, the children and remote tasks it was first
    /// resolved to, with `wake` the messages from them that end it early: for
    /// a join from code prepared again once it has waited inside its
    /// execution, since one that names none resolves to the caller's running
    /// children, which by then have ended. Its targets are resolved once, as a
    /// held join's are.
    pub fn keep_join_targets(
        &mut self,
        kept: crate::agents::JoinTargets,
        woken_by: Vec<oath_core::agent::AgentMessage>,
    ) {
        if let PreparedRequest::Join { targets, wake } = &mut self.request {
            *targets = kept;
            *wake = woken_by;
        }
    }

    /// Leave out of a join's wake the messages `shown` names: an earlier
    /// join of the same execution showed them to its code, which its model
    /// has yet to be told of, so they stay unread, and this join neither
    /// ends early for them nor shows them again.
    pub fn without_wake(&mut self, shown: &[oath_core::ids::AgentMessageId]) {
        if let PreparedRequest::Join { wake, .. } = &mut self.request {
            wake.retain(|message| !shown.contains(&message.id));
        }
    }

    /// Say what the session's current route is to an `artifact.view`:
    /// whether it takes an image, which the view is refused where it does
    /// not, and whether it reaches its model on this host's network, without
    /// which an image classed `SENSITIVE` or `SECRET_ADJACENT` is refused;
    /// nothing for any other call. A view never told is refused.
    pub fn on_route(&mut self, view_route: ViewRoute) {
        match &mut self.request {
            PreparedRequest::ArtifactView { route, .. } => **route = view_route,
            PreparedRequest::WebSearch(settled) => {
                settled.may_spend_micros = view_route.may_spend_micros;
                settled.may_write = view_route.may_write;
            }
            PreparedRequest::Browser(steps) => {
                steps.takes_images = view_route.takes_images;
                steps.image_side = view_route.image_side;
            }
            _ => {}
        }
    }

    /// The integration a call of a remote or local MCP server's tool is.
    #[must_use]
    pub fn mcp_integration(&self) -> Option<oath_core::ids::ExtensionId> {
        match &self.request {
            PreparedRequest::Mcp(call) => {
                Some(crate::extensions::ExtensionHost::integration_of(call))
            }
            _ => None,
        }
    }

    /// The processes a `process.wait` names.
    #[must_use]
    pub fn waited_processes(&self) -> Option<&[oath_core::ids::ProcessId]> {
        match &self.request {
            PreparedRequest::Control(ProcessControl::Wait { process_ids }) => Some(process_ids),
            _ => None,
        }
    }

    /// The code to run, when the call is `python.execute`.
    #[must_use]
    pub const fn python(&self) -> Option<&PythonRequest> {
        match &self.request {
            PreparedRequest::Python(request) => Some(request),
            _ => None,
        }
    }

    /// The command to run to its end, when the call is `exec`.
    #[must_use]
    pub const fn command(&self) -> Option<&ExecRequest> {
        match &self.request {
            PreparedRequest::Exec(request) => Some(request),
            _ => None,
        }
    }

    /// Whether it is a list of steps for a browser, which may ask as it is done.
    #[must_use]
    pub const fn works_a_browser(&self) -> bool {
        matches!(self.request, PreparedRequest::Browser(_))
    }

    /// The invocation, when this is a call of an executable skill's export.
    #[must_use]
    pub fn skill(&self) -> Option<&crate::skills::SkillCall> {
        match &self.request {
            PreparedRequest::Skill(call) => Some(call),
            _ => None,
        }
    }
}

/// The longest a Python execution may run: as long as `exec` may.
pub const MAX_PYTHON_TIMEOUT_MS: u64 = oath_execution::capability::process::MAX_TIMEOUT_MS;

/// How long a Python execution may run when the call does not say: ten
/// minutes.
///
/// **Provisional**: long enough for a test suite, short enough that a runaway
/// loop ends inside a turn. A timeout interrupts the code; it does not end the
/// kernel.
pub const DEFAULT_PYTHON_TIMEOUT_MS: u64 = 10 * 60 * 1000;

/// A `python.execute` call's arguments.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PythonRequest {
    /// The code.
    pub code: String,
    /// How long it may run, in milliseconds.
    pub timeout_ms: Option<u64>,
}

impl PythonRequest {
    fn checked(self) -> Result<Self, CapabilityError> {
        match self.timeout_ms {
            Some(0) => Err(CapabilityError::InvalidArguments {
                detail: "timeout_ms must be at least 1".to_owned(),
            }),
            Some(ms) if ms > MAX_PYTHON_TIMEOUT_MS => Err(CapabilityError::InvalidArguments {
                detail: format!("timeout_ms must be at most {MAX_PYTHON_TIMEOUT_MS}"),
            }),
            _ => Ok(self),
        }
    }

    /// How long it may run.
    #[must_use]
    pub fn timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.timeout_ms.unwrap_or(DEFAULT_PYTHON_TIMEOUT_MS))
    }
}

/// The schema of `exec`'s and `process.start`'s `grants`: capability
/// requests for that process alone, `network.connect` over destinations,
/// `network.lan` over those of the person's own network and
/// `workspace.secret_path_read` over the secret paths its sandbox then leaves
/// unmasked. One shape for both, which capability takes which list the host's
/// to check, with the bounds: eight destinations and eight paths a process, all
/// its grants together.
fn process_grants_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "array",
        "items": {
            "type": "object",
            "required": ["capability"],
            "additionalProperties": false,
            "properties": {
                "capability": {
                    "type": "string",
                    "enum": ["network.connect", "network.lan", "workspace.secret_path_read"]
                },
                "destinations": {
                    "type": "array",
                    "minItems": 1,
                    "items": { "type": "string" }
                },
                "paths": {
                    "type": "array",
                    "minItems": 1,
                    "items": { "type": "string" }
                }
            }
        }
    })
}

/// The schema of `exec`'s and `process.start`'s `env_refs`: a variable,
/// `[A-Z_][A-Z0-9_]*`, to the name of the `process:<name>` credential
/// binding whose value, or stand-in, goes in it. The host checks the names and
/// the bound of eight.
fn env_refs_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "additionalProperties": { "type": "string" }
    })
}

/// A parsed call, by tool.
#[derive(Debug)]
enum PreparedRequest {
    Read(ReadRequest),
    Search(SearchRequest),
    Patch(PatchRequest),
    Exec(ExecRequest),
    Start(StartRequest),
    Control(ProcessControl),
    ArtifactRead(ArtifactReadRequest),
    ArtifactSearch(ArtifactSearchRequest),
    /// `artifact.view`, and what the session's current route is to it,
    /// which the loop says.
    ArtifactView {
        request: Box<ViewRequest>,
        route: Box<ViewRoute>,
    },
    Python(PythonRequest),
    Skill(Box<crate::skills::SkillCall>),
    Memory(crate::memory_tools::MemoryToolRequest),
    History(crate::history_tools::HistoryToolRequest),
    About(crate::about_oath::Request),
    /// `history.mine`, with its arguments.
    Mine(String),
    Extension(crate::extensions::ExtensionToolRequest),
    Mcp(Box<crate::extensions::McpCall>),
    Delegate(Box<crate::agents::DelegateRequest>),
    /// `agents.join`: the children it waits for, and the messages that end
    /// it early, none for the host's own join at a turn's end.
    Join {
        targets: crate::agents::JoinTargets,
        wake: Vec<oath_core::agent::AgentMessage>,
    },
    /// `agents.delegate_remote`: the remote agent and what is sent it.
    DelegateRemote(
        Box<(
            crate::remote_tasks::RemoteTarget,
            crate::remote_tasks::DelegateRemoteRequest,
        )>,
    ),
    /// `agents.message` answering a remote task's question, checked.
    RemoteAnswer(Box<crate::remote_tasks::RemoteAnswer>),
    /// `agents.delegate_program`: the program and its task, resolved.
    DelegateProgram(Box<crate::program_tasks::Asked>),
    /// `agents.message` to a program's task, checked.
    TellProgram(Box<crate::session::ProgramWords>),
    /// `agents.cancel`, of a task the caller gave a program.
    CancelProgram(Box<oath_core::program_agent::ProgramTask>),
    /// `agents.restart`, of a task the caller gave a program: what it goes on
    /// with, as asked and as checked.
    RestartProgram(
        Box<(
            oath_core::program_agent::ProgramTask,
            crate::session::GoingOn,
            oath_core::event::ProgramTaskExtended,
        )>,
    ),
    /// `agents.cancel`, against the caller's own child.
    CancelChild(oath_core::ids::AgentId),
    /// `agents.restart`, of the caller's own lost child.
    Restart(oath_core::ids::AgentId),
    /// `changeset.publish`, of a change set the caller's child made.
    Publish(oath_core::ids::ChangeSetId),
    /// `memory.note`, in the caller's own working memory.
    Note(crate::working_memory::NoteRequest),
    /// `agents.message`, checked.
    Message(Box<crate::messages::MessageRequest>),
    /// [`PROGRAM_SEARCH`]: what a person answered is the whole of it.
    ProgramSearch,
    /// `web.search`, checked, and who answers it.
    WebSearch(Box<crate::searching::Settled>),
    /// `browser`: its steps, each checked, and the sites it was authorized to go to.
    Browser(Box<crate::browsers::Ready>),
    /// [`crate::browsers::GO`]: the site.
    BrowserGo(Box<oath_execution::capability::browser::Site>),
    /// [`crate::browsers::DO`]: the step.
    BrowserDo(Box<oath_browser::step::Step>),
    /// [`crate::browsers::REACH`]: whom the agent's own pages would ask.
    BrowserReach(Vec<oath_execution::capability::browser::Site>),
    /// [`crate::browsers::TRUST`]: the machine whose own certificate would be trusted.
    BrowserTrust(crate::browsers::Compared),
    /// [`crate::browsers::SEND`]: whether what was answered stands for more than this once.
    BrowserSend {
        stands: bool,
    },
}

/// How long a command may run, as its tool says it.
fn exec_timeout_words() -> String {
    format!(
        "The most it may run: {DEFAULT_TIMEOUT_MS} where you say nothing, up to {MAX_TIMEOUT_MS}, \
         or up to {MAX_UNWAITED_TIMEOUT_MS} with wait_seconds."
    )
}

/// Whether a child working in a view of `mode` is offered the direct tool
/// `name`: never a background process or a signal, `patch` only in an
/// `OVERLAY_RW` view it may change, and `exec` there or in an `EPHEMERAL` one
/// it builds and tests in.
fn child_offered(mode: oath_core::workspace::WorkspaceMode, name: &str) -> bool {
    use oath_core::workspace::WorkspaceMode as Mode;
    match name {
        "patch" => mode == Mode::OverlayRw,
        "exec" | EXEC_END | EXEC_WAIT => matches!(mode, Mode::OverlayRw | Mode::Ephemeral),
        _ => !name.starts_with("process."),
    }
}

/// `process.wait`'s arguments.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WaitRequest {
    process_ids: Vec<oath_core::ids::ProcessId>,
}

/// `changeset.publish`'s arguments.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishRequest {
    changeset_id: oath_core::ids::ChangeSetId,
}

impl ToolCatalog {
    /// What `call` would change of a file, for the question its person is asked about it: nothing for a call
    /// that is no patch.
    pub(crate) fn change_asked(
        &self,
        call: &ToolCall,
    ) -> Option<oath_core::capability::AskedChange> {
        let request = (call.name == "patch")
            .then(|| parse::<PatchRequest>(&call.arguments).ok())
            .flatten()?;
        self.filesystem.change_asked(&request)
    }
}

/// What a `changeset.publish` call publishes, as an agent's act, for the
/// question its approval asks; `None` for any other call, or one whose
/// arguments do not parse, which the call's own dispatch has refused before
/// anything was asked.
pub(crate) fn publication_of(call: &ToolCall) -> Option<oath_execution::Publication> {
    (call.name == "changeset.publish")
        .then(|| parse::<PublishRequest>(&call.arguments).ok())
        .flatten()
        .map(|request| oath_execution::Publication::by_agent(request.changeset_id))
}

/// What a refusal of `call` adds for the model when its arguments name a
/// secret-looking workspace path, as `rules` judge one: that `inspect.file`
/// reads it once the person allows it. `None` for any other failure: one that
/// is no refusal, the person's own refusal of it earlier in the task (they are
/// not asked again), a refusal of `inspect.file` itself, or arguments naming
/// no secret path. A model refused `exec` over `.env` for want of a grant read
/// the refusal as its secret refused, never learning it could ask.
fn secret_path_note(
    call: &ToolCall,
    error: &CapabilityError,
    rules: &oath_execution::secret_paths::SecretRules,
) -> Option<String> {
    let CapabilityError::Denied { reason, .. } = error else {
        return None;
    };
    if matches!(
        reason,
        oath_core::capability::DenialReason::ApprovalDenied { .. }
    ) || call.name == "inspect.file"
    {
        return None;
    }
    let named = secret_paths_named(call, rules);
    let (last, rest) = named.split_last()?;
    let paths = if rest.is_empty() {
        format!("{last} looks like a secret")
    } else {
        format!("{} and {last} look like secrets", rest.join(", "))
    };
    Some(format!(
        "{paths}: inspect.file reads one once the person allows it; name it to inspect.file \
         and the person is asked"
    ))
}

/// The secret-looking workspace paths `call` names, at most three, each as
/// `rules` judge a workspace-relative path: an `exec` argument, whole, and each
/// word of the script a shell is given with `-c`; and any `path` or `paths` an
/// argument holds. Never other text, a message or a patch's content, whose
/// words name no file. A path from the root, one leaving the workspace or a
/// URL is no workspace path and is not named.
fn secret_paths_named(
    call: &ToolCall,
    rules: &oath_execution::secret_paths::SecretRules,
) -> Vec<String> {
    fn paths<'a>(value: &'a serde_json::Value, out: &mut Vec<&'a str>) {
        match value {
            serde_json::Value::Array(items) => items.iter().for_each(|v| paths(v, out)),
            serde_json::Value::Object(fields) => {
                for (key, field) in fields {
                    match (key.as_str(), field) {
                        ("path", serde_json::Value::String(path)) => out.push(path),
                        ("paths", serde_json::Value::Array(items)) => {
                            out.extend(items.iter().filter_map(serde_json::Value::as_str));
                        }
                        _ => paths(field, out),
                    }
                }
            }
            _ => {}
        }
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&call.arguments) else {
        return Vec::new();
    };
    let mut candidates: Vec<&str> = Vec::new();
    paths(&value, &mut candidates);
    if call.name == "exec"
        && let Some(argv) = value.get("argv").and_then(serde_json::Value::as_array)
    {
        let argv: Vec<&str> = argv.iter().filter_map(serde_json::Value::as_str).collect();
        candidates.extend(argv.iter().copied());
        let shell = argv.first().is_some_and(|program| {
            matches!(
                program.rsplit('/').next(),
                Some("sh" | "bash" | "zsh" | "dash" | "ksh")
            )
        });
        if shell
            && matches!(argv.get(1), Some(&("-c" | "-lc")))
            && let Some(script) = argv.get(2)
        {
            candidates
                .extend(script.split(|c: char| c.is_whitespace() || ";|&<>()'\"`=,".contains(c)));
        }
    }
    let mut named: Vec<String> = Vec::new();
    for word in candidates {
        let word = word.trim_start_matches("./");
        // Text with spaces in it is a script or a message, whose last part
        // after a `/` could read as a name it never was.
        if word.is_empty()
            || word.contains(char::is_whitespace)
            || word.starts_with('/')
            || word.split('/').any(|part| part == "..")
            || word.contains("://")
        {
            continue;
        }
        if let Some(secret) = rules.secret(word)
            && !named.contains(&secret)
        {
            named.push(secret);
            if named.len() == 3 {
                break;
            }
        }
    }
    named
}

/// The outcome of a call that could not complete.
fn failure(operation_id: OperationId, call: &ToolCall, error: &CapabilityError) -> ToolOutcome {
    ToolOutcome {
        operation_id,
        kind: call.name.clone(),
        recovery_strategy: recovery_for_call(&call.name, &call.arguments),
        status: outcome_status(error),
        observation: truncate(&render_error(&call.name, error)),
        error: Some(truncate(&error.to_string())),
        artifacts: Vec::new(),
        denied: error.is_denial(),
        approval_required: match error {
            CapabilityError::ApprovalRequired {
                capability,
                workspace_id,
                resource_scope,
            } => Some((capability.clone(), *workspace_id, resource_scope.clone())),
            _ => None,
        },
        to_find: match error {
            CapabilityError::NamesToFind { names } => names.clone(),
            _ => Vec::new(),
        },
        value: None,
        error_kind: Some(error.sdk_kind()),
        sources: Vec::new(),
        read_messages: Vec::new(),
        state: Vec::new(),
        evidence_authority: None,
        viewed: Vec::new(),
        spent: Vec::new(),
        needs_sign_in: matches!(error, CapabilityError::SignInNeeded { .. }),
        taints: Vec::new(),
    }
}

/// What a failed call's answer still carried into its task: a private MCP
/// server's error result, its words in the failure the agent reads
/// ([`crate::extensions::CallFailure`]), and a stopped command's output; empty
/// for every other failure.
#[derive(Default)]
struct Carried {
    taints: Vec<crate::taint::Tainting>,
    artifacts: Vec<ArtifactId>,
    /// What other models it asked were paid all the same.
    spent: Vec<oath_core::inference::Usage>,
    /// A command stopped at its timeout or by a cancellation: what it
    /// printed until then, as its observation renders it, and its summary.
    stopped: Option<(String, String)>,
}

pub(crate) struct Success {
    pub(crate) observation: String,
    pub(crate) artifacts: Vec<ArtifactId>,
    value: Option<serde_json::Value>,
    sources: Vec<oath_core::context::SourceFile>,
    read_messages: Vec<oath_core::ids::AgentMessageId>,
    pub(crate) state: Vec<oath_store::StateMutation>,
    pub(crate) viewed: Vec<Arc<Viewed>>,
    /// What other models asked for it were paid.
    pub(crate) spent: Vec<oath_core::inference::Usage>,
    taints: Vec<crate::taint::Tainting>,
    /// The evidence authority it carries, where that is weaker than its tool's.
    worth: Option<oath_core::authority::EvidenceAuthority>,
    /// The most of `observation` recorded: [`MAX_OBSERVATION_BYTES`], or a
    /// file read's [`MAX_FILE_OBSERVATION_BYTES`].
    bound: usize,
}

impl Success {
    fn from_extension(result: crate::extensions::ToolResult) -> Self {
        Self {
            observation: result.observation,
            artifacts: result.artifacts,
            value: Some(result.value),
            sources: Vec::new(),
            read_messages: Vec::new(),
            state: result.state,
            viewed: Vec::new(),
            spent: Vec::new(),
            taints: result.taints,
            worth: None,
            bound: MAX_OBSERVATION_BYTES,
        }
    }

    pub(crate) fn text(observation: impl Into<String>) -> Self {
        Self {
            observation: observation.into(),
            artifacts: Vec::new(),
            value: None,
            sources: Vec::new(),
            read_messages: Vec::new(),
            state: Vec::new(),
            viewed: Vec::new(),
            spent: Vec::new(),
            taints: Vec::new(),
            worth: None,
            bound: MAX_OBSERVATION_BYTES,
        }
    }

    /// Recorded within `bound` rather than [`MAX_OBSERVATION_BYTES`]: a file
    /// read's, whose rendering fits its lines to the bound itself.
    pub(crate) fn bounded_at(mut self, bound: usize) -> Self {
        self.bound = bound;
        self
    }

    pub(crate) fn with_sources(mut self, sources: Vec<oath_core::context::SourceFile>) -> Self {
        self.sources = sources;
        self
    }

    pub(crate) fn with_value(mut self, value: &impl serde::Serialize) -> Self {
        self.value = serde_json::to_value(value).ok();
        self
    }

    /// Worth no more than `authority` as evidence.
    pub(crate) const fn worth(
        mut self,
        authority: oath_core::authority::EvidenceAuthority,
    ) -> Self {
        self.worth = Some(authority);
        self
    }

    fn reading(mut self, messages: Vec<oath_core::ids::AgentMessageId>) -> Self {
        self.read_messages = messages;
        self
    }

    pub(crate) fn tainted(mut self, taints: Vec<crate::taint::Tainting>) -> Self {
        self.taints = taints;
        self
    }
}

fn parse<T: serde::de::DeserializeOwned>(arguments: &str) -> Result<T, CapabilityError> {
    serde_json::from_str(arguments).map_err(|e| CapabilityError::InvalidArguments {
        detail: e.to_string(),
    })
}

/// How a failed capability call leaves the operation.
///
/// An externally ambiguous outcome is [`OperationStatus::Unknown`], and it
/// "must not be collapsed into either" success or failure.
/// [`OperationStatus::Failed`] is a promise — "the effect definitely did not
/// happen" — and a timeout cannot make it.
///
/// A timed-out `exec` is the case that matters. The supervisor ends the whole
/// sandbox before it reports, so nothing is still running, but what the
/// command did before it was stopped is not known: it may have done its work,
/// half of it, or none. The runtime does not know, and `UNKNOWN` is the answer
/// that says so. (Before the sandbox it was worse: only the direct child was
/// signalled, and a descendant was once observed touching the workspace three
/// seconds after the call returned.) That is also what puts the row in
/// [`oath_store::repository::operation::list_unsettled`], where recovery looks.
///
/// An MCP call whose answer was lost after it was sent, and a skill that could
/// write the workspace and stopped part way, are the same case
/// ([`CapabilityError::Interrupted`]).
///
/// Everything else is a definite failure: a refusal never ran, a missing path
/// never opened, a rejected argument never reached the filesystem.
const fn outcome_status(error: &CapabilityError) -> OperationStatus {
    match error {
        CapabilityError::Timeout { .. }
        | CapabilityError::Cancelled { .. }
        | CapabilityError::Interrupted { .. } => OperationStatus::Unknown,
        _ => OperationStatus::Failed,
    }
}

/// How an interruption to a call of `tool` with `arguments` may be
/// recovered: as [`recovery_for`] says for the tool, except that a message to
/// a remote task is a send to a remote agent, `NON_IDEMPOTENT_AMBIGUOUS`,
/// where one between agents is this host's own record.
pub(crate) fn recovery_for_call(tool: &str, arguments: &str) -> RecoveryStrategy {
    if tool == "agents.message" && crate::messages::addresses_remote_task(arguments) {
        return RecoveryStrategy::NonIdempotentAmbiguous;
    }
    // One its sandbox lets change nothing.
    if tool == "exec"
        && serde_json::from_str::<ExecRequest>(arguments).is_ok_and(|request| request.reads_only)
    {
        return RecoveryStrategy::SafeRetry;
    }
    // Its pages are gone with its host, and a list that does nothing on one is done again.
    if tool == crate::browsers::TOOL && crate::browsers::only_reads(arguments) {
        return RecoveryStrategy::Recompute;
    }
    recovery_for(tool)
}

/// How an interruption to this tool may be recovered.
pub(crate) fn recovery_for(tool: &str) -> RecoveryStrategy {
    match tool {
        // A search changes nothing: asked again, it is another, paid for again.
        crate::searching::TOOL
        | crate::browsers::GO
        | crate::browsers::REACH
        | crate::browsers::TRUST => RecoveryStrategy::Recompute,
        // A read has no side effect at all.
        "inspect.file"
        | "inspect.search"
        | "artifact.read"
        | "artifact.search"
        | "artifact.view"
        | "agents.join"
        | "process.read"
        | "process.status"
        | "process.wait"
        | "memory.search"
        | "memory.get"
        | "memory.related"
        | "memory.history"
        | "memory.as_of"
        | "memory.why"
        | "history.search"
        | "history.read"
        | "history.event"
        | "history.mine"
        | crate::about_oath::TOOL
        | "integrations.search_tools"
        | PROGRAM_SEARCH
        | crate::resources::TOOL => RecoveryStrategy::SafeRetry,
        // Taking up a skill records its activation once: done again, it
        // finds the activation and records nothing. Selecting an integration's
        // tool records the selection with the call's outcome, in one commit, so
        // one found unsettled never took effect, and selecting it again only
        // refreshes it. The call of the selected tool is an MCP tool's, which
        // its classification decides.
        "skills.activate" | "integrations.use" => RecoveryStrategy::SafeRetry,
        // Ending a child is settled by reading the agent registry: a child
        // with a result has ended, and cancelling it again changes nothing.
        // Admitting one, sending a message, and a memory's proposal or a
        // note are settled the same way, by whether this host's own store
        // committed it: a person is not asked what the store can
        // answer.
        // So is giving an agent program a task, or telling it something: the
        // store records it before the program is told, and a host that starts
        // finds it there.
        "agents.cancel"
        | "agents.delegate"
        | crate::program_tasks::TOOL
        | "agents.restart"
        | "agents.message"
        | "memory.propose"
        | "memory.note" => RecoveryStrategy::ReconcileAgentRegistry,
        // The supervisor commits a process's record before it spawns it, so
        // a record says it may have started and its absence that it did not.
        "process.start" => RecoveryStrategy::ReconcileSupervisor,
        // A staged local mutation with content hashes to reconcile against,
        // which is precisely what this strategy names; a publish has its own
        // journal, which host start reconciles.
        "patch" | "changeset.publish" => RecoveryStrategy::JournalReconcile,
        // Fail closed. Some commands are safe to re-run and the runtime cannot
        // tell which, so an interrupted `exec` is an ambiguous non-idempotent
        // effect blindly retrying one. The supervisor records what it started,
        // but a command's effects are not in the store, and a record says only
        // that it ran.
        _ => RecoveryStrategy::NonIdempotentAmbiguous,
    }
}

/// Render a capability failure for the model.
///
/// Typed errors rather than free-form prose, lets an error carry a recovery
/// hint. This is the rendering of both into the one observation the model
/// actually reads.
fn render_error(tool: &str, error: &CapabilityError) -> String {
    let mut rendered = format!("{tool} failed: {error}");
    if let Some(next) = error.suggested_tool() {
        rendered.push_str(&format!("\nsuggested next step: {next}"));
    }
    rendered
}

/// The first `bytes` of `text`, on a character boundary, marked when cut.
fn clip_end(text: &str, bytes: usize) -> String {
    if text.len() <= bytes {
        return text.to_owned();
    }
    let mut end = bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// The last `bytes` of `text`, on a character boundary, marked when cut: the
/// end of a short output is where it says how it went.
fn keep_end(text: &str, bytes: usize) -> String {
    if text.len() <= bytes {
        return text.to_owned();
    }
    let mut start = text.len() - bytes;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    format!("…{}", &text[start..])
}

/// Trim an observation to [`MAX_OBSERVATION_BYTES`] without splitting a
/// character.
fn truncate(text: &str) -> String {
    truncate_to(text, MAX_OBSERVATION_BYTES)
}

/// Trim an observation to `bound` bytes without splitting a character.
fn truncate_to(text: &str, bound: usize) -> String {
    if text.len() <= bound {
        return text.to_owned();
    }
    format!("{}\n… truncated", &text[..char_floor(text, bound)])
}

/// The largest character boundary of `text` at or before `at`.
fn char_floor(text: &str, at: usize) -> usize {
    let mut end = at.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}

/// Room [`read_observation`] keeps for its closing line, whatever it says:
/// every number in it is a line number or a byte count, at most twenty
/// digits each.
const READ_CLOSING_BYTES: usize = 256;

/// An `inspect.file` read as the model is shown it: the file's path, length
/// and hash, then its lines, numbered and whole, from the first the read
/// returned for as many as fit within [`MAX_FILE_OBSERVATION_BYTES`]; then,
/// unless the whole file is shown, a line saying which lines are and, when
/// the read stopped before the last line `request` asked for, the
/// `first_line` to read on from. A first line longer than a read shows is
/// shown cut, and said to be.
///
/// Before this was fixed, every read not of the whole file ended
/// "truncated; ask for a line range", a read of a range that reached the
/// file's end included, and one past 2 KiB was cut part way through a line by
/// [`truncate`], which kept neither that line whole nor where to read on.
fn read_observation(
    content: &oath_execution::capability::filesystem::FileContent,
    request: &ReadRequest,
) -> String {
    let mut out = format!(
        "{} ({} lines, hash {})\n",
        content.path, content.total_lines, content.content_hash
    );
    let room = MAX_FILE_OBSERVATION_BYTES.saturating_sub(READ_CLOSING_BYTES);
    // The first and last line shown, and a cut first line's bytes shown of
    // its own.
    let mut shown: Option<(u64, u64)> = None;
    let mut cut: Option<(usize, usize)> = None;
    for line in &content.lines {
        let number = format!("{:>5}  ", line.number);
        if out.len() + number.len() + line.text.len() + 1 > room {
            if shown.is_none() {
                let kept = char_floor(
                    &line.text,
                    room.saturating_sub(out.len() + number.len() + "…\n".len()),
                );
                out.push_str(&format!("{number}{}…\n", &line.text[..kept]));
                cut = Some((kept, line.text.len()));
                shown = Some((line.number, line.number));
            }
            break;
        }
        out.push_str(&number);
        out.push_str(&line.text);
        out.push('\n');
        shown = Some((shown.map_or(line.number, |(first, _)| first), line.number));
    }
    let total = content.total_lines;
    let Some((first, last)) = shown else {
        // Nothing shown: an empty file says all there is in its first line;
        // a read from past the end of one that is not, says so.
        if total > 0 {
            out.push_str(&format!(
                "(line {} is past the end of the file, which has {total})\n",
                request.first_line.unwrap_or(1)
            ));
        }
        return out;
    };
    if first == 1 && last == total && cut.is_none() {
        return out;
    }
    let mut said = match cut {
        Some((kept, of)) => format!(
            "(line {first} of {total} shown, cut at {kept} of its {of} bytes, the most a read \
             shows"
        ),
        None if first == last => format!("(line {first} of {total} shown"),
        None => format!("(lines {first} to {last} of {total} shown"),
    };
    let asked_to = request.last_line.map_or(total, |asked| asked.min(total));
    if last < asked_to {
        said.push_str(&format!("; continue at first_line {}", last + 1));
    }
    said.push_str(")\n");
    out.push_str(&said);
    out
}

/// What a read showed the model, as [`read_observation`] wrote it: the
/// file's length and the lines shown whole, first to last. Read back by
/// evaluation, which credits a critical file read by what it showed rather
/// than by how its call was written; kept beside the function that writes the
/// text so a change to one is a change to both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReadShown {
    /// How many lines the file had.
    pub(crate) total: u64,
    /// The first and last line shown whole, if any was: a first line shown
    /// cut, the only line a read cuts, is none.
    pub(crate) lines: Option<(u64, u64)>,
}

impl ReadShown {
    /// Whether every line from `first` to `last` was shown whole.
    #[must_use]
    pub(crate) fn covers(&self, first: u64, last: u64) -> bool {
        self.lines
            .is_some_and(|(from, to)| from <= first && last <= to && first <= last)
    }

    /// Whether the whole file was shown: every line, or an empty file.
    #[must_use]
    pub(crate) fn whole(&self) -> bool {
        self.total == 0 || self.lines == Some((1, self.total))
    }
}

/// What `observation`, a read's text as [`read_observation`] writes it,
/// showed: `None` for text it did not write, or that was cut after it was,
/// which credits nothing.
#[must_use]
pub(crate) fn read_shown(observation: &str) -> Option<ReadShown> {
    let mut rows = observation.split('\n');
    let header = rows.next()?;
    let (_, about) = header.rsplit_once(" (")?;
    let (total, _) = about.strip_suffix(')')?.split_once(" lines, hash ")?;
    let total: u64 = total.parse().ok()?;
    let mut shown: Option<(u64, u64)> = None;
    let mut closed = false;
    for row in rows {
        if closed {
            // Nothing follows the closing line but the text's last newline
            // and the host's own notes, each a line in brackets, as the
            // turn appends one when a result that taints the task ends its
            // networked processes (`turn::ended_for_taint`).
            if row.is_empty() || (row.starts_with('[') && row.ends_with(']')) {
                continue;
            }
            return None;
        }
        if row.is_empty() {
            closed = true;
            continue;
        }
        if let Some(said) = row.strip_prefix('(') {
            if said.contains(", cut at ") {
                return Some(ReadShown { total, lines: None });
            }
            closed = true;
            continue;
        }
        let numbered = row.trim_start_matches(' ');
        let digits = numbered.find(|c: char| !c.is_ascii_digit())?;
        let number: u64 = numbered[..digits].parse().ok()?;
        if !numbered[digits..].starts_with("  ") {
            return None;
        }
        shown = match shown {
            None => Some((number, number)),
            Some((first, last)) if number == last + 1 => Some((first, number)),
            Some(_) => return None,
        };
    }
    if shown.is_some_and(|(_, last)| last > total) {
        return None;
    }
    Some(ReadShown {
        total,
        lines: shown,
    })
}

/// What follows the count of secret-looking files a search left out.
const SECRET_PATHS_LEFT_OUT: &str = " secret-looking file(s) left out, their names and content: \
     reading one asks a person (workspace.secret_path_read); name one to inspect.file to be asked";

/// What `inspect.search` tells the model of `results`: a line counting the hits
/// and the files searched, one row a hit, `path:line: text`, the whole line as
/// the file holds it, and how many secret-looking files it left out.
/// [`search_shown`] reads it back.
fn search_observation(results: &oath_execution::capability::filesystem::SearchResults) -> String {
    let mut out = format!(
        "{} hit(s) across {} file(s){}\n",
        results.hits.len(),
        results.files_searched,
        if results.truncated { ", truncated" } else { "" }
    );
    for hit in &results.hits {
        out.push_str(&format!("{}:{}: {}\n", hit.path, hit.line_number, hit.text));
    }
    if results.secret_paths_left_out > 0 {
        out.push_str(&format!(
            "{}{SECRET_PATHS_LEFT_OUT}\n",
            results.secret_paths_left_out
        ));
    }
    out
}

/// The lines a search's text showed the model, each a row naming its file and
/// line and holding the whole line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SearchShown {
    /// Each hit's row, `path:line: text`, as the tool wrote it.
    rows: Vec<String>,
}

impl SearchShown {
    /// Whether line `line` of `path`, a workspace path as the search names it,
    /// was shown whole.
    #[must_use]
    pub(crate) fn shows(&self, path: &str, line: u64) -> bool {
        let prefix = format!("{path}:{line}: ");
        self.rows.iter().any(|row| row.starts_with(&prefix))
    }

    /// Whether every line of `path` from `first` to `last` was shown whole,
    /// each by its own row.
    #[must_use]
    pub(crate) fn covers(&self, path: &str, first: u64, last: u64) -> bool {
        first <= last
            && usize::try_from(last - first).is_ok_and(|span| span < self.rows.len())
            && (first..=last).all(|line| self.shows(path, line))
    }
}

/// What `observation`, a search's text as [`search_observation`] writes it,
/// showed: `None` for text it did not write, or that was cut after it was,
/// which credits nothing. Every row the count names must be there, each ended
/// by its newline, so a text cut inside a row shows none of them.
#[must_use]
pub(crate) fn search_shown(observation: &str) -> Option<SearchShown> {
    let parts: Vec<&str> = observation.split('\n').collect();
    let (count, rest) = parts.first()?.split_once(" hit(s) across ")?;
    let count: usize = count.parse().ok()?;
    let (files, after) = rest.split_once(" file(s)")?;
    files.parse::<u64>().ok()?;
    if !(after.is_empty() || after == ", truncated") {
        return None;
    }
    // The header and every row ended with a newline: the part after the last
    // row is there, even if empty.
    if parts.len() < count.checked_add(2)? {
        return None;
    }
    let rows = &parts[1..=count];
    if !rows.iter().all(|row| is_hit_row(row)) {
        return None;
    }
    let mut tail = parts[count + 1..].iter().peekable();
    if tail.peek().is_some_and(|row| {
        row.strip_suffix(SECRET_PATHS_LEFT_OUT)
            .is_some_and(|n| n.parse::<u64>().is_ok())
    }) {
        tail.next();
    }
    // Nothing follows but the text's last newline and the host's own notes,
    // each a line in brackets, as for a read.
    if !tail.all(|row| row.is_empty() || (row.starts_with('[') && row.ends_with(']'))) {
        return None;
    }
    Some(SearchShown {
        rows: rows.iter().map(|row| (*row).to_owned()).collect(),
    })
}

/// Whether `row` has a hit's shape: a path, a colon, a line number and `: `.
fn is_hit_row(row: &str) -> bool {
    row.match_indices(':').any(|(at, _)| {
        let after = &row[at + 1..];
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        at > 0 && digits > 0 && after[digits..].starts_with(": ")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Carried: a background process ended at a bound says so in its report, in
    // the words `exec`'s summary uses and in the value beside them, and one
    // that reached none says nothing more than before.
    #[test]
    fn a_background_processs_report_names_the_bound_it_reached() {
        use oath_core::process::{LimitReached, ProcessStatus};
        let report = |limit_reached| oath_execution::background::Report {
            process_id: oath_core::ids::ProcessId::generate(),
            program: "python3".to_owned(),
            status: ProcessStatus::Failed,
            exit_code: None,
            uncovered: None,
            by_person: false,
            limit_reached,
            stdout_total: 0,
            stderr_total: 0,
            artifacts: Vec::new(),
            protected_paths: Vec::new(),
        };
        let ended = render_control(ControlOutcome::Report(report(Some(LimitReached::Memory))));
        assert!(
            ended
                .observation
                .contains(oath_execution::capability::process::limit_notice(
                    LimitReached::Memory
                )),
            "{}",
            ended.observation
        );
        assert_eq!(ended.value.unwrap()["limit_reached"], "MEMORY");
        let waited = render_control(ControlOutcome::Reports(vec![report(Some(
            LimitReached::Tasks,
        ))]));
        assert!(waited.observation.contains("limit on processes"));
        assert_eq!(
            waited.value.unwrap()["processes"][0]["limit_reached"],
            "TASKS"
        );
        let plain = render_control(ControlOutcome::Report(report(None)));
        assert!(
            !plain.observation.contains("limit"),
            "{}",
            plain.observation
        );
        assert!(plain.value.unwrap().get("limit_reached").is_none());
    }

    #[test]
    fn the_catalogue_offers_exactly_the_tools_that_exist() {
        // The four basic tools, the process tools, the artifact tools, and
        // `task.update`, the only route to a task-state proposal.
        let names: Vec<String> = ToolCatalog::descriptors()
            .into_iter()
            .map(|tool| tool.name)
            .collect();
        assert_eq!(
            names,
            vec![
                "inspect.file",
                "inspect.search",
                "patch",
                "exec",
                "exec.end",
                "exec.wait",
                "process.start",
                "process.read",
                "process.stdin",
                "process.signal",
                "process.stop",
                "process.status",
                "process.wait",
                "artifact.read",
                "artifact.search",
                "task.update"
            ]
        );
    }

    #[test]
    fn a_child_is_offered_what_its_views_mode_allows_and_never_a_background_process() {
        // An explorer reads, an implementer also patches and runs, a verifier
        // also runs; none starts a background process or signals one.
        use oath_core::workspace::WorkspaceMode as Mode;
        let offered = |mode| -> Vec<String> {
            ToolCatalog::descriptors()
                .into_iter()
                .map(|tool| tool.name)
                .filter(|name| child_offered(mode, name))
                .collect()
        };
        let reads = [
            "inspect.file",
            "inspect.search",
            "artifact.read",
            "artifact.search",
        ];
        for mode in [Mode::SnapshotRo, Mode::OverlayRw, Mode::Ephemeral] {
            let names = offered(mode);
            for read in reads {
                assert!(
                    names.iter().any(|n| n == read),
                    "{mode:?} reads with {read}"
                );
            }
            assert!(
                names.iter().all(|n| !n.starts_with("process.")),
                "{mode:?}: {names:?}"
            );
        }
        assert!(!offered(Mode::SnapshotRo).contains(&"patch".to_owned()));
        assert!(!offered(Mode::SnapshotRo).contains(&"exec".to_owned()));
        assert!(offered(Mode::OverlayRw).contains(&"patch".to_owned()));
        assert!(offered(Mode::OverlayRw).contains(&"exec".to_owned()));
        assert!(!offered(Mode::Ephemeral).contains(&"patch".to_owned()));
        assert!(offered(Mode::Ephemeral).contains(&"exec".to_owned()));
    }

    // `artifact.view` is offered apart, by a host whose deployments take an
    // image; it takes a file or an artifact, is a read that is safe to retry, and is
    // offered to a child in every view, as `artifact.read` is, whose grant
    // decides it.
    #[test]
    fn the_view_is_offered_apart_and_is_a_read() {
        assert!(!ToolCatalog::offers("artifact.view"));
        let view = ToolCatalog::view_descriptor(true);
        assert_eq!(view.name, "artifact.view");
        assert_eq!(view.input_schema["additionalProperties"], false);
        let asked = |arguments: serde_json::Value| {
            parse::<ViewRequest>(&arguments.to_string()).and_then(|request| request.checked(false))
        };
        let id = ArtifactId::generate();
        assert!(asked(serde_json::json!({ "artifact_id": id })).is_ok());
        assert!(asked(serde_json::json!({ "path": "a.png", "closely": true })).is_ok());
        assert!(asked(serde_json::json!({})).is_err(), "nothing named");
        assert!(asked(serde_json::json!({ "path": "a.png", "artifact_id": id })).is_err());
        assert!(
            asked(serde_json::json!({ "path": "a.png", "region": [900, 0, 200, 10] })).is_err()
        );
        let pictures_alone = ToolCatalog::view_descriptor(false);
        assert!(!pictures_alone.input_schema.to_string().contains("pages"));
        assert!(!pictures_alone.description.contains("PDF"));
        assert_eq!(recovery_for("artifact.view"), RecoveryStrategy::SafeRetry);
        use oath_core::workspace::WorkspaceMode as Mode;
        for mode in [Mode::SnapshotRo, Mode::OverlayRw, Mode::Ephemeral] {
            assert!(child_offered(mode, "artifact.view"), "{mode:?}");
        }
    }

    #[test]
    fn no_tool_is_offered_for_a_subsystem_that_does_not_exist() {
        // Advertising `memory.propose` would teach a model to make a request
        // that can only ever fail.
        for absent in ["agents.delegate", "memory.propose"] {
            assert!(!ToolCatalog::offers(absent), "{absent} must not be offered");
        }
    }

    #[test]
    fn python_execute_is_offered_by_a_host_that_runs_python_not_by_the_catalogue() {
        // The catalogue's tools are every host's; `python.execute` is added by
        // the loop where the host runs Python, and a host without it neither
        // offers nor runs it (`python_execution.rs`).
        assert!(!ToolCatalog::offers("python.execute"));
        assert_eq!(ToolCatalog::python_descriptor().name, "python.execute");
    }

    #[test]
    fn a_descriptor_carries_no_security_metadata() {
        // Required capabilities and risk metadata stay host-side. Sending
        // them would put security metadata into a prompt where a model could
        // reason about it.
        for tool in ToolCatalog::descriptors() {
            // `exec`'s and `process.start`'s `grants` is an argument the model
            // fills, not metadata about the tool: its own name is left out of
            // the search.
            let rendered = serde_json::to_string(&tool)
                .unwrap()
                .replace("\"grants\":", "");
            for leaked in ["required_capabilities", "risk", "grant", "filesystem.write"] {
                assert!(!rendered.contains(leaked), "{} leaked {leaked}", tool.name);
            }
        }
    }

    #[test]
    fn every_descriptor_is_a_well_formed_object_schema() {
        for tool in ToolCatalog::descriptors() {
            assert_eq!(tool.input_schema["type"], "object");
            assert!(tool.input_schema["properties"].is_object());
            assert!(!tool.description.is_empty());
        }
    }

    #[test]
    fn an_interrupted_exec_is_never_blindly_retried() {
        // An ambiguous non-idempotent effect must not be retried, and the
        // runtime cannot tell which commands are safe to re-run.
        assert_eq!(
            recovery_for("exec"),
            RecoveryStrategy::NonIdempotentAmbiguous
        );
        assert_eq!(
            oath_core::operation::settle_at_start(
                OperationStatus::Started,
                true,
                recovery_for("exec"),
                false,
                oath_core::operation::Evidence::Nothing,
            ),
            oath_core::operation::Settlement::Unknown
        );
    }

    #[test]
    fn a_read_is_safe_to_retry_and_a_patch_reconciles() {
        assert_eq!(recovery_for("inspect.file"), RecoveryStrategy::SafeRetry);
        assert_eq!(recovery_for("patch"), RecoveryStrategy::JournalReconcile);
        // A patch's files say whether it landed.
        assert_eq!(
            oath_core::operation::settle_at_start(
                OperationStatus::Started,
                true,
                recovery_for("patch"),
                false,
                oath_core::operation::Evidence::Files(oath_core::operation::FilesFound::AsAfter),
            ),
            oath_core::operation::Settlement::Completed
        );
    }

    #[test]
    fn a_process_tools_arguments_name_its_control_by_the_tool_called() {
        // The tool's name says which control it is; the model never chooses
        // it in the arguments, so `process.read` cannot be made a stop.
        let id = oath_core::ids::ProcessId::generate();
        let read = control(
            "process.read",
            &format!(r#"{{"process_id":"{id}","stdout_from":5}}"#),
        )
        .unwrap();
        assert!(matches!(
            read,
            ProcessControl::Read {
                stdout_from: 5,
                stderr_from: 0,
                ..
            }
        ));
        let smuggled = control(
            "process.read",
            &format!(r#"{{"process_id":"{id}","op":"STOP"}}"#),
        )
        .unwrap();
        assert!(matches!(smuggled, ProcessControl::Read { .. }));
        assert!(control("process.signal", &format!(r#"{{"process_id":"{id}"}}"#)).is_err());
    }

    #[test]
    fn starting_a_process_is_never_blindly_retried_and_reading_one_is() {
        // A start is never blindly retried, as an exec is not: it is reconciled
        // from the supervisor's record, which says only that it may have
        // started, and that is never a retry.
        assert_eq!(
            recovery_for("process.start"),
            RecoveryStrategy::ReconcileSupervisor
        );
        assert_eq!(
            oath_core::operation::settle_at_start(
                OperationStatus::Started,
                true,
                recovery_for("process.start"),
                false,
                oath_core::operation::Evidence::ProcessRecorded(true),
            ),
            oath_core::operation::Settlement::Unknown
        );
        assert_eq!(recovery_for("process.read"), RecoveryStrategy::SafeRetry);
        assert_eq!(recovery_for("artifact.read"), RecoveryStrategy::SafeRetry);
    }

    // A selection commits with its outcome, so an unsettled one never happened,
    // and a person is not asked about it.
    #[test]
    fn selecting_an_integrations_tool_is_settled_cancelled_never_unknown() {
        assert_eq!(
            recovery_for("integrations.use"),
            RecoveryStrategy::SafeRetry
        );
        assert_eq!(
            oath_core::operation::settle_at_start(
                OperationStatus::Started,
                true,
                recovery_for("integrations.use"),
                false,
                oath_core::operation::Evidence::Nothing,
            ),
            oath_core::operation::Settlement::Cancelled
        );
    }

    // What this host's own store records is reconciled from it, so a
    // person is never asked to resolve whether a child was admitted, a message
    // sent or a note kept.
    #[test]
    fn what_the_store_records_is_reconciled_from_the_store() {
        for tool in [
            "agents.delegate",
            "agents.restart",
            "agents.message",
            "agents.cancel",
            "memory.propose",
            "memory.note",
        ] {
            assert_eq!(
                recovery_for(tool),
                RecoveryStrategy::ReconcileAgentRegistry,
                "{tool}"
            );
        }
        // A command's and an execution's effects are not in the store.
        for tool in ["exec", "python.execute", "process.stdin", "process.signal"] {
            assert_eq!(
                recovery_for(tool),
                RecoveryStrategy::NonIdempotentAmbiguous,
                "{tool}"
            );
        }
    }

    #[test]
    fn an_observation_is_bounded_and_never_split_mid_character() {
        let long = "é".repeat(MAX_OBSERVATION_BYTES);
        let trimmed = truncate(&long);
        assert!(trimmed.len() <= MAX_OBSERVATION_BYTES + "\n… truncated".len());
        assert!(trimmed.ends_with("… truncated"));
        assert_eq!(truncate("short"), "short");
    }

    /// The file `lines` as `inspect.file` would read it from `first`, to
    /// `last` if asked, within its line limit, and the request that asked.
    fn read_of(
        lines: &[String],
        first: u64,
        last: Option<u64>,
    ) -> (
        oath_execution::capability::filesystem::FileContent,
        ReadRequest,
    ) {
        use oath_execution::capability::filesystem::{DEFAULT_LINE_LIMIT, FileContent, FileLine};
        let total = lines.len() as u64;
        let to = last.unwrap_or(first + DEFAULT_LINE_LIMIT - 1).min(total);
        let content = FileContent {
            path: "src/lib.rs".to_owned(),
            content_hash: "blake3:aa".to_owned(),
            total_lines: total,
            lines: (first..=to)
                .filter(|n| *n >= 1 && *n <= total)
                .map(|number| FileLine {
                    number,
                    text: lines[(number - 1) as usize].clone(),
                })
                .collect(),
            truncated: to < total || first > 1,
        };
        let request = ReadRequest {
            path: "src/lib.rs".to_owned(),
            first_line: (first != 1).then_some(first),
            last_line: last,
        };
        (content, request)
    }

    fn ordinary(count: usize) -> Vec<String> {
        (1..=count)
            .map(|n| format!("    let value_{n} = compute({n}) + offset; // an ordinary line"))
            .collect()
    }

    // Evaluation credits a critical file read by what it showed, read back from
    // the text this module writes, so every shape a read takes reads back as
    // written.
    #[test]
    fn what_a_read_showed_reads_back_from_its_observation() {
        let short = ordinary(3);
        let long = ordinary(400);
        for (lines, first, last, total, shown) in [
            (&short, 1, None, 3, Some((1, 3))),
            (&long, 318, Some(322), 400, Some((318, 322))),
            (&long, 320, Some(320), 400, Some((320, 320))),
            (&long, 390, None, 400, Some((390, 400))),
            (&long, 401, None, 400, None),
        ] {
            let (content, request) = read_of(lines, first, last);
            let observed = read_observation(&content, &request);
            let read = read_shown(&observed).unwrap_or_else(|| panic!("{observed}"));
            assert_eq!(read.total, total, "{observed}");
            assert_eq!(read.lines, shown, "{observed}");
        }
        let (content, request) = read_of(&long, 1, None);
        let read = read_shown(&read_observation(&content, &request)).unwrap();
        let (from, to) = read.lines.unwrap();
        assert_eq!(from, 1);
        assert!(to > 100 && to < 400, "{to}");
        assert!(!read.whole());
        assert!(!read.covers(320, 320));
        let (content, request) = read_of(&short, 1, None);
        assert!(
            read_shown(&read_observation(&content, &request))
                .unwrap()
                .whole()
        );
        let (content, request) = read_of(&[], 1, None);
        let read = read_shown(&read_observation(&content, &request)).unwrap();
        assert!(read.whole(), "an empty file is shown whole");
        assert_eq!(read.lines, None);
    }

    fn searched(
        hits: &[(&str, u64, &str)],
        truncated: bool,
        secret: u64,
    ) -> oath_execution::capability::filesystem::SearchResults {
        oath_execution::capability::filesystem::SearchResults {
            hits: hits
                .iter()
                .map(
                    |(path, line, text)| oath_execution::capability::filesystem::SearchHit {
                        path: (*path).to_owned(),
                        line_number: *line,
                        text: (*text).to_owned(),
                    },
                )
                .collect(),
            truncated,
            files_searched: 3,
            files: Vec::new(),
            secret_paths_left_out: secret,
        }
    }

    // Evaluation credits critical lines by what a search showed too, read back
    // from the text this module writes: each hit's row names its file and line
    // and holds the whole line, whatever else the search said.
    #[test]
    fn what_a_search_showed_reads_back_from_its_observation() {
        let hits = [
            (
                "docs/candidates.md",
                3,
                "A release candidate is cut: on Friday.",
            ),
            ("docs/train.md", 3, "The train: 12: leaves"),
            ("src/consts.rs", 320, "pub const C320: u32 = 320;"),
            ("src/consts.rs", 321, "pub const C321: u32 = 321;"),
        ];
        for (truncated, secret) in [(false, 0), (true, 0), (false, 2), (true, 1)] {
            let observed = search_observation(&searched(&hits, truncated, secret));
            let shown = search_shown(&observed).unwrap_or_else(|| panic!("{observed}"));
            assert!(shown.shows("docs/candidates.md", 3), "{observed}");
            assert!(shown.covers("docs/train.md", 3, 3), "{observed}");
            assert!(shown.covers("src/consts.rs", 320, 321), "{observed}");
            assert!(!shown.covers("src/consts.rs", 320, 322), "{observed}");
            assert!(!shown.shows("docs/candidates.md", 4), "{observed}");
            assert!(!shown.shows("candidates.md", 3), "{observed}");
            assert!(
                !shown.shows("docs/train.md", 12),
                "a line number in the text"
            );
            assert!(!shown.covers("src/consts.rs", 321, 320));
            assert!(!shown.covers("src/consts.rs", 1, u64::MAX));
        }
        let none = search_shown(&search_observation(&searched(&[], false, 0))).unwrap();
        assert!(!none.shows("src/consts.rs", 320));
        // The host's note after it, as for a read, leaves what it showed.
        let noted = format!(
            "{}\n[process process_1 stopped: this task read private data]",
            search_observation(&searched(&hits, false, 0))
        );
        assert!(search_shown(&noted).unwrap().shows("src/consts.rs", 321));
    }

    // Text the search did not write, or that was cut after it was, credits
    // nothing: a row short of its newline, fewer rows than the count, a row of
    // another shape, or anything after the rows but the host's notes.
    #[test]
    fn text_a_search_did_not_write_or_cut_after_it_was_credits_nothing() {
        let hits = [
            ("src/consts.rs", 320, "pub const C320: u32 = 320;"),
            ("src/consts.rs", 321, "pub const C321: u32 = 321;"),
        ];
        let observed = search_observation(&searched(&hits, false, 0));
        let cut_inside_a_row = &observed[..observed.len() - 5];
        let cut_at_a_row = observed.trim_end_matches('\n');
        let one_row_short = observed.replacen("2 hit(s)", "3 hit(s)", 1);
        let another_shape = observed.replacen("src/consts.rs:321: ", "src/consts.rs 321 ", 1);
        let more_after = format!("{observed}    322  pub const C322: u32 = 322;\n");
        let not_a_search = "src/consts.rs (400 lines, hash blake3:00)\n  320  pub const C320\n";
        for text in [
            cut_inside_a_row,
            cut_at_a_row,
            &one_row_short,
            &another_shape,
            &more_after,
            not_a_search,
            "",
        ] {
            assert_eq!(search_shown(text), None, "{text:?}");
        }
    }

    // A refusal naming a secret-looking path says how one is read, by the
    // secret-path rules: in any string the arguments hold or any word of one,
    // never a path from the root, one leaving the workspace or a URL; and not
    // for a failure that is no refusal, the person's own refusal of it earlier
    // in the task, or a refusal of inspect.file itself. inspect.file's own
    // description says it too.
    #[test]
    fn a_refusal_naming_a_secret_path_says_inspect_file_reads_it_once_the_person_allows() {
        use oath_core::capability::DenialReason;
        let rules = oath_execution::secret_paths::SecretRules::built_in();
        let call = |name: &str, arguments: serde_json::Value| ToolCall {
            call_id: "1".into(),
            name: name.into(),
            arguments: arguments.to_string(),
        };
        let denied = |reason| CapabilityError::Denied {
            capability: "process.exec".parse().unwrap(),
            reason,
        };
        let refused = denied(DenialReason::NoMatchingGrant);
        let sed = call(
            "exec",
            serde_json::json!({"argv": ["sed", "-n", "p", ".env"]}),
        );
        let note = secret_path_note(&sed, &refused, &rules).unwrap();
        assert!(note.starts_with(".env looks like a secret"), "{note}");
        assert!(
            note.contains("name it to inspect.file and the person is asked"),
            "{note}"
        );
        let shell = call(
            "exec",
            serde_json::json!({"argv": ["sh", "-c", "grep TOKEN ./config/.env.local | head; cat id_rsa"]}),
        );
        assert_eq!(
            secret_paths_named(&shell, &rules),
            ["config/.env.local", "id_rsa"]
        );
        assert!(
            secret_path_note(&shell, &refused, &rules)
                .unwrap()
                .starts_with("config/.env.local and id_rsa look like secrets")
        );
        // A path argument names one as an argument vector does.
        let patched = call(
            "patch",
            serde_json::json!({"path": "deploy/.env", "operations": []}),
        );
        assert_eq!(secret_paths_named(&patched, &rules), ["deploy/.env"]);
        for quiet in [
            serde_json::json!({"argv": ["cat", "/home/someone/.env"]}),
            serde_json::json!({"argv": ["cat", "../.env"]}),
            serde_json::json!({"argv": ["cat", "src/lib.rs"]}),
            serde_json::json!({"argv": ["curl", "https://example.invalid/.env"]}),
            // A message's words name no file, whatever they say.
            serde_json::json!({"argv": ["echo", "Rotate credentials, update .env docs"]}),
            serde_json::json!({"argv": ["python3", "-c", "print('see id_rsa')"]}),
        ] {
            assert_eq!(
                secret_path_note(&call("exec", quiet.clone()), &refused, &rules),
                None,
                "{quiet}"
            );
        }
        let declined = denied(DenialReason::ApprovalDenied {
            approval_id: oath_core::ids::ApprovalRequestId::generate(),
        });
        assert_eq!(secret_path_note(&sed, &declined, &rules), None);
        let read = call("inspect.file", serde_json::json!({"path": ".env"}));
        assert_eq!(secret_path_note(&read, &refused, &rules), None);
        let failed = CapabilityError::UnsupportedOperation {
            detail: "no".into(),
        };
        assert_eq!(secret_path_note(&sed, &failed, &rules), None);
        assert!(render_error("exec", &refused).contains("no grant in this session covers it"));
        let described = ToolCatalog::descriptors()
            .into_iter()
            .find(|d| d.name == "inspect.file")
            .unwrap();
        assert!(
            described
                .description
                .contains("name it here and the person is asked"),
            "{}",
            described.description
        );
    }

    #[test]
    fn a_first_line_shown_cut_is_no_line_shown_whole() {
        let lines = vec!["x".repeat(MAX_FILE_OBSERVATION_BYTES * 2)];
        let (content, request) = read_of(&lines, 1, None);
        let observed = read_observation(&content, &request);
        assert!(observed.contains(", cut at "), "{observed}");
        let read = read_shown(&observed).unwrap();
        assert_eq!(read.lines, None);
        assert!(!read.whole());
        assert!(!read.covers(1, 1));
    }

    // A read whose result tainted the task has the host's note that its
    // processes stopped appended, and is still the read the model was shown.
    #[test]
    fn a_hosts_note_after_a_read_leaves_what_it_showed() {
        let (content, request) = read_of(&ordinary(68), 10, Some(20));
        let observed = format!(
            "{}\n[process process_1 stopped: this task read private data]",
            read_observation(&content, &request)
        );
        assert_eq!(read_shown(&observed).unwrap().lines, Some((10, 20)));
        let (content, request) = read_of(&ordinary(3), 1, None);
        let observed = format!(
            "{}\n[process process_1 stopped]",
            read_observation(&content, &request)
        );
        assert!(read_shown(&observed).unwrap().whole());
        // A note is the host's line, never a numbered one after it.
        assert_eq!(read_shown(&format!("{observed}\n    4  more\n")), None);
    }

    #[test]
    fn text_a_read_did_not_write_or_cut_after_it_was_credits_nothing() {
        let (content, request) = read_of(&ordinary(68), 10, Some(20));
        let observed = read_observation(&content, &request);
        for text in [
            "".to_owned(),
            "patched src/lib.rs (1 changed range(s))".to_owned(),
            format!("{}\n… truncated", &observed[..observed.len() / 2]),
            observed.replace("   12  ", "   13  "),
            format!("{observed}    21  more\n"),
            observed.replace("(68 lines", "(sixty-eight lines"),
        ] {
            assert_eq!(read_shown(&text), None, "{text}");
        }
    }

    // A file of 68 short lines took two reads, the first cut part way through
    // its line 61 by the 2 KiB every observation was held to, saying only "…
    // truncated". A read now shows whole lines within a file read's own bound,
    // several times as many, and ends by saying which it showed and where to
    // read on from.
    #[test]
    fn a_file_read_shows_whole_lines_within_its_bound_and_says_where_to_read_on() {
        let lines = ordinary(400);
        let (content, request) = read_of(&lines, 1, None);
        let observed = read_observation(&content, &request);
        assert!(
            observed.len() <= MAX_FILE_OBSERVATION_BYTES,
            "{}",
            observed.len()
        );
        assert!(observed.len() > MAX_OBSERVATION_BYTES, "{}", observed.len());
        let mut rows = observed.lines();
        assert_eq!(rows.next(), Some("src/lib.rs (400 lines, hash blake3:aa)"));
        let rows: Vec<&str> = rows.collect();
        let (closing, numbered) = rows.split_last().unwrap();
        for (n, row) in numbered.iter().enumerate() {
            assert_eq!(
                *row,
                format!("{:>5}  {}", n + 1, lines[n]),
                "every line whole"
            );
        }
        let shown = numbered.len();
        assert!(shown > 100, "{shown} lines");
        assert_eq!(
            *closing,
            format!(
                "(lines 1 to {shown} of 400 shown; continue at first_line {})",
                shown + 1
            )
        );
        assert!(!observed.contains("truncated"), "{observed}");
    }

    #[test]
    fn a_whole_file_is_shown_with_nothing_after_its_lines() {
        let lines = ordinary(3);
        let (content, request) = read_of(&lines, 1, None);
        let observed = read_observation(&content, &request);
        assert_eq!(
            observed,
            format!(
                "src/lib.rs (3 lines, hash blake3:aa)\n    1  {}\n    2  {}\n    3  {}\n",
                lines[0], lines[1], lines[2]
            )
        );
    }

    // The same trial's second read asked for line 47 on, reached the file's
    // last line, and was still told "… truncated; ask for a line range",
    // since lines before the range were not shown.
    #[test]
    fn a_read_reaching_the_end_says_which_lines_it_shows_and_nothing_more() {
        let lines = ordinary(68);
        let (content, request) = read_of(&lines, 47, None);
        let observed = read_observation(&content, &request);
        assert!(
            observed.ends_with(&format!(
                "   68  {}\n(lines 47 to 68 of 68 shown)\n",
                lines[67]
            )),
            "{observed}"
        );
        assert!(!observed.contains("continue"), "{observed}");
        assert!(!observed.contains("truncated"), "{observed}");
    }

    #[test]
    fn a_range_shown_whole_names_its_lines_without_reading_on() {
        let lines = ordinary(68);
        let (content, request) = read_of(&lines, 10, Some(20));
        let observed = read_observation(&content, &request);
        assert!(
            observed.ends_with("\n(lines 10 to 20 of 68 shown)\n"),
            "{observed}"
        );
        let (content, request) = read_of(&lines, 12, Some(12));
        let observed = read_observation(&content, &request);
        assert!(
            observed.ends_with("\n(line 12 of 68 shown)\n"),
            "{observed}"
        );
    }

    #[test]
    fn a_read_stopped_by_its_line_limit_says_where_to_read_on() {
        let lines: Vec<String> = (0..1000).map(|_| "x".to_owned()).collect();
        let (content, request) = read_of(&lines, 1, None);
        let observed = read_observation(&content, &request);
        assert!(
            observed.ends_with("\n(lines 1 to 400 of 1000 shown; continue at first_line 401)\n"),
            "{observed}"
        );
        // And a range wider than the bound holds is read on from where it
        // stopped, not from where it was asked to end.
        let (content, request) = read_of(&ordinary(400), 1, Some(300));
        let observed = read_observation(&content, &request);
        assert!(observed.contains("; continue at first_line "), "{observed}");
    }

    #[test]
    fn a_line_longer_than_a_read_shows_is_cut_and_said_to_be() {
        let lines = vec!["é".repeat(10_000), "b".to_owned(), "c".to_owned()];
        let (content, request) = read_of(&lines, 1, None);
        let observed = read_observation(&content, &request);
        assert!(
            observed.len() <= MAX_FILE_OBSERVATION_BYTES,
            "{}",
            observed.len()
        );
        let closing = observed.lines().last().unwrap();
        let kept: usize = closing
            .strip_prefix("(line 1 of 3 shown, cut at ")
            .and_then(|rest| rest.split(' ').next())
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("{closing}"));
        assert!(
            kept > MAX_OBSERVATION_BYTES && kept.is_multiple_of(2),
            "{kept}"
        );
        assert_eq!(
            closing,
            format!(
                "(line 1 of 3 shown, cut at {kept} of its 20000 bytes, the most a read shows; \
                 continue at first_line 2)"
            )
        );
        assert!(observed.contains(&format!("    1  {}…\n", "é".repeat(kept / 2))));
        assert!(!observed.contains("    2  b"), "{observed}");
    }

    #[test]
    fn a_read_from_past_the_end_says_so_and_an_empty_file_says_nothing_more() {
        let (content, request) = read_of(&ordinary(68), 100, None);
        assert_eq!(
            read_observation(&content, &request),
            "src/lib.rs (68 lines, hash blake3:aa)\n\
             (line 100 is past the end of the file, which has 68)\n"
        );
        let (content, request) = read_of(&[], 1, None);
        assert_eq!(
            read_observation(&content, &request),
            "src/lib.rs (0 lines, hash blake3:aa)\n"
        );
    }

    #[test]
    fn a_failure_renders_its_recovery_hint() {
        let error = CapabilityError::StaleRevision {
            path: "src/lib.rs".into(),
            expected_hash: "blake3:a".into(),
            current_hash: "blake3:b".into(),
        };
        let rendered = render_error("patch", &error);
        assert!(rendered.contains("inspect.file"));
        assert!(rendered.contains("blake3:b"));
    }
}
