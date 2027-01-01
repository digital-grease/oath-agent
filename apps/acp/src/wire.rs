//! ACP's messages, as far as this adapter speaks them: protocol version 1,
//! from its published specification.
//!
//! Tolerant in what it reads, so a field a newer editor adds is ignored,
//! and strict in what it writes: every message sent is one of the types
//! below, never a loose object. Keys are `camelCase` and discriminators
//! `snake_case`, as the specification has them.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The protocol version this adapter speaks.
pub(crate) const PROTOCOL_VERSION: u16 = 1;

// ---- What the editor sends --------------------------------------------------

/// `initialize`'s parameters.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InitializeRequest {
    /// The newest version the editor speaks.
    pub(crate) protocol_version: u64,
    /// What it can do.
    #[serde(default)]
    pub(crate) client_capabilities: ClientCapabilities,
    /// What it is.
    #[serde(default)]
    pub(crate) client_info: Option<Implementation>,
}

/// What the editor says it can do; only what this adapter uses is read.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ClientCapabilities {
    /// Its session capabilities.
    #[serde(default)]
    pub(crate) session: Option<ClientSessionCapabilities>,
    /// How it can put a question to its person.
    #[serde(default)]
    pub(crate) elicitation: Option<ClientElicitation>,
    /// Present, as an object, when it shows sessions within one.
    #[serde(default)]
    pub(crate) subagents: Option<Value>,
    /// Present, as an object, when it tells plans apart by their names.
    #[serde(default)]
    pub(crate) plan: Option<Value>,
    /// How it lets its person sign in.
    #[serde(default)]
    pub(crate) auth: Option<ClientAuth>,
}

/// How an editor lets its person sign in.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct ClientAuth {
    /// Whether it runs this program again in a terminal they can type in.
    #[serde(default)]
    pub(crate) terminal: Option<bool>,
}

/// The ways the editor can put a question to its person.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct ClientElicitation {
    /// Present, as an object, when it opens a page for them.
    #[serde(default)]
    pub(crate) url: Option<Value>,
    /// Present, as an object, when it shows them a form.
    #[serde(default)]
    pub(crate) form: Option<Value>,
}

/// The editor's session capabilities.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ClientSessionCapabilities {
    /// Present, as an object, when it shows a `notice` update.
    #[serde(default)]
    pub(crate) notices: Option<Value>,
    /// Present, as an object, when it shows that a conversation was made shorter.
    #[serde(default)]
    pub(crate) compaction: Option<Value>,
}

/// A program's name and version.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Implementation {
    /// Its name.
    pub(crate) name: String,
    /// Its version.
    #[serde(default)]
    pub(crate) version: String,
    /// What a person is shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) title: Option<String>,
}

/// `session/new`'s parameters.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NewSessionRequest {
    /// The folder the session works in, absolute.
    pub(crate) cwd: String,
    /// The MCP servers the editor configured.
    #[serde(default)]
    pub(crate) mcp_servers: Vec<Value>,
    /// What its options are to be as it starts.
    #[serde(default)]
    pub(crate) config_options: Vec<InitialOption>,
}

/// What one of a session's options is to be as it is opened.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InitialOption {
    /// Which option.
    pub(crate) config_id: String,
    /// `boolean`, for a value that is one; absent for a value's id.
    #[serde(default, rename = "type")]
    pub(crate) kind: Option<String>,
    /// The value.
    pub(crate) value: Value,
}

/// `session/options`' parameters.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionOptionsRequest {
    /// The folder the session would work in, absolute.
    pub(crate) cwd: String,
    /// The session, where it is one there is.
    #[serde(default)]
    pub(crate) session_id: Option<String>,
}

/// `session/set_title`'s parameters.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SetTitleRequest {
    /// Which session.
    pub(crate) session_id: String,
    /// What to call it.
    pub(crate) title: String,
}

/// `session/load`'s and `session/resume`'s parameters.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ReopenSessionRequest {
    /// Which session.
    pub(crate) session_id: String,
    /// The folder it works in, absolute.
    pub(crate) cwd: String,
    /// The MCP servers the editor configured; absent on a resume that
    /// passes none.
    #[serde(default)]
    pub(crate) mcp_servers: Option<Vec<Value>>,
    /// What its options are to be from now on, over what they were.
    #[serde(default)]
    pub(crate) config_options: Vec<InitialOption>,
}

/// `session/list`'s parameters.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ListSessionsRequest {
    /// Only the sessions working in this folder.
    #[serde(default)]
    pub(crate) cwd: Option<String>,
    /// Where a previous page ended, as its answer said.
    #[serde(default)]
    pub(crate) cursor: Option<String>,
}

/// Parameters naming a session alone: `session/cancel`, `session/close`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionRequest {
    /// Which session.
    pub(crate) session_id: String,
}

/// `session/prompt`'s parameters.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PromptRequest {
    /// Which session.
    pub(crate) session_id: String,
    /// What the person sent, each block read by [`crate::adapter`].
    pub(crate) prompt: Vec<Value>,
}

/// `session/set_config_option`'s parameters.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SetConfigOptionRequest {
    /// Which session.
    pub(crate) session_id: String,
    /// Which option.
    pub(crate) config_id: String,
    /// `boolean`, for a value that is one; absent for a value's id.
    #[serde(default, rename = "type")]
    pub(crate) kind: Option<String>,
    /// The value chosen: a select's value's id.
    pub(crate) value: Value,
}

/// The editor's answer to `session/request_permission`.
#[derive(Debug, Deserialize)]
pub(crate) struct PermissionResponse {
    /// What the person did.
    pub(crate) outcome: PermissionOutcome,
}

/// What a person did with a permission request.
#[derive(Debug, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub(crate) enum PermissionOutcome {
    /// Chose an option.
    Selected {
        /// Which.
        #[serde(rename = "optionId")]
        option_id: String,
    },
    /// Nothing: the prompt was cancelled.
    Cancelled,
}

// ---- What the adapter sends -------------------------------------------------

/// `initialize`'s result.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InitializeResponse {
    /// The version agreed.
    pub(crate) protocol_version: u16,
    /// What this adapter offers.
    pub(crate) agent_capabilities: AgentCapabilities,
    /// What it is.
    pub(crate) agent_info: Implementation,
    /// The ways to sign in to what answers the person's agents. oath itself asks for none: the person is the
    /// operating system's user.
    pub(crate) auth_methods: Vec<AuthMethod>,
}

/// A way to sign in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct AuthMethod {
    /// Its name.
    pub(crate) id: String,
    /// What a person is shown.
    pub(crate) name: String,
    /// More of it.
    pub(crate) description: String,
    /// `terminal`, where it is a command; absent where `authenticate` does it.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub(crate) kind: Option<&'static str>,
    /// What is added to the command the editor runs this by.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) args: Option<Vec<String>>,
}

/// `authenticate`'s parameters.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuthenticateRequest {
    /// The way.
    pub(crate) method_id: String,
}

/// `auth/status`'s result, and what `auth/status_update` says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct AuthStatus {
    /// `authenticated`, `unauthenticated`, `not_required` or `unknown`.
    pub(crate) state: &'static str,
    /// The accounts there are to be used.
    pub(crate) accounts: Vec<AuthAccount>,
}

/// One of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct AuthAccount {
    /// What its person calls it.
    pub(crate) label: String,
    /// What it is.
    pub(crate) description: String,
    /// Whether it is used: each that is there is, by the deployments that name it.
    pub(crate) active: bool,
}

/// What this adapter offers.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AgentCapabilities {
    /// `session/load` is offered.
    pub(crate) load_session: bool,
    /// What a prompt may hold.
    pub(crate) prompt_capabilities: PromptCapabilities,
    /// Which MCP transports an editor may pass.
    pub(crate) mcp_capabilities: McpCapabilities,
    /// Which further session methods are offered.
    pub(crate) session_capabilities: SessionCapabilities,
    /// What is offered of signing in.
    pub(crate) auth: AuthCapabilities,
}

/// What is offered of signing in. Not `logout`: a person may have several accounts, and it names none.
#[derive(Debug, Serialize)]
pub(crate) struct AuthCapabilities {
    /// `auth/status`.
    pub(crate) status: Marker,
}

/// What a prompt may hold beyond text and links.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PromptCapabilities {
    /// Images: no adapter can send one yet.
    pub(crate) image: bool,
    /// Audio: likewise.
    pub(crate) audio: bool,
    /// A file's contents as the editor shows them.
    pub(crate) embedded_context: bool,
}

/// The MCP transports an editor may pass.
#[derive(Debug, Serialize)]
pub(crate) struct McpCapabilities {
    /// Streamable HTTP.
    pub(crate) http: bool,
    /// Server-sent events, which MCP deprecates and the host does not speak.
    pub(crate) sse: bool,
}

/// The further session methods offered, each an object when it is.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionCapabilities {
    /// `session/list`.
    pub(crate) list: Marker,
    /// `session/resume`.
    pub(crate) resume: Marker,
    /// `session/close`.
    pub(crate) close: Marker,
    /// `session/delete`, which archives the session.
    pub(crate) delete: Marker,
    /// `session/options`, and options given with a session that is opened.
    pub(crate) options: Marker,
    /// `session/set_title`.
    pub(crate) title: Marker,
}

/// A capability that is offered: an empty object.
#[derive(Debug, Default, Serialize)]
pub(crate) struct Marker {}

/// `session/new`'s result.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NewSessionResponse {
    /// The session, by the host's identity.
    pub(crate) session_id: String,
    /// Its options.
    pub(crate) config_options: Vec<ConfigOption>,
}

/// `session/load`'s, `session/resume`'s and `session/set_config_option`'s
/// result.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ConfigOptionsResponse {
    /// The session's options, all of them.
    pub(crate) config_options: Vec<ConfigOption>,
}

/// `session/set_title`'s result.
#[derive(Debug, Serialize)]
pub(crate) struct SetTitleResponse {
    /// The title as it is stored.
    pub(crate) title: String,
}

/// One of a session's options: a choice among values.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ConfigOption {
    /// Its id.
    pub(crate) id: String,
    /// What a person is shown.
    pub(crate) name: String,
    /// What it decides.
    pub(crate) description: String,
    /// What kind of option it is.
    pub(crate) category: String,
    /// `select`.
    #[serde(rename = "type")]
    pub(crate) kind: String,
    /// The value chosen now.
    pub(crate) current_value: String,
    /// Every value it may take.
    pub(crate) options: Vec<ConfigValue>,
}

/// One value an option may take.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ConfigValue {
    /// Its id.
    pub(crate) value: String,
    /// What a person is shown.
    pub(crate) name: String,
    /// What choosing it does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<String>,
}

/// `session/list`'s result.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ListSessionsResponse {
    /// The sessions.
    pub(crate) sessions: Vec<SessionInfo>,
    /// Where the next of them are; absent where these were the last.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) next_cursor: Option<String>,
}

/// A session, as a list shows it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionInfo {
    /// Its identity.
    pub(crate) session_id: String,
    /// The folder it works in.
    pub(crate) cwd: String,
    /// What it is called, marked when its folder no longer exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) title: Option<String>,
    /// When it last changed.
    pub(crate) updated_at: String,
}

/// `session/prompt`'s result.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PromptResponse {
    /// Why the turn stopped.
    pub(crate) stop_reason: StopReason,
}

/// Why a turn stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StopReason {
    /// It answered; or something stopped it that this protocol has no word for, which its last
    /// message says.
    EndTurn,
    /// It reached a limit of tokens, or its last answer the most one may be.
    MaxTokens,
    /// It reached the most calls of a model it may make.
    MaxTurnRequests,
    /// Its model declined: the prompt and what came of it are in no prompt after it.
    Refusal,
    /// The editor cancelled it.
    Cancelled,
}

/// `session/update`'s parameters.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionNotification {
    /// Which session.
    pub(crate) session_id: String,
    /// What changed.
    pub(crate) update: SessionUpdate,
}

/// What changed in a session, as an editor is told it.
#[derive(Debug, Serialize)]
#[serde(tag = "sessionUpdate", rename_all = "snake_case")]
pub(crate) enum SessionUpdate {
    /// Part of what the person said: in a replay, or sent by another client.
    UserMessageChunk {
        /// The part.
        content: ContentBlock,
        /// The message it belongs to.
        #[serde(rename = "messageId", skip_serializing_if = "Option::is_none")]
        message_id: Option<String>,
    },
    /// Part of what the agent answered.
    AgentMessageChunk {
        /// The part.
        content: ContentBlock,
        /// The message it belongs to.
        #[serde(rename = "messageId", skip_serializing_if = "Option::is_none")]
        message_id: Option<String>,
    },
    /// Part of what the agent says beside its answer: what it writes for the
    /// person as it works, or its reasoning.
    AgentThoughtChunk {
        /// The part.
        content: ContentBlock,
        /// The thought it belongs to.
        #[serde(rename = "messageId", skip_serializing_if = "Option::is_none")]
        message_id: Option<String>,
    },
    /// A tool call, new.
    ToolCall(ToolCall),
    /// A tool call, changed.
    ToolCallUpdate(ToolCallUpdate),
    /// Something the person should know that is not part of the session's
    /// history; sent only to an editor that shows one.
    Notice {
        /// How much it matters.
        severity: String,
        /// What it says.
        title: String,
        /// More, if there is more.
        #[serde(skip_serializing_if = "Option::is_none")]
        description: Option<String>,
    },
    /// How full the window of the session's agent is, and what the session has cost.
    UsageUpdate {
        /// The tokens its last call was sent.
        used: u64,
        /// How many its window holds.
        size: u64,
        /// What every agent of the session's has cost, where every price is known.
        #[serde(skip_serializing_if = "Option::is_none")]
        cost: Option<Cost>,
    },
    /// The commands the person may run in the session: the MCP prompts the
    /// host's integrations offer, each `/mcp.<integration>.<prompt>`.
    AvailableCommandsUpdate {
        /// Every command, in place of those offered before.
        #[serde(rename = "availableCommands")]
        available_commands: Vec<AvailableCommand>,
    },
    /// The session's options, one of which changed.
    ConfigOptionUpdate {
        /// All of them, in place of those shown before.
        #[serde(rename = "configOptions")]
        config_options: Vec<ConfigOption>,
    },
    /// A child of the session's agent: that there is one, or what changed of it.
    SubagentUpdate(SubagentUpdate),
    /// What one of two sessions of the same tree said to the other.
    #[serde(rename_all = "camelCase")]
    SessionMessage {
        /// It, in the session it is shown in.
        message_id: String,
        /// Who said it.
        #[serde(skip_serializing_if = "Option::is_none")]
        sender_session_id: Option<String>,
        /// To whom.
        #[serde(skip_serializing_if = "Option::is_none")]
        recipient_session_id: Option<String>,
        /// The same message in the sender's session, where it is shown there.
        #[serde(skip_serializing_if = "Option::is_none")]
        sender_message_id: Option<String>,
        /// The same in the recipient's.
        #[serde(skip_serializing_if = "Option::is_none")]
        recipient_message_id: Option<String>,
        /// What was said.
        content: Vec<ContentBlock>,
    },
    /// What the conversation before this is to its agent from here on, made shorter.
    #[serde(rename_all = "camelCase")]
    CompactionUpdate {
        /// Which time.
        compaction_id: String,
        /// `completed`.
        status: &'static str,
        /// What was kept of it.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        summary: Vec<ContentBlock>,
    },
    /// What the session's agent means to do, whole.
    Plan {
        /// Each step.
        entries: Vec<PlanEntry>,
    },
    /// The same, for an editor that tells plans apart.
    PlanUpdate {
        /// It.
        plan: NamedPlan,
    },
    /// What a list of sessions shows of it, where that changed.
    SessionInfoUpdate {
        /// What it is called now; none within for nothing any more.
        #[serde(skip_serializing_if = "Option::is_none")]
        title: Option<Option<String>>,
        /// When something last happened in it.
        #[serde(rename = "updatedAt", skip_serializing_if = "Option::is_none")]
        updated_at: Option<String>,
    },
}

/// What the session of an agent shows of a child it gave a task: what is absent stays as it was.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SubagentUpdate {
    /// The child's own name as a session.
    pub(crate) session_id: String,
    /// What it is called.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) title: Option<String>,
    /// What it is for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<String>,
    /// What the editor may ask of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) capabilities: Option<Value>,
    /// How it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) state: Option<StateUpdate>,
    /// Its folder, absolute, where that is not its parent's; none within for one that is there no more.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) cwd: Option<Option<String>>,
}

impl SubagentUpdate {
    /// One of the child `session_id`, which says nothing of it yet.
    pub(crate) const fn of(session_id: String) -> Self {
        Self {
            session_id,
            title: None,
            description: None,
            capabilities: None,
            state: None,
            cwd: None,
        }
    }
}

/// How a child is.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StateUpdate {
    /// `running`, `requires_action`, `idle` or `unknown`.
    state: &'static str,
    /// Why it stopped, where it has: a prompt's reason, or `error`.
    #[serde(skip_serializing_if = "Option::is_none")]
    stop_reason: Option<Value>,
    /// What went wrong, where something did.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Value>,
}

impl StateUpdate {
    const fn at(state: &'static str) -> Self {
        Self {
            state,
            stop_reason: None,
            error: None,
        }
    }

    /// It works.
    pub(crate) const fn running() -> Self {
        Self::at("running")
    }

    /// It waits for its person.
    pub(crate) const fn requires_action() -> Self {
        Self::at("requires_action")
    }

    /// Nobody can say, its host being gone.
    pub(crate) const fn unknown() -> Self {
        Self::at("unknown")
    }

    /// It does nothing for now.
    pub(crate) const fn still() -> Self {
        Self::at("idle")
    }

    /// It stopped, for `reason`.
    pub(crate) fn idle(reason: StopReason) -> Self {
        Self {
            stop_reason: serde_json::to_value(reason).ok(),
            ..Self::still()
        }
    }

    /// It stopped, `why` being what went wrong.
    pub(crate) fn failed(why: &crate::rpc::RpcError) -> Self {
        Self {
            stop_reason: Some(Value::from("error")),
            error: Some(serde_json::json!({ "code": why.code, "message": why.message })),
            ..Self::still()
        }
    }
}

/// One entry of a plan.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct PlanEntry {
    /// What is to be done.
    pub(crate) content: String,
    /// How much it matters.
    pub(crate) priority: &'static str,
    /// `pending`, `in_progress` or `completed`.
    pub(crate) status: &'static str,
}

impl PlanEntry {
    /// An agent's, as it says how its work goes: what is done, what it is at, and what is in its way, which matters
    /// most.
    pub(crate) fn of_an_agent(progress: &oath_protocol::dto::ProgressSummary) -> Vec<Self> {
        let each = |lines: &[String], priority, status, before: &str| {
            (lines.iter())
                .map(|line| Self {
                    content: format!("{before}{}", oath_core::text::reveal(line.trim())),
                    priority,
                    status,
                })
                .collect::<Vec<_>>()
        };
        [
            each(&progress.completed, "medium", "completed", ""),
            each(&progress.current, "medium", "in_progress", ""),
            each(&progress.blocked, "high", "pending", "Blocked: "),
            each(&progress.unresolved, "high", "pending", "To settle: "),
        ]
        .concat()
    }

    /// One of an agent program's plan, as its event has it: every one matters as much, since it says nothing of that.
    pub(crate) fn of_a_program(entry: &Value) -> Option<Self> {
        let field = |name: &str| entry.get(name).and_then(Value::as_str);
        Some(Self {
            content: oath_core::text::reveal(field("title")?).into_owned(),
            priority: "medium",
            status: match field("status") {
                Some("COMPLETED") => "completed",
                Some("IN_PROGRESS") => "in_progress",
                _ => "pending",
            },
        })
    }
}

/// A plan with a name of its own.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NamedPlan {
    /// `items`.
    #[serde(rename = "type")]
    pub(crate) kind: &'static str,
    /// Its name, one of its session's.
    pub(crate) plan_id: &'static str,
    /// All of it.
    pub(crate) entries: Vec<PlanEntry>,
}

/// What a session has cost.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct Cost {
    /// How much.
    pub(crate) amount: f64,
    /// Of what.
    pub(crate) currency: &'static str,
}

/// A command the person may run, as ACP offers one: the editor shows it as
/// `/<name>`, and sends what the person writes after it with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct AvailableCommand {
    /// Its name, without the slash.
    pub(crate) name: String,
    /// What it does: the server's words, on one line.
    pub(crate) description: String,
    /// What the person writes after it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) input: Option<CommandInput>,
}

/// What a command takes after its name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CommandInput {
    /// A hint, shown where the person writes it.
    pub(crate) hint: String,
}

/// Content, as ACP carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum ContentBlock {
    /// Text, perhaps Markdown.
    Text {
        /// It.
        text: String,
    },
    /// An image, its bytes base64: only a PNG, JPEG, GIF or WebP an
    /// execution displayed, never SVG, which can carry script.
    Image {
        /// Its bytes, standard base64.
        data: String,
        /// Its media type.
        #[serde(rename = "mimeType")]
        mime_type: String,
    },
    /// A recording, its bytes base64.
    Audio {
        /// Its bytes, standard base64.
        data: String,
        /// Its media type.
        #[serde(rename = "mimeType")]
        mime_type: String,
    },
    /// A file whole.
    Resource {
        /// It.
        resource: EmbeddedBlob,
    },
    /// A pointer to a resource.
    ResourceLink {
        /// Where it is.
        uri: String,
        /// What it is called.
        name: String,
        /// Its media type.
        #[serde(rename = "mimeType", skip_serializing_if = "Option::is_none")]
        mime_type: Option<String>,
    },
}

/// A file's own bytes, as ACP carries them: its text, or its bytes in base64.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct EmbeddedBlob {
    /// Where it is, its name last.
    pub(crate) uri: String,
    /// Its media type.
    #[serde(rename = "mimeType", skip_serializing_if = "Option::is_none")]
    pub(crate) mime_type: Option<String>,
    /// Its bytes, standard base64.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) blob: Option<String>,
    /// Its text, for one that is text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) text: Option<String>,
}

impl ContentBlock {
    pub(crate) fn text(text: impl Into<String>) -> Self {
        Self::Text { text: text.into() }
    }
}

/// What kind of thing a tool call does, for its icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ToolKind {
    /// Reads.
    Read,
    /// Changes a file.
    Edit,
    /// Searches.
    Search,
    /// Takes a file away.
    Delete,
    /// Moves a file, or calls it something else.
    Move,
    /// Runs something.
    Execute,
    /// Brings something from outside.
    Fetch,
    /// Thinks aloud, or notes.
    Think,
    /// Anything else.
    #[default]
    Other,
}

/// Where a tool call is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ToolCallStatus {
    /// Not running yet: waiting to start, or for a person's answer.
    #[default]
    Pending,
    /// Running.
    InProgress,
    /// Done.
    Completed,
    /// Did not finish.
    Failed,
}

/// A tool call, as first reported.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ToolCall {
    /// The operation it is, by its identity.
    pub(crate) tool_call_id: String,
    /// What a person is shown.
    pub(crate) title: String,
    /// The tool's own name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    /// What kind of thing it does.
    pub(crate) kind: ToolKind,
    /// Where it is.
    pub(crate) status: ToolCallStatus,
    /// The files it concerns.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) locations: Vec<ToolCallLocation>,
    /// Its arguments, as the model gave them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) raw_input: Option<Value>,
}

/// A change to a tool call: only what changed.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ToolCallUpdate {
    /// Which.
    pub(crate) tool_call_id: String,
    /// Where it is now.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) status: Option<ToolCallStatus>,
    /// What it produced, in place of anything shown before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) content: Option<Vec<ToolCallContent>>,
    /// The files it concerns, in place of those said before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) locations: Option<Vec<ToolCallLocation>>,
    /// What it answered, as the model is given it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) raw_output: Option<Value>,
}

/// What a tool call produced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum ToolCallContent {
    /// Content.
    Content {
        /// It.
        content: ContentBlock,
    },
    /// A change to a file.
    Diff {
        /// The file, absolute.
        path: String,
        /// What was there; absent for a file created.
        #[serde(rename = "oldText")]
        old_text: Option<String>,
        /// What is there now.
        #[serde(rename = "newText")]
        new_text: String,
    },
    /// A session the call is about.
    Session {
        /// It.
        #[serde(rename = "sessionId")]
        session_id: String,
    },
}

impl ToolCallContent {
    pub(crate) fn text(text: impl Into<String>) -> Self {
        Self::Content {
            content: ContentBlock::text(text),
        }
    }
}

/// A file a tool call concerns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ToolCallLocation {
    /// The file, absolute.
    pub(crate) path: String,
    /// The line, one-based, when it is about one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) line: Option<u64>,
}

/// `session/request_permission`'s parameters.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequestPermission {
    /// Which session.
    pub(crate) session_id: String,
    /// The tool call it is about.
    pub(crate) tool_call: PermissionToolCall,
    /// What the person may answer.
    pub(crate) options: Vec<PermissionOption>,
}

/// The tool call a permission request is about, with the question.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PermissionToolCall {
    /// Which.
    pub(crate) tool_call_id: String,
    /// What a person is shown.
    pub(crate) title: String,
    /// What kind of thing it does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) kind: Option<ToolKind>,
    /// Waiting for the answer.
    pub(crate) status: ToolCallStatus,
    /// What is asked, and why, and what the call does.
    pub(crate) content: Vec<ToolCallContent>,
    /// The files it concerns.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) locations: Vec<ToolCallLocation>,
    /// Its arguments, as the model gave them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) raw_input: Option<Value>,
}

/// One answer a person may give.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PermissionOption {
    /// Its id.
    pub(crate) option_id: String,
    /// What a person is shown.
    pub(crate) name: String,
    /// What kind of answer it is, for the editor's display.
    pub(crate) kind: PermissionOptionKind,
}

/// What kind of answer an option is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PermissionOptionKind {
    /// Yes, this once.
    AllowOnce,
    /// Yes, beyond this once.
    AllowAlways,
    /// No.
    RejectOnce,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_update_is_written_as_the_specification_spells_it() {
        let call = SessionUpdate::ToolCall(ToolCall {
            tool_call_id: "op_1".into(),
            title: "Read src/main.rs".into(),
            name: Some("inspect.file".to_owned()),
            kind: ToolKind::Read,
            status: ToolCallStatus::Pending,
            locations: vec![ToolCallLocation {
                path: "/p/src/main.rs".into(),
                line: None,
            }],
            raw_input: None,
        });
        assert_eq!(
            serde_json::to_value(&call).unwrap(),
            serde_json::json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "op_1",
                "title": "Read src/main.rs",
                "name": "inspect.file",
                "kind": "read",
                "status": "pending",
                "locations": [{ "path": "/p/src/main.rs" }],
            })
        );
        let diff = ToolCallContent::Diff {
            path: "/p/a".into(),
            old_text: None,
            new_text: "x".into(),
        };
        assert_eq!(
            serde_json::to_value(&diff).unwrap(),
            serde_json::json!({ "type": "diff", "path": "/p/a", "oldText": null, "newText": "x" })
        );
        let chunk = SessionUpdate::AgentMessageChunk {
            content: ContentBlock::text("hi"),
            message_id: Some("m".into()),
        };
        assert_eq!(
            serde_json::to_value(&chunk).unwrap(),
            serde_json::json!({
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": "hi" },
                "messageId": "m",
            })
        );
    }

    #[test]
    fn an_editors_answer_to_a_question_is_read() {
        let selected: PermissionResponse = serde_json::from_value(serde_json::json!({
            "outcome": { "outcome": "selected", "optionId": "allow-once" }
        }))
        .unwrap();
        assert!(matches!(
            selected.outcome,
            PermissionOutcome::Selected { option_id } if option_id == "allow-once"
        ));
        let cancelled: PermissionResponse =
            serde_json::from_value(serde_json::json!({ "outcome": { "outcome": "cancelled" } }))
                .unwrap();
        assert!(matches!(cancelled.outcome, PermissionOutcome::Cancelled));
    }
}
