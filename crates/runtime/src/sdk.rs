//! The host's side of the Python SDK: every method a direct tool.
//!
//! A host call names a service and a method, two strings across a process
//! boundary. [`SDK_METHODS`] is the closed table that turns the pair into the
//! one direct tool it mirrors, list held as data so the conformance script can
//! compare the two and the Python modules' calls with both. A pair absent from
//! it answers `unsupported`: there is no Python-only capability, and no second
//! implementation of any tool. What a method reaches it reaches through the
//! same preparation, authorization, journal and outcome as the model's call of
//! its tool ([`crate::turn`]).
//!
//! Three more things live here because they are the SDK's and no tool's:
//!
//! - [`result_authority`]: the evidence authority a call's result carries
//!   back into the code, so an execution's observation carries the weakest
//!   of them and Python cannot raise a third party's words into a direct
//!   observation;
//! - [`TaskView`]: what `oath.task.current()` returns, the one method with no
//!   tool, a copy of what the turn's context already shows;
//! - [`naming_operation`]: each result names the operation it was, so code
//!   can cite it.

use oath_core::authority::EvidenceAuthority;
use oath_core::ids::{AgentMessageId, OperationId, TaskConstraintId, TaskId};
use oath_core::task::{Task, TaskPlanRef, TaskState, TaskStatus};
use oath_execution::python::protocol::HostCallError;
use serde::Serialize;

/// What a method reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// One direct tool, by its name.
    Tool(&'static str),
    /// An executable skill's export, named in the call's arguments as
    /// `skill.<skill>.<export>` (`skills.invoke`).
    Export,
    /// A selected MCP tool, named in the call's arguments as
    /// `mcp.<integration>.<tool>` (`integrations.call`).
    Integration,
    /// No tool: the turn's own task, read (`task.current`).
    Turn,
}

impl Target {
    /// How writes it.
    #[must_use]
    pub const fn spelling(self) -> &'static str {
        match self {
            Self::Tool(tool) => tool,
            Self::Export => "skill.<skill>.<export>",
            Self::Integration => "mcp.<integration>.<tool>",
            Self::Turn => "(none)",
        }
    }
}

/// One row of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdkMethod {
    /// The module, `oath.<service>`.
    pub service: &'static str,
    /// The method.
    pub method: &'static str,
    /// What it reaches.
    pub target: Target,
}

impl SdkMethod {
    const fn tool(service: &'static str, method: &'static str, tool: &'static str) -> Self {
        Self {
            service,
            method,
            target: Target::Tool(tool),
        }
    }

    const fn export(service: &'static str, method: &'static str) -> Self {
        Self {
            service,
            method,
            target: Target::Export,
        }
    }

    const fn integration(service: &'static str, method: &'static str) -> Self {
        Self {
            service,
            method,
            target: Target::Integration,
        }
    }

    const fn turn(service: &'static str, method: &'static str) -> Self {
        Self {
            service,
            method,
            target: Target::Turn,
        }
    }
}

/// The SDK's methods, a closed list.
///
/// `proc.wait` is `ProcessHandle.wait()`: a wait for a process that still
/// runs, which holds a direct call's turn, waits inside its execution from
/// code.
pub const SDK_METHODS: &[SdkMethod] = &[
    SdkMethod::tool("fs", "read", "inspect.file"),
    SdkMethod::tool("fs", "search", "inspect.search"),
    SdkMethod::tool("fs", "patch", "patch"),
    SdkMethod::tool("proc", "run", "exec"),
    SdkMethod::tool("proc", "start", "process.start"),
    SdkMethod::tool("proc", "read", "process.read"),
    SdkMethod::tool("proc", "stdin", "process.stdin"),
    SdkMethod::tool("proc", "signal", "process.signal"),
    SdkMethod::tool("proc", "stop", "process.stop"),
    SdkMethod::tool("proc", "status", "process.status"),
    SdkMethod::tool("proc", "wait", "process.wait"),
    SdkMethod::tool("artifacts", "read", "artifact.read"),
    SdkMethod::tool("artifacts", "search", "artifact.search"),
    SdkMethod::tool("web", "search", "web.search"),
    SdkMethod::tool("browser", "run", "browser"),
    SdkMethod::export("skills", "invoke"),
    SdkMethod::tool("memory", "search", "memory.search"),
    SdkMethod::tool("memory", "get", "memory.get"),
    SdkMethod::tool("memory", "related", "memory.related"),
    SdkMethod::tool("memory", "history", "memory.history"),
    SdkMethod::tool("memory", "as_of", "memory.as_of"),
    SdkMethod::tool("memory", "why", "memory.why"),
    SdkMethod::tool("memory", "propose", "memory.propose"),
    SdkMethod::tool("memory", "note", "memory.note"),
    SdkMethod::tool("memory", "expire", "memory.note"),
    SdkMethod::tool("history", "search", "history.search"),
    SdkMethod::tool("history", "read", "history.read"),
    SdkMethod::tool("history", "event", "history.event"),
    SdkMethod::tool("agents", "delegate", "agents.delegate"),
    SdkMethod::tool("agents", "join", "agents.join"),
    SdkMethod::tool("agents", "cancel", "agents.cancel"),
    SdkMethod::tool("agents", "restart", "agents.restart"),
    SdkMethod::tool("agents", "message", "agents.message"),
    SdkMethod::tool("agents", "delegate_remote", "agents.delegate_remote"),
    SdkMethod::tool("agents", "delegate_program", "agents.delegate_program"),
    SdkMethod::tool("integrations", "search_tools", "integrations.search_tools"),
    SdkMethod::tool("integrations", "use", "integrations.use"),
    SdkMethod::tool("integrations", "activate_skill", "skills.activate"),
    SdkMethod::integration("integrations", "call"),
    SdkMethod::tool(
        "integrations",
        "read_resource",
        "integrations.read_resource",
    ),
    SdkMethod::tool("workspace", "publish", "changeset.publish"),
    SdkMethod::turn("task", "current"),
    SdkMethod::tool("task", "update", "task.update"),
];

/// The most memory proposals one execution's code may make.
///
/// **Provisional**, number: enough for code that distils a few findings from a
/// loop, short of a loop that would flood the curator with one proposal per
/// item. Past it a call fails `invalid_arguments`, saying so, and reaches no
/// tool.
pub const MAX_PROPOSALS_PER_EXECUTION: usize = 16;

/// The most of a message's words the execution's observation quotes when
/// the code's join read it. **Provisional**: enough to say what a question
/// asks. A line naming a message is its header, about 190 bytes with real
/// identities, and these words, and is never cut: what does not fit the
/// observation's room for the join's lines is left unread instead.
const JOINED_MESSAGE_CHARS: usize = 120;

/// What the code's joins read in one execution, for its observation: the
/// children and remote tasks whose results reached the code and how each ended,
/// and each message a join showed the code, its sender, type and opening words,
/// each said once however often the code joined.
///
/// The model is not shown the results the code read, but it is told of
/// them, and a question its code consumed is never one it misses: a message
/// a join showed the code is read only once the execution's observation
/// tells the model of it, and one the observation has no room for, or that
/// an execution whose outcome is unknown read, stays unread and is shown
/// whole in the model's next context, as a direct join leaves unread what
/// it had no room for. The words are the sender's, said so.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JoinRead {
    /// How each child or remote task ended, one entry each, in the order
    /// the code read them.
    pub endings: Vec<String>,
    /// Each message a join showed the code, by its identity, with the line
    /// that names it to the model.
    pub messages: Vec<(AgentMessageId, String)>,
}

impl JoinRead {
    /// Nothing read yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            endings: Vec::new(),
            messages: Vec::new(),
        }
    }

    /// Add what a join's value says it read, each ending and message once.
    pub fn add(&mut self, value: &serde_json::Value) {
        let word = |value: &serde_json::Value| value.as_str().unwrap_or("?").to_owned();
        let endings = value["results"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|result| {
                let who = if !result["program_task_id"].is_null() {
                    format!("agent program's task {}", word(&result["program_task_id"]))
                } else if !result["remote_task_id"].is_null() {
                    format!("remote task {}", word(&result["remote_task_id"]))
                } else {
                    format!("child agent {}", word(&result["agent_id"]))
                };
                format!("{who} ended {}", word(&result["status"]))
            })
            .chain(
                value["ended_without_result"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|lost| {
                        format!(
                            "remote task {} ended {} with no result",
                            word(&lost["remote_task_id"]),
                            word(&lost["ending"])
                        )
                    }),
            )
            .chain(
                value["paused"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|paused| {
                        format!(
                            "agent program's task {} is paused, {}, for someone to decide",
                            word(&paused["program_task_id"]),
                            word(&paused["reason"])
                        )
                    }),
            );
        for ending in endings {
            if !self.endings.contains(&ending) {
                self.endings.push(ending);
            }
        }
        for message in value["messages"].as_array().into_iter().flatten() {
            // A message the host cannot name is one it cannot mark read,
            // and it stays unread.
            let Ok(id) = serde_json::from_value::<AgentMessageId>(message["message_id"].clone())
            else {
                continue;
            };
            if self.messages.iter().any(|(seen, _)| *seen == id) {
                continue;
            }
            let body: String = word(&message["body"])
                .chars()
                .take(JOINED_MESSAGE_CHARS)
                .collect();
            self.messages.push((
                id,
                format!(
                    "the code's agents.join read message {id} from {} [{}], now marked read, in \
                     their words: {body}",
                    word(&message["from"]),
                    word(&message["type"]),
                ),
            ));
        }
    }

    /// Whether the joins read nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.endings.is_empty() && self.messages.is_empty()
    }

    /// The messages the joins showed the code, which a later join of the
    /// same execution is not woken by again.
    #[must_use]
    pub fn shown(&self) -> Vec<AgentMessageId> {
        self.messages.iter().map(|(id, _)| *id).collect()
    }
}

/// The row for `service.method`, if the table has one.
#[must_use]
pub fn method(service: &str, method: &str) -> Option<&'static SdkMethod> {
    SDK_METHODS
        .iter()
        .find(|row| row.service == service && row.method == method)
}

/// The tool a call of `row` names and the arguments its tool takes, from the
/// arguments the code sent: the tool's own for a fixed tool, every keyword
/// left `None` left out; the tool named in `tool` and its arguments in
/// `arguments` for an export or an MCP tool. `None` for [`Target::Turn`], which
/// names no tool.
///
/// # Errors
///
/// `invalid_arguments` for a named tool of the wrong family, and for
/// `memory.expire` and `memory.note` given each other's arguments: one
/// expires a note and the other writes one, so a call of either cannot do
/// the other's work under its name.
pub fn tool_call(
    row: &SdkMethod,
    arguments: serde_json::Value,
) -> Result<Option<(String, serde_json::Value)>, HostCallError> {
    let named = |prefix: &str, shape: &str| {
        let tool = arguments
            .get("tool")
            .and_then(serde_json::Value::as_str)
            .filter(|tool| tool.starts_with(prefix))
            .ok_or_else(|| invalid(format!("the tool's name is {shape}")))?;
        Ok(Some((
            tool.to_owned(),
            without_nulls(
                arguments
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({})),
            ),
        )))
    };
    match row.target {
        Target::Turn => Ok(None),
        Target::Export => named("skill.", "skill.<skill>.<export>"),
        Target::Integration => named("mcp.", "mcp.<integration>.<tool>"),
        Target::Tool(tool) => {
            let arguments = without_nulls(arguments);
            let expires = arguments.get("expire").is_some();
            match (row.service, row.method) {
                ("memory", "expire") => {
                    let only_expire = arguments
                        .as_object()
                        .is_some_and(|object| object.len() == 1 && expires);
                    if !only_expire {
                        return Err(invalid("memory.expire takes the note to expire, alone"));
                    }
                }
                ("memory", "note") if expires => {
                    return Err(invalid(
                        "memory.note writes a note; expire one with memory.expire",
                    ));
                }
                _ => {}
            }
            Ok(Some((tool.to_owned(), arguments)))
        }
    }
}

fn invalid(message: impl Into<String>) -> HostCallError {
    HostCallError {
        kind: "invalid_arguments".to_owned(),
        message: message.into(),
    }
}

/// A call's arguments without the keywords left at `None`: the SDK sends
/// every parameter, and a tool's arguments leave an unset one out.
#[must_use]
pub fn without_nulls(arguments: serde_json::Value) -> serde_json::Value {
    match arguments {
        serde_json::Value::Object(map) => {
            serde_json::Value::Object(map.into_iter().filter(|(_, v)| !v.is_null()).collect())
        }
        other => other,
    }
}

/// The evidence authority of what a call of `tool` with `arguments`
/// returned to the code: its value when it completed, `failure` its error's
/// kind when it did not.
///
/// What a tool observed is [`EvidenceAuthority::ToolDirectObservation`]. A
/// third party's words are not: an MCP tool's answer is
/// [`EvidenceAuthority::ExternalSource`]; a child's result is
/// [`EvidenceAuthority::SubagentInference`]; and a remote agent's words, a
/// remote task's result, its answer to a delegation or its reply to an answer,
/// are [`EvidenceAuthority::ExternalAgentAssertion`], a failed answer to a
/// remote task among them, whose error may quote the remote agent's refusal.
/// Every other tool whose result may relay another agent's words, the memory
/// pipeline's [`crate::memory::RELAYING_TOOLS`], is no more than
/// [`EvidenceAuthority::AgentInference`], as a memory citing its call directly
/// is: what reads back what was recorded before, the `history.*` tools and
/// `artifact.search`, which may show a child's result or an MCP tool's answer
/// and cannot be told apart, and a message to a child. One list serves both, so
/// the two cannot drift; an `artifact.read` of an artifact a child's or remote
/// task's result names is decided by the caller, where the store is.
///
/// A call that failed `failed`, or ended unknown, may quote what the third
/// party said, a tool's reported error among it, and carries its authority
/// too; a refusal, any other kind, is the host's words about the call,
/// which the third party never reached. The order is, as
/// [`EvidenceAuthority`]'s `Ord` holds it, so an execution's is the `min` of
/// its calls'.
#[must_use]
pub fn result_authority(
    tool: &str,
    arguments: &str,
    failure: Option<&str>,
    value: Option<&serde_json::Value>,
) -> EvidenceAuthority {
    let names_remote_task = |value: &serde_json::Value| !value["remote_task_id"].is_null();
    if failure.is_some_and(|kind| kind != "failed") {
        return EvidenceAuthority::ToolDirectObservation;
    }
    match tool {
        // A model's account of pages is its inference, and a service's passages
        // are others' words.
        crate::searching::TOOL
            if value
                .and_then(|value| value["by"].as_str())
                .is_some_and(|by| by.starts_with("deployment:")) =>
        {
            EvidenceAuthority::AgentInference
        }
        // What the agent serves itself is as its commands find it, and what a page of the web
        // says is that page's.
        crate::browsers::TOOL
            if value.is_none_or(|value| value["outside"] != serde_json::json!(false)) =>
        {
            EvidenceAuthority::ExternalSource
        }
        mcp if crate::resources::answers_from_a_server(mcp) => EvidenceAuthority::ExternalSource,
        crate::remote_tasks::TOOL => EvidenceAuthority::ExternalAgentAssertion,
        "agents.message"
            if crate::messages::addresses_remote_task(arguments)
                || value.is_some_and(names_remote_task) =>
        {
            EvidenceAuthority::ExternalAgentAssertion
        }
        "agents.join" if failure.is_none() => {
            // A remote task's result or an agent program's, or a message one
            // sent that ended the join early.
            let remote = ["results", "messages"].iter().any(|part| {
                value
                    .and_then(|value| value[*part].as_array())
                    .is_some_and(|items| {
                        items.iter().any(|item| {
                            names_remote_task(item) || !item["program_task_id"].is_null()
                        })
                    })
            });
            if remote {
                EvidenceAuthority::ExternalAgentAssertion
            } else {
                EvidenceAuthority::SubagentInference
            }
        }
        relaying if crate::memory::RELAYING_TOOLS.contains(&relaying) => {
            EvidenceAuthority::AgentInference
        }
        _ => EvidenceAuthority::ToolDirectObservation,
    }
}

/// Why an execution's result is weaker than a direct observation, for its
/// observation, or `None` when it is not.
#[must_use]
pub fn weaker_than_direct(authority: EvidenceAuthority, from: &[String]) -> Option<String> {
    if authority >= EvidenceAuthority::ToolDirectObservation {
        return None;
    }
    let word = serde_json::to_value(authority)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default();
    Some(format!(
        "evidence: {word}, the weakest of what its calls returned ({}); this result is no \
         more than that",
        from.join(", ")
    ))
}

/// A call's value naming the operation it was: an object gains `operation_id`;
/// nothing, `{"operation_id": ...}`; anything else is kept as `value` beside
/// it. No tool's value names an operation of its own at its top level, so the
/// name is always the call's.
#[must_use]
pub fn naming_operation(
    value: Option<serde_json::Value>,
    operation_id: OperationId,
) -> serde_json::Value {
    let id = serde_json::to_value(operation_id).unwrap_or(serde_json::Value::Null);
    match value {
        Some(serde_json::Value::Object(mut object)) => {
            object.insert("operation_id".to_owned(), id);
            serde_json::Value::Object(object)
        }
        None | Some(serde_json::Value::Null) => serde_json::json!({ "operation_id": id }),
        Some(other) => serde_json::json!({ "operation_id": id, "value": other }),
    }
}

/// What `oath.task.current()` returns: the agent's own task, its contract and
/// its execution state as the turn holds them, version included. A copy of what
/// the turn's context shows, so it asks no capability, and changing it changes
/// nothing. What only the host keeps, the events behind the
/// state, its budget's identity and the context the contract offers, is not in
/// it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TaskView {
    /// The task.
    pub task_id: TaskId,
    /// What it is for.
    pub objective: String,
    /// What it must produce.
    pub deliverable: Option<String>,
    /// How completion is judged.
    pub success_criteria: Vec<String>,
    /// The contract's restrictions.
    pub initial_constraints: Vec<String>,
    /// The contract's version, which a state update never changes.
    pub contract_version: u64,
    /// Whether its deliverable is a structured value checked against a
    /// schema.
    pub has_result_schema: bool,
    /// The execution state.
    pub state: TaskStateView,
}

/// The execution state a [`TaskView`] holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TaskStateView {
    /// The version a `task.update` proposes against.
    pub version: u64,
    /// Where execution has reached.
    pub status: TaskStatus,
    /// The plan in force, by reference.
    pub current_plan_ref: Option<TaskPlanRef>,
    /// The runtime constraints binding.
    pub active_constraint_ids: Vec<TaskConstraintId>,
    /// Work finished.
    pub completed: Vec<String>,
    /// Work in progress.
    pub current: Vec<String>,
    /// Work that cannot proceed.
    pub blocked: Vec<String>,
    /// Files it works against.
    pub active_files: Vec<String>,
    /// Symbols it works against.
    pub active_symbols: Vec<String>,
    /// Questions not yet answered.
    pub unresolved: Vec<String>,
}

impl TaskView {
    /// The view of `task` at `state`.
    #[must_use]
    pub fn of(task: &Task, state: &TaskState) -> Self {
        Self {
            task_id: task.id,
            objective: task.objective.clone(),
            deliverable: task.deliverable.clone(),
            success_criteria: task.success_criteria.clone(),
            initial_constraints: task.constraint_words(),
            contract_version: task.contract_version,
            has_result_schema: task.result_schema.is_some(),
            state: TaskStateView {
                version: state.version,
                status: state.status,
                current_plan_ref: state.current_plan_ref,
                active_constraint_ids: state.active_constraint_ids.clone(),
                completed: state.completed.clone(),
                current: state.current.clone(),
                blocked: state.blocked.clone(),
                active_files: state.active_files.clone(),
                active_symbols: state.active_symbols.clone(),
                unresolved: state.unresolved.clone(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A method names exactly one direct tool, and the table holds each pair
    // once.
    #[test]
    fn each_method_is_listed_once() {
        let mut seen = std::collections::BTreeSet::new();
        for row in SDK_METHODS {
            assert!(
                seen.insert((row.service, row.method)),
                "{}.{} is listed twice",
                row.service,
                row.method
            );
        }
    }

    // Only `task.current` reaches no tool, and every other row names one.
    #[test]
    fn only_task_current_names_no_tool() {
        let none: Vec<_> = SDK_METHODS
            .iter()
            .filter(|row| row.target == Target::Turn)
            .map(|row| format!("{}.{}", row.service, row.method))
            .collect();
        assert_eq!(none, vec!["task.current"]);
    }

    // `artifact.view` shows the model an image, which is the model's act, as
    // asking its person is (`person.ask`): no method reaches it, so code cannot
    // show a loop's every plot, which was set aside in answering C rather than
    // B; a host call for it answers `unsupported`.
    #[test]
    fn no_method_reaches_artifact_view() {
        assert!(method("artifacts", "view").is_none());
        assert!(
            SDK_METHODS
                .iter()
                .all(|row| row.target != Target::Tool("artifact.view"))
        );
    }

    // `ProcessHandle.wait()` is `process.wait`, which waits inside its
    // execution.
    #[test]
    fn a_process_wait_is_the_process_wait_tool() {
        assert_eq!(
            method("proc", "wait").map(|row| row.target),
            Some(Target::Tool("process.wait"))
        );
    }

    // A pair absent from the table reaches nothing.
    #[test]
    fn an_unlisted_pair_reaches_no_tool() {
        assert!(method("person", "ask").is_none());
        assert!(method("python", "execute").is_none());
        assert!(method("memory", "curate").is_none());
    }

    // A named tool is of its row's family, so `integrations.call` never reaches
    // a skill's export or a fixed tool, nor `skills.invoke` an MCP tool.
    #[test]
    fn a_named_tool_must_be_of_its_methods_family() {
        let call = method("integrations", "call").unwrap();
        let refused = tool_call(call, serde_json::json!({"tool": "inspect.file"})).unwrap_err();
        assert_eq!(refused.kind, "invalid_arguments");
        let refused = tool_call(call, serde_json::json!({"tool": "skill.a.b"})).unwrap_err();
        assert_eq!(refused.kind, "invalid_arguments");
        let (tool, arguments) = tool_call(
            call,
            serde_json::json!({"tool": "mcp.github.list", "arguments": {"state": "open", "x": null}}),
        )
        .unwrap()
        .unwrap();
        assert_eq!(tool, "mcp.github.list");
        assert_eq!(arguments, serde_json::json!({"state": "open"}));
        let invoke = method("skills", "invoke").unwrap();
        assert!(tool_call(invoke, serde_json::json!({"tool": "mcp.github.list"})).is_err());
    }

    // `expire` and `note` are one tool, and neither does the other's work under
    // its name.
    #[test]
    fn expiring_a_note_and_writing_one_are_kept_apart() {
        let expire = method("memory", "expire").unwrap();
        assert!(tool_call(expire, serde_json::json!({"expire": "x"})).is_ok());
        assert!(
            tool_call(
                expire,
                serde_json::json!({"expire": "x", "kind": "PRIVATE_NOTE"})
            )
            .is_err()
        );
        assert!(tool_call(expire, serde_json::json!({"kind": "PRIVATE_NOTE"})).is_err());
        let note = method("memory", "note").unwrap();
        assert!(tool_call(note, serde_json::json!({"expire": "x"})).is_err());
        assert!(
            tool_call(
                note,
                serde_json::json!({"kind": "PRIVATE_NOTE", "content": "c", "priority": null})
            )
            .is_ok()
        );
    }

    // An MCP tool's words are external evidence and a remote agent's an
    // assertion, whatever the code does with them; a host's own observation
    // stays direct.
    #[test]
    fn a_third_partys_words_are_never_a_direct_observation() {
        use EvidenceAuthority as A;
        assert_eq!(
            result_authority("mcp.github.list", "{}", None, None),
            A::ExternalSource
        );
        // A tool's reported error is its words; the host's refusal is not.
        assert_eq!(
            result_authority("mcp.github.list", "{}", Some("failed"), None),
            A::ExternalSource
        );
        for refused in [
            "denied",
            "approval_required",
            "not_found",
            "invalid_arguments",
            "unsupported",
        ] {
            assert_eq!(
                result_authority("mcp.github.list", "{}", Some(refused), None),
                A::ToolDirectObservation,
                "{refused}"
            );
        }
        assert_eq!(
            result_authority("agents.delegate_remote", "{}", None, None),
            A::ExternalAgentAssertion
        );
        let answered = serde_json::json!({"message_id": "m", "remote_task_id": "r"});
        assert_eq!(
            result_authority("agents.message", "{}", None, Some(&answered)),
            A::ExternalAgentAssertion
        );
        // A message to a child may relay its words, as the memory pipeline
        // reads it.
        let to_child = serde_json::json!({"message_id": "m"});
        assert_eq!(
            result_authority("agents.message", "{}", None, Some(&to_child)),
            A::AgentInference
        );
        let children = serde_json::json!({"results": [{"agent_id": "a", "remote_task_id": null}]});
        assert_eq!(
            result_authority("agents.join", "{}", None, Some(&children)),
            A::SubagentInference
        );
        let remote = serde_json::json!({"results": [
            {"agent_id": "a", "remote_task_id": null},
            {"agent_id": null, "remote_task_id": "r"}
        ]});
        assert_eq!(
            result_authority("agents.join", "{}", None, Some(&remote)),
            A::ExternalAgentAssertion
        );
        let asked = serde_json::json!({"results": [], "messages": [
            {"message_id": "m", "from_agent_id": null, "remote_task_id": "r"}
        ]});
        assert_eq!(
            result_authority("agents.join", "{}", None, Some(&asked)),
            A::ExternalAgentAssertion
        );
        assert_eq!(
            result_authority("inspect.file", "{}", None, None),
            A::ToolDirectObservation
        );
        assert!(weaker_than_direct(A::ToolDirectObservation, &[]).is_none());
        let said = weaker_than_direct(A::ExternalSource, &["mcp.github.list".into()]).unwrap();
        assert!(said.contains("EXTERNAL_SOURCE"), "{said}");
    }

    // What the code's join read is named for the model,
    // each child's and remote task's ending and each message it showed the code
    // by its identity, with the sender's words cut to a bound, each once
    // however often the code joined.
    #[test]
    fn what_the_codes_join_read_is_named_for_the_model_each_once() {
        let ids = oath_core::ids::SeededIds::new(5);
        let message: AgentMessageId = (&ids as &dyn oath_core::ids::IdSource).next();
        let words = "w".repeat(JOINED_MESSAGE_CHARS + 40);
        let value = serde_json::json!({
            "results": [
                {"agent_id": "agent_a", "status": "COMPLETED"},
                {"agent_id": null, "remote_task_id": "remote_r", "status": "FAILED"},
                {"agent_id": null, "program_task_id": "program_p", "status": "FAILED"}
            ],
            "paused": [{"program_task_id": "program_q", "reason": "PLAN_SPENT"}],
            "ended_without_result": [{"remote_task_id": "remote_s", "ending": "NOT_TAKEN"}],
            "messages": [
                {"message_id": message, "from": "child agent agent_a", "type": "QUESTION",
                 "body": words},
                {"message_id": "not an identity", "from": "x", "type": "NOTE", "body": "b"}
            ],
        });
        let mut read = JoinRead::default();
        read.add(&value);
        read.add(&value);
        assert_eq!(
            read.endings,
            vec![
                "child agent agent_a ended COMPLETED",
                "remote task remote_r ended FAILED",
                "agent program's task program_p ended FAILED",
                "remote task remote_s ended NOT_TAKEN with no result",
                "agent program's task program_q is paused, PLAN_SPENT, for someone to decide",
            ]
        );
        assert_eq!(
            read.shown(),
            vec![message],
            "named once, and only by identity"
        );
        let line = &read.messages[0].1;
        assert!(line.contains(&format!(
            "message {message} from child agent agent_a [QUESTION]"
        )));
        assert!(line.ends_with(&"w".repeat(JOINED_MESSAGE_CHARS)));
        assert!(!line.contains(&"w".repeat(JOINED_MESSAGE_CHARS + 1)));
        // A join that read nothing says nothing.
        let mut nothing = JoinRead::default();
        nothing.add(&serde_json::json!({"results": [], "messages": []}));
        assert!(nothing.is_empty());
    }

    // A read of what was recorded before may show a child's result or an MCP
    // tool's answer, so code's read is no more than the agent's inference, as a
    // memory citing the same read directly is; the list is the memory
    // pipeline's own.
    #[test]
    fn a_read_that_may_relay_another_agent_is_classed_as_the_memory_pipeline_classes_it() {
        use EvidenceAuthority as A;
        for relaying in [
            "history.search",
            "history.read",
            "history.event",
            "artifact.search",
        ] {
            assert!(crate::memory::RELAYING_TOOLS.contains(&relaying));
            assert_eq!(
                result_authority(relaying, "{}", None, Some(&serde_json::json!({}))),
                A::AgentInference,
                "{relaying}"
            );
        }
        // Every tool on the list is below a direct observation from code.
        for relaying in crate::memory::RELAYING_TOOLS {
            assert!(
                result_authority(relaying, "{}", None, Some(&serde_json::json!({})))
                    < A::ToolDirectObservation,
                "{relaying}"
            );
        }
        // A refusal is still the host's words.
        assert_eq!(
            result_authority("history.read", "{}", Some("not_found"), None),
            A::ToolDirectObservation
        );
    }

    // A failed answer to a remote task may quote the remote agent's refusal, so
    // it is the remote agent's assertion, as a delegation's failure is; a
    // refusal of any other kind is the host's words and stays direct.
    #[test]
    fn a_failed_answer_to_a_remote_task_is_the_remote_agents_assertion() {
        use EvidenceAuthority as A;
        let to_remote = r#"{"to_remote_task": "remote_task_r", "type": "ANSWER", "body": "b"}"#;
        assert_eq!(
            result_authority("agents.message", to_remote, Some("failed"), None),
            A::ExternalAgentAssertion
        );
        assert_eq!(
            result_authority("agents.message", to_remote, None, None),
            A::ExternalAgentAssertion
        );
        assert_eq!(
            result_authority("agents.message", to_remote, Some("invalid_arguments"), None),
            A::ToolDirectObservation
        );
    }

    // The bound is, sixteen.
    #[test]
    fn an_execution_proposes_at_most_sixteen_memories() {
        assert_eq!(MAX_PROPOSALS_PER_EXECUTION, 16);
    }

    // Every result names its operation.
    #[test]
    fn a_result_names_the_operation_it_was() {
        let ids = oath_core::ids::SeededIds::new(3);
        let id: OperationId = (&ids as &dyn oath_core::ids::IdSource).next();
        let named = naming_operation(Some(serde_json::json!({"a": 1})), id);
        assert_eq!(named["a"], 1);
        assert_eq!(named["operation_id"], serde_json::to_value(id).unwrap());
        assert_eq!(
            naming_operation(None, id),
            serde_json::json!({"operation_id": id})
        );
        let listed = naming_operation(Some(serde_json::json!([1, 2])), id);
        assert_eq!(listed["value"], serde_json::json!([1, 2]));
    }
}
