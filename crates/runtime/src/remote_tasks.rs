//! Remote tasks: a task delegated to a remote agent, sent, followed and
//! ended.
//!
//! The root agent delegates with `agents.delegate_remote`, under
//! `integration.a2a.delegate`, asked about first. What is sent is the
//! objective the model wrote and the files and artifacts it named, read
//! under the delegating agent's own grants and past the secret gate, and
//! nothing else. The remote task is recorded, with the local task carrying its
//! contract and a budget holding its wall time, before the send is marked
//! dispatched; a send whose answer was lost is `UNKNOWN`, settled only by a
//! person and never sent again, since the protocol requires no server to
//! recognize a send repeated (A2A 1.0).
//!
//! Once the remote agent has named the task, following it and cancelling it
//! are safe to repeat: the host follows it by its stream where the card says
//! it streams and by asking otherwise, and follows it again after a restart.
//! What the remote agent sends back is an assertion: its result carries
//! `EXTERNAL_AGENT_ASSERTION`, each of its artifacts is stored and named by a
//! finding that is a hypothesis, and its words are a stranger's, screened and
//! cut before anything records them. A question it asks is a message to the
//! delegating agent, which wakes that agent's join; the answer is
//! `agents.message` addressed to the remote task, a second send recorded as the
//! first is. An agent that needs authentication ends the wait with a result
//! saying so.
//!
//! Nothing here speaks A2A: [`oath_extensions::a2a`] is the boundary.

use std::time::Duration;

use serde::Deserialize;

use oath_core::agent::{
    AgentMessage, AgentResult, AgentResultStatus, AgentUsage, EpistemicType, Finding,
    MessagePriority, MessageType,
};
use oath_core::budget::{Budget, BudgetOwner, ResourceLimits};
use oath_core::event::{
    AgentResultRecorded, BudgetAllocated, DomainEvent, NewEvent, OperationCompleted,
    OperationFailed, OperationStarted, RemoteTaskCreated, RemoteTaskEnded,
    RemoteTaskMessageReceived, RemoteTaskMessageSent, RemoteTaskUpdated, StreamRef, TaskCreated,
    TaskStateUpdated,
};
use oath_core::extension::Extension;
use oath_core::ids::{AgentMessageId, ArtifactId, EventId, RemoteTaskId};
use oath_core::memory::EvidenceRef;
use oath_core::operation::{Operation, OperationStatus, RecoveryStrategy};
use oath_core::remote_agent::{RemoteAgent, RemoteTask, RemoteTaskEnding, RemoteTaskState};
use oath_core::task::{ContextSpec, Task, TaskState, TaskStateField, TaskStatus, WorkspaceSpec};
use oath_execution::capability::dispatch::DispatchMark;
use oath_execution::{Authorization, CapabilityError};
use oath_extensions::a2a::{
    A2aClient, A2aError, ArtifactView, MessageView, Outbound, OutboundFile, PartView, Sent,
    TaskView, Update,
};
use oath_store::StateMutation;
use oath_store::artifact::PutRequest;
use oath_store::repository::{
    agent as agent_repo, agent_message as message_repo, extension as extension_repo,
    operation as operation_repo, remote_task as remote_repo, task as task_repo,
};

use crate::error::{RuntimeError, RuntimeResult};
use crate::extensions::{ExtensionHost, ToolResult};

/// The tool that delegates to a remote agent.
pub const TOOL: &str = "agents.delegate_remote";

/// The kind of the operation that asks a remote agent to cancel a task:
/// the host's own, not a model's call, and safe to repeat.
pub const CANCEL_OPERATION: &str = "remote_task.cancel";

/// The most files one delegation sends. **Provisional**: a task names the
/// few files it is about; sixteen, as a message's references.
pub const MAX_FILES: usize = 16;

/// The most artifacts one delegation sends. **Provisional**, as
/// [`MAX_FILES`].
pub const MAX_ARTIFACTS: usize = 16;

/// The most bytes of files and artifacts one delegation sends, together.
/// **Provisional**: a quarter of the largest answer the host reads
/// ([`oath_extensions::a2a::client::MAX_ANSWER_BYTES`]), so a request
/// carrying them base64 encoded is well inside what any server reads.
pub const MAX_SENT_BYTES: u64 = 1024 * 1024;

/// The longest objective, deliverable or criterion, in bytes.
/// **Provisional**: a task's contract, not a document; a document is sent as
/// a file.
pub const MAX_TEXT_BYTES: usize = 8 * 1024;

/// The most success criteria one delegation names. **Provisional**, as a
/// child's contract carries a handful.
pub const MAX_CRITERIA: usize = 16;

/// A remote task's wall time when the model names none, in milliseconds.
/// **Provisional**: a child's own default
/// ([`crate::agents::DEFAULT_CHILD_WALL_TIME_MS`]), until a use says a
/// remote agent needs longer.
pub const DEFAULT_WALL_TIME_MS: u64 = crate::agents::DEFAULT_CHILD_WALL_TIME_MS;

/// The longest wall time a delegation may ask for, in milliseconds.
/// **Provisional**: an hour, beyond which a turn waiting on it is better
/// ended and the task delegated again.
pub const MAX_WALL_TIME_MS: u64 = 60 * 60 * 1000;

/// How long the host first waits between asking a remote agent that does
/// not stream for its task, doubling while nothing changes. **Provisional**:
/// half a second, so a quick answer is seen quickly and a slow task is soon
/// asked about no more than [`POLL_MAX`] allows.
pub const POLL_FIRST: Duration = Duration::from_millis(500);

/// The longest the host waits between two askings. **Provisional**: half a
/// minute, so a task that changes is seen within it.
pub const POLL_MAX: Duration = Duration::from_secs(30);

/// The longest summary a remote task's result keeps, in characters.
/// **Provisional**: as a child's summary is read, a paragraph; the whole is
/// in the stored artifacts.
pub const MAX_SUMMARY_CHARS: usize = 2_000;

/// The longest claim a finding keeps, in characters. **Provisional**: a
/// claim is the artifact's name and its first line, a sentence, and the
/// whole of what the remote agent sent is in the stored artifact it cites.
pub const MAX_CLAIM_CHARS: usize = 400;

/// The most of a remote task's artifacts its result keeps. **Provisional**:
/// beyond it the rest are named in the stored result and not kept.
pub const MAX_KEPT_ARTIFACTS: usize = 32;

/// The most file parts one ending keeps, across all its artifacts, each
/// stored as an artifact of its own. **Provisional**: every one kept is
/// named in `remote_task.ended`, whose payload the ledger bounds; sixty-four
/// identities beside the artifacts' own fit well within it, and a remote agent
/// that sends more has the rest named, not kept, in the stored result.
pub const MAX_KEPT_FILES: usize = 64;

/// The most of a stream's artifact parts a follower holds, in bytes, until
/// the task ends and they are stored. **Provisional**: sixteen mebibytes,
/// far more than a review or a report needs; a part past it is dropped and
/// the result says so, so a remote agent that streams without end cannot
/// grow the host's memory without end.
pub const MAX_STREAMED_BYTES: usize = 16 * 1024 * 1024;

/// The most of a failed cancel's error its operation keeps, in bytes.
/// **Provisional**: an operation's error is a line a person reads in
/// `oath operation show`, and the remote agent's own words in it are not
/// the host's to keep at length.
const MAX_CANCEL_ERROR_BYTES: usize = 1_000;

/// The shortest wall time a delegation may ask for, in milliseconds.
/// **Provisional**: a second, the least in which a send and one asking
/// can be answered; a shorter one would end before it could be followed.
pub const MIN_WALL_TIME_MS: u64 = 1_000;

/// A delegation to a remote agent, as the model asks for it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateRemoteRequest {
    /// The remote agent, by its configured name.
    pub agent: String,
    /// What the task is for.
    pub objective: String,
    /// What it must produce.
    #[serde(default)]
    pub deliverable: Option<String>,
    /// How its completion is judged.
    #[serde(default)]
    pub success_criteria: Vec<String>,
    /// Workspace paths whose text is sent with it.
    #[serde(default)]
    pub files: Vec<String>,
    /// Artifacts of this session whose text is sent with it.
    #[serde(default)]
    pub artifacts: Vec<ArtifactId>,
    /// Its wall time, in milliseconds.
    #[serde(default)]
    pub max_wall_time_ms: Option<u64>,
}

impl DelegateRemoteRequest {
    /// The request, if it is one the host sends: words within their bounds
    /// and past the secret gate, few enough files and artifacts, and a wall
    /// time within the bound.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::InvalidArguments`] saying which, never
    /// quoting a secret.
    pub fn checked(self) -> Result<Self, CapabilityError> {
        let invalid = |detail: String| Err(CapabilityError::InvalidArguments { detail });
        if self.agent.trim().is_empty() {
            return invalid("agents.delegate_remote names the remote agent".to_owned());
        }
        if self.objective.trim().is_empty() {
            return invalid("agents.delegate_remote has an objective".to_owned());
        }
        if self.success_criteria.len() > MAX_CRITERIA {
            return invalid(format!("at most {MAX_CRITERIA} success criteria"));
        }
        if self.files.len() > MAX_FILES {
            return invalid(format!("at most {MAX_FILES} files"));
        }
        if self.artifacts.len() > MAX_ARTIFACTS {
            return invalid(format!("at most {MAX_ARTIFACTS} artifacts"));
        }
        for text in self.words() {
            if text.len() > MAX_TEXT_BYTES {
                return invalid(format!(
                    "an objective, deliverable or criterion is at most {MAX_TEXT_BYTES} bytes"
                ));
            }
        }
        if let Some(reason) = self.secret() {
            return invalid(format!("the delegation holds {reason}, so it was not sent"));
        }
        if let Some(wall) = self.max_wall_time_ms
            && !(MIN_WALL_TIME_MS..=MAX_WALL_TIME_MS).contains(&wall)
        {
            return invalid(format!(
                "max_wall_time_ms is from {MIN_WALL_TIME_MS} to {MAX_WALL_TIME_MS}"
            ));
        }
        Ok(self)
    }

    fn words(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.objective.as_str())
            .chain(self.deliverable.as_deref())
            .chain(self.success_criteria.iter().map(String::as_str))
    }

    /// Why its words may not be recorded or sent: the secret gate's reason,
    /// naming the pattern and quoting nothing.
    fn secret(&self) -> Option<&'static str> {
        self.words()
            .find_map(|text| oath_cognition::memory::secret::screen(text).err())
            .map(|refused| refused.reason)
    }

    /// Its wall time, in milliseconds.
    #[must_use]
    pub fn wall_time_ms(&self) -> u64 {
        self.max_wall_time_ms.unwrap_or(DEFAULT_WALL_TIME_MS)
    }

    /// The words sent: the objective, then what it must produce and how it
    /// is judged, as the contract says them.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = self.objective.trim().to_owned();
        if let Some(deliverable) = self.deliverable.as_deref().map(str::trim)
            && !deliverable.is_empty()
        {
            text.push_str(&format!("\n\nDeliverable: {deliverable}"));
        }
        if !self.success_criteria.is_empty() {
            text.push_str("\n\nSuccess criteria:");
            for criterion in &self.success_criteria {
                text.push_str(&format!("\n- {}", criterion.trim()));
            }
        }
        text
    }
}

/// Why a call's arguments may not be recorded: the secret gate's reason for
/// a delegation's words, so its call is recorded withheld and the tool then
/// refuses it.
#[must_use]
pub fn screen(arguments: &str) -> Option<&'static str> {
    if let Err(refused) = oath_cognition::memory::secret::screen(arguments) {
        return Some(refused.reason);
    }
    serde_json::from_str::<DelegateRemoteRequest>(arguments)
        .ok()
        .and_then(|request| request.secret())
}

/// A remote agent a delegation goes to: its record and its extension's.
#[derive(Debug, Clone)]
pub struct RemoteTarget {
    /// Its extension's record.
    pub extension: Extension,
    /// Its record.
    pub agent: RemoteAgent,
}

/// An answer to a remote task's question, checked and ready to send.
#[derive(Debug, Clone)]
pub struct RemoteAnswer {
    /// The remote task.
    pub remote: RemoteTask,
    /// The question it answers.
    pub question: AgentMessageId,
    /// Its words.
    pub body: String,
}

/// How a remote task's wait ends for its result: the status and summary a
/// result records, and the artifacts the remote agent sent with it.
struct Ending {
    ending: RemoteTaskEnding,
    state: Option<RemoteTaskState>,
    message: Option<MessageView>,
    artifacts: Vec<ArtifactView>,
    /// What the host says of it beyond what the remote agent said.
    note: Option<String>,
    /// The remote agent's identity for it and its context, when its answer
    /// to the send ended it at once.
    named: Option<(String, Option<String>)>,
}

impl ExtensionHost {
    /// The remote agents that take part now, each with its extension's
    /// record: enabled at the digest of the card they have.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn remote_agents_taking_part(&self) -> RuntimeResult<Vec<RemoteTarget>> {
        let reader = self.db.reader()?;
        let mut out = Vec::new();
        for agent in extension_repo::remote_agents(&reader)? {
            let Some(extension) = extension_repo::get(&reader, agent.extension_id)? else {
                continue;
            };
            if agent.takes_part(&extension) {
                out.push(RemoteTarget { extension, agent });
            }
        }
        Ok(out)
    }

    /// The remote agent named `name`, if it takes part now.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::InvalidArguments`] for a name no remote
    /// agent that takes part has, listing those that do.
    pub fn remote_agent_named(&self, name: &str) -> Result<RemoteTarget, CapabilityError> {
        let agents =
            self.remote_agents_taking_part()
                .map_err(|e| CapabilityError::ProcessFailed {
                    detail: e.to_string(),
                })?;
        let known: Vec<String> = agents.iter().map(|a| a.agent.name.clone()).collect();
        agents
            .into_iter()
            .find(|a| a.agent.name == name)
            .ok_or_else(|| CapabilityError::InvalidArguments {
                detail: if known.is_empty() {
                    "no remote agent takes part: a person configures one and enables it at its \
                     card's digest"
                        .to_owned()
                } else {
                    format!(
                        "no remote agent named {name:?} takes part; these do: {}",
                        known.join(", ")
                    )
                },
            })
    }

    /// The client of `agent`'s interface for `remote`'s session, sending
    /// its credential where its configuration names one: only while it
    /// takes part, enabled at the digest of the card it has, so a card that
    /// changed, or an agent a person disabled, is sent nothing, its
    /// credential least of all.
    fn client_for(
        &self,
        agent: &RemoteAgent,
        session_id: oath_core::ids::SessionId,
        principal_id: oath_core::ids::PrincipalId,
    ) -> RuntimeResult<A2aClient> {
        let reach = self
            .remote
            .as_ref()
            .ok_or_else(|| RuntimeError::Refused("this host reaches no remote agent".to_owned()))?;
        let takes_part = extension_repo::get(&self.db.reader()?, agent.extension_id)?
            .is_some_and(|extension| agent.takes_part(&extension));
        if !takes_part {
            return Err(RuntimeError::Refused(format!(
                "remote agent {} no longer takes part: its card changed since a person enabled \
                 it, or a person disabled it, so nothing is sent to it",
                agent.name
            )));
        }
        let card = agent.card.as_ref().ok_or_else(|| {
            RuntimeError::Refused(format!(
                "remote agent {} has no card, since its configuration changed",
                agent.name
            ))
        })?;
        let credential = match (&agent.config.credential, &self.gateway) {
            (None, _) => None,
            (Some(_), Some(gateway)) => {
                gateway.remote_agent_credential(session_id, principal_id, agent)?
            }
            (Some(_), None) => {
                return Err(RuntimeError::Refused(format!(
                    "remote agent {} names a credential this host cannot resolve",
                    agent.name
                )));
            }
        };
        Ok(A2aClient::new(
            std::sync::Arc::clone(&reach.http),
            card.endpoint.clone(),
            card.tenant.clone(),
            credential,
        ))
    }

    /// Delegate `request` to `target`, sending `files` with it: its card read
    /// again, so a card that changed since a person enabled it sends nothing;
    /// the remote task recorded, with its local task and its budget; the send
    /// marked dispatched through `mark`; and the answer recorded.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::Interrupted`] for a send that may have
    /// reached the remote agent and whose answer was lost, which its
    /// operation records `UNKNOWN`, and another error for one that did not.
    pub async fn delegate_remote(
        &self,
        authorization: &Authorization,
        target: &RemoteTarget,
        request: &DelegateRemoteRequest,
        files: Vec<OutboundFile>,
        mark: &mut dyn DispatchMark,
    ) -> Result<ToolResult, CapabilityError> {
        oath_execution::capability::integration::require_remote_delegation(authorization)?;
        let failed = |detail: String| CapabilityError::ProcessFailed { detail };
        let context = *authorization.context();
        let operation = context
            .operation
            .ok_or_else(|| failed("a delegation to a remote agent is an operation".to_owned()))?;

        // The card a person enabled, read again before anything is sent.
        let fetched = self
            .fetch_card(target.agent.extension_id)
            .await
            .map_err(|e| {
                failed(format!(
                    "its card could not be read again, so nothing was sent: {e}"
                ))
            })?;
        if fetched.recorded.disabled || fetched.recorded.changed {
            return Err(failed(format!(
                "remote agent {}'s card changed since a person enabled it, so nothing was \
                 sent; they read it with `oath extension fetch` and enable it again",
                target.agent.name
            )));
        }
        let agent = fetched.recorded.agent;
        let client = self
            .client_for(&agent, context.session_id, context.principal_id)
            .map_err(|e| failed(e.to_string()))?;

        // The remote task, its local task and its budget, before the send.
        let remote = self
            .record_delegation(authorization, &agent, request, operation.requested_by)
            .map_err(|e| failed(format!("the delegation could not be recorded: {e}")))?;
        // What its answer carries into the delegating task, should the
        // remote agent answer at once: the remote task's taint, the one its
        // delegation recorded above, passed on as a join would pass it.
        let passed: Vec<crate::taint::Tainting> = crate::taint::Tainting::on_read(
            agent.extension_id,
            agent.config.data,
            Some(operation.operation_id),
        )
        .map(|tainting| crate::taint::Tainting {
            from_task_id: Some(remote.task_id),
            ..tainting
        })
        .into_iter()
        .collect();
        // Recorded, and its send not yet marked dispatched.
        oath_core::failpoint!("remote.recorded");
        mark.dispatched(Vec::new())?;
        let sent = client
            .send(&Outbound {
                message_id: operation.operation_id.to_string(),
                task_id: None,
                context_id: None,
                text: request.text(),
                files,
            })
            .await;
        // The remote agent answered, and its answer is not yet recorded.
        oath_core::failpoint!("remote.response_received");
        let caused_by = Some(operation.requested_by);
        match sent {
            Ok(Sent::Task(view)) => {
                let remote = self
                    .taken(&remote, &view, caused_by)
                    .map_err(|e| self.lost_answer(&remote, &e.to_string(), caused_by))?;
                let state = remote.state.unwrap_or(view.state);
                Ok(ToolResult {
                    observation: format!(
                        "delegated to remote agent {} as remote task {} ({}); wait for it with \
                         agents.join. What it reports is the remote agent's assertion, which \
                         this host has not verified.",
                        agent.name,
                        remote.id,
                        word(&state)
                    ),
                    value: serde_json::json!({
                        "remote_task_id": remote.id,
                        "task_id": remote.task_id,
                        "state": state,
                    }),
                    state: Vec::new(),
                    artifacts: Vec::new(),
                    taints: Vec::new(),
                })
            }
            Ok(Sent::Message(message)) => {
                let result = self
                    .end(
                        &remote,
                        Ending {
                            ending: RemoteTaskEnding::Replied,
                            state: None,
                            message: Some(message),
                            artifacts: Vec::new(),
                            note: None,
                            named: None,
                        },
                        caused_by,
                    )
                    // Taken and answered: an answer not recorded is an
                    // effect whose outcome is lost, never a send not taken.
                    .map_err(|e| {
                        self.lost_answer(
                            &remote,
                            &format!("its answer could not be recorded: {e}"),
                            caused_by,
                        )
                    })?;
                let summary = result
                    .as_ref()
                    .map_or_else(String::new, |r| r.summary.clone());
                Ok(ToolResult {
                    observation: format!(
                        "remote agent {} answered at once, with no task to follow (remote task \
                         {}). Its words are its assertion, which this host has not verified: {}",
                        agent.name, remote.id, summary
                    ),
                    value: serde_json::json!({
                        "remote_task_id": remote.id,
                        "task_id": remote.task_id,
                        "result_id": result.as_ref().map(|r| r.id),
                        "summary": summary,
                    }),
                    state: Vec::new(),
                    artifacts: result.map(|r| r.artifacts).unwrap_or_default(),
                    // Its answer reached the delegating task in this
                    // result, with nothing to join: a private agent's
                    // taints it here, as a tainted child's result taints
                    // its parent.
                    taints: passed,
                })
            }
            Err(error) => Err(self.unsent(&remote, &error, caused_by)),
        }
    }

    /// The error a send that failed records: the remote task ended
    /// `UNKNOWN` when the send may have reached the remote agent, and
    /// `NOT_TAKEN` when it did not.
    fn unsent(
        &self,
        remote: &RemoteTask,
        error: &A2aError,
        caused_by: Option<EventId>,
    ) -> CapabilityError {
        if error.sent_maybe() {
            return self.lost_answer(remote, &error.to_string(), caused_by);
        }
        let _ = self.end(
            remote,
            Ending {
                ending: RemoteTaskEnding::NotTaken,
                state: None,
                message: None,
                artifacts: Vec::new(),
                note: None,
                named: None,
            },
            caused_by,
        );
        CapabilityError::ProcessFailed {
            detail: format!("the remote agent did not take the task: {error}"),
        }
    }

    /// The error a send whose answer was lost records, ending the remote
    /// task `UNKNOWN`: it is never sent again.
    fn lost_answer(
        &self,
        remote: &RemoteTask,
        why: &str,
        caused_by: Option<EventId>,
    ) -> CapabilityError {
        let _ = self.end(
            remote,
            Ending {
                ending: RemoteTaskEnding::Unknown,
                state: None,
                message: None,
                artifacts: Vec::new(),
                note: None,
                named: None,
            },
            caused_by,
        );
        CapabilityError::Interrupted {
            detail: format!(
                "the task may have reached the remote agent, and its answer was lost ({why}); \
                 it is not sent again, and a person settles what happened"
            ),
        }
    }

    /// Record a delegation before its send: its local task, waiting on an
    /// external result, its budget holding its wall time, and the remote
    /// task, in one commit.
    fn record_delegation(
        &self,
        authorization: &Authorization,
        agent: &RemoteAgent,
        request: &DelegateRemoteRequest,
        caused_by: EventId,
    ) -> RuntimeResult<RemoteTask> {
        let context = authorization.context();
        let operation = context
            .operation
            .ok_or_else(|| RuntimeError::Refused("a delegation is an operation".to_owned()))?;
        let now = self.clock.now();
        let ids = self.writer.ids();
        let task_id = ids.next();
        let reader = self.db.reader()?;
        let parent_budget =
            agent_repo::get_agent(&reader, context.agent_id)?.and_then(|caller| caller.budget_id);
        drop(reader);
        let budget = Budget {
            id: ids.next(),
            owner: BudgetOwner::Task(task_id),
            parent_budget_id: parent_budget,
            limits: ResourceLimits {
                max_wall_time_ms: Some(request.wall_time_ms()),
                ..ResourceLimits::default()
            },
            max_no_progress_iterations: None,
            created_at: now,
        };
        let task = Task {
            forked_from_task_id: None,
            id: task_id,
            session_id: context.session_id,
            parent_task_id: Some(context.task_id),
            assigned_agent_id: None,
            objective: request.objective.trim().to_owned(),
            deliverable: request.deliverable.clone(),
            success_criteria: request.success_criteria.clone(),
            initial_constraints: Vec::new(),
            context_spec: ContextSpec {
                files: request.files.clone(),
                artifacts: request.artifacts.clone(),
                ..ContextSpec::default()
            },
            capability_request: Vec::new(),
            workspace_spec: WorkspaceSpec::default(),
            budget_id: Some(budget.id),
            result_schema: None,
            contract_version: 1,
            created_at: now,
            amended_at: None,
            continues_task_id: None,
        };
        let mut state = TaskState::initial(task_id, now);
        state.status = TaskStatus::Waiting;
        let remote = RemoteTask {
            id: ids.next(),
            integration_id: agent.extension_id,
            task_id,
            operation_id: operation.operation_id,
            requested_by_agent_id: context.agent_id,
            session_id: context.session_id,
            remote_id: None,
            context_id: None,
            state: None,
            ending: None,
            created_at: now,
            updated_at: now,
            ended_at: None,
        };
        let event = |stream: StreamRef, payload: DomainEvent| {
            NewEvent::builder(stream, now, payload)
                .principal(context.principal_id)
                .session(context.session_id)
                .task(task_id)
                .agent(context.agent_id)
                .workspace(context.workspace_id)
                .caused_by(caused_by)
                .build()
        };
        // A private remote agent's task is tainted from its delegation: all it
        // will return, its result, its artifacts and its questions, is that
        // agent's, and the delegating task is tainted on receiving any of it as
        // from a tainted child.
        let tainted = crate::taint::commits(
            &crate::taint::Tainting::on_read(
                agent.extension_id,
                agent.config.data,
                Some(operation.operation_id),
            )
            .map(|tainting| oath_core::task::TaskTaint {
                task_id,
                kind: tainting.kind,
                source: tainting.source,
                operation_id: tainting.operation_id,
                from_task_id: None,
                tainted_at: now,
            })
            .into_iter()
            .collect::<Vec<_>>(),
            |builder| {
                builder
                    .principal(context.principal_id)
                    .session(context.session_id)
                    .task(task_id)
                    .agent(context.agent_id)
                    .workspace(context.workspace_id)
                    .caused_by(caused_by)
            },
        );
        let mut batch = vec![
            (
                event(
                    StreamRef::task(task_id),
                    DomainEvent::TaskCreated(TaskCreated {
                        forked_from_task_id: None,
                        task_id,
                        parent_task_id: Some(context.task_id),
                        assigned_agent_id: None,
                        continues_task_id: None,
                    }),
                ),
                vec![
                    StateMutation::InsertTask(Box::new(task)),
                    StateMutation::InsertTaskState(Box::new(state)),
                ],
            ),
            (
                event(
                    StreamRef::task(task_id),
                    DomainEvent::BudgetAllocated(BudgetAllocated {
                        budget_id: budget.id,
                        owner: budget.owner,
                        parent_budget_id: budget.parent_budget_id,
                        limits: budget.limits,
                    }),
                ),
                vec![StateMutation::InsertBudget(Box::new(budget))],
            ),
            (
                event(
                    StreamRef::task(task_id),
                    DomainEvent::RemoteTaskCreated(RemoteTaskCreated {
                        remote_task: remote.clone(),
                    }),
                ),
                vec![StateMutation::InsertRemoteTask(Box::new(remote.clone()))],
            ),
        ];
        batch.extend(tainted);
        self.writer.commit_all(batch)?;
        Ok(remote)
    }

    /// Record the remote agent's answer to the send that created `remote`:
    /// its identities for the task and the state it reported, and what
    /// that state means at once.
    fn taken(
        &self,
        remote: &RemoteTask,
        view: &TaskView,
        caused_by: Option<EventId>,
    ) -> RuntimeResult<RemoteTask> {
        check_identity(&view.id)?;
        if let Some(context) = &view.context_id {
            check_identity(context)?;
        }
        // Ended in its very answer: named and ended in one write.
        if view.state.is_terminal() {
            self.end(
                remote,
                Ending {
                    ending: RemoteTaskEnding::Finished,
                    state: Some(view.state),
                    message: view.status_message.clone(),
                    artifacts: view.artifacts.clone(),
                    note: None,
                    named: Some((view.id.clone(), view.context_id.clone())),
                },
                caused_by,
            )?;
            return self.remote_task(remote.id);
        }
        let at = self.clock.now();
        self.writer.commit(
            self.remote_event(
                remote,
                DomainEvent::RemoteTaskUpdated(RemoteTaskUpdated {
                    remote_task_id: remote.id,
                    state: view.state,
                    remote_id: Some(view.id.clone()),
                    context_id: view.context_id.clone(),
                }),
                caused_by,
                at,
            )?,
            vec![StateMutation::UpdateRemoteTask {
                remote_task_id: remote.id,
                state: view.state,
                remote_id: Some(view.id.clone()),
                context_id: view.context_id.clone(),
            }],
        )?;
        let taken = self.remote_task(remote.id)?;
        self.reported(&taken, view, &[], caused_by)?;
        self.remote_task(remote.id)
    }

    /// What a reported view of `remote`'s task means once its state is
    /// recorded: a state that ends it ends it, a question is recorded, and
    /// a need to authenticate ends the wait. `streamed` holds the artifacts
    /// a stream sent before the view, kept where the view has none.
    fn reported(
        &self,
        remote: &RemoteTask,
        view: &TaskView,
        streamed: &[ArtifactView],
        caused_by: Option<EventId>,
    ) -> RuntimeResult<bool> {
        let artifacts = if view.artifacts.is_empty() {
            streamed.to_vec()
        } else {
            view.artifacts.clone()
        };
        if view.state.is_terminal() {
            self.end(
                remote,
                Ending {
                    ending: RemoteTaskEnding::Finished,
                    state: Some(view.state),
                    message: view.status_message.clone(),
                    artifacts,
                    note: None,
                    named: None,
                },
                caused_by,
            )?;
            return Ok(false);
        }
        match view.state {
            RemoteTaskState::AuthRequired => {
                self.end(
                    remote,
                    Ending {
                        ending: RemoteTaskEnding::NeedsAuthentication,
                        state: Some(view.state),
                        message: view.status_message.clone(),
                        artifacts,
                        note: Some(
                            "the remote agent asks for an authentication this host does not give \
                             within a task"
                                .to_owned(),
                        ),
                        named: None,
                    },
                    caused_by,
                )?;
                Ok(false)
            }
            RemoteTaskState::InputRequired => {
                self.asked(remote, view.status_message.as_ref(), caused_by)
            }
            _ => Ok(false),
        }
    }

    /// Record the question a remote task asks, as a message to the agent
    /// that delegated it, unless the one it asked last is not yet answered.
    /// Whether a question was recorded.
    fn asked(
        &self,
        remote: &RemoteTask,
        message: Option<&MessageView>,
        caused_by: Option<EventId>,
    ) -> RuntimeResult<bool> {
        if !self.remote_task(remote.id)?.is_open() {
            return Ok(false);
        }
        let reader = self.db.reader()?;
        let thread = message_repo::with_remote_task(&reader, remote.id)?;
        drop(reader);
        let unanswered = thread
            .iter()
            .rev()
            .find(|m| m.r#type == MessageType::Question)
            .is_some_and(|question| !thread.iter().any(|m| m.in_reply_to == Some(question.id)));
        if unanswered {
            return Ok(false);
        }
        let words = message.map(words_of).unwrap_or_default();
        let body = if words.trim().is_empty() {
            "the remote agent asks for input, and said nothing more".to_owned()
        } else {
            match oath_cognition::memory::secret::screen(&words) {
                Ok(()) => cut_bytes(&words, AgentMessage::MAX_BODY_BYTES),
                Err(refused) => format!(
                    "withheld: the remote agent's question holds {}, so its words were not \
                     recorded; read the remote task's state to learn what it needs",
                    refused.reason
                ),
            }
        };
        let at = self.clock.now();
        let question = AgentMessage {
            id: self.writer.ids().next(),
            from_agent_id: None,
            to_agent_id: Some(remote.requested_by_agent_id),
            remote_task_id: Some(remote.id),
            program_task_id: None,
            task_id: remote.task_id,
            r#type: MessageType::Question,
            body,
            references: Vec::new(),
            in_reply_to: None,
            priority: MessagePriority::High,
            read_at: None,
            created_at: at,
        };
        let mut event = self.remote_event(
            remote,
            DomainEvent::RemoteTaskMessageReceived(RemoteTaskMessageReceived {
                message_id: question.id,
                remote_task_id: remote.id,
                to_agent_id: remote.requested_by_agent_id,
                task_id: remote.task_id,
                r#type: question.r#type,
                body: question.body.clone(),
            }),
            caused_by,
            at,
        )?;
        event.stream = StreamRef::agent(remote.requested_by_agent_id);
        self.writer.commit(
            event,
            vec![StateMutation::InsertAgentMessage(Box::new(question))],
        )?;
        Ok(true)
    }

    /// End `remote` as `ending` says, with the local task's end and, for
    /// one taken as a task or answered with a message, its result, in one
    /// commit; the result recorded, if it has one.
    fn end(
        &self,
        remote: &RemoteTask,
        ending: Ending,
        caused_by: Option<EventId>,
    ) -> RuntimeResult<Option<AgentResult>> {
        let current = self.remote_task(remote.id)?;
        if current.ended_at.is_some() {
            return Ok(None);
        }
        let at = self.clock.now();
        let status = result_status(ending.ending, ending.state);
        let (result, stored) = match status {
            Some(status) => {
                let (result, stored) = self.result_of(&current, &ending, status, at)?;
                (Some(result), stored)
            }
            None => (None, Vec::new()),
        };
        let reader = self.db.reader()?;
        let task_state = task_repo::get_state(&reader, current.task_id)?;
        drop(reader);
        let final_status = match status {
            Some(AgentResultStatus::Completed) => TaskStatus::Completed,
            Some(AgentResultStatus::Cancelled) => TaskStatus::Cancelled,
            _ => TaskStatus::Failed,
        };
        let mut batch = vec![(
            self.remote_event(
                &current,
                DomainEvent::RemoteTaskEnded(RemoteTaskEnded {
                    remote_task_id: current.id,
                    ending: ending.ending,
                    state: ending.state,
                    artifacts: stored,
                    remote_id: ending.named.as_ref().map(|(id, _)| id.clone()),
                    context_id: ending
                        .named
                        .as_ref()
                        .and_then(|(_, context)| context.clone()),
                }),
                caused_by,
                at,
            )?,
            vec![StateMutation::EndRemoteTask {
                remote_task_id: current.id,
                ending: ending.ending,
                state: ending.state,
                named: ending.named.clone(),
            }],
        )];
        if let Some(state) = task_state
            && !state.status.is_terminal()
        {
            batch.push((
                self.remote_event(
                    &current,
                    DomainEvent::TaskStateUpdated(TaskStateUpdated {
                        task_id: current.task_id,
                        status: final_status,
                        version: state.version + 1,
                        changed: vec![TaskStateField::Status],
                    }),
                    caused_by,
                    at,
                )?,
                vec![StateMutation::SetTaskStatus {
                    task_id: current.task_id,
                    status: final_status,
                    expected_version: state.version,
                }],
            ));
        }
        if let Some(result) = &result {
            batch.push((
                self.remote_event(
                    &current,
                    DomainEvent::AgentResultRecorded(AgentResultRecorded {
                        result_id: result.id,
                        agent_id: None,
                        remote_task_id: Some(current.id),
                        program_task_id: None,
                        task_id: current.task_id,
                        status: result.status,
                        artifact_id: result.artifact_id,
                    }),
                    caused_by,
                    at,
                )?,
                vec![StateMutation::InsertAgentResult(Box::new(result.clone()))],
            ));
        }
        self.writer.commit_all(batch)?;
        Ok(result)
    }

    /// How what `remote`'s agent returns is classed as it is stored:
    /// `SENSITIVE` where the agent is marked private, as its delegation
    /// recorded it, by the taint that agent's data put on the task when it was
    /// sent, or as its configuration marks it now; `NORMAL` otherwise. Either
    /// restricts, so a marking changed while the task runs never lowers it.
    fn returned_sensitivity(
        &self,
        remote: &RemoteTask,
    ) -> RuntimeResult<oath_core::sensitivity::Sensitivity> {
        let reader = self.db.reader()?;
        let taints = oath_store::repository::taint::for_task(&reader, remote.task_id)?;
        let marked = extension_repo::get_remote_agent(&reader, remote.integration_id)?
            .and_then(|agent| agent.config.data);
        Ok(returned_class(&taints, remote.integration_id, marked))
    }

    /// A remote task's result: what the remote agent said, its artifacts
    /// stored, a finding for each, and the whole stored as the result's
    /// artifact. The artifacts stored besides the whole.
    fn result_of(
        &self,
        remote: &RemoteTask,
        ending: &Ending,
        status: AgentResultStatus,
        at: oath_core::Timestamp,
    ) -> RuntimeResult<(AgentResult, Vec<ArtifactId>)> {
        let reach = self.remote.as_ref().ok_or_else(|| {
            RuntimeError::Refused("this host keeps no remote agent's artifacts".to_owned())
        })?;
        let ids = self.writer.ids();
        // What a private remote agent returns is the person's own, its
        // files, its artifacts' words and the result holding them, each
        // classed as it is stored.
        let sensitivity = self.returned_sensitivity(remote)?;
        let mut stored = Vec::new();
        let mut findings = Vec::new();
        let mut links = Vec::new();
        let mut kept = Vec::new();
        let (mut files_kept, mut files_left) = (0_usize, 0_usize);
        for artifact in ending.artifacts.iter().take(MAX_KEPT_ARTIFACTS) {
            let mut text = String::new();
            for part in &artifact.parts {
                match part {
                    PartView::Text { text: words, .. } => push_paragraph(&mut text, words),
                    PartView::Data { data, .. } => push_paragraph(
                        &mut text,
                        &serde_json::to_string_pretty(data).unwrap_or_default(),
                    ),
                    PartView::File {
                        name,
                        media_type,
                        bytes,
                    } if files_kept >= MAX_KEPT_FILES => {
                        files_left += 1;
                        push_paragraph(
                            &mut text,
                            &format!(
                                "[file {}, {} bytes, not kept: past the {MAX_KEPT_FILES} files \
                                 one result keeps; its media type {}]",
                                name.as_deref().unwrap_or("unnamed"),
                                bytes.len(),
                                media_type.as_deref().unwrap_or("unknown")
                            ),
                        );
                    }
                    PartView::File {
                        name,
                        media_type,
                        bytes,
                    } => {
                        files_kept += 1;
                        let file = reach.artifacts.put(
                            bytes,
                            PutRequest::new(
                                oath_core::artifact::ArtifactKind::Blob,
                                media_type
                                    .clone()
                                    .unwrap_or_else(|| "application/octet-stream".to_owned()),
                            )
                            .sensitivity(sensitivity),
                        )?;
                        stored.push(file.id);
                        push_paragraph(
                            &mut text,
                            &format!(
                                "[file {}, {} bytes, stored as artifact {}]",
                                name.as_deref().unwrap_or("unnamed"),
                                bytes.len(),
                                file.id
                            ),
                        );
                    }
                    PartView::Link { name, url, .. } => {
                        links.push(url.clone());
                        push_paragraph(
                            &mut text,
                            &format!(
                                "[a link the remote agent gave, {}, not fetched]",
                                name.as_deref().unwrap_or("unnamed")
                            ),
                        );
                    }
                }
            }
            let held = reach.artifacts.put(
                text.as_bytes(),
                PutRequest::new(oath_core::artifact::ArtifactKind::Blob, "text/plain")
                    .sensitivity(sensitivity),
            )?;
            stored.push(held.id);
            let label = artifact
                .name
                .clone()
                .or_else(|| artifact.description.clone())
                .unwrap_or_default();
            let first = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
            let claim = screened(
                &if label.is_empty() {
                    first.to_owned()
                } else {
                    format!("{label}: {first}")
                },
                MAX_CLAIM_CHARS,
            );
            findings.push(Finding {
                id: ids.next(),
                claim: if claim.trim().is_empty() {
                    format!("the remote agent sent artifact {}", held.id)
                } else {
                    claim
                },
                epistemic_type: EpistemicType::Hypothesis,
                severity: None,
                evidence_refs: vec![EvidenceRef::Artifact(held.id)],
                unresolved_evidence: 0,
                scope: None,
            });
            kept.push(serde_json::json!({
                "remote_artifact_id": artifact.artifact_id,
                "name": artifact.name,
                "description": artifact.description,
                "artifact_id": held.id,
            }));
        }
        let said = ending.message.as_ref().map(words_of).unwrap_or_default();
        let mut summary = if said.trim().is_empty() {
            match ending.state {
                Some(state) => format!(
                    "the remote agent reported {} and said nothing",
                    word(&state)
                ),
                None => "the remote agent said nothing".to_owned(),
            }
        } else {
            screened(&said, MAX_SUMMARY_CHARS)
        };
        if let Some(note) = &ending.note {
            summary = format!("{note}. {summary}");
        }
        let left = ending.artifacts.len().saturating_sub(MAX_KEPT_ARTIFACTS);
        let mut unresolved = Vec::new();
        if left > 0 {
            unresolved.push(format!(
                "{left} more artifact(s) the remote agent sent were not kept"
            ));
        }
        if files_left > 0 {
            unresolved.push(format!(
                "{files_left} more file(s) the remote agent sent were not kept"
            ));
        }

        let evidence: Vec<EvidenceRef> = findings
            .iter()
            .flat_map(|f| f.evidence_refs.iter().copied())
            .collect();
        let id = ids.next();
        let whole = serde_json::json!({
            "result_id": id,
            "remote_task_id": remote.id,
            "task_id": remote.task_id,
            "remote_id": remote.remote_id,
            "context_id": remote.context_id,
            "ending": ending.ending,
            "state": ending.state,
            "status": status,
            "authority": AgentResult::REMOTE_AUTHORITY,
            "summary": summary,
            "findings": findings,
            "artifacts": kept,
            "links": links,
            "unresolved": unresolved,
        });
        let artifact = reach.artifacts.put(
            serde_json::to_vec_pretty(&whole)
                .unwrap_or_default()
                .as_slice(),
            PutRequest::new(
                oath_core::artifact::ArtifactKind::AgentReport,
                "application/json",
            )
            .sensitivity(sensitivity),
        )?;
        let result = AgentResult {
            id,
            agent_id: None,
            remote_task_id: Some(remote.id),
            program_task_id: None,
            authority: AgentResult::REMOTE_AUTHORITY,
            task_id: remote.task_id,
            status,
            summary,
            findings,
            evidence,
            artifacts: stored.clone(),
            changesets: Vec::new(),
            unresolved,
            memory_proposals: Vec::new(),
            usage: AgentUsage {
                wall_time_ms: u64::try_from(
                    at.unix_nanos()
                        .saturating_sub(remote.created_at.unix_nanos())
                        / 1_000_000,
                )
                .unwrap_or(0),
                ..AgentUsage::default()
            },
            artifact_id: artifact.id,
            created_at: at,
        };
        Ok((result, stored))
    }

    /// An event of `remote`'s, on its local task's stream, attributed to the
    /// session and the agent that delegated it.
    fn remote_event(
        &self,
        remote: &RemoteTask,
        payload: DomainEvent,
        caused_by: Option<EventId>,
        at: oath_core::Timestamp,
    ) -> RuntimeResult<NewEvent> {
        let reader = self.db.reader()?;
        let principal = operation_repo::get(&reader, remote.operation_id)?
            .map(|operation| operation.principal_id);
        drop(reader);
        let mut builder = NewEvent::builder(StreamRef::task(remote.task_id), at, payload)
            .session(remote.session_id)
            .task(remote.task_id)
            .agent(remote.requested_by_agent_id);
        if let Some(principal) = principal {
            builder = builder.principal(principal);
        }
        if let Some(cause) = caused_by {
            builder = builder.caused_by(cause);
        }
        Ok(builder.build())
    }

    fn remote_task(&self, remote_task_id: RemoteTaskId) -> RuntimeResult<RemoteTask> {
        remote_repo::get(&self.db.reader()?, remote_task_id)?
            .ok_or_else(|| RuntimeError::NotFound(format!("remote task {remote_task_id}")))
    }

    /// Send `answer` to its remote task: marked dispatched through `mark`
    /// first, and recorded as a message once the remote agent took it.
    ///
    /// # Errors
    ///
    /// As [`ExtensionHost::delegate_remote`]: an answer whose own answer was
    /// lost is `UNKNOWN`, and is not sent again.
    pub async fn answer_remote(
        &self,
        authorization: &Authorization,
        answer: &RemoteAnswer,
        mark: &mut dyn DispatchMark,
    ) -> Result<ToolResult, CapabilityError> {
        oath_execution::capability::integration::require_remote_delegation(authorization)?;
        let failed = |detail: String| CapabilityError::ProcessFailed { detail };
        let context = *authorization.context();
        let operation = context
            .operation
            .ok_or_else(|| failed("an answer to a remote agent is an operation".to_owned()))?;
        let remote = &answer.remote;
        let remote_id = remote
            .remote_id
            .clone()
            .ok_or_else(|| failed(format!("remote task {} was never taken", remote.id)))?;
        let agent = extension_repo::get_remote_agent(
            &self.db.reader().map_err(|e| failed(e.to_string()))?,
            remote.integration_id,
        )
        .map_err(|e| failed(e.to_string()))?
        .ok_or_else(|| failed(format!("remote task {}'s agent is gone", remote.id)))?;
        let client = self
            .client_for(&agent, remote.session_id, context.principal_id)
            .map_err(|e| failed(e.to_string()))?;
        // What a reply at once carries into the answering task: the remote
        // task's taints, passed on. Read before the send, so a store that
        // cannot be read sends nothing.
        let passed = crate::taint::passed_from(&self.db, remote.task_id).map_err(|e| {
            failed(format!(
                "the remote task's taint could not be read, so nothing was sent: {e}"
            ))
        })?;
        mark.dispatched(Vec::new())?;
        let sent = client
            .send(&Outbound {
                message_id: operation.operation_id.to_string(),
                task_id: Some(remote_id),
                context_id: remote.context_id.clone(),
                text: answer.body.clone(),
                files: Vec::new(),
            })
            .await;
        // The remote agent answered, and the answer it took is not yet
        // recorded.
        oath_core::failpoint!("remote.answer_taken");
        let caused_by = Some(operation.requested_by);
        let reply = match sent {
            Ok(reply) => reply,
            Err(error) if error.sent_maybe() => {
                return Err(CapabilityError::Interrupted {
                    detail: format!(
                        "the answer may have reached the remote agent, and its answer was lost \
                         ({error}); it is not sent again, and a person settles what happened"
                    ),
                });
            }
            Err(error) => {
                return Err(failed(format!(
                    "the remote agent did not take the answer: {error}"
                )));
            }
        };
        // Taken: from here, a failure to record it leaves an effect whose
        // outcome is lost, `UNKNOWN`, never a send that failed and may be
        // made again.
        let failed = |detail: String| CapabilityError::Interrupted {
            detail: format!(
                "the remote agent took the answer, and it could not be recorded ({detail}); it \
                 is not sent again, and a person settles what happened"
            ),
        };
        let at = self.clock.now();
        let message = AgentMessage {
            id: self.writer.ids().next(),
            from_agent_id: Some(context.agent_id),
            to_agent_id: None,
            remote_task_id: Some(remote.id),
            program_task_id: None,
            task_id: context.task_id,
            r#type: MessageType::Answer,
            body: answer.body.clone(),
            references: Vec::new(),
            in_reply_to: Some(answer.question),
            priority: MessagePriority::Normal,
            read_at: None,
            created_at: at,
        };
        let mut event = self
            .remote_event(
                remote,
                DomainEvent::RemoteTaskMessageSent(RemoteTaskMessageSent {
                    message_id: message.id,
                    from_agent_id: context.agent_id,
                    remote_task_id: remote.id,
                    task_id: context.task_id,
                    r#type: message.r#type,
                    body: message.body.clone(),
                    in_reply_to: message.in_reply_to,
                }),
                caused_by,
                at,
            )
            .map_err(|e| failed(e.to_string()))?;
        event.stream = StreamRef::agent(context.agent_id);
        let mut batch = vec![(
            event,
            vec![StateMutation::InsertAgentMessage(Box::new(message.clone()))],
        )];
        let mut said = String::new();
        let mut view = None;
        match reply {
            Sent::Task(task) if task.id == *remote.remote_id.as_deref().unwrap_or_default() => {
                // A state that ends it is recorded by its end, below.
                if !task.state.is_terminal() {
                    batch.push((
                        self.remote_event(
                            remote,
                            DomainEvent::RemoteTaskUpdated(RemoteTaskUpdated {
                                remote_task_id: remote.id,
                                state: task.state,
                                remote_id: None,
                                context_id: None,
                            }),
                            caused_by,
                            at,
                        )
                        .map_err(|e| failed(e.to_string()))?,
                        vec![StateMutation::UpdateRemoteTask {
                            remote_task_id: remote.id,
                            state: task.state,
                            remote_id: None,
                            context_id: None,
                        }],
                    ));
                }
                view = Some(task);
            }
            Sent::Task(_) => {}
            Sent::Message(reply) => said = screened(&words_of(&reply), MAX_SUMMARY_CHARS),
        }
        self.writer
            .commit_all(batch)
            .map_err(|e| failed(e.to_string()))?;
        if let Some(view) = &view {
            let current = self
                .remote_task(remote.id)
                .map_err(|e| failed(e.to_string()))?;
            self.reported(&current, view, &[], caused_by)
                .map_err(|e| failed(e.to_string()))?;
        }
        let state = self
            .remote_task(remote.id)
            .ok()
            .and_then(|r| r.state)
            .map_or_else(|| "its state unchanged".to_owned(), |s| word(&s));
        let mut observation = format!(
            "answered remote task {}'s question {} with message {} ({state}); wait for it with \
             agents.join",
            remote.id, answer.question, message.id
        );
        if !said.is_empty() {
            observation.push_str(&format!(
                ". The remote agent replied, in its own words, which this host has not \
                 verified: {said}"
            ));
        }
        Ok(ToolResult {
            observation,
            // The reply as the observation quotes it, screened and bounded,
            // and the remote agent's assertion.
            value: serde_json::json!({
                "message_id": message.id,
                "remote_task_id": remote.id,
                "reply": (!said.is_empty()).then_some(&said),
            }),
            state: Vec::new(),
            artifacts: Vec::new(),
            // A reply quoted here reached the answering task in this
            // result: a private agent's taints it, as its delegation's
            // immediate answer does. A reply that said nothing carried nothing
            // in.
            taints: if said.is_empty() { Vec::new() } else { passed },
        })
    }

    /// Follow `remote_task_id` until it ends, is cancelled, or its wall time
    /// runs out: by its stream where its card says it streams, and by asking
    /// otherwise, each change recorded. `asked` is told when a question is
    /// recorded, so the agent that delegated it wakes; `unanswerable` says when
    /// a question can no longer be answered, and the task is then cancelled
    /// `UNANSWERED`. `cancel` becoming true cancels the task.
    ///
    /// # Errors
    ///
    /// Returns the store's error; the remote agent's own failures are
    /// waited out within its wall time.
    pub async fn follow_remote(
        &self,
        remote_task_id: RemoteTaskId,
        mut cancel: tokio::sync::watch::Receiver<bool>,
        unanswerable: &(dyn Fn(&RemoteTask) -> bool + Send + Sync),
        asked: &(dyn Fn() + Send + Sync),
    ) -> RuntimeResult<()> {
        let mut delay = POLL_FIRST;
        let mut streaming = true;
        let mut streamed: Vec<ArtifactView> = Vec::new();
        loop {
            let remote = self.remote_task(remote_task_id)?;
            if !remote.is_open() {
                return Ok(());
            }
            if *cancel.borrow() {
                return self
                    .cancel_remote(&remote, RemoteTaskEnding::Cancelled)
                    .await;
            }
            let deadline = self.deadline(&remote)?;
            let left = deadline
                .saturating_sub(self.clock.now().unix_nanos())
                .max(0);
            if left == 0 {
                return self
                    .cancel_remote(&remote, RemoteTaskEnding::OutOfTime)
                    .await;
            }
            if remote.state == Some(RemoteTaskState::InputRequired) && unanswerable(&remote) {
                return self
                    .cancel_remote(&remote, RemoteTaskEnding::Unanswered)
                    .await;
            }
            let reader = self.db.reader()?;
            let agent = extension_repo::get_remote_agent(&reader, remote.integration_id)?;
            let principal = operation_repo::get(&reader, remote.operation_id)?
                .map(|operation| operation.principal_id);
            drop(reader);
            let (Some(agent), Some(principal)) = (agent, principal) else {
                return self.lost(&remote, "its remote agent is no longer configured");
            };
            let client = match self.client_for(&agent, remote.session_id, principal) {
                Ok(client) => client,
                Err(error) => return self.lost(&remote, &error.to_string()),
            };
            let remote_id = remote.remote_id.clone().unwrap_or_default();
            let left = Duration::from_nanos(u64::try_from(left).unwrap_or(u64::MAX))
                .min(POLL_MAX.max(delay));
            let streams = agent.card.as_ref().is_some_and(|card| card.streaming);

            if streams && streaming && remote.state != Some(RemoteTaskState::InputRequired) {
                match client.subscribe(&remote_id).await {
                    Ok(mut updates) => {
                        delay = POLL_FIRST;
                        let gave_out = loop {
                            let next = tokio::select! {
                                next = tokio::time::timeout(left, updates.next()) => next,
                                _ = cancel.changed() => break false,
                            };
                            let update = match next {
                                // Quiet past the bound: go round, to look at
                                // the time and the question again.
                                Err(_) => break false,
                                Ok(None) => break true,
                                Ok(Some(Err(error))) => {
                                    tracing::debug!(%error, "a remote task's stream broke");
                                    break true;
                                }
                                Ok(Some(Ok(update))) => update,
                            };
                            if self.streamed(&remote, update, &mut streamed, asked)? {
                                return Ok(());
                            }
                            // A stream that goes on talking is left once the
                            // task's time is out, or it asks a question, so
                            // the time and the question are looked at again
                            // above: an update never holds them off.
                            if self.clock.now().unix_nanos() >= deadline
                                || self.remote_task(remote.id)?.state
                                    == Some(RemoteTaskState::InputRequired)
                            {
                                break false;
                            }
                        };
                        // Ended or broken before its task: asking takes
                        // over, at its own pace, rather than subscribing
                        // again at once and without end.
                        if gave_out {
                            streaming = false;
                        }
                        continue;
                    }
                    Err(A2aError::Refused { code, .. })
                        if code == oath_extensions::a2a::client::code::TASK_NOT_FOUND =>
                    {
                        return self.lost(&remote, "the remote agent no longer knows it");
                    }
                    Err(error) => {
                        // Streaming refused or broken: asking takes over.
                        tracing::debug!(%error, "a remote task could not be streamed");
                        streaming = false;
                    }
                }
            }

            tokio::select! {
                () = tokio::time::sleep(delay.min(left)) => {}
                _ = cancel.changed() => continue,
            }
            let read = client.get(&remote_id).await;
            // The remote agent said how its task stands, and that is not yet
            // recorded.
            oath_core::failpoint!("remote.state_received");
            match read {
                Ok(view) if view.id == remote_id => {
                    if Some(view.state) != remote.state {
                        delay = POLL_FIRST;
                        self.record_state(&remote, view.state)?;
                        let current = self.remote_task(remote.id)?;
                        if self.reported(&current, &view, &streamed, None)? {
                            asked();
                        }
                    } else {
                        delay = (delay * 2).min(POLL_MAX);
                    }
                }
                Ok(_) => {
                    tracing::warn!(remote_task = %remote.id, "a remote agent answered with another task");
                    delay = (delay * 2).min(POLL_MAX);
                }
                Err(A2aError::Refused { code, .. })
                    if code == oath_extensions::a2a::client::code::TASK_NOT_FOUND =>
                {
                    return self.lost(&remote, "the remote agent no longer knows it");
                }
                Err(error) => {
                    tracing::debug!(%error, "a remote task could not be read");
                    delay = (delay * 2).min(POLL_MAX);
                }
            }
        }
    }

    /// Apply one update from `remote`'s stream; whether it ended the task.
    fn streamed(
        &self,
        remote: &RemoteTask,
        update: Update,
        streamed: &mut Vec<ArtifactView>,
        asked: &(dyn Fn() + Send + Sync),
    ) -> RuntimeResult<bool> {
        let current = self.remote_task(remote.id)?;
        let view = match update {
            Update::Task(view) => view,
            Update::Status {
                task_id,
                state,
                message,
            } => TaskView {
                id: task_id,
                context_id: current.context_id.clone(),
                state,
                status_message: message,
                artifacts: Vec::new(),
            },
            Update::Artifact {
                artifact, append, ..
            } => {
                hold_streamed(streamed, artifact, append);
                return Ok(false);
            }
            // A message with no task belongs to no task followed.
            Update::Message(_) => return Ok(false),
        };
        if Some(view.id.as_str()) != current.remote_id.as_deref() {
            return Ok(false);
        }
        if Some(view.state) != current.state {
            self.record_state(&current, view.state)?;
        }
        let current = self.remote_task(remote.id)?;
        if self.reported(&current, &view, streamed, None)? {
            asked();
        }
        Ok(!self.remote_task(remote.id)?.is_open())
    }

    fn record_state(&self, remote: &RemoteTask, state: RemoteTaskState) -> RuntimeResult<()> {
        // Ended meanwhile, by a cancel while this follower waited on the
        // remote agent: nothing more is recorded of it.
        // Ended meanwhile, or ending now: a state that ends it is recorded by
        // its end, in the same write.
        if !self.remote_task(remote.id)?.is_open() || state.is_terminal() {
            return Ok(());
        }
        let at = self.clock.now();
        self.writer.commit(
            self.remote_event(
                remote,
                DomainEvent::RemoteTaskUpdated(RemoteTaskUpdated {
                    remote_task_id: remote.id,
                    state,
                    remote_id: None,
                    context_id: None,
                }),
                None,
                at,
            )?,
            vec![StateMutation::UpdateRemoteTask {
                remote_task_id: remote.id,
                state,
                remote_id: None,
                context_id: None,
            }],
        )?;
        Ok(())
    }

    /// End `remote` `LOST`: what became of it cannot be learned.
    fn lost(&self, remote: &RemoteTask, why: &str) -> RuntimeResult<()> {
        self.end(
            remote,
            Ending {
                ending: RemoteTaskEnding::Lost,
                state: remote.state,
                message: None,
                artifacts: Vec::new(),
                note: Some(format!("it could not be followed: {why}")),
                named: None,
            },
            None,
        )?;
        Ok(())
    }

    /// When `remote`'s wall time runs out, in nanoseconds since the epoch.
    fn deadline(&self, remote: &RemoteTask) -> RuntimeResult<i128> {
        let reader = self.db.reader()?;
        let wall = task_repo::get(&reader, remote.task_id)?
            .and_then(|task| task.budget_id)
            .map(|id| oath_store::repository::budget::get(&reader, id))
            .transpose()?
            .flatten()
            .and_then(|budget| budget.limits.max_wall_time_ms)
            .unwrap_or(DEFAULT_WALL_TIME_MS);
        // Time its session spent paused since it was sent is not its wall
        // time: a long pause does not end it as overdue. A pause still running
        // moves the deadline with it.
        let paused = oath_core::session::paused_ms(
            &oath_store::repository::session::paused_spans(&reader, remote.session_id)?,
            remote.created_at,
            self.clock.now(),
        );
        Ok(remote.created_at.unix_nanos()
            + i128::from(wall) * 1_000_000
            + i128::from(paused) * 1_000_000)
    }

    /// Ask the remote agent to cancel `remote`, recording the asking as an
    /// operation of the host's own, safe to repeat, a failure to cancel
    /// included, and end it as `ending`.
    ///
    /// # Errors
    ///
    /// Returns the store's error; the remote agent's own failure to cancel
    /// is recorded, and the task ends all the same.
    pub async fn cancel_remote(
        &self,
        remote: &RemoteTask,
        ending: RemoteTaskEnding,
    ) -> RuntimeResult<()> {
        let remote = self.remote_task(remote.id)?;
        if !remote.is_open() {
            return Ok(());
        }
        let reader = self.db.reader()?;
        let delegation = operation_repo::get(&reader, remote.operation_id)?;
        let agent = extension_repo::get_remote_agent(&reader, remote.integration_id)?;
        drop(reader);
        let Some(delegation) = delegation else {
            return self.lost(&remote, "the send that created it is not recorded");
        };
        let at = self.clock.now();
        let operation = Operation {
            id: self.writer.ids().next(),
            kind: CANCEL_OPERATION.to_owned(),
            principal_id: delegation.principal_id,
            agent_id: Some(remote.requested_by_agent_id),
            task_id: Some(remote.task_id),
            status: OperationStatus::Started,
            idempotency_key: None,
            recovery_strategy: RecoveryStrategy::SafeRetry,
            input_ref: None,
            output_ref: None,
            requested_at: at,
            started_at: Some(at),
            finished_at: None,
            error: None,
            dispatched_at: None,
            resolution: None,
            resolved_by: None,
            resolved_at: None,
        };
        let on_operation = |payload: DomainEvent, at| {
            let mut event = self.remote_event(&remote, payload, None, at)?;
            event.stream = StreamRef::operation(operation.id);
            RuntimeResult::Ok(event)
        };
        let started = self.writer.commit(
            on_operation(
                DomainEvent::OperationStarted(OperationStarted {
                    operation_id: operation.id,
                    kind: operation.kind.clone(),
                    recovery_strategy: operation.recovery_strategy,
                }),
                at,
            )?,
            vec![StateMutation::InsertOperation(Box::new(operation.clone()))],
        )?;
        let cancelled = match agent {
            Some(agent) => {
                match self.client_for(&agent, remote.session_id, delegation.principal_id) {
                    Ok(client) => client
                        .cancel(remote.remote_id.as_deref().unwrap_or_default())
                        .await
                        .map_err(|e| e.to_string()),
                    Err(error) => Err(error.to_string()),
                }
            }
            None => Err("its remote agent is no longer configured".to_owned()),
        };
        // Asked to cancel, and its answer not yet recorded.
        oath_core::failpoint!("remote.cancel_answered");
        let at = self.clock.now();
        let (payload, status, error, state, note) = match &cancelled {
            Ok(view) => (
                DomainEvent::OperationCompleted(OperationCompleted {
                    operation_id: operation.id,
                    observation: oath_core::event::ContentRef::inline(format!(
                        "remote task {} cancelled: the remote agent reports it {}",
                        remote.id,
                        word(&view.state)
                    ))?,
                    sources: Vec::new(),
                    evidence_authority: None,
                }),
                OperationStatus::Completed,
                None,
                Some(view.state),
                format!(
                    "{}; the remote agent reports it {}",
                    why(ending),
                    word(&view.state)
                ),
            ),
            Err(error) => {
                let error = cut_bytes(error, MAX_CANCEL_ERROR_BYTES);
                (
                    DomainEvent::OperationFailed(OperationFailed {
                        operation_id: operation.id,
                        status: OperationStatus::Failed,
                        error: error.clone(),
                    }),
                    OperationStatus::Failed,
                    Some(error.clone()),
                    remote.state,
                    format!(
                        "{}; the remote agent could not be asked to cancel it ({error}), so it may \
                         go on there",
                        why(ending)
                    ),
                )
            }
        };
        let mut event = on_operation(payload, at)?;
        event.causation_id = Some(started.id);
        self.writer.commit(
            event,
            vec![StateMutation::SetOperationStatus {
                operation_id: operation.id,
                status,
                error,
            }],
        )?;
        let (ending, state) = match state {
            // It had ended there already, other than by this cancel: as the
            // remote agent says.
            Some(s) if s.is_terminal() && s != RemoteTaskState::Canceled => {
                (RemoteTaskEnding::Finished, Some(s))
            }
            other => (ending, other),
        };
        self.end(
            &remote,
            Ending {
                ending,
                state,
                message: cancelled.ok().and_then(|view| view.status_message),
                artifacts: Vec::new(),
                note: Some(note),
                named: None,
            },
            Some(started.id),
        )?;
        Ok(())
    }

    /// The remote tasks of `session_id` still followed, oldest first.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn open_remote_tasks(
        &self,
        session_id: oath_core::ids::SessionId,
    ) -> RuntimeResult<Vec<RemoteTask>> {
        Ok(remote_repo::for_session(&self.db.reader()?, session_id)?
            .into_iter()
            .filter(RemoteTask::is_open)
            .collect())
    }
}

/// End every remote task recovery finds sent and never answered: its send's
/// operation was settled before this runs, so one `UNKNOWN` ends `UNKNOWN` and
/// one `CANCELLED` or `FAILED`, never sent or refused, ends `NOT_TAKEN`; the
/// local task fails with it. One the remote agent named is left to be followed.
/// How many were ended.
///
/// # Errors
///
/// Returns the store's error.
pub fn settle_unanswered(
    host: &ExtensionHost,
    cause: &oath_store::DeferredCause,
) -> RuntimeResult<u32> {
    let reader = host.db.reader()?;
    let unended = remote_repo::unended(&reader)?;
    let mut settled = 0;
    for remote in unended.into_iter().filter(|r| r.remote_id.is_none()) {
        let Some(operation) = operation_repo::get(&reader, remote.operation_id)? else {
            continue;
        };
        let ending = match operation.status {
            OperationStatus::Unknown => RemoteTaskEnding::Unknown,
            OperationStatus::Cancelled | OperationStatus::Failed => RemoteTaskEnding::NotTaken,
            _ => continue,
        };
        // Every change recovery makes is caused by `recovery.started`, which
        // an embedded host commits when it first changes something.
        let cause = cause.id()?;
        host.end(
            &remote,
            Ending {
                ending,
                state: None,
                message: None,
                artifacts: Vec::new(),
                note: None,
                named: None,
            },
            cause,
        )?;
        settled += 1;
    }
    Ok(settled)
}

/// Hold a streamed artifact, or more of one, within [`MAX_STREAMED_BYTES`]
/// across all a follower holds: what would pass it is dropped, and the
/// artifact says so in a part of its own, once, so its stored text and the
/// result's finding name what was not kept.
fn hold_streamed(streamed: &mut Vec<ArtifactView>, mut artifact: ArtifactView, append: bool) {
    let held: usize = streamed
        .iter()
        .filter(|kept| !(kept.artifact_id == artifact.artifact_id && !append))
        .flat_map(|kept| &kept.parts)
        .map(part_bytes)
        .sum();
    let mut room = MAX_STREAMED_BYTES.saturating_sub(held);
    let before = artifact.parts.len();
    artifact.parts.retain(|part| {
        let size = part_bytes(part);
        let fits = size <= room;
        if fits {
            room -= size;
        }
        fits
    });
    let dropped = before - artifact.parts.len();
    let slot = match streamed
        .iter_mut()
        .position(|kept| kept.artifact_id == artifact.artifact_id)
    {
        Some(at) if append => {
            let parts = std::mem::take(&mut artifact.parts);
            streamed[at].parts.extend(parts);
            at
        }
        Some(at) => {
            streamed[at] = artifact;
            at
        }
        None => {
            streamed.push(artifact);
            streamed.len() - 1
        }
    };
    let note =
        format!("[parts the remote agent streamed past {MAX_STREAMED_BYTES} bytes were not kept]");
    let parts = &mut streamed[slot].parts;
    let noted = parts
        .iter()
        .any(|part| matches!(part, PartView::Text { text, .. } if *text == note));
    if dropped > 0 && !noted {
        parts.push(PartView::Text {
            text: note,
            media_type: None,
        });
    }
}

/// About how many bytes a part holds.
fn part_bytes(part: &PartView) -> usize {
    match part {
        PartView::Text { text, .. } => text.len(),
        PartView::Data { data, .. } => data.to_string().len(),
        PartView::File { bytes, name, .. } => bytes.len() + name.as_ref().map_or(0, String::len),
        PartView::Link { url, name, .. } => url.len() + name.as_ref().map_or(0, String::len),
    }
}

/// A remote agent's identity for a task or a context, if it is one the host
/// keeps.
fn check_identity(id: &str) -> RuntimeResult<()> {
    if id.is_empty() || id.len() > RemoteTask::MAX_REMOTE_ID_BYTES {
        return Err(RuntimeError::Refused(
            "the remote agent named its task with an identity this host does not keep".to_owned(),
        ));
    }
    Ok(())
}

/// How a result's status follows from how a remote task ended; `None` for
/// one that never had a result.
const fn result_status(
    ending: RemoteTaskEnding,
    state: Option<RemoteTaskState>,
) -> Option<AgentResultStatus> {
    Some(match ending {
        RemoteTaskEnding::Finished => match state {
            Some(RemoteTaskState::Completed) => AgentResultStatus::Completed,
            Some(RemoteTaskState::Canceled) => AgentResultStatus::Cancelled,
            _ => AgentResultStatus::Failed,
        },
        RemoteTaskEnding::Replied => AgentResultStatus::Completed,
        RemoteTaskEnding::Cancelled | RemoteTaskEnding::Unanswered => AgentResultStatus::Cancelled,
        RemoteTaskEnding::NeedsAuthentication
        | RemoteTaskEnding::OutOfTime
        | RemoteTaskEnding::Lost => AgentResultStatus::Failed,
        RemoteTaskEnding::NotTaken | RemoteTaskEnding::Unknown => return None,
    })
}

/// Why the host ended a remote task, in a person's words.
const fn why(ending: RemoteTaskEnding) -> &'static str {
    match ending {
        RemoteTaskEnding::OutOfTime => "its wall time ran out",
        RemoteTaskEnding::Unanswered => "its question went unanswered when its turn ended",
        _ => "it was cancelled with the work that delegated it",
    }
}

/// The text a message carries: its text parts, then its data as JSON; a
/// file or a link is named.
fn words_of(message: &MessageView) -> String {
    let mut text = String::new();
    for part in &message.parts {
        match part {
            PartView::Text { text: words, .. } => push_paragraph(&mut text, words),
            PartView::Data { data, .. } => {
                push_paragraph(&mut text, &serde_json::to_string(data).unwrap_or_default());
            }
            PartView::File { name, .. } => push_paragraph(
                &mut text,
                &format!("[a file, {}]", name.as_deref().unwrap_or("unnamed")),
            ),
            PartView::Link { name, .. } => push_paragraph(
                &mut text,
                &format!(
                    "[a link, {}, not fetched]",
                    name.as_deref().unwrap_or("unnamed")
                ),
            ),
        }
    }
    text
}

fn push_paragraph(text: &mut String, more: &str) {
    if more.trim().is_empty() {
        return;
    }
    if !text.is_empty() {
        text.push_str("\n\n");
    }
    text.push_str(more);
}

/// How what the remote agent `integration` returns to a task carrying
/// `taints` is classed, its configuration marking it `marked` now: `SENSITIVE`
/// where its delegation tainted the task with that agent's private data, or its
/// configuration marks it private; `NORMAL` otherwise.
fn returned_class(
    taints: &[oath_core::task::TaskTaint],
    integration: oath_core::ids::ExtensionId,
    marked: Option<oath_core::extension::DataClass>,
) -> oath_core::sensitivity::Sensitivity {
    let delegated_private = taints.iter().any(|taint| {
        taint.kind == oath_core::task::TaintKind::PrivateData
            && taint.source.integration() == Some(integration)
    });
    let marked_now = oath_core::extension::stored_sensitivity(marked);
    if delegated_private {
        oath_core::sensitivity::Sensitivity::Sensitive.inherit(marked_now)
    } else {
        marked_now
    }
}

/// A stranger's words, past the secret gate and cut to `chars`: withheld,
/// naming only the pattern, when they hold a secret.
fn screened(text: &str, chars: usize) -> String {
    match oath_cognition::memory::secret::screen(text) {
        Ok(()) => {
            let cut: String = text.chars().take(chars).collect();
            if cut.len() < text.len() {
                format!("{cut}…")
            } else {
                cut
            }
        }
        Err(refused) => format!(
            "withheld: the remote agent's words hold {}, so they were not recorded",
            refused.reason
        ),
    }
}

/// `text` cut to at most `bytes`, on a character boundary.
fn cut_bytes(text: &str, bytes: usize) -> String {
    if text.len() <= bytes {
        return text.to_owned();
    }
    let mut end = bytes;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// A wire word for a closed value.
fn word<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(objective: &str) -> DelegateRemoteRequest {
        DelegateRemoteRequest {
            agent: "reviewer".into(),
            objective: objective.into(),
            deliverable: Some("a verdict".into()),
            success_criteria: vec!["names the bug".into()],
            files: Vec::new(),
            artifacts: Vec::new(),
            max_wall_time_ms: None,
        }
    }

    // What a remote agent returns is classed `SENSITIVE` where its delegation
    // tainted the task with that agent's private data, or where its
    // configuration marks it private now, either alone; another agent's taint,
    // or none, leaves it `NORMAL`.
    #[test]
    fn what_a_private_remote_agent_returns_is_sensitive_by_its_delegation_or_its_marking() {
        use oath_core::extension::DataClass;
        use oath_core::sensitivity::Sensitivity;
        let (agent, other) = (
            oath_core::ids::ExtensionId::generate(),
            oath_core::ids::ExtensionId::generate(),
        );
        let taint = |integration_id| oath_core::task::TaskTaint {
            task_id: oath_core::ids::TaskId::generate(),
            kind: oath_core::task::TaintKind::PrivateData,
            source: oath_core::task::TaintSource::Integration(integration_id),
            operation_id: None,
            from_task_id: None,
            tainted_at: oath_core::time::Timestamp::UNIX_EPOCH,
        };
        let private = Some(DataClass::Private);
        assert_eq!(
            returned_class(&[taint(agent)], agent, None),
            Sensitivity::Sensitive
        );
        assert_eq!(returned_class(&[], agent, private), Sensitivity::Sensitive);
        assert_eq!(
            returned_class(&[taint(agent)], agent, private),
            Sensitivity::Sensitive
        );
        assert_eq!(
            returned_class(&[taint(other)], agent, None),
            Sensitivity::Normal
        );
        assert_eq!(returned_class(&[], agent, None), Sensitivity::Normal);
    }

    // What is sent passes the secret gate first, and a refusal quotes nothing
    // of it.
    #[test]
    fn a_delegation_holding_a_secret_is_refused_without_quoting_it() {
        let key = "AKIA".to_owned() + "IOSFODNN7EXAMPLE";
        let refused = request(&format!("use {key} to deploy"))
            .checked()
            .unwrap_err()
            .to_string();
        assert!(!refused.contains(&key), "{refused}");
        assert!(screen(&serde_json::json!({"agent": "a", "objective": key}).to_string()).is_some());
        assert!(request("review the parser").checked().is_ok());
    }

    #[test]
    fn a_delegations_words_are_its_contract_in_order() {
        let text = request("review the parser").text();
        assert_eq!(
            text,
            "review the parser\n\nDeliverable: a verdict\n\nSuccess criteria:\n- names the bug"
        );
    }

    #[test]
    fn a_delegation_is_bounded() {
        let mut many = request("x");
        many.files = vec!["a".into(); MAX_FILES + 1];
        assert!(many.checked().is_err());
        let mut long = request("x");
        long.max_wall_time_ms = Some(MAX_WALL_TIME_MS + 1);
        assert!(long.checked().is_err());
        let mut empty = request("  ");
        empty.agent = "reviewer".into();
        assert!(empty.checked().is_err());
    }

    // A remote task's end gives its result's status, and one never taken has no
    // result.
    #[test]
    fn how_a_remote_task_ended_gives_its_results_status() {
        use RemoteTaskEnding as E;
        use RemoteTaskState as S;
        assert_eq!(
            result_status(E::Finished, Some(S::Completed)),
            Some(AgentResultStatus::Completed)
        );
        assert_eq!(
            result_status(E::Finished, Some(S::Rejected)),
            Some(AgentResultStatus::Failed)
        );
        assert_eq!(
            result_status(E::Unanswered, Some(S::InputRequired)),
            Some(AgentResultStatus::Cancelled)
        );
        assert_eq!(result_status(E::Unknown, None), None);
        assert_eq!(result_status(E::NotTaken, None), None);
    }

    #[test]
    fn a_strangers_words_are_screened_and_cut() {
        assert_eq!(screened("fine", 10), "fine");
        assert_eq!(screened("abcdef", 3), "abc…");
        let key = "AKIA".to_owned() + "IOSFODNN7EXAMPLE";
        assert!(screened(&key, 100).starts_with("withheld"));
    }
}
